"""1.1.7:探测方式(被动 / 主动)与"去掉主动扫描的域名限制"。

这一版加的是**两个独立的开关**,而不是又一层计划:

    被动 = 只向第三方数据源与 DNS 要数据,不向目标主机发 HTTP/TCP
    主动 = 直接向目标主机发 HTTP/TCP(探活 / TLS / 接管正文 / 主动档工具)

所以测试分四块,分别对应四类"会悄悄骗人"的失败:

  1. **解析与身份**:只被动和全量必须有不同的缓存键与历史线 —— 共用键会让后跑的
     那一份覆盖前一份,用户第二次刷新看到的是一份完全不同的结果;
  2. **管线真的按选择停**:只被动时探活函数一次都不许被调用(打桩成"一调就炸");
     只主动时**不许**去查第三方源(那是被动行为,而且是"我不想让第三方知道我在查
     这个域名"时唯一在意的事);
  3. **跟随计划的老行为不变**:不传 modes（老客户端 / `reconifyx scan x`）时
     Basic 仍然只被动 —— 升级不该改变默认出网行为;
  4. **consent 策略**:域名清单不再参与判定,授权发生在"勾了主动"那一刻;
     没勾就一个包都不发,而 `ADAPTER_ACTIVE_ENABLED=false` 仍然凌驾于它之上。
"""

import asyncio

import httpx
import pytest

from app.core.config import Settings
from app.main import app, build_payload
from app.schemas.scan import (
    EmailSecurityReport,
    ScanData,
    ScanModes,
    TakeoverReport,
    modes_from_choice,
)


def _settings(**overrides) -> Settings:
    """外部工具关掉、只留自研管线:本文件测的是"谁发了包",不是适配器层。"""
    settings = Settings()
    settings.ADAPTERS_ENABLED = False
    settings.ADAPTER_ACTIVE_ENABLED = True
    settings.ADAPTER_ACTIVE_SCOPE = "consent"
    settings.ADAPTER_DNS_MEMORY_ENABLED = False
    for key, value in overrides.items():
        setattr(settings, key, value)
    return settings


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


# ===========================================================================
# 1) 模型与解析
# ===========================================================================


class TestScanModesModel:
    def test_default_is_both(self):
        modes = ScanModes()
        assert modes.passive is True and modes.active is True
        assert modes.tag() == ""

    def test_both_false_is_rejected(self):
        """两个都不选 = 无事可做。不许"贴心地"当成两个都选 ——
        那等于替用户扩大出网范围,而这一步正是他要收窄的地方。"""
        with pytest.raises(ValueError):
            ScanModes(passive=False, active=False)

    @pytest.mark.parametrize(
        "modes,expect_tag",
        [
            (ScanModes(passive=True, active=True), ""),
            (ScanModes(passive=True, active=False), "passive"),
            (ScanModes(passive=False, active=True), "active"),
        ],
    )
    def test_tag(self, modes, expect_tag):
        assert modes.tag() == expect_tag

    @pytest.mark.parametrize(
        "modes,text",
        [
            (ScanModes(passive=True, active=True), "被动 + 主动"),
            (ScanModes(passive=True, active=False), "仅被动"),
            (ScanModes(passive=False, active=True), "仅主动"),
        ],
    )
    def test_describe(self, modes, text):
        assert modes.describe() == text

    @pytest.mark.parametrize(
        "choice,expected",
        [
            ("plan", None),
            ("", None),
            ("passive", ScanModes(passive=True, active=False)),
            ("active", ScanModes(passive=False, active=True)),
            ("both", ScanModes(passive=True, active=True)),
        ],
    )
    def test_modes_from_choice(self, choice, expected):
        assert modes_from_choice(choice) == expected

    def test_unknown_choice_is_rejected(self):
        with pytest.raises(ValueError):
            modes_from_choice("only-passive")


# ===========================================================================
# 2) 解析与身份(缓存键 / 历史键 / 计划升级)
# ===========================================================================


class TestResolveAndIdentity:
    def test_none_follows_the_plan(self):
        """不传 modes:Basic 只被动,Pro/Ultra 两个都跑 —— 1.1.6 的行为。"""
        from app.main import _resolve_modes

        assert _resolve_modes("basic", None) == ScanModes(passive=True, active=False)
        assert _resolve_modes("pro", None) == ScanModes(passive=True, active=True)
        assert _resolve_modes("ultra", None) == ScanModes(passive=True, active=True)

    def test_explicit_modes_are_left_alone(self):
        from app.main import _resolve_modes

        modes = ScanModes(passive=False, active=True)
        assert _resolve_modes("basic", modes) is modes
        assert _resolve_modes("ultra", modes) is modes

    def test_basic_with_active_is_upgraded_to_pro(self):
        from app.main import _effective_plan

        assert _effective_plan("basic", ScanModes(passive=True, active=True)) == ("pro", "basic")
        assert _effective_plan("basic", ScanModes(passive=False, active=True)) == ("pro", "basic")

    def test_basic_without_active_is_not_upgraded(self):
        from app.main import _effective_plan

        assert _effective_plan("basic", ScanModes(passive=True, active=False)) == ("basic", None)
        # 关键:不传 modes 时 Basic 不该被升级 —— 否则 `reconifyx scan x` 会开始发包
        assert _effective_plan("basic", None) == ("basic", None)

    @pytest.mark.parametrize(
        "plan,modes,expected",
        [
            # 老键必须原样保留:升级之后旧缓存与旧历史基线还要能命中
            ("basic", None, "example.com"),
            ("pro", None, "pro::example.com"),
            ("ultra", None, "ultra::example.com"),
            ("pro", ScanModes(passive=True, active=True), "pro::example.com"),
            ("ultra", ScanModes(passive=True, active=True), "ultra::example.com"),
            # 只选一种时另开一条线,两份结果不互相覆盖
            ("basic", ScanModes(passive=True, active=False), "passive:example.com"),
            ("pro", ScanModes(passive=True, active=False), "passive:pro::example.com"),
            ("ultra", ScanModes(passive=False, active=True), "active:ultra::example.com"),
        ],
    )
    def test_plan_cache_key(self, plan, modes, expected):
        from app.main import _plan_cache_key

        assert _plan_cache_key("example.com", plan, modes) == expected

    def test_two_modes_never_share_a_key(self):
        from app.main import _plan_cache_key

        keys = {
            _plan_cache_key("example.com", "ultra", m)
            for m in (None, ScanModes(passive=True, active=True), ScanModes(passive=True, active=False), ScanModes(passive=False, active=True))
        }
        # None 与 both 是同一个键(都是"全量"),另外两种各自独立 → 3 个不同键
        assert len(keys) == 3

    @pytest.mark.parametrize(
        "plan,modes,expected",
        [
            ("pro", None, "pro"),
            ("pro", ScanModes(passive=True, active=True), "pro"),
            ("pro", ScanModes(passive=True, active=False), "pro-passive"),
            ("ultra", ScanModes(passive=False, active=True), "ultra-active"),
        ],
    )
    def test_plan_key(self, plan, modes, expected):
        from app.main import _plan_key

        assert _plan_key(plan, modes) == expected


class TestPayload:
    def _payload(self, **kw):
        return build_payload(
            job_id="j1",
            domain_key="example.com",
            plan_norm=kw.pop("plan_norm", "basic"),
            result=None,
            degraded=False,
            sources=[],
            created_at=0.0,
            **kw,
        )

    def test_legacy_call_reports_passive_only_for_basic(self):
        """CLI 老调用(不传 modes、plan=basic)的 JSON 也要如实写"仅被动"。"""
        payload = self._payload()
        assert payload["modes"] == {"passive": True, "active": False}
        assert payload["plan_key"] == "basic"
        assert "plan_requested" not in payload

    def test_passive_pro_has_its_own_identity(self):
        payload = self._payload(plan_norm="pro", modes=ScanModes(passive=True, active=False))
        assert payload["plan_key"] == "pro-passive"
        assert payload["modes"] == {"passive": True, "active": False}

    def test_upgraded_plan_is_recorded(self):
        payload = self._payload(
            plan_norm="pro",
            modes=ScanModes(passive=True, active=True),
            plan_requested="basic",
        )
        assert payload["plan"] == Settings().PLAN_PRO
        assert payload["plan_requested"] == Settings().PLAN_BASIC


class TestDisplayHelpers:
    """展示层:`/history` 拿到的是 plan_key,导出文件名也要带上模式。"""

    def test_plan_display_understands_the_mode_suffix(self):
        from app.main import _plan_display

        assert _plan_display("pro") == Settings().PLAN_PRO
        assert _plan_display("pro-passive") == f"{Settings().PLAN_PRO}（仅被动）"
        assert _plan_display("ultra-active") == f"{Settings().PLAN_ULTRA}（仅主动）"
        # 未知值仍然兜底到 Basic(与旧行为一致),不当成崩溃
        assert _plan_display("weird") == Settings().PLAN_BASIC

    def test_export_filename_carries_the_mode(self):
        from app.services import export_service

        payload = build_payload(
            job_id="j1",
            domain_key="example.com",
            plan_norm="pro",
            result=None,
            degraded=False,
            sources=[],
            created_at=0.0,
            finished_at=0.0,
            modes=ScanModes(passive=True, active=False),
        )
        name = export_service.suggested_filename(payload, "json")
        assert name.startswith("example.com_")
        assert "-passive" in name
        # 仍然是本工具自己的产物,保留期清理认得它
        assert export_service._is_result_artifact(name)


# ===========================================================================
# 3) 管线:真的按选择停
# ===========================================================================


def _fake_base(domain: str = "corp.io") -> ScanData:
    return ScanData(
        total_found=2,
        subdomains=[f"a.{domain}", f"b.{domain}"],
        total_assets=0,
        assets=[],
        dns=None,
        enrichment=None,
    )


def _patch_offline(monkeypatch, base: ScanData) -> dict:
    """把发现层 / 邮件审计 / 接管聚合换成桩,返回各通道的调用计数。

    计数比"打桩成炸弹"更适合本文件:这里要断言的是"跑了/没跑"两种结果都合法,
    取决于勾了哪个框 —— 而不是某个函数永远不许被调用。
    """
    calls = {"discovery": 0, "audit": 0, "fanout": 0}

    async def fake_audit(domain, subdomains, settings):
        calls["audit"] += 1
        return EmailSecurityReport.model_construct(
            primary=None, subdomain_policy=None, total_discovered=0, spoofable_subdomains=[]
        )

    async def fake_fanout(domain, subdomains, settings):
        calls["fanout"] += 1
        return {}

    async def fake_ensure(domain_key, cfg=None):  # 1.1.10:管线会把本次生效的配置一起传下来
        calls["discovery"] += 1
        return base, False, []

    monkeypatch.setattr("app.main.audit_service.audit_email_security_full", fake_audit)
    monkeypatch.setattr("app.main.takeover_service.fanout_cname", fake_fanout)
    monkeypatch.setattr(
        "app.main.takeover_service.assemble_takeover",
        lambda fanout, bodies, settings: TakeoverReport.model_construct(
            total_discovered=0, total_checked=0, vulnerable_count=0, findings=[]
        ),
    )
    monkeypatch.setattr("app.main._ensure_discovery", fake_ensure)
    return calls


def _patch_probe(monkeypatch, attr: str) -> dict:
    from app.services import probe_service

    calls = {"n": 0, "targets": None}

    async def fake_probe(hosts, settings):
        calls["n"] += 1
        calls["targets"] = list(hosts)
        if attr == "probe_liveness_with_bodies":
            return [], {}, True
        return [], True

    monkeypatch.setattr(probe_service, attr, fake_probe)
    return calls


def test_pro_passive_only_never_sends_http(monkeypatch):
    """只勾被动:探活一次都不能发生,但邮件审计(DNS)照跑。"""
    from app.main import _run_pro_discovery, settings

    base = _fake_base()
    calls = _patch_offline(monkeypatch, base)
    probes = _patch_probe(monkeypatch, "probe_liveness")

    monkeypatch.setattr(settings, "ADAPTERS_ENABLED", False, raising=False)
    monkeypatch.setattr(settings, "ADAPTER_ACTIVE_ENABLED", True, raising=False)
    monkeypatch.setattr(settings, "ADAPTER_ACTIVE_SCOPE", "consent", raising=False)

    data, _degraded, _sources = asyncio.run(
        _run_pro_discovery("corp.io", ScanModes(passive=True, active=False))
    )

    assert probes["n"] == 0
    assert data.live_assets == [] and data.total_live == 0
    assert data.probe_complete is False
    # 必须解释"为什么没有存活资产",否则用户会去查网络、查工具装没装
    assert "skipped" in (data.probe_note or "").lower()
    assert "passive" in (data.probe_note or "").lower()
    # 被动的东西仍然在
    assert calls["discovery"] == 1
    assert calls["audit"] == 1
    assert data.email_audit is not None
    assert data.subdomains == ["a.corp.io", "b.corp.io"]


def test_pro_active_only_skips_passive_discovery(monkeypatch):
    """只勾主动:不去查第三方源,目标只剩输入的那一个域名。"""
    from app.main import _run_pro_discovery, settings

    base = _fake_base()
    calls = _patch_offline(monkeypatch, base)
    probes = _patch_probe(monkeypatch, "probe_liveness")

    monkeypatch.setattr(settings, "ADAPTERS_ENABLED", False, raising=False)
    monkeypatch.setattr(settings, "ADAPTER_ACTIVE_ENABLED", True, raising=False)
    monkeypatch.setattr(settings, "ADAPTER_ACTIVE_SCOPE", "consent", raising=False)

    data, _degraded, sources = asyncio.run(
        _run_pro_discovery("corp.io", ScanModes(passive=False, active=True))
    )

    assert calls["discovery"] == 0, "只主动不许做被动发现"
    assert probes["n"] == 1
    assert probes["targets"] == ["corp.io"]
    assert data.subdomains == ["corp.io"]
    # 邮件审计是 DNS(被动)活 —— 只主动那一轮不跑,而且**不能**给一份空报告冒充
    assert data.email_audit is None
    assert calls["audit"] == 0
    # 但必须在 sources 里留下"被动这一层没跑",否则"共 1 个主机"会被读成
    # "这个域名只有一个子域"
    skipped = [s for s in sources if getattr(s, "name", "") == "passive-discovery"]
    assert skipped and skipped[0].skipped is True


def test_ultra_passive_only_still_detects_dangling_cname(monkeypatch):
    """Ultra 只勾被动:不发 HTTP,但 CNAME 扇出是 DNS,接管检测照跑(低置信度)。"""
    from app.main import _run_ultra_discovery, settings

    base = _fake_base()
    calls = _patch_offline(monkeypatch, base)
    probes = _patch_probe(monkeypatch, "probe_liveness_with_bodies")

    monkeypatch.setattr(settings, "ADAPTERS_ENABLED", False, raising=False)
    monkeypatch.setattr(settings, "ADAPTER_ACTIVE_ENABLED", True, raising=False)
    monkeypatch.setattr(settings, "ADAPTER_ACTIVE_SCOPE", "consent", raising=False)

    data, _degraded, _sources = asyncio.run(
        _run_ultra_discovery("corp.io", ScanModes(passive=True, active=False))
    )

    assert probes["n"] == 0
    assert calls["fanout"] == 1
    assert data.takeover is not None       # 只有 DNS,报告里会是 Low 置信度
    assert data.email_audit is not None


def test_ultra_active_only_has_no_takeover_report(monkeypatch):
    """只勾主动:没有 CNAME 链就没法判接管 —— 报告里是 None,不是"0 个可接管"。"""
    from app.main import _run_ultra_discovery, settings

    base = _fake_base()
    calls = _patch_offline(monkeypatch, base)
    probes = _patch_probe(monkeypatch, "probe_liveness_with_bodies")

    monkeypatch.setattr(settings, "ADAPTERS_ENABLED", False, raising=False)
    monkeypatch.setattr(settings, "ADAPTER_ACTIVE_ENABLED", True, raising=False)
    monkeypatch.setattr(settings, "ADAPTER_ACTIVE_SCOPE", "consent", raising=False)

    data, _degraded, _sources = asyncio.run(
        _run_ultra_discovery("corp.io", ScanModes(passive=False, active=True))
    )

    assert probes["n"] == 1
    assert calls["fanout"] == 0
    assert data.takeover is None
    assert data.email_audit is None


def test_consent_allows_any_domain_without_an_allowlist(monkeypatch):
    """consent 策略:域名不在任何清单里也照样主动 —— 这就是"去掉域名限制"。"""
    from app.main import _run_pro_discovery, settings

    base = _fake_base("your-own-server.example")
    _patch_offline(monkeypatch, base)
    probes = _patch_probe(monkeypatch, "probe_liveness")

    monkeypatch.setattr(settings, "ADAPTERS_ENABLED", False, raising=False)
    monkeypatch.setattr(settings, "ADAPTER_ACTIVE_ENABLED", True, raising=False)
    monkeypatch.setattr(settings, "ADAPTER_ACTIVE_SCOPE", "consent", raising=False)
    monkeypatch.setattr(settings, "ADAPTER_ACTIVE_ALLOWLIST", "", raising=False)

    asyncio.run(
        _run_pro_discovery("your-own-server.example", ScanModes(passive=True, active=True))
    )
    assert probes["n"] == 1


def test_operator_switch_still_beats_consent(monkeypatch):
    """ADAPTER_ACTIVE_ENABLED=false 是运营者偏好,勾了主动也不能覆盖它。"""
    from app.main import _run_pro_discovery, settings

    base = _fake_base()
    _patch_offline(monkeypatch, base)
    probes = _patch_probe(monkeypatch, "probe_liveness")

    monkeypatch.setattr(settings, "ADAPTERS_ENABLED", False, raising=False)
    monkeypatch.setattr(settings, "ADAPTER_ACTIVE_ENABLED", False, raising=False)
    monkeypatch.setattr(settings, "ADAPTER_ACTIVE_SCOPE", "consent", raising=False)

    data, _degraded, _sources = asyncio.run(
        _run_pro_discovery("corp.io", ScanModes(passive=True, active=True))
    )
    assert probes["n"] == 0
    assert "ADAPTER_ACTIVE_ENABLED" in (data.probe_note or "")


# ===========================================================================
# 4) HTTP 层:请求体校验、回显与计划升级
# ===========================================================================


def _no_background(monkeypatch) -> dict:
    """把"起后台扫描任务"换成记账。

    这两个用例只关心 **受理阶段** 的判定(参数校验、计划升级、回显),不该真的
    跑一次扫描 —— 那既慢又会打到上游。把 `_spawn` 换成记账,请求路径就完全是
    离线的了。
    """
    spawned = {"n": 0}

    def drop(coro):
        # 关掉而不是丢弃:否则 Python 会在回收时警告 "coroutine was never awaited"
        coro.close()
        spawned["n"] += 1

    monkeypatch.setattr("app.main._spawn", drop)
    return spawned


async def test_post_scan_rejects_two_empty_modes(monkeypatch):
    _no_background(monkeypatch)
    async with _client() as c:
        r = await c.post(
            "/scan",
            json={
                "domain": "example.com",
                "plan": "Basic",
                "modes": {"passive": False, "active": False},
            },
        )
    assert r.status_code == 422
    assert "探测方式" in r.text


async def test_post_scan_accepts_a_single_mode(monkeypatch):
    _no_background(monkeypatch)
    async with _client() as c:
        r = await c.post(
            "/scan",
            json={
                "domain": "example.com",
                "plan": "Basic",
                "modes": {"passive": True, "active": False},
            },
        )
    # 202(开任务)或 200 缓存秒回都算受理;这里只断言参数被接受且原样回显
    assert r.status_code in (200, 202)
    body = r.json()
    assert body["modes"] == {"passive": True, "active": False}
    # Basic + 只被动:计划不变
    assert body["plan"] == "basic"
    assert body["plan_requested"] is None


async def test_post_scan_upgrades_basic_to_pro_and_says_so(monkeypatch):
    """Basic 没有主动阶段:勾了主动就按 Pro 跑,但必须留下"原本点的是 Basic"。"""
    _no_background(monkeypatch)
    async with _client() as c:
        r = await c.post(
            "/scan",
            json={
                "domain": "example.org",
                "plan": "Basic",
                "modes": {"passive": True, "active": True},
            },
        )
    assert r.status_code in (200, 202)
    body = r.json()
    assert body["plan"] == "pro"
    assert body["plan_requested"] == "basic"
    assert body["modes"] == {"passive": True, "active": True}
