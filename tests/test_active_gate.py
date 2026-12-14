"""1.1.3:授权闸必须在**阶段入口**生效,而不只是装在外部工具适配器上。

这一版修的是一个"文档说了、行为没做到"的缺陷:1.1.2 及以前,`_gate_reason` 只对
`Route.ACTIVE` 的适配器生效,而 Pro/Ultra 的自研探活(`probe_service` 发的 HTTP
GET)和 TLS 握手(`tls_service`)根本不走适配器。结果是:

    ADAPTER_ACTIVE_SCOPE=off  →  外部工具一个都不跑,但每个子域仍然收到 HTTP + TLS
    报告里同时印着 authorized=false 和"active scanning disabled by policy"

所以这里的测试重点是**通道覆盖**,不是判定逻辑本身(那个在 test_adapter_scope.py):

  1. 未授权时,探活函数**一次都不许被调用**(打桩成"一调就炸",比断言计数更硬);
  2. 授权时,探活照常发生(否则运维会以为工具坏了然后去改 any);
  3. tlsx 必须在 ACTIVE 档 —— 它对 443 做 TCP 握手,不是 DNS 查询;
  4. 报告里的 `active_scope` 必须当场重算,不能沿用 Basic 缓存里那份。
"""

import asyncio

from app.core.config import Settings
from app.schemas.scan import (
    ActiveScopeSummary,
    EmailSecurityReport,
    EnrichmentReport,
    ScanData,
    TakeoverReport,
)
from app.services.adapters import pipeline, scope
from app.services.adapters.base import Route


def _settings(**overrides) -> Settings:
    """构造一个"外部工具关掉、只留自研管线"的配置。

    刻意关掉 `ADAPTERS_ENABLED`:本文件测的是自研通道,**外部工具在场只会干扰
    "到底是谁发了包"的判断**。适配器层的闸有它自己的测试。
    """
    settings = Settings()
    settings.ADAPTERS_ENABLED = False
    settings.ADAPTER_ACTIVE_ENABLED = True
    settings.ADAPTER_ACTIVE_SCOPE = "allowlist"
    settings.ADAPTER_ACTIVE_ALLOWLIST = ""
    settings.ADAPTER_DNS_MEMORY_ENABLED = False
    for key, value in overrides.items():
        setattr(settings, key, value)
    return settings


# ===========================================================================
# 1) 判定本身:两个开关各自回答一个问题
# ===========================================================================


class TestActiveVerdict:
    def test_operator_switch_off_blocks_everything(self):
        settings = _settings(ADAPTER_ACTIVE_ENABLED=False, ADAPTER_ACTIVE_ALLOWLIST="corp.io")
        allowed, reason = scope.active_verdict(settings, "corp.io")
        assert allowed is False
        # 理由必须指向"开关关了",而不是"没授权" —— 两件事的修法完全不同。
        assert "ADAPTER_ACTIVE_ENABLED" in reason
        assert "allowlist" not in reason

    def test_scope_off_blocks_even_when_allowlisted(self):
        settings = _settings(ADAPTER_ACTIVE_SCOPE="off", ADAPTER_ACTIVE_ALLOWLIST="corp.io")
        allowed, reason = scope.active_verdict(settings, "corp.io")
        assert allowed is False
        assert "ADAPTER_ACTIVE_SCOPE=off" in reason

    def test_unlisted_domain_is_blocked_with_actionable_reason(self):
        settings = _settings(ADAPTER_ACTIVE_ALLOWLIST="other.io")
        allowed, reason = scope.active_verdict(settings, "corp.io")
        assert allowed is False
        # 理由要能直接照做:说清"加哪、现在清单里是什么"。
        assert "ADAPTER_ACTIVE_ALLOWLIST" in reason
        assert "other.io" in reason

    def test_allowlisted_domain_passes(self):
        settings = _settings(ADAPTER_ACTIVE_ALLOWLIST="corp.io")
        assert scope.active_verdict(settings, "corp.io") == (True, "")
        # 子域同样命中(按标签后缀匹配)
        assert scope.active_verdict(settings, "a.b.corp.io") == (True, "")

    def test_lookalike_domain_still_blocked(self):
        settings = _settings(ADAPTER_ACTIVE_ALLOWLIST="corp.io")
        for host in ("notcorp.io", "corp.io.attacker.net", "evil-corp.io"):
            allowed, _ = scope.active_verdict(settings, host)
            assert allowed is False, host

    def test_reserved_tld_passes_even_with_empty_allowlist(self):
        settings = _settings(ADAPTER_ACTIVE_ALLOWLIST="")
        assert scope.active_verdict(settings, "smoke.test")[0] is True


# ===========================================================================
# 2) tlsx 的档位:它做的是 TCP 握手,不是 DNS 查询
# ===========================================================================


class TestTlsxRoute:
    def test_tlsx_is_active_not_dns(self):
        from app.services.adapters.tlsx_adapter import TlsxAdapter

        assert TlsxAdapter.route is Route.ACTIVE
        assert not TlsxAdapter.route.is_passive_band

    def test_dns_band_only_contains_pure_resolvers(self):
        """DNS 档现在只剩 dnsx(只解析已知名字,无 wordlist)。

        这条断言的作用是**防止有人再把一种"发 TCP 的工具"悄悄塞回 DNS 档** ——
        tlsx 就是这么漏过两道闸的。要加回 DNS 档,先证明它一个 TCP 包都不发。
        """
        from app.services.adapters import registry

        dns_band = {a.name for a in registry.all_adapters(_settings()) if a.route is Route.DNS}
        assert dns_band <= {"dnsx"}, f"DNS band must stay TCP-free, got {dns_band}"


# ===========================================================================
# 3) 阶段入口:未授权时一个 HTTP 包都不发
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


def _patch_probe_bomb(monkeypatch, attr: str) -> dict:
    """把探活换成"一被调用就失败"的炸弹。

    比"记录调用次数再断言为 0"更硬:一旦有人把闸挪错位置,测试会在调用点立刻
    炸出来并指出是哪个函数——而不是在几十行之后给出一个语焉不详的计数不符。
    """
    from app.services import probe_service

    calls = {"n": 0}

    async def bomb(*args, **kwargs):
        calls["n"] += 1
        raise AssertionError(f"probe_service.{attr} must not run for an unauthorized target")

    monkeypatch.setattr(probe_service, attr, bomb)
    return calls


def _patch_offline_dns(monkeypatch, base: ScanData) -> None:
    """把邮件审计与接管扇出换成桩:它们走 DNS,不在闸内,但测试不该出网。"""

    async def fake_audit(domain, subdomains, settings):
        return EmailSecurityReport.model_construct(
            primary=None, subdomain_policy=None, total_discovered=0, spoofable_subdomains=[]
        )

    async def fake_fanout(domain, subdomains, settings):
        return {}

    monkeypatch.setattr("app.main.audit_service.audit_email_security_full", fake_audit)
    monkeypatch.setattr("app.main.takeover_service.fanout_cname", fake_fanout)
    monkeypatch.setattr(
        "app.main.takeover_service.assemble_takeover",
        lambda fanout, bodies, settings: TakeoverReport.model_construct(
            total_discovered=0, total_checked=0, vulnerable_count=0, findings=[]
        ),
    )

    async def fake_ensure(domain_key, cfg=None):  # 1.1.10:管线会把本次生效的配置一起传下来
        return base, False, []

    monkeypatch.setattr("app.main._ensure_discovery", fake_ensure)


def test_pro_phase_sends_no_http_when_unauthorized(monkeypatch):
    """核心回归:未授权域名走 Pro,**探活一次都不能发生**。

    1.1.2 的实测行为是:probe_liveness 照跑,报告里 live_assets 有一堆,
    同时 active_scope.authorized=false —— 结论与行为互相否认。
    """
    from app.main import _run_pro_discovery, settings

    base = _fake_base()
    _patch_offline_dns(monkeypatch, base)
    calls = _patch_probe_bomb(monkeypatch, "probe_liveness")

    monkeypatch.setattr(settings, "ADAPTER_ACTIVE_ENABLED", True, raising=False)
    monkeypatch.setattr(settings, "ADAPTER_ACTIVE_SCOPE", "allowlist", raising=False)
    monkeypatch.setattr(settings, "ADAPTER_ACTIVE_ALLOWLIST", "", raising=False)

    data, _degraded, _sources = asyncio.run(_run_pro_discovery("corp.io"))

    assert calls["n"] == 0
    assert data.live_assets == []
    assert data.total_live == 0
    assert data.probe_complete is False
    # 报告必须解释"为什么没有存活资产",否则用户会去查网络和工具安装。
    assert data.probe_note is not None
    assert "skipped" in data.probe_note.lower()
    assert "ADAPTER_ACTIVE_ALLOWLIST" in data.probe_note


def test_pro_phase_probes_when_authorized(monkeypatch):
    """反向用例:授权之后探活必须真的发生。

    只测"该拒的时候拒"会漏掉一类很糟的 bug:闸焊死,谁都不许跑。
    那种情况下所有安全测试都是绿的,而工具已经废了。
    """
    from app.main import _run_pro_discovery, settings
    from app.services import probe_service

    base = _fake_base()
    _patch_offline_dns(monkeypatch, base)

    called = {"n": 0}

    async def fake_probe(hosts, s):
        called["n"] += 1
        return [], True

    monkeypatch.setattr(probe_service, "probe_liveness", fake_probe)
    monkeypatch.setattr(settings, "ADAPTER_ACTIVE_ENABLED", True, raising=False)
    monkeypatch.setattr(settings, "ADAPTER_ACTIVE_SCOPE", "allowlist", raising=False)
    monkeypatch.setattr(settings, "ADAPTER_ACTIVE_ALLOWLIST", "corp.io", raising=False)

    asyncio.run(_run_pro_discovery("corp.io"))
    assert called["n"] == 1


def test_ultra_phase_sends_no_http_when_unauthorized(monkeypatch):
    from app.main import _run_ultra_discovery, settings

    base = _fake_base()
    _patch_offline_dns(monkeypatch, base)
    calls = _patch_probe_bomb(monkeypatch, "probe_liveness_with_bodies")

    monkeypatch.setattr(settings, "ADAPTER_ACTIVE_ENABLED", False, raising=False)

    data, _degraded, _sources = asyncio.run(_run_ultra_discovery("corp.io"))
    assert calls["n"] == 0
    assert data.total_live == 0
    assert "ADAPTER_ACTIVE_ENABLED" in (data.probe_note or "")


# ===========================================================================
# 4) 报告里的授权结论必须是本轮的,不能是缓存里几小时前那份
# ===========================================================================


def test_augment_active_recomputes_active_scope():
    """Basic 结果来自缓存时,`active_scope` 会跟着缓存一起变旧。

    这里模拟"报告里写着已授权,但这一轮的配置已经把它移出清单了"。如果沿用旧值,
    存证材料上就会出现"报告说允许打,实际一个包都没发"——最不该错的一处。
    """
    stale = ActiveScopeSummary(
        mode="allowlist",
        authorized=True,
        target="corp.io",
        allowlist=["corp.io"],
        checked_on="2026-01-01",
        note="",
    )
    report = EnrichmentReport(enabled=True, active_scope=stale)

    settings = _settings(ADAPTER_ACTIVE_ALLOWLIST="other.io")

    asyncio.run(
        pipeline.augment_active(
            "corp.io",
            ["a.corp.io"],
            [],
            [],
            report,
            False,
            [],
            settings,
            band="pro",
        )
    )

    assert report.active_scope is not None
    assert report.active_scope.authorized is False
    assert report.active_scope.checked_on != "2026-01-01"


def test_augment_active_recomputes_even_without_adapters():
    """没装任何外部工具时也要重算 —— 授权结论与"装没装工具"无关。"""
    stale = ActiveScopeSummary(
        mode="allowlist",
        authorized=False,
        target="corp.io",
        allowlist=[],
        checked_on="2026-01-01",
        note="",
    )
    report = EnrichmentReport(enabled=True, active_scope=stale)
    settings = _settings(ADAPTER_ACTIVE_ALLOWLIST="corp.io")

    asyncio.run(
        pipeline.augment_active(
            "corp.io", [], [], [], report, False, [], settings, band="pro"
        )
    )
    assert report.active_scope.authorized is True
