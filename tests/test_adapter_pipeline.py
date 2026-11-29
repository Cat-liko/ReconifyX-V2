"""接缝测试：适配层与三条管线的接线。

这是"阶段 2 / 阶段 3 交付"的验收点。核心断言只有一条:

    **适配层关掉时,扫描结果与 1.0 完全一致。**

除此之外还验证:合并后的子域确实变多、degraded 被正确改写、DNS 记忆能召回、
技术指纹落在 live_assets 上、以及适配器崩溃绝不拖垮管线。
"""

import httpx
from adapter_helpers import make_settings

import app.main as main
from app.main import app
from app.schemas.scan import LiveAsset, ScanData
from app.services.adapters import dns_memory, pipeline, registry
from app.services.adapters.base import (
    AdapterObservation,
    AdapterResult,
    BaseAdapter,
    Capability,
    Route,
)

# ---------------------------------------------------------------------------
# 测试替身
# ---------------------------------------------------------------------------


class _Fake(BaseAdapter):
    """绕过模板方法,直接返回预设结果 —— 这里测的是管线逻辑,不是子进程。"""

    def __init__(self, settings, *, name="fake", capability=Capability.SUBDOMAIN,
                 route=Route.PASSIVE, observations=(), ok=True, degraded=False,
                 reason=None, raises=False):
        super().__init__(settings)
        self.name = name
        self.capability = capability
        self.route = route
        self._observations = list(observations)
        self._ok = ok
        self._degraded = degraded
        self._reason = reason
        self._raises = raises

    async def run(self, target, options):
        if self._raises:
            raise RuntimeError("adapter exploded")
        return AdapterResult(
            source_name=self.name,
            capability=self.capability.value,
            route=self.route.value,
            ok=self._ok,
            degraded=self._degraded,
            degraded_reason=self._reason,
            results=self._observations,
        )


def _patch_select(monkeypatch, *adapters):
    """让 pipeline._select 返回给定的替身(按能力/阶段过滤交给它自己写死)。"""

    def fake_select(settings, *, band=None, capability=None, routes=None):
        out = list(adapters)
        if capability is not None:
            out = [a for a in out if a.capability is capability]
        if routes is not None:
            out = [a for a in out if a.route in set(routes)]
        return out

    monkeypatch.setattr(registry, "select", fake_select)


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


async def _wait_completed(client, job_id, tries=40):
    for _ in range(tries):
        r = await client.get(f"/scan/{job_id}")
        body = r.json()
        if body.get("status") in ("completed", "failed"):
            return body
        await __import__("asyncio").sleep(0.05)
    raise AssertionError("job never finished")


# ---------------------------------------------------------------------------
# 1) 关闭时行为与 1.0 完全一致
# ---------------------------------------------------------------------------


class TestDisabledIsIdentity:
    async def test_augment_passive_returns_inputs_untouched(self):
        settings = make_settings(ADAPTERS_ENABLED=False)
        subdomains = ["b.example.com", "a.example.com"]
        assets = []
        sources = ["sentinel"]
        report, subs, asts, srcs, degraded = await pipeline.augment_passive(
            "example.com", subdomains, assets, True, sources, settings
        )
        assert report is None
        assert subs is subdomains            # 同一个对象,没有被拷贝/重建
        assert asts is assets
        assert srcs is sources
        assert degraded is True

    async def test_augment_active_and_takeover_are_noops(self):
        settings = make_settings(ADAPTERS_ENABLED=False)
        live = []
        subs = ["a.example.com"]
        assets = []
        report, subs_out, assets_out, live_out, sources, degraded = await pipeline.augment_active(
            "example.com", subs, assets, live, None, False, [], settings
        )
        assert report is None
        assert subs_out is subs and assets_out is assets and live_out is live
        assert sources == [] and degraded is False
        takeover_report, takeover_subs = await pipeline.augment_takeover(
            "example.com", subs, None, settings
        )
        assert takeover_report is None
        assert takeover_subs is subs

    async def test_basic_scan_has_no_enrichment(self, monkeypatch):
        """端到端:关掉适配层后,响应里的 enrichment 必须是 null。"""

        async def fake_discover(domain, settings, **kwargs):
            return [domain, f"www.{domain}"], [], False, [], []

        monkeypatch.setattr("app.services.basic.discover", fake_discover)
        monkeypatch.setattr(main.settings, "ADAPTERS_ENABLED", False)

        async with _client() as client:
            acc = await client.post("/scan", json={"domain": "plain.example.com", "plan": "Basic"})
            job = await _wait_completed(client, acc.json()["job_id"])

        assert job["status"] == "completed"
        data = job["result"]
        assert data["enrichment"] is None
        assert data["subdomains"] == ["plain.example.com", "www.plain.example.com"]
        assert data["total_found"] == 2


# ---------------------------------------------------------------------------
# 2) 被动阶段:合并 / degraded / 记忆
# ---------------------------------------------------------------------------


class TestAugmentPassive:
    async def test_merges_new_subdomains_and_builds_report(self, monkeypatch):
        settings = make_settings()
        _patch_select(
            monkeypatch,
            _Fake(
                settings,
                name="fake-passive",
                observations=[
                    AdapterObservation(host="extra.example.com"),
                    AdapterObservation(host="www.example.com"),      # 已存在 → 不算新增
                    AdapterObservation(host="evil-example.com"),     # 别人的域 → 丢弃
                ],
            ),
        )
        report, subs, assets, sources, degraded = await pipeline.augment_passive(
            "example.com", ["www.example.com"], [], False, [], settings
        )
        assert subs == ["extra.example.com", "www.example.com"]
        assert report is not None and report.enabled is True
        assert report.subdomains_added == 1
        assert [row.name for row in report.sources] == ["fake-passive"]
        assert report.sources[0].ok is True

    async def test_adapter_rescues_degraded(self, monkeypatch):
        """内置骨干源全挂,但适配器给出了子域 → 不该再报 degraded。"""
        settings = make_settings()
        _patch_select(
            monkeypatch,
            _Fake(settings, name="fake-passive", observations=[AdapterObservation(host="a.example.com")]),
        )
        report, subs, assets, sources, degraded = await pipeline.augment_passive(
            "example.com", [], [], True, [], settings
        )
        assert subs == ["a.example.com"]
        assert degraded is False
        assert any(getattr(s, "name", "") == "adapters" for s in sources)
        assert "supplied" in report.note

    async def test_degraded_stays_when_adapter_also_fails(self, monkeypatch):
        settings = make_settings()
        _patch_select(
            monkeypatch,
            _Fake(settings, name="fake-passive", observations=[], ok=False, degraded=True, reason="boom"),
        )
        report, subs, assets, sources, degraded = await pipeline.augment_passive(
            "example.com", [], [], True, [], settings
        )
        assert degraded is True                 # 没接住就必须继续报 degraded
        assert report.degraded is True

    async def test_adapter_crash_does_not_break_the_phase(self, monkeypatch):
        settings = make_settings()
        _patch_select(monkeypatch, _Fake(settings, name="crashy", raises=True))
        report, subs, assets, sources, degraded = await pipeline.augment_passive(
            "example.com", ["www.example.com"], [], False, [], settings
        )
        assert subs == ["www.example.com"]      # 原样返回
        assert report is not None
        assert report.degraded is True

    async def test_full_exception_returns_inputs(self, monkeypatch):
        settings = make_settings()

        def boom(*args, **kwargs):
            raise RuntimeError("registry exploded")

        monkeypatch.setattr(registry, "select", boom)
        subdomains = ["www.example.com"]
        report, subs, assets, sources, degraded = await pipeline.augment_passive(
            "example.com", subdomains, [], False, [], settings
        )
        assert report is None
        assert subs is subdomains

    async def test_cap_is_reported(self, monkeypatch):
        settings = make_settings(ADAPTER_MAX_NEW_SUBDOMAINS=3)
        observations = [AdapterObservation(host=f"h{i}.example.com") for i in range(10)]
        _patch_select(monkeypatch, _Fake(settings, observations=observations))
        report, subs, assets, sources, degraded = await pipeline.augment_passive(
            "example.com", [], [], False, [], settings
        )
        assert len(subs) == 3
        assert report.truncated is True
        assert "capped" in report.note


class TestDnsMemoryIntegration:
    async def test_recalls_previously_seen_hosts(self, monkeypatch, tmp_path):
        settings = make_settings(
            ADAPTER_DNS_MEMORY_ENABLED=True, ADAPTER_DATA_DIR=str(tmp_path)
        )
        dns_memory.reset_store()
        store = dns_memory.get_store(settings)
        await store.init()
        await store.remember("example.com", ["old.example.com", "www.example.com"])

        _patch_select(monkeypatch, _Fake(settings, name="idle", observations=[]))
        report, subs, assets, sources, degraded = await pipeline.augment_passive(
            "example.com", ["www.example.com"], [], False, [], settings
        )
        # old.example.com 在线源没给出,由记忆补回
        assert "old.example.com" in subs
        assert report.dns_memory is not None
        assert report.dns_memory.recalled == 1
        assert "recalled" in report.note
        await store.close()
        dns_memory.reset_store()

    async def test_records_new_hosts(self, monkeypatch, tmp_path):
        settings = make_settings(
            ADAPTER_DNS_MEMORY_ENABLED=True, ADAPTER_DATA_DIR=str(tmp_path)
        )
        dns_memory.reset_store()
        _patch_select(
            monkeypatch,
            _Fake(settings, name="idle", observations=[AdapterObservation(host="new.example.com")]),
        )
        report, subs, assets, sources, degraded = await pipeline.augment_passive(
            "example.com", [], [], False, [], settings
        )
        assert report.dns_memory is not None
        assert report.dns_memory.new_hosts == 1
        # 第二轮同样输入 → 不再算"首次出现"
        report2, *_ = await pipeline.augment_passive(
            "example.com", [], [], False, [], settings
        )
        assert report2.dns_memory.new_hosts == 0
        dns_memory.reset_store()


# ---------------------------------------------------------------------------
# 3) 主动阶段:技术指纹 / 端口 / 资产
# ---------------------------------------------------------------------------


class TestAugmentActive:
    async def test_attaches_tech_to_live_assets(self, monkeypatch):
        settings = make_settings()
        live = [
            LiveAsset(url="https://www.example.com", host="www.example.com", status_code=200),
            LiveAsset(url="https://other.example.com", host="other.example.com", status_code=200),
        ]
        _patch_select(
            monkeypatch,
            _Fake(
                settings,
                name="fake-http",
                capability=Capability.HTTP,
                route=Route.ACTIVE,
                observations=[
                    AdapterObservation(
                        host="www.example.com",
                        kind="endpoint",
                        products=["WordPress 6.4", "PHP"],
                        urls=["https://www.example.com"],
                        status_code=200,
                    )
                ],
            ),
        )
        report, subs_out, assets_out, live_out, sources, degraded = await pipeline.augment_active(
            "example.com", ["www.example.com"], [], live, None, False, [], settings
        )
        assert live_out[0].tech == ["PHP", "WordPress 6.4"]
        assert live_out[1].tech == []
        assert report.tech_hosts == 1
        assert "technology fingerprints" in report.note

    async def test_ports_land_in_extra_assets(self, monkeypatch):
        settings = make_settings()
        _patch_select(
            monkeypatch,
            _Fake(
                settings,
                name="fake-port",
                capability=Capability.PORT,
                route=Route.ACTIVE,
                observations=[
                    AdapterObservation(host="192.0.2.10", kind="ip", ip="192.0.2.10", ports=[443, 80])
                ],
            ),
        )
        report, subs_out, assets_out, live_out, sources, degraded = (
            await pipeline.augment_active("example.com", [], [], [], None, False, [], settings)
        )
        # 端口必须真的落进 assets —— 只记一个计数而丢掉端口,是"计数器说谎"
        assert len(assets_out) == 1
        assert assets_out[0].ip == "192.0.2.10"
        assert assets_out[0].ports == [80, 443]
        assert report.assets_added == 1
        assert "new IP asset" in report.note

    async def test_emails_and_urls_are_counted(self, monkeypatch):
        settings = make_settings()
        _patch_select(
            monkeypatch,
            _Fake(
                settings,
                name="fake-osint",
                capability=Capability.OSINT,
                route=Route.PASSIVE,
                observations=[
                    AdapterObservation(host="example.com", kind="email", emails=["a@example.com"]),
                    AdapterObservation(
                        host="www.example.com", kind="url", urls=["https://www.example.com/x"]
                    ),
                ],
            ),
        )
        report, subs_out, assets_out, live_out, sources, degraded = (
            await pipeline.augment_active(
                "example.com", ["www.example.com"], [], [], None, False, [], settings
            )
        )
        assert report.emails_found == 1
        assert report.urls_found == 1

    async def test_new_subdomains_from_active_phase_are_merged(self, monkeypatch):
        settings = make_settings()
        _patch_select(
            monkeypatch,
            _Fake(
                settings,
                name="fake-tls",
                capability=Capability.TLS,
                route=Route.DNS,
                observations=[AdapterObservation(host="from-san.example.com")],
            ),
        )
        report, subs_out, assets_out, live_out, sources, degraded = (
            await pipeline.augment_active(
                "example.com", ["www.example.com"], [], [], None, False, [], settings
            )
        )
        assert subs_out == ["from-san.example.com", "www.example.com"]
        assert report.subdomains_added == 1


# ---------------------------------------------------------------------------
# 4) 接管阶段
# ---------------------------------------------------------------------------


class TestAugmentTakeover:
    async def test_adds_sources_but_never_touches_risk_scoring(self, monkeypatch):
        settings = make_settings()
        _patch_select(
            monkeypatch,
            _Fake(
                settings,
                name="fake-takeover",
                capability=Capability.TAKEOVER,
                route=Route.ACTIVE,
                observations=[
                    AdapterObservation(
                        host="cdn.example.com",
                        detail={"takeover_template": "s3-takeover", "takeover_name": "S3"},
                    )
                ],
            ),
        )
        report, subs_out = await pipeline.augment_takeover(
            "example.com", ["cdn.example.com"], None, settings
        )
        assert report is not None
        assert [row.name for row in report.sources] == ["fake-takeover"]
        assert "manual review" in report.note
        # 关键:没有任何"可接管计数"字段被写进来 —— 结论只由自研双信号判定
        assert not hasattr(report, "vulnerable_count")


# ---------------------------------------------------------------------------
# 5) 内置源替换
# ---------------------------------------------------------------------------


class TestBuiltinReplacement:
    async def test_off_by_default(self):
        settings = make_settings(ADAPTER_REPLACE_BUILTIN_SUBDOMAINS=False)
        assert await pipeline.builtin_replacement(settings) is None

    async def test_requires_a_ready_adapter(self, monkeypatch):
        """配置里写了但**没装** → 不许跳过内置源,否则清单会空。"""
        from app.services.adapters import locate

        settings = make_settings(ADAPTER_REPLACE_BUILTIN_SUBDOMAINS=True)
        _patch_select(monkeypatch, _Fake(settings, name="subfinder", observations=[]))

        async def not_ready(adapters, settings, force=False):
            return [locate.ToolInfo(name=a.name, ok=False, reason="not installed") for a in adapters]

        monkeypatch.setattr(locate, "probe_many", not_ready)
        assert await pipeline.builtin_replacement(settings) is None

    async def test_returns_adapter_name_when_ready(self, monkeypatch):
        from app.services.adapters import locate

        settings = make_settings(ADAPTER_REPLACE_BUILTIN_SUBDOMAINS=True)
        _patch_select(monkeypatch, _Fake(settings, name="subfinder", observations=[]))

        async def ready(adapters, settings, force=False):
            return [locate.ToolInfo(name=a.name, ok=True, path="/bin/x", version="1.0") for a in adapters]

        monkeypatch.setattr(locate, "probe_many", ready)
        assert await pipeline.builtin_replacement(settings) == "subfinder"

    async def test_basic_discover_makes_no_requests_when_skipping(self):
        """跳过内置源 = 一次出站请求都不发。"""
        settings = make_settings(ADAPTER_REPLACE_BUILTIN_SUBDOMAINS=True)
        from app.services import basic

        subdomains, assets, degraded, sources, *_ = await basic.discover(
            "example.com", settings, skip_backbone_sources=True
        )
        assert subdomains == [] and assets == []
        assert degraded is False
        assert sources and "replaced" in sources[0].detail


# ---------------------------------------------------------------------------
# 6) 可观测性端点
# ---------------------------------------------------------------------------


class TestAdapterHealth:
    async def test_health_rows_cover_every_adapter(self, monkeypatch):
        from app.services.adapters import locate

        settings = make_settings()

        async def fake_probe(adapters, settings, force=False):
            return [
                locate.ToolInfo(name=a.name, ok=a.name == "subfinder", version="1.0", path="/bin/x")
                for a in adapters
            ]

        monkeypatch.setattr(locate, "probe_many", fake_probe)
        rows = await pipeline.adapter_health(settings)
        assert len(rows) == len(registry.registered_names())
        names = {row["name"] for row in rows}
        assert "subfinder" in names
        subfinder = next(row for row in rows if row["name"] == "subfinder")
        assert subfinder["available"] is True and subfinder["version"] == "1.0"
        gowitness = next(row for row in rows if row["name"] == "gowitness")
        assert gowitness["available"] is False          # 探测返回 False

    async def test_health_is_empty_when_disabled(self):
        assert await pipeline.adapter_health(make_settings(ADAPTERS_ENABLED=False)) == []

    async def test_api_endpoint_shape(self, monkeypatch):
        """`/api/adapters` 是"到底装没装好"的权威答案 —— 形状不能变。"""
        from app.services.adapters import locate

        # conftest 默认关掉适配层;这个端点要开。同时把版本探测打桩,
        # 否则它会真的去 exec 本机上的可执行文件(违反离线约束)。
        monkeypatch.setattr(main.settings, "ADAPTERS_ENABLED", True)

        async def fake_probe(adapters, settings, force=False):
            return [locate.ToolInfo(name=a.name, ok=False, reason="not installed") for a in adapters]

        monkeypatch.setattr(locate, "probe_many", fake_probe)

        async with _client() as client:
            response = await client.get("/api/adapters")
        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "ok"
        assert body["count"] >= 19
        assert "route" in body and "active_enabled" in body
        names = {row["name"] for row in body["adapters"]}
        assert {"subfinder", "httpx", "nuclei"}.issubset(names)


# ---------------------------------------------------------------------------
# 7) 端到端:Basic 真正变多了
# ---------------------------------------------------------------------------


class TestEndToEnd:
    async def test_basic_scan_includes_adapter_results(self, monkeypatch):
        settings = make_settings()
        monkeypatch.setattr(main, "settings", settings)

        async def fake_discover(domain, settings_arg, **kwargs):
            return [domain, f"www.{domain}"], [], False, [], []

        _patch_select(
            monkeypatch,
            _Fake(
                settings,
                name="fake-passive",
                observations=[
                    # 必须是**本扫描域**下的名字 —— 归属校验是合并层的硬规则
                    AdapterObservation(host="api.extra.example.com"),
                    AdapterObservation(host="admin.extra.example.com"),
                ],
            ),
        )
        monkeypatch.setattr("app.services.basic.discover", fake_discover)

        async with _client() as client:
            acc = await client.post("/scan", json={"domain": "extra.example.com", "plan": "Basic"})
            job = await _wait_completed(client, acc.json()["job_id"])

        assert job["status"] == "completed", job.get("error")
        data = job["result"]
        assert data["subdomains"] == [
            "admin.extra.example.com",
            "api.extra.example.com",
            "extra.example.com",
            "www.extra.example.com",
        ]
        assert data["total_found"] == 4
        assert data["enrichment"]["enabled"] is True
        assert data["enrichment"]["subdomains_added"] == 2
        assert data["enrichment"]["sources"][0]["name"] == "fake-passive"

    async def test_plan_outputs_remain_valid_models_with_enrichment(self, monkeypatch):
        """加了 enrichment 字段之后,三个计划的数据模型仍然各自通过校验。"""
        monkeypatch.setattr(main.settings, "ADAPTERS_ENABLED", False)
        data = ScanData(total_found=0, subdomains=[], total_assets=0, assets=[])
        payload = data.model_dump()
        payload["enrichment"] = None
        assert ScanData(**payload).enrichment is None

        from app.schemas.scan import EnrichmentReport

        report = EnrichmentReport(enabled=True, route="passive")
        data2 = ScanData(
            total_found=0, subdomains=[], total_assets=0, assets=[], enrichment=report
        )
        assert data2.model_dump()["enrichment"]["enabled"] is True

    def test_live_asset_tech_is_backward_compatible(self):
        """旧结果(没有 tech 字段)必须仍然能被解析 —— 缓存里有大量 1.0 时代的结果。"""
        asset = LiveAsset(url="https://a.example.com", host="a.example.com", status_code=200)
        assert asset.tech == []
        restored = LiveAsset(
            url="https://a.example.com", host="a.example.com", status_code=200, tech=["Nginx"]
        )
        assert restored.tech == ["Nginx"]
