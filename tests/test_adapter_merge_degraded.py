"""合并层与被动阶段的完整性信号(A3 / A5 与"新增上限被放大成 2×").

为什么这几条要单独一个文件
--------------------------
它们都属于"报告说了谎"这一类缺陷 —— 数据是对的,但计数器 / 布尔值不对:

  - A3(a) 假抢救:只回显既有名字的 dnsx 把 `degraded` 从 true 改成 false;
  - A3(b) 漏报:内置源被替换、适配器 0 结果、清单为空,报告却说"这个域没有子域";
  - A5     theHarvester 的 IP 进了 detail 却没有任何落点,`count` 仍然算数;
  - 上限   两次 `merge_subdomains` 让 `ADAPTER_MAX_NEW_SUBDOMAINS` 实际是 2 倍。

`degraded` 在本项目里只有一个含义:覆盖可能严重缺失。它一旦失真,用户就会开始
忽略它 —— 所以这些"差一位"的断言值得单独守住。
"""

import pytest
from adapter_helpers import fixture, make_settings, parse_only

from app.schemas.scan import SourceHealth
from app.services.adapters import dns_memory, merge, pipeline, registry
from app.services.adapters.base import (
    AdapterObservation,
    AdapterResult,
    BaseAdapter,
    Capability,
    Route,
)
from app.services.adapters.theharvester_adapter import TheHarvesterAdapter

TARGET = "example.com"

#: `main._run_discovery` 在内置源被替换时写进 sources 的那条记录。
_REPLACED_MARKER = SourceHealth(
    name="builtin-subdomains",
    ok=False,
    count=0,
    detail="replaced by adapter: subfinder",
)


# ---------------------------------------------------------------------------
# 测试替身(绕过模板方法,只测管线逻辑)
# ---------------------------------------------------------------------------


class _Fake(BaseAdapter):
    def __init__(
        self,
        settings,
        *,
        name="fake",
        capability=Capability.SUBDOMAIN,
        route=Route.PASSIVE,
        observations=(),
        ok=True,
        degraded=False,
        reason=None,
    ):
        super().__init__(settings)
        self.name = name
        self.capability = capability
        self.route = route
        self._observations = list(observations)
        self._ok = ok
        self._degraded = degraded
        self._reason = reason

    async def run(self, target, options):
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
    def fake_select(settings, *, band=None, capability=None, routes=None):
        out = list(adapters)
        if capability is not None:
            out = [a for a in out if a.capability is capability]
        if routes is not None:
            out = [a for a in out if a.route in set(routes)]
        return out

    monkeypatch.setattr(registry, "select", fake_select)


def _inventory(*observations, name="test", capability="subdomain") -> AdapterResult:
    return AdapterResult(
        source_name=name,
        capability=capability,
        route="passive",
        ok=True,
        results=list(observations),
    )


# ---------------------------------------------------------------------------
# A3(a):只有"真的带回新主机"才允许清掉 degraded
# ---------------------------------------------------------------------------


class TestDegradedIsNotRescuedByEchoes:
    async def test_dnsx_echoing_known_hosts_does_not_clear_degraded(self, monkeypatch):
        """dnsx 是 DNS 档适配器,只会回显喂进去的名字 —— 它接不住任何缺口。"""
        settings = make_settings()
        _patch_select(
            monkeypatch,
            _Fake(
                settings,
                name="dnsx",
                capability=Capability.DNS,
                route=Route.DNS,
                observations=[
                    AdapterObservation(host="a.example.com"),
                    AdapterObservation(host="b.example.com"),
                ],
            ),
        )

        report, subs, assets, sources, degraded = await pipeline.augment_passive(
            "example.com", ["a.example.com", "b.example.com"], [], True, [], settings
        )

        assert subs == ["a.example.com", "b.example.com"]
        assert degraded is True, "零新增却把 degraded 清成 False = 假抢救"
        # 不能多出一条 `ok=True` 的假贡献行:适配器对覆盖毫无贡献
        assert not any(getattr(source, "name", "") == "adapters" for source in sources)
        assert "supplied" not in (report.note or "")

    async def test_one_real_new_host_is_enough_to_rescue(self, monkeypatch):
        """对照组:真的带回一个新主机时,才允许清掉 degraded。"""
        settings = make_settings()
        _patch_select(
            monkeypatch,
            _Fake(
                settings,
                name="subfinder",
                observations=[
                    AdapterObservation(host="www.example.com"),   # 既有
                    AdapterObservation(host="fresh.example.com"),  # 新增
                ],
            ),
        )

        report, subs, assets, sources, degraded = await pipeline.augment_passive(
            "example.com", ["www.example.com"], [], True, [], settings
        )

        assert subs == ["fresh.example.com", "www.example.com"]
        assert degraded is False
        assert "subfinder supplied 1 new host(s)" in report.note
        assert any(getattr(source, "name", "") == "adapters" for source in sources)

    async def test_salvaged_timeout_records_count_as_data_but_not_as_rescue(self, monkeypatch):
        """超时抢救回来的记录要落进清单,但 ok=False 时不能当"覆盖已接住"。"""
        settings = make_settings()
        _patch_select(
            monkeypatch,
            _Fake(
                settings,
                name="slow",
                observations=[AdapterObservation(host="slow.example.com")],
                ok=False,
                degraded=True,
                reason="timed out after 2s",
            ),
        )

        report, subs, assets, sources, degraded = await pipeline.augment_passive(
            "example.com", [], [], True, [], settings
        )

        assert subs == ["slow.example.com"], "抢救回来的记录仍然要进清单"
        assert degraded is True, "没跑完的工具不能用来把 degraded 清成 False"


# ---------------------------------------------------------------------------
# A3(b):内置源被替换、适配器 0 结果、清单为空 → 必须置 degraded
# ---------------------------------------------------------------------------


class TestReplacedBuiltinNeedsEvidence:
    async def test_empty_adapter_output_after_replacement_is_degraded(self, monkeypatch):
        """docs/ADAPTERS.md §8 的承诺:绝不假装扫完了。"""
        settings = make_settings(ADAPTER_REPLACE_BUILTIN_SUBDOMAINS=True)
        _patch_select(
            monkeypatch, _Fake(settings, name="subfinder", observations=[], ok=True)
        )

        report, subs, assets, sources, degraded = await pipeline.augment_passive(
            "example.com", [], [], False, [_REPLACED_MARKER], settings
        )

        assert subs == []
        assert degraded is True, "空清单 + 内置源没跑 = 覆盖度未知,不能报 False"
        assert report.degraded is True
        # note 会被原样贴进报告摘要,所以只能有一种语言:enrichment.note 里其余
        # 每一条都是英文,这里也必须是英文。关键信息是"空清单 ≠ 没有子域"。
        assert "built-in subdomain sources were replaced" in report.note
        assert "does NOT mean" in report.note

    async def test_direct_call_without_source_health_still_flags_it(self, monkeypatch):
        """审计复现形态:直接调 augment_passive,没有源健康明细,但开关打开。"""
        settings = make_settings(ADAPTER_REPLACE_BUILTIN_SUBDOMAINS=True)
        _patch_select(
            monkeypatch, _Fake(settings, name="subfinder", observations=[], ok=True)
        )

        report, subs, assets, sources, degraded = await pipeline.augment_passive(
            "example.com", [], [], False, [], settings
        )

        assert subs == []
        assert degraded is True
        assert "built-in subdomain sources were replaced" in report.note

    async def test_zero_result_without_replacement_is_not_degraded(self, monkeypatch):
        """对照组:内置源真的跑过(有健康明细、没有替换标记),0 结果就是正常的。"""
        settings = make_settings(ADAPTER_REPLACE_BUILTIN_SUBDOMAINS=True)
        _patch_select(
            monkeypatch, _Fake(settings, name="subfinder", observations=[], ok=True)
        )
        ran = [SourceHealth(name="crt.sh", ok=True, count=0, detail="no records")]

        report, subs, assets, sources, degraded = await pipeline.augment_passive(
            "example.com", [], [], False, ran, settings
        )

        assert subs == []
        assert degraded is False
        assert report.degraded is False
        assert "替换" not in report.note

    async def test_no_subdomain_adapter_means_nothing_was_replaced(self, monkeypatch):
        """开关打开但只选了 DNS 档工具:内置源不可能被替换,不该误报。"""
        settings = make_settings(ADAPTER_REPLACE_BUILTIN_SUBDOMAINS=True)
        _patch_select(
            monkeypatch,
            _Fake(
                settings,
                name="dnsx",
                capability=Capability.DNS,
                route=Route.DNS,
                observations=[],
                ok=True,
            ),
        )

        report, subs, assets, sources, degraded = await pipeline.augment_passive(
            "example.com", [], [], False, [], settings
        )

        assert subs == []
        assert degraded is False
        assert "替换" not in report.note

    async def test_adapter_hosts_after_replacement_are_enough(self, monkeypatch):
        """对照组:替换之后适配器真的给了主机,就不该报 degraded。"""
        settings = make_settings(ADAPTER_REPLACE_BUILTIN_SUBDOMAINS=True)
        _patch_select(
            monkeypatch,
            _Fake(
                settings,
                name="subfinder",
                observations=[AdapterObservation(host="api.example.com")],
            ),
        )

        report, subs, assets, sources, degraded = await pipeline.augment_passive(
            "example.com", [], [], False, [_REPLACED_MARKER], settings
        )

        assert subs == ["api.example.com"]
        assert degraded is False
        assert report.degraded is False


# ---------------------------------------------------------------------------
# 顺手修:新增上限不能被两次 merge 放大成 2×
# ---------------------------------------------------------------------------


class TestSingleSubdomainCap:
    async def test_cap_is_not_doubled_by_memory_recall(self, monkeypatch, tmp_path):
        settings = make_settings(
            ADAPTER_DNS_MEMORY_ENABLED=True,
            ADAPTER_DATA_DIR=str(tmp_path),
            ADAPTER_MAX_NEW_SUBDOMAINS=3,
        )
        dns_memory.reset_store()
        store = dns_memory.get_store(settings)
        await store.init()
        await store.remember(
            "example.com", [f"mem{index:02d}.example.com" for index in range(10)]
        )
        _patch_select(
            monkeypatch,
            _Fake(
                settings,
                name="bulk",
                observations=[
                    AdapterObservation(host=f"new{index:02d}.example.com")
                    for index in range(10)
                ],
            ),
        )
        try:
            report, subs, assets, sources, degraded = await pipeline.augment_passive(
                "example.com", [], [], False, [], settings
            )
        finally:
            await store.close()
            dns_memory.reset_store()

        assert len(subs) == 3, f"上限被两次 merge 放大成了 2×cap: {subs}"
        assert report.truncated is True
        # 计数必须能对上实际落进清单的条数(含记忆召回)
        assert report.subdomains_added + report.dns_memory.recalled == 3


# ---------------------------------------------------------------------------
# A5:theHarvester 在 detail 里的 IP 必须变成资产
# ---------------------------------------------------------------------------


class TestTheHarvesterIps:
    def test_fixture_ips_reach_the_accumulator(self):
        """真实链路:fixture → 解析器 → 合并层。以前 IP 在这里被静默丢掉。"""
        rows = parse_only(
            TheHarvesterAdapter,
            make_settings(),
            fixture("theharvester", "harvest.json"),
        )
        accumulator = merge.EnrichmentAccumulator(TARGET, make_settings())
        accumulator.feed(_inventory(*rows, name="theharvester", capability="osint"))

        assert sorted(accumulator.extra_assets) == ["192.0.2.10", "192.0.2.11"]
        # IP 不该被当成子域;主域那条(邮箱/整包观测)仍然照旧
        assert "192.0.2.10" not in accumulator.subdomains

    def test_detail_ip_keys_are_all_covered(self):
        """不同适配器可能用通用键,合并层要一并覆盖;非 IP 值必须被丢掉。"""
        accumulator = merge.EnrichmentAccumulator(TARGET, make_settings())
        accumulator.feed(
            _inventory(
                AdapterObservation(
                    host=TARGET,
                    kind="ip",
                    detail={
                        "theharvester_ips": ["192.0.2.10"],
                        "ips": ["198.51.100.1"],
                        "ip": "203.0.113.9",
                        "addresses": ["2001:db8::1"],
                        "note": "this is not an ip",
                    },
                )
            )
        )

        assert sorted(accumulator.extra_assets) == [
            "192.0.2.10",
            "198.51.100.1",
            "2001:db8::1",
            "203.0.113.9",
        ]

    def test_garbage_detail_values_never_become_assets(self):
        accumulator = merge.EnrichmentAccumulator(TARGET, make_settings())
        accumulator.feed(
            _inventory(
                AdapterObservation(
                    host=TARGET,
                    kind="ip",
                    detail={"theharvester_ips": ["mail.example.com", "", "999.1.1.1"]},
                )
            )
        )

        assert accumulator.extra_assets == {}

    async def test_active_phase_lands_theharvester_ips_in_assets(self, monkeypatch):
        """报告里的 `assets_added` 必须有真实落点 —— 否则就是计数器说谎。"""
        settings = make_settings()
        _patch_select(
            monkeypatch,
            _Fake(
                settings,
                name="theharvester",
                capability=Capability.OSINT,
                route=Route.PASSIVE,
                observations=[
                    AdapterObservation(
                        host=TARGET,
                        kind="ip",
                        detail={"theharvester_ips": ["192.0.2.10", "192.0.2.11"]},
                    )
                ],
            ),
        )

        report, subs_out, assets_out, live_out, sources, degraded = (
            await pipeline.augment_active(
                "example.com", ["www.example.com"], [], [], None, False, [], settings
            )
        )

        assert [asset.ip for asset in assets_out] == ["192.0.2.10", "192.0.2.11"]
        assert report.assets_added == 2
        assert "new IP asset" in report.note


@pytest.mark.parametrize("kind", ["ip", "IP"])
def test_kind_matching_is_case_insensitive(kind):
    accumulator = merge.EnrichmentAccumulator(TARGET, make_settings())
    accumulator.feed(
        _inventory(
            AdapterObservation(host=TARGET, kind=kind, detail={"ips": ["192.0.2.10"]})
        )
    )
    assert "192.0.2.10" in accumulator.extra_assets
