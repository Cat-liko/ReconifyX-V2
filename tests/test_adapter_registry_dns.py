"""A4:`ADAPTER_DNS_TOOLS` 必须真的过滤 DNS 档适配器。

为什么这条值得一组测试
----------------------
`refresh`/`scan` 想"零 DNS 静默"时,唯一的旋钮就是 `ADAPTER_DNS_TOOLS`
(docs/ADAPTERS.md §7、`.env.example`、`reconifyx/cli.py` 都这么写)。但它以前
**没有任何代码读取** —— 唯一生效的白名单是 registry 的 passive/active 两条,
而 DNS 档属于 passive 路线,于是:

    ADAPTER_ROUTE=passive
    ADAPTER_DNS_TOOLS=none      # 用户以为彻底静默了
    → select() 仍然选中 dnsx     # 其实每次都发 DNS 查询

"看起来生效了、其实没有"的安全控制比没有更糟:用户会以为自己已经静默,不再检查。
所以下面既断言"关的时候真的关",也断言"别误伤另外两条白名单"。
"""

import pytest
from adapter_helpers import make_settings

from app.services.adapters import registry
from app.services.adapters.base import Capability, Route


def _dns_names(settings) -> set:
    return {adapter.name for adapter in registry.select(settings) if adapter.route is Route.DNS}


def _all_names(settings) -> set:
    return {adapter.name for adapter in registry.select(settings)}


class TestDnsWhitelist:
    @pytest.mark.parametrize("raw", ["auto", "AUTO"])
    def test_auto_keeps_dns_enabled(self, raw):
        settings = make_settings(ADAPTER_ROUTE="passive")
        settings.ADAPTER_DNS_TOOLS = raw
        assert "dnsx" in _dns_names(settings)

    def test_default_settings_keep_dns_enabled(self):
        # 出厂值就是 auto:DNS 档默认随 passive 一起跑(成本低、收益高)
        assert "dnsx" in _dns_names(make_settings(ADAPTER_ROUTE="passive"))

    @pytest.mark.parametrize("raw", ["none", "NONE", "off", "-"])
    def test_none_disables_dns_tools(self, raw):
        settings = make_settings(ADAPTER_ROUTE="passive", ADAPTER_DNS_TOOLS=raw)
        assert _dns_names(settings) == set()
        assert "dnsx" not in _all_names(settings)

    def test_empty_string_disables_dns_tools(self):
        """文档承诺:`ADAPTER_DNS_TOOLS=`(空)= 彻底静默,不能当成 auto。"""
        settings = make_settings(ADAPTER_ROUTE="passive", ADAPTER_DNS_TOOLS="")
        assert _dns_names(settings) == set()
        assert "dnsx" not in _all_names(settings)

    def test_comma_list_keeps_only_named_tools(self):
        settings = make_settings(ADAPTER_ROUTE="passive", ADAPTER_DNS_TOOLS="dnsx")
        assert _dns_names(settings) == {"dnsx"}

        other = make_settings(ADAPTER_ROUTE="passive", ADAPTER_DNS_TOOLS="amass")
        assert _dns_names(other) == set()

    def test_disabling_dns_does_not_disable_other_passive_tools(self):
        settings = make_settings(ADAPTER_ROUTE="passive", ADAPTER_DNS_TOOLS="none")
        names = _all_names(settings)
        assert "subfinder" in names
        assert "amass" in names

    def test_dns_whitelist_and_passive_whitelist_are_and_ed(self):
        """两条白名单是"且"关系:passive 放行 dnsx,但 DNS 白名单说 none。"""
        settings = make_settings(
            ADAPTER_ROUTE="passive",
            ADAPTER_PASSIVE_TOOLS="dnsx",
            ADAPTER_DNS_TOOLS="none",
        )
        assert _dns_names(settings) == set()

    def test_other_whitelists_keep_their_old_empty_semantics(self):
        """刻意的不对称:`ADAPTER_PASSIVE_TOOLS=`(空)仍然是 auto,不能跟着变。"""
        settings = make_settings(ADAPTER_ROUTE="passive", ADAPTER_PASSIVE_TOOLS="")
        names = _all_names(settings)
        assert "subfinder" in names
        assert "dnsx" in names

    def test_selection_by_capability_also_respects_the_dns_whitelist(self):
        settings = make_settings(ADAPTER_ROUTE="passive", ADAPTER_DNS_TOOLS="none")
        chosen = registry.select(settings, capability=Capability.DNS)
        assert chosen == []

    def test_basic_band_excludes_dnsx_when_disabled(self):
        settings = make_settings(ADAPTER_ROUTE="passive", ADAPTER_DNS_TOOLS="none")
        assert "dnsx" not in {a.name for a in registry.select(settings, band="basic")}


class TestDnsAllowlistHelper:
    """`_dns_allowlist()` 的 None / 空 语义:未设置 ≠ 空串。"""

    @pytest.mark.parametrize(
        "settings_obj,expected",
        [
            ({}, None),
            ({"ADAPTER_DNS_TOOLS": None}, None),
            ({"ADAPTER_DNS_TOOLS": "auto"}, None),
            ({"ADAPTER_DNS_TOOLS": ""}, set()),
            ({"ADAPTER_DNS_TOOLS": "   "}, set()),
            ({"ADAPTER_DNS_TOOLS": "none"}, set()),
            ({"ADAPTER_DNS_TOOLS": "DNSX"}, {"dnsx"}),
        ],
    )
    def test_semantics(self, settings_obj, expected):
        from types import SimpleNamespace

        assert registry._dns_allowlist(SimpleNamespace(**settings_obj)) == expected


def test_dnsx_is_the_only_dns_route_adapter():
    """这条断言是上面所有用例的前提:DNS 档目前只有 dnsx。

    以后新增 DNS 档适配器时它会让这里的测试失败 —— 那是好事:新工具同样要受
    `ADAPTER_DNS_TOOLS` 约束,而"零 DNS 静默"的承诺必须继续成立。
    """
    settings = make_settings(ADAPTER_ROUTE="both")
    assert _dns_names(settings) == {"dnsx"}
