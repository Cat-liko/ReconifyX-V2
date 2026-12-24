"""主动扫描的授权范围(`app/services/adapters/scope.py`)与接在基类上的那道闸。

这一版里最该被测试覆盖的就是这里 —— 它决定"会不会有包打到别人家的服务器上"。
所以测试重心不是"功能是否丰富",而是:

  1. **该拒的时候一定拒**:未授权域、IP、空清单、写错策略值,任何一条都不许放行;
  2. **该放的时候真的放**:否则运维会以为工具坏了,然后想办法绕过它;
  3. **"没配"不等于"全放"**:清单为空时任何人都不许主动打。

零包的工具(naabu 的 `-passive` Shinodan 模式)不该被这道闸拦住 ——
它一个包都不打目标,拦它只会让用户困惑。

1.1.7 的出厂策略是 `consent`(逐次确认,不校验域名清单)。本模块多数用例验证的
是 **allowlist 策略**的实现细节(后缀匹配、有效期、网段、空清单),所以整个模块
固定在 `allowlist` 下跑 —— 否则那些断言会被 consent 的"一律放行"掩盖掉。
consent 自己的行为由 `TestConsentMode` 单独覆盖,两套语义都有测试,谁也不会
悄悄吞掉另一套。
"""

from datetime import date

import pytest
from adapter_helpers import install_fake_tool, make_settings

from app.core.config import Settings
from app.services.adapters import scope
from app.services.adapters.base import AdapterOptions, BaseAdapter, Capability, Route


@pytest.fixture(autouse=True)
def _pin_allowlist_mode(monkeypatch):
    """把本模块的默认策略固定成 allowlist(见模块 docstring 最后一段)。"""
    monkeypatch.setenv("ADAPTER_ACTIVE_SCOPE", "allowlist")


class _ActiveAdapter(BaseAdapter):
    """最小的主动适配器:只用来测闸门,`_parse` 返回空。"""

    name = "scope-active"
    capability = Capability.HTTP
    route = Route.ACTIVE
    binary = "scope-active"

    def _build_argv(self, target, options, binary, workdir):
        return [binary, target]

    def _parse(self, output, target, options):
        return []


# ===========================================================================
# 1) 清单解析:宁可丢一条看不懂的,也不能意外放行
# ===========================================================================


class TestParseAllowlist:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("example.com,test.org", ["example.com", "test.org"]),
            ("a.com; b.com,c.com", ["a.com", "b.com", "c.com"]),
            ("  Example.COM.  ", ["example.com"]),
            ("https://a.example.com:8443/path", ["a.example.com"]),
            ("*.wild.example.com", ["wild.example.com"]),
            ("example.com,example.com", ["example.com"]),  # 去重
            (["x.com", "Y.com"], ["x.com", "y.com"]),
        ],
    )
    def test_parses_and_normalizes(self, raw, expected):
        assert scope.parse_allowlist(raw) == expected

    @pytest.mark.parametrize(
        "raw",
        [
            "*",              # 有人会想写"全放行" —— 必须被吃掉
            "*.*",
            ".",
            "https://",
            "localhost",      # 单标签:不是我们要管的资产
            "not a host",
            "",
            None,
            "   ",
        ],
    )
    def test_drops_garbage(self, raw):
        assert scope.parse_allowlist(raw) == []

    def test_ip_entries_are_kept(self):
        assert scope.parse_allowlist("10.0.0.5, 192.0.2.1") == ["10.0.0.5", "192.0.2.1"]


class TestNormalizeTarget:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("Example.COM.", "example.com"),
            ("https://a.example.com/x", "a.example.com"),
            ("a.example.com:8443", "a.example.com"),
            ("", ""),
        ],
    )
    def test_normalizes(self, raw, expected):
        assert scope.normalize_target(raw) == expected


# ===========================================================================
# 2) 授权判定
# ===========================================================================


class TestAuthorization:
    def test_allowlist_default_has_test_targets(self):
        settings = Settings()
        assert scope.scope_mode(settings) == scope.SCOPE_ALLOWLIST
        allowed = scope.allowlist(settings)
        for host in scope.DEFAULT_TEST_TARGETS:
            assert host in allowed

    def test_config_default_is_consent(self, monkeypatch):
        """出厂默认策略是 consent(1.1.7):不校验域名清单,靠逐次确认。

        这条与上一条一起构成"两个默认值"的事实:配置里没写就是 consent,
        写了 allowlist 才是清单模式。
        """
        monkeypatch.delenv("ADAPTER_ACTIVE_SCOPE", raising=False)
        from app.core.config import Settings as FreshSettings

        assert scope.scope_mode(FreshSettings()) == scope.SCOPE_CONSENT

    @pytest.mark.parametrize(
        "target",
        ["example.com", "www.example.com", "scanme.nmap.org", "scanme.sh", "foo.test"],
    )
    def test_authorized_targets(self, target):
        assert scope.is_authorized(target, Settings()) is True

    @pytest.mark.parametrize(
        "target",
        [
            "badexample.com",          # 少写一个点 = 别人的域名
            "example.com.evil.net",    # 被我方后缀套娃
            "realcompany.com",         # 出厂配置里没有它
            "192.0.2.1",
            "",
        ],
    )
    def test_unauthorized_targets(self, target):
        assert scope.is_authorized(target, Settings()) is False

    def test_empty_allowlist_means_nobody(self):
        # `ADAPTER_ACTIVE_ALLOWLIST=` 必须被理解成"谁也不许",而不是"全放行"。
        settings = Settings()
        settings.ADAPTER_ACTIVE_ALLOWLIST = ""
        assert scope.is_authorized("example.com", settings) is False
        # 但 RFC 保留域仍然放行 —— 它们不属于任何人,扫它们无害。
        assert scope.is_authorized("anything.test", settings) is True

    def test_off_scope_refuses_everything(self):
        settings = Settings()
        settings.ADAPTER_ACTIVE_SCOPE = "off"
        assert scope.is_authorized("example.com", settings) is False
        assert scope.is_authorized("anything.test", settings) is False

    def test_any_scope_allows_everything(self):
        settings = Settings()
        settings.ADAPTER_ACTIVE_SCOPE = "any"
        assert scope.is_authorized("realcompany.com", settings) is True

    def test_unknown_scope_value_falls_back_to_allowlist(self):
        # 配置写错(如 allow-list)时退化成最安全的那一档,而不是"放行"
        settings = Settings()
        settings.ADAPTER_ACTIVE_SCOPE = "allow-list"
        assert scope.scope_mode(settings) == scope.SCOPE_ALLOWLIST
        assert scope.is_authorized("realcompany.com", settings) is False

    def test_ip_requires_exact_match(self):
        settings = Settings()
        settings.ADAPTER_ACTIVE_ALLOWLIST = "10.0.0.5"
        assert scope.is_authorized("10.0.0.5", settings) is True
        # 后缀匹配对 IP 毫无意义:`10.0.0.6` 不能因为共享前缀被放行
        assert scope.is_authorized("10.0.0.6", settings) is False

    def test_subdomain_of_authorized_domain_is_allowed(self):
        settings = Settings()
        settings.ADAPTER_ACTIVE_ALLOWLIST = "corp.example.net"
        assert scope.is_authorized("a.b.corp.example.net", settings) is True
        assert scope.is_authorized("corp.example.net.evil.com", settings) is False


class TestReason:
    def test_authorized_has_no_reason(self):
        assert scope.active_scope_reason(Settings(), "example.com") is None

    def test_unauthorized_reason_is_actionable(self):
        reason = scope.active_scope_reason(Settings(), "realcompany.com")
        assert "not in the active-scan scope" in reason
        # 必须告诉人怎么改,而且要说清被动结果不受影响(否则会被误读成"扫不了")
        assert "ADAPTER_ACTIVE_ALLOWLIST" in reason
        assert "passive results are unaffected" in reason

    def test_off_reason_mentions_policy(self):
        settings = Settings()
        settings.ADAPTER_ACTIVE_SCOPE = "off"
        assert "ADAPTER_ACTIVE_SCOPE=off" in scope.active_scope_reason(
            settings, "example.com"
        )

    def test_summary_shape(self):
        payload = scope.summary(Settings(), "realcompany.com")
        assert payload["mode"] == "allowlist"
        assert payload["authorized"] is False
        assert payload["target"] == "realcompany.com"
        assert isinstance(payload["allowlist"], list)
        assert payload["reason"]


# ===========================================================================
# 2b) consent 策略(1.1.7 的出厂默认):不校验清单,靠逐次确认
# ===========================================================================


class TestConsentMode:
    def _settings(self, **kw):
        return Settings(ADAPTER_ACTIVE_SCOPE="consent", **kw)

    @pytest.mark.parametrize(
        "target",
        ["realcompany.com", "badexample.com", "10.0.0.5", "corp.internal.example"],
    )
    def test_no_domain_restriction(self, target):
        """目标层面不再有"没授权"这回事 —— 这就是"去掉域名限制"。"""
        settings = self._settings(ADAPTER_ACTIVE_ALLOWLIST="")
        assert scope.scope_mode(settings) == scope.SCOPE_CONSENT
        assert scope.is_authorized(target, settings) is True
        assert scope.active_scope_reason(settings, target) is not None  # 但本次没确认

    def test_without_consent_nothing_is_allowed(self):
        """没进 consent_scope 的调用一律被拒 —— 直接调 adapter.run() 也绕不过去。"""
        settings = self._settings()
        allowed, reason = scope.active_verdict(settings, "corp.io")
        assert allowed is False
        # 2.1.0:结果说明与报告其余文本统一用英文,英文界面不再夹中文。
        assert "consent" in reason and "Active probing" in reason

    def test_inside_consent_scope_everything_is_allowed(self):
        settings = self._settings()
        with scope.consent_scope(True):
            assert scope.active_verdict(settings, "corp.io") == (True, "")
            assert scope.active_scope_reason(settings, "corp.io") is None

    def test_consent_does_not_leak_out_of_the_block(self):
        settings = self._settings()
        with scope.consent_scope(True):
            assert scope.consent_granted() is True
        assert scope.consent_granted() is False
        assert scope.active_verdict(settings, "corp.io")[0] is False

    def test_consent_false_closes_the_gate(self):
        """只选了被动探测时,阶段入口传进来的就是 False。"""
        settings = self._settings()
        with scope.consent_scope(False):
            assert scope.active_verdict(settings, "corp.io")[0] is False

    def test_operator_switch_still_wins(self):
        """ADAPTER_ACTIVE_ENABLED=false 是运营者偏好,consent 不能覆盖它。"""
        settings = self._settings(ADAPTER_ACTIVE_ENABLED=False)
        with scope.consent_scope(True):
            allowed, reason = scope.active_verdict(settings, "corp.io")
        assert allowed is False
        assert "ADAPTER_ACTIVE_ENABLED=false" in reason

    def test_summary_reports_consent_without_contradiction(self):
        payload = scope.summary(self._settings(), "corp.io")
        assert payload["mode"] == "consent"
        assert payload["authorized"] is True
        # authorized=true 与 reason="没确认"同时出现会让读者以为工具坏了,
        # 所以 consent 模式下 reason 必须为空。
        assert payload["reason"] is None

    def test_note_explains_where_consent_happens(self):
        note = scope.note(self._settings(), "corp.io")
        assert "consent" in note
        assert "Active probing" in note


# ===========================================================================
# 3) 闸门:真的会在 run() 里拦住
# ===========================================================================


class TestActiveGate:
    async def test_unauthorized_target_is_skipped_before_locating(self, monkeypatch):
        async def fake_resolve(*args, **kwargs):
            raise AssertionError("未授权的目标连工具定位都不该做")

        monkeypatch.setattr(locate_module(), "resolve", fake_resolve)
        settings = Settings()
        settings.ADAPTER_ACTIVE_ALLOWLIST = "only-this.example.net"
        result = await _ActiveAdapter(settings).run(
            "realcompany.com", AdapterOptions(domain="realcompany.com")
        )
        assert result.skipped is True
        assert result.degraded is False  # "没跑"不是"跑坏了"
        assert result.ok is False
        assert "not in the active-scan scope" in result.degraded_reason

    async def test_authorized_target_proceeds(self, monkeypatch):
        install_fake_tool(monkeypatch, "")
        result = await _ActiveAdapter(make_settings(ADAPTER_ACTIVE_ALLOWLIST="example.com")).run(
            "example.com", AdapterOptions(domain="example.com")
        )
        assert result.skipped is False
        assert result.degraded is False

    async def test_scope_any_skips_the_check(self, monkeypatch):
        install_fake_tool(monkeypatch, "")
        result = await _ActiveAdapter(make_settings(ADAPTER_ACTIVE_SCOPE="any")).run(
            "realcompany.com", AdapterOptions(domain="realcompany.com")
        )
        assert result.skipped is False

    async def test_engine_off_blocks_even_when_authorized(self, monkeypatch):
        async def fake_resolve(*args, **kwargs):
            raise AssertionError("策略为 off 时不该定位工具")

        monkeypatch.setattr(locate_module(), "resolve", fake_resolve)
        result = await _ActiveAdapter(
            make_settings(ADAPTER_ACTIVE_ENABLED=False)
        ).run("example.com", AdapterOptions(domain="example.com"))
        assert result.skipped is True
        assert "active route disabled" in result.degraded_reason


class TestZeroPacketToolsAreNotGated:
    """naabu 的 `-passive`(Shodan InternetDB)一个包都不打目标,不该被授权闸拦住。"""

    def test_naabu_passive_mode_flips_route(self):
        from app.services.adapters.naabu_adapter import NaabuAdapter

        settings = Settings()
        settings.NAABU_PASSIVE_ONLY = True
        assert NaabuAdapter(settings).route is Route.PASSIVE

        settings.NAABU_PASSIVE_ONLY = False
        assert NaabuAdapter(settings).route is Route.ACTIVE


# ===========================================================================
# 4) 报告:授权结论必须进报告
# ===========================================================================


class TestReport:
    def test_report_carries_scope_for_unauthorized_target(self):
        from app.services.adapters import pipeline

        report = pipeline._report(Settings(), "realcompany.com")
        assert report.active_scope is not None
        assert report.active_scope.mode == "allowlist"
        assert report.active_scope.authorized is False
        assert report.active_scope.target == "realcompany.com"
        assert report.active_scope.note  # 有一句人读提示

    def test_report_carries_scope_for_authorized_target(self):
        from app.services.adapters import pipeline

        report = pipeline._report(Settings(), "example.com")
        assert report.active_scope.authorized is True
        assert report.active_scope.note == ""


def locate_module():
    """延迟 import:`locate` 在 import 期会读配置,提前拿会污染其它用例的缓存。"""
    from app.services.adapters import locate

    return locate


def test_scope_summary_has_no_target_when_not_scanned():
    payload = scope.summary(Settings())
    assert "target" not in payload
    assert payload["defaults"] == list(scope.DEFAULT_TEST_TARGETS)


# ===========================================================================
# 5) 限时授权:临时加的授权不该永远有效
# ===========================================================================


def _settings_with(raw: str):
    settings = Settings()
    settings.ADAPTER_ACTIVE_ALLOWLIST = raw
    return settings


class TestExpiry:
    def test_expiry_suffix_is_stripped_from_the_target(self):
        assert scope.parse_allowlist("test.corp.com:2026-12-31") == ["test.corp.com"]

    def test_valid_through_the_expiry_day(self):
        settings = _settings_with("test.corp.com:2026-12-31")
        assert scope.is_authorized("test.corp.com", settings, today=date(2026, 12, 31)) is True

    def test_gone_the_day_after(self):
        settings = _settings_with("test.corp.com:2026-12-31")
        assert scope.is_authorized("test.corp.com", settings, today=date(2027, 1, 1)) is False

    def test_no_suffix_means_no_expiry(self):
        settings = _settings_with("test.corp.com")
        assert scope.is_authorized("test.corp.com", settings, today=date(2099, 1, 1)) is True

    def test_port_is_still_a_port_not_an_expiry(self):
        """`host:8443` 里的 8443 不能被读成"到期年份 8443"而变成永久有效。"""
        assert scope.parse_allowlist("test.corp.com:8443") == ["test.corp.com"]
        settings = _settings_with("test.corp.com:8443")
        assert scope.is_authorized("test.corp.com", settings, today=date(2026, 1, 1)) is True

    def test_impossible_date_is_rejected_not_treated_as_permanent(self):
        """写错日期时最危险的行为是"干脆当没有有效期" —— 必须是拒绝。"""
        settings = _settings_with("test.corp.com:2026-13-45")
        assert scope.is_authorized("test.corp.com", settings, today=date(2026, 1, 1)) is False
        assert "test.corp.com:2026-13-45" in scope.summary(settings)["rejected"]

    def test_expired_entry_is_reported_not_silently_dropped(self):
        settings = _settings_with("test.corp.com:2026-12-31")
        payload = scope.summary(settings, "test.corp.com", today=date(2027, 2, 1))
        assert payload["allowlist"] == []  # 已过期 = 不生效
        assert payload["expired"] == ["test.corp.com:2026-12-31"]

    def test_reason_explains_that_it_expired(self):
        """用户看到"清单里明明有这一条"却仍被拒时,必须能一眼看出是过期。"""
        settings = _settings_with("test.corp.com:2026-12-31")
        reason = scope.active_scope_reason(settings, "test.corp.com", today=date(2027, 2, 1))
        assert "expired" in reason
        assert "2026-12-31" in reason

    def test_report_carries_expiry_detail(self):
        from app.services.adapters import pipeline

        settings = _settings_with("scanme.sh:2099-06-30")
        report = pipeline._report(settings, "scanme.sh")
        assert "scanme.sh:2099-06-30" in report.active_scope.allowlist_detail
        assert report.active_scope.checked_on  # 判定依据的是哪一天


# ===========================================================================
# 6) 网段授权:不让"太麻烦"把用户逼到 scope=any
# ===========================================================================


class TestCidr:
    def test_address_inside_the_network_is_allowed(self):
        settings = _settings_with("10.0.0.0/24")
        assert scope.is_authorized("10.0.0.5", settings) is True

    def test_address_outside_is_refused(self):
        settings = _settings_with("10.0.0.0/24")
        assert scope.is_authorized("10.0.1.5", settings) is False

    def test_network_entry_never_authorizes_a_domain(self):
        settings = _settings_with("10.0.0.0/24")
        assert scope.is_authorized("example.com", settings) is False

    def test_host_bits_are_normalized(self):
        assert scope.parse_allowlist("10.0.0.5/24") == ["10.0.0.0/24"]

    def test_ipv6_network(self):
        settings = _settings_with("2001:db8::/32")
        assert scope.is_authorized("2001:db8::1", settings) is True
        assert scope.is_authorized("2001:dead::1", settings) is False

    def test_invalid_prefix_is_rejected_and_visible(self):
        settings = _settings_with("10.0.0.0/99")
        assert scope.is_authorized("10.0.0.5", settings) is False
        assert "10.0.0.0/99" in scope.summary(settings)["rejected"]

    def test_networks_are_listed_separately(self):
        settings = _settings_with("10.0.0.0/24,test.corp.com")
        payload = scope.summary(settings)
        assert payload["networks"] == ["10.0.0.0/24"]
        assert "test.corp.com" in payload["allowlist"]


class TestRejectedVisibility:
    """写错的条目必须看得见:静默丢弃 = "我以为授权了,其实一次都没跑"。"""

    def test_garbage_is_reported(self):
        settings = _settings_with("*,https://")
        assert scope.parse_allowlist(settings.ADAPTER_ACTIVE_ALLOWLIST) == []
        assert set(scope.summary(settings)["rejected"]) == {"*", "https://"}

    def test_clean_list_has_no_rejected_entries(self):
        assert scope.summary(_settings_with("test.corp.com"))["rejected"] == []
