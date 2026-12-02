"""Sherlock 适配器的契约测试(1.1.8)。

三条必须守住的:输入从哪来、结果怎么落、配错了会不会被说成"0 条"。
"""

import pytest

from app.services.adapters import locate, runner
from app.services.adapters.merge import EnrichmentAccumulator
from app.services.adapters.sherlock_adapter import SherlockAdapter
from tests.adapter_helpers import argv_of, fixture, install_fake_tool, make_settings, parse_only


def settings(**overrides):
    overrides.setdefault("SHERLOCK_SITES", "GitHub,Reddit,YouTube")
    overrides.setdefault("SHERLOCK_USERNAMES", "")
    return make_settings(**overrides)


# ---------------------------------------------------------------------------
# 输入:用户名从哪来
# ---------------------------------------------------------------------------


class TestUsernames:
    def test_default_derives_brand_label_from_domain(self):
        adapter = SherlockAdapter(settings())
        assert adapter._usernames("example.com") == ["example"]

    def test_prefixed_subdomain_still_yields_the_brand(self):
        # `www.example.com` 取 `[0]` 会得到 "www" —— 每个平台都有人叫 www,
        # 那是一个天生的假阳性制造机。
        adapter = SherlockAdapter(settings())
        assert adapter._usernames("www.example.com") == ["example"]

    def test_multi_label_public_suffix(self):
        adapter = SherlockAdapter(settings())
        assert adapter._usernames("www.example.co.uk") == ["example"]

    def test_config_wins_over_derivation(self):
        adapter = SherlockAdapter(settings(SHERLOCK_USERNAMES="acme, acmehq"))
        assert adapter._usernames("example.com") == ["acme", "acmehq"]

    def test_at_prefix_and_duplicates_are_cleaned(self):
        adapter = SherlockAdapter(settings(SHERLOCK_USERNAMES="@acme,acme"))
        assert adapter._usernames("example.com") == ["acme"]

    def test_domain_placeholder(self):
        adapter = SherlockAdapter(settings(SHERLOCK_USERNAMES="{domain}-hq"))
        assert adapter._usernames("example.com") == ["example.com-hq"]

    def test_cap_limits_how_many_are_checked(self):
        adapter = SherlockAdapter(
            settings(SHERLOCK_USERNAMES="a,b,c,d,e", SHERLOCK_MAX_USERNAMES=2)
        )
        assert adapter._usernames("example.com") == ["a", "b"]


# ---------------------------------------------------------------------------
# 命令行契约
# ---------------------------------------------------------------------------


class TestArgv:
    def test_core_flags(self):
        argv = argv_of(SherlockAdapter, settings(), "example.com")
        assert argv[0] == "/opt/tools/tool"
        assert "example" in argv
        assert "--no-color" in argv          # 不带它 URL 里会混 ANSI
        assert "--print-found" in argv
        assert "--folderoutput" in argv      # 不带它会把 txt 写到当前目录
        assert argv[argv.index("--timeout") + 1] == "8"

    def test_every_site_is_repeated(self):
        argv = argv_of(SherlockAdapter, settings(), "example.com")
        sites = [argv[i + 1] for i, item in enumerate(argv) if item == "--site"]
        assert sites == ["GitHub", "Reddit", "YouTube"]

    def test_folderoutput_points_at_workdir(self):
        argv = argv_of(SherlockAdapter, settings(), "example.com")
        assert argv[argv.index("--folderoutput") + 1] == "/tmp/workdir"

    def test_configured_usernames_go_on_the_command_line(self):
        argv = argv_of(
            SherlockAdapter, settings(SHERLOCK_USERNAMES="acme,acmehq"), "example.com"
        )
        assert "acme" in argv and "acmehq" in argv


# ---------------------------------------------------------------------------
# 解析
# ---------------------------------------------------------------------------


class TestParse:
    def test_found_lines_become_accounts(self):
        observations = parse_only(
            SherlockAdapter, settings(), fixture("sherlock", "found.txt")
        )
        assert len(observations) == 8
        first = observations[0]
        assert first.kind == "account"
        assert first.detail["platform"] == "GitHub"
        assert first.detail["username"] == "example"
        assert first.detail["url"] == "https://www.github.com/example"
        assert first.urls == ["https://www.github.com/example"]

    def test_each_username_block_keeps_its_own_name(self):
        observations = parse_only(
            SherlockAdapter, settings(), fixture("sherlock", "found.txt")
        )
        by_user = {}
        for obs in observations:
            by_user.setdefault(obs.detail["username"], set()).add(obs.detail["platform"])
        assert by_user["example"] == {
            "GitHub",
            "Reddit",
            "YouTube",
            "Pinterest",
            "Medium",
            "BitBucket",
            "About.me",
        }
        assert by_user["examplehq"] == {"GitHub"}

    def test_platform_names_with_spaces(self):
        output = "[*] Checking username acme on:\n\n[+] Steam Community (User): https://steamcommunity.com/id/acme\n"
        observations = parse_only(SherlockAdapter, settings(), output)
        assert observations[0].detail["platform"] == "Steam Community (User)"

    def test_not_found_and_banner_lines_are_ignored(self):
        output = (
            "[*] Checking username acme on:\n\n"
            "[-] Reddit: Not Found\n"
            "[*] Search completed with 0 results\n"
        )
        assert parse_only(SherlockAdapter, settings(), output) == []

    def test_dedupes_same_platform_twice(self):
        output = (
            "[*] Checking username acme on:\n\n"
            "[+] GitHub: https://github.com/acme\n"
            "[+] GitHub: https://github.com/acme\n"
        )
        assert len(parse_only(SherlockAdapter, settings(), output)) == 1


# ---------------------------------------------------------------------------
# 端到端(run 模板方法 + 收尾体检)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_run_reports_found_accounts(monkeypatch):
    install_fake_tool(monkeypatch, fixture("sherlock", "found.txt"), version="0.16.2")
    adapter = SherlockAdapter(settings())
    from app.services.adapters.base import AdapterOptions

    result = await adapter.run("example.com", AdapterOptions(domain="example.com"))
    assert result.ok is True
    assert len(result.results) == 8
    assert result.tool_version == "0.16.2"


@pytest.mark.asyncio
async def test_unknown_site_names_are_not_silently_zero(monkeypatch):
    """站名写错时 Sherlock 一个站点都不查,但退出码是 0 —— 必须说成 degraded。"""
    install_fake_tool(monkeypatch, "Error: Desired sites not found: 'BogusSite'.\n")
    adapter = SherlockAdapter(settings(SHERLOCK_SITES="BogusSite"))
    from app.services.adapters.base import AdapterOptions

    result = await adapter.run("example.com", AdapterOptions(domain="example.com"))
    assert result.degraded is True
    assert result.ok is False
    assert "SHERLOCK_SITES" in (result.degraded_reason or "")


@pytest.mark.asyncio
async def test_missing_binary_is_skipped_not_failed(monkeypatch):
    async def fake_resolve(name, **kwargs):
        return locate.ToolInfo(
            name=name, ok=False, reason="not installed (no `sherlock` on PATH)"
        )

    monkeypatch.setattr(locate, "resolve", fake_resolve)
    adapter = SherlockAdapter(settings())
    from app.services.adapters.base import AdapterOptions

    result = await adapter.run("example.com", AdapterOptions(domain="example.com"))
    assert result.skipped is True
    assert "sherlock" in " ".join(result.notes)


# ---------------------------------------------------------------------------
# 合并进报告
# ---------------------------------------------------------------------------


class TestMerge:
    def test_accounts_land_in_identity_report(self):
        accumulator = EnrichmentAccumulator("example.com", settings())
        adapter = SherlockAdapter(settings())
        from app.services.adapters.base import AdapterOptions

        observations = adapter._parse(
            fixture("sherlock", "found.txt"), "example.com", AdapterOptions(domain="example.com")
        )
        accumulator.accounts.update(
            {
                (obs.detail["username"].lower(), obs.detail["platform"].lower()): {
                    "platform": obs.detail["platform"],
                    "username": obs.detail["username"],
                    "url": obs.detail["url"],
                }
                for obs in observations
            }
        )
        accumulator.usernames = ["example", "examplehq"]
        identity = accumulator.build_identity(sites_checked=3)
        assert identity is not None
        assert identity.usernames == ["example", "examplehq"]
        assert identity.sites_checked == 3
        assert len(identity.accounts) == 8
        # 账号按 (用户名, 平台) 排序:报告要 diff 友好
        assert identity.accounts[0].platform == "About.me"

    def test_no_usernames_means_none_not_empty(self):
        """没查 ≠ 查了 0 条。前者必须是 None,否则报告会把"没装"说成"很干净"。"""
        accumulator = EnrichmentAccumulator("example.com", settings())
        assert accumulator.build_identity() is None

    def test_zero_hits_still_reports_what_was_checked(self):
        """查了 16 个平台、一个都没命中 —— 这是"干净",不是"没查"。

        判据不能只看命中列表:全空的命中列表恰恰是最常见的正常结果。
        """
        accumulator = EnrichmentAccumulator("example.com", settings())
        identity = accumulator.build_identity(16, ["example"])
        assert identity is not None
        assert identity.usernames == ["example"]
        assert identity.accounts == []
        assert identity.sites_checked == 16

    def test_pipeline_returns_usernames_only_when_the_tool_really_ran(self):
        from app.services.adapters.base import AdapterResult
        from app.services.adapters.pipeline import _sherlock_usernames

        adapter = SherlockAdapter(settings())
        ran = AdapterResult(
            source_name="sherlock", capability="osint", route="passive", ok=False, results=[]
        )
        assert _sherlock_usernames([adapter], [ran], "example.com") == ["example"]

        skipped = AdapterResult(
            source_name="sherlock",
            capability="osint",
            route="passive",
            ok=False,
            skipped=True,
            degraded_reason="not installed",
        )
        assert _sherlock_usernames([adapter], [skipped], "example.com") is None

        rejected = AdapterResult(
            source_name="sherlock",
            capability="osint",
            route="passive",
            ok=False,
            degraded=True,
            degraded_reason="bad sites",
        )
        assert _sherlock_usernames([adapter], [rejected], "example.com") is None

    def test_accounts_do_not_pollute_subdomains(self):
        accumulator = EnrichmentAccumulator("example.com", settings())
        from app.services.adapters.base import AdapterObservation, AdapterResult

        result = AdapterResult(
            source_name="sherlock",
            capability="osint",
            route="passive",
            ok=True,
            results=[
                AdapterObservation(
                    host="example",
                    kind="account",
                    detail={"platform": "GitHub", "username": "example"},
                )
            ],
        )
        accumulator.feed(result)
        assert accumulator.subdomains == set()
        assert len(accumulator.accounts) == 1


# ---------------------------------------------------------------------------
# 注册表契约
# ---------------------------------------------------------------------------


class TestRegistryContract:
    def test_route_is_passive_and_plans_are_pro_ultra(self):
        assert SherlockAdapter.route.value == "passive"
        assert SherlockAdapter.plans == ("pro", "ultra")
        assert SherlockAdapter.binary == "sherlock"

    def test_runner_is_the_only_external_boundary(self):
        """这条是给未来改代码的人看的:测试不联网,真实执行只经过 runner.execute。"""
        assert runner.execute.__module__.startswith("app.services.adapters")
