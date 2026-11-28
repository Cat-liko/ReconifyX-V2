"""适配层内核测试：解析工具、子进程执行器、工具定位、注册表、合并层、DNS 记忆。

这些测试不碰任何适配器，测的是"所有人共用的那部分"——也就是最容易在某个工具上
被踩一遍、又最该只踩一遍的东西。
"""

import asyncio
import os
import sys

import pytest
from adapter_helpers import fixture, make_settings

from app.schemas.scan import AssetRecord
from app.services.adapters import locate, merge, parsers, registry, runner
from app.services.adapters.base import (
    AdapterObservation,
    AdapterOptions,
    AdapterResult,
    AdapterSkip,
    BaseAdapter,
    Capability,
    Route,
)

# ===========================================================================
# 1) 共享解析工具
# ===========================================================================


class TestCleanHost:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("API.Example.COM.", "api.example.com"),
            ("https://api.example.com/path?x=1", "api.example.com"),
            ("api.example.com:8443", "api.example.com"),
            ("*.wild.example.com", "wild.example.com"),
            (".dot.example.com", "dot.example.com"),
            ("user:pass@api.example.com", "api.example.com"),
            ("  www.example.com  ", "www.example.com"),
            ("[2001:db8::1]:443", "2001:db8::1"),
            ("api.example.com.", "api.example.com"),
        ],
    )
    def test_normalizes(self, raw, expected):
        assert parsers.clean_host(raw) == expected

    @pytest.mark.parametrize("raw", ["", None, "   ", "localhost", "not a host", "-bad.example.com"])
    def test_rejects(self, raw):
        assert parsers.clean_host(raw) == ""

    def test_single_label_without_dot_is_rejected(self):
        # 单标签不是我们要的资产,但 IP 是
        assert parsers.clean_host("localhost") == ""
        assert parsers.clean_host("192.0.2.1") == "192.0.2.1"


class TestToIntAndLists:
    def test_to_int_handles_strings_and_ports(self):
        assert parsers.to_int("443") == 443
        assert parsers.to_int("443/tcp") == 443
        assert parsers.to_int(8443) == 8443
        assert parsers.to_int(" 80 ") == 80
        assert parsers.to_int(None) is None
        assert parsers.to_int("nope", default=0) == 0
        assert parsers.to_int(True) is None  # bool 不是端口

    def test_to_str_list_handles_scalar_list_and_dict(self):
        assert parsers.to_str_list("a") == ["a"]
        assert parsers.to_str_list(["a", "b"]) == ["a", "b"]
        assert parsers.to_str_list({"a": 1, "b": 2}) == ["a", "b"]
        assert parsers.to_str_list(None) == []
        # 去重 + 去空白 + 单条截断
        assert parsers.to_str_list(["WordPress", "wordpress", "  PHP  "]) == [
            "WordPress",
            "PHP",
        ]


class TestJsonTolerance:
    def test_reads_json_lines(self):
        text = '{"a":1}\n[INF] noise line\n{"b":2}\n{"broken":'
        assert list(parsers.iter_json_objects(text)) == [{"a": 1}, {"b": 2}]

    def test_reads_a_json_array(self):
        text = '[{"a":1},{"b":2}]'
        assert list(parsers.iter_json_objects(text)) == [{"a": 1}, {"b": 2}]

    def test_reads_single_object(self):
        assert list(parsers.iter_json_objects('{"a":1}')) == [{"a": 1}]

    def test_spiderfoot_comma_on_own_line(self):
        # SpiderFoot 的 JSON:元素之间的逗号单独一行。整体仍是合法 JSON。
        events = list(parsers.iter_json_objects(fixture("spiderfoot", "events.json")))
        assert len(events) == 5
        assert events[0]["type"] == "Domain Name"

    def test_truncated_array_salvages_complete_entries(self):
        # whatweb 被超时杀掉时的真实形态:数组没有结尾,最后一条只写了一半
        text = fixture("whatweb", "truncated.json")
        rows = list(parsers.iter_json_objects(text))
        assert len(rows) == 2  # 第三条被丢弃,前两条保住
        assert rows[0]["target"] == "http://a.example.com"

    def test_garbage_returns_nothing(self):
        assert list(parsers.iter_json_objects("not json at all\n")) == []


class TestNmapXml:
    def test_parses_hosts_ports_and_versions(self):
        hosts = parsers.parse_nmap_xml(fixture("nmap", "basic.xml"))
        assert len(hosts) == 2
        api = hosts[0]
        assert api["addr"] == "192.0.2.10"
        assert api["hostnames"] == ["api.example.com"]
        open_ports = [p for p in api["ports"] if p["state"] == "open"]
        assert [p["port"] for p in open_ports] == [443]
        assert open_ports[0]["product"] == "nginx"
        assert open_ports[0]["version"] == "1.24.0"
        assert open_ports[0]["cpe"] == ["cpe:/a:igor:nginx:1.24.0"]

    def test_salvages_truncated_xml(self):
        # 超时被杀 → 没有 </nmaprun>;必须还能救出完整的 host
        hosts = parsers.parse_nmap_xml(fixture("nmap", "truncated.xml"))
        assert len(hosts) == 2

    def test_garbage_returns_empty(self):
        assert parsers.parse_nmap_xml("") == []
        assert parsers.parse_nmap_xml("not xml") == []


# ===========================================================================
# 2) 子进程执行器(真的起进程,但只起 Python 自己)
# ===========================================================================


def _py(code: str):
    return [sys.executable, "-c", code]


class TestRunner:
    async def test_captures_stdout_and_exit_code(self):
        result = await runner.execute(_py("print('hello')"), timeout=20, max_bytes=65536)
        assert result.stdout.strip() == "hello"
        assert result.returncode == 0
        assert not result.timed_out

    async def test_timeout_kills_and_flags(self):
        result = await runner.execute(
            _py("import time; time.sleep(30)"), timeout=0.4, max_bytes=65536
        )
        assert result.timed_out is True
        # 让被 kill 的 transport 在同一个事件循环里收尾,否则它会在**下一个**测试的
        # 循环已经关闭后才被 GC,抛出 "Event loop is closed" 的无关警告。
        await asyncio.sleep(0.05)

    async def test_output_cap_truncates_without_buffering_everything(self):
        result = await runner.execute(
            _py("print('x' * 500000)"), timeout=20, max_bytes=4096
        )
        assert result.truncated is True
        assert len(result.stdout) <= 4096

    async def test_missing_binary_is_an_error_not_an_exception(self):
        result = await runner.execute(
            ["reconifyx-does-not-exist-xyz"], timeout=5, max_bytes=1024
        )
        assert result.error and "not found" in result.error

    async def test_empty_argv(self):
        result = await runner.execute([], timeout=5, max_bytes=1024)
        assert result.error == "empty command line"

    async def test_env_is_whitelisted(self, monkeypatch):
        """父进程的无关环境变量绝不能漏给第三方工具。"""
        monkeypatch.setenv("RECONIFYX_SECRET_CANARY", "leaked")
        result = await runner.execute(
            _py("import os;print(os.environ.get('RECONIFYX_SECRET_CANARY','MISSING'))"),
            timeout=20,
            max_bytes=65536,
        )
        assert result.stdout.strip() == "MISSING"

    async def test_api_keys_are_passed_through(self, monkeypatch):
        """API key 必须能进子进程,否则用户配了 key 也没用。"""
        monkeypatch.setenv("SHODAN_API_KEY", "shodan-test-key")
        result = await runner.execute(
            _py("import os;print(os.environ.get('SHODAN_API_KEY','MISSING'))"),
            timeout=20,
            max_bytes=65536,
        )
        assert result.stdout.strip() == "shodan-test-key"

    async def test_ansi_and_bad_bytes_do_not_crash(self):
        result = await runner.execute(
            _py("import sys;sys.stdout.buffer.write(b'caf\\xe9\\n')"),
            timeout=20,
            max_bytes=65536,
        )
        assert "caf" in result.stdout  # 坏字节被替换,不抛异常


class TestWorkdir:
    def test_make_and_drop(self):
        path = runner.make_workdir()
        assert os.path.isdir(path)
        (open(os.path.join(path, "x.txt"), "w")).close()
        runner.drop_workdir(path)
        assert not os.path.exists(path)

    def test_drop_tolerates_missing(self):
        runner.drop_workdir("")  # 不该抛


# ===========================================================================
# 3) 工具定位与身份校验
# ===========================================================================


class TestLocate:
    def setup_method(self):
        locate.clear_cache()

    async def test_missing_binary_reports_install_reason(self, monkeypatch):
        monkeypatch.setattr(runner, "which", lambda *a, **k: None)
        info = await locate.resolve("subfinder", settings=make_settings())
        assert info.ok is False
        assert "not installed" in info.reason

    async def test_python_httpx_is_rejected(self, monkeypatch):
        """本层最重要的一条测试:同名不同程序必须判 skipped,而不是"工具坏了"。"""
        monkeypatch.setattr(runner, "which", lambda *a, **k: "C:/python/Scripts/httpx.exe")

        async def fake_execute(argv, **kwargs):
            return runner.CommandResult(
                argv=argv, returncode=1, stdout="", stderr=fixture("httpx", "python_httpx.txt")
            )

        monkeypatch.setattr(runner, "execute", fake_execute)
        info = await locate.resolve("httpx", settings=make_settings(), binary="httpx")
        assert info.ok is False
        assert "could not read a version" in info.reason
        assert "different program with the same name" in info.reason

    async def test_version_and_fingerprint_pass(self, monkeypatch):
        monkeypatch.setattr(runner, "which", lambda *a, **k: "/opt/pd/httpx")

        async def fake_execute(argv, **kwargs):
            return runner.CommandResult(argv=argv, returncode=0, stdout="httpx v1.6.0\n")

        monkeypatch.setattr(runner, "execute", fake_execute)
        info = await locate.resolve(
            "httpx",
            settings=make_settings(),
            binary="httpx",
            fingerprint=r"(?i)httpx\s*v?\d",
        )
        assert info.ok is True
        assert info.version == "1.6.0"

    async def test_fingerprint_mismatch_is_rejected(self, monkeypatch):
        monkeypatch.setattr(runner, "which", lambda *a, **k: "/opt/other")

        async def fake_execute(argv, **kwargs):
            return runner.CommandResult(argv=argv, returncode=0, stdout="unrelated v9.9.9")

        monkeypatch.setattr(runner, "execute", fake_execute)
        info = await locate.resolve(
            "httpx", settings=make_settings(), binary="httpx", fingerprint="(?i)projectdiscovery"
        )
        assert info.ok is False
        assert "fingerprint" in info.reason

    async def test_tries_multiple_version_flags(self, monkeypatch):
        """nmap 只认 --version、findomain 的 -v 是 verbose —— 必须逐个试。"""
        monkeypatch.setattr(runner, "which", lambda *a, **k: "/usr/bin/nmap")
        seen = []

        async def fake_execute(argv, **kwargs):
            seen.append(tuple(argv[1:]))
            if argv[1] == "--version":
                return runner.CommandResult(argv=argv, returncode=0, stdout="Nmap version 7.94")
            return runner.CommandResult(argv=argv, returncode=1, stdout="", stderr="unknown option")

        monkeypatch.setattr(runner, "execute", fake_execute)
        info = await locate.resolve(
            "nmap", settings=make_settings(), binary="nmap", version_argv=(("-version",), ("--version",))
        )
        assert info.ok is True
        assert info.version == "7.94"
        assert seen == [("-version",), ("--version",)]

    async def test_requires_version_false_accepts_presence_only(self, monkeypatch):
        """assetfinder 根本没有 -version;硬要求版本号会把它永远判成不可用。"""
        monkeypatch.setattr(runner, "which", lambda *a, **k: "/usr/local/bin/assetfinder")
        info = await locate.resolve(
            "assetfinder",
            settings=make_settings(),
            binary="assetfinder",
            requires_version=False,
        )
        assert info.ok is True
        assert info.version is None
        assert "presence only" in info.reason

    async def test_result_is_cached(self, monkeypatch):
        calls = {"n": 0}
        monkeypatch.setattr(runner, "which", lambda *a, **k: "/opt/x")
        # 缓存命中前会确认二进制仍在磁盘上(用户可能刚把它删了),
        # 测试里用一个假路径,所以把这项检查也打桩。
        monkeypatch.setattr(locate, "_still_there", lambda p: True)

        async def fake_execute(argv, **kwargs):
            calls["n"] += 1
            return runner.CommandResult(argv=argv, returncode=0, stdout="tool v1.0.0")

        monkeypatch.setattr(runner, "execute", fake_execute)
        first = await locate.resolve("x", settings=make_settings())
        second = await locate.resolve("x", settings=make_settings())
        assert first.ok and second.ok
        assert calls["n"] == 1          # 只探测一次
        assert second.from_cache is True

    async def test_bin_override_wins(self, monkeypatch):
        monkeypatch.setattr(runner, "which", lambda *a, **k: None)

        async def fake_execute(argv, **kwargs):
            return runner.CommandResult(argv=argv, returncode=0, stdout="subfinder v2.6.6")

        monkeypatch.setattr(runner, "execute", fake_execute)
        settings = make_settings(SUBFINDER_BIN="/opt/custom/subfinder")
        monkeypatch.setattr(locate, "_still_there", lambda p: True)
        info = await locate.resolve("subfinder", settings=settings)
        assert info.ok is True
        assert info.path == "/opt/custom/subfinder"


# ===========================================================================
# 4) 注册表与选择
# ===========================================================================


class TestRegistry:
    def test_all_adapters_registered(self):
        names = registry.registered_names()
        expected = {
            "subfinder",
            "amass",
            "assetfinder",
            "findomain",
            "dnsx",
            "tlsx",
            "httpx",
            "naabu",
            "nmap",
            "whatweb",
            "wafw00f",
            "katana",
            "nuclei",
            "subjack",
            "gau",
            "theharvester",
            "spiderfoot",
            "gowitness",
            "sn1per",
        }
        assert expected.issubset(set(names))

    def test_none_route_disables_everything(self):
        settings = make_settings(ADAPTER_ROUTE="none")
        assert registry.select(settings) == []

    def test_disabled_switches_everything_off(self):
        settings = make_settings(ADAPTERS_ENABLED=False)
        assert registry.select(settings) == []

    def test_passive_route_excludes_active_tools(self):
        settings = make_settings(ADAPTER_ROUTE="passive")
        chosen = registry.select(settings)
        assert chosen, "passive route should still select passive tools"
        assert all(a.route.is_passive_band for a in chosen)
        names = {a.name for a in chosen}
        assert "subfinder" in names
        assert "httpx" not in names
        assert "nuclei" not in names

    def test_band_filter(self):
        settings = make_settings()
        basic = {a.name for a in registry.select(settings, band="basic")}
        ultra = {a.name for a in registry.select(settings, band="ultra")}
        assert "subfinder" in basic
        assert "nuclei" not in basic     # 接管检测只在 Ultra
        assert "nuclei" in ultra

    def test_whitelist_limits_selection(self):
        settings = make_settings(ADAPTER_PASSIVE_TOOLS="subfinder", ADAPTER_ACTIVE_TOOLS="none")
        names = {a.name for a in registry.select(settings)}
        assert "subfinder" in names
        assert "amass" not in names
        assert "httpx" not in names

    def test_blacklist_wins_over_whitelist(self):
        settings = make_settings(
            ADAPTER_PASSIVE_TOOLS="subfinder,amass", ADAPTER_DISABLED_TOOLS="amass"
        )
        names = {a.name for a in registry.select(settings)}
        assert "subfinder" in names
        assert "amass" not in names

    def test_sorted_by_priority_then_name(self):
        settings = make_settings()
        chosen = registry.select(settings)
        keys = [(-a.priority, a.name) for a in chosen]
        assert keys == sorted(keys)

    def test_parse_tool_list_semantics(self):
        assert registry.parse_tool_list("auto") is None
        assert registry.parse_tool_list("") is None
        assert registry.parse_tool_list(None) is None
        assert registry.parse_tool_list("subfinder,amass") == {"subfinder", "amass"}
        assert registry.parse_tool_list("none") == set()
        assert registry.parse_tool_list("off") == set()

    def test_capability_filter(self):
        settings = make_settings()
        takeover = registry.select(settings, capability=Capability.TAKEOVER)
        assert {a.name for a in takeover} == {"nuclei", "subjack"}


# ===========================================================================
# 5) 合并层
# ===========================================================================


class TestMergeRules:
    def test_ownership_check_is_label_anchored(self):
        """`evil-example.com` 不能因为 endswith 被判成 example.com 的子域。"""
        assert merge.is_within("example.com", "example.com")
        assert merge.is_within("api.example.com", "example.com")
        assert not merge.is_within("evil-example.com", "example.com")
        assert not merge.is_within("example.com.evil.net", "example.com")

    def test_depth_limit_filters_concatenation_garbage(self):
        assert merge.is_acceptable_host("a.b.example.com", "example.com", 6)
        assert not merge.is_acceptable_host(
            "a.b.c.d.e.f.g.example.com", "example.com", 6
        )
        # 非法字符(下划线)不是合法 FQDN
        assert not merge.is_acceptable_host("bad_host.example.com", "example.com", 6)
        # IP 不走子域这条路
        assert not merge.is_acceptable_host("192.0.2.10", "example.com", 6)

    def test_merge_subdomains_sorted_and_deduped(self):
        merged, added, truncated = merge.merge_subdomains(
            ["www.example.com"], {"api.example.com", "www.example.com"}
        )
        assert merged == ["api.example.com", "www.example.com"]
        assert added == 1
        assert truncated is False

    def test_merge_subdomains_cap_is_deterministic(self):
        extra = {f"h{i}.example.com" for i in range(50)}
        merged, added, truncated = merge.merge_subdomains([], extra, cap=10)
        assert added == 10 and truncated is True
        assert len(merged) == 10
        # 确定性:同样的输入再跑一次结果一致(否则 diff 会变成噪声)
        merged2, _, _ = merge.merge_subdomains([], extra, cap=10)
        assert merged == merged2

    def test_merge_assets_unions_fields(self):
        base = [AssetRecord(ip="192.0.2.1", hostnames=["a.example.com"], ports=[80])]
        extra = [
            AssetRecord(
                ip="192.0.2.1",
                hostnames=["b.example.com"],
                ports=[443],
                products=["nginx"],
                org="Example Org",
            ),
            AssetRecord(ip="192.0.2.2", hostnames=["c.example.com"]),
        ]
        merged, added = merge.merge_assets(base, extra)
        assert added == 1
        first = merged[0]
        assert first.ip == "192.0.2.1"
        assert first.hostnames == ["a.example.com", "b.example.com"]
        assert first.ports == [80, 443]
        assert first.products == ["nginx"]
        assert first.org == "Example Org"


class TestAccumulator:
    def _result(self, *observations, name="test") -> AdapterResult:
        return AdapterResult(
            source_name=name,
            capability="subdomain",
            route="passive",
            ok=True,
            results=list(observations),
        )

    def test_feeds_observations_into_structures(self):
        settings = make_settings()
        accumulator = merge.EnrichmentAccumulator("example.com", settings)
        accumulator.feed(
            self._result(
                AdapterObservation(
                    host="api.example.com",
                    kind="endpoint",
                    ip="192.0.2.10",
                    ports=[443],
                    products=["nginx"],
                    urls=["https://api.example.com"],
                    status_code=200,
                    title="API",
                ),
                AdapterObservation(host="evil-example.com"),
                AdapterObservation(host="a.b.c.d.e.f.g.example.com"),
            )
        )
        assert accumulator.subdomains == {"api.example.com"}
        assert accumulator.dropped == 2
        assert accumulator.tech_by_host() == {"api.example.com": ["nginx"]}
        assert "192.0.2.10" in accumulator.extra_assets
        assert accumulator.extra_assets["192.0.2.10"].ports == [443]
        assert accumulator.endpoints["api.example.com"]["status_code"] == 200

    def test_email_and_takeover_hints(self):
        settings = make_settings()
        accumulator = merge.EnrichmentAccumulator("example.com", settings)
        accumulator.feed(
            self._result(
                AdapterObservation(
                    host="example.com", kind="email", emails=["Admin@Example.com"]
                ),
                AdapterObservation(
                    host="cdn.example.com",
                    detail={"takeover_vulnerable": True, "takeover_service": "s3"},
                ),
                AdapterObservation(
                    host="az.example.com",
                    detail={"takeover_template": "azure-takeover", "takeover_name": "Azure"},
                ),
            )
        )
        assert accumulator.emails == {"admin@example.com"}
        assert len(accumulator.takeover_hints["cdn.example.com"]) == 1
        assert accumulator.takeover_hints["az.example.com"][0]["vulnerable"] is True


class TestBuildSources:
    def test_ordering_and_flags(self):
        results = [
            AdapterResult(source_name="skipped", capability="dns", route="dns", ok=False, skipped=True),
            AdapterResult(source_name="failed", capability="dns", route="dns", ok=False, degraded=True),
            AdapterResult(
                source_name="ok",
                capability="dns",
                route="dns",
                ok=True,
                results=[AdapterObservation(host="a.example.com")],
            ),
        ]
        rows = merge.build_sources(results)
        assert [r.name for r in rows] == ["ok", "failed", "skipped"]
        assert rows[1].degraded is True
        assert rows[2].skipped is True


# ===========================================================================
# 6) 被动 DNS 记忆
# ===========================================================================


class TestDnsMemory:
    async def _store(self, tmp_path, retain_days=180):
        from app.services.adapters.dns_memory import DnsMemoryStore

        store = DnsMemoryStore(str(tmp_path / "mem.db"), enabled=True, retain_days=retain_days)
        await store.init()
        return store

    async def test_first_seen_is_never_overwritten(self, tmp_path, monkeypatch):
        store = await self._store(tmp_path)
        first = await store.remember("example.com", ["a.example.com"], source="scan")
        assert first.new_hosts == 1
        assert first.total_known == 1

        second = await store.remember("example.com", ["a.example.com", "b.example.com"], source="scan")
        assert second.new_hosts == 1        # 只有 b 是新的
        assert second.total_known == 2

        # 再跑一次,不该再有"新增"
        third = await store.remember("example.com", ["a.example.com", "b.example.com"], source="scan")
        assert third.new_hosts == 0
        await store.close()

    async def test_recall_returns_everything_within_retention(self, tmp_path):
        store = await self._store(tmp_path)
        await store.remember("example.com", ["a.example.com", "b.example.com"])
        await store.remember("other.com", ["c.other.com"])
        recalled = await store.recall("example.com")
        assert recalled == {"a.example.com", "b.example.com"}
        await store.close()

    async def test_expired_hosts_are_forgotten(self, tmp_path):
        store = await self._store(tmp_path, retain_days=1)
        await store.remember("example.com", ["old.example.com", "keep.example.com"])
        # 把 old 的 last_seen 手动推回 10 天前
        store._conn.execute(
            "UPDATE hosts SET last_seen = last_seen - 864000 WHERE host = ?",
            ("old.example.com",),
        )
        store._conn.commit()
        recalled = await store.recall("example.com")
        assert recalled == {"keep.example.com"}
        await store.close()

    async def test_disabled_store_is_a_noop(self, tmp_path):
        from app.services.adapters.dns_memory import DnsMemoryStore

        store = DnsMemoryStore(str(tmp_path / "x.db"), enabled=False)
        await store.init()
        delta = await store.remember("example.com", ["a.example.com"])
        assert delta.new_hosts == 0
        assert await store.recall("example.com") == set()
        await store.close()

    async def test_get_store_is_cached_per_config(self, tmp_path):
        from app.services.adapters import dns_memory

        dns_memory.reset_store()
        settings = make_settings(ADAPTER_DATA_DIR=str(tmp_path))
        one = dns_memory.get_store(settings)
        two = dns_memory.get_store(settings)
        assert one is two
        dns_memory.reset_store()
        assert dns_memory.get_store(settings) is not one


# ===========================================================================
# 7) BaseAdapter 模板方法
# ===========================================================================


class _DummyAdapter(BaseAdapter):
    name = "dummy"
    capability = Capability.SUBDOMAIN
    route = Route.PASSIVE
    binary = "dummy-bin"

    def _build_argv(self, target, options, binary, workdir):
        if options.extra.get("skip"):
            raise AdapterSkip("nothing to do")
        if options.extra.get("boom"):
            raise RuntimeError("boom")
        return [binary, "--target", target]

    def _parse(self, output, target, options):
        if "boom" in output:
            raise ValueError("bad output")
        return [
            AdapterObservation(host=line.strip())
            for line in output.splitlines()
            if line.strip()
        ]


class TestBaseAdapterTemplate:
    async def test_happy_path(self, monkeypatch):
        from adapter_helpers import install_fake_tool

        install_fake_tool(monkeypatch, "api.example.com\nwww.example.com\n")
        adapter = _DummyAdapter(make_settings())
        result = await adapter.run("example.com", AdapterOptions(domain="example.com"))
        assert result.ok is True
        assert result.count == 2
        assert result.degraded is False
        assert result.argv[:2] == ["/opt/tools/tool", "--target"]

    async def test_parse_failure_becomes_degraded(self, monkeypatch):
        from adapter_helpers import install_fake_tool

        install_fake_tool(monkeypatch, "boom")
        result = await _DummyAdapter(make_settings()).run(
            "example.com", AdapterOptions(domain="example.com")
        )
        assert result.ok is False
        assert result.degraded is True
        assert "failed to parse output" in result.degraded_reason

    async def test_timeout_becomes_degraded(self, monkeypatch):
        from adapter_helpers import install_fake_tool

        install_fake_tool(monkeypatch, "", timed_out=True)
        result = await _DummyAdapter(make_settings()).run(
            "example.com", AdapterOptions(domain="example.com")
        )
        assert result.degraded is True
        assert "timed out" in result.degraded_reason

    async def test_build_argv_skip_is_not_degraded(self, monkeypatch):
        from adapter_helpers import install_fake_tool

        install_fake_tool(monkeypatch, "")
        result = await _DummyAdapter(make_settings()).run(
            "example.com", AdapterOptions(domain="example.com", extra={"skip": True})
        )
        assert result.skipped is True
        assert result.degraded is False
        assert result.degraded_reason == "nothing to do"

    async def test_build_argv_crash_is_degraded(self, monkeypatch):
        from adapter_helpers import install_fake_tool

        install_fake_tool(monkeypatch, "")
        result = await _DummyAdapter(make_settings()).run(
            "example.com", AdapterOptions(domain="example.com", extra={"boom": True})
        )
        assert result.degraded is True
        assert "command line" in result.degraded_reason

    async def test_missing_binary_is_skipped_not_degraded(self, monkeypatch):
        async def fake_resolve(tool_name, **kwargs):
            return locate.ToolInfo(name=tool_name, ok=False, reason="not installed")

        monkeypatch.setattr(locate, "resolve", fake_resolve)
        result = await _DummyAdapter(make_settings()).run(
            "example.com", AdapterOptions(domain="example.com")
        )
        assert result.skipped is True
        assert result.degraded is False
        assert result.ok is False

    async def test_active_gate_blocks_by_default(self, monkeypatch):
        class _Active(_DummyAdapter):
            name = "active-dummy"
            route = Route.ACTIVE

        async def fake_resolve(tool_name, **kwargs):
            raise AssertionError("must not even locate the tool when the gate is closed")

        monkeypatch.setattr(locate, "resolve", fake_resolve)
        result = await _Active(make_settings(ADAPTER_ACTIVE_ENABLED=False)).run(
            "example.com", AdapterOptions(domain="example.com")
        )
        assert result.skipped is True
        assert "active route disabled" in result.degraded_reason

    async def test_api_key_gate(self, monkeypatch):
        class _Keyed(_DummyAdapter):
            name = "keyed-dummy"
            requires_api_key = "SHODAN_API_KEY"

        async def fake_resolve(tool_name, **kwargs):
            raise AssertionError("must not locate when the key is missing")

        monkeypatch.setattr(locate, "resolve", fake_resolve)
        result = await _Keyed(make_settings(SHODAN_API_KEY="")).run(
            "example.com", AdapterOptions(domain="example.com")
        )
        assert result.skipped is True
        assert "SHODAN_API_KEY" in result.degraded_reason

    async def test_empty_output_is_ok_without_degrading(self, monkeypatch):
        from adapter_helpers import install_fake_tool

        install_fake_tool(monkeypatch, "")
        result = await _DummyAdapter(make_settings()).run(
            "example.com", AdapterOptions(domain="example.com")
        )
        # 跑通但没结果 = 正常(小目标就是这样),不是降级
        assert result.ok is False
        assert result.degraded is False
        assert any("no records" in n for n in result.notes)

    async def test_workdir_is_removed(self, monkeypatch):
        from adapter_helpers import install_fake_tool

        recorder = install_fake_tool(monkeypatch, "a.example.com\n")
        await _DummyAdapter(make_settings()).run(
            "example.com", AdapterOptions(domain="example.com")
        )
        cwd = recorder["calls"][0]["cwd"]
        assert cwd and not os.path.exists(cwd)
