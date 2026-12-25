"""每个适配器的解析 / 命令行契约测试。

为什么"命令行契约"也要断言
--------------------------
解析器写错会立刻在某条 fixture 上失败;但**命令行写错不会**。少了一个 `-json`,
工具照常输出人类读文本,解析器拿不到东西,表现为"这个工具什么都找不到" —— 而报告里
它只会显示 `ok=False, degraded=False`（"正常,没结果"）。那是最难查的一类故障。

所以每个适配器都断言:
  1. 关键 flag 在 argv 里（`-json` / `-jsonl` / `-or` / `-ld` …）;
  2. 危险 flag **不在** argv 里（nuclei 的 `-dast`、katana 的 `-headless`）;
  3. 目标清单通过文件传（`-l/-list/-f/-i`），不拼命令行。
"""

import pytest
from adapter_helpers import argv_of, fixture, install_fake_tool, make_settings, parse_only

from app.services.adapters.amass_adapter import AmassAdapter
from app.services.adapters.assetfinder_adapter import AssetfinderAdapter
from app.services.adapters.base import AdapterOptions
from app.services.adapters.dnsx_adapter import DnsxAdapter
from app.services.adapters.findomain_adapter import FindomainAdapter
from app.services.adapters.gau_adapter import GauAdapter
from app.services.adapters.gowitness_adapter import GowitnessAdapter
from app.services.adapters.httpx_adapter import HttpxAdapter
from app.services.adapters.katana_adapter import KatanaAdapter
from app.services.adapters.naabu_adapter import NaabuAdapter
from app.services.adapters.nmap_adapter import NmapAdapter
from app.services.adapters.nuclei_adapter import NucleiAdapter
from app.services.adapters.sn1per_adapter import Sn1perAdapter
from app.services.adapters.spiderfoot_adapter import SpiderfootAdapter
from app.services.adapters.subfinder_adapter import SubfinderAdapter
from app.services.adapters.subjack_adapter import SubjackAdapter
from app.services.adapters.theharvester_adapter import TheHarvesterAdapter
from app.services.adapters.tlsx_adapter import TlsxAdapter
from app.services.adapters.wafw00f_adapter import Wafw00fAdapter
from app.services.adapters.whatweb_adapter import WhatwebAdapter

TARGET = "example.com"

#: 所有适配器(解析器冒烟测试用)
ALL_ADAPTERS = [
    SubfinderAdapter,
    AmassAdapter,
    AssetfinderAdapter,
    FindomainAdapter,
    GauAdapter,
    TheHarvesterAdapter,
    SpiderfootAdapter,
    DnsxAdapter,
    TlsxAdapter,
    HttpxAdapter,
    NaabuAdapter,
    NmapAdapter,
    WhatwebAdapter,
    Wafw00fAdapter,
    KatanaAdapter,
    GowitnessAdapter,
    NucleiAdapter,
    SubjackAdapter,
    Sn1perAdapter,
]


def _run(adapter_cls, monkeypatch, output, **kwargs):
    settings = kwargs.pop("settings", None) or make_settings()
    install_fake_tool(monkeypatch, output, **kwargs)
    adapter = adapter_cls(settings)
    import asyncio

    return asyncio.get_event_loop().run_until_complete(
        adapter.run(TARGET, AdapterOptions(domain=TARGET))
    )


async def _run_async(adapter_cls, monkeypatch, output, settings=None, **kwargs):
    settings = settings or make_settings()
    install_fake_tool(monkeypatch, output, **kwargs)
    adapter = adapter_cls(settings)
    return await adapter.run(TARGET, AdapterOptions(domain=TARGET))


# ===========================================================================
# subfinder
# ===========================================================================


class TestSubfinder:
    def test_parses_json_lines(self):
        rows = parse_only(SubfinderAdapter, make_settings(), fixture("subfinder", "basic.jsonl"))
        assert len(rows) == 7
        by_host = {row.host: row for row in rows}
        assert "api.example.com" in by_host
        # 通配符被剥成裸名
        assert "wild.example.com" in by_host
        # -cs 形态(复数 sources)与单数 source 都能读
        assert by_host["cdn.example.com"].detail["sources"] == ["crtsh", "virustotal"]
        assert by_host["api.example.com"].detail["source"] == "crtsh"
        # 归属过滤是**合并层**的职责,解析器不做(保持单一职责)
        assert "evil-example.com" in by_host

    def test_tolerates_malformed_lines(self):
        rows = parse_only(SubfinderAdapter, make_settings(), fixture("subfinder", "malformed.jsonl"))
        assert [row.host for row in rows] == ["api.example.com", "www.example.com"]

    def test_argv_contract(self):
        argv = argv_of(SubfinderAdapter, make_settings())
        assert "-json" in argv and "-j" not in argv   # 只有 -json,没有 -j
        assert "-silent" in argv and "-nc" in argv and "-duc" in argv
        assert "-active" not in argv                  # 永远不做主动解析
        assert argv[argv.index("-d") + 1] == TARGET

    def test_deep_mode_adds_all(self):
        argv = argv_of(SubfinderAdapter, make_settings(), deep=True)
        assert "-all" in argv


# ===========================================================================
# amass(v4 / v5 两套契约)
# ===========================================================================


class TestAmass:
    def test_parses_v5_scope_dump(self):
        rows = parse_only(AmassAdapter, make_settings(), fixture("amass", "v5_scope.txt"))
        hosts = [row.host for row in rows]
        # 分块标题("FQDN:" / "IP Address:" / "ASN:")、IP、Netblock 全部被过滤掉;
        # 首行 INFO 里的 "for example.com" 会被识别成目标本身 —— 那是合法资产
        # (与 subfinder / assetfinder 的行为一致)。
        assert hosts[0] == "example.com"
        assert set(hosts[1:]) == {"api.example.com", "mail.example.com", "dev.example.com"}
        assert not any(host.count(".") and "192.0.2" in host for host in hosts)
        assert "as64500" not in hosts

    def test_parses_v4_plain_names(self):
        rows = parse_only(AmassAdapter, make_settings(), fixture("amass", "v4_names.txt"))
        hosts = [row.host for row in rows]
        assert "api.example.com" in hosts
        assert "staging.example.com" in hosts
        assert "notexample.com" not in hosts

    def test_v5_has_no_json_flag_and_isolates_db(self):
        adapter = AmassAdapter(make_settings())
        adapter._tool_version = "v5.0.0"
        argv = adapter._build_argv(TARGET, AdapterOptions(domain=TARGET), "amass", "/tmp/amass-wd")
        assert "enum" in argv
        assert "-json" not in argv        # v5 没有 -json
        assert "-passive" not in argv     # v5 被动是默认,-passive 已废弃
        assert argv[argv.index("-dir") + 1] == "/tmp/amass-wd"

    def test_v4_uses_passive_and_plain_output(self):
        adapter = AmassAdapter(make_settings())
        adapter._tool_version = "v4.2.0"
        argv = adapter._build_argv(TARGET, AdapterOptions(domain=TARGET), "amass", "/tmp/amass-wd")
        assert "-passive" in argv         # v4 必须显式声明,否则会做 DNS 校验
        assert "-json" not in argv        # v4 的 -json 不可靠


# ===========================================================================
# assetfinder / findomain(纯文本)
# ===========================================================================


class TestAssetfinder:
    def test_parses_plain_lines(self):
        rows = parse_only(AssetfinderAdapter, make_settings(), fixture("assetfinder", "basic.txt"))
        hosts = [row.host for row in rows]
        assert hosts == [
            "www.example.com",
            "api.example.com",
            "dev.example.com",
            "example.com",
            "mail.example.com",
        ]
        assert "notexample.com" not in hosts

    def test_has_no_version_flag(self):
        # assetfinder 没有 -version;要求版本号会把它永远判成不可用
        assert AssetfinderAdapter.requires_version is False

    def test_argv_contract(self):
        argv = argv_of(AssetfinderAdapter, make_settings())
        assert "--subs-only" in argv
        assert argv[-1] == TARGET


class TestFindomain:
    def test_parses_plain_lines(self):
        rows = parse_only(FindomainAdapter, make_settings(), fixture("findomain", "basic.txt"))
        assert [row.host for row in rows] == [
            "www.example.com",
            "shop.example.com",
            "blog.example.com",
        ]

    def test_argv_uses_t_and_isolated_sqlite(self):
        argv = argv_of(FindomainAdapter, make_settings())
        assert argv[argv.index("-t") + 1] == TARGET
        assert "--sqlite" in argv
        # 绝不能带暴力破解 / 漏洞扫描的开关
        assert "-w" not in argv
        assert "--nuclei" not in argv


# ===========================================================================
# gau
# ===========================================================================


class TestGau:
    def test_parses_urls(self):
        rows = parse_only(GauAdapter, make_settings(), fixture("gau", "basic.txt"))
        assert len(rows) == 4
        assert all(row.kind == "url" for row in rows)
        assert rows[0].host == "api.example.com"
        assert any("backup" in url for row in rows for url in row.urls)

    def test_argv_never_uses_output_file(self):
        # `-o` 是 O_APPEND 打开的,反复跑会累积 —— 只用 stdout
        argv = argv_of(GauAdapter, make_settings())
        assert "--subs" in argv
        assert "-o" not in argv

    def test_respects_url_cap(self):
        settings = make_settings(GAU_MAX_URLS=2)
        rows = parse_only(GauAdapter, settings, fixture("gau", "basic.txt"))
        assert len(rows) == 2


# ===========================================================================
# theHarvester
# ===========================================================================


class TestTheHarvester:
    def test_parses_json_file_content(self):
        rows = parse_only(
            TheHarvesterAdapter, make_settings(), fixture("theharvester", "harvest.json")
        )
        hosts = {row.host for row in rows if row.kind == "subdomain"}
        assert hosts == {"mail.example.com", "www.example.com", "vhost.example.com"}
        emails = {email for row in rows for email in row.emails}
        assert emails == {"admin@example.com", "ops@example.com"}
        # 非本域的 host 被丢掉
        assert "evil.net" not in hosts

    def test_argv_requires_explicit_sources(self):
        argv = argv_of(TheHarvesterAdapter, make_settings())
        assert "-b" in argv           # 不给 -b 就一个引擎都不跑
        assert "-f" in argv           # 结果只写文件
        assert "-q" in argv


# ===========================================================================
# SpiderFoot
# ===========================================================================


class TestSpiderfoot:
    def test_parses_event_stream(self):
        rows = parse_only(SpiderfootAdapter, make_settings(), fixture("spiderfoot", "events.json"))
        hosts = {row.host for row in rows if row.kind == "subdomain"}
        assert "www.example.com" in hosts
        assert "sub.example.com" in hosts
        emails = {email for row in rows for email in row.emails}
        assert emails == {"admin@example.com"}
        # URL 事件不该被当资产
        assert not any("login" in row.host for row in rows)

    def test_argv_runs_via_python(self):
        import sys

        argv = argv_of(SpiderfootAdapter, make_settings())
        assert argv[0] == sys.executable       # sf.py 必须用解释器跑
        assert "-s" in argv and TARGET in argv
        assert "-o" in argv and "json" in argv

    def test_argv_uses_an_explicit_module_list(self):
        """1.1.6: `-u passive` 会启用 172 个模块(含爬站/端口扫描),必须显式点名。

        这条断言守的是一个**安全属性**,不只是性能:声明为 passive 的适配器不经过
        授权闸,而 `-u passive` 里的模块会真的向目标发包。
        """
        argv = argv_of(SpiderfootAdapter, make_settings())

        assert "-u" not in argv
        assert "-m" in argv
        assert argv[argv.index("-m") + 1] == "sfp_dnsresolve,sfp_hackertarget"
        # 日志不能再压掉:失败原因只出现在 stderr
        assert "-q" not in argv

    def test_entry_point_is_sf_py_but_override_field_is_spiderfoot(self):
        assert SpiderfootAdapter.binary == "sf.py"


# ===========================================================================
# dnsx
# ===========================================================================


class TestDnsx:
    def test_parses_resolved_hosts(self):
        rows = parse_only(DnsxAdapter, make_settings(), fixture("dnsx", "basic.jsonl"))
        hosts = [row.host for row in rows]
        assert hosts == ["api.example.com", "dev.example.com", "cdn.example.com"]
        assert "dead.example.com" not in hosts          # 无解析不进资产
        api = rows[0]
        assert api.ip == "192.0.2.10"
        assert api.cnames == ["api-lb.example.net"]
        assert api.detail["aaaa"] == ["2001:db8::10"]

    def test_normalizes_comma_joined_and_hyphenated_keys(self):
        rows = parse_only(DnsxAdapter, make_settings(), fixture("dnsx", "hyphen_keys.jsonl"))
        assert len(rows) == 1
        # 逗号拼接的字符串必须被拆开,否则 ip 字段会是一串"既不是 IP 也不是域名"的东西
        assert rows[0].ip == "192.0.2.10"

    def test_argv_omits_raw_response(self):
        argv = argv_of(DnsxAdapter, make_settings(), targets=["a.example.com"])
        assert "-json" in argv
        assert "-or" in argv          # ← 不加输出会膨胀几十倍
        assert "-l" in argv           # 目标走文件,不拼命令行


# ===========================================================================
# tlsx
# ===========================================================================


class TestTlsx:
    def test_expands_sans(self):
        rows = parse_only(TlsxAdapter, make_settings(), fixture("tlsx", "basic.jsonl"))
        hosts = [row.host for row in rows]
        assert hosts[0] == "api.example.com"          # 证书本体
        assert "staging.example.com" in hosts         # SAN 扩张
        assert "wild.example.com" in hosts            # *. 被剥掉
        assert "other.example.net" in hosts           # 归属过滤交给合并层
        endpoint = rows[0]
        assert endpoint.kind == "endpoint"
        assert endpoint.detail["tls_version"] == "tls13"
        assert endpoint.detail["tls_port"] == 443     # port 是字符串,必须转换

    def test_argv_wants_san(self):
        argv = argv_of(TlsxAdapter, make_settings(), targets=["a.example.com"])
        assert "-san" in argv and "-json" in argv
        assert "-cert" not in argv     # 不要 PEM,输出会爆


# ===========================================================================
# httpx
# ===========================================================================


class TestHttpx:
    def test_parses_endpoints_and_tech(self):
        rows = parse_only(HttpxAdapter, make_settings(), fixture("httpx", "basic.jsonl"))
        assert len(rows) == 3
        api = rows[0]
        assert api.host == "api.example.com"
        assert api.status_code == 200
        assert api.products == ["Nginx", "PHP", "Laravel"]
        assert api.detail["cdn"] == "cloudflare"
        assert api.ip == "192.0.2.10"
        www = rows[1]
        assert www.products == ["WordPress 6.4"]
        assert www.detail["final_url"] == "https://www.example.com/"
        assert rows[2].detail.get("failed") is True

    def test_python_httpx_output_parses_to_nothing(self):
        """同名程序的输出不该被误当结果 —— 它会自然变成"没记录"。"""
        rows = parse_only(HttpxAdapter, make_settings(), fixture("httpx", "python_httpx.txt"))
        assert rows == []

    def test_argv_is_tech_detect_heavy_but_avoids_costly_flags(self):
        argv = argv_of(HttpxAdapter, make_settings(), targets=["a.example.com"])
        for flag in ("-json", "-td", "-title", "-status-code", "-web-server", "-cdn", "-l"):
            assert flag in argv, flag
        # 这几个每个都会显著加成本,不该默认开
        assert "-tls-grab" not in argv
        assert "-ss" not in argv
        assert "-favicon" not in argv

    def test_fingerprint_rejects_python_httpx(self):
        import re

        assert re.search(HttpxAdapter.fingerprint, "httpx v1.6.0")
        assert re.search(HttpxAdapter.fingerprint, "Current Version: v1.6.0")
        assert not re.search(HttpxAdapter.fingerprint, "unrelated tool v9")


# ===========================================================================
# naabu
# ===========================================================================


class TestNaabu:
    def test_parses_ports_grouped_by_host(self):
        rows = parse_only(NaabuAdapter, make_settings(), fixture("naabu", "basic.jsonl"))
        by_host = {row.host: row for row in rows}
        assert sorted(by_host["192.0.2.10"].ports) == [80, 443]
        assert by_host["www.example.com"].ports == [8443]
        assert len(rows) == 3

    def test_passive_mode_changes_route_and_argv(self):
        settings = make_settings(NAABU_PASSIVE_ONLY=True)
        adapter = NaabuAdapter(settings)
        # 查 Shodan InternetDB = 零包打到目标,所以曝光面必须如实声明为 passive
        assert adapter.route.value == "passive"
        argv = adapter._build_argv(TARGET, AdapterOptions(domain=TARGET), "naabu", "/tmp/wd")
        assert "-passive" in argv
        assert "-rate" not in argv

    def test_active_mode_requires_active_gate(self):
        settings = make_settings(NAABU_PASSIVE_ONLY=False)
        adapter = NaabuAdapter(settings)
        assert adapter.route.value == "active"
        argv = adapter._build_argv(TARGET, AdapterOptions(domain=TARGET), "naabu", "/tmp/wd")
        assert "-top-ports" in argv
        assert "-exclude-cdn" in argv


# ===========================================================================
# nmap
# ===========================================================================


class TestNmap:
    def test_parses_services_versions_and_cpe(self):
        rows = parse_only(NmapAdapter, make_settings(), fixture("nmap", "basic.xml"))
        assert len(rows) == 2
        api = rows[0]
        assert api.host == "api.example.com"
        assert api.ip == "192.0.2.10"
        assert api.ports == [443]
        assert any("nginx 1.24.0" in product for product in api.products)
        assert api.detail["services"][0]["cpe"] == ["cpe:/a:igor:nginx:1.24.0"]

    def test_salvages_truncated_xml(self):
        rows = parse_only(NmapAdapter, make_settings(), fixture("nmap", "truncated.xml"))
        assert len(rows) == 2

    def test_argv_is_polite_and_never_aggressive(self):
        argv = argv_of(NmapAdapter, make_settings(), targets=["192.0.2.10"])
        assert "-sV" in argv
        assert "--version-light" in argv
        assert "-T2" in argv            # 温和:不把目标 IDS 打醒
        assert "--max-rate" in argv
        assert "-oX" in argv
        assert "-A" not in argv         # 不开 OS 探测 + NSE
        for aggressive in ("-T4", "-T5", "-sn", "-p-"):
            assert aggressive not in argv

    def test_target_count_is_capped(self):
        settings = make_settings(NMAP_MAX_TARGETS=2)
        argv = argv_of(
            NmapAdapter, settings, targets=["a.example.com", "b.example.com", "c.example.com"]
        )
        assert "c.example.com" not in argv


# ===========================================================================
# whatweb
# ===========================================================================


class TestWhatweb:
    def test_parses_plugins_into_product_strings(self):
        rows = parse_only(WhatwebAdapter, make_settings(), fixture("whatweb", "basic.json"))
        assert len(rows) == 1
        row = rows[0]
        assert row.host == "www.example.com"
        assert row.status_code == 200
        assert "WordPress 6.4.2" in row.products
        assert "PHP 8.1.27" in row.products
        # HTTPServer / IP / Country / Title 不是"技术",不该混进 products
        assert not any(product.startswith(("IP", "Country", "HTTPServer")) for product in row.products)
        assert row.detail["httpserver"] == "nginx"

    def test_salvages_truncated_json_array(self):
        rows = parse_only(WhatwebAdapter, make_settings(), fixture("whatweb", "truncated.json"))
        assert [row.host for row in rows] == ["a.example.com", "b.example.com"]

    def test_argv_forces_sync_flush(self):
        argv = argv_of(WhatwebAdapter, make_settings(), targets=["a.example.com"])
        assert "--output-sync" in argv
        assert any(flag.startswith("--log-json=") for flag in argv)
        assert "--colour=never" in argv


# ===========================================================================
# wafw00f
# ===========================================================================


class TestWafw00f:
    def test_parses_detection_and_explicit_none(self):
        rows = parse_only(Wafw00fAdapter, make_settings(), fixture("wafw00f", "basic.json"))
        assert len(rows) == 2
        www = rows[0]
        assert www.detail["waf"] == "Cloudflare"
        assert www.products == ["WAF: Cloudflare (Cloudflare Inc.)"]
        api = rows[1]
        # 明确"没有 WAF"也是一条结果,但不产生指纹噪音
        assert api.detail["waf_detected"] is False
        assert api.products == []

    def test_argv_is_json_to_file(self):
        argv = argv_of(Wafw00fAdapter, make_settings(), targets=["a.example.com"])
        assert "-o" in argv and "-f" in argv and "json" in argv
        assert "--no-colors" in argv


# ===========================================================================
# katana
# ===========================================================================


class TestKatana:
    def test_parses_nested_objects(self):
        rows = parse_only(KatanaAdapter, make_settings(), fixture("katana", "basic.jsonl"))
        assert len(rows) == 2
        assert rows[0].urls == ["https://www.example.com/login"]
        assert rows[0].status_code == 200
        assert rows[0].products == ["WordPress"]
        assert rows[0].detail["tag"] == "a"

    def test_argv_omits_bodies_and_forbids_browser_modes(self):
        argv = argv_of(KatanaAdapter, make_settings(), targets=["www.example.com"])
        assert "-jsonl" in argv          # 不是 -json
        assert "-ob" in argv and "-or" in argv
        assert "-headless" not in argv
        assert "-aff" not in argv        # 会自动提交表单
        assert "-ns" not in argv         # 会爬出注册域


# ===========================================================================
# gowitness
# ===========================================================================


class TestGowitness:
    def test_parses_jsonl(self):
        settings = make_settings(ADAPTER_SCREENSHOTS_ENABLED=True)
        rows = parse_only(GowitnessAdapter, settings, fixture("gowitness", "basic.jsonl"))
        assert len(rows) == 2
        assert rows[0].products == ["WordPress", "PHP"]
        assert rows[0].title == "Example Domain"
        assert rows[1].detail["screenshot_failed"] == "connection refused"

    def test_disabled_by_default(self):
        """第一次运行会下载一个 Chrome —— 必须用户明确同意才能开。"""
        assert GowitnessAdapter(make_settings(ADAPTER_SCREENSHOTS_ENABLED=False)).is_available() is False
        assert GowitnessAdapter(make_settings(ADAPTER_SCREENSHOTS_ENABLED=True)).is_available() is True

    def test_argv_skips_html_and_network_logs(self):
        settings = make_settings(ADAPTER_SCREENSHOTS_ENABLED=True)
        argv = argv_of(GowitnessAdapter, settings, targets=["a.example.com"])
        assert "--write-jsonl" in argv
        assert "--skip-html" in argv
        assert "--skip-network-logs" in argv


# ===========================================================================
# nuclei
# ===========================================================================


class TestNuclei:
    def test_parses_findings(self):
        rows = parse_only(NucleiAdapter, make_settings(), fixture("nuclei", "basic.jsonl"))
        assert [row.host for row in rows] == ["s3.example.com", "azure.example.com"]
        assert rows[0].detail["takeover_template"] == "s3-takeover"
        assert rows[0].detail["takeover_severity"] == "high"

    def test_argv_is_locked_to_takeover_only(self):
        argv = argv_of(NucleiAdapter, make_settings(), targets=["a.example.com"])
        assert "-tags" in argv and "takeover" in argv
        assert "-ni" in argv                     # 不向第三方 OOB 服务器登记资产
        assert "-duc" in argv
        assert "-jsonl" in argv
        # 下面这些任何一个出现都等于把工具从"审计"变成"打洞"
        for forbidden in ("-dast", "-fuzz", "-code", "-headless", "-automatic-scan", "-pd", "-auth"):
            assert forbidden not in argv, forbidden

    def test_bundled_templates_are_passed_explicitly(self, tmp_path, monkeypatch):
        """随包模板要固定传给 nuclei，不能依赖另一台机器的用户配置/默认目录。"""
        templates = tmp_path / "templates"
        (templates / "http").mkdir(parents=True)
        (templates / "http" / "takeover.yaml").write_text("id: demo\n", encoding="utf-8")
        monkeypatch.setenv("NUCLEI_TEMPLATES", str(templates))

        argv = argv_of(NucleiAdapter, make_settings(), targets=["a.example.com"])

        assert argv[argv.index("-t") + 1] == str(templates)

    def test_excludes_destructive_tags(self):
        argv = argv_of(NucleiAdapter, make_settings(), targets=["a.example.com"])
        assert "-etags" in argv
        excluded = argv[argv.index("-etags") + 1]
        assert "dos" in excluded and "brute" in excluded


# ===========================================================================
# subjack
# ===========================================================================


class TestSubjack:
    def test_parses_vulnerability_records(self):
        rows = parse_only(SubjackAdapter, make_settings(), fixture("subjack", "basic.json"))
        assert [row.host for row in rows] == ["cdn.example.com", "dev.example.com"]
        assert rows[0].detail["takeover_vulnerable"] is True
        assert rows[0].detail["takeover_service"] == "unclaimed s3 bucket"
        assert rows[1].detail["takeover_vulnerable"] is False

    def test_argv_output_path_must_end_with_json(self):
        """subjack 只有文件名以 .json 结尾时才输出 JSON。"""
        argv = argv_of(SubjackAdapter, make_settings(), targets=["a.example.com"])
        out_index = argv.index("-o") + 1
        assert argv[out_index].endswith(".json")
        assert "-ssl" in argv and "-a" in argv


# ===========================================================================
# Sn1per
# ===========================================================================


class TestSn1per:
    def test_parses_loot_directory_concat(self):
        settings = make_settings(ADAPTER_SN1PER_ENABLED=True)
        rows = parse_only(Sn1perAdapter, settings, fixture("sn1per", "loot.txt"))
        hosts = {row.host for row in rows}
        assert "www.example.com" in hosts
        assert "api.example.com" in hosts
        # nmap 段里的端口必须被解析出来
        api = next(row for row in rows if row.host == "api.example.com")
        assert api.ports == [443]

    def test_collect_output_reads_loot_dir(self, tmp_path):
        settings = make_settings(ADAPTER_SN1PER_ENABLED=True)
        loot = tmp_path / "loot" / "workspace" / "ws" / "domains"
        loot.mkdir(parents=True)
        (loot / "example.com.txt").write_text("www.example.com\n", encoding="utf-8")

        adapter = Sn1perAdapter(settings)
        adapter._loot_dir = str(tmp_path / "loot" / "workspace" / "ws")
        output = adapter._collect_output("", str(tmp_path))
        assert "www.example.com" in output
        assert "# file: domains/example.com.txt" in output

    def test_collect_output_is_empty_when_loot_missing(self, tmp_path):
        adapter = Sn1perAdapter(make_settings(ADAPTER_SN1PER_ENABLED=True))
        adapter._loot_dir = str(tmp_path / "nonexistent")
        assert adapter._collect_output("", str(tmp_path)) == ""

    def test_disabled_by_default_and_linux_only(self):
        assert Sn1perAdapter(make_settings(ADAPTER_SN1PER_ENABLED=False)).is_available() is False
        assert Sn1perAdapter.needs_root is True


# ===========================================================================
# 全局冒烟:所有适配器对畸形/空输出都必须"优雅降级",绝不抛异常
# ===========================================================================


@pytest.mark.parametrize("adapter_cls", ALL_ADAPTERS, ids=[c.name for c in ALL_ADAPTERS])
async def test_garbage_output_never_raises(monkeypatch, adapter_cls):
    settings = make_settings(
        ADAPTER_SCREENSHOTS_ENABLED=True, ADAPTER_SN1PER_ENABLED=True, NAABU_PASSIVE_ONLY=False
    )
    # is_available() 只回答“配置允许吗”；needs_root / 授权等运行闸门也会让
    # run() 返回 skipped（例如 Ubuntu runner 非 root 下的 sn1per）。先问完整的
    # gate，避免把合法的“未执行”误当成空输出处理失败。
    if adapter_cls(settings)._gate_reason(TARGET):
        # 平台/配置门槛(例如 sn1per 只在 Linux,gowitness 需明确同意)
        result = await _run_async(adapter_cls, monkeypatch, "garbage", settings=settings)
        assert result.skipped is True
        return
    result = await _run_async(adapter_cls, monkeypatch, "garbage", settings=settings)
    assert result.source_name == adapter_cls.name
    assert result.ok is False
    # 要么判"没记录"(正常),要么判"解析失败"(降级);都不许抛异常
    assert result.degraded in (True, False)


@pytest.mark.parametrize("adapter_cls", ALL_ADAPTERS, ids=[c.name for c in ALL_ADAPTERS])
async def test_empty_output_is_graceful(monkeypatch, adapter_cls):
    settings = make_settings(
        ADAPTER_SCREENSHOTS_ENABLED=True, ADAPTER_SN1PER_ENABLED=True, NAABU_PASSIVE_ONLY=False
    )
    # 同 test_garbage_output_never_raises：Linux 非 root 下 sn1per 的
    # is_available() 为 True，但运行闸门会把它 skip；那是预期结果，不是空输出失败。
    if adapter_cls(settings)._gate_reason(TARGET):
        result = await _run_async(adapter_cls, monkeypatch, "", settings=settings)
        assert result.skipped is True
        return
    result = await _run_async(adapter_cls, monkeypatch, "", settings=settings)
    assert result.ok is False
    assert result.degraded is False           # 空输出不是降级
    assert result.skipped is False


@pytest.mark.parametrize("adapter_cls", ALL_ADAPTERS, ids=[c.name for c in ALL_ADAPTERS])
def test_every_adapter_has_documented_metadata(adapter_cls):
    """新加适配器时最容易漏的东西:安装提示、路线、优先级、计划。"""
    assert adapter_cls.name
    assert adapter_cls.binary
    assert adapter_cls.install_hint, f"{adapter_cls.name} 缺 install_hint"
    assert 0 < adapter_cls.priority <= 100
    assert adapter_cls.plans
    assert all(plan in ("basic", "pro", "ultra") for plan in adapter_cls.plans)
