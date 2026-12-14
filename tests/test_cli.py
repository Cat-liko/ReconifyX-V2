"""CLI:参数解析、退出码、与打包版本号的一致性。"""

from pathlib import Path

import pytest

from app.core.config import get_settings
from reconifyx import cli


def test_version_matches_packaging_metadata():
    """pyproject 与运行时版本号必须一致,否则 pip 包和 --version 会对不上。"""
    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    text = pyproject.read_text(encoding="utf-8")
    declared = None
    for line in text.splitlines():
        if line.startswith("version = "):
            declared = line.split("=", 1)[1].strip().strip('"')
            break
    assert declared == get_settings().VERSION


def test_version_command(capsys):
    assert cli.main(["version"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "ReconifyX" in out
    assert get_settings().VERSION in out


def test_scan_parser_defaults():
    args = cli.build_parser().parse_args(["scan", "Example.COM"])
    assert args.command == "scan"
    assert args.domain == "Example.COM"
    assert args.plan == "basic"
    assert args.json is None
    assert args.allow_degraded is False


def test_scan_parser_rejects_unknown_plan():
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["scan", "example.com", "-p", "enterprise"])


def test_scan_rejects_invalid_domain_without_network(capsys):
    """域名校验发生在任何网络调用之前 —— 非法输入必须快速失败。"""
    code = cli.main(["scan", "localhost"])
    assert code == cli.EXIT_USAGE
    assert "invalid domain" in capsys.readouterr().err


def test_dns_rejects_invalid_domain(capsys):
    assert cli.main(["dns", "not a domain"]) == cli.EXIT_USAGE
    assert capsys.readouterr().err


def test_dns_command_explains_a_null_mx(monkeypatch, capsys):
    """`MX 0 .` 单独出现没人看得懂,必须带一句 RFC 7505 的解释。"""
    from app.schemas.scan import DnsIntel
    from app.services import dns_service

    async def _fake_collect(domain, _settings):
        return DnsIntel(
            domain=domain, a=["192.0.2.1"], mx=["0 ."], null_mx=True, resolved=True
        )

    monkeypatch.setattr(dns_service, "collect", _fake_collect)

    assert cli.main(["dns", "example.com", "--no-color"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "0 ." in out
    assert "Null MX" in out
    assert "RFC 7505" in out


def test_serve_parser_defaults():
    args = cli.build_parser().parse_args(["serve"])
    assert args.command == "serve"
    assert args.port is None  # 用配置里的默认值,而不是写死 8000
    assert args.log_level == "info"


def test_serve_on_occupied_explicit_port_fails_clearly(capsys):
    """`serve --port N` 撞端口时必须报错退出,而不是抛 uvicorn 的堆栈。"""
    import socket

    taken = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    taken.bind(("127.0.0.1", 0))
    taken.listen(4)
    port = taken.getsockname()[1]
    try:
        code = cli.main(["serve", "--port", str(port)])
    finally:
        taken.close()

    err = capsys.readouterr().err
    assert code == cli.EXIT_ERROR
    assert "in use" in err
    assert "Traceback" not in err


def test_missing_subcommand_is_a_usage_error():
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args([])


def test_painter_disabled_produces_plain_text():
    paint = cli._Painter(False)
    assert paint("hello", "bold") == "hello"


def test_painter_enabled_wraps_in_ansi():
    paint = cli._Painter(True)
    assert "\033[" in paint("hello", "red")


def test_fmt_int_handles_bad_input():
    assert cli._fmt_int(1234) == "1,234"
    assert cli._fmt_int(None) == "0"
    assert cli._fmt_int("nope") == "nope"


def test_help_survives_a_locale_that_cannot_encode_chinese():
    """回归:英文 Windows 上 `reconifyx --help | more` 曾带着 traceback 崩掉。

    ``PYTHONIOENCODING=cp437`` 精确复现了那个环境(stdout 是管道 + locale 编不出中文)。
    修复后输出应该是合法的 UTF-8,退出码 0。
    """
    import os
    import subprocess
    import sys

    root = Path(__file__).resolve().parent.parent
    env = dict(os.environ, PYTHONIOENCODING="cp437", PYTHONPATH=str(root))
    proc = subprocess.run(
        [sys.executable, "-m", "reconifyx", "--help"],
        cwd=str(root),
        env=env,
        capture_output=True,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    text = proc.stdout.decode("utf-8")  # 必须是 UTF-8,否则抛 UnicodeDecodeError
    assert "ReconifyX" in text
    assert "Traceback" not in text


# ==================== 导出到 stdout 的纯度 ====================


def _stub_scan(monkeypatch):
    """把扫描层换成立即返回的空结果,让导出路径可以离线断言。"""
    import app.main as app_main

    async def _fake_scan(domain, plan, modes=None, depth=None):
        data = app_main.ScanData(total_found=0, subdomains=[], total_assets=0, assets=[])
        return ("example.com", "basic", data, False, [])

    monkeypatch.setattr(app_main, "scan_domain", _fake_scan)


def test_json_to_stdout_is_pure_json(monkeypatch, capsys):
    """回归:`--json -` 曾把人类可读摘要也打到 stdout,管道给 jq 就解析失败。"""
    import json

    _stub_scan(monkeypatch)
    code = cli.main(["scan", "example.com", "--json", "-", "--no-save", "--no-color"])
    out = capsys.readouterr().out

    assert code == cli.EXIT_OK
    payload = json.loads(out)  # 整段 stdout 必须能被一次解析
    assert payload["domain"] == "example.com"
    assert "ReconifyX v" not in out  # 横幅不能混进来


def test_csv_to_stdout_is_pure_csv(monkeypatch, capsys):
    _stub_scan(monkeypatch)
    code = cli.main(["scan", "example.com", "--csv", "-", "--no-save", "--no-color"])
    out = capsys.readouterr().out

    assert code == cli.EXIT_OK
    assert out.lstrip().startswith("\ufeff") or out.splitlines()[0].startswith("domain")
    assert "ReconifyX v" not in out


def test_two_formats_to_stdout_is_a_usage_error(monkeypatch, capsys):
    """两个文档挤一个 stdout 会互相破坏,必须当场拒绝而不是产出拼接垃圾。"""

    async def _explode(*_args, **_kw):  # pragma: no cover - 被调用即失败
        raise AssertionError("usage error should be raised before the scan")

    import app.main as app_main

    monkeypatch.setattr(app_main, "scan_domain", _explode)
    code = cli.main(["scan", "example.com", "--json", "-", "--md", "-", "--no-color"])

    assert code == cli.EXIT_USAGE
    assert "only one format" in capsys.readouterr().err


# ==================== 概览里的"可伪造邮件域" ====================


def _summary_for(capsys, primary_spoofable, subdomains_spoofable):
    payload = {
        "domain": "example.com",
        "plan": "Pro",
        "result": {
            "total_found": 1,
            "email_audit": {
                "primary": {"is_spoofable": primary_spoofable},
                "spoofable_subdomains": subdomains_spoofable,
            },
        },
    }
    cli._print_summary(payload, [], cli._Painter(False))
    out = capsys.readouterr().out
    line = next(row for row in out.splitlines() if "可伪造邮件域" in row)
    return line.split()[-1]


def test_summary_counts_spoofable_primary_domain(capsys):
    """badssl.com 那种"主域可伪造、子域干净"的目标曾显示 0,与详情页矛盾。"""
    assert _summary_for(capsys, True, 0) == "1"


def test_summary_adds_primary_and_subdomains(capsys):
    assert _summary_for(capsys, True, 2) == "3"


def test_summary_is_zero_when_nothing_is_spoofable(capsys):
    assert _summary_for(capsys, False, 0) == "0"


# ==================== 深度情报(1.1.9):资产清单 / WHOIS / DNS 深度 ====================


def _inventory(**overrides):
    inventory = {
        "total": 5503,
        "truncated": False,
        "resolved": 1200,
        "unresolved": 300,
        "nxdomain": 4000,
        "unchecked": 3,
        "ips_total": 900,
        "devices_identified": 2,
        "cdn_hosts": 40,
        "note": "",
        "ip_intel": {},
        "rows": [
            {
                "host": "r1.corp.example.com",
                "status": "resolved",
                "ips": ["192.0.2.10"],
                "ports": [22],
                "http": {"url": "https://r1", "status_code": 200, "title": "Router admin"},
                "services": [{"port": 22, "service": "ssh", "product": "OpenSSH",
                              "version": "8.2"}],
                "device": {"vendor": "Cisco", "model": "C2960S", "category": "switch",
                           "confidence": "high", "evidence": ["snmp sysDescr: Cisco IOS"]},
                "device_note": "",
            },
            {
                "host": "nas.corp.example.com",
                "status": "resolved",
                "ips": ["198.51.100.7"],
                "ports": [445],
                "http": None,
                "services": [],
                "device": {"vendor": "Synology", "model": "DS920+", "category": "nas",
                           "confidence": "medium", "evidence": ["cpe: cpe:/h:synology:ds920+"]},
                "device_note": "",
            },
            {
                "host": "cdn.corp.example.com",
                "status": "resolved",
                "ips": ["203.0.113.9"],
                "ports": [],
                "http": {"url": "https://cdn", "status_code": 200, "title": None,
                         "server": "cloudflare"},
                "services": [],
                "device": None,
                "device_note": "落在 CDN/云厂商 IP 上,型号不可见",
            },
        ],
    }
    inventory.update(overrides)
    return inventory


def test_inventory_section_counts_by_resolution_status(capsys):
    """一行数字必须把"没查"和"不存在"分开 —— 这是清单最容易撒的谎。"""
    cli._print_inventory(_inventory(), cli._Painter(False))
    out = capsys.readouterr().out

    assert "资产清单: 5,503 台" in out
    assert "解析 1,200 / 无记录 300 / 不存在 4,000 / 未查 3" in out


def test_inventory_table_shows_model_and_explains_dashes(capsys):
    cli._print_inventory(_inventory(), cli._Painter(False))
    out = capsys.readouterr().out

    assert "Cisco C2960S" in out
    assert "Synology DS920+" in out
    # 没识别的主机留破折号,原因单独一行说明(不然读者会以为是漏采)
    assert "— 表示未识别型号:落在 CDN/云厂商 IP 上,型号不可见 ×1" in out


def test_inventory_section_reports_the_category_mix(capsys):
    cli._print_inventory(_inventory(), cli._Painter(False))
    out = capsys.readouterr().out

    assert "识别到型号: 2 台" in out
    assert "nas 1" in out and "switch 1" in out


def test_inventory_section_reports_truncation(capsys):
    rows = _inventory()["rows"] * 9  # 27 行 > 20
    cli._print_inventory(_inventory(rows=rows, truncated=True), cli._Painter(False))
    out = capsys.readouterr().out

    assert "仅显示前 20 行(共 27 行)" in out
    # "报告只列前 20 行"和"清单被上限截断"是两件事,都要说
    assert "清单已按上限截断,全量主机 5,503 台" in out


def test_inventory_section_prints_the_coverage_note(capsys):
    cli._print_inventory(
        _inventory(note="showing 800 of 5503 row(s)"), cli._Painter(False)
    )
    assert "showing 800 of 5503 row(s)" in capsys.readouterr().out


def test_inventory_section_survives_nulls(capsys):
    """半次写入的 payload 里这些键可能是 None,终端输出不能崩。"""
    cli._print_inventory(
        {"total": None, "rows": [{"host": "a.example.com", "ips": None, "http": None}],
         "ip_intel": None},
        cli._Painter(False),
    )
    out = capsys.readouterr().out
    assert "a.example.com" in out


def test_summary_is_unchanged_for_a_legacy_payload(capsys):
    """1.1.8 的老结果没有 inventory / whois,摘要里一个字都不该多出来。"""
    cli._print_summary(
        {"domain": "example.com", "plan": "Pro",
         "result": {"total_found": 1, "subdomains": ["a.example.com"]}},
        [],
        cli._Painter(False),
    )
    out = capsys.readouterr().out

    assert "资产清单" not in out
    assert "域名注册" not in out


def test_summary_prints_inventory_and_whois(capsys):
    cli._print_summary(
        {
            "domain": "corp.example.com",
            "plan": "Ultra",
            "result": {
                "total_found": 5503,
                "subdomains": [],
                "inventory": _inventory(),
                "whois": {"domain": "corp.example.com", "registrar": "Example Registrar",
                          "expires": "2026-12-01", "expires_in_days": 12,
                          "source": "rdap:rdap.verisign.com"},
            },
        },
        [],
        cli._Painter(False),
    )
    out = capsys.readouterr().out

    assert "资产清单: 5,503 台" in out
    assert "域名注册" in out
    assert "Example Registrar" in out
    assert "12 天" in out


def test_whois_section_marks_an_expired_domain(capsys):
    cli._print_whois(
        {"domain": "corp.example.com", "registrar": "Example Registrar",
         "expires": "2026-12-01", "expires_in_days": -13, "source": "rdap:x"},
        cli._Painter(False),
    )
    out = capsys.readouterr().out

    assert "已过期 13 天" in out
    assert "rdap:x" in out


def test_whois_section_shows_a_failed_lookup(capsys):
    cli._print_whois(
        {"domain": "corp.example.com", "source": "none", "error": "rdap: timeout after 8s"},
        cli._Painter(False),
    )
    out = capsys.readouterr().out

    assert "查询失败:rdap: timeout after 8s" in out


def test_dns_depth_prints_the_new_fields(capsys):
    cli._print_dns_depth(
        {
            "srv": ["_sip._tcp → 10 5 5060 sip.corp.example.com"],
            "dnssec": "unknown",
            "mail_provider": "Microsoft 365",
            "ns_provider": "Cloudflare",
            "saas": ["Atlassian (TXT)"],
        },
        cli._Painter(False),
    )
    out = capsys.readouterr().out

    assert "_sip._tcp → 10 5 5060 sip.corp.example.com" in out
    # unknown 不是"没启用":一次解析器抽风就会被读成定论,措辞必须留着
    assert "unknown(没查到,不等于未启用)" in out
    assert "Microsoft 365" in out
    assert "Cloudflare" in out
    assert "Atlassian (TXT)" in out


def test_dns_depth_prints_nothing_for_an_old_result(capsys):
    cli._print_dns_depth({"a": ["192.0.2.1"]}, cli._Painter(False))
    assert capsys.readouterr().out == ""


def test_dns_command_prints_the_deep_items(monkeypatch, capsys):
    from app.schemas.scan import DnsIntel
    from app.services import dns_service

    async def _fake_collect(domain, _settings):
        return DnsIntel(
            domain=domain,
            a=["192.0.2.1"],
            resolved=True,
            srv=["_ldap._tcp → 0 100 389 dc.example.com"],
            dnssec="signed",
            mail_provider="Google Workspace",
            ns_provider="AWS Route 53",
            saas=["Zoom (TXT)"],
            ptr=["192.0.2.1 → dc.example.com"],
        )

    monkeypatch.setattr(dns_service, "collect", _fake_collect)

    assert cli.main(["dns", "example.com", "--no-color"]) == cli.EXIT_OK
    out = capsys.readouterr().out

    assert "_ldap._tcp → 0 100 389 dc.example.com" in out
    assert "signed(已启用)" in out
    assert "Google Workspace" in out
    assert "AWS Route 53" in out
    assert "Zoom (TXT)" in out
    assert "192.0.2.1 → dc.example.com" in out


def test_dns_json_output_carries_the_deep_fields(monkeypatch, capsys):
    """``dns --json`` 是脚本接口,新字段不能只出现在人类输出里。"""
    import json

    from app.schemas.scan import DnsIntel
    from app.services import dns_service

    async def _fake_collect(domain, _settings):
        return DnsIntel(
            domain=domain, resolved=True, dnssec="unsigned", mail_provider="Zoho",
            saas=["Atlassian (TXT)"],
        )

    monkeypatch.setattr(dns_service, "collect", _fake_collect)

    assert cli.main(["dns", "example.com", "--json"]) == cli.EXIT_OK
    body = json.loads(capsys.readouterr().out)

    assert body["dnssec"] == "unsigned"
    assert body["mail_provider"] == "Zoho"
    assert body["saas"] == ["Atlassian (TXT)"]

