"""Markdown 导出的双语支持:默认中文逐字节不变,英文报告不夹中文。"""

import copy
import json
import re
from pathlib import Path

import pytest
from test_export_service import PAYLOAD, _asset, _payload_119

from app.services import export_service

_CJK_RE = re.compile(r"[\u3000-\u303f\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uff00-\uffef]")
_GOLD = Path(__file__).resolve().parent / "fixtures" / "export_legacy_1_1_8.json"

_DEVICE_NOTES = [
    ("本轮没来得及解析", "Not reached this round"),
    ("未解析到 IP,无法探测", "No IP resolved; cannot probe"),
    ("落在 CDN/云厂商 IP 上,型号不可见", "Behind a CDN / cloud-provider IP; model not visible"),
    (
        "落在云厂商 IP 上(云主机),看不到硬件型号",
        "On a cloud-provider IP (cloud VM); hardware model not visible",
    ),
    ("没有开放端口证据,未做横幅/SNMP", "No open-port evidence; banners / SNMP not run"),
    ("横幅与 SNMP 都没有给出厂商特征", "Neither banners nor SNMP exposed a vendor signature"),
    (
        "名字由通配 DNS(*.parent)合成,不是独立主机,未探测",
        "Name synthesized by wildcard DNS (*.parent); not an independent host, not probed",
    ),
    (
        "落在通配区地址上,但证书日志见过这个名字,按真名保留",
        "On a wildcard-zone address, but seen in CT logs; kept under its real name",
    ),
    ("", "no reason recorded"),
    ("未给出未识别原因", "no reason recorded"),
]


def _rich_payload() -> dict:
    """一份触达所有报告分段的英文测试数据(只留几处中文后端文案验证翻译)。"""
    payload = copy.deepcopy(PAYLOAD)
    payload.update(
        {
            "from_cache": True,
            "degraded": True,
            "modes": {"passive": True, "active": True},
            "plan_requested": "Basic",
            "depth": "deep",
            "depth_note": "Deep scan: all collection budgets were raised.",
            "sources": [
                {"name": "crt.sh", "ok": True, "count": 12, "detail": ""},
                {
                    "name": "virustotal",
                    "ok": False,
                    "skipped": True,
                    "count": 0,
                    "detail": "API key not configured",
                },
                {"name": "fofa", "ok": False, "count": 0, "detail": "disabled (no password)"},
            ],
        }
    )
    result = payload["result"]
    result.update(
        {
            "total_found": 11,
            "total_assets": 4,
            "total_live": 3,
            "active_scope": {
                "mode": "allowlist",
                "authorized": False,
                "target": "example.com",
                "note": "target example.com is not in the active-scan scope",
            },
            "probe_note": "Active probing skipped: target example.com is not in the active-scan scope",
        }
    )

    result["dns"].update(
        {
            "aaaa": ["2001:db8::10"],
            "mx": ["10 mail.example.com"],
            "caa": ['0 issue "letsencrypt.org"'],
            "txt": ["v=spf1 -all", "atlassian-verification=token"],
            "srv": ["_sip._tcp → 10 5 5060 sip.example.com"],
            "dnssec": "unknown",
            "mail_provider": "腾讯企业邮",
            "ns_provider": "腾讯云 DNSPod",
            "saas": ["Atlassian (TXT)", "Zoom (TXT)"],
            "ptr": ["edge.example.com"],
        }
    )

    base_live = result["live_assets"][0]
    expired = copy.deepcopy(base_live)
    expired.update(
        {
            "url": "https://expired.example.com",
            "host": "expired.example.com",
            "title": "Expired | Example",
            "tls": {
                "expired": True,
                "verified": False,
                "days_left": -12,
                "verification_error": "certificate has expired",
            },
            "security": {"grade": "B"},
        }
    )
    invalid = copy.deepcopy(base_live)
    invalid.update(
        {
            "url": "https://invalid.example.com",
            "host": "invalid.example.com",
            "title": "Invalid TLS | Example",
            "tls": {"verified": False, "verification_error": "self-signed certificate"},
            "security": {"grade": "D"},
        }
    )
    result["live_assets"] = [base_live, expired, invalid]

    rows = [
        _asset(
            host="api.example.com",
            cname=["edge.example.net"],
            tech=["nginx", "PHP"],
            roles=["api"],
            sources=["crt.sh", "fofa"],
            http={"status_code": 200, "title": "API | Example", "server": "nginx"},
            services=[
                {"port": 443, "service": "https", "product": "nginx", "version": "1.24"}
            ],
            device={
                "vendor": "Cisco",
                "model": "C2960S",
                "category": "switch",
                "confidence": "high",
            },
        ),
        _asset(
            host="wild.example.com",
            status="wildcard",
            ips=["198.51.100.20"],
            ports=[],
            roles=[],
            device_note="名字由通配 DNS(*.parent)合成,不是独立主机,未探测",
        ),
        _asset(host="cdn.example.com", device_note="落在 CDN/云厂商 IP 上,型号不可见"),
        _asset(
            host="huawei.example.com",
            roles=["network"],
            device={
                "vendor": "华为",
                "model": "S5735-L48T4X",
                "category": "switch",
                "confidence": "high",
            },
        ),
        _asset(
            host="unchecked.example.com",
            status="unchecked",
            ips=[],
            ports=[],
            device_note="本轮没来得及解析",
        ),
        _asset(
            host="noip.example.com",
            status="unresolved",
            ips=[],
            ports=[],
            device_note="未解析到 IP,无法探测",
        ),
        _asset(
            host="ct.example.com",
            ips=["203.0.113.7"],
            ports=[80, 443],
            device_note="落在通配区地址上,但证书日志见过这个名字,按真名保留",
        ),
        _asset(
            host="noport.example.com",
            ips=["203.0.113.8"],
            ports=[],
            device_note="没有开放端口证据,未做横幅/SNMP",
        ),
        _asset(
            host="nosignal.example.com",
            ips=["203.0.113.9"],
            device_note="横幅与 SNMP 都没有给出厂商特征",
        ),
        _asset(
            host="cloudvm.example.com",
            ips=["203.0.113.10"],
            ports=[22],
            device_note="落在云厂商 IP 上(云主机),看不到硬件型号",
        ),
        _asset(host="mystery.example.com", ips=["203.0.113.11"], device_note=""),
    ]
    result["inventory"] = {
        "total": 5503,
        "rows": rows,
        "truncated": True,
        "devices_identified": 2,
        "wildcard": 1,
        "wildcard_kept": 1,
        "wildcard_zones": [
            {
                "label": "*.example.com",
                "parent": "example.com",
                "zone": "example.com",
                "hit_rate": 1.0,
                "samples": 5,
                "ips": ["198.51.100.20", "198.51.100.21"],
                "ttl": 60,
                "hosts": 3,
                "kept": 1,
            }
        ],
        "note": "showing 11 of 5503 row(s); resolve: stubbed resolve (offline)",
        "ip_intel": {
            "192.0.2.10": {
                "ip": "192.0.2.10",
                "asn": "AS13335",
                "asn_name": "CLOUDFLARENET, US",
                "country": "US",
                "cloud": "Cloudflare",
                "ptr": ["edge.example.com"],
                "internetdb_ports": [80, 443],
            },
            "203.0.113.10": {
                "ip": "203.0.113.10",
                "asn": "AS37963",
                "asn_name": "ALIBABA-CN-NET Hangzhou",
                "country": "CN",
                "cloud": "阿里云",
                "ptr": ["cloudvm.example.com"],
                "internetdb_ports": [22],
            },
        },
    }
    result["whois"] = {
        "domain": "example.com",
        "registrar": "Example Registrar LLC",
        "registrant": "Example Registrant",
        "created": "2015-04-09",
        "expires": "2025-12-19",
        "expires_in_days": -13,
        "statuses": ["clientTransferProhibited"],
        "nameservers": ["ns1.example.net"],
        "source": "rdap:rdap.verisign.com",
        "abuse_email": "abuse@example.com",
        "note": "Registrar data is shown as evidence.",
    }
    result["enrichment"] = {
        "identity": {
            "usernames": ["example", "example_sec"],
            "sites_checked": 3,
            "accounts": [
                {
                    "username": "example",
                    "platform": "GitHub",
                    "url": "https://github.com/example",
                },
                {
                    "username": "example_sec",
                    "platform": "GitLab",
                    "url": "https://gitlab.com/example_sec",
                },
            ],
            "note": "A hit only shows that the username exists on the platform.",
        }
    }
    return payload


def test_default_markdown_is_unchanged_and_chinese():
    text = export_service.render_markdown(PAYLOAD)
    gold = json.loads(_GOLD.read_text(encoding="utf-8"))["full"]["md"]

    assert text == gold
    assert "# ReconifyX 扫描报告" in text
    assert "## 概览" in text
    assert export_service.render_markdown(PAYLOAD, lang="zh") == text
    assert export_service.render_markdown(PAYLOAD, lang=" zh ") == text


def test_english_markdown_has_no_cjk_on_rich_payload():
    payload = _rich_payload()
    text = export_service.render_markdown(payload, lang="en")

    matches = _CJK_RE.findall(text)
    assert not matches, f"English Markdown still contains CJK: {matches[:20]}"
    for heading in (
        "# ReconifyX Scan Report",
        "## Overview",
        "## Risk list",
        "## Domain registration (WHOIS)",
        "## DNS records",
        "## DNS details",
        "## Subdomain takeover",
        "## Live assets",
        "## Inventory",
        "## Wildcard DNS",
        "## Host model / device",
        "## IP profile",
        "## Email spoofing risk",
        "## Brand / identity surface (leads)",
        "## Source health",
    ):
        assert heading in text
    # 标题、正文、截断提示与页脚都走英文;已知中文厂商 / 服务商也要换掉。
    assert "Deep scan: all collection budgets were raised." in text
    assert "Active probing skipped: target example.com is not in the active-scan scope" in text
    assert "truncated; 11 rows listed" in text
    assert "Inventory itself was truncated (5503 host(s) total)" in text
    assert "see json/csv for the full data" in text
    assert "Huawei" in text and "Alibaba Cloud" in text
    assert "Tencent Exmail" in text and "Tencent Cloud DNSPod" in text
    assert "Valid (120d)" in text and "Expired" in text and "Verification failed" in text
    assert "Generated by [ReconifyX]" in text
    assert "authorized to test" in text
    assert payload["result"]["inventory"]["rows"]  # 确认用的是上面的富 payload


def test_english_render_returns_english_markdown():
    payload = _rich_payload()
    content, media_type, ext = export_service.render("md", payload, lang="en")

    assert content == export_service.render_markdown(payload, lang="en")
    assert content.startswith("# ReconifyX Scan Report — `example.com`")
    assert "## Overview" in content
    assert not _CJK_RE.search(content)
    assert ext == "md"
    assert media_type == "text/markdown; charset=utf-8"


def test_csv_and_json_ignore_language():
    payload = _rich_payload()

    assert export_service.render("csv", payload, lang="en") == export_service.render(
        "csv", payload
    )
    assert export_service.render("json", payload, lang="en") == export_service.render(
        "json", payload
    )
    assert export_service.render("csv", payload, lang="en")[0] == export_service.render_csv(payload)
    assert export_service.render("json", payload, lang="en")[0] == export_service.render_json(payload)
    # CSV / JSON 是机器可读快照:传英文也只改变 Markdown。
    assert export_service.render("csv", payload, lang="en")[0].startswith("\ufeff")
    assert "ReconifyX 扫描报告" not in export_service.render("json", payload, lang="en")[0]


@pytest.mark.parametrize("lang", [None, "", "zh", " ZH ", "fr", "en-US"])
def test_unknown_language_falls_back_to_chinese(lang):
    assert export_service.render_markdown(PAYLOAD, lang=lang) == export_service.render_markdown(
        PAYLOAD
    )


@pytest.mark.parametrize("lang", ["en", " EN ", "En"])
def test_english_language_code_is_trimmed_and_case_insensitive(lang):
    assert export_service.render_markdown(PAYLOAD, lang=lang) == export_service.render_markdown(
        PAYLOAD, lang="en"
    )


@pytest.mark.parametrize("note, expected", _DEVICE_NOTES)
def test_known_device_notes_are_translated_in_model_reason_aggregation(note, expected):
    payload = _payload_119([_asset(host="host.example.com", device_note=note)])
    text = export_service.render_markdown(payload, lang="en")

    assert expected in text
    assert f"{expected} ×1" in text
    assert not _CJK_RE.search(text)
    if note:
        assert note not in text


def test_english_truncation_messages_are_translated():
    rows = [
        _asset(
            host=f"host{index:03d}.example.com",
            ips=[f"192.0.2.{index % 250 + 1}"],
            http={"title": f"T{index}", "server": "nginx"},
        )
        for index in range(70)
    ]
    inventory_text = export_service.render_markdown(_payload_119(rows), lang="en")
    assert "Showing the first 60 rows of 70" in inventory_text
    assert "see json/csv for the full data" in inventory_text
    assert not _CJK_RE.search(inventory_text)

    devices = [
        _asset(
            host=f"r{index}.example.com",
            device={
                "vendor": "Cisco",
                "model": f"C{index}",
                "category": "switch",
                "confidence": "high",
            },
        )
        for index in range(35)
    ]
    devices_text = export_service.render_markdown(
        _payload_119(devices, devices_identified=35), lang="en"
    )
    assert "Showing the first 30 rows of 35; see json/csv for the full data" in devices_text
    assert not _CJK_RE.search(devices_text)

    intel = {
        f"192.0.2.{index}": {"ip": f"192.0.2.{index}", "asn": f"AS{index}", "country": "US"}
        for index in range(1, 31)
    }
    intel_text = export_service.render_markdown(
        _payload_119([_asset()], ip_intel=intel), lang="en"
    )
    assert "Showing the first 25 of 30 IPs" in intel_text
    assert not _CJK_RE.search(intel_text)

    live = [
        {
            "url": f"https://h{index}.example.com",
            "host": f"h{index}.example.com",
            "status_code": 200,
            "title": f"Host {index}",
            "server": "nginx",
            "tls": {"verified": True, "days_left": 30},
            "security": {"grade": "A"},
        }
        for index in range(51)
    ]
    payload = copy.deepcopy(PAYLOAD)
    payload["result"]["live_assets"] = live
    live_text = export_service.render_markdown(payload, lang="en")
    assert "*(See the CSV / JSON export for the other 1 row(s))*" in live_text
    assert not _CJK_RE.search(live_text)


def test_english_empty_inventory_and_failed_whois_are_translated():
    text = export_service.render_markdown(_payload_119([]), lang="en")
    assert "*No hosts to show this round (the inventory is empty).*" in text
    assert not _CJK_RE.search(text)

    payload = _payload_119([_asset()])
    payload["result"]["whois"] = {"domain": "corp.example.com", "source": "none"}
    whois_text = export_service.render_markdown(payload, lang="en")
    assert "Lookup failed" in whois_text
    assert "Neither RDAP nor WHOIS returned usable fields" in whois_text
    assert not _CJK_RE.search(whois_text)
