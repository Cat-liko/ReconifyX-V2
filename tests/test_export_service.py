"""导出:JSON / CSV / Markdown 三种形态的内容正确性与健壮性。"""

import csv
import io
import json
from pathlib import Path

from app.services import export_service

PAYLOAD = {
    "job_id": "abc123",
    "domain": "example.com",
    "plan": "Ultra",
    "plan_key": "ultra",
    "status": "completed",
    "created_at": "2026-01-01T00:00:00Z",
    "finished_at": "2026-01-01T00:01:00Z",
    "elapsed_ms": 60000,
    "from_cache": False,
    "degraded": False,
    "sources": [
        {"name": "crt.sh", "ok": True, "count": 12, "detail": ""},
        {"name": "fofa", "ok": False, "count": 0, "detail": "disabled (no password)"},
    ],
    "result": {
        "total_found": 3,
        "subdomains": ["api.example.com", "example.com", "www.example.com"],
        "total_assets": 1,
        "assets": [{"ip": "192.0.2.10", "hostnames": ["example.com"], "ports": [80, 443]}],
        "dns": {
            "domain": "example.com",
            "a": ["192.0.2.10"],
            "ns": ["ns1.example.net"],
            "soa": "ns1.example.net hostmaster.example.com serial=1",
            "has_spf": True,
            "has_dmarc": True,
            "resolved": True,
        },
        "total_live": 1,
        "live_assets": [
            {
                "url": "https://example.com",
                "host": "example.com",
                "status_code": 200,
                "title": "Example | Domain",
                "server": "nginx",
                "content_type": "text/html",
                "tls": {"verified": True, "subject": "example.com", "issuer": "Test CA",
                        "days_left": 120, "not_after": "2026-05-01T00:00:00Z"},
                "security": {"grade": "C", "score": 64, "findings": [
                    {"code": "CSP_MISSING", "severity": "Warning", "message": "no csp"}]},
            }
        ],
        "probe_complete": True,
        "email_audit": {
            "primary": {"domain": "example.com", "is_spoofable": False, "risk_level": "Secure",
                        "spf_record": "v=spf1 -all", "dmarc_record": "v=DMARC1; p=reject",
                        "dmarc_policy": "reject", "findings": []},
            "subdomain_policy": "reject",
            "total_discovered": 2,
            "total_subdomains_audited": 2,
            "spoofable_subdomains": 1,
            "audit_complete": True,
            "subdomains": [
                {"domain": "api.example.com", "has_own_spf": False, "has_own_mx": False,
                 "is_spoofable": False, "risk_level": "Info", "findings": []},
                {"domain": "www.example.com", "has_own_spf": False, "has_own_mx": True,
                 "is_spoofable": True, "risk_level": "Critical", "findings": []},
            ],
        },
        "takeover": {
            "total_discovered": 2,
            "total_checked": 2,
            "vulnerable_count": 1,
            "takeover_complete": True,
            "findings": [
                {"domain": "www.example.com", "cname_chain": ["old.github.io"],
                 "matched_provider": "GitHub Pages", "matched_fingerprint": "GitHub Pages 404",
                 "is_vulnerable": True, "confidence": "High", "status_code": 404,
                 "evidence": "dangling"},
            ],
        },
        "risk": {
            "risk_score": 42,
            "grade": "C",
            "counts": {"critical": 1, "warning": 1, "info": 0},
            "items": [
                {"code": "TAKEOVER_VULNERABLE", "severity": "Critical", "subject": "www.example.com",
                 "message": "dangling", "count": 1},
            ],
        },
    },
}


def test_json_export_roundtrips():
    text = export_service.render_json(PAYLOAD)
    assert json.loads(text) == PAYLOAD


def test_csv_export_has_bom_and_header():
    text = export_service.render_csv(PAYLOAD)
    assert text.startswith("\ufeff")  # Excel 直接打开不乱码
    rows = list(csv.DictReader(io.StringIO(text[1:])))
    assert len(rows) == 3  # api / example.com / www
    by_host = {row["host"]: row for row in rows}
    assert by_host["example.com"]["ip"] == "192.0.2.10"
    assert by_host["example.com"]["url"] == "https://example.com"
    assert by_host["example.com"]["headers_grade"] == "C"
    assert by_host["www.example.com"]["takeover_confidence"] == "High"
    assert by_host["www.example.com"]["email_risk"] == "Critical"


def test_csv_merges_host_seen_in_multiple_sections():
    rows = list(csv.DictReader(io.StringIO(export_service.render_csv(PAYLOAD)[1:])))
    example = next(row for row in rows if row["host"] == "example.com")
    # 同一个 host 同时出现在 subdomains / live_assets / email primary / assets
    assert example["in_subdomains"] == "yes"
    assert example["status_code"] == "200"
    assert example["email_risk"] == "Secure"


def test_markdown_export_contains_key_sections():
    text = export_service.render_markdown(PAYLOAD)
    assert "# ReconifyX 扫描报告" in text
    assert "`example.com`" in text
    assert "## 概览" in text
    assert "## 风险清单" in text
    assert "## 子域名接管" in text
    assert "## 存活资产" in text
    assert "TAKEOVER_VULNERABLE" in text
    assert "192.0.2.10" in text


def test_markdown_escapes_pipes_in_cells():
    payload = json.loads(json.dumps(PAYLOAD))
    payload["result"]["live_assets"][0]["title"] = "a | b"
    text = export_service.render_markdown(payload)
    assert "a \\| b" in text


def test_markdown_survives_empty_result():
    empty = {"job_id": "x", "domain": "example.com", "plan": "Basic", "result": {}}
    text = export_service.render_markdown(empty)
    assert "## 概览" in text
    assert "example.com" in text


def test_render_dispatches_by_format():
    for fmt, expected_ext in (("json", "json"), ("csv", "csv"), ("md", "md")):
        content, media_type, ext = export_service.render(fmt, PAYLOAD)
        assert content
        assert ext == expected_ext
        assert "charset=utf-8" in media_type


def test_suggested_filename_is_safe_and_ordered():
    name = export_service.suggested_filename(PAYLOAD, "csv")
    assert name.startswith("example.com_Ultra_")
    assert name.endswith(".csv")
    assert ":" not in name and "/" not in name


def test_suggested_filename_sanitizes_hostile_domain():
    payload = dict(PAYLOAD)
    payload["domain"] = "../../etc/passwd"
    name = export_service.suggested_filename(payload, "json")
    assert "/" not in name
    assert not name.startswith(".")


# ==================== 深度情报(1.1.9):资产清单 / WHOIS / DNS 深度 ====================
#
# 这一组的底线有两条,缺一条都算失败:
#   1) 老 payload(1.1.8 及更早,没有 inventory / whois)导出的 CSV 与 MD
#      必须与升级前**逐字节等价** —— fixtures/export_legacy_1_1_8.json 是升级前
#      的代码渲染出来的金样,不是"看起来差不多";
#   2) 新字段全可能是 None / 空列表 / 整个 inventory 为 null,渲染器不许抛异常。

#: 升级前的 20 列,**冻结**在这里。下游脚本按列位置解析,所以这 20 个位置不准动。
_LEGACY_COLUMNS = [
    "host", "ip", "ports", "url", "status_code", "title", "server", "content_type",
    "tls_verified", "tls_subject", "tls_issuer", "tls_days_left", "tls_error",
    "headers_grade", "headers_score", "takeover_confidence", "takeover_provider",
    "email_risk", "in_subdomains", "in_assets",
]

#: 1.1.9 追加的 17 列,顺序也是契约(追加在 in_assets 之后,不重排)。
#:
#: `device_note` 与 `device_model` 是两列而不是一列:型号列只放型号,没识别出型号时
#: 留空,原因写在 note 列。合成一列会让 `COUNTIF(device_model<>"")` 把"没型号"算成
#: "有型号" —— 那是数据集市里最难查的一类统计错误。
_INVENTORY_COLUMNS = [
    "status", "cname", "ips", "device_vendor", "device_model", "device_category",
    "device_confidence", "device_note", "asn", "asn_name", "country", "cloud", "ptr",
    "tech", "roles", "sources", "services",
]

GOLD = Path(__file__).resolve().parent / "fixtures" / "export_legacy_1_1_8.json"


def _gold(name: str) -> dict:
    return json.loads(GOLD.read_text(encoding="utf-8"))[name]


def _csv_rows(payload) -> list:
    return list(csv.DictReader(io.StringIO(export_service.render_csv(payload)[1:])))


def _asset(**overrides) -> dict:
    row = {
        "host": "corp.example.com",
        "status": "resolved",
        "ips": ["192.0.2.10"],
        "cname": [],
        "ports": [443],
        "tech": [],
        "roles": [],
        "sources": [],
        "http": None,
        "services": [],
        "device": None,
        "device_note": "",
    }
    row.update(overrides)
    return row


def _inventory(rows, **overrides) -> dict:
    inventory = {
        "total": len(rows),
        "rows": rows,
        "truncated": False,
        "resolved": len(rows),
        "unresolved": 0,
        "nxdomain": 0,
        "unchecked": 0,
        "ips_total": 1,
        "devices_identified": 0,
        "cdn_hosts": 0,
        "note": "",
        "ip_intel": {},
    }
    inventory.update(overrides)
    return inventory


def _payload_119(rows, **inventory_overrides) -> dict:
    return {
        "job_id": "job-119",
        "domain": "corp.example.com",
        "plan": "Ultra",
        "result": {
            "total_found": 1,
            "subdomains": ["corp.example.com"],
            "total_assets": 0,
            "assets": [],
            "inventory": _inventory(rows, **inventory_overrides),
        },
    }


# ---- 老 payload 的回归底线 ----


def test_csv_columns_are_appended_not_reordered():
    assert export_service._CSV_COLUMNS[:20] == _LEGACY_COLUMNS
    assert export_service._CSV_COLUMNS[20:] == _INVENTORY_COLUMNS


def test_legacy_payload_csv_keeps_old_columns_identical():
    """1.1.8 的 payload:前 20 列**逐格**与升级前相同,新列全空。

    金样是升级前的代码渲染出来的;比较到单元格一级,而不是"看着像"。
    """
    new = list(csv.reader(io.StringIO(export_service.render_csv(PAYLOAD)[1:])))
    old = list(csv.reader(io.StringIO(_gold("full")["csv"][1:])))

    assert new[0] == _LEGACY_COLUMNS + _INVENTORY_COLUMNS
    assert [row[:20] for row in old[1:]] == [row[:20] for row in new[1:]]
    assert all(cell == "" for row in new[1:] for cell in row[20:])
    assert len(old[0]) == 20  # 金样必须是不带新列的那一版


def test_legacy_payload_markdown_is_byte_identical():
    """老 payload 的整份报告必须与升级前一字不差。

    概览里那两行(资产清单 / 识别到型号)因此只能在 inventory 存在时才出现 ——
    否则老报告会凭空多出 "资产清单 0",读起来像"扫了,但什么都没有"。
    """
    assert export_service.render_markdown(PAYLOAD) == _gold("full")["md"]


def test_legacy_payload_has_no_new_sections():
    text = export_service.render_markdown(PAYLOAD)
    for heading in ("## 域名注册(WHOIS)", "## 资产清单", "## 主机型号 / 设备", "## IP 画像", "## DNS 深度"):
        assert heading not in text


# ---- CSV:资产清单合并 ----


def test_csv_merges_inventory_row_into_its_host():
    payload = _payload_119(
        [
            _asset(
                ips=["192.0.2.10"],
                cname=["edge.example.net"],
                tech=["nginx", "PHP"],
                roles=["api"],
                sources=["crt.sh", "fofa"],
                device={
                    "vendor": "Cisco", "model": "C2960S", "category": "switch",
                    "confidence": "high", "evidence": ["snmp sysDescr: Cisco IOS"],
                },
            )
        ],
        ip_intel={
            "192.0.2.10": {
                "ip": "192.0.2.10",
                "asn": "AS13335",
                "asn_name": "CLOUDFLARENET, US",
                "country": "US",
                "cloud": "Cloudflare",
                "ptr": ["edge.corp.example.com"],
            }
        },
    )

    row = _csv_rows(payload)[0]

    assert row["status"] == "resolved"
    assert row["cname"] == "edge.example.net"
    assert row["ips"] == "192.0.2.10"
    assert row["device_vendor"] == "Cisco"
    assert row["device_model"] == "C2960S"
    assert row["device_category"] == "switch"
    assert row["device_confidence"] == "high"
    assert row["asn"] == "AS13335"
    assert row["asn_name"] == "CLOUDFLARENET, US"
    assert row["country"] == "US"
    assert row["cloud"] == "Cloudflare"
    assert row["ptr"] == "edge.corp.example.com"
    assert row["tech"] == "nginx,PHP"
    assert row["roles"] == "api"
    assert row["sources"] == "crt.sh,fofa"


def test_csv_services_lists_one_item_per_banner_capped_at_six():
    banners = [
        {"port": 22, "service": "ssh", "product": "OpenSSH", "version": "8.2"},
        {"port": 3306, "service": "mysql", "product": "MySQL", "version": "5.7.33"},
    ] + [{"port": 1000 + index, "service": "raw"} for index in range(8)]
    payload = _payload_119([_asset(services=banners)])

    cell = _csv_rows(payload)[0]["services"]

    assert cell.startswith("22/ssh:OpenSSH 8.2; 3306/mysql:MySQL 5.7.33")
    assert len(cell.split("; ")) == 6  # 一列里塞 10 条就没法看了


def test_csv_ip_intel_comes_from_the_first_ip_only():
    """多 IP 主机(CDN / 双栈)只取第一个 IP 的画像:一列里塞 JSON 就不是表格了。"""
    payload = _payload_119(
        [_asset(ips=["192.0.2.10", "198.51.100.7"])],
        ip_intel={
            "192.0.2.10": {"ip": "192.0.2.10", "asn": "AS13335", "country": "US"},
            "198.51.100.7": {"ip": "198.51.100.7", "asn": "AS37963", "country": "CN"},
        },
    )

    row = _csv_rows(payload)[0]

    assert row["ips"] == "192.0.2.10,198.51.100.7"  # ip 列仍然全给
    assert row["asn"] == "AS13335"
    assert row["country"] == "US"


def test_csv_writes_why_a_model_is_missing_instead_of_leaving_it_blank():
    """型号列空白会被读成"漏采"。device_note 是"为什么没有型号"的现成答案。"""
    payload = _payload_119(
        [_asset(device=None, device_note="落在 CDN/云厂商 IP 上,型号不可见")]
    )

    row = _csv_rows(payload)[0]

    # 型号列只放型号(没型号就空),原因有自己的一列 —— 否则下游没法只按型号聚合
    assert row["device_model"] == ""
    assert row["device_note"] == "落在 CDN/云厂商 IP 上,型号不可见"
    assert row["device_vendor"] == ""


def test_csv_leaves_ip_intel_blank_when_the_host_has_no_record():
    payload = _payload_119([_asset(ips=["203.0.113.9"])], ip_intel={})

    row = _csv_rows(payload)[0]

    for column in ("asn", "asn_name", "country", "cloud", "ptr"):
        assert row[column] == ""


def test_csv_survives_an_inventory_full_of_nulls():
    """半次写入 / 手改过的 json 里这些键可能全是 null,渲染器不能崩。"""
    payload = {
        "domain": "corp.example.com",
        "plan": "Ultra",
        "result": {
            "inventory": {
                "total": None,
                "rows": [{"host": "corp.example.com", "ips": None, "device": None,
                          "services": None, "http": None}],
                "ip_intel": None,
            },
            "whois": None,
        },
    }

    rows = _csv_rows(payload)

    assert len(rows) == 1
    assert rows[0]["host"] == "corp.example.com"
    assert rows[0]["ips"] == ""


# ---- Markdown:概览 ----


def test_markdown_overview_counts_inventory_and_devices():
    payload = _payload_119([_asset()], total=5503, devices_identified=12)
    text = export_service.render_markdown(payload)

    assert "| 资产清单 | 5503 台 |" in text
    assert "| 识别到型号 | 12 |" in text


def test_markdown_overview_flags_a_truncated_inventory():
    payload = _payload_119([_asset()], total=5503, truncated=True)
    text = export_service.render_markdown(payload)

    assert "| 资产清单 | 5503 台(已截断,共 1 行明细) |" in text


# ---- Markdown:WHOIS ----


def test_markdown_whois_section_lists_registration_fields():
    payload = _payload_119([_asset()])
    payload["result"]["whois"] = {
        "domain": "corp.example.com",
        "registrar": "Example Registrar",
        "registrant": None,
        "created": "2015-04-09",
        "expires": "2027-04-09",
        "expires_in_days": 120,
        "statuses": ["clientTransferProhibited"],
        "nameservers": ["ns1.example.net"],
        "source": "rdap:rdap.verisign.com",
    }

    text = export_service.render_markdown(payload)

    assert "## 域名注册(WHOIS)" in text
    assert "| 注册商 | Example Registrar |" in text
    assert "| 注册人 | - |" in text  # 查了但为空 ≠ 没查
    assert "| 距到期天数 | 120 天 |" in text
    assert "| 状态 | clientTransferProhibited |" in text
    assert "| NS | ns1.example.net |" in text
    assert "| 数据来源 | rdap:rdap.verisign.com |" in text


def test_markdown_marks_an_expired_domain():
    payload = _payload_119([_asset()])
    payload["result"]["whois"] = {
        "domain": "corp.example.com",
        "expires": "2026-12-01",
        "expires_in_days": -13,
        "source": "whois:whois.iana.org",
    }

    text = export_service.render_markdown(payload)

    assert "**已过期**" in text
    assert "过期 13 天" in text


def test_markdown_whois_reports_a_failed_lookup():
    """查不到**不是**"没有注册信息"。静默跳过会让读者以为这个域没有 WHOIS。"""
    payload = _payload_119([_asset()])
    payload["result"]["whois"] = {
        "domain": "corp.example.com",
        "source": "none",
        "error": "rdap: timeout after 8s",
    }

    text = export_service.render_markdown(payload)

    assert "## 域名注册(WHOIS)" in text
    assert "查询失败" in text
    assert "rdap: timeout after 8s" in text


# ---- Markdown:资产清单 / 设备 / IP 画像 ----


def test_markdown_inventory_table_lists_hosts_and_caps_at_sixty():
    rows = [
        _asset(
            host=f"host{index:03d}.corp.example.com",
            ips=[f"192.0.2.{index % 250 + 1}"],
            ports=[443],
            http={"url": "https://x", "status_code": 200, "title": f"T{index}"},
            roles=["api"],
        )
        for index in range(70)
    ]
    text = export_service.render_markdown(_payload_119(rows))

    assert "## 资产清单" in text
    assert "| 主机 | IP | 端口 | 型号 | 类别 | 标题/Server | 角色 |" in text
    assert "host000.corp.example.com" in text
    assert "host059.corp.example.com" in text
    assert "host060.corp.example.com" not in text  # 第 61 行起不展示
    assert "仅显示前 60 行 / 共 70 行" in text
    assert "完整数据见 json/csv" in text


def test_markdown_inventory_mentions_row_cap_of_the_inventory_itself():
    payload = _payload_119([_asset()], total=5503, truncated=True)
    text = export_service.render_markdown(payload)

    assert "清单本身已截断(全量 5503 台)" in text


def test_markdown_inventory_carries_the_coverage_note():
    payload = _payload_119(
        [_asset()], note="showing 800 of 5503 row(s); resolve: 1200 resolved"
    )
    text = export_service.render_markdown(payload)

    assert "showing 800 of 5503 row(s)" in text


def test_markdown_survives_an_empty_inventory():
    text = export_service.render_markdown(_payload_119([]))

    assert "## 资产清单" in text
    assert "本轮没有可展示的主机" in text


def test_markdown_device_section_explains_missing_models():
    rows = [
        _asset(
            host="r1.corp.example.com",
            device={"vendor": "Cisco", "model": "C2960S", "category": "switch",
                    "confidence": "high", "evidence": ["snmp sysDescr: Cisco IOS"]},
        ),
        _asset(host="cdn.corp.example.com", device_note="落在 CDN/云厂商 IP 上,型号不可见"),
        _asset(host="api.corp.example.com", device_note="横幅与 SNMP 都没有给出厂商特征"),
    ]
    text = export_service.render_markdown(_payload_119(rows, devices_identified=1))

    assert "## 主机型号 / 设备" in text
    assert "| 主机 | 厂商 | 型号 | 类别 | 置信度 |" in text
    assert "Cisco" in text and "C2960S" in text
    # 没识别的主机不能被塞进型号表,但"为什么没有"必须写在表下
    assert "未识别型号 2 台" in text
    assert "落在 CDN/云厂商 IP 上,型号不可见" in text
    assert "型号由 SNMP/CPE/横幅/响应头推断,置信度 low 的行仅供参考" in text


def test_markdown_device_section_caps_at_thirty_rows():
    rows = [
        _asset(
            host=f"r{index}.corp.example.com",
            device={"vendor": "Cisco", "model": f"C{index}", "category": "switch",
                    "confidence": "high", "evidence": ["snmp sysDescr: Cisco IOS"]},
        )
        for index in range(35)
    ]
    text = export_service.render_markdown(_payload_119(rows, devices_identified=35))
    # 只看「主机型号 / 设备」段:这些主机在「资产清单」段里当然也会出现
    section = text.split("## 主机型号 / 设备", 1)[1].split("\n## ", 1)[0]

    assert "r29.corp.example.com" in section
    assert "r30.corp.example.com" not in section
    assert "仅显示前 30 行 / 共 35 行" in section


def test_markdown_ip_intel_section_marks_third_party_ports():
    payload = _payload_119(
        [_asset(ips=["192.0.2.10"])],
        ip_intel={
            "192.0.2.10": {
                "ip": "192.0.2.10",
                "asn": "AS13335",
                "asn_name": "CLOUDFLARENET, US",
                "country": "US",
                "cloud": "Cloudflare",
                "ptr": ["edge.corp.example.com"],
                "internetdb_ports": [80, 443],
            }
        },
    )

    text = export_service.render_markdown(payload)

    assert "## IP 画像" in text
    assert "| IP | ASN | 国家 | 云/CDN | PTR | 第三方端口 |" in text
    assert "AS13335" in text
    assert "Cloudflare" in text
    assert "第三方端口来自 Shodan InternetDB,非本次扫描结果" in text


def test_markdown_ip_intel_section_caps_at_twenty_five_rows():
    intel = {
        f"192.0.2.{index}": {"ip": f"192.0.2.{index}", "asn": f"AS{index}", "country": "US"}
        for index in range(1, 31)
    }
    text = export_service.render_markdown(_payload_119([_asset()], ip_intel=intel))

    assert "仅显示前 25 个 IP / 共 30 个" in text


# ---- Markdown:DNS 深度 ----


def test_markdown_dns_depth_shows_only_the_values_that_exist():
    payload = _payload_119([_asset()])
    payload["result"]["dns"] = {
        "domain": "corp.example.com",
        "resolved": True,
        "srv": ["_sip._tcp → 10 5 5060 sip.corp.example.com"],
        "dnssec": "unsigned",
        "mail_provider": "Microsoft 365",
        "ns_provider": "Cloudflare",
        "saas": ["Atlassian (TXT)", "Zoom (TXT)"],
    }

    text = export_service.render_markdown(payload)

    assert "## DNS 深度" in text
    assert "_sip._tcp → 10 5 5060 sip.corp.example.com" in text
    assert "| DNSSEC | unsigned |" in text
    assert "| 邮件服务商 | Microsoft 365 |" in text
    assert "| DNS 托管商 | Cloudflare |" in text
    assert "Atlassian (TXT)" in text
    # 没查到的项不写空行
    assert "| 反解(PTR) |" not in text


def test_markdown_explains_dnssec_unknown():
    """unknown 是"没查到",不是"没启用" —— 少这一句,一次解析器抽风就会被读成定论。"""
    payload = _payload_119([_asset()])
    payload["result"]["dns"] = {"domain": "corp.example.com", "dnssec": "unknown"}

    text = export_service.render_markdown(payload)

    assert "unknown(没查到,不等于未启用)" in text


def test_markdown_has_no_dns_depth_section_for_a_shallow_dns_result():
    """1.1.8 的 DNS 结果只有 A/NS/MX/TXT,不能凭空长出「DNS 深度」段。"""
    text = export_service.render_markdown(PAYLOAD)  # PAYLOAD 里的 dns 就是老结构

    assert "## DNS 深度" not in text
