"""资产清单组装:一行一台主机,缺什么都要说清楚。

这些用例刻意只喂 schema 对象,不喂 SimpleNamespace —— 清单的每一列都来自
app/schemas/scan.py,用真对象才能抓到 schema 漂移(比如 Inventory 新加的
ip_intel)。零网络零 IO:这个模块本身不发包,所以没有需要打桩的外部依赖。
"""

from types import SimpleNamespace as NS

from app.core.config import get_settings
from app.schemas.scan import (
    AssetRecord,
    DeviceInfo,
    HostHttp,
    IpIntel,
    LiveAsset,
    SecurityHeaders,
    ServiceBanner,
    TlsInfo,
)
from app.services.deep import inventory
from app.services.deep.resolve import (
    STATUS_NXDOMAIN,
    STATUS_RESOLVED,
    STATUS_UNCHECKED,
    STATUS_UNRESOLVED,
    HostResolution,
)

# ==================== 夹具 ====================


def _settings(rows=800):
    """Settings 替身:本模块只读 INVENTORY_MAX_ROWS 这一项配置。"""
    return NS(INVENTORY_MAX_ROWS=rows)


def _resolution(host, status=STATUS_RESOLVED, ips=(), cname=()):
    return HostResolution(host=host, status=status, ips=list(ips), cname=list(cname))


def _intel(ip, ports=(), cloud=None):
    return IpIntel(ip=ip, internetdb_ports=list(ports), cloud=cloud)


def _live(url, host="", status_code=200, title=None, server=None, tech=(),
          tls=None, powered_by=None, security=None):
    return LiveAsset(
        url=url,
        host=host,
        status_code=status_code,
        title=title,
        server=server,
        tech=list(tech),
        tls=tls,
        powered_by=powered_by,
        security=security,
    )


def _device(vendor="Cisco", model="C2960S", category="switch"):
    return DeviceInfo(
        vendor=vendor,
        model=model,
        category=category,
        confidence="high",
        evidence=["snmp sysDescr: Cisco IOS Software, C2960S Software"],
    )


def _build(**overrides):
    kwargs = {
        "domain": "example.com",
        "subdomains": [],
        "assets": [],
        "live_assets": [],
        "resolutions": {},
        "ip_intel": {},
        "settings": _settings(),
    }
    kwargs.update(overrides)
    return inventory.build(**kwargs)


# ==================== 空输入与缺输入 ====================


def test_empty_input_is_an_empty_inventory_not_an_error():
    inv = _build()
    assert inv.total == 0
    assert inv.rows == []
    assert inv.truncated is False
    assert (inv.resolved, inv.unresolved, inv.nxdomain, inv.unchecked, inv.wildcard) == (0, 0, 0, 0, 0)
    assert (inv.ips_total, inv.devices_identified, inv.cdn_hosts) == (0, 0, 0)
    assert inv.ip_intel == {}
    assert "no host" in inv.note


def test_every_missing_input_is_tolerated():
    """所有输入都可能缺失:被动阶段没跑解析、画像被关、横幅被授权闸挡住。"""
    inv = _build(
        domain="",
        subdomains=None,
        assets=None,
        live_assets=None,
        resolutions=None,
        ip_intel=None,
        services_by_host=None,
        devices_by_host=None,
        host_sources=None,
    )
    assert inv.total == 0
    assert inv.rows == []
    assert inv.note


def test_subdomains_without_resolution_are_unchecked_not_unresolved():
    """没查 ≠ 查了没有:预算用完必须显示"没查",否则资产看起来像消失了。"""
    inv = _build(subdomains=["a.example.com", "b.example.com"])
    assert inv.total == 2
    assert inv.unchecked == 2
    assert (inv.resolved, inv.unresolved, inv.nxdomain) == (0, 0, 0)
    for row in inv.rows:
        assert row.status == STATUS_UNCHECKED
        assert row.ips == []
        assert row.cname == []
        assert row.device_note == "本轮没来得及解析"
    assert "showing 2 of 2 row(s)" in inv.note


# ==================== 状态与计数一致性 ====================


def test_resolved_nxdomain_and_unchecked_are_counted_separately():
    subdomains = [
        "www.example.com",
        "dead.example.com",
        "gone.example.com",
        "queued.example.com",
    ]
    inv = _build(
        subdomains=subdomains,
        resolutions={
            "www.example.com": _resolution("www.example.com", ips=["192.0.2.10"]),
            "dead.example.com": _resolution("dead.example.com", status=STATUS_UNRESOLVED),
            "gone.example.com": _resolution("gone.example.com", status=STATUS_NXDOMAIN),
            # queued.example.com 不传:本轮没轮到它
        },
    )
    assert (inv.resolved, inv.unresolved, inv.nxdomain, inv.unchecked, inv.wildcard) == (1, 1, 1, 1, 0)
    assert inv.resolved + inv.unresolved + inv.nxdomain + inv.unchecked + inv.wildcard == inv.total
    assert inv.total == len(subdomains)

    rows = {row.host: row for row in inv.rows}
    assert rows["www.example.com"].ips == ["192.0.2.10"]
    assert rows["dead.example.com"].device_note == "未解析到 IP,无法探测"
    assert rows["gone.example.com"].device_note == "未解析到 IP,无法探测"
    assert rows["queued.example.com"].status == STATUS_UNCHECKED


def test_unknown_status_folds_into_unchecked_so_counts_still_add_up():
    """留一个未知状态,界面上就会出现"总数 5503、五个数只加到 5500"。"""
    broken = _resolution("a.example.com")
    broken.status = "weird"
    inv = _build(subdomains=["a.example.com"], resolutions={"a.example.com": broken})
    assert inv.rows[0].status == STATUS_UNCHECKED
    assert inv.unchecked == 1
    assert inv.total == 1


def test_duplicate_and_blank_names_are_collapsed_once():
    inv = _build(
        subdomains=["a.example.com", "A.EXAMPLE.COM.", "", "b.example.com"],
        resolutions={"a.example.com": _resolution("a.example.com", ips=["192.0.2.1"])},
    )
    assert inv.total == 2  # 一台主机只能有一行
    assert inv.resolved + inv.unresolved + inv.nxdomain + inv.unchecked + inv.wildcard == inv.total
    assert "2 duplicate/blank name(s) collapsed" in inv.note


# ==================== 端口 ====================


def test_multiple_ips_merge_ports_from_every_source():
    inv = _build(
        subdomains=["api.example.com"],
        resolutions={
            "api.example.com": _resolution("api.example.com", ips=["192.0.2.1", "192.0.2.2"])
        },
        assets=[
            AssetRecord(ip="192.0.2.1", ports=[443, 80]),
            AssetRecord(ip="192.0.2.2", ports=[8080, 443]),
        ],
        ip_intel={"192.0.2.2": _intel("192.0.2.2", ports=[22, 8080])},
    )
    row = inv.rows[0]
    assert row.ips == ["192.0.2.1", "192.0.2.2"]
    assert row.ports == [22, 80, 443, 8080]  # 并集、去重、升序
    assert inv.ips_total == 2
    # 有端口但没有一条横幅能定性
    assert row.device_note == "横幅与 SNMP 都没有给出厂商特征"


def test_internetdb_ports_join_the_row_ports():
    inv = _build(
        subdomains=["mail.example.com"],
        resolutions={"mail.example.com": _resolution("mail.example.com", ips=["192.0.2.3"])},
        assets=[AssetRecord(ip="192.0.2.3", ports=[25, 443])],
        ip_intel={"192.0.2.3": _intel("192.0.2.3", ports=[22, 443, 587])},
    )
    assert inv.rows[0].ports == [22, 25, 443, 587]


def test_service_banners_are_kept_and_their_ports_count_as_known():
    """横幅是"端口开着"的硬证据,否则会出现"有横幅却说没有端口证据"的自相矛盾。"""
    banner = ServiceBanner(port=22, service="ssh", product="OpenSSH", version="8.9")
    inv = _build(
        subdomains=["ssh.example.com"],
        resolutions={"ssh.example.com": _resolution("ssh.example.com", ips=["192.0.2.50"])},
        services_by_host={"ssh.example.com": [banner]},
    )
    row = inv.rows[0]
    assert row.ports == [22]
    assert [item.service for item in row.services] == ["ssh"]
    assert row.device_note == "横幅与 SNMP 都没有给出厂商特征"


# ==================== HTTP 观测 ====================


def test_live_asset_without_host_is_matched_by_url():
    cert = TlsInfo(host="app.example.com", verified=True, issuer="Let's Encrypt")
    inv = _build(
        subdomains=["app.example.com", "other.example.com"],
        resolutions={
            "app.example.com": _resolution("app.example.com", ips=["192.0.2.5"]),
            "other.example.com": _resolution("other.example.com", ips=["192.0.2.6"]),
        },
        live_assets=[
            _live(
                "https://app.example.com/login",
                host="",
                title="App",
                server="nginx",
                tech=["nginx", "React"],
                tls=cert,
                powered_by="PHP/8.1",
                security=SecurityHeaders(grade="C"),
            ),
            # 探活见过但不在子域清单里的主机不构成新的一行
            _live("https://ghost.example.com/", host="", title="Ghost"),
        ],
    )
    rows = {row.host: row for row in inv.rows}
    app = rows["app.example.com"]
    assert app.http is not None
    assert app.http.url == "https://app.example.com/login"
    assert app.http.title == "App"
    assert app.http.server == "nginx"
    assert app.http.powered_by == "PHP/8.1"
    assert app.http.grade == "C"
    assert app.tech == ["nginx", "React"]
    assert app.tls is not None
    assert app.tls.issuer == "Let's Encrypt"
    assert app.device_note == "没有开放端口证据,未做横幅/SNMP"
    assert rows["other.example.com"].http is None
    assert "ghost.example.com" not in rows


def test_http_picks_https_and_merges_tech_across_observations():
    inv = _build(
        subdomains=["www.example.com"],
        resolutions={"www.example.com": _resolution("www.example.com", ips=["192.0.2.11"])},
        live_assets=[
            _live("http://www.example.com/", host="www.example.com", title="Plain"),
            _live(
                "https://www.example.com/",
                host="www.example.com",
                title="Secure",
                tech=["nginx"],
                tls=TlsInfo(host="www.example.com", verified=True),
            ),
        ],
    )
    row = inv.rows[0]
    assert row.http is not None
    assert row.http.url == "https://www.example.com/"
    assert row.tech == ["nginx"]
    assert row.tls is not None


# ==================== 型号说明 ====================


def test_device_note_for_covers_the_six_branches():
    assert inventory.device_note_for(device=_device()) == ""
    assert (
        inventory.device_note_for(device=None, status=STATUS_UNCHECKED)
        == "本轮没来得及解析"
    )
    assert (
        inventory.device_note_for(device=None, status=STATUS_UNRESOLVED)
        == "未解析到 IP,无法探测"
    )
    assert (
        inventory.device_note_for(device=None, status=STATUS_NXDOMAIN)
        == "未解析到 IP,无法探测"
    )
    assert (
        inventory.device_note_for(device=None, cloud="Cloudflare", ports=[443])
        == "落在 CDN/云厂商 IP 上,型号不可见"
    )
    assert (
        inventory.device_note_for(device=None, ports=[], status=STATUS_RESOLVED)
        == "没有开放端口证据,未做横幅/SNMP"
    )
    assert (
        inventory.device_note_for(device=None, ports=[22, 443])
        == "横幅与 SNMP 都没有给出厂商特征"
    )


def test_device_present_empties_device_note_and_adds_network_role():
    inv = _build(
        subdomains=["sw1.example.com"],
        resolutions={"sw1.example.com": _resolution("sw1.example.com", ips=["192.0.2.7"])},
        ip_intel={"192.0.2.7": _intel("192.0.2.7", ports=[22, 161])},
        devices_by_host={"sw1.example.com": _device()},
    )
    row = inv.rows[0]
    assert row.device is not None
    assert row.device.model == "C2960S"
    assert row.device_note == ""
    assert inv.devices_identified == 1
    assert "network" in row.roles


def test_pure_cdn_device_is_not_counted_as_an_identified_device():
    cloud_device = DeviceInfo(
        vendor="Cloudflare",
        model=None,
        category="cdn",
        confidence="medium",
        evidence=["asn: AS13335"],
    )
    inv = _build(
        subdomains=["www.example.com"],
        resolutions={"www.example.com": _resolution("www.example.com", ips=["104.16.0.1"])},
        devices_by_host={"www.example.com": cloud_device},
    )
    assert inv.rows[0].device is not None
    assert inv.rows[0].device_note == ""
    assert inv.devices_identified == 0


def test_build_delegates_device_note_to_the_shared_function(monkeypatch):
    """两处各写一份 if/elif,半年后一定有一处忘了改 —— 这里钉住"只算一次"。"""
    calls = []
    real = inventory.device_note_for

    def spy(**kwargs):
        calls.append(kwargs)
        return real(**kwargs)

    monkeypatch.setattr(inventory, "device_note_for", spy)
    inv = _build(
        subdomains=["www.example.com"],
        resolutions={"www.example.com": _resolution("www.example.com", ips=["104.16.0.1"])},
        ip_intel={"104.16.0.1": _intel("104.16.0.1", ports=[80, 443], cloud="Cloudflare")},
    )
    assert calls
    assert calls[0]["cloud"] == "Cloudflare"
    assert calls[0]["status"] == STATUS_RESOLVED
    assert calls[0]["ports"] == [80, 443]
    assert inv.rows[0].device_note == "落在 CDN/云厂商 IP 上,型号不可见"


# ==================== 角色 ====================


def test_roles_for_label_and_port_rules():
    assert inventory.roles_for("mail.example.com", [], None, [], []) == ["mail"]
    assert inventory.roles_for("db.example.com", [], None, [], []) == ["db"]
    assert inventory.roles_for("x.example.com", [3306, 5432], None, [], []) == ["db"]
    assert inventory.roles_for("x.example.com", [9100], None, [], []) == ["printer"]
    assert inventory.roles_for("x.example.com", [554], None, [], []) == ["camera"]
    assert inventory.roles_for("x.example.com", [445], None, [], []) == ["smb"]
    # 22 + 3389 刻意不给"远程"角色:几乎每台 Linux 都开着 22,标签会因此失去区分度
    assert inventory.roles_for("www.example.com", [22, 3389], None, [], []) == []


def test_roles_for_is_deduplicated_and_sorted():
    roles = inventory.roles_for("mail.example.com", [3306], None, [], [])
    assert roles == ["db", "mail"]
    assert roles == sorted(set(roles))


def test_roles_for_cdn_needs_a_cdn_cname():
    """static.example.com 只是起名习惯;CNAME 才是证据。"""
    assert inventory.roles_for("static.example.com", [], None, [], []) == []
    assert inventory.roles_for("static.example.com", [], None, ["d1.cloudfront.net"], []) == [
        "cdn"
    ]
    inv = _build(
        subdomains=["www.example.com"],
        resolutions={
            "www.example.com": _resolution(
                "www.example.com", ips=["192.0.2.9"], cname=["d111.cloudfront.net"]
            )
        },
    )
    row = inv.rows[0]
    assert "cdn" in row.roles
    # CNAME 不等于 IP 归属:没有 ip_intel 时它不进 cdn_hosts 那个统计
    assert inv.cdn_hosts == 0


def test_roles_for_reads_network_and_camera_hints():
    snmp = ServiceBanner(
        port=161,
        protocol="udp",
        service="snmp",
        banner="Cisco IOS Software, C2960S Software",
        source="snmp",
    )
    assert "network" in inventory.roles_for("core.example.com", [], None, [], [snmp])

    camera = ServiceBanner(port=80, service="http", product="Hikvision", banner="NVR")
    assert "camera" in inventory.roles_for("cam.example.com", [], None, [], [camera])

    http = HostHttp(url="https://r.example.com/", status_code=200, server="RouterOS")
    assert "network" in inventory.roles_for("r.example.com", [], http, [], [])


def test_cloud_marked_ip_adds_cdn_role_and_counts_as_cdn_host():
    inv = _build(
        subdomains=["www.example.com", "mail.example.com"],
        resolutions={
            "www.example.com": _resolution("www.example.com", ips=["104.16.0.1"]),
            "mail.example.com": _resolution("mail.example.com", ips=["192.0.2.60"]),
        },
        ip_intel={
            "104.16.0.1": _intel("104.16.0.1", ports=[80, 443], cloud="Cloudflare"),
        },
    )
    rows = {row.host: row for row in inv.rows}
    assert inv.cdn_hosts == 1
    assert "cdn" in rows["www.example.com"].roles
    assert rows["www.example.com"].device_note == "落在 CDN/云厂商 IP 上,型号不可见"
    assert "cdn" not in rows["mail.example.com"].roles


# ==================== 来源 / IP 画像 / 归一化 ====================


def test_host_sources_default_to_empty():
    inv = _build(
        subdomains=["a.example.com", "b.example.com"],
        host_sources={"a.example.com": ["crt.sh", "subfinder"]},
    )
    rows = {row.host: row for row in inv.rows}
    assert rows["a.example.com"].sources == ["crt.sh", "subfinder"]
    assert rows["b.example.com"].sources == []


def test_ip_intel_is_carried_once_for_joined_lookup():
    inv = _build(
        subdomains=["a.example.com", "b.example.com"],
        resolutions={
            "a.example.com": _resolution("a.example.com", ips=["192.0.2.70"]),
            "b.example.com": _resolution("b.example.com", ips=["192.0.2.70"]),
        },
        ip_intel={"192.0.2.70": _intel("192.0.2.70", ports=[80], cloud="AWS")},
    )
    assert set(inv.ip_intel) == {"192.0.2.70"}
    assert inv.ip_intel["192.0.2.70"].cloud == "AWS"
    assert inv.ips_total == 1  # 两台主机共用一个 IP,只算一个
    assert inv.cdn_hosts == 2


def test_host_names_are_normalized_before_joining():
    inv = _build(
        subdomains=["WWW.Example.COM."],
        resolutions={"www.example.com": _resolution("www.example.com", ips=["192.0.2.80"])},
        devices_by_host={"WWW.EXAMPLE.COM": _device()},
    )
    row = inv.rows[0]
    assert row.host == "www.example.com"
    assert row.ips == ["192.0.2.80"]
    assert row.device is not None


# ==================== 排序与截断 ====================


def test_richer_rows_sort_first():
    subdomains = ["plain.example.com", "web.example.com", "sw.example.com"]
    inv = _build(
        subdomains=subdomains,
        resolutions={host: _resolution(host, ips=[f"192.0.2.{30 + index}"])
                     for index, host in enumerate(subdomains)},
        live_assets=[_live("https://web.example.com/", host="web.example.com", title="Web")],
        devices_by_host={"sw.example.com": _device()},
    )
    assert [row.host for row in inv.rows] == [
        "sw.example.com",
        "web.example.com",
        "plain.example.com",
    ]


def test_ties_are_broken_by_host_name():
    subdomains = ["b.example.com", "a.example.com"]
    inv = _build(
        subdomains=subdomains,
        resolutions={host: _resolution(host, ips=["192.0.2.40"]) for host in subdomains},
    )
    assert [row.host for row in inv.rows] == ["a.example.com", "b.example.com"]


def test_rows_are_truncated_but_counts_cover_every_host(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "INVENTORY_MAX_ROWS", 5)

    subdomains = [f"h{index}.example.com" for index in range(9)]
    resolutions = {
        host: _resolution(host, ips=[f"192.0.2.{index + 1}"])
        for index, host in enumerate(subdomains)
    }
    # 情报最多的两台放在列表末尾:截断必须发生在排序之后,否则它们会被砍掉
    devices = {subdomains[7]: _device(), subdomains[8]: _device()}

    inv = _build(
        subdomains=subdomains,
        resolutions=resolutions,
        devices_by_host=devices,
        settings=settings,
    )
    assert len(inv.rows) == 5
    assert inv.truncated is True
    assert inv.total == 9
    assert inv.resolved + inv.unresolved + inv.nxdomain + inv.unchecked + inv.wildcard == 9
    assert "showing 5 of 9 row(s)" in inv.note
    assert "resolve" not in inv.note
    shown = {row.host for row in inv.rows}
    assert subdomains[7] in shown
    assert subdomains[8] in shown


def test_note_reports_resolve_coverage_when_given():
    inv = _build(
        subdomains=["a.example.com"],
        resolutions={"a.example.com": _resolution("a.example.com", ips=["192.0.2.90"])},
        resolve_note="resolved 1, NXDOMAIN 0 of 1 host(s)",
    )
    assert inv.note == "showing 1 of 1 row(s); resolve: resolved 1, NXDOMAIN 0 of 1 host(s)"


# ==================== 云主机不该被标成 cdn 角色 ====================


def _one_row(cloud):
    return _build(
        subdomains=["app.corp.io"],
        resolutions={"app.corp.io": _resolution("app.corp.io", ips=["192.0.2.10"])},
        ip_intel={"192.0.2.10": _intel("192.0.2.10", cloud=cloud)},
    )


def test_cloud_hosting_does_not_earn_the_cdn_role():
    """云主机上的机器不是 CDN 边缘 —— 打 cdn 角色会让人以为原站被藏起来了。"""
    assert "cdn" not in _one_row("AWS").rows[0].roles


def test_cdn_edge_still_earns_the_cdn_role():
    assert "cdn" in _one_row("Cloudflare").rows[0].roles


def test_cloud_hosting_note_differs_from_cdn_note():
    aws = _one_row("AWS").rows[0]
    cdn = _one_row("Cloudflare").rows[0]
    assert aws.device_note and cdn.device_note
    assert aws.device_note != cdn.device_note
