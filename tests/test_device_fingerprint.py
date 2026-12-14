"""设备型号指纹:证据 → (厂商, 型号, 类别, 置信度, 证据行)。

为什么这个文件的测试比被测模块的注释还长
----------------------------------------
这个模块是整条链路里**唯一一个"猜"**的环节,而且它的输出会被用户直接当成结论拿去
对固件公告、对 EOL。所以这里不测"函数被调用过",而是把结论逐条钉死:

  1) 文档给的 17 条真实 sysDescr,每一条都断言 vendor / model / category / os ——
     它们覆盖了"能读出型号"和"只能读出厂商"两类结局,后者正是这个模块的态度;
  2) CPE 的三种 class(h / a / o)必须给出不同结局,否则一台戴尔服务器会被
     读成"Apache 设备";
  3) 每一档证据的**置信度上限**单独断言:Server 头只能给 medium、端口只能给 low,
     这两条一旦被"优化"掉,前端那套颜色区分就失去意义了;
  4) 反过来也测:没有任何信号时必须是 None,不是空壳。这是最容易在重构里丢掉的
     语义,而它决定用户看到"未识别"还是"识别过但什么都没有"。

本文件零网络:被测函数是纯 CPU 的。
"""

import re

import pytest

from app.schemas.scan import ServiceBanner
from app.services.deep.device import (
    _CATEGORY_BY_MODEL,
    _MODEL_RULES,
    _OS_RULES,
    _PORTS_CATEGORY,
    _SSH_RULES,
    _VENDOR_RULES,
    identify,
)

# 结果类别必须落在 schema 声明的集合里(前端按这个集合选图标)
_ALLOWED_CATEGORIES = {
    "router",
    "switch",
    "firewall",
    "nas",
    "camera",
    "printer",
    "ipmi",
    "ups",
    "pbx",
    "iot",
    "server",
    "cdn",
    "appliance",
}

# 文档「厂商表」一节列出的厂商(顺序无关)。少一个就说明表被删瘦了。
_REQUIRED_VENDORS = {
    "Cisco",
    "Cisco Meraki",
    "华为",
    "H3C",
    "Ruijie",
    "Juniper",
    "MikroTik",
    "Ubiquiti",
    "TP-Link",
    "Netgear",
    "D-Link",
    "Zyxel",
    "ASUS",
    "Linksys",
    "Aruba",
    "Ruckus",
    "Extreme",
    "Fortinet",
    "SonicWall",
    "Palo Alto",
    "Check Point",
    "Sophos",
    "WatchGuard",
    "pfSense",
    "OPNsense",
    "Sangfor",
    "Hillstone",
    "Topsec",
    "DPtech",
    "NSFOCUS",
    "Venustech",
    "F5",
    "Citrix",
    "A10",
    "Radware",
    "Barracuda",
    "Imperva",
    "Synology",
    "QNAP",
    "TrueNAS",
    "Western Digital",
    "Drobo",
    "NetApp",
    "HPE",
    "Dell",
    "Supermicro",
    "Lenovo",
    "IBM",
    "APC",
    "Eaton",
    "Raritan",
    "Vertiv",
    "HP",
    "Canon",
    "Xerox",
    "Epson",
    "Brother",
    "Ricoh",
    "Kyocera",
    "Konica Minolta",
    "Lexmark",
    "Zebra",
    "Hikvision",
    "Dahua",
    "Uniview",
    "Axis",
    "Hanwha",
    "Foscam",
    "Reolink",
    "Avigilon",
    "Mitel",
    "Yealink",
    "Grandstream",
    "Avaya",
    "Polycom",
    "Asterisk",
    "VMware",
    "Proxmox",
}


def _one(**kwargs):
    """跑一次 identify 并断言"必须给出结论"。失败信息里带上入参,省一次调试。"""
    info = identify(**kwargs)
    assert info is not None, f"identify({kwargs!r}) 应该给出结论,实际是 None"
    return info


# ==================== 1) sysDescr:文档给的 17 条真实样例 ====================
#
# 每条都是 (sysDescr, 厂商, 型号, 类别, 系统版本)。**型号是 None 的那 8 条不是漏了**,
# 而是这些描述串里确实没有厂商专属的型号写法(见每行后面的说明)—— 这时候
# vendor 有值、model 留空,才是"识别到厂商但型号不敢猜"的正确表达。

SYSDESCR_CASES = [
    (
        "Cisco IOS Software, C2960S Software (C2960S-UNIVERSALK9-M), "
        "Version 15.2(2)E9, RELEASE SOFTWARE (fc1)",
        "Cisco",
        "C2960S",
        "switch",
        "IOS 15.2(2)E9",
    ),
    (
        "Cisco IOS Software, C1111-8P Software (C1111-8P-UNIVERSALK9-M), Version 17.03.04",
        "Cisco",
        "C1111-8P",
        "router",
        "IOS 17.03.04",
    ),
    # ASA 的描述串里没有型号(型号在 webserver 标题 / 证书里),但 "Adaptive Security
    # Appliance" 本身就是防火墙产品线的名字 —— 类别可以给,型号不能编。
    ("Cisco Adaptive Security Appliance Version 9.12(4)6", "Cisco", None, "firewall", "ASA 9.12(4)6"),
    # NX-OS 写的是小写 n9000,型号正则按忽略大小写匹配后还原成 N9000。
    ("Cisco NX-OS(tm) n9000, Software (n9000-dk9), Version 9.3(8)", "Cisco", "N9000", "switch", "NX-OS 9.3(8)"),
    (
        "Huawei Versatile Routing Platform Software VRP (R) software, "
        "Version 5.170 (S5735-L48T4X V200R019C10SPC500)",
        "华为",
        "S5735-L48T4X",
        "switch",
        "VRP 5.170",
    ),
    # 只有产品线名,没有型号、也推不出类别(华为同时卖路由/交换/防火墙)。
    ("Huawei Integrated Access Software", "华为", None, None, None),
    # Comware 跑在交换机/路由器/防火墙上,描述串里没有型号,所以类别留 None。
    ("H3C Comware Software, Version 7.1.070, Release 3509P02", "H3C", None, None, "Comware 7.1.070"),
    # 大小写敏感的型号:RB4011iGS+ 不能被"顺手转大写"。
    ("RouterOS RB4011iGS+ (C) 1999-2021 MikroTik", "MikroTik", "RB4011iGS+", "router", None),
    ("RouterOS 6.47.10 (stable)", "MikroTik", None, "router", "RouterOS 6.47.10"),
    ("Juniper Networks, Inc. junos 20.4R3.8 MX480", "Juniper", "MX480", "router", "Junos 20.4R3.8"),
    ("FortiGate-100D v5.6.9,build 1910 (GA)", "Fortinet", "FortiGate-100D", "firewall", "FortiOS 5.6.9"),
    # "DVR" 是设备**类别**,不是型号;Hikvision 的型号形如 DS-2CD2T47G2-L。
    ("Linux DVR 3.10.0 (Hikvision)", "Hikvision", None, "camera", None),
    # 这是 APC 的网络管理卡的自述,卡没有型号可给(UPS 本体型号不在这条串里)。
    ("APC Web/SNMP Management Card (MB:v3.9.3 PF:v6.5.6)", "APC", None, "ups", None),
    ("Synology DiskStation DS920+ DSM 7.1-42661", "Synology", "DS920+", "nas", "DSM 7.1-42661"),
    # "HP ETHERNET MULTI-ENVIRONMENT" 是 JetDirect 打印服务器的自述:厂商能定,
    # 型号不能 —— 而 HP 这个品牌本身就横跨打印机与服务器,类别靠这条签名才能给对。
    ("HP ETHERNET MULTI-ENVIRONMENT,SN:xxx,FN:xxx,SVCID:xxx", "HP", None, "printer", None),
    # iDRAC 后面的 4.6.0.0 是固件版本,不是型号(iDRAC7/8/9 才连写),所以 model=None。
    ("Linux iDRAC 4.6.0.0", "Dell", None, "ipmi", None),
    (
        "SonicWALL NSA 2600 (SonicOS Enhanced 6.5.4.5-51o)",
        "SonicWall",
        "NSA 2600",
        "firewall",
        "SonicOS Enhanced 6.5.4.5-51o",
    ),
]


@pytest.mark.parametrize("descr, vendor, model, category, os_name", SYSDESCR_CASES)
def test_sysdescr_samples(descr, vendor, model, category, os_name):
    info = _one(snmp_descr=descr)
    assert info.vendor == vendor
    assert info.model == model
    assert info.category == category
    assert info.os == os_name
    # sysDescr 是硬件级证据,一律 high —— 这条断言同时挡住"某个正则优化顺手把
    # 置信度降成 medium"这类回归。
    assert info.confidence == "high"
    assert info.evidence, "evidence 必须非空:没有证据的结论不允许写进报告"
    assert info.evidence[0].startswith("snmp sysDescr: ")


def test_sysdescr_samples_count_matches_design_document():
    """设计文档说"20 条样例",实际代码块里是 17 条 —— 少的那 3 条必须被显式记账。

    与其让文档和测试悄悄分叉,不如把数字钉在这里:改文档的人会看到这条断言。
    """
    assert len(SYSDESCR_CASES) == 17


def test_sysdescr_without_brand_is_not_a_device_conclusion():
    """描述串里没有品牌 = 没有设备证据,不能给一个空壳型号结论。"""
    assert identify(snmp_descr="Linux 3.10.0 (Debian 10.13)") is None
    assert identify(snmp_descr="FreeBSD 12.1-RELEASE") is None


def test_sysname_is_not_mined_for_model():
    """banner 会把 sysName 拼在 sysDescr 后面;sysName 是客户自己起的名字,不是证据。

    这条串里的 sysName "SW-C2960S" 长得像思科型号,如果解析时把它当描述串,
    H3C 设备就会被误读出型号。
    """
    info = _one(snmp_descr="H3C Comware Software, Version 7.1.070 | sysName=SW-C2960S")
    assert info.vendor == "H3C"
    assert info.model is None
    assert "sysName" not in " ".join(info.evidence)


# ==================== 2) CPE:硬件 vs 应用 vs 操作系统 ====================


def test_hardware_cpe_22_uri_gives_model():
    info = _one(cpes=["cpe:/h:cisco:rv130w"])
    assert (info.vendor, info.model, info.category) == ("Cisco", "RV130W", "router")
    assert info.confidence == "high"
    assert info.evidence == ["cpe: cpe:/h:cisco:rv130w"]


def test_hardware_cpe_23_uri_gives_same_result():
    """CPE 2.3 格式化串与 2.2 URI 必须解析成同一台设备(两份都要认)。"""
    info = _one(cpes=["cpe:2.3:h:cisco:rv130w:1.0:*:*:*:*:*:*:*"])
    assert (info.vendor, info.model, info.category) == ("Cisco", "RV130W", "router")
    assert info.evidence == ["cpe: cpe:2.3:h:cisco:rv130w:1.0:*:*:*:*:*:*:*"]


def test_application_cpe_is_not_a_device_model():
    """应用类 CPE 说的是"上面跑着什么软件",不是"这台机器是什么"。"""
    assert identify(cpes=["cpe:/a:apache:http_server:2.4.41"]) is None
    assert identify(cpes=["cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"]) is None


def test_os_cpe_is_not_a_device_model():
    """系统类 CPE 同理:linux_kernel 对任何 Linux 都成立。"""
    assert identify(cpes=["cpe:/o:linux:linux_kernel"]) is None


def test_cpe_mixed_classes_only_hardware_wins():
    mixed = [
        "cpe:/a:apache:http_server:2.4.41",
        "cpe:/o:linux:linux_kernel",
        "cpe:/h:synology:ds920+",
    ]
    info = _one(cpes=mixed)
    assert (info.vendor, info.model, info.category) == ("Synology", "DS920+", "nas")
    assert info.evidence == ["cpe: cpe:/h:synology:ds920+"]


def test_cpe_vendor_outside_table_is_kept_verbatim():
    """表里没有的厂商也照 CPE 写 —— CPE 的厂商 token 本身就是权威信息。

    丢掉它等于"我们只认自己见过的牌子",那会让长尾设备永远显示未识别。
    """
    info = _one(cpes=["cpe:/h:acme:widget3000"])
    assert info.vendor == "Acme"
    assert info.model == "WIDGET3000"


def test_cpe_product_with_underscores_is_readable():
    """CPE 产品名里的下划线还原成空格,且 Catalyst 前缀能推出类别。"""
    info = _one(cpes=["cpe:/h:cisco:catalyst_2960s"])
    assert info.model == "catalyst 2960s"
    assert info.category == "switch"


def test_cpe_product_disambiguates_vendor_with_the_same_token():
    """HP 的 CPE 厂商 token 都是 "hp",产品名才能分清打印机和带外管理口。

    只读 vendor token 的话,一台 ProLiant 服务器会被标成 HP 打印机 —— 厂商对了、
    类别错了,下游的角色标签也跟着错。
    """
    printer = _one(cpes=["cpe:/h:hp:laserjet_400"])
    assert (printer.vendor, printer.category) == ("HP", "printer")
    server = _one(cpes=["cpe:/h:hp:proliant_dl380"])
    assert (server.vendor, server.category) == ("HPE", "ipmi")


def test_hardware_cpe_still_wins_after_many_application_cpes():
    """不做数量截断:应用类 CPE 排再多,后面的硬件 CPE 也要被解析到。

    截断看起来"更省事",但它意味着第 N 条之后的型号永远认不出来 —— 那是静默丢数据。
    """
    junk = [f"cpe:/a:apache:http_server:2.4.{i}" for i in range(25)]
    info = _one(cpes=junk + ["cpe:/h:cisco:rv130w"])
    assert (info.vendor, info.model) == ("Cisco", "RV130W")


# ==================== 3) SSH 横幅:厂商专属 ====================
#
# 只有该厂商会这么写的横幅才算 high。"看起来厂商专属"不够 —— 必须确认这段版本串
# 只有这家的**产品**会发,而不是"某家的库"被多家客户共用(见下面 IPSSH / RomSShell)。

SSH_CASES = [
    ("SSH-2.0-ROS", "MikroTik", "router"),
    ("SSH-2.0-ROSSSH", "MikroTik", "router"),
    ("SSH-2.0-Cisco-1.25", "Cisco", None),
    ("SSH-1.99-Cisco-1.25", "Cisco", None),
]


@pytest.mark.parametrize("banner, vendor, category", SSH_CASES)
def test_vendor_specific_ssh_banner(banner, vendor, category):
    info = _one(ssh_banner=banner)
    assert (info.vendor, info.category) == (vendor, category)
    assert info.model is None, "SSH 横幅里没有型号,不能编一个"
    assert info.confidence == "high"
    assert info.evidence == [f"ssh banner: {banner}"]


@pytest.mark.parametrize(
    "banner",
    [
        "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3",
        "SSH-2.0-dropbear_2019.78",
        "SSH-2.0-libssh_0.9.6",
        # 客户自己改过的尾巴不能被当证据:行首锚定只认厂商自己的版本串
        "SSH-2.0-OpenSSH_8.9p1 (Cisco lab)",
    ],
)
def test_generic_ssh_banner_is_not_a_vendor_signal(banner):
    assert identify(ssh_banner=banner) is None


@pytest.mark.parametrize(
    "banner",
    [
        # HP iLO 4 与深信服 SSL VPN 都发这个前缀(还有白牌 IPMI 借用)。
        # 认成任何一家都会把人引到错误的管理口,所以宁可什么都不认。
        "SSH-2.0-IPSSH",
        "SSH-2.0-IPSSH-1.0",
        # Allegro 的商用嵌入式 SSH 库,MikroTik 只是客户之一:同一个库不等于同一家。
        "SSH-2.0-RomSShell_4.31",
    ],
)
def test_shared_ssh_implementations_never_produce_a_vendor(banner):
    """共享实现只说明"用了哪套 SSH 栈",不说明"这台机器是谁造的"。

    这一条是 review 抓出来的:先前表里把 IPSSH 当成深信服签名,结果一台 HP 服务器
    会被判成国产防火墙,置信度还是 high。测试在这里钉死"不认"。
    """
    assert identify(ssh_banner=banner) is None
    assert identify(banners=[ServiceBanner(port=22, service="ssh", banner=banner)]) is None


# ==================== 4) Server 头:只能到 medium ====================

SERVER_CASES = [
    ("RouterOS 6.47.10", "MikroTik", "router"),
    ("FortiGate-100D", "Fortinet", "firewall"),
    ("SonicWALL", "SonicWall", "firewall"),
    ("BIG-IP", "F5", "appliance"),
    ("ArubaOS", "Aruba", "appliance"),
    ("Zyxel ZyWALL", "Zyxel", "firewall"),
    ("ESXi", "VMware", "server"),
]


@pytest.mark.parametrize("server, vendor, category", SERVER_CASES)
def test_server_header_gives_vendor_only(server, vendor, category):
    info = _one(server=server)
    assert (info.vendor, info.category) == (vendor, category)
    assert info.confidence == "medium", "网页层文本只能定厂商,不配当硬件结论"
    # 关键的一条:即使 Server 头里写着型号(FortiGate-100D),也只给厂商。
    # 网页层的型号很容易是"这个页面上提到了某台设备",写进 model 就是撒谎。
    assert info.model is None
    assert info.evidence == [f"http server: {server}"]


@pytest.mark.parametrize(
    "server",
    ["nginx/1.18.0", "Microsoft-IIS/10.0", "Apache/2.4.41 (Ubuntu)", "cloudflare", ""],
)
def test_generic_server_header_is_not_a_vendor_signal(server):
    assert identify(server=server) is None


# ==================== 5) 页面标题 ====================

TITLE_CASES = [
    ("RouterOS - WebFig", "MikroTik", "router"),
    ("Synology DiskStation", "Synology", "nas"),
    ("QNAP Turbo NAS", "QNAP", "nas"),
    ("Hikvision Digital Video Recorder", "Hikvision", "camera"),
    ("iLO 4 | Hewlett Packard Enterprise", "HPE", "ipmi"),
    ("FortiGate-100D - Login", "Fortinet", "firewall"),
]


@pytest.mark.parametrize("title, vendor, category", TITLE_CASES)
def test_page_title_gives_vendor_only(title, vendor, category):
    info = _one(title=title)
    assert (info.vendor, info.category) == (vendor, category)
    assert info.confidence == "medium"
    assert info.model is None
    assert info.evidence == [f"http title: {title}"]


@pytest.mark.parametrize(
    "title",
    [
        # "phpMyAdmin" 里的 "hp" 必须被词边界挡住,否则一台 Web 服务器会变成 HP 设备
        "phpMyAdmin",
        "Welcome to nginx!",
        "Apache2 Ubuntu Default Page",
        "Site not found",
    ],
)
def test_generic_title_is_not_a_vendor_signal(title):
    assert identify(title=title) is None


# ==================== 6) TLS 组织名 ====================


@pytest.mark.parametrize(
    "kwargs, vendor",
    [
        ({"tls_issuer": "Synology Inc."}, "Synology"),
        ({"tls_subject": "MikroTik"}, "MikroTik"),
        ({"tls_issuer": "Fortinet Ltd."}, "Fortinet"),
        ({"tls_subject": "Hikvision Digital Technology Co., Ltd."}, "Hikvision"),
    ],
)
def test_tls_organization_is_medium_evidence(kwargs, vendor):
    info = _one(**kwargs)
    assert info.vendor == vendor
    assert info.confidence == "medium"
    assert info.model is None
    assert info.evidence[0].startswith("tls ")


@pytest.mark.parametrize("issuer", ["Let's Encrypt R3", "DigiCert TLS RSA SHA256", ""])
def test_public_ca_in_certificate_is_not_a_device_signal(issuer):
    assert identify(tls_issuer=issuer) is None


# ==================== 7) 技术指纹只认品牌 ====================


def test_tech_fingerprint_only_counts_brand_names():
    info = _one(tech=["RouterOS", "nginx", "PHP"])
    assert (info.vendor, info.confidence) == ("MikroTik", "medium")
    # 通用技术栈不进证据:它们不指向任何设备
    assert info.evidence == ["tech: RouterOS"]


def test_generic_tech_fingerprint_alone_gives_nothing():
    assert identify(tech=["nginx", "PHP", "jQuery", "Bootstrap"]) is None


# ==================== 8) 只有端口:low + 类别 ====================


@pytest.mark.parametrize(
    "ports, category",
    [
        ((9100,), "printer"),
        ((9100, 631), "printer"),
        ((515,), "printer"),
        ((554,), "camera"),
        ((37777, 80), "camera"),
        ((623,), "ipmi"),
    ],
)
def test_ports_alone_give_category_only(ports, category):
    info = _one(ports=ports)
    assert info.category == category
    assert info.vendor is None
    assert info.model is None
    assert info.confidence == "low", "端口组合只能给类别,给不了厂商 —— 所以是 low"
    assert info.evidence and info.evidence[0].startswith("open ports: ")


def test_ports_evidence_is_sorted_for_stable_output():
    """证据行按端口升序,保证同一份输入永远得到同一行(便于比对两次扫描)。"""
    info = _one(ports=[9100, 631])
    assert info.evidence == ["open ports: 631,9100"]


@pytest.mark.parametrize(
    "ports",
    [
        (),
        (80, 443),
        (22, 80, 443, 3306),
        # 445 刻意不在表里:Windows 域里遍地都是,它不是"文件服务器"的证据
        (139, 445),
    ],
)
def test_ports_without_a_recognized_pattern_give_nothing(ports):
    assert identify(ports=ports) is None


# ==================== 9) 没有任何信号 ====================


def test_no_signal_returns_none():
    """最重要的语义:没有证据就是 None,不是 vendor/model 全空的壳。

    None 让前端写"未识别";空壳会让用户以为我们查过了但什么都没发现。
    """
    assert identify() is None
    assert identify(cpes=(), tech=(), banners=(), ports=()) is None
    assert identify(server="", title="", tls_subject=None, tls_issuer=None) is None


# ==================== 10) 冲突 ====================


def test_conflicting_high_evidence_keeps_first_and_records_conflict():
    cisco = "Cisco IOS Software, C2960S Software (C2960S-UNIVERSALK9-M), Version 15.2(2)E9"
    info = _one(snmp_descr=cisco, cpes=["cpe:/h:huawei:s5735"])
    assert (info.vendor, info.model) == ("Cisco", "C2960S")
    assert info.confidence == "high"
    conflicts = [line for line in info.evidence if line.startswith("conflict: ")]
    assert len(conflicts) == 1
    assert "huawei" in conflicts[0]
    assert "Cisco" in conflicts[0]


def test_medium_evidence_that_disagrees_is_not_merged():
    """网页层与 sysDescr 给出不同厂商:后者说了算,前者进 conflict 行。"""
    info = _one(
        snmp_descr="FortiGate-100D v5.6.9,build 1910 (GA)",
        title="Synology DiskStation",
    )
    assert info.vendor == "Fortinet"
    assert any(line.startswith("conflict: http title:") for line in info.evidence)


def test_same_vendor_signals_are_merged_without_conflict():
    """同一厂商的多条证据是互相印证的,不能写成冲突。"""
    info = _one(
        snmp_descr="Cisco IOS Software, C2960S Software",
        server="Cisco",
        title="Cisco Systems - Login",
    )
    assert info.vendor == "Cisco"
    assert not [line for line in info.evidence if line.startswith("conflict: ")]
    assert len(info.evidence) == 3


def test_second_high_evidence_fills_gaps():
    """同一厂商的两条 high 证据互补:SNMP 给厂商和类别,CPE 补型号。"""
    info = _one(snmp_descr="Cisco IOS Software", cpes=["cpe:/h:cisco:rv130w"])
    assert info.vendor == "Cisco"
    assert info.model == "RV130W"
    assert info.category == "router"
    assert info.evidence[0].startswith("snmp sysDescr:")
    assert info.evidence[1] == "cpe: cpe:/h:cisco:rv130w"


def test_weak_category_does_not_override_strong_vendor():
    """拿到厂商之后,端口这类弱信号不能再补类别(否则 9100 会把 Cisco 读成打印机)。"""
    info = _one(snmp_descr="Cisco IOS Software, C2960S Software", ports=[9100, 631])
    assert info.vendor == "Cisco"
    assert info.category == "switch"
    assert not [line for line in info.evidence if line.startswith("open ports:")]


# ==================== 11) 云 / CDN ====================


def test_cloud_alone_is_a_cdn_conclusion_not_a_model():
    info = _one(cloud="Cloudflare")
    assert info.vendor == "Cloudflare"
    assert info.model is None
    assert info.category == "cdn"
    assert info.confidence == "medium"
    assert info.evidence == ["asn: Cloudflare"]


def test_cloud_beats_ports_only_evidence():
    """ASN 比端口组合硬:在 CDN 后面就没法从端口看型号。"""
    info = _one(ports=[80, 443], cloud="Cloudflare")
    assert info.category == "cdn"
    assert info.vendor == "Cloudflare"
    assert info.confidence == "medium"


def test_cloud_is_kept_as_evidence_when_a_device_is_identified():
    """真有设备证据时设备说了算,云厂商降级成一行证据(不覆盖型号)。"""
    info = _one(snmp_descr="Cisco IOS Software, C2960S Software", cloud="Cloudflare")
    assert (info.vendor, info.model, info.category) == ("Cisco", "C2960S", "switch")
    assert "asn: Cloudflare" in info.evidence


# ==================== 12) 服务横幅 / ServiceBanner ====================


def test_ssh_service_banner_is_high_evidence():
    info = _one(banners=[ServiceBanner(port=22, service="ssh", banner="SSH-2.0-ROS")])
    assert (info.vendor, info.confidence) == ("MikroTik", "high")
    assert info.evidence == ["ssh banner: SSH-2.0-ROS"]


def test_generic_ssh_service_banner_gives_nothing():
    banner = ServiceBanner(port=22, service="ssh", product="OpenSSH", banner="SSH-2.0-OpenSSH_8.9")
    assert identify(banners=[banner]) is None


def test_non_ssh_product_banner_is_medium_evidence():
    """FTP/SMTP 横幅里的产品名只算 medium:说明跑着什么软件,不说明谁造的机器。"""
    banner = ServiceBanner(port=21, service="ftp", product="RouterOS", banner="220 RouterOS ftp")
    info = _one(banners=[banner])
    assert (info.vendor, info.confidence) == ("MikroTik", "medium")
    assert info.evidence == ["service banner 21: RouterOS"]


def test_raw_banner_text_is_not_mined_when_product_is_absent():
    """原始横幅可能是任意文案,不做厂商匹配(避免被欢迎语里的品牌名骗)。"""
    banner = ServiceBanner(port=21, service="ftp", banner="220 Cisco Systems FTP ready")
    assert identify(banners=[banner]) is None


# ==================== 13) 输出形状 ====================


def test_evidence_items_are_single_line_and_bounded():
    descr = "Cisco IOS Software, " + ("A" * 400)
    info = _one(snmp_descr=descr)
    assert all("\n" not in line for line in info.evidence)
    assert all(len(line) <= 200 for line in info.evidence)


def test_confidence_is_always_one_of_three_levels():
    samples = [
        {"snmp_descr": "RouterOS 6.47.10 (stable)"},
        {"server": "RouterOS"},
        {"ports": [9100]},
        {"cloud": "Cloudflare"},
        {"ssh_banner": "SSH-2.0-ROS"},
        {"cpes": ["cpe:/h:cisco:rv130w"]},
    ]
    for kwargs in samples:
        info = _one(**kwargs)
        assert info.confidence in {"high", "medium", "low"}
        assert info.evidence, f"{kwargs!r} 给出了结论却没有证据"


def test_identify_is_deterministic():
    """纯函数:同样的入参调两次,结果必须完全一样。"""
    kwargs = {
        "snmp_descr": "Synology DiskStation DS920+ DSM 7.1-42661",
        "cpes": ["cpe:/h:synology:ds920+"],
        "ports": [5000, 22],
    }
    assert identify(**kwargs).model_dump() == identify(**kwargs).model_dump()


# ==================== 14) 厂商表 / 型号表的硬性结构 ====================


def test_vendor_table_covers_the_documented_vendors():
    vendors = {vendor for vendor, _category, _keywords in _VENDOR_RULES}
    missing = _REQUIRED_VENDORS - vendors
    assert not missing, f"厂商表缺少: {sorted(missing)}"
    assert len(vendors) >= 60, f"厂商表只有 {len(vendors)} 个厂商"


def test_vendor_table_categories_are_valid():
    for vendor, category, _keywords in _VENDOR_RULES:
        assert category is None or category in _ALLOWED_CATEGORIES, f"{vendor} 的类别非法: {category}"


def test_vendor_table_keywords_are_lowercase_non_empty():
    """关键字统一小写:匹配前 haystack 会转小写,大写关键字等于永远不命中。"""
    for vendor, _category, keywords in _VENDOR_RULES:
        assert keywords, f"{vendor} 没有关键字"
        for keyword in keywords:
            assert keyword == keyword.lower(), f"{vendor} 的关键字没转小写: {keyword!r}"
            assert keyword.strip() == keyword and keyword, f"{vendor} 的关键字有空隙: {keyword!r}"


def _row_index(vendor, keyword):
    """按 (厂商, 关键字) 定位厂商表的行号,用于断言"具体行在兜底行之前"。"""
    for index, (row_vendor, _category, keywords) in enumerate(_VENDOR_RULES):
        if row_vendor == vendor and keyword in keywords:
            return index
    raise AssertionError(f"厂商表里没有 ({vendor!r}, {keyword!r}) 这一行")


def test_vendor_table_order_specific_before_generic():
    """具体产品线必须排在厂商兜底行之前,否则 "Cisco Meraki" 永远被读成 Cisco。

    顺序是这张表唯一的行为语义:第一个命中的行说了算。
    """
    assert _row_index("Cisco Meraki", "meraki") < _row_index("Cisco", "cisco")
    assert _row_index("Cisco", "adaptive security appliance") < _row_index("Cisco", "cisco")
    assert _row_index("Cisco", "nx-os") < _row_index("Cisco", "ios software")
    assert _row_index("HPE", "ilo") < _row_index("HP", "hp")
    assert _row_index("Zyxel", "zywall") < _row_index("Zyxel", "zyxel")


def test_model_rules_only_reference_known_vendors_and_compile():
    vendors = {vendor for vendor, _category, _keywords in _VENDOR_RULES}
    for vendor, pattern, upper in _MODEL_RULES:
        assert vendor in vendors, f"型号表里的厂商不在厂商表里: {vendor}"
        assert isinstance(upper, bool)
        # _model_from_text 读的是第 1 组,所以每条正则必须有且只有一个捕获组
        assert re.compile(pattern).groups == 1, f"{vendor} 的型号正则捕获组不是 1: {pattern}"


def test_category_rules_reference_known_vendors():
    vendors = {vendor for vendor, _category, _keywords in _VENDOR_RULES}
    for vendor, pattern, category in _CATEGORY_BY_MODEL:
        assert vendor in vendors, f"类别表里的厂商不在厂商表里: {vendor}"
        assert category in _ALLOWED_CATEGORIES, f"类别表里的类别非法: {category}"
        re.compile(pattern)  # 编译不过就直接失败,不会被 identify 时的异常掩盖


def test_os_rules_have_one_capture_group_and_one_placeholder():
    for vendor, pattern, label in _OS_RULES:
        assert label.count("%s") == 1, f"{vendor} 的 OS 标签必须只有一个 %s: {label!r}"
        assert re.compile(pattern).groups == 1, f"{vendor} 的 OS 正则捕获组不是 1: {pattern}"


def test_ssh_rules_are_anchored_and_reference_known_vendors():
    vendors = {vendor for vendor, _category, _keywords in _VENDOR_RULES}
    for pattern, vendor, category in _SSH_RULES:
        assert vendor in vendors
        assert category is None or category in _ALLOWED_CATEGORIES
        # 行首锚定:否则客户自己改过的尾巴会被当成厂商证据
        assert pattern.startswith("^ssh-")
        re.compile(pattern)


def test_ports_table_entries_are_plausible():
    for required, category in _PORTS_CATEGORY:
        assert required and all(isinstance(port, int) and port > 0 for port in required)
        assert category in _ALLOWED_CATEGORIES


# ==================== 15) 云主机 vs CDN 边缘(1.1.9 实测回归)====================


def test_cloud_hosting_is_not_a_device_model():
    """AWS / Linode 这类**云主机**不是设备型号。

    实测回归:scanme.nmap.org 落在 Linode 的 IP 上,早先的实现把它读成
    `vendor="Linode", category="cdn"`,报告上就出现"型号 Linode"。
    云主机是客户自己的机器,"看不到型号"只说明没打探到,与"被 CDN 挡住"无关。
    """
    for name in ("AWS", "Linode", "DigitalOcean", "阿里云", "Azure", "Google"):
        assert identify(cloud=name) is None, name


def test_cdn_edge_is_still_a_conclusion():
    for name in ("Cloudflare", "Akamai", "Fastly", "CloudFront"):
        info = identify(cloud=name)
        assert info is not None, name
        assert info.category == "cdn"


def test_is_cdn_vendor_is_case_insensitive():
    from app.services.deep.device import is_cdn_vendor

    assert is_cdn_vendor("cloudflare")
    assert is_cdn_vendor(" CloudFlare ")
    assert not is_cdn_vendor("AWS")
    assert not is_cdn_vendor(None)
