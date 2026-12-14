"""设备型号指纹 —— 把一堆零散信号收敛成"这台机器是什么"。

为什么需要这一层
----------------
"开放了 443" 是最容易得到、也最没用的那条结论:它只说明那儿有个 HTTPS,
不说明对面是一台思科交换机、一台群晖、还是一台某人的博客。用户真正要的是
"目标主机的型号",而这个结论**不可能被看到,只能被推断**。所以这一层的边界很硬:

  1) **没有证据就不出结论**。``identify()`` 在没有任何信号时返回 None,而不是返回
     一个 ``vendor=None`` 的空壳 —— 前端看到 None 会写"未识别",看到空壳会以为我们
     识别过了。这条是整个 1.1.9 里"没查到 vs 没有"原则在型号上的落点。
  2) **每条结论带出处**。``evidence`` 里每一行都是"哪条信号说了什么"
     (``snmp sysDescr: …`` / ``cpe: cpe:/h:cisco:rv130w`` / ``ssh banner: SSH-2.0-ROS``),
     用户能自己判断这条结论值不值得信 —— 型号是要拿去对固件公告和 EOL 的,
     给一个没法复核的猜测比不给更糟。
  3) **置信度只由最强的那条证据决定**,不由信号条数决定。五条弱信号加起来不等于
     一条 sysDescr;反之一条 SNMP 描述就够定厂商。

为什么是纯 CPU、零 IO
--------------------
同一份证据集合,``identify()`` 必须永远给同一个结果:这样它才能在测试里被逐条断言,
也才能在一次扫描里对几千台主机各跑一次而几乎不花时间。收集证据的部分(resolve /
ip_intel / whois / banner)和解释证据的部分必须分开,否则一旦结果是错的,
没人分得清是"没证据"还是"证据没解析对"。

为什么型号宁可不给
----------------
"Cisco,型号未知"是有用的结论;"Cisco C2960"是猜的就没用 —— 而且有害:用户会拿
型号去对固件公告。所以只有命中**厂商自己的型号命名模式**(Cisco ``C29xx`` /
华为 ``S57xx`` / MikroTik ``RBxxxx`` …)才写 model,认不出就留 None。类别
(router/switch/…)同样只在能从厂商 + 型号推出来时才写:把一台 H3C 交换机标成
"路由器",下游就会给它加上错误的角色标签。

为什么不把应用类 / 系统类 CPE 当型号
---------------------------------
Shodan 的 CPE 列表里 ``cpe:/a:apache:http_server:2.4.41`` 说的是"这台机器上跑着
Apache",``cpe:/o:linux:linux_kernel`` 说的是"内核是 Linux"。这两类对**任何** Web
服务器都成立,拿它们认设备会把一台戴尔服务器读成"Apache 设备"。只有 ``cpe:/h:``
(以及 2.3 格式里的 ``:h:``)才是"厂商:产品名 = 厂商:型号"的硬件身份。

为什么"通用 HTTP 指纹"不进证据
----------------------------
``tech`` 里绝大多数是 nginx / PHP / jQuery 这类东西 —— 它们说明"跑着什么软件",
不说明"是什么设备"。把这类信号记进 evidence 只会得到一条 vendor 为空的废结论,
所以本模块只认 tech 列表里**直接带硬件品牌**的那几条(RouterOS / DiskStation / ESXi)。
"""

import re
from typing import Iterable, List, NamedTuple, Optional, Tuple

from app.schemas.scan import DeviceInfo, ServiceBanner

#: 证据分级。数值只用于排序:取最强的那条,不让多条弱证据"投票"升级。
_LEVEL_RANK = {"high": 3, "medium": 2, "low": 1}

#: 证据行长度上限。sysDescr 可以有几百字符,而 evidence 是给人读的一行:
#: 原样塞进清单会把表格和 JSON 一起撑坏,截断并在末尾留省略号即可(原文另有出处可查)。
_EVIDENCE_CLIP = 160


# ==================== 厂商表 ====================
#
# 每一行是 (厂商显示名, 默认类别, 判定关键字)。三条约定:
#
#   * **顺序即优先级**,第一个命中的行说了算。所以同一厂商的多行必须"具体在前、
#     笼统在后":`adaptive security appliance` 在 `cisco` 之前,`meraki` 在 `cisco`
#     之前(否则 "Cisco Meraki" 永远被读成 Cisco)。
#   * **类别可以为 None**。Cisco / 华为 / H3C / Juniper 都同时卖路由、交换、防火墙,
#     光看厂商名推不出类别 —— 这时候写 None 比写一个"最常见"的猜测好:猜错的类别
#     会顺着 inventory 的角色标签一路传下去,而 None 只是少一个标签。
#   * **关键字一律小写**。纯 ASCII 字母数字的关键字按词边界匹配(否则 "hp" 会命中
#     "PHP",一个跑着 phpMyAdmin 的站点就被认成 HP 设备);含空格/连字符/中文的
#     关键字本身足够独特,直接子串匹配。
#
# 类别取值必须落在 schema 声明的集合里:
# router / switch / firewall / nas / camera / printer / ipmi / ups / pbx / iot /
# server / cdn / appliance。

_VENDOR_RULES: Tuple[Tuple[str, Optional[str], Tuple[str, ...]], ...] = (
    # ---- 网络设备:先列产品线,再列厂商兜底行 ----
    ("Cisco Meraki", "appliance", ("meraki",)),
    ("Cisco", "firewall", ("adaptive security appliance", "firepower", "asa")),
    ("Cisco", "switch", ("nx-os", "nexus", "catalyst")),
    ("Cisco", "router", ("ios software", "ios xe", "isr", "asr")),
    ("Cisco", None, ("cisco",)),
    ("华为", None, ("huawei", "华为", "vrp", "versatile routing platform", "quidway")),
    # category=None 是**故意**的,别顺手补成 switch:Comware 同时跑在交换机、路由器、
    # 防火墙上,而 "H3C Comware Software, Version 7.1.070" 这句里没有任何型号可依据。
    # 补一个"最常见"的猜测,下游的角色标签就会跟着错。
    ("H3C", None, ("h3c", "comware", "新华三")),
    ("Ruijie", None, ("ruijie", "锐捷", "rgos")),
    ("Juniper", None, ("juniper", "junos", "jnx")),
    ("MikroTik", "router", ("mikrotik", "routeros", "routerboard")),
    ("Ubiquiti", "appliance", ("ubiquiti", "unifi", "airos", "airmax", "edgerouter")),
    ("TP-Link", "router", ("tp-link", "tplink")),
    ("Netgear", "router", ("netgear",)),
    ("D-Link", "router", ("d-link", "dlink")),
    ("Zyxel", "firewall", ("zywall",)),
    ("Zyxel", "router", ("zyxel",)),
    ("ASUS", "router", ("asuswrt", "asus")),
    ("Linksys", "router", ("linksys",)),
    ("Aruba", "appliance", ("arubaos", "aruba")),
    ("Ruckus", "appliance", ("ruckus",)),
    ("Extreme", "switch", ("extreme networks", "extremexos", "enterasys")),
    ("Fortinet", "firewall", ("fortigate", "fortios", "fortinet")),
    ("SonicWall", "firewall", ("sonicwall", "sonicos")),
    ("Palo Alto", "firewall", ("palo alto", "paloalto", "pan-os", "panos", "globalprotect")),
    ("Check Point", "firewall", ("check point", "checkpoint")),
    ("Sophos", "firewall", ("sophos",)),
    ("WatchGuard", "firewall", ("watchguard", "firebox")),
    ("pfSense", "firewall", ("pfsense", "netgate")),
    ("OPNsense", "firewall", ("opnsense",)),
    # 国产安全设备。SSH 横幅 IPSSH 另见 _SSH_RULES —— 那是比品牌名更硬的证据。
    ("Sangfor", "firewall", ("sangfor", "深信服")),
    ("Hillstone", "firewall", ("hillstone", "山石", "stoneos")),
    ("Topsec", "firewall", ("topsec", "天融信")),
    ("DPtech", "appliance", ("dptech", "迪普")),
    ("NSFOCUS", "appliance", ("nsfocus", "绿盟")),
    ("Venustech", "appliance", ("venustech", "启明星辰")),
    ("ZTE", None, ("zte", "中兴")),
    # 负载均衡 / ADC / WAF:这几个品牌的产品形态就是一台盒子,归 appliance 最准
    ("F5", "appliance", ("big-ip", "bigip", "f5 networks", "f5")),
    ("Citrix", "appliance", ("citrix", "netscaler")),
    ("A10", "appliance", ("a10 networks", "a10networks", "a10")),
    ("Radware", "appliance", ("radware",)),
    ("Barracuda", "appliance", ("barracuda",)),
    ("Imperva", "appliance", ("imperva", "incapsula")),
    # ---- 存储 ----
    ("Synology", "nas", ("synology", "diskstation")),
    ("QNAP", "nas", ("qnap", "turbo nas", "qts")),
    ("TrueNAS", "nas", ("truenas", "freenas", "ixsystems")),
    ("Western Digital", "nas", ("my cloud", "mycloud", "western digital")),
    ("Drobo", "nas", ("drobo",)),
    ("NetApp", "nas", ("netapp", "ontap")),
    # ---- 服务器带外管理 / 机房电源 ----
    # HPE 必须排在 HP 之前:两边都以 "HP" 开头,而 iLO / ProLiant 是服务器侧的证据。
    ("HPE", "ipmi", ("ilo", "hewlett packard enterprise", "hpe", "proliant")),
    ("Dell", "ipmi", ("idrac", "dell", "poweredge")),
    # 这里刻意**不**收 "ipmi" / "bmc":那是协议/部件名而不是厂商,任何一家服务器都能用
    # 这两个词。把它们当厂商,等于给所有 BMC 都贴上 Supermicro 的标签。
    ("Supermicro", "ipmi", ("supermicro", "super micro")),
    ("Lenovo", "ipmi", ("lenovo", "xcc", "thinksystem")),
    ("IBM", "ipmi", ("ibm imm", "ibm")),
    ("APC", "ups", ("apc", "smart-ups", "web/snmp management card")),
    ("Eaton", "ups", ("eaton", "powerware")),
    ("Raritan", "appliance", ("raritan",)),
    ("Vertiv", "ups", ("vertiv", "liebert")),
    # ---- 打印 ----
    ("HP", "printer", ("hp", "laserjet", "jetdirect", "officejet", "designjet")),
    ("Canon", "printer", ("canon", "imagerunner", "ir-adv")),
    ("Xerox", "printer", ("xerox", "workcentre", "versalink")),
    ("Epson", "printer", ("epson",)),
    ("Brother", "printer", ("brother",)),
    ("Ricoh", "printer", ("ricoh", "savin", "lanier")),
    ("Kyocera", "printer", ("kyocera", "taskalfa", "ecosys")),
    ("Konica Minolta", "printer", ("konica", "minolta", "bizhub")),
    ("Lexmark", "printer", ("lexmark",)),
    ("Zebra", "printer", ("zebra",)),
    # ---- 摄像头 / DVR ----
    ("Hikvision", "camera", ("hikvision", "海康")),
    ("Dahua", "camera", ("dahua", "大华")),
    ("Uniview", "camera", ("uniview", "宇视", "unv")),
    ("Axis", "camera", ("axis",)),
    ("Hanwha", "camera", ("hanwha", "wisenet", "samsung techwin")),
    ("Foscam", "camera", ("foscam",)),
    ("Reolink", "camera", ("reolink",)),
    ("Avigilon", "camera", ("avigilon",)),
    # ---- 语音 ----
    ("Mitel", "pbx", ("mitel",)),
    ("Yealink", "pbx", ("yealink",)),
    ("Grandstream", "pbx", ("grandstream",)),
    ("Avaya", "pbx", ("avaya",)),
    ("Polycom", "pbx", ("polycom",)),
    ("Asterisk", "pbx", ("asterisk", "freepbx", "elastix")),
    # ---- 虚拟化平台(Title / 证书里能读出来,但不可能是"型号") ----
    ("VMware", "server", ("vmware", "esxi", "vsphere")),
    ("Proxmox", "server", ("proxmox",)),
)


# ==================== 型号正则 ====================
#
# 每一行是 (厂商, 正则(第 1 组是型号 token), 是否把 token 转成大写)。
#
# 这张表就是"型号不敢猜"的边界:**表里没有的模式一律不写 model**。所以加条目要克制 ——
# 一条过宽的正则(比如 Cisco 只写 \d{4})会把 IOS 版本号、接口名、SN 全当型号抓出来。
#
# 表尾用 (?![A-Za-z0-9]) 而不是 \b:型号常以 "+" 结尾(DS920+ / RB4011iGS+),
# \b 在"非单词字符接非单词字符"的位置不成立,会把 + 吃掉或者整体不匹配。

_MODEL_RULES: Tuple[Tuple[str, str, bool], ...] = (
    # Cisco:IOS 描述串里型号就叫 C2960S / C1111-8P / WS-C2960X / N9000
    ("Cisco", r"\b(ISR\s?\d{3,4}[A-Z0-9-]*)(?![A-Za-z0-9])", True),
    ("Cisco", r"\b(ASR\s?\d{3,4}[A-Z0-9-]*)(?![A-Za-z0-9])", True),
    ("Cisco", r"\b(WS-C\d{4}[A-Z0-9-]*)(?![A-Za-z0-9])", True),
    ("Cisco", r"\b(C[1-9]\d{3}[A-Z0-9-]*)(?![A-Za-z0-9])", True),
    ("Cisco", r"\b(N\d{3,4}[A-Z0-9-]*)(?![A-Za-z0-9])", True),
    ("Cisco", r"\b(ASA\s?\d{3,4}[A-Z0-9-]*)(?![A-Za-z0-9])", True),
    ("Cisco", r"\b(FPR-?\d{3,4}[A-Z0-9-]*)(?![A-Za-z0-9])", True),
    ("Cisco", r"\b(Catalyst\s?\d{4}[A-Z0-9-]*)(?![A-Za-z0-9])", True),
    ("Cisco", r"\b(RV\d{3,4}[A-Z]*)(?![A-Za-z0-9])", True),
    # 华为:VRP 描述串里的 (S5735-L48T4X V200R019…) 前面那段就是型号
    ("华为", r"\b(S\d{4}[A-Z0-9-]*)(?![A-Za-z0-9])", True),
    ("华为", r"\b(AR\d{3,4}[A-Z0-9-]*)(?![A-Za-z0-9])", True),
    ("华为", r"\b(USG\d{4}[A-Z0-9-]*)(?![A-Za-z0-9])", True),
    ("华为", r"\b(CE\d{4}[A-Z0-9-]*)(?![A-Za-z0-9])", True),
    ("华为", r"\b(NE\d{2,4}[A-Z0-9-]*)(?![A-Za-z0-9])", True),
    ("H3C", r"\b(S\d{4}[A-Z0-9-]*)(?![A-Za-z0-9])", True),
    ("H3C", r"\b(MSR\d{3,4}[A-Z0-9-]*)(?![A-Za-z0-9])", True),
    ("H3C", r"\b(LS-\d{4}[A-Z0-9-]*)(?![A-Za-z0-9])", True),
    # MikroTik:RB4011iGS+ 这种大小写必须原样保留,转了反而错
    ("MikroTik", r"\b(RB\d{4}[A-Za-z0-9+]*)(?![A-Za-z0-9])", False),
    ("MikroTik", r"\b(CCR\d{4}[A-Za-z0-9+]*)(?![A-Za-z0-9])", False),
    ("MikroTik", r"\b(CRS\d{3}[A-Za-z0-9+]*)(?![A-Za-z0-9])", False),
    ("MikroTik", r"\b(hAP\s?[A-Za-z0-9+]*)(?![A-Za-z0-9])", False),
    # Juniper:junos 描述串末尾的 MX480 / EX4300 / SRX345
    ("Juniper", r"\b(MX\d{1,4})(?![A-Za-z0-9])", True),
    ("Juniper", r"\b(EX\d{3,4}[A-Z0-9-]*)(?![A-Za-z0-9])", True),
    ("Juniper", r"\b(SRX\d{2,4}[A-Z0-9-]*)(?![A-Za-z0-9])", True),
    ("Juniper", r"\b(QFX\d{4}[A-Z0-9-]*)(?![A-Za-z0-9])", True),
    ("Juniper", r"\b(PTX\d{2,4})(?![A-Za-z0-9])", True),
    ("Fortinet", r"\b(FortiGate[-\s]?\d{2,4}[A-Z]?)(?![A-Za-z0-9])", False),
    ("SonicWall", r"\b(NSA\s?\d{3,4})(?![A-Za-z0-9])", True),
    ("SonicWall", r"\b(TZ\s?\d{3,4})(?![A-Za-z0-9])", True),
    ("Palo Alto", r"\b(PA-\d{3,4}[A-Z0-9-]*)(?![A-Za-z0-9])", False),
    ("Synology", r"\b(DS\d{3,4}\+?)(?![A-Za-z0-9+])", False),
    ("Synology", r"\b(RS\d{3,4}\+?)(?![A-Za-z0-9+])", False),
    ("QNAP", r"\b(TVS-\d{3,4}[A-Z0-9-]*)(?![A-Za-z0-9])", False),
    ("QNAP", r"\b(TS-\d{3,4}[A-Z0-9-]*)(?![A-Za-z0-9])", False),
    ("Hikvision", r"\b(DS-[0-9][A-Z0-9-]*)(?![A-Za-z0-9])", False),
    ("Dahua", r"\b(IPC-[A-Z0-9-]+)(?![A-Za-z0-9])", False),
    ("Axis", r"\b([MPQ]\d{4}-[A-Z0-9-]+)(?![A-Za-z0-9])", False),
    # Dell 的 iDRAC 后面**不能**跟空格:那是固件大版本(iDRAC 4.6.0.0),
    # 硬件型号是 iDRAC7 / iDRAC8 / iDRAC9,连写才认。
    ("Dell", r"\b(iDRAC[789])(?![A-Za-z0-9])", False),
    ("HPE", r"\b(iLO\s?[45])(?![A-Za-z0-9])", False),
    ("HP", r"\b(LaserJet\s?[A-Z0-9-]+)(?![A-Za-z0-9])", False),
    ("Canon", r"\b(imageRUNNER\s?[A-Z0-9-]+)(?![A-Za-z0-9])", False),
    ("Canon", r"\b(iR-ADV\s?[A-Z0-9-]+)(?![A-Za-z0-9])", False),
    ("Xerox", r"\b(WorkCentre\s?\d{3,4}[A-Z0-9-]*)(?![A-Za-z0-9])", False),
)


# ==================== 型号 → 类别 ====================
#
# 厂商表只能给出"这家厂商默认做什么",而 Cisco 的 C2960S 是交换机、C1111 是路由器、
# ASA 是防火墙 —— 型号才是类别的真正依据。这张表在拿到 model 之后跑一次,
# 命中就覆盖厂商表里的默认类别。顺序即优先级。
#
# 刻意只写"型号前缀 → 类别"这一种判断:前缀是厂商公开的命名规则,可复核;
# 再聪明的推断(比如按端口数猜)就变成猜了。

_CATEGORY_BY_MODEL: Tuple[Tuple[str, str, str], ...] = (
    ("Cisco", r"ASA\s?\d|FPR-?\d", "firewall"),
    ("Cisco", r"WS-C|C[2-7]\d{3}|C9\d{3}|N\d|Catalyst|SG\d|IE-?\d", "switch"),
    ("Cisco", r"ISR|ASR|C1\d{3}|C8\d{2}|RV\d", "router"),
    ("华为", r"S\d{4}", "switch"),
    ("华为", r"AR\d", "router"),
    ("华为", r"USG", "firewall"),
    ("华为", r"CE\d{4}", "switch"),
    ("华为", r"NE\d", "router"),
    ("H3C", r"S\d{4}|LS-", "switch"),
    ("H3C", r"MSR", "router"),
    ("Juniper", r"MX|PTX", "router"),
    ("Juniper", r"EX|QFX", "switch"),
    ("Juniper", r"SRX", "firewall"),
    ("MikroTik", r"RB|CCR|hAP", "router"),
    ("MikroTik", r"CRS", "switch"),
    ("Fortinet", r"FortiGate", "firewall"),
    ("SonicWall", r"NSA|TZ", "firewall"),
    ("Palo Alto", r"PA-", "firewall"),
    ("Synology", r"DS|RS", "nas"),
    ("QNAP", r"TS-|TVS-", "nas"),
    ("Hikvision", r"DS-", "camera"),
    ("Dahua", r"IPC-", "camera"),
    ("Axis", r"[MPQ]\d{4}", "camera"),
    ("Dell", r"iDRAC", "ipmi"),
    ("HPE", r"iLO", "ipmi"),
    ("HP", r"LaserJet", "printer"),
    ("Canon", r"iR|imageRUNNER", "printer"),
    ("Xerox", r"WorkCentre", "printer"),
)


# ==================== 系统版本 ====================
#
# (厂商, 正则(第 1 组是版本串), 标签)。标签用 %s 代入版本串。
#
# 版本不是型号,但它同样是"拿去看公告"的东西,而且它就在同一段 sysDescr 里,
# 顺手取出来几乎没有额外风险。同样按"只能从厂商自己的写法里读"的原则,
# 每个厂商一条,读不出就是 None。

_OS_RULES: Tuple[Tuple[str, str, str], ...] = (
    ("Cisco", r"Adaptive Security Appliance\s+Version\s+([\w.()]+)", "ASA %s"),
    ("Cisco", r"NX-OS.*?Version\s+([\w.()]+)", "NX-OS %s"),
    ("Cisco", r"IOS.*?Version\s+([\w.()]+)", "IOS %s"),
    ("华为", r"Version\s+([\d.]+)", "VRP %s"),
    ("H3C", r"Version\s+([\d.]+)", "Comware %s"),
    ("MikroTik", r"RouterOS\s+([\d.]+)", "RouterOS %s"),
    ("Juniper", r"junos\s+([\w.]+)", "Junos %s"),
    ("Fortinet", r"\bv([\d.]+)", "FortiOS %s"),
    ("Synology", r"DSM\s+([\w.-]+)", "DSM %s"),
    ("SonicWall", r"(SonicOS[^()\n]*)", "%s"),
)


# ==================== 厂商专属 SSH 横幅 ====================
#
# (正则, 厂商, 类别)。这一档是 high:SSH 横幅是协议规定的机器标识,不是网页文案。
# 所以**每加一条都要确认"别家不会这么写"**,而且判据不是"看起来像品牌" —— 是
# "这段版本串只有这家厂商的产品会发"。下面两条注释里的反例就是这个标准的代价。
#
# 行首锚定:横幅必须以 SSH 版本串开头。否则 "SSH-2.0-OpenSSH_8.9 (Cisco lab)"
# 这种客户自己改过、或标题里顺带提到品牌的尾巴,都会被当成厂商证据。

_SSH_RULES: Tuple[Tuple[str, str, Optional[str]], ...] = (
    # RouterOS 的 SSH 服务端自报版本串:ROS / ROSSSH 都是 MikroTik 自家写的
    (r"^ssh-\d(?:\.\d+)?-(?:rosssh|ros)(?![a-z0-9])", "MikroTik", "router"),
    # Cisco IOS 的老式版本串:SSH-2.0-Cisco-1.25(1.99 是兼容 SSHv1 的协商版本)
    (r"^ssh-\d(?:\.\d+)?-cisco[-\s]", "Cisco", None),
    # ---- 以下两类**故意不收**,它们是"看起来厂商专属"的陷阱 ----
    # SSH-2.0-IPSSH:HP iLO 4 与深信服 SSL VPN 都在发(还有若干白牌 IPMI 借用)。
    #   把它认成任何一家都错得很难看:读者会顺着错误的厂商去找错误的管理口,
    #   而这两家后续该做的事(服务器固件补丁 / SSL VPN 漏洞排查)完全不同。
    # SSH-2.0-RomSShell:Allegro 的商用嵌入式 SSH 库,MikroTik 只是客户之一,
    #   拿它当 MikroTik 的签名等于"因为用了同一个库就认成同一家"。
    # 判据落成一句话:**凡标识指向"某家的库"而不是"某家的产品",一律不进这张表。**
)


# ==================== 端口 → 类别 ====================
#
# (必须全部出现的端口, 类别)。这是唯一一档 low 证据:端口组合只能说明"这台机器在干
# 什么活",说不了是谁造的。所以它只给 category,vendor/model 一定是 None ——
# 端口推出厂商的那种推断(9100 所以是 HP)十次里错三次,不值得写进报告。
#
# 刻意**没有**收 445/139(Windows 域里遍地都是,它不是"文件服务器"的证据),
# 也没有收 80/443(任何东西都能开 443)。

_PORTS_CATEGORY: Tuple[Tuple[Tuple[int, ...], str], ...] = (
    ((9100,), "printer"),
    ((631,), "printer"),
    ((515,), "printer"),
    ((554,), "camera"),
    ((37777,), "camera"),
    ((623,), "ipmi"),
)


# ==================== 证据行 ====================


class _Signal(NamedTuple):
    """一条证据:它落在哪一档、写了什么、指向哪个厂商/型号/类别/系统。"""

    level: str
    line: str
    vendor: Optional[str] = None
    model: Optional[str] = None
    category: Optional[str] = None
    os_name: Optional[str] = None


def _clip(text: str, limit: int = _EVIDENCE_CLIP) -> str:
    """把证据压成单行:换行会把清单的表格撑坏,超长串会把 JSON 撑大。"""
    flat = " ".join(str(text).split())
    if len(flat) <= limit:
        return flat
    return flat[: limit - 1] + "…"


def _kw_hit(hay: str, keyword: str) -> bool:
    """关键字命中判断(``hay`` 必须已经小写)。

    纯 ASCII 字母数字的关键字按**词边界**匹配,其余直接子串匹配。原因见 _VENDOR_RULES
    的注释:"hp" 命中 "PHP" 这种错误一个都嫌多。
    """
    if keyword.isascii() and keyword.isalnum():
        return re.search(rf"(?<![a-z0-9]){re.escape(keyword)}(?![a-z0-9])", hay) is not None
    return keyword in hay


def _match_vendor(text: Optional[str]) -> Optional[Tuple[str, Optional[str]]]:
    """在一段文本里找第一个命中的厂商行,返回 (厂商, 该行类别)。"""
    hay = (text or "").strip().lower()
    if not hay:
        return None
    for vendor, category, keywords in _VENDOR_RULES:
        for keyword in keywords:
            if _kw_hit(hay, keyword):
                return vendor, category
    return None


def _vendor_default_category(vendor: str) -> Optional[str]:
    """厂商表里该厂商**最后一行**(兜底行)的类别。

    同一厂商可能有多行(产品线不同),兜底行的类别才是"只知道厂商名"时该给的答案:
    Cisco 的兜底行是 None,所以不认识型号的 Cisco 不会被强行标成防火墙。
    """
    category: Optional[str] = None
    for rule_vendor, rule_category, _keywords in _VENDOR_RULES:
        if rule_vendor == vendor:
            category = rule_category
    return category


def _canonical_vendor(raw: str, product: str = "") -> str:
    """CPE 里的厂商 token(cisco / huawei / tplink)换成本表的显示名。

    product 也一起参与匹配:HP 的 CPE 厂商 token 统一写 ``hp``,而产品名写着
    ProLiant 的其实是 HPE 的服务器 —— 表里 HPE 行排在 HP 行之前,靠产品名这一句
    把"打印机"和"带外管理口"分开。只看 vendor token 会把服务器标成打印机。
    """
    hit = _match_vendor(f"{raw} {product}".strip())
    if hit is not None:
        return hit[0]
    # 表里没有的厂商:CPE 的写法是权威的,只是把下划线还原成空格、单 token 首字母大写。
    cleaned = raw.replace("_", " ").strip()
    return cleaned.title() if cleaned.isascii() else cleaned


def _prettify_model(product: str) -> Optional[str]:
    """CPE 产品名 → 人读型号:单 token 全大写(rv130w → RV130W),含空格保持原样。

    CPE 的产品名是规范化的全小写写法,``rv130w`` / ``ds920+`` 全大写回来就是厂商的
    写法;而 ``catalyst 2960s`` 这种带空格的是产品名不是型号,动它只会改坏原文。
    """
    token = (product or "").strip()
    if not token or token == "*":
        return None
    if "_" in token:
        return token.replace("_", " ")
    if re.fullmatch(r"[a-z0-9+.-]+", token):
        return token.upper()
    return token


def _parse_cpe(raw: str) -> Optional[Tuple[str, str]]:
    """CPE 2.2 URI / 2.3 格式化串 → (厂商, 产品名);不是硬件类就 None。

    两种写法都要认,因为 Shodan 同一份数据里会混着给:

        cpe:/h:cisco:rv130w                            (CPE 2.2 URI)
        cpe:2.3:h:cisco:rv130w:1.0:*:*:*:*:*:*:*       (CPE 2.3 格式化串)

    只认 part == "h"(hardware)。``a`` 是应用、``o`` 是操作系统,理由见模块 docstring。
    """
    parts = (raw or "").strip().split(":")
    if len(parts) >= 5 and parts[0].lower() == "cpe" and parts[1] == "2.3":
        part, vendor, product = parts[2], parts[3], parts[4]
    elif len(parts) >= 4 and parts[0].lower() == "cpe" and parts[1].startswith("/"):
        part, vendor, product = parts[1][1:], parts[2], parts[3]
    else:
        return None
    if part != "h":
        return None
    vendor, product = vendor.strip(), product.strip()
    if not vendor or vendor == "*" or not product or product == "*":
        return None
    return vendor, product


def _model_from_text(vendor: str, text: str) -> Optional[str]:
    """在该厂商自己的型号正则里找第一个命中;没有命中就是 None(不猜)。"""
    for rule_vendor, pattern, upper in _MODEL_RULES:
        if rule_vendor != vendor:
            continue
        found = re.search(pattern, text, re.IGNORECASE)
        if found is None:
            continue
        token = found.group(1).strip()
        if not token:
            continue
        return token.upper() if upper else token
    return None


def _category_for_model(vendor: str, model: Optional[str]) -> Optional[str]:
    """型号前缀 → 类别;认不出返回 None(交给厂商表兜底)。"""
    if not model:
        return None
    for rule_vendor, pattern, category in _CATEGORY_BY_MODEL:
        if rule_vendor == vendor and re.match(pattern, model, re.IGNORECASE):
            return category
    return None


def _os_from_text(vendor: str, text: str) -> Optional[str]:
    """从同一段文本里读系统版本(读不出就是 None,不编)。"""
    for rule_vendor, pattern, label in _OS_RULES:
        if rule_vendor != vendor:
            continue
        found = re.search(pattern, text, re.IGNORECASE)
        if found is None:
            continue
        value = found.group(1).strip()
        if value:
            return label % value
    return None


# ==================== 各类证据的提取 ====================


def _signal_from_snmp(snmp_descr: Optional[str]) -> Optional[_Signal]:
    """SNMP sysDescr —— 最硬的证据,描述串里通常直接写着厂商 + 型号 + 系统版本。"""
    raw = (snmp_descr or "").strip()
    if not raw:
        return None
    # banner.snmp_descr() 返回的是 "<sysDescr> | sysName=<名字>"。只解析 sysDescr 那一段:
    # sysName 是**客户自己起的名字**(core-sw-01 / cisco-lab / C2960S-test),
    # 从里面认型号等于把客户的命名习惯当证据。
    descr = raw.split("| sysName=")[0].strip()
    hit = _match_vendor(descr)
    if hit is None:
        # 描述串里没有品牌(比如 "Linux 3.10.0"),这不是"设备型号证据"。
        return None
    vendor, category = hit
    model = _model_from_text(vendor, descr)
    return _Signal(
        level="high",
        line=f"snmp sysDescr: {_clip(descr)}",
        vendor=vendor,
        model=model,
        category=_category_for_model(vendor, model) or category,
        os_name=_os_from_text(vendor, descr),
    )


def _signals_from_cpes(cpes: Iterable[str]) -> List[_Signal]:
    """硬件 CPE —— "厂商:产品名"就是"厂商:型号",这一档直接给到 high。

    刻意**不**做数量截断:CPE 列表来自 InternetDB(单 IP 几条),解析是纯字符串操作,
    而截断意味着"第 N 条之后的硬件型号永远认不出来" —— 静默丢数据比多解析几十条更糟。
    """
    out: List[_Signal] = []
    for raw in cpes:
        parsed = _parse_cpe(str(raw))
        if parsed is None:
            continue
        vendor_raw, product = parsed
        vendor = _canonical_vendor(vendor_raw, product)
        model = _prettify_model(product)
        out.append(
            _Signal(
                level="high",
                line=f"cpe: {_clip(str(raw))}",
                vendor=vendor,
                model=model,
                category=_category_for_model(vendor, model) or _vendor_default_category(vendor),
            )
        )
    return out


def _ssh_vendor(text: Optional[str]) -> Optional[_Signal]:
    """厂商专属 SSH 横幅。只认 _SSH_RULES 里那几种写法,别的一律不认。"""
    hay = (text or "").strip().lower()
    if not hay:
        return None
    for pattern, vendor, category in _SSH_RULES:
        if re.search(pattern, hay):
            return _Signal(
                level="high",
                line=f"ssh banner: {_clip(text or '')}",
                vendor=vendor,
                category=category,
            )
    return None


def _signals_from_banners(banners: Iterable[ServiceBanner]) -> List[_Signal]:
    """服务横幅。

    SSH 横幅走 high(协议规定的机器标识);其他协议的产品名只算 medium ——
    FTP/SMTP 横幅里的 "Microsoft FTP Service" 说明"上面跑着什么软件",不说明
    "这台机器是谁造的",和 Server 头是同一档证据。

    这里只匹配**解析出来的 product**,不匹配原始横幅:「原始横幅」里可能是欢迎语、
    公告、甚至 HTML 标题,拿它做厂商匹配会被文案里的品牌名骗。SSH 是唯一例外,
    因为它的横幅格式是 RFC 4253 规定死的。
    """
    out: List[_Signal] = []
    for banner in banners:
        raw = (getattr(banner, "banner", "") or "").strip()
        product = (getattr(banner, "product", "") or "").strip()
        port = getattr(banner, "port", 0) or 0
        service = str(getattr(banner, "service", "") or "").lower()
        if port == 22 or service == "ssh":
            ssh_signal = _ssh_vendor(raw) or _ssh_vendor(product)
            if ssh_signal is not None:
                out.append(ssh_signal)
                continue
        text = product
        hit = _match_vendor(text)
        if hit is None:
            continue
        vendor, category = hit
        label = f"service banner {port}" if port else "service banner"
        out.append(
            _Signal(
                level="medium",
                line=f"{label}: {_clip(text)}",
                vendor=vendor,
                category=category,
                os_name=_os_from_text(vendor, text),
            )
        )
    return out


def _signals_from_http(
    server: Optional[str], title: Optional[str], tech: Iterable[str]
) -> List[_Signal]:
    """Server 头 / 页面标题 / 技术指纹里的品牌 —— 只到 medium。

    为什么只给 medium:这三样都是**网页层**的文本,而网页层可以被改、被代理、被
    客户复制。一台挂着 "Synology DiskStation" 标题的服务器可能是群晖,也可能只是
    某台 Linux 上部署的群晖管理页面。能定厂商,够了;不能当"型号结论"。
    """
    out: List[_Signal] = []
    for label, value in (("http server", server), ("http title", title)):
        text = (value or "").strip()
        if not text:
            continue
        hit = _match_vendor(text)
        if hit is None:
            continue
        vendor, category = hit
        out.append(
            _Signal(
                level="medium",
                line=f"{label}: {_clip(text)}",
                vendor=vendor,
                category=category,
                os_name=_os_from_text(vendor, text),
            )
        )
    for item in tech:
        text = str(item or "").strip()
        if not text:
            continue
        hit = _match_vendor(text)
        if hit is None:
            # nginx / PHP / jQuery 之类:说明"跑着什么软件",不说明"是什么设备"。
            continue
        vendor, category = hit
        out.append(
            _Signal(level="medium", line=f"tech: {_clip(text)}", vendor=vendor, category=category)
        )
    return out


def _signals_from_tls(subject: Optional[str], issuer: Optional[str]) -> List[_Signal]:
    """证书的 CN / O —— 厂商级 medium。

    设备出厂证书里的组织名经常直接是厂商("Synology Inc." / "MikroTik"),但证书
    是客户可以换发的(内网 CA、Let's Encrypt),所以只到 medium。
    """
    out: List[_Signal] = []
    for label, value in (("tls subject", subject), ("tls issuer", issuer)):
        text = (value or "").strip()
        if not text:
            continue
        hit = _match_vendor(text)
        if hit is None:
            continue
        vendor, category = hit
        out.append(
            _Signal(level="medium", line=f"{label}: {_clip(text)}", vendor=vendor, category=category)
        )
    return out


def _signals_from_ports(ports: Iterable[int]) -> List[_Signal]:
    """端口组合 —— 唯一一档 low:只给类别。"""
    seen = set()
    for port in ports:
        try:
            seen.add(int(port))
        except (TypeError, ValueError):
            continue
    if not seen:
        return []
    printed = ",".join(str(port) for port in sorted(seen))
    for required, category in _PORTS_CATEGORY:
        if all(port in seen for port in required):
            return [_Signal(level="low", line=f"open ports: {printed}", category=category)]
    return []


# ==================== 入口 ====================


def _collect(
    *,
    cpes: Iterable[str],
    server: Optional[str],
    title: Optional[str],
    tech: Iterable[str],
    tls_subject: Optional[str],
    tls_issuer: Optional[str],
    ssh_banner: Optional[str],
    snmp_descr: Optional[str],
    banners: Iterable[ServiceBanner],
    ports: Iterable[int],
) -> List[_Signal]:
    """把所有输入变成证据,并按证据强度从高到低排好(同档保持上面的书写顺序)。"""
    signals: List[_Signal] = []
    for candidate in (
        _signal_from_snmp(snmp_descr),
        _ssh_vendor(ssh_banner),
    ):
        if candidate is not None:
            signals.append(candidate)
    signals.extend(_signals_from_cpes(cpes))
    signals.extend(_signals_from_banners(banners))
    signals.extend(_signals_from_http(server, title, tech))
    signals.extend(_signals_from_tls(tls_subject, tls_issuer))
    signals.extend(_signals_from_ports(ports))
    # 稳定排序:同档证据保持上面的顺序(SNMP 在 SSH 横幅之前、SSH 横幅在 CPE 之前)。
    # 顺序不是随意的 —— **自己看到的东西排在第三方观测之前**:sysDescr 和 SSH 横幅是
    # 我们真的连上去读到的,而 CPE 来自 InternetDB(Shodan 看到的),两者打架时留前者。
    return sorted(signals, key=lambda item: -_LEVEL_RANK.get(item.level, 0))


#: 真正的 **CDN 边缘**:这些 IP 上不可能看到"目标主机",只可能是别人的边缘节点。
#:
#: 为什么必须和"云厂商"分开(1.1.9 实测踩到):scanme.nmap.org 落在 Linode 的 IP 上,
#: 而早先的实现把"IP 属于某个云厂商"直接当成 `category="cdn"` + `vendor="Linode"`,
#: 报告上就出现"型号 Linode"。这两件事的含义完全不同:
#:
#:   - CDN 边缘(Cloudflare / Akamai / Fastly …)—— **原站被藏在后面**,
#:     "看不到型号"本身就是一条结论(你测的不是真身);
#:   - 云主机(AWS / Linode / 阿里云 ECS …)—— 那是**客户自己的机器**,
#:     看不到型号只是因为没打探到,跟"被 CDN 挡住"无关。
#:
#: 把后者写成型号,等于给一台 Ubuntu 云主机安了个叫 "Linode" 的型号。
_CDN_VENDORS = frozenset(
    {
        "Cloudflare",
        "Akamai",
        "Fastly",
        "CloudFront",
        "Imperva",
        "Sucuri",
        "Bunny",
    }
)


def is_cdn_vendor(name: Optional[str]) -> bool:
    """这个名字是不是"边缘节点型"的 CDN。大小写无关;认不出返回 False。"""
    return (name or "").strip().lower() in {item.lower() for item in _CDN_VENDORS}


def identify(
    *,
    cpes: Iterable[str] = (),
    server: Optional[str] = None,
    title: Optional[str] = None,
    tech: Iterable[str] = (),
    tls_subject: Optional[str] = None,
    tls_issuer: Optional[str] = None,
    ssh_banner: Optional[str] = None,
    snmp_descr: Optional[str] = None,
    banners: Iterable[ServiceBanner] = (),
    ports: Iterable[int] = (),
    cloud: Optional[str] = None,
) -> Optional[DeviceInfo]:
    """把一组证据收敛成一台主机的型号结论;没有任何信号时返回 None。

    证据分级(``confidence`` 取**最强**的那条,``evidence`` 累积所有不矛盾的行):

        high    snmp sysDescr / 硬件 CPE(``cpe:/h:``)/ 厂商专属 SSH 横幅
        medium  Server 头 / 页面标题 / TLS 组织名 / 技术指纹里的品牌
        low     只有端口组合(只能给类别,给不了厂商)

    冲突处理:两条证据给出**不同厂商**时,保留先出现的那条(排序后即证据更强的那条),
    并追加一行 ``conflict: …`` 说明另一条说了什么 —— 不硬合并、也不悄悄丢掉,
    因为"这台机器同时像 Cisco 和华为"本身就是值得人看一眼的信息。

    云厂商(``cloud`` 非空):ASN 只说明"IP 属于谁",不说明"这台设备是什么",所以
    没有别的设备证据时返回一行 ``category="cdn"`` 的结论(``model`` 恒为 None);
    如果同时有 sysDescr / CPE 这类真的设备证据,设备说了算,云厂商只作为证据留着。
    """
    signals = _collect(
        cpes=cpes,
        server=server,
        title=title,
        tech=tech,
        tls_subject=tls_subject,
        tls_issuer=tls_issuer,
        ssh_banner=ssh_banner,
        snmp_descr=snmp_descr,
        banners=banners,
        ports=ports,
    )
    primary = next((item for item in signals if item.vendor), None)
    cloud_name = (cloud or "").strip() or None

    if primary is None:
        # 没有任何证据敢说厂商。剩下的可能性只有两种:在 CDN 后面,或者只有端口。
        if cloud_name and is_cdn_vendor(cloud_name):
            # confidence 只给 medium,是刻意的:ASN 是一条**硬**证据,但它证明的是
            # "这个 IP 属于 Cloudflare",不是"对面这台设备是什么"。升到 high 会让前端
            # 把 CDN 行画得和 SNMP 认出的交换机一样确定,而这两件事的可靠度不是一回事。
            # model 恒为 None —— 边缘节点上不可能看到型号。
            return DeviceInfo(
                vendor=cloud_name,
                model=None,
                category="cdn",
                confidence="medium",
                evidence=[f"asn: {_clip(cloud_name)}"],
            )
        category_only = next((item for item in signals if item.category), None)
        if category_only is None:
            return None
        return DeviceInfo(
            category=category_only.category,
            confidence=category_only.level,
            evidence=[category_only.line],
        )

    vendor = primary.vendor
    model = primary.model
    category = primary.category
    os_name = primary.os_name
    confidence = primary.level
    evidence = [primary.line]
    conflicts: List[str] = []

    for item in signals:
        if item is primary:
            continue
        if item.vendor is not None and item.vendor != vendor:
            conflicts.append(f"conflict: {item.line} (kept {vendor})")
            continue
        if item.vendor is None:
            # 端口这类弱信号:一旦拿到了厂商,再拿端口去补类别就是让弱证据污染强结论
            # (一个开着 9100 的 Cisco 设备会被读成打印机)。
            continue
        # 同厂商:补空位,不覆盖已经确定的字段。同厂商不同型号(SNMP 说 C2960S、
        # CPE 说 RV130W)不写 conflict —— 那种情况是证据源本身的分歧,写进 evidence
        # 只会让人以为我们识别错了;保留先到的那条即可。
        model = model or item.model
        category = category or item.category
        os_name = os_name or item.os_name
        if item.line not in evidence:
            evidence.append(item.line)

    category = _category_for_model(vendor, model) or category
    if cloud_name:
        evidence.append(f"asn: {_clip(cloud_name)}")

    return DeviceInfo(
        vendor=vendor,
        model=model,
        category=category,
        os=os_name,
        confidence=confidence,
        evidence=[line for line in evidence if line] + conflicts,
    )
