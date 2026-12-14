"""资产清单 —— 把散在四处的表并成"一台主机一行"。

为什么需要它
------------
1.1.8 及之前的输出是三张互不相干的表:subdomains(名字)、assets(IP + 端口)、
live_assets(HTTP 存活)。它们之间只能靠人脑 join,而 join 出来的那份东西才是
用户真正要的:"这台机器是什么、它归谁、上面跑着什么"。这份 join 还有个更实际
的用处:实测 example.com 的 5503 个子域里只有个位数能解析出 IP —— 按名字列的
清单会让人高估自己的暴露面,按主机列的清单不会。

这个模块只做一件事:一次确定性的 join。它**零网络零 IO**,输入全是已经算好的
对象(解析结果、IP 画像、服务横幅、型号结论),所以它能被穷举测试,也能被主动
深度阶段在"补完横幅之后再算一遍"时原样复用。

三条边界,后面每一行代码都在守它们
----------------------------------
1) **不重新推断状态**。四种 status 严格来自 resolve.py 的结论,这里只负责搬运;
   2.0 起的第五种 wildcard 来自 wildcard.py,同样只搬运。
   清单最容易撒的谎是把"这一轮没查"(unchecked)写成"查了,没有"(unresolved)——
   前者是预算不够,后者是资产真的没了,处置方式完全不同。第二个谎是通配
   (wildcard):名字能解析,但每个名字都能,那不是一台机器。
2) **缺数据不抛异常,但要说话**。所有输入都可能缺失(解析没跑、IP 画像被关掉、
   横幅被授权闸挡住),缺了就给空列表 + 一句中文解释(device_note),而不是让
   调用方去猜这一列为什么是空的。
3) **排序按情报丰富度,不按字母序**。清单最多显示 INVENTORY_MAX_ROWS 行,人只看
   得到第一屏;字母序会把"有型号、有 HTTP、有端口"的机器混在几千个只剩名字的
   残留里,而第一屏决定了这份清单一共值不值钱(打分规则见 _score)。
"""

from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

from app.core.config import Settings
from app.schemas.scan import (
    AssetRecord,
    DeviceInfo,
    HostAsset,
    HostHttp,
    Inventory,
    IpIntel,
    LiveAsset,
    ServiceBanner,
    WildcardInfo,
    WildcardZone,
)
from app.services.deep.device import is_cdn_vendor
from app.services.deep.resolve import (
    STATUS_NXDOMAIN,
    STATUS_RESOLVED,
    STATUS_UNCHECKED,
    STATUS_UNRESOLVED,
    STATUS_WILDCARD,
    HostResolution,
)

# ---- 给用户看的"为什么没有型号" ----
# 这几句话是 UI 上那一列的全部文案,除了这里与主动深度阶段没有第三处定义。
# 措辞刻意写成"原因 + 后果"而不是"未知":用户看到"未知"只会关掉这一列,
# 看到"落在 CDN/云厂商 IP 上,型号不可见"才知道是代理挡住了,不是扫描器坏了。
NOTE_NOT_CHECKED = "本轮没来得及解析"
NOTE_NO_IP = "未解析到 IP,无法探测"
NOTE_CDN_HIDDEN = "落在 CDN/云厂商 IP 上,型号不可见"
NOTE_CLOUD_VM = "落在云厂商 IP 上(云主机),看不到硬件型号"
NOTE_NO_PORTS = "没有开放端口证据,未做横幅/SNMP"
NOTE_NO_PLATFORM_SIGNAL = "横幅与 SNMP 都没有给出厂商特征"
# 「为什么这一行没有型号」在通配行上的答案是:它根本不是一个独立主机。
# 不写这一句,读者会以为扫描器没扫到它 —— 而真相是它压根不值得扫。
NOTE_WILDCARD = "名字由通配 DNS(*.parent)合成,不是独立主机,未探测"
NOTE_WILDCARD_KEPT = "落在通配区地址上,但证书日志见过这个名字,按真名保留"

# ---- 排序权重(文档定的规则)----
# 分值之间的间隔是刻意的:4/3/2/1 让"多一层证据"真的能压过"少一层证据",
# 只有同分时才轮到 host 字典序。权重改了等于改了清单的第一屏。
_SCORE_DEVICE = 4
_SCORE_HTTP = 3
_SCORE_IPS = 2
_SCORE_PORTS = 1
_SCORE_ROLES = 1
#: 通配行的扣分。比所有正向权重之和(4+3+2+1+1=11)还大,所以任何一行真主机
#: 都排在它前面;通配行之间仍按 IP / 角色分先后,不会退化成一个无序的尾巴。
_SCORE_WILDCARD_PENALTY = 12

#: 配置缺失/非法时的行数上限,与 config.py 的默认值保持一致。
_DEFAULT_MAX_ROWS = 800

#: device.category 里算"网络设备"的那几类(文档:router/switch/firewall → network)。
_NETWORK_CATEGORIES = frozenset({"router", "switch", "firewall"})

_VALID_STATUSES = frozenset(
    {STATUS_RESOLVED, STATUS_UNRESOLVED, STATUS_NXDOMAIN, STATUS_UNCHECKED, STATUS_WILDCARD}
)

# ---- 主机名标签 → 角色 ----
# 为什么只认精确的标签:这些词是运维给机器起的用途名(mail / vpn / db),命中率很高,
# 但 `mail2` / `db01` 这种带编号的写法刻意**不**命中 —— 猜错的标签会让整列失去
# 可信度,而清单里的角色本来就只是提示,宁缺勿滥。
_LABEL_ROLE_RULES: Tuple[Tuple[Tuple[str, ...], str], ...] = (
    (("mail", "smtp", "imap", "pop", "webmail"), "mail"),
    (("vpn", "ssl-vpn", "openvpn", "wireguard"), "vpn"),
    (("admin", "panel", "manage", "console", "cp"), "admin"),
    (("api", "gateway"), "api"),
    (("dev", "test", "staging", "stg", "uat", "demo"), "dev"),
    (("db", "mysql", "sql", "mongo", "redis", "es", "elastic"), "db"),
    (("git", "gitlab", "gitea", "bitbucket"), "git"),
    (("jenkins", "ci", "cd", "drone", "argo"), "ci"),
    (("nas", "file", "ftp", "smb"), "nas"),
    (("camera", "nvr", "dvr", "ipc"), "camera"),
    (("printer", "print", "ipp"), "printer"),
    (("iot", "mqtt"), "iot"),
    (("cdn", "static", "asset"), "cdn"),
    (("grafana", "prometheus", "zabbix", "nagios", "monitor"), "monitor"),
)

# ---- 端口 → 角色 ----
# 端口是比名字更硬的证据:名字要人起,端口是机器自己开的。
# 刻意没有"22 + 3389 → 远程"这一条:几乎每台 Linux 都开着 22,
# 把它变成标签只会让标签失去区分度。
_PORT_ROLE_RULES: Tuple[Tuple[Tuple[int, ...], str], ...] = (
    ((3306, 5432, 6379, 9200, 27017), "db"),
    ((9100, 631), "printer"),
    ((554, 37777), "camera"),
    ((445,), "smb"),
)

#: CNAME 里出现这些片段就说明这台主机只是别人 CDN 上的一个别名。
_CDN_CNAME_MARKERS = (
    "cloudfront",
    "akamai",
    "fastly",
    "cloudflare",
    "azureedge",
    "edgekey",
    "alicdn",
    "kunlun",
    "cdn",
)

#: 横幅 / Server 头里能认出"网络设备"的特征串。只收厂商与系统名,
#: 不收 "router" 这类通用词 —— 那会让所有后台管理页都变成网络设备。
_NETWORK_HINTS = (
    "routeros",
    "mikrotik",
    "cisco",
    "ios software",
    "nx-os",
    "adaptive security appliance",
    "junos",
    "comware",
    "versatile routing platform",
    "fortigate",
    "fortios",
    "sonicos",
    "zywall",
    "arubaos",
    "big-ip",
)

#: 摄像头 / NVR 的横幅特征。同样只收厂商名,不收 "nvr"/"dvr" 这种短词。
_CAMERA_HINTS = (
    "hikvision",
    "dahua",
    "uniview",
    "ip camera",
    "network camera",
    "axis communications",
    "reolink",
)


# ==================== 小工具:把任意上游输入收干净 ====================


def _norm_host(host: Any) -> str:
    """主机名归一:DNS 不区分大小写,而清单的每一次 join 都靠名字相等。"""
    text = "" if host is None else str(host)
    return text.strip().lower().rstrip(".")


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_optional_int(value: Any) -> Optional[int]:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _port_set(values: Optional[Iterable[Any]]) -> Set[int]:
    """把任意上游给的端口收成一个干净的整数集合。

    端口来自测绘引擎 / InternetDB / 横幅三处,其中任何一处给出字符串或越界数字,
    都不该让整台主机消失;但也不该把这些值原样写进清单 —— 一个 70000 端口会让
    人去排查一个根本不存在的服务。
    """
    if values is None:
        return set()
    if isinstance(values, (int, str)):
        values = (values,)
    out: Set[int] = set()
    for value in values:
        try:
            port = int(value)
        except (TypeError, ValueError):
            continue
        if 0 < port < 65536:
            out.add(port)
    return out


def _unique_strings(values: Optional[Iterable[Any]], *, lower: bool = False) -> List[str]:
    """去空、去重,保持出现顺序。

    不排序:ips / cname 的顺序是解析器给的,第一顺位往往就是"首选地址",
    排序会把这个信息丢掉。需要确定性的地方(比如 tech)另有说明。
    """
    if values is None:
        return []
    if isinstance(values, str):
        values = (values,)
    out: List[str] = []
    seen: Set[str] = set()
    for value in values:
        text = ("" if value is None else str(value)).strip()
        if lower:
            text = text.lower().rstrip(".")
        if not text or text in seen:
            continue
        seen.add(text)
        out.append(text)
    return out


def _host_from_url(url: Any) -> str:
    """从 URL 里解析主机名,解析不出就给空串。"""
    text = "" if url is None else str(url).strip()
    if not text:
        return ""
    try:
        # 没写协议头的 URL("example.com/x")也要能解析出 host
        parsed = urlsplit(text if "//" in text else "//" + text)
        return _norm_host(parsed.hostname)
    except ValueError:
        # 畸形 URL(端口写成非数字、非法 IPv6 字面量)只影响这一条观测
        return ""


def _url_port(url: Any) -> int:
    text = "" if url is None else str(url).strip()
    try:
        parsed = urlsplit(text if "//" in text else "//" + text)
    except ValueError:
        return 0
    try:
        port = parsed.port
    except ValueError:
        return 0
    if port:
        return port
    return 443 if (parsed.scheme or "").strip().lower() == "https" else 80


def _index_by_key(mapping: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """把字典的键归一化(主机名小写去尾点 / IP 去空格),并丢掉 None 值。

    为什么必须归一:清单的每一次 join 都发生在字符串相等上(主机名、URL 里的
    host、IP)。上游只要有一个地方大小写不一致或者多一个空格,那一行就会显示成
    "没有解析结果 / 没有画像",而问题根本不在数据本身。
    值为 None 的键不是"没查到",那是上游用 None 表达缺失 —— 收进模型会让校验
    失败,而整份清单不该因为一个缺失的画像崩掉。
    """
    out: Dict[str, Any] = {}
    for key, value in (mapping or {}).items():
        normalized = _norm_host(key)
        if normalized and value is not None:
            out[normalized] = value
    return out


# ==================== 对外接口 ====================


def device_note_for(
    *,
    device: Optional[DeviceInfo],
    cloud: Optional[str] = None,
    ports: Optional[Iterable[int]] = None,
    status: str = STATUS_RESOLVED,
    wildcard: Optional[WildcardInfo] = None,
) -> str:
    """为什么没有型号 —— 中文一句话;有 device 时返回空串。

    为什么必须是公开函数
    --------------------
    "这一行为什么没有型号"要在两处算:被动清单(这里)和主动阶段补完横幅 / SNMP
    之后重算的那一次。两处各写一份 if/elif,半年后一定有一处忘了改,于是同一台
    机器在两张表里给出两种解释。措辞只在这里定义。

    判定顺序按"离原因最近"排,不按文档的枚举顺序
    -------------------------------------------
    device → 通配 → 没查 → 没 IP → 是边缘节点 → 没端口 → 有端口但没特征。
    越靠前的原因越上游:没解析到 IP 的机器一定也没有端口,若先判端口,解释就会
    写成"没有端口证据",读者跑去查横幅脚本,而真正的问题在解析预算。通配排在
    状态之前,因为"它由 *.parent 合成"比"没解析到 IP"更接近真相(它有 IP,只是
    那些 IP 是通配给的)。

    关于"没有 IP"
    -------------
    这个函数拿不到 ips(主动阶段手里可能根本没有解析结果),所以"没有 IP"由
    status 表达:unresolved / nxdomain 都是"解析过,但没有地址";resolve.py 保证
    resolved 一定带 IP,unchecked 另走一条 —— 三者不重叠。
    """
    if device is not None:
        return ""
    if wildcard is not None:
        return NOTE_WILDCARD_KEPT if getattr(wildcard, "kept", False) else NOTE_WILDCARD
    if status == STATUS_UNCHECKED:
        return NOTE_NOT_CHECKED
    if status in (STATUS_UNRESOLVED, STATUS_NXDOMAIN):
        return NOTE_NO_IP
    if str(cloud or "").strip():
        # 云主机与 CDN 边缘的措辞必须不同:前者"看不到型号"是因为没打探到,
        # 后者是因为你测到的根本不是真身 —— 后者更值得追。
        return NOTE_CDN_HIDDEN if is_cdn_vendor(cloud) else NOTE_CLOUD_VM
    if not _port_set(ports):
        return NOTE_NO_PORTS
    return NOTE_NO_PLATFORM_SIGNAL


def roles_for(
    host: str,
    ports: Optional[Iterable[int]] = None,
    http: Optional[HostHttp] = None,
    cname: Optional[Iterable[str]] = None,
    banners: Optional[Iterable[ServiceBanner]] = None,
) -> List[str]:
    """一台主机的角色标签:主机名 + 端口 + CNAME + 横幅。去重、升序。

    角色是**标签不是结论**
    --------------------
    `mail.example.com` 不一定是邮件服务器,但它是运维给这台机器的用途命名,
    是免费且高命中率的提示。所以标签要放在清单里(人一眼就能排序),但不能进
    风险结论 —— 这一列永远不会产生 finding。

    为什么 cdn 只认 CNAME
    --------------------
    `static.example.com` / `cdn.example.com` 只是起名习惯(经常只是一个普通的
    对象存储桶)。真正的证据是 CNAME 落在别人家的 CDN 域名上:那个域名是运营商
    替我们写的,不会撒谎。所以先按标签收,再用 CNAME 这道闸过滤 —— 文档那句
    "cdn 只在有 CNAME 指向 CDN 时加"就是这道闸。

    为什么还要看横幅 / Server 头
    ---------------------------
    文档把"网络设备 → network"写在横幅那一条里,而这里拿不到 DeviceInfo
    (那个由 device.py 算),所以按同样的思路直接读横幅与 Server 头里的厂商特征:
    `SSH-2.0-ROS`、`Cisco IOS Software`、`Server: RouterOS` 都能一眼定性。
    这也是 roles_for 收 http 的原因 —— 探活拿到的 Server 头和横幅是同一类证据,
    只是一个走 80/443、一个走别的端口。
    """
    roles: Set[str] = set()

    labels = [part for part in _norm_host(host).split(".") if part]
    for tokens, role in _LABEL_ROLE_RULES:
        if any(label in tokens for label in labels):
            roles.add(role)

    port_set = _port_set(ports)
    for wanted, role in _PORT_ROLE_RULES:
        if port_set.intersection(wanted):
            roles.add(role)

    server = str(getattr(http, "server", "") or "") if http is not None else ""
    hint_text = " ".join([server.lower()] + [_banner_text(b) for b in (banners or ())])
    if any(hint in hint_text for hint in _NETWORK_HINTS):
        roles.add("network")
    if any(hint in hint_text for hint in _CAMERA_HINTS):
        roles.add("camera")

    roles.discard("cdn")
    if _cname_is_cdn(cname):
        roles.add("cdn")

    return sorted(roles)


def build(
    *,
    domain: str,
    subdomains: Sequence[str],
    assets: Sequence[AssetRecord],
    live_assets: Sequence[LiveAsset],
    resolutions: Dict[str, HostResolution],
    ip_intel: Dict[str, IpIntel],
    services_by_host: Optional[Dict[str, List[ServiceBanner]]] = None,
    devices_by_host: Optional[Dict[str, DeviceInfo]] = None,
    host_sources: Optional[Dict[str, List[str]]] = None,
    resolve_note: str = "",
    settings: Settings,
) -> Inventory:
    """组装资产清单。纯函数:零网络、零 IO,输入全是已经算好的对象。

    ``domain`` 只在"一个主机名都没有"时进 note —— 一份空表必须能分清是扫错了
    域名,还是这个域名下真的什么都没有;有行的时候 note 留给截断与解析覆盖度。
    """
    hosts, collapsed = _unique_hosts(subdomains)

    # 所有 join 都落在这几个索引上:一次遍历建好,之后每台主机都是 O(1)。
    # 不建索引就是 5500 台主机 × 每个 IP / 每条存活观测 的 O(n²) 组装。
    res_by_host = _index_by_key(resolutions)
    intel_by_ip = _index_by_key(ip_intel)
    services_index = _index_by_key(services_by_host)
    devices_index = _index_by_key(devices_by_host)
    sources_index = _index_by_key(host_sources)
    ports_by_ip = _ports_by_ip(assets)
    lives_index = _live_by_host(live_assets)

    rows: List[HostAsset] = []
    for host in hosts:
        resolution = res_by_host.get(host)
        status = _status_of(resolution)
        # IP 也走同一套归一:ip_intel / assets 的键是归一过的,IPv6 的十六进制
        # 大小写不敏感 —— 不归一就会出现"IP 明明在画像里,清单却说没有画像"。
        ips = _unique_strings(getattr(resolution, "ips", None), lower=True)
        cname = _unique_strings(getattr(resolution, "cname", None), lower=True)

        # ---- 端口:本轮解析出的每个 IP 上的全部已知证据 ----
        ports: Set[int] = set()
        cloud_names: List[str] = []
        if status == STATUS_WILDCARD:
            # 通配行的 IP 是**共享**的:把那个 IP 的端口/云标记复制到几千个合成名字
            # 上,等于在说"这几千个名字都开着 3306" —— 事实是它们共用同一台机器。
            # 更糟的是风险引擎按"一行一个 finding"记,同一个开放端口会被重复触发几千次,
            # 把风险清单彻底淹掉。所以这一档不继承 IP 级证据(2.0)。
            services: List[Any] = []
        else:
            for ip in ips:
                ports |= ports_by_ip.get(ip, set())
                intel = intel_by_ip.get(ip)
                if intel is None:
                    continue
                ports |= _port_set(getattr(intel, "internetdb_ports", None))
                cloud = str(getattr(intel, "cloud", None) or "").strip()
                if cloud:
                    cloud_names.append(cloud)
            services = list(services_index.get(host) or [])
            # 横幅本身就是"这个端口开着"的硬证据(我们真的连上了),所以也并进 ports:
            # 否则会出现"有 SSH 横幅、device_note 却说没有端口证据"的自相矛盾。
            ports |= _port_set([getattr(banner, "port", None) for banner in services])
        port_list = sorted(ports)

        # ---- HTTP:一台主机只放一条观测,挑选规则见 _live_rank ----
        ranked = sorted(lives_index.get(host) or [], key=_live_rank)
        primary = ranked[0] if ranked else None
        http = _to_http(primary) if primary is not None else None
        # 证书和 HTTP 观测未必来自同一条记录(http-only 的站也可能有 tls 字段),
        # 所以单独按"第一台带 tls 的观测"取,别让一条观测的空字段吃掉证书。
        tls = next(
            (getattr(asset, "tls", None) for asset in ranked if getattr(asset, "tls", None) is not None),
            None,
        )

        device = devices_index.get(host)
        # device_note 只认第一个 IP 的云标记:它解释的是"这一行为什么没有型号",
        # 给一个最可能的原因就够了;cdn_hosts 那个统计才按"任一 IP"算。
        first_intel = intel_by_ip.get(ips[0]) if ips else None
        first_cloud = getattr(first_intel, "cloud", None) if first_intel is not None else None

        roles = _evidence_roles(
            roles_for(host, port_list, http, cname, services),
            device=device,
            cloud_names=cloud_names,
        )

        rows.append(
            HostAsset(
                host=host,
                status=status,
                ips=ips,
                cname=cname,
                sources=_unique_strings(sources_index.get(host)),
                ports=port_list,
                http=http,
                tech=_merge_tech(ranked),
                tls=tls,
                services=services,
                wildcard=getattr(resolution, "wildcard", None),
                device=device,
                device_note=device_note_for(
                    device=device,
                    cloud=first_cloud,
                    ports=port_list,
                    status=status,
                    wildcard=getattr(resolution, "wildcard", None),
                ),
                roles=roles,
            )
        )

    # 计数一致性:每一行有且只有一个 status,而 status 已被 _status_of 钳进上面
    # 五种,所以五个数相加必然等于 total。这是本模块唯一一条硬约束,测试直接断言。
    # wildcard_kept 不参与这条等式:它**包含在** resolved 里(命中通配但按真名保留),
    # 单独计数只是为了让报告能说"其中 N 个有证书证据"。
    counts = {
        status: 0
        for status in (
            STATUS_RESOLVED,
            STATUS_UNRESOLVED,
            STATUS_NXDOMAIN,
            STATUS_UNCHECKED,
            STATUS_WILDCARD,
        )
    }
    for row in rows:
        counts[row.status] = counts.get(row.status, 0) + 1

    wildcard_kept = sum(
        1
        for row in rows
        if row.wildcard is not None and getattr(row.wildcard, "kept", False)
    )
    zones = _wildcard_zones(rows)

    # 先排序再截断:截断砍掉的必须是"最没情报"的尾部,而不是列表末尾的行。
    ordered = sorted(rows, key=lambda row: (-_score(row), row.host))
    shown = ordered[:_max_rows(settings)]

    # 这三个数按 rows 统计(而不是按全部主机):面板上"识别到型号 12 台"必须能在
    # 表格里数出 12 行,否则用户会以为表格漏了行。排序把有证据的行放在最前,
    # 所以截断只会砍掉没证据的尾部,这个口径与"全部主机"在正常输入下相等。
    ips_total = len({ip for row in shown for ip in row.ips})
    devices_identified = sum(1 for row in shown if _is_identified_device(row.device))
    cdn_hosts = sum(1 for row in shown if _row_on_cloud(row.ips, intel_by_ip))

    if rows:
        note_parts = [f"showing {len(shown)} of {len(rows)} row(s)"]
        if collapsed:
            note_parts.append(f"{collapsed} duplicate/blank name(s) collapsed")
        if resolve_note:
            note_parts.append(f"resolve: {resolve_note}")
        note = "; ".join(note_parts)
    else:
        # 空输入不写 "showing 0 of 0 row(s)":那句话读起来像被截断,而实际是
        # 一个主机名都没有。
        note = f"no host to list for {domain}" if domain else "no host to list"

    return Inventory(
        total=len(rows),
        rows=shown,
        # IP 画像单独放一份:一个 IP 可能被几十台主机共用(CDN 边缘 / 共享虚机),
        # 在每一行里复制一遍会让 JSON 膨胀几倍,而 IP 的归属与它挂了几台主机无关。
        # 行里的 ips 就是这里的键,读者按需 join。
        ip_intel=dict(intel_by_ip),
        truncated=len(ordered) > len(shown),
        resolved=counts[STATUS_RESOLVED],
        unresolved=counts[STATUS_UNRESOLVED],
        nxdomain=counts[STATUS_NXDOMAIN],
        unchecked=counts[STATUS_UNCHECKED],
        wildcard=counts[STATUS_WILDCARD],
        wildcard_kept=wildcard_kept,
        wildcard_zones=zones,
        ips_total=ips_total,
        devices_identified=devices_identified,
        cdn_hosts=cdn_hosts,
        note=note,
    )


# ==================== 内部实现 ====================


def _status_of(resolution: Optional[HostResolution]) -> str:
    """取出这一行的状态;缺失或非法一律折成 unchecked。

    为什么非法值不能原样保留:五个计数桶的和必须恒等于 total。留一个第六种状态,
    界面上就会出现"总数 5503、五个数加起来 5500",而没人说得清差的那 3 个去哪了。
    折成 unchecked 至少是一句真话:这一轮我们确实没有关于它的结论。
    """
    raw = getattr(resolution, "status", None) if resolution is not None else None
    status = str(raw or "").strip().lower()
    return status if status in _VALID_STATUSES else STATUS_UNCHECKED


def _wildcard_zones(rows: Sequence[HostAsset]) -> List[WildcardZone]:
    """把行上的通配结论汇总成"区"。按命中主机数降序,同数按基域升序。

    为什么要在清单里汇总而不是让报告自己去数 rows:``rows`` 会被
    INVENTORY_MAX_ROWS 截断,而"这次识别到几个通配区"必须按**全部主机**算 ——
    用截断后的行数去数,域名越大越会得出"没有通配"的相反结论。
    """
    buckets: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        info = row.wildcard
        if info is None:
            continue
        key = str(getattr(info, "parent", "") or getattr(info, "label", "") or "")
        if not key:
            continue
        slot = buckets.get(key)
        if slot is None:
            slot = {
                "label": str(getattr(info, "label", "") or f"*.{key}"),
                "parent": key,
                "zone": str(getattr(info, "zone", "") or ""),
                "ips": list(getattr(info, "ips", None) or []),
                "ttl": int(getattr(info, "ttl", 0) or 0),
                "samples": int(getattr(info, "samples", 0) or 0),
                "hit_rate": float(getattr(info, "hit_rate", 0.0) or 0.0),
                "hosts": 0,
                "demoted": 0,
                "kept": 0,
            }
            buckets[key] = slot
        slot["hosts"] += 1
        if row.status == STATUS_WILDCARD:
            slot["demoted"] += 1
        else:
            slot["kept"] += 1
    return [
        WildcardZone(**slot)
        for slot in sorted(buckets.values(), key=lambda item: (-item["hosts"], item["parent"]))
    ]


def _unique_hosts(subdomains: Optional[Iterable[Any]]) -> Tuple[List[str], int]:
    """归一 + 去重,返回 (主机列表, 被折叠的条数)。

    为什么不直接用 len(subdomains) 当 total:同一个名字可能被多个被动源各报一次,
    也可能大小写 / 末尾的点不同。留着就会出现两行一模一样的主机,而 ips_total
    只按不同 IP 算 —— 清单自己和自己对不上。折叠了多少条写进 note,读者才知道
    total 为什么可能比子域列表短。
    """
    hosts: List[str] = []
    seen: Set[str] = set()
    collapsed = 0
    for raw in subdomains or ():
        host = _norm_host(raw)
        if not host or host in seen:
            collapsed += 1
            continue
        seen.add(host)
        hosts.append(host)
    return hosts, collapsed


def _ports_by_ip(assets: Optional[Iterable[AssetRecord]]) -> Dict[str, Set[int]]:
    """按 IP 归并测绘记录里的端口。

    为什么按 IP 归并而不是按记录:同一个 IP 常常在 FOFA / Shodan / Hunter 里各有
    一条记录、端口各不相同。按记录取"第一条"会让清单内容取决于数据源的返回顺序,
    而它们其实都是同一台机器的观测。
    """
    index: Dict[str, Set[int]] = {}
    for asset in assets or ():
        ip = _norm_host(getattr(asset, "ip", None))
        if not ip:
            continue
        index.setdefault(ip, set()).update(_port_set(getattr(asset, "ports", None)))
    return index


def _live_host(asset: LiveAsset) -> str:
    """探活结果的主机名:先看 host 字段,空则从 url 兜底。

    ``live.host`` 是 1.1.9 才补的字段,空串表示"探活那一步没填";而 url 里一定
    带着我们要的那个名字。因为一个空字段就丢掉一次真实的 HTTP 观测没有道理。
    """
    host = _norm_host(getattr(asset, "host", None))
    return host or _host_from_url(getattr(asset, "url", None))


def _live_by_host(live_assets: Optional[Iterable[LiveAsset]]) -> Dict[str, List[LiveAsset]]:
    """按主机名归并存活观测。

    host 与 url 都解析不出主机名的观测没法归到任何一行 —— 它既不能进 rows,
    也没有哪个计数是从 live_assets 推出来的,所以丢掉它不会让任何数字对不上;
    留在索引里反倒会给一台不存在的主机配上一条 HTTP 证据。
    """
    index: Dict[str, List[LiveAsset]] = {}
    for asset in live_assets or ():
        host = _live_host(asset)
        if host:
            index.setdefault(host, []).append(asset)
    return index


def _live_rank(asset: LiveAsset) -> Tuple[int, int, int, str]:
    """一台主机有多条 HTTP 观测时,清单只放一条 —— 挑哪条必须是确定的。

    优先级:https(清单里唯一能填 tls 列的证书来自它)> 有标题的(说明是业务页,
    而不是空跳转)> 端口小的 > URL 字典序。后两项的唯一作用是让同一份输入每次
    排序结果一致 —— 次序不确定的话,两次扫描的清单就没法逐行 diff。
    """
    url = "" if getattr(asset, "url", None) is None else str(asset.url)
    scheme_rank = 0 if url.strip().lower().startswith("https") else 1
    title_rank = 0 if getattr(asset, "title", None) else 1
    return (scheme_rank, title_rank, _url_port(url), url)


def _to_http(asset: LiveAsset) -> HostHttp:
    """把 LiveAsset 压成清单里的紧凑视图(为什么另立模型见 HostHttp 的 docstring)。"""
    security = getattr(asset, "security", None)
    return HostHttp(
        url="" if getattr(asset, "url", None) is None else str(asset.url),
        # status_code 是必填字段,而上游工具偶尔给 None。清单里写 0(未知)也好过
        # 让整份清单构建失败 —— 一个数字不该拖垮一次扫描。
        status_code=_as_int(getattr(asset, "status_code", None)),
        title=getattr(asset, "title", None),
        server=getattr(asset, "server", None),
        powered_by=getattr(asset, "powered_by", None),
        content_type=getattr(asset, "content_type", None),
        content_length=_as_optional_int(getattr(asset, "content_length", None)),
        redirect_to=getattr(asset, "redirect_to", None),
        grade=getattr(security, "grade", None) if security is not None else None,
    )


def _merge_tech(assets: Iterable[LiveAsset]) -> List[str]:
    """一台主机的技术指纹是它所有 HTTP 观测的并集。

    http 与 https 各一次观测时,其中一次没带 Server 头不代表技术栈不同。
    排序只是为了两次扫描的清单能逐字对比(指纹是集合语义,顺序没有含义)。
    """
    seen: Dict[str, str] = {}
    for asset in assets or ():
        for item in getattr(asset, "tech", None) or ():
            text = "" if item is None else str(item).strip()
            key = text.lower()
            if key and key not in seen:
                seen[key] = text
    return sorted(seen.values(), key=str.lower)


def _banner_text(banner: Any) -> str:
    """横幅里所有能说明"对面是什么"的文本,拼成一段小写串。

    只看 product / service / banner:version 里全是数字,掺进来只会制造偶然命中。
    """
    parts: List[str] = []
    for field in ("product", "service", "banner"):
        value = getattr(banner, field, None)
        if value:
            parts.append(str(value))
    return " ".join(parts).lower()


def _cname_is_cdn(cname: Optional[Iterable[Any]]) -> bool:
    for name in cname or ():
        text = "" if name is None else str(name).strip().lower()
        if text and any(marker in text for marker in _CDN_CNAME_MARKERS):
            return True
    return False


def _evidence_roles(
    roles: Iterable[str], *, device: Optional[DeviceInfo], cloud_names: Sequence[str]
) -> List[str]:
    """roles_for 拿不到的两条证据:devices_by_host 与 ip_intel。

    roles_for 的签名只有 (host, ports, http, cname, banners),而文档里的规则
    还需要"设备类别"和"这个 IP 被标记为云"。它们只能在 build 里补,补的规则与
    文档逐字一致:router/switch/firewall → network,camera → camera,
    IP 落在云上 → cdn(CNAME 那条闸已经在 roles_for 里做过一次)。
    """
    merged = set(roles)
    category = ""
    if device is not None:
        category = str(getattr(device, "category", "") or "").strip().lower()
    if category in _NETWORK_CATEGORIES:
        merged.add("network")
    elif category == "camera":
        merged.add("camera")
    # 只有"边缘型 CDN"才打 cdn 角色。云主机(AWS / Linode / 阿里云 ECS)上跑的是
    # 客户自己的机器,给它打 `cdn` 会让人以为"原站被藏起来了"—— 那是另一件事。
    if any(is_cdn_vendor(name) for name in cloud_names):
        merged.add("cdn")
    return sorted(merged)


def _score(row: HostAsset) -> int:
    """情报丰富度打分:这一行"证据链有多长"。

    device 最贵(它背后是 SNMP / CPE / 横幅一整套证据),http 次之(说明机器真的
    活着且有响应),ips 说明"这确实是一台机器",ports / roles 是附加值。
    同分时由 host 升序决定,保证两次扫描的清单能逐行对比。

    通配行减一大截(2.0):它同样有 IP(通配给的),不加这一条就会和真主机混排;
    而 INVENTORY_MAX_ROWS 截断砍的是尾部 —— 通配行必须排在尾部,否则 3000 行
    上限会被几千个假名字占满,真主机反而被截掉。这是"排序决定清单值不值钱"最
    直接的一次体现。
    """
    score = 0
    if row.wildcard is not None and not getattr(row.wildcard, "kept", False):
        score -= _SCORE_WILDCARD_PENALTY
    if row.device is not None:
        score += _SCORE_DEVICE
    if row.http is not None:
        score += _SCORE_HTTP
    if row.ips:
        score += _SCORE_IPS
    if row.ports:
        score += _SCORE_PORTS
    if row.roles:
        score += _SCORE_ROLES
    return score


def _is_identified_device(device: Optional[DeviceInfo]) -> bool:
    """这一行的 device 算不算"识别到了型号"。

    纯 CDN 结论不算:它的意思是"我们看到的是别人的边缘节点",把它计入
    "识别到型号"会让这个数字虚高,而且和 cdn_hosts 重复计。
    """
    if device is None:
        return False
    category = str(getattr(device, "category", "") or "").strip().lower()
    if category == "cdn":
        return False
    return bool(getattr(device, "vendor", None) or getattr(device, "model", None))


def _row_on_cloud(ips: Iterable[str], intel_by_ip: Dict[str, Any]) -> bool:
    """这一行的任一 IP 是否落在 CDN / 云厂商上。

    为什么是"任一"而不是"全部":一台主机只要有一个 IP 在边缘上,原站就已经被
    藏起来了一层;说成"不是 CDN"会漏掉最重要的那个解释。
    """
    for ip in ips:
        intel = intel_by_ip.get(ip)
        if intel is not None and getattr(intel, "cloud", None):
            return True
    return False


def _max_rows(settings: Any) -> int:
    raw = getattr(settings, "INVENTORY_MAX_ROWS", _DEFAULT_MAX_ROWS)
    if raw is None:
        return _DEFAULT_MAX_ROWS
    try:
        cap = int(raw)
    except (TypeError, ValueError):
        # 配错类型不该让整份清单消失:退回默认值,清单还能看。
        return _DEFAULT_MAX_ROWS
    # 0 / 负数只会让清单永远是空的,那不是有意义的配置(配置校验也禁止 0);
    # 钳到 1 至少还能看到一行,而且"被截断"会由 truncated 与 note 同时说出来。
    return max(1, cap)
