"""IP 画像 —— 一个 IP 归谁、在什么网段、是不是云,以及别人已经看到过什么。

为什么值得单独一层
------------------
子域名清单与端口表描述的只是"我们的名字指向哪台机器",它们回答不了 ASM 里最先被问到的
三个问题:这台机器**归谁**(ASN / 网段 / 国家)、它是不是**云或 CDN 的边缘**(如果是,
那我们看到的根本不是原站)、以及**别人**已经看到过它开着什么。这三件事的成本几乎为零:
两次 DNS TXT 加一次 HTTPS 请求,没有任何一个包是打向目标的。

为什么要逐个来源记失败,而不是整体降级
--------------------------------------
三个来源的可靠性差得很远:Team Cymru 的 DNS 极少挂,InternetDB 会限速甚至整段不可用,
反解则经常**本来就没有记录**。任何一处失败只影响它自己那一格,所以单来源失败写进
``errors``,这个 IP 照样返回。反过来,如果因为 InternetDB 超时就把整个 IP 从结果里删掉,
读者会以为"这个 IP 查不到归属",而实际上 ASN 那一格是好的。部分数据比没有数据有用,
前提是读者能看见哪一格是空的 —— 那正是 ``errors`` 存在的理由。

为什么 ASN 走 DNS 而不走 IP 库
------------------------------
Team Cymru 把 whois 数据发布在 DNS 上:一次 TXT 拿到 ASN / 网段 / 国家,再查一次拿到
AS 名称。没有 API key、没有配额、没有几十 MB 的离线库需要每周更新,而 DNS 本来就要走。
对"一个包都不发给目标"的这一层来说,这是成本最低的归属证据。

``cloud`` 字段的分量
-------------------
它不是"这台机器是云主机"的同义词:CDN 边缘 IP 说明我们看到的是缓存节点而不是原站,
这一条直接影响报告里"存活 1 个"该怎么读。所以 ``classify_cloud`` **只认有把握的**:
认不出返回 None,绝不写"可能是云" —— 一个错的云厂商标签比没有标签更误导人。
"""

import asyncio
import ipaddress
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from app.core.config import Settings
from app.schemas.scan import IpIntel

#: Team Cymru 的两个入口:前者 "IP → ASN/网段/国家",后者 "ASN → AS 名称"。
_ASN_ORIGIN_SUFFIX = "origin.asn.cymru.com"
_ASN_NAME_SUFFIX = "asn.cymru.com"

#: 第三方 API 的 UA。InternetDB 不要求 UA,但要留一个可追溯的标识 ——
#: 它是个免 key 的公益服务,被上游当成扫描器封掉就整层情报都没了。
_UA = {"User-Agent": "ReconifyX/1.1 (+asm-intel)"}

#: 单条 DNS 查询的墙钟上限(秒)。整体预算只有 ``DEEP_IP_BUDGET_SECONDS``(默认 6),
#: 若沿用 ``DNS_TIMEOUT_SECONDS``(默认 5),一个卡住的查询就能吃掉整批 IP 的预算。
#: 取 2.5 还能保证 ASN 的两步(先网段、再名称)最坏仍落在默认预算之内。
_MAX_DNS_SECONDS = 2.5

#: 第三方列表字段的保留条数。畸形 IP 的 ports 能到几百项,而它们会原样进 JSON 与表格 ——
#: 一条 IP 撑大响应体,上千条就会让报告打不开。
_MAX_LIST_ITEMS = 64

#: ASN → 云厂商。只收**专属**号段:这些 AS 里跑的基本就是该厂商自己的云/边缘主机。
#: 刻意不为了让表更长而收录转租或共享号段 —— 认错云厂商会让读者以为"看到的是缓存节点"。
_CLOUD_ASN: Dict[str, str] = {
    "AS13335": "Cloudflare",
    "AS16509": "AWS",
    "AS14618": "AWS",
    "AS8075": "Azure",
    "AS15169": "Google",
    "AS396982": "Google Cloud",
    "AS20940": "Akamai",
    "AS16625": "Akamai",
    "AS54113": "Fastly",
    "AS37963": "阿里云",
    "AS45102": "阿里云",
    "AS132203": "腾讯云",
    "AS136907": "华为云",
    "AS14061": "DigitalOcean",
    "AS63949": "Linode",
    "AS20473": "Vultr",
    "AS31898": "Oracle Cloud",
}

#: AS 名称关键字 → 云厂商。ASN 表里没有的厂商走这条(Team Cymru 原样给出
#: ``CLOUDFLARENET, US`` 这种串),所以按大写子串匹配。
#:
#: 这里刻意不含泛词:叫 ``*CLOUD*`` 的 AS 太多了,而 "Microsoft" / "Google" /
#: "Amazon" 之所以可以收,是因为它们自有号段就是自家的云与边缘(CPE 里那三个词
#: 完全不同,见 ``_CLOUD_HINTS``)。
_CLOUD_AS_NAME: Tuple[Tuple[str, str], ...] = (
    ("CLOUDFLARE", "Cloudflare"),
    ("AMAZON", "AWS"),
    ("MICROSOFT", "Azure"),
    ("AZURE", "Azure"),
    ("GOOGLE", "Google"),
    ("AKAMAI", "Akamai"),
    ("FASTLY", "Fastly"),
    ("ALIBABA", "阿里云"),
    ("ALICLOUD", "阿里云"),
    ("TENCENT", "腾讯云"),
    ("HUAWEICLOUD", "华为云"),
    ("HUAWEI", "华为云"),
    ("DIGITALOCEAN", "DigitalOcean"),
    ("LINODE", "Linode"),
    ("VULTR", "Vultr"),
    ("ORACLE", "Oracle Cloud"),
    ("IMPERVA", "Imperva"),
    ("INCAPSULA", "Imperva"),
    ("SUCURI", "Sucuri"),
    ("BUNNY", "Bunny"),
)

#: CPE 厂商 / Shodan 标签 → 云厂商。只收**名字本身即厂商**的写法。
#: ``microsoft`` / ``google`` / ``amazon`` 这三个 CPE 厂商值多半指的是操作系统或软件,
#: 拿它推云会把一台 Windows 机器说成 Azure —— 所以它们只出现在 AS 名称那条路里。
#: 同理,通用标签(``cdn`` / ``cloud`` / ``waf``)不在这张表里:它们说明"像云",
#: 不说明"是哪一家",而 ``cloud`` 字段要的是后者。
_CLOUD_HINTS: Dict[str, str] = {
    "cloudflare": "Cloudflare",
    "akamai": "Akamai",
    "fastly": "Fastly",
    "imperva": "Imperva",
    "incapsula": "Imperva",
    "sucuri": "Sucuri",
    "bunny": "Bunny",
    "bunnycdn": "Bunny",
}

#: 一次查询拿到的归属字段(Team Cymru 的第一条 TXT)。
@dataclass
class _AsnInfo:
    asn: Optional[str] = None
    asn_name: Optional[str] = None
    netblock: Optional[str] = None
    country: Optional[str] = None
    registry: Optional[str] = None


def _norm_asn(asn: Optional[str]) -> str:
    """``"13335"`` / ``"as13335"`` / ``"AS13335 "`` → ``"AS13335"``;认不出返回空串。

    多 AS 记录(``"13335 14061"``,同一前缀被多个 AS 宣告)在这里返回空串:
    它不是一个 AS,而把它截成第一个会让读者以为这个前缀只属于那一家。
    """
    text = str(asn or "").strip().upper()
    if text.startswith("AS"):
        text = text[2:]
    return f"AS{text}" if text.isdigit() else ""


def _cpe_vendor(cpe: str) -> str:
    """从 CPE 2.2 / 2.3 串里取 vendor 字段;格式不对返回空串。"""
    text = (cpe or "").strip().lower()
    if text.startswith("cpe:2.3:"):
        parts = text.split(":")
        return parts[3] if len(parts) > 3 else ""
    if text.startswith("cpe:/"):
        parts = text[5:].split(":")
        return parts[1] if len(parts) > 1 else ""
    return ""


def classify_cloud(
    asn: Optional[str],
    asn_name: Optional[str],
    cpes: Sequence[str],
    tags: Sequence[str],
) -> Optional[str]:
    """按 ASN 号 → AS 名称 → CPE 厂商 → 标签的**硬到软**顺序认云厂商,认不出返回 None。

    为什么顺序不能换:ASN 号是登记信息,一次查询就对;AS 名称是人工登记的字符串,
    会给同一个公司起十几种写法;CPE 与标签是别人的指纹,可能来自转租的机器。
    证据越软,越容易被一个"租了 Cloudflare 前面那台机器"的情况带偏。

    为什么没有"可能是云"这一档:``cloud`` 在报告里的用途是让读者重新理解
    "存活 1 个" —— 一旦它可以表示"也许",这个字段就没有结论价值了。
    """
    label = _CLOUD_ASN.get(_norm_asn(asn))
    if label:
        return label

    upper = str(asn_name or "").upper()
    for needle, name in _CLOUD_AS_NAME:
        if needle in upper:
            return name

    for cpe in cpes or ():
        name = _CLOUD_HINTS.get(_cpe_vendor(cpe))
        if name:
            return name

    for tag in tags or ():
        name = _CLOUD_HINTS.get(str(tag).strip().lower())
        if name:
            return name

    return None


def _origin_name(ip: str) -> Tuple[Optional[str], Optional[str]]:
    """IPv4 → ``"1.1.1.1.origin.asn.cymru.com"``(IP 反写);不支持时返回原因。

    IPv6 为什么直接放弃而不是拼 nibble 串:拼错了查回来的是**别人的** ASN,
    而"别人的 ASN"看起来和一个正确答案一模一样 —— 这种错没有任何下游能发现。
    宁可让这一格空着并写清原因。
    """
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None, "invalid address"
    if address.version != 4:
        return None, "IPv6 not supported"
    return ".".join(reversed(str(address).split("."))) + "." + _ASN_ORIGIN_SUFFIX, None


async def _resolve_record(
    resolver, name: str, rtype: str, timeout: float
) -> Tuple[Optional[Any], Optional[str]]:
    """查一类记录,返回 ``(answer, 失败原因)``。

    失败原因刻意分成 ``no record`` 与 ``timeout`` 等几种:前者是权威侧明确说"没有",
    后者是我们没问出来。IP 画像里这两者的区别会一路传到 ``errors`` —— 读者据此判断
    是"这个 IP 真的没有反解"还是"这一轮 DNS 出了问题"。
    """
    if resolver is None:
        return None, "resolver unavailable"
    try:
        return await resolver.resolve(name, rtype), None
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None, "no record"
    except dns.exception.Timeout:
        return None, f"timeout after {timeout:g}s"
    except (dns.resolver.NoNameservers, dns.exception.DNSException) as exc:
        return None, type(exc).__name__
    except Exception as exc:  # noqa: BLE001 - 解析器自身异常也只影响这一格
        return None, type(exc).__name__


def _per_query_seconds(s: Settings) -> float:
    """单条查询的实际时限:配置与 ``_MAX_DNS_SECONDS`` 取小。

    错误信息里的秒数必须来自这个函数,而不是写死 ``_MAX_DNS_SECONDS``:
    否则用户把 ``DNS_TIMEOUT_SECONDS`` 调到 1 秒时,报告会说是等了 2.5 秒才超时。
    """
    return min(_MAX_DNS_SECONDS, max(0.5, float(s.DNS_TIMEOUT_SECONDS)))


def _txt_lines(answer) -> List[str]:
    """把 TXT answer 摊平成字符串列表(每条记录一条,内部按 character-string 拼回)。

    为什么要拼:一条长 TXT 会被拆成多个 255 字节的段,不拼就会解析出半截 ASN 记录 ——
    而半截记录还能"解析成功"出错误的国家与网段。
    """
    out: List[str] = []
    for rdata in answer or ():
        try:
            parts = getattr(rdata, "strings", None)
            if parts:
                out.append(b"".join(parts).decode("utf-8", errors="replace"))
            else:
                out.append(str(rdata).strip('"'))
        except Exception:  # noqa: BLE001 - 单条畸形 rdata 不影响其它条
            continue
    return out


def _parse_origin(line: str) -> Optional[_AsnInfo]:
    """解析 ``"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"``。

    ASN 段可能带多个号(多 origin),这里只接受单个数字号;不是数字就整条判为畸形,
    而不是硬塞一个 ``ASNA`` 进去。
    """
    parts = [part.strip() for part in (line or "").split("|")]
    if len(parts) < 4:
        return None
    first = parts[0].split()
    if not first or not first[0].isdigit():
        return None
    return _AsnInfo(
        asn=f"AS{first[0]}",
        netblock=parts[1] or None,
        country=parts[2] or None,
        registry=parts[3] or None,
    )


def _parse_as_name(line: str) -> Optional[str]:
    """解析 ``"13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"`` → ``CLOUDFLARENET, US``。

    取最后一段(AS 名称),段里自己的逗号("CLOUDFLARENET, US")是名称的一部分。
    """
    parts = [part.strip() for part in (line or "").split("|")]
    if len(parts) < 5 or not parts[4]:
        return None
    return parts[4]


async def _asn(ip: str, resolver, s: Settings) -> Tuple[_AsnInfo, List[str]]:
    """Team Cymru DNS whois:先拿 ASN / 网段 / 国家,再拿 AS 名称。"""
    info = _AsnInfo()
    if not s.DEEP_ASN_ENABLED:
        return info, []

    name, why = _origin_name(ip)
    if name is None:
        return info, [f"asn: {why}"]

    timeout = _per_query_seconds(s)
    answer, error = await _resolve_record(resolver, name, "TXT", timeout)
    if answer is None:
        return info, [f"asn: {error}"]
    lines = _txt_lines(answer)
    if not lines:
        return info, ["asn: empty answer"]
    # 一条 TXT 里可能有多行(同一 IP 落在多个前缀上),只认第一行:它与 dig 的第一行
    # 一致,而把多行硬拼起来会造出一个不存在的网段。
    first_line = lines[0].splitlines()[0].strip() if lines[0].strip() else ""
    parsed = _parse_origin(first_line)
    if parsed is None:
        return info, ["asn: malformed record"]

    errors: List[str] = []
    # AS 名称是第二步:它失败不影响第一步的结论,但**必须**留痕,否则读者看到
    # asn 有值、asn_name 为空时会以为 Cymru 那边就是没名字。
    name_answer, name_error = await _resolve_record(
        resolver, f"{parsed.asn}.{_ASN_NAME_SUFFIX}", "TXT", timeout
    )
    if name_answer is None:
        errors.append(f"asn_name: {name_error}")
    else:
        name_lines = _txt_lines(name_answer)
        if name_lines:
            parsed.asn_name = _parse_as_name(
                name_lines[0].splitlines()[0].strip() if name_lines[0].strip() else ""
            )
        if parsed.asn_name is None:
            errors.append("asn_name: no record")
    return parsed, errors


async def _ptr(
    ip: str, resolver, s: Settings, *, allowed: bool = True
) -> Tuple[List[str], List[str]]:
    """DNS 反解。没有 PTR 是**结论**(大量云主机就是没有),所以它写成 "no record"。"""
    if not s.DEEP_PTR_ENABLED:
        return [], []
    if not allowed:
        # "没查"必须与"没查到"分开:否则预算用完的 IP 看起来像"反解都没名字",
        # 而那是一条关于目标的结论 —— 我们并没有查过。
        return [], [f"ptr: not checked (DEEP_MAX_PTR={s.DEEP_MAX_PTR})"]

    try:
        reverse = str(dns.reversename.from_address(ip))
    except Exception:  # noqa: BLE001 - 非 IP 字符串:这一格没有可查的东西
        return [], ["ptr: invalid address"]

    answer, error = await _resolve_record(resolver, reverse, "PTR", _per_query_seconds(s))
    if answer is None:
        return [], [f"ptr: {error}"]

    hosts: List[str] = []
    for rdata in answer:
        try:
            host = str(getattr(rdata, "target", rdata)).rstrip(".")
        except Exception:  # noqa: BLE001 - 单条畸形 rdata 不影响其它条
            continue
        if host and host not in hosts:
            hosts.append(host)
        if len(hosts) >= _MAX_LIST_ITEMS:
            break
    if not hosts:
        return [], ["ptr: no record"]
    return hosts, []


async def _internetdb(
    ip: str, client: Optional[httpx.AsyncClient], s: Settings
) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """Shodan InternetDB:别人扫到的端口 / CPE / CVE 候选。

    404 是"这个 IP 没有被动观测记录",不是失败 —— 但要如实写出来,措辞用
    ``no record``:读者据此知道"InternetDB 认识这个 IP,只是什么都没看到",
    与"我们没查"和"查询挂了"都不同。
    """
    if not s.DEEP_INTERNETDB_ENABLED:
        return None, []
    if client is None:
        return None, ["internetdb: client unavailable"]

    url = s.DEEP_INTERNETDB_URL.format(ip=ip)
    timeout = s.DEEP_INTERNETDB_TIMEOUT_SECONDS
    try:
        response = await client.get(url, timeout=timeout)
    except httpx.TimeoutException:
        return None, [f"internetdb: timeout after {timeout:g}s"]
    except httpx.HTTPError as exc:
        return None, [f"internetdb: {type(exc).__name__}"]
    except Exception as exc:  # noqa: BLE001 - 第三方失败绝不能外溢成整批失败
        return None, [f"internetdb: {type(exc).__name__}"]

    if response.status_code == 404:
        return None, ["internetdb: no record"]
    if response.status_code != 200:
        return None, [f"internetdb: HTTP {response.status_code}"]
    try:
        payload = response.json()
    except Exception:  # noqa: BLE001 - 返回体不是 JSON:这一格只能算没拿到
        return None, ["internetdb: invalid JSON"]
    if not isinstance(payload, dict):
        return None, ["internetdb: invalid JSON"]
    return payload, []


def _strings(value: Any) -> List[str]:
    """把第三方列表字段收敛成去空、去重、截断的字符串列表。"""
    if not isinstance(value, (list, tuple)):
        return []
    out: List[str] = []
    for item in value:
        text = str(item).strip()
        if text and text not in out:
            out.append(text)
        if len(out) >= _MAX_LIST_ITEMS:
            break
    return out


def _ports(value: Any) -> List[int]:
    """端口列表:只留 1-65535 的整数。"""
    if not isinstance(value, (list, tuple)):
        return []
    out: List[int] = []
    for item in value:
        try:
            port = int(item)
        except (TypeError, ValueError):
            continue
        if 0 < port <= 65535 and port not in out:
            out.append(port)
        if len(out) >= _MAX_LIST_ITEMS:
            break
    return out


def _apply_internetdb(intel: IpIntel, payload: Dict[str, Any]) -> None:
    """把 InternetDB 的字段填进 IpIntel。

    端口与 CVE 全是**第三方观测**,所以只进 ``internetdb_ports`` / ``vulns`` 这两个
    名字里就带着出处的字段,绝不并进我们自己扫到的端口 —— 混在一起之后,
    报告里就再也分不清"我们看到的"和"别人看到的"。
    """
    intel.internetdb_ports = _ports(payload.get("ports"))
    intel.cpes = _strings(payload.get("cpes"))
    intel.tags = _strings(payload.get("tags"))
    intel.vulns = _strings(payload.get("vulns"))
    intel.hostnames_seen = len(_strings(payload.get("hostnames")))


async def _collect_one(
    ip: str, resolver, client: Optional[httpx.AsyncClient], s: Settings, *, allow_ptr: bool
) -> IpIntel:
    """一个 IP 的三件事并发。任一来源失败只写 ``errors``,这个 IP 照样返回。"""
    intel = IpIntel(ip=ip)
    (hosts, ptr_errors), (asn, asn_errors), (payload, idb_errors) = await asyncio.gather(
        _ptr(ip, resolver, s, allowed=allow_ptr),
        _asn(ip, resolver, s),
        _internetdb(ip, client, s),
    )

    if hosts:
        intel.ptr = hosts
        intel.sources.append("ptr")
    intel.errors.extend(ptr_errors)

    if asn.asn:
        intel.asn = asn.asn
        intel.asn_name = asn.asn_name
        intel.netblock = asn.netblock
        intel.country = asn.country
        intel.registry = asn.registry
        intel.sources.append("asn")
    intel.errors.extend(asn_errors)

    if payload is not None:
        _apply_internetdb(intel, payload)
        intel.sources.append("internetdb")
    intel.errors.extend(idb_errors)

    # 判定放在最后:它要同时看到 ASN 与 CPE / 标签三条证据。
    intel.cloud = classify_cloud(intel.asn, intel.asn_name, intel.cpes, intel.tags)
    return intel


def _build_resolver(s: Settings) -> Optional["dns.asyncresolver.Resolver"]:
    """构造解析器;起不来返回 None(那只让 PTR / ASN 两格记失败,InternetDB 照跑)。"""
    try:
        resolver = dns.asyncresolver.Resolver()
    except Exception:  # noqa: BLE001 - 一个坏的 resolv.conf 不该让整层画像消失
        return None
    per_query = _per_query_seconds(s)
    resolver.timeout = per_query
    resolver.lifetime = per_query
    return resolver


async def collect(
    ips: Sequence[str], settings: Settings, *, budget: Optional[float] = None
) -> Dict[str, IpIntel]:
    """并发给一批 IP 做画像,返回 ``{ip: IpIntel}``。

    三个刻意的选择:

      - **超时未完成的 IP 不进返回值**。硬塞一个只有 ip 的空壳,会让清单里那台主机
        看起来"查过了,什么都没有";而它其实只是没轮到。缺行 + 调用方的 note 更诚实。
      - **去重后按入参顺序切片**,不做排序。谁最该被查是调用方的判断(挂着存活主机 /
        挂着最多主机名的优先),这一层替它排序只会打乱那份优先级。
      - 整体预算 + 并发上限都从配置来,默认值就能让 120 个 IP 在 6 秒内出结果 ——
        画像是"顺手补上"的一层,不能反过来决定整次扫描的墙钟。
    """
    if not settings.DEEP_IP_INTEL_ENABLED:
        return {}

    targets = list(dict.fromkeys(i for i in ips or () if i))
    cap = max(1, int(settings.DEEP_MAX_IP_ENRICH))
    if len(targets) > cap:
        targets = targets[:cap]
    if not targets:
        return {}

    if budget is None:
        budget = settings.DEEP_IP_BUDGET_SECONDS
    # 0 表示"一个都不等",不能当成"无限等" —— asyncio.wait(timeout=0) 正好是这个语义。
    budget_seconds = max(0.0, float(budget))

    concurrency = max(1, int(settings.DEEP_IP_CONCURRENCY))
    ptr_cap = max(0, int(settings.DEEP_MAX_PTR))
    sem = asyncio.Semaphore(concurrency)
    resolver = _build_resolver(settings)

    client: Optional[httpx.AsyncClient] = None
    if settings.DEEP_INTERNETDB_ENABLED:
        try:
            client = httpx.AsyncClient(
                headers=_UA,
                # 只查第三方 API,跟随重定向没有代价,而且省掉一次"301 被当成失败"的误报。
                follow_redirects=True,
                limits=httpx.Limits(
                    max_connections=concurrency, max_keepalive_connections=concurrency
                ),
            )
        except Exception:  # noqa: BLE001 - 客户端起不来只该丢掉 InternetDB 这一格
            client = None

    async def _one(ip: str, allow_ptr: bool) -> IpIntel:
        async with sem:
            return await _collect_one(ip, resolver, client, settings, allow_ptr=allow_ptr)

    try:
        tasks = {
            asyncio.create_task(_one(ip, index < ptr_cap)): ip
            for index, ip in enumerate(targets)
        }
        done, pending = await asyncio.wait(set(tasks), timeout=budget_seconds)
        for task in pending:
            task.cancel()
        if pending:
            # 取消之后必须等它们真的结束:客户端马上就要 aclose(),而任务可能还在
            # 里面发请求 —— 那样取消会变成"在已关闭的客户端上继续发请求",
            # 只在 -X dev 下才看得见的 RuntimeError。
            await asyncio.gather(*pending, return_exceptions=True)

        out: Dict[str, IpIntel] = {}
        for task, ip in tasks.items():
            if task not in done:
                continue
            try:
                intel = task.result()
            except asyncio.CancelledError:
                continue
            except Exception:  # noqa: BLE001 - 单个 IP 崩了不该让整批没有结果
                continue
            if isinstance(intel, IpIntel):
                out[ip] = intel
        return out
    finally:
        if client is not None:
            await client.aclose()
