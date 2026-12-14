"""主动深度阶段 —— 横幅 / SNMP / 型号识别 / 清单补全(1.1.9)。

它和 deep/ 里其它模块的分工
---------------------------
    resolve.py / ip_intel.py / whois.py   被动:只问 DNS 与第三方
    inventory.py                          纯 CPU:把被动结果并成清单
    **active.py**                         主动:唯一会向目标发包的深度模块

为什么单独一层而不是塞进 probe_service
--------------------------------------
probe_service 的职责非常清楚:对每个主机名发一次 HTTP,回答"它活着吗"。
横幅抓取回答的是另一个问题"它是什么" —— 两者的目标数量、超时、失败语义、
以及对"要不要遵守主动探测授权闸"的要求都一样,但**输入不同**:
横幅必须先知道"哪个 IP 的哪个端口开着"(那份知识来自 InternetDB / nmap / naabu /
FOFA),而 HTTP 探活恰恰是产生这种知识的手段之一。把它们塞进同一个函数会变成
一个既探活又扫端口还认型号的怪物,以后谁都不敢动。

三层失败语义(和仓库其它地方一致)
---------------------------------
  - 端口连不上 / 被过滤 → **静默跳过**,不产生条目。端口清单本身可能是过期的第三方
    数据,"打不通"是常态,不是错误;
  - 横幅读到了但认不出 → 仍然保留原文(`ServiceBanner.banner`),由 device.py 决定
    它算不算证据;
  - 整层超预算 → 保留已完成的部分,并把"没跑完"写进清单的 note,绝不假装跑完了。
"""

import asyncio
import logging
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from app.core.config import Settings
from app.schemas.scan import (
    DeviceInfo,
    HostAsset,
    Inventory,
    IpIntel,
    LiveAsset,
    ServiceBanner,
)
from app.services.deep import banner as banner_service
from app.services.deep import device as device_service
from app.services.deep import inventory as inventory_service

logger = logging.getLogger(__name__)

#: 横幅抓取的并发上限。开太高会把本机文件句柄打满,也会在上游 WAF 那里撞出警报。
_BANNER_CONCURRENCY = 8
#: SNMP 并发上限。UDP 无连接,但一次扫 25 个 IP 全并发仍然会让本地路由器 NAT 抖动。
_SNMP_CONCURRENCY = 5


def _allowed_ports(settings: Settings) -> set:
    raw = str(getattr(settings, "DEEP_BANNER_PORTS", "") or "")
    out = set()
    for piece in raw.split(","):
        piece = piece.strip()
        if piece.isdigit():
            out.add(int(piece))
    return out


def candidate_ips(
    rows: Sequence[HostAsset],
    ports_by_ip: Dict[str, List[int]],
    live_hosts: Iterable[str],
    settings: Settings,
) -> List[str]:
    """挑出要抓横幅的 IP:先存活、再端口多、最后按 IP 排序。

    为什么按这个顺序:上限只有几十个 IP,而"有价值的"是那些**已经确认活着、并且
    已经知道开了一堆端口**的地址。按字母序挑等于随机抽签 —— 抽到的多半是 CDN 边缘。

    ``live_hosts`` 必须由调用方传进来,而不是在这里读 ``row.http``:被动阶段造出来的
    清单**没有 http 字段**(HTTP 证据是后来才补的)。读 row.http 会得到"一台都不存活",
    于是这个排序退化成"按端口数排" —— 看起来没坏,实际上最该抓横幅的那批被排到了后面。
    """
    wanted = {str(host).strip().lower() for host in live_hosts if host}
    live_ips = set()
    for row in rows:
        if row.host in wanted:
            live_ips.update(row.ips)

    scored: List[Tuple[int, int, str]] = []
    for ip, ports in ports_by_ip.items():
        if not ports:
            continue
        scored.append((1 if ip in live_ips else 0, len(ports), ip))
    # 分数降序、IP 升序:排序必须确定,否则同一份数据两次扫描挑的 IP 不一样,
    # 报告会莫名其妙地不一致(而用户会以为是资产变了)。
    scored.sort(key=lambda item: (-item[0], -item[1], item[2]))
    cap = max(0, int(getattr(settings, "DEEP_MAX_BANNER_HOSTS", 40) or 40))
    return [ip for _live, _n, ip in scored[:cap]]


def ports_by_ip(rows: Sequence[HostAsset], assets: Iterable, intel: Dict[str, IpIntel],
                settings: Settings) -> Dict[str, List[int]]:
    """汇总"每个 IP 已知开着哪些端口"。

    三个来源合起来才算完整:
      - ``assets``(FOFA / 测绘引擎给的,最老但最全);
      - ``IpIntel.internetdb_ports``(Shodan 看到过的);
      - 清单行里的 ``ports``(前两者已经并过一次,这里再取一次保证不漏)。
    """
    allowed = _allowed_ports(settings)
    acc: Dict[str, set] = {}

    def add(ip: str, ports: Iterable[int]) -> None:
        ip = (ip or "").strip()
        if not ip:
            return
        bucket = acc.setdefault(ip, set())
        for port in ports or []:
            try:
                value = int(port)
            except (TypeError, ValueError):
                continue
            if allowed and value not in allowed:
                continue
            bucket.add(value)

    for asset in assets or []:
        add(getattr(asset, "ip", ""), getattr(asset, "ports", []) or [])
    for ip, info in (intel or {}).items():
        add(ip, getattr(info, "internetdb_ports", []) or [])
    for row in rows or []:
        for ip in row.ips:
            add(ip, row.ports)
    return {ip: sorted(ports) for ip, ports in acc.items() if ports}


async def collect_services(
    ips: Sequence[str],
    ports: Dict[str, List[int]],
    settings: Settings,
    *,
    budget: Optional[float] = None,
) -> Tuple[Dict[str, List[ServiceBanner]], str]:
    """对一批 IP 的已知端口抓横幅,返回 ``({ip: [banner…]}, note)``。"""
    if not ips:
        return {}, ""
    per_ip_cap = max(1, int(getattr(settings, "DEEP_MAX_BANNER_PORTS", 6) or 6))
    sem = asyncio.Semaphore(_BANNER_CONCURRENCY)

    async def one(ip: str) -> Tuple[str, List[ServiceBanner]]:
        wanted = list(ports.get(ip) or [])[:per_ip_cap]
        if not wanted:
            return ip, []
        async with sem:
            try:
                return ip, await banner_service.grab(ip, wanted, settings)
            except Exception:  # noqa: BLE001 - 单 IP 崩了不能拖垮整批
                logger.debug("banner grab failed for %s", ip, exc_info=True)
                return ip, []

    tasks = [asyncio.create_task(one(ip)) for ip in ips]
    timeout = float(budget if budget is not None else 12.0)
    done, pending = await asyncio.wait(set(tasks), timeout=max(0.5, timeout))
    for task in pending:
        task.cancel()
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)

    out: Dict[str, List[ServiceBanner]] = {}
    for task in done:
        try:
            ip, services = task.result()
        except Exception:  # noqa: BLE001
            continue
        # 丢掉"连上了、一个字都没有、也认不出服务名"的条目。
        #
        # 实测:Cloudflare 的 8080/8443 能连上但不会主动说话,于是清单里出现两条
        # 空壳服务 —— 而"这个端口开着"这件事本来就写在 ports 里,重复一遍只是噪声。
        # 445/3389 这类"没有文本横幅"的端口不受影响:它们的 service 来自端口表。
        useful = [
            item
            for item in (services or [])
            if getattr(item, "service", None)
            or getattr(item, "product", None)
            or getattr(item, "banner", "")
        ]
        if useful:
            out[ip] = useful

    note = ""
    if pending:
        note = (
            f"banner grab stopped at the {timeout:g}s budget; "
            f"{len(pending)} host(s) not finished"
        )
    return out, note


async def collect_snmp(
    ips: Sequence[str],
    settings: Settings,
    *,
    budget: Optional[float] = None,
) -> Tuple[Dict[str, str], str]:
    """对一批 IP 查 SNMP sysDescr,返回 ``({ip: sysdescr}, note)``。

    SNMP 是"型号"最硬的证据(描述串里常常直接带厂商与型号),所以它值得一次
    UDP 往返 —— 但也只值一次:没有响应就是没有响应,不重试、不扫 community 字典
    (那已经从"资产测绘"滑向"弱口令爆破"了,这个工具不做)。

    调用方会先把 CDN / 云厂商的 IP 剔掉:那些地址是别人的边缘节点,既不会回 SNMP,
    也不可能是"目标主机"。对它们发 25 个 UDP 包纯属浪费 3 秒墙钟。
    """
    communities = [
        c.strip()
        for c in str(getattr(settings, "DEEP_SNMP_COMMUNITIES", "") or "").split(",")
        if c.strip()
    ]
    cap = max(0, int(getattr(settings, "DEEP_MAX_SNMP_HOSTS", 25) or 25))
    targets = list(ips)[:cap]
    if not targets or not communities:
        return {}, ""

    sem = asyncio.Semaphore(_SNMP_CONCURRENCY)

    async def one(ip: str) -> Tuple[str, Optional[str]]:
        async with sem:
            for community in communities:
                try:
                    value = await banner_service.snmp_descr(ip, settings, community=community)
                except Exception:  # noqa: BLE001
                    value = None
                if value:
                    return ip, value
        return ip, None

    tasks = [asyncio.create_task(one(ip)) for ip in targets]
    timeout = float(budget if budget is not None else 8.0)
    done, pending = await asyncio.wait(set(tasks), timeout=max(0.5, timeout))
    for task in pending:
        task.cancel()
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)

    out: Dict[str, str] = {}
    for task in done:
        try:
            ip, value = task.result()
        except Exception:  # noqa: BLE001
            continue
        if value:
            out[ip] = value
    note = ""
    if pending:
        note = f"SNMP stopped at the {timeout:g}s budget; {len(pending)} host(s) not finished"
    return out, note


def identify_devices(
    rows: Sequence[HostAsset],
    live_by_host: Dict[str, LiveAsset],
    services_by_host: Dict[str, List[ServiceBanner]],
    snmp_by_host: Dict[str, str],
    intel: Dict[str, IpIntel],
) -> Dict[str, DeviceInfo]:
    """逐主机融合证据,得出型号结论。纯 CPU。"""
    out: Dict[str, DeviceInfo] = {}
    for row in rows:
        live = live_by_host.get(row.host)
        infos = [intel[ip] for ip in row.ips if ip in (intel or {})]
        cpes: List[str] = []
        cloud = None
        for info in infos:
            cpes.extend(getattr(info, "cpes", []) or [])
            cloud = cloud or getattr(info, "cloud", None)
        try:
            device = device_service.identify(
                cpes=cpes,
                server=getattr(live, "server", None) if live else None,
                title=getattr(live, "title", None) if live else None,
                tech=list(getattr(live, "tech", []) or []) if live else [],
                tls_subject=getattr(getattr(live, "tls", None), "subject", None) if live else None,
                tls_issuer=getattr(getattr(live, "tls", None), "issuer", None) if live else None,
                ssh_banner=_ssh_banner(services_by_host.get(row.host)),
                snmp_descr=snmp_by_host.get(row.host),
                banners=services_by_host.get(row.host) or [],
                ports=list(row.ports or []),
                cloud=cloud,
            )
        except Exception:  # noqa: BLE001 - 指纹规则出错不该让整次扫描失败
            logger.debug("device identify failed for %s", row.host, exc_info=True)
            device = None
        if device is not None:
            out[row.host] = device
    return out


def _ssh_banner(services: Optional[Sequence[ServiceBanner]]) -> Optional[str]:
    for item in services or []:
        if getattr(item, "port", 0) == 22 or getattr(item, "service", "") == "ssh":
            return getattr(item, "banner", "") or None
    return None


def live_hosts(live_assets: Sequence[LiveAsset]) -> set:
    """从探活结果里取出"确认活着的主机名"集合。

    单独一个函数是因为它要做两件事:补空 host(用 URL 兜底)、统一大小写与去空白。
    这两件事在任何调用点漏一处,就会表现成"这台明明活着的主机没被抓横幅" ——
    而那种 bug 不会报错,只会让结果少几行。
    """
    out = set()
    for asset in live_assets or []:
        host = getattr(asset, "host", "") or host_from_url(getattr(asset, "url", ""))
        host = str(host or "").strip().lower()
        if host:
            out.add(host)
    return out


def host_keyed(by_ip: Dict[str, object], rows: Sequence[HostAsset]) -> Dict[str, object]:
    """把按 IP 收的结果摊到按主机收(一台主机多个 IP 时取第一个有值的)。"""
    out: Dict[str, object] = {}
    for row in rows:
        for ip in row.ips:
            value = by_ip.get(ip)
            if value:
                out[row.host] = value
                break
    return out


def enrich_inventory(
    inventory: Optional[Inventory],
    *,
    live_assets: Sequence[LiveAsset],
    services_by_host: Optional[Dict[str, List[ServiceBanner]]] = None,
    snmp_by_host: Optional[Dict[str, str]] = None,
    intel: Optional[Dict[str, IpIntel]] = None,
    settings: Optional[Settings] = None,
    active: bool = True,
) -> Optional[Inventory]:
    """在被动清单之上补 HTTP / 横幅 / 型号。返回**新对象**,不改入参。

    为什么要返回新对象:入参里那份 inventory 是 Basic 结果的一部分,还被缓存引用着。
    就地改它等于把"Pro 的主动证据"写进了 Basic 的缓存 —— 下一次请求 Basic 时,
    会看到一份带着证书和型号、但这一轮根本没发过包的结果。
    """
    if inventory is None:
        return None

    services_by_host = services_by_host or {}
    snmp_by_host = snmp_by_host or {}
    intel = intel or {}
    live_by_host: Dict[str, LiveAsset] = {}
    for asset in live_assets or []:
        host = getattr(asset, "host", "") or host_from_url(getattr(asset, "url", ""))
        if host:
            live_by_host[host] = asset

    devices = identify_devices(
        inventory.rows, live_by_host, services_by_host, snmp_by_host, intel
    )

    rows: List[HostAsset] = []
    for row in inventory.rows:
        live = live_by_host.get(row.host)
        services = list(services_by_host.get(row.host) or [])
        updated = row.model_copy(deep=True)
        if services:
            updated.services = services
        if live is not None:
            updated.http = _http_from_live(live)
            updated.tls = live.tls
            updated.tech = list(live.tech or [])
        device = devices.get(row.host)
        if device is not None:
            updated.device = device
        # 型号注释必须跟着新证据一起更新,否则会出现"识别出了 Cisco,
        # 但旁边还写着'没有开放端口证据'"这种自相矛盾的两行。
        clouds = [intel[ip].cloud for ip in row.ips if ip in intel and intel[ip].cloud]
        updated.device_note = inventory_service.device_note_for(
            device=updated.device,
            cloud=clouds[0] if clouds else None,
            ports=updated.ports,
            status=updated.status,
            wildcard=updated.wildcard,
        )
        rows.append(updated)

    enriched = inventory.model_copy(deep=True)
    enriched.rows = rows
    # 口径必须与 inventory.build 完全一致(排除 CDN 行),否则"识别到型号"在被动阶段
    # 与主动阶段会给出两个不同的数字 —— 而那正是补证据这一步最容易被忽略的副作用。
    enriched.devices_identified = sum(
        1
        for row in rows
        if row.device is not None
        and str(row.device.category or "").strip().lower() != "cdn"
        and (row.device.vendor or row.device.model)
    )
    enriched.cdn_hosts = sum(
        1
        for row in rows
        if any(intel.get(ip) is not None and intel[ip].cloud for ip in row.ips)
    )
    # 被动阶段也会调这个函数(型号可以只靠 InternetDB 的 CPE 与云厂商判定),
    # 那时横幅与 SNMP 根本没跑过 —— 写"banners on 0 host(s)"会被读成
    # "跑了但一台都没有",而真相是"这一步不在这一轮里"。所以按调用方说明。
    if active:
        extra = (
            f"; active depth: banners on {len(services_by_host)} host(s), "
            f"SNMP on {len(snmp_by_host)} host(s), "
            f"device identified on {enriched.devices_identified}"
        )
        enriched.note = (enriched.note or "") + extra
    else:
        extra = (
            f"; model inference from passive evidence only "
            f"(CPE / CDN); device identified on {enriched.devices_identified}"
        )
        enriched.note = (enriched.note or "") + extra
    return enriched


def host_from_url(url: str) -> str:
    try:
        rest = str(url).split("//", 1)[-1]
        return rest.split("/", 1)[0].split(":", 1)[0].strip().lower()
    except Exception:  # noqa: BLE001
        return ""


def _http_from_live(live: LiveAsset):
    from app.schemas.scan import HostHttp

    return HostHttp(
        url=live.url,
        status_code=int(live.status_code or 0),
        title=live.title,
        server=live.server,
        powered_by=getattr(live, "powered_by", None),
        content_type=live.content_type,
        content_length=live.content_length,
        redirect_to=live.redirect_to,
        grade=getattr(getattr(live, "security", None), "grade", None),
    )
