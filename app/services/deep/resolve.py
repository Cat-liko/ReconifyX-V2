"""批量主机名解析 —— 资产清单的地基。

为什么它值得单独一个模块
------------------------
资产清单的核心是"一台主机一行"。而在 1.1.8 之前,子域名清单与 IP 之间**根本没有
对应关系**:5503 个子域里到底哪几个真的指向一台机器,没人知道。实测 example.com
的 5503 个子域只有一个能解析出 IP —— 也就是说,那份"5503 个资产"的清单里
99.95% 是历史残留的名字,而探活阶段仍然对它们挨个发连接(79.8 秒换 0 条结果)。

所以这一步有两个收益,而且是同一件事:
  1) 清单从"名字列表"变成"机器列表"(能解析的才是一台机器);
  2) 后续主动探测可以只打**真的存在**的那批,墙钟与流量同时塌一个数量级。

为什么不问所有子域
------------------
5503 个 A 查询在好的解析器上约 2~4 秒,在抽风的解析器上能拖到几十秒,而这份清单
是 Basic 阶段就要出的东西。所以给两道闸:`INVENTORY_MAX_RESOLVE`(最多问多少个)
与 `INVENTORY_RESOLVE_BUDGET_SECONDS`(最多等多久)。**没轮到的那批标 unchecked,
不是 unresolved** —— 前者是"这一轮没查",后者是"查了,没有记录"。
把两者混为一谈,会让"预算用完"看起来像"资产消失了"。
"""

import asyncio
import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Dict, Iterable, List, Optional, Tuple

import dns.asyncresolver
import dns.exception
import dns.resolver

from app.core.config import Settings

if TYPE_CHECKING:  # pragma: no cover - 只为类型标注,运行期不 import(wildcard 反向依赖本模块)
    from app.schemas.scan import WildcardInfo

logger = logging.getLogger(__name__)

#: 单主机解析状态。字符串而不是 bool,理由见模块 docstring 最后一段。
STATUS_RESOLVED = "resolved"
STATUS_UNRESOLVED = "unresolved"
STATUS_NXDOMAIN = "nxdomain"
STATUS_UNCHECKED = "unchecked"
#: 2.0 的第五态:名字解析成功,但解析到的是通配区(*.example.com)合成的地址 ——
#: "每个名字都存在",所以它既不是 unresolved 也不是 nxdomain。降级判定在
#: wildcard.py,本模块只负责搬运状态(不重新推断,这是 1.1.9 起的边界)。
STATUS_WILDCARD = "wildcard"

#: 解析单个主机的时间预算上限(秒)。取配置与这个值中的小者:
#: 一次扫描里解析 1200 个名字,单个名字等 5 秒毫无意义 —— 它只会占住并发槽位。
_MAX_PER_HOST_SECONDS = 3.0


@dataclass
class HostResolution:
    """一个主机名的解析结果。``status`` 是唯一定性字段。"""

    host: str
    status: str = STATUS_UNCHECKED
    ips: List[str] = field(default_factory=list)
    cname: List[str] = field(default_factory=list)
    #: 应答的 TTL。通配判定要用它做"网段相同 + TTL 相近"的第二道证据(见 wildcard.py),
    #: 清单本身不展示它 —— 少一列噪音,多一条判据。
    ttl: int = 0
    #: 泛解析结论(2.0)。None = 没命中任何通配区;不等于"没测过",测过的都在这里。
    wildcard: Optional["WildcardInfo"] = None

    @property
    def resolved(self) -> bool:
        return self.status == STATUS_RESOLVED



def _clean(value: str) -> str:
    return (value or "").strip().lower().rstrip(".")


def _depth(host: str, domain: str) -> int:
    """主机名相对域名的层数(``www.example.com`` → 1)。

    排序用它而不是字典序:层数浅的先解析,因为**产品入口几乎都在浅层**
    (www / api / admin / mail),而深层随机名(vpn1-old-2021.example.com)
    多半是历史残留。预算不够时先问谁,这个选择直接决定清单有没有用。
    """
    if not host or not domain or host == domain:
        return 0
    suffix = "." + domain
    if not host.endswith(suffix):
        return 99
    return host[: -len(suffix)].count(".") + 1


def prioritize(hosts: Iterable[str], domain: str) -> List[str]:
    """解析顺序:先浅层、再按名字。确定性排序 —— 同一份清单两次扫描的覆盖范围一致。"""
    return sorted({_clean(h) for h in hosts if h}, key=lambda h: (_depth(h, domain), h))


async def _resolve_one(
    resolver: "dns.asyncresolver.Resolver", host: str
) -> HostResolution:
    """解析单个主机名。任何异常都收敛成状态,绝不外抛。"""
    try:
        answer = await resolver.resolve(host, "A")
    except dns.resolver.NXDOMAIN:
        # 明确不存在:这是一个**结论**(名字已经不在 DNS 里了),不是失败。
        return HostResolution(host=host, status=STATUS_NXDOMAIN)
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        # 名字存在但没有 A 记录(只有 AAAA / 只有 TXT / CNAME 断了)
        return HostResolution(host=host, status=STATUS_UNRESOLVED)
    except (dns.exception.Timeout, dns.exception.DNSException):
        # 解析器没答上来。这**不是**"没有记录",所以标 unchecked 而不是 unresolved。
        return HostResolution(host=host, status=STATUS_UNCHECKED)
    except Exception:  # noqa: BLE001 - 解析器自身异常同样收敛成"没查到"
        return HostResolution(host=host, status=STATUS_UNCHECKED)

    ips: List[str] = []
    for rdata in answer:
        try:
            ips.append(str(rdata))
        except Exception:  # noqa: BLE001 - 单条畸形 rdata 不影响其它条
            continue
    if not ips:
        return HostResolution(host=host, status=STATUS_UNRESOLVED)

    # TTL 留给通配判定用(wildcard.py 的第二道证据)。取不到就写 0 = "没有这个信息",
    # 判定侧见到 0 会跳过 TTL 那条证据,不会拿 0 去和真实 TTL 比接近。
    ttl = 0
    try:
        ttl = int(getattr(getattr(answer, "rrset", None), "ttl", 0) or 0)
    except (TypeError, ValueError):
        ttl = 0

    # CNAME 链:answer.canonical_name 是解析过程中最后落到的名字,**不需要额外查询**。
    # 它就是"这个主机名其实是别人家的别名"的直接证据(CDN / SaaS / 可接管)。
    cname: List[str] = []
    try:
        canonical = str(getattr(answer, "canonical_name", "") or "").rstrip(".")
        if canonical and canonical.lower() != host:
            cname.append(canonical.lower())
    except Exception:  # noqa: BLE001
        pass

    return HostResolution(host=host, status=STATUS_RESOLVED, ips=ips, cname=cname, ttl=ttl)


async def resolve_hosts(
    hosts: Iterable[str],
    domain: str,
    settings: Settings,
    *,
    budget: Optional[float] = None,
) -> Tuple[Dict[str, HostResolution], str]:
    """并发解析一批主机名,返回 ``({host: HostResolution}, 人读覆盖度说明)``。

    返回的字典**包含全部入参主机**:查过的带结论,没轮到的状态为 unchecked。
    这样调用方不需要再算一次差集(算差集的地方迟早会算错一个边界)。
    """
    ordered = prioritize(hosts, domain)
    out: Dict[str, HostResolution] = {
        host: HostResolution(host=host, status=STATUS_UNCHECKED) for host in ordered
    }
    if not ordered:
        return out, ""

    cap = max(1, int(getattr(settings, "INVENTORY_MAX_RESOLVE", 1200) or 1200))
    if budget is None:
        budget = float(getattr(settings, "INVENTORY_RESOLVE_BUDGET_SECONDS", 8.0) or 8.0)
    budget_seconds = max(0.5, float(budget))
    concurrency = max(1, int(getattr(settings, "INVENTORY_RESOLVE_CONCURRENCY", 100) or 100))

    targets = ordered[:cap]
    skipped_by_cap = len(ordered) - len(targets)

    try:
        resolver = dns.asyncresolver.Resolver()
        per_host = min(
            _MAX_PER_HOST_SECONDS,
            max(0.5, float(getattr(settings, "DNS_TIMEOUT_SECONDS", 5.0) or 5.0)),
        )
        resolver.timeout = per_host
        resolver.lifetime = per_host
    except Exception as exc:  # noqa: BLE001 - 解析器起不来不该炸掉整次扫描
        logger.debug("resolver init failed in deep.resolve: %s", exc)
        return out, f"DNS 解析器初始化失败({type(exc).__name__}),全部主机标为未查"

    sem = asyncio.Semaphore(concurrency)

    async def _guarded(host: str) -> HostResolution:
        async with sem:
            return await _resolve_one(resolver, host)

    tasks = {asyncio.create_task(_guarded(host)): host for host in targets}
    done, pending = await asyncio.wait(set(tasks), timeout=max(0.5, budget_seconds))
    for task in pending:
        task.cancel()
    if pending:
        # 取消后必须等它们真的结束,否则事件循环关闭时会报 "Task was destroyed"。
        await asyncio.gather(*pending, return_exceptions=True)

    for task in done:
        try:
            res = task.result()
        except Exception:  # noqa: BLE001 - 单主机失败保留 unchecked
            continue
        if isinstance(res, HostResolution):
            out[res.host] = res

    counts = {
        status: 0
        for status in (
            STATUS_RESOLVED,
            STATUS_UNRESOLVED,
            STATUS_NXDOMAIN,
            STATUS_WILDCARD,
        )
    }
    for res in out.values():
        if res.status in counts:
            counts[res.status] += 1
    unchecked = len(out) - sum(counts.values())

    note = (
        f"resolved {counts[STATUS_RESOLVED]}, no A record {counts[STATUS_UNRESOLVED]}, "
        f"NXDOMAIN {counts[STATUS_NXDOMAIN]}, not checked {unchecked} "
        f"of {len(ordered)} host(s)"
    )
    # 通配降级发生在解析之后(wildcard.apply),这里正常是 0;真出现数字说明调用方
    # 直接把已分类的结果喂了进来 —— 那也要如实报出来,不能吞掉。
    if counts[STATUS_WILDCARD]:
        note += f", wildcard {counts[STATUS_WILDCARD]}"
    if skipped_by_cap:
        note += f"; {skipped_by_cap} beyond INVENTORY_MAX_RESOLVE={cap} were not checked"
    if pending:
        note += f"; {len(pending)} still pending at {budget_seconds:.1f}s budget"
    return out, note
