"""泛解析(Wildcard DNS)识别与剔除 —— 资产清单可信度的地基。

这个模块解决的是什么
--------------------
实测 example.com:CT 日志给出 5004 个名字,其中真正有 A 记录的只有个位数 ——
因为权威区里配了 `*.example.com`,**任何**随机名字都能解析到同一批 IP。也就是说
"5004 个子域"这份清单里 99.9% 是同一个通配记录合成的假名,而 1.1.9~1.1.10 的
清单、探活队列、diff 基线、以后的告警全都会把它们当成资产。

后果不是"多几行噪音",而是**系统性说谎**:
  - 清单虚高一个数量级(5500 台机器 vs 5 台);
  - 解析预算(1200 / 5000)全花在假名字上,真名字反而排在后面轮不到;
  - 探活对 5000 个同样指向一台机器的名字各发一次 TCP 握手;
  - diff / 告警把"通配池换了个 IP"报成"发现 500 个新资产"。

为什么必须是**第 5 个** status,而不是塞进 nxdomain / unresolved
---------------------------------------------------------------
`unresolved` 是"名字存在,但没有 A 记录";`nxdomain` 是"这个名字不存在";
`unchecked` 是"这一轮没查"。而通配噪音是第四件事:**名字存在,而且每个名字都
存在** —— 它既不是"没有",也不是"没查"。三态语义(1.1.9)之所以被单独立出来,
就是因为"没查"和"查了没有"混在一起会让清单说谎;通配是同一类错误的另一个面:
"查了,有,但这个'有'不构成一台机器"。所以五态,且五个计数之和恒等于 total。

为什么只降级、不删除
--------------------
判定依据是"随机标签也解析到这批 IP",而真实世界里存在两种会被误判的真名:
  - 组织给**通配证书**签过名字(`*.example.com` 的证书里带 `a.example.com`);
  - 名字只在内部 DNS / 只走 HTTP,CT 从没签过证书。
第一种由 CT 交叉兜住(basic.py 的骨干源 crt.sh / certspotter 见过 → 保留);
第二种兜不住,所以这一档**只把名字降级**(排在清单最后、不进探活、不计风险),
不删除 —— 用户仍然看得到它,只是知道"这个名字很可能是通配合成的"。

判定链(为什么不是"随机采样一次就算")
------------------------------------
1) 随机标签探测 ×N:命中率 ≥ 80% 才认定为通配区("宁漏不误杀")。
2) 多级父域:候选父域取"已发现主机的父域里出现 ≥2 次"的那些;`*.dev.example.com`
   与 `*.example.com` 可以同时存在,且 IP 集合不同,所以必须按父域分别采。
3) SOA 反查:通配记录只能存在于 zone 里,所以对命中的父域问一次 SOA 拿到
   zone apex —— 报告里就能写"通配位于 zone example.com"而不是含糊的父域名。
4) 命中判定三条,从硬到软:
     ip      主机解析出的 IP 全部落在样本 IP 集合里(最硬的证据);
     cname   主机的 CNAME 目标与样本的 CNAME 目标相同 —— CDN 背后的通配每次
             查询都会返回**不同的边缘 IP**,只比 IP 会把它们全漏掉,而 CNAME
             目标(如 `xxx.cloudfront.net`)是稳定的;
     subnet+ttl  按 /24(v6 按 /48)归一后落在样本网段内,且 TTL 接近。
             TTL 不能用相等:递归解析器返回的是**剩余** TTL,同一份缓存隔几秒
             再问就会少几秒。
5) 证据分级:只有 CT 骨干源(crt.sh / certspotter)见过才按真名保留;多个冗余源
   (rapiddns / wayback / urlscan …)互相抄,不构成"这个名字真的被用过"的证据;
   适配器 / dns-memory 补进来的名字没有任何来源记录,同样按通配处理。

代价
----
普通档 ≤ 20 个父域 × 5 次 = 100 次 A 查询(并发 20,约 0.5~1 秒);深度档
≤ 50 × 5 = 250 次。零新依赖、零 key,纯 dnspython,查询全打本地递归解析器,
不碰目标主机 —— 所以它属于被动层,但受 `DEEP_SCAN_ENABLED` 与
`WILDCARD_ENABLED` 两道闸约束。
"""

import asyncio
import ipaddress
import logging
import secrets
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple

import dns.asyncresolver
import dns.exception
import dns.rdatatype
import dns.resolver

from app.core.config import Settings
from app.schemas.scan import WildcardInfo
from app.services.deep.resolve import STATUS_RESOLVED, STATUS_WILDCARD

logger = logging.getLogger(__name__)

#: 单个探测查询的墙钟上限(秒)。一次扫描要发上百个,单个等 5 秒毫无意义。
_MAX_PROBE_SECONDS = 2.5

#: 命中率低于这个值就不算通配(与 config.WILDCARD_HIT_RATE 的默认值一致)。
#: 0.8 = 5 个样本里至少 4 个命中。抽样不足宁可不判 —— 误杀真名比漏判通配更贵。
_DEFAULT_HIT_RATE = 0.8

#: 样本名前缀。带 `rx-` 是为了让目标侧的 DNS 日志一眼认出"这是扫描器探针",
#: 同时也是可检索的标记(出事时能说清是谁在问)。
_PROBE_PREFIX = "rx-"

#: CT 骨干源。inventory 的"保留"判定只认它们(basic.py 的 _BACKBONE_SOURCES 同名单)。
#: 理由:证书透明度日志里的名字意味着**真的签发过证书**,那是一个存在过的资产;
#: 而聚合站(rapiddns / wayback / urlscan)之间会互相抄,通配噪音也会被一起抄进去。
_CT_SOURCES = frozenset({"crt.sh", "certspotter"})


# ==================== 数据模型 ====================


@dataclass(frozen=True)
class WildcardProfile:
    """一个被确认的通配区。"""

    parent: str  # 通配基域,如 a.example.com
    ips: FrozenSet[str]  # 样本里出现过的 IP
    nets: FrozenSet[str]  # 上面这些 IP 按 /24(v6 /48)归一后的网段
    cname: str  # 样本里最常见的 CNAME 目标(CDN 通配的关键证据)
    ttl: int  # 样本里最常见的 TTL
    hit_rate: float  # 命中 / 样本数
    samples: int
    zone: str = ""  # SOA 反查得到的 zone apex(取不到为空)

    @property
    def label(self) -> str:
        return f"*.{self.parent}"


@dataclass
class WildcardReport:
    """一次(或两段)探测的账本。

    为什么把它做成对象而不是函数返回值元组:第二段探测(适配器补进来的几千个
    名字)要在第一段的结论上**增量**补采样,而"哪些父域已经采过"这件事必须跟着
    结论一起传递 —— 否则第二段会把第一段采过的父域再采一遍,查询翻倍而结论不变。
    """

    profiles: Dict[str, WildcardProfile] = field(default_factory=dict)
    sampled: List[str] = field(default_factory=list)  # 采过的父域(含未命中)
    skipped: List[str] = field(default_factory=list)  # 因上限/预算没采的父域
    queries: int = 0
    failures: int = 0
    disabled: bool = False  # WILDCARD_ENABLED=false

    def clone(self) -> "WildcardReport":
        return WildcardReport(
            profiles=dict(self.profiles),
            sampled=list(self.sampled),
            skipped=list(self.skipped),
            queries=self.queries,
            failures=self.failures,
            disabled=self.disabled,
        )


@dataclass(frozen=True)
class _Answer:
    """一次 A 查询的收敛结果。``state`` 区分"没有"与"没问成"。

    这个区分是本模块最容易做错的地方:把超时当成"没有"会让失败率悄悄变成
    命中率的分母,把一次网络抽风变成"这个域名没有通配"的结论。
    """

    state: str  # ok / none / fail
    ips: FrozenSet[str] = frozenset()
    ttl: int = 0
    cname: str = ""


def _clean(value: Any) -> str:
    return str(value or "").strip().lower().rstrip(".")


def _net(ip: str) -> str:
    """IP → 归一网段(IPv4 /24,IPv6 /48)。无法解析时返回空串。"""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    prefix = 24 if addr.version == 4 else 48
    try:
        return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
    except ValueError:
        return ""


# ==================== DNS 原语 ====================


def _resolver(settings: Settings) -> "dns.asyncresolver.Resolver":
    """按配置造一个解析器。timeout / lifetime 与 resolve.py 保持同一取法。"""
    resolver = dns.asyncresolver.Resolver()
    per_host = min(
        _MAX_PROBE_SECONDS,
        max(0.5, float(getattr(settings, "DNS_TIMEOUT_SECONDS", 5.0) or 5.0)),
    )
    resolver.timeout = per_host
    resolver.lifetime = per_host
    return resolver


async def _answer(resolver: Any, name: str) -> _Answer:
    """查一个名字的 A 记录。任何异常都收敛成状态,绝不外抛。"""
    try:
        ans = await resolver.resolve(name, "A")
    except dns.resolver.NXDOMAIN:
        return _Answer("none")
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return _Answer("none")
    except (dns.exception.Timeout, dns.exception.DNSException):
        return _Answer("fail")
    except Exception:  # noqa: BLE001 - 解析器自身异常同样收敛成"没问成"
        return _Answer("fail")

    ips = set()
    try:
        for rdata in ans:
            ips.add(str(rdata))
    except Exception:  # noqa: BLE001 - 单条畸形 rdata 不影响其余
        pass
    if not ips:
        return _Answer("none")

    ttl = 0
    try:
        ttl = int(getattr(getattr(ans, "rrset", None), "ttl", 0) or 0)
    except (TypeError, ValueError):
        ttl = 0

    cname = ""
    try:
        canonical = _clean(getattr(ans, "canonical_name", ""))
        if canonical and canonical != _clean(name):
            cname = canonical
    except Exception:  # noqa: BLE001
        cname = ""

    return _Answer("ok", frozenset(ips), ttl, cname)


def _soa_owner(message: Any) -> str:
    """从一条 DNS 响应的 authority 段里取出 SOA 的 owner(= zone apex)。"""
    if message is None:
        return ""
    for rrset in getattr(message, "authority", None) or []:
        try:
            if rrset.rdtype != dns.rdatatype.SOA:
                continue
            return _clean(rrset.name)
        except Exception:  # noqa: BLE001
            continue
    return ""


async def _soa_zone(resolver: Any, parent: str) -> str:
    """问出 ``parent`` 所属的 zone apex。拿不到就返回空串(报告里不编)。"""
    try:
        ans = await resolver.resolve(parent, "SOA", raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN as exc:
        # NXDOMAIN 的权威响应会在 authority 段里带 SOA:owner 就是最近的 zone apex。
        response = getattr(exc, "response", None)
        if callable(response):
            try:
                response = response()
            except Exception:  # noqa: BLE001
                response = None
        return _soa_owner(response)
    except Exception:  # noqa: BLE001 - SOA 只是报告的注脚,问不到就不写
        return ""
    rrset = getattr(ans, "rrset", None)
    if rrset is not None:
        return _clean(getattr(rrset, "name", ""))
    return _soa_owner(getattr(ans, "response", None))


async def _sample(
    resolver: Any,
    parent: str,
    samples: int,
    threshold: float,
    gate: "asyncio.Semaphore",
) -> Tuple[Optional[WildcardProfile], int, int]:
    """对一个父域采 ``samples`` 个随机标签,命中率够高就返回通配画像。

    返回 ``(画像或None, 实际发出的查询数, 最终仍没问成的样本数)``。

    为什么要重试一次
    ----------------
    实测(2026-12-14,localtest.me):这 30 个探测与 100 个并发解析同时发出去时,
    29/30 会超时;把在飞查询压到 4 个,同样的 30 个查询 1.6 秒全回来。也就是说
    失败不是"这个名字不存在",而是**解析器在并发下丢包**。不重试的话,一次繁忙
    扫描会把一个真实存在的通配区判成"没有通配区"(正是 2.0 想修的那个洞)。
    重试只针对没问成的那几个,代价是几个包,换的是"结论不随负载漂移"。
    """
    names = [f"{_PROBE_PREFIX}{secrets.token_hex(4)}.{parent}" for _ in range(samples)]
    answers = await asyncio.gather(*[_quiz(resolver, name, gate) for name in names])

    retried_names = [name for name, item in zip(names, answers) if item.state == "fail"]
    retried = 0
    if retried_names:
        retried = len(retried_names)
        again = await asyncio.gather(
            *[_quiz(resolver, name, gate) for name in retried_names]
        )
        fresh = {name: item for name, item in zip(retried_names, again)}
        answers = [
            fresh.get(name, item) if item.state == "fail" else item
            for name, item in zip(names, answers)
        ]

    ok = [item for item in answers if item.state == "ok"]
    failed = sum(1 for item in answers if item.state == "fail")
    if not ok:
        return None, samples + retried, failed

    # 分母用 samples 而不是 len(ok)+failed:没问成的样本按"没命中"算。
    # 这样一次解析器抽风只会让命中率下降(判不出通配),不会凭空造出一个通配区。
    rate = len(ok) / max(1, len(names))
    if rate < threshold:
        return None, samples + retried, failed

    ips: FrozenSet[str] = frozenset().union(*(item.ips for item in ok))
    cnames = [item.cname for item in ok if item.cname]
    cname = Counter(cnames).most_common(1)[0][0] if cnames else ""
    ttl = Counter(item.ttl for item in ok).most_common(1)[0][0]
    profile = WildcardProfile(
        parent=parent,
        ips=ips,
        nets=frozenset(net for net in (_net(ip) for ip in ips) if net),
        cname=cname,
        ttl=int(ttl or 0),
        hit_rate=rate,
        samples=len(names),
    )
    return profile, samples + retried, failed


async def _quiz(resolver: Any, name: str, gate: "asyncio.Semaphore") -> _Answer:
    """带并发闸的一次查询。

    闸是**查询级**的,不是父域级的:丢包是"同时在飞多少个查询"造成的,而不是
    "同时在采几个父域"。压在飞查询数,是唯一能同时保住"并发不慢"与"结论不受
    负载影响"的做法(实测数据见 `_sample` 的 docstring)。
    """
    async with gate:
        return await _answer(resolver, name)


# ==================== 候选父域 ====================


def _parents(hosts: Iterable[Any], domain: str) -> List[str]:
    """候选父域,按"一次性解释最多名字"排序。

    只取**已发现主机的直接父域**里出现次数 ≥ 2 的那些,外加域名自身(apex)。
    为什么不是全部父域:5000 台主机的父域可能有 800 个,每个采 5 次就是 4000 次
    查询 —— 为了给 1 个名字定性花 5 次查询,不如把那 5 次花在能解释 3000 个名字的
    apex 上。出现 ≥ 2 次是"这个父域值得问一次"的最低门槛(一个名字的父域由它自己
    的一次解析就能定性,不需要通配结论)。
    """
    domain = _clean(domain)
    counts: Counter = Counter()
    for raw in hosts or ():
        host = _clean(raw)
        if not host or host == domain or not domain:
            continue
        if not host.endswith("." + domain):
            continue
        # 直接父域:去掉最左边那个标签。`rsplit` 在这里是错的 —— 它会给出 "com",
        # 而我们要的是 "example.com"。
        parent = host.split(".", 1)[1]
        if parent == domain or parent.endswith("." + domain):
            counts[parent] += 1

    candidates = [parent for parent, count in counts.items() if count >= 2]
    if domain and counts and domain not in candidates:
        # apex 自己也是候选:即使只有一个直接子域(www.example.com),`*.example.com`
        # 通配也会让每一个 `xxx.example.com` 解析成功 —— 这是最常见的一种。
        candidates.append(domain)

    # 排序:apex 第一(能解释的名字最多),然后按命中主机数降序、层数浅的优先。
    return sorted(
        candidates,
        key=lambda parent: (
            0 if parent == domain else 1,
            -counts.get(parent, 0),
            parent.count("."),
            parent,
        ),
    )


# ==================== 对外接口 ====================


async def discover(
    hosts: Sequence[Any],
    domain: str,
    settings: Settings,
    *,
    known: Optional[WildcardReport] = None,
    limit: Optional[int] = None,
) -> WildcardReport:
    """探测 ``hosts`` 背后有哪些通配区。第二段探测传 ``known`` 增量补充。

    这个函数**不发任何发给目标的包**:全部是对本地递归解析器的 A / SOA 查询,
    所以它属于被动层;但它仍然受 ``WILDCARD_ENABLED`` 与调用方的
    ``DEEP_SCAN_ENABLED`` 两道闸约束。
    """
    report = known.clone() if known is not None else WildcardReport()

    if not bool(getattr(settings, "WILDCARD_ENABLED", True)):
        report.disabled = True
        return report

    samples = max(1, int(getattr(settings, "WILDCARD_SAMPLES", 5) or 5))
    threshold = float(getattr(settings, "WILDCARD_HIT_RATE", _DEFAULT_HIT_RATE) or _DEFAULT_HIT_RATE)
    if limit is None:
        limit = max(1, int(getattr(settings, "WILDCARD_MAX_PARENTS", 20) or 20))
    concurrency = max(1, int(getattr(settings, "WILDCARD_CONCURRENCY", 6) or 6))
    budget = max(1.0, float(getattr(settings, "WILDCARD_BUDGET_SECONDS", 8.0) or 8.0))

    candidates = [
        parent
        for parent in _parents(hosts, domain)
        if parent not in report.profiles and parent not in report.sampled
    ]
    if not candidates:
        return report

    cap = max(0, int(limit))
    todo, overflow = candidates[:cap], candidates[cap:]
    report.skipped = report.skipped + overflow
    if not todo:
        return report

    try:
        resolver = _resolver(settings)
    except Exception as exc:  # noqa: BLE001 - 解析器起不来不该炸掉扫描
        logger.debug("resolver init failed in deep.wildcard: %s", exc)
        report.skipped = report.skipped + todo
        return report

    sem = asyncio.Semaphore(concurrency)

    async def _one(parent: str) -> Tuple[str, Optional[WildcardProfile], int, int]:
        profile, queries, failed = await _sample(resolver, parent, samples, threshold, sem)
        if profile is not None:
            zone = await _soa_zone(resolver, parent)
            if zone:
                profile = WildcardProfile(
                    parent=profile.parent,
                    ips=profile.ips,
                    nets=profile.nets,
                    cname=profile.cname,
                    ttl=profile.ttl,
                    hit_rate=profile.hit_rate,
                    samples=profile.samples,
                    zone=zone,
                )
        return parent, profile, queries, failed

    tasks = {asyncio.create_task(_one(parent)): parent for parent in todo}
    done, pending = await asyncio.wait(set(tasks), timeout=budget)
    for task in pending:
        task.cancel()
    if pending:
        # 取消后必须等它们真的结束,否则事件循环关闭时会报 "Task was destroyed"。
        await asyncio.gather(*pending, return_exceptions=True)
        report.skipped = report.skipped + [tasks[task] for task in pending]

    for task in done:
        try:
            parent, profile, queries, failed = task.result()
        except Exception:  # noqa: BLE001 - 单个父域失败不影响其它
            continue
        report.sampled.append(parent)
        report.queries += queries + (1 if profile is not None else 0)
        report.failures += int(failed or 0)
        if profile is not None:
            report.profiles[parent] = profile

    return report


def profile_for(host: str, profiles: Dict[str, WildcardProfile]) -> Optional[WildcardProfile]:
    """``host`` 属于哪个通配区 —— 从最深的父域往上找,最长后缀优先。

    为什么是"最深优先":`*.dev.example.com` 与 `*.example.com` 可以同时存在,
    两者 IP 集合不同。一个 `a.dev.example.com` 应该归到更具体的那个区,
    否则会拿错 IP 集合去比对,漏判。
    """
    host = _clean(host)
    if not host or not profiles:
        return None
    labels = host.split(".")
    for index in range(1, len(labels)):
        parent = ".".join(labels[index:])
        profile = profiles.get(parent)
        if profile is not None:
            return profile
    return None


def _ttl_close(host_ttl: Any, profile_ttl: Any) -> bool:
    """TTL 是否"接近"。

    不能用相等:递归解析器返回的是**剩余** TTL,同一份缓存隔几秒再问就少几秒,
    而通配样本与目标主机名几乎不可能是同一秒查的。
    """
    try:
        left = int(host_ttl or 0)
        right = int(profile_ttl or 0)
    except (TypeError, ValueError):
        return False
    if left <= 0 or right <= 0:
        return False
    return abs(left - right) <= max(30, right // 10)


def _match(resolution: Any, profile: WildcardProfile) -> str:
    """主机解析结果与通配画像的吻合方式;不吻合返回空串。

    三条证据从硬到软(见模块 docstring 第 4 点)。返回的字符串会原样进
    ``WildcardInfo.matched_by``,报告里据此回答"凭什么说它是合成的"。
    """
    ips = {str(ip) for ip in (getattr(resolution, "ips", None) or [])}
    if not ips:
        return ""
    if profile.ips and ips <= set(profile.ips):
        return "ip"

    # CDN 背后的通配每次查询都返回不同的边缘 IP,只比 IP 会全部漏掉;
    # CNAME 目标(如 xxx.cloudfront.net)才是稳定的那个信号。
    if profile.cname:
        cnames = {_clean(item) for item in (getattr(resolution, "cname", None) or [])}
        if profile.cname in cnames:
            return "cname"

    if profile.nets:
        nets = {net for net in (_net(ip) for ip in ips) if net}
        if nets and nets <= set(profile.nets):
            if _ttl_close(getattr(resolution, "ttl", 0), profile.ttl):
                return "subnet+ttl"
    return ""


def _evidence(names: Optional[Iterable[Any]]) -> str:
    """名字的来源证据强度:ct / multi / single / none。

    只有 ``ct`` 才足以推翻"这个名字是通配合成的"这个判断(见模块 docstring)。
    """
    cleaned = {_clean(name) for name in (names or ()) if _clean(name)}
    if not cleaned:
        return "none"
    if cleaned & _CT_SOURCES:
        return "ct"
    if len(cleaned) >= 2:
        return "multi"
    return "single"


def _info_note(profile: WildcardProfile, matched_by: str, evidence: str, kept: bool) -> str:
    basis = {
        "ip": "IP 与随机样本一致",
        "cname": "CNAME 目标与随机样本一致(CDN 通配轮换 IP,只能靠别名认)",
        "subnet+ttl": "网段与 TTL 都与随机样本一致",
    }.get(matched_by, "")
    head = f"{profile.label} 下任意名字都解析到同一批地址"
    if head and basis:
        head = f"{head}({basis})"
    if kept:
        return f"{head};但证书透明度日志见过这个名字,按真名保留"
    if evidence == "multi":
        return f"{head};多个聚合源见过,但它们不是证书日志 —— 仍按通配处理"
    if evidence == "single":
        return f"{head};只有单个源见过这个名字"
    return f"{head};没有来源记录(适配器 / DNS 记忆库补入)"


def apply(
    resolutions: Dict[str, Any],
    profiles: Dict[str, WildcardProfile],
    *,
    sources: Optional[Dict[str, List[str]]] = None,
    settings: Optional[Settings] = None,
) -> Dict[str, int]:
    """把通配结论写回解析结果:命中且无 CT 证据的,status 改成 ``wildcard``。

    为什么改在解析结果上而不是清单里:``_probe_targets``(main.py)在**清单之后**
    才挑探活目标,而"探活只打真名字"这条收益必须发生在它之前。清单(Inventory)
    只负责搬运状态,它不重新推断 —— 这条边界从 1.1.9 就在守。

    幂等:只处理 ``resolved`` 的行,已经降级过的不会被再改一次(重复调用安全,
    第二段解析之后要对全部结果重跑一遍)。
    """
    stats = {"matched": 0, "demoted": 0, "kept": 0}
    if not profiles or not resolutions:
        return stats

    sources = sources or {}
    keep_strong = True
    if settings is not None:
        keep_strong = bool(getattr(settings, "WILDCARD_KEEP_STRONG", True))

    for host, resolution in resolutions.items():
        if str(getattr(resolution, "status", "")) != STATUS_RESOLVED:
            continue
        profile = profile_for(host, profiles)
        if profile is None:
            continue
        matched_by = _match(resolution, profile)
        if not matched_by:
            continue

        evidence = _evidence(sources.get(host))
        kept = bool(evidence == "ct" and keep_strong)
        info = WildcardInfo(
            label=profile.label,
            parent=profile.parent,
            zone=profile.zone,
            ips=sorted(profile.ips)[:8],
            ttl=profile.ttl,
            samples=profile.samples,
            hit_rate=round(profile.hit_rate, 3),
            matched_by=matched_by,
            kept=kept,
            evidence=evidence,
            note=_info_note(profile, matched_by, evidence, kept),
        )
        try:
            resolution.wildcard = info
        except Exception:  # noqa: BLE001 - 只读替身(测试桩)不允许写就跳过
            continue
        stats["matched"] += 1
        if kept:
            stats["kept"] += 1
            continue
        try:
            resolution.status = STATUS_WILDCARD
        except Exception:  # noqa: BLE001
            continue
        stats["demoted"] += 1
    return stats


def note(report: WildcardReport, stats: Optional[Dict[str, int]] = None) -> str:
    """给报告用的一句英文说明。所有数字都来自账本,不编。"""
    if report.disabled:
        return "wildcard probe disabled (WILDCARD_ENABLED=false)"
    if not (report.sampled or report.profiles or report.skipped):
        return ""

    parts = [f"wildcard: probed {len(report.sampled)} parent zone(s)"]
    if report.skipped:
        parts.append(f"{len(report.skipped)} parent zone(s) not sampled (cap/budget)")
    if report.failures:
        parts.append(f"{report.failures} probe(s) unanswered")
    if report.profiles:
        labels = ", ".join(sorted(profile.label for profile in report.profiles.values()))
        parts.append(f"{len(report.profiles)} wildcard zone(s) [{labels}]")
    else:
        parts.append("none found")
    if stats:
        if stats.get("demoted"):
            parts.append(f"{stats['demoted']} name(s) synthesized")
        if stats.get("kept"):
            parts.append(f"{stats['kept']} kept by cert evidence")
    return "; ".join(parts)
