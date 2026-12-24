"""主动扫描的授权范围 —— "只打自己的域,或者明确允许被测试的域"。

为什么需要这一层
----------------
被动测绘是零包的:我们查 CT 日志、查第三方情报库,目标主机一个字节都收不到。
主动测绘不同 —— httpx / naabu / nmap / whatweb / nuclei 每一下都是**直连目标**,
目标方的 WAF、IDS、运维值班手机都看得见。对一个不属于自己的域名做这些事,
在几乎所有司法辖区都不只是"不礼貌"。

所以本模块只回答一个问题:**这个目标,允许主动打吗?**

两层闸,各自回答不同的问题(缺一层都会出事):

    ADAPTER_ACTIVE_ENABLED   这台机器上的运营者想不想主动扫描?(偏好)
    ADAPTER_ACTIVE_SCOPE     用什么策略判定"这一次能不能打"?(策略)

把它们合成一个开关就一定会错:偏好不该能覆盖法律边界,而"我记得我配过"
也不该替代一次明确的确认。

1.1.7:策略从"域名清单"换成"逐次确认"
--------------------------------------
1.1.6 及之前的默认策略是 allowlist —— 一份 `ADAPTER_ACTIVE_ALLOWLIST` 静态清单,
不在里面的域一律不主动打。它的初衷是好的,但它把**授权**这个动作固化成了
**配置**:每加一个自家域名,就要改 .env、重启、再祈祷后缀没写错。真实结局是所有人
最后都写成 `any`,授权判断形同虚设 —— 一份没人维护的清单比没有清单更危险,
因为它让人以为自己有控制。

所以 1.1.7 的默认策略是 `consent`:**不校验域名清单,是否允许向目标发包由这一次
扫描自己声明**(网页上是那个「主动探测」勾选框,命令行是 `--mode active|both`)。
授权仍然被真的问了一遍 —— 只是从"写在配置文件里的旧决定"变成"这一次我要打谁"。

`consent` 模式下**目标层面没有限制**:`is_authorized()` 一律返回 True(它回答的是
"策略上这个目标是否被排除",而不是"这一次有没有人点头")。真正的判定在
`active_scope_reason()`:它读一个 contextvar(`consent_scope()` 由扫描阶段入口
进入),所以"直接调 `adapter.run()`"这种绕过管线的路径**依然会被拒** —— 第二层闸
没有变成摆设。

想要静态清单(例如给无人值守的批量任务固定边界)仍然可以:把
`ADAPTER_ACTIVE_SCOPE` 写成 `allowlist`,`--authorize` 也会自动切过去。

这道闸管什么、不管什么(1.1.3 写清楚)
--------------------------------------
管:**向目标发出的 HTTP / TCP 连接** —— 探活、TLS 握手、端口、指纹、接管正文抓取、
任何 ACTIVE 档的外部工具。

不管:**DNS 查询** —— CT/被动源、`dnsx` 解析已知名字、SPF/DMARC 的 TXT 查询。
理由不是"DNS 不算触碰",而是它与"在浏览器里访问一下这个域名"完全同级:拦不住,
也不该由本工具拦。把它算进来只会造出"Basic 能解析、Pro 不能"这种自相矛盾的半截闸,
而人一旦发现闸有缝,就会去把 `scope` 改成 `any`。

1.1.2 及以前的真实缺陷是**这道闸只装在外部工具适配器那一层**
(`base.py` 的 `_gate_reason` 只认 `Route.ACTIVE`)。自研的 Pro/Ultra 探活根本
不走适配器,于是 `ADAPTER_ACTIVE_SCOPE=off` 对它们完全无效 —— 文档写着"只打授权域",
行为却是"只对装了的外部工具有效"。所以判定必须提到**阶段入口**
(见 `active_verdict()`),一条判断同时管住自研管线与外部工具。

出厂值刻意只放行"官方公开测试靶"与 RFC 保留域(仅 allowlist 模式)
------------------------------------------------------------------
    scanme.nmap.org        Nmap 官方测试机,其页面明确写明"欢迎扫描"
    scanme.sh              ProjectDiscovery 官方提供的公开测试目标
    example.com/.net/.org  RFC 2606 保留给文档使用,没有真实业务承载
    *.test / *.example / *.invalid / *.localhost
                           RFC 2606 / 6761 保留,不属于任何人

也就是说:**allowlist 模式下什么都不配,主动扫描打不到任何一个真实业务系统**。
要扫自己的服务器,必须显式把域名加进 `ADAPTER_ACTIVE_ALLOWLIST`
(或 CLI `--authorize <域名>`)—— 这一步就是"我知道我在打谁"的签字。
(1.1.7 起默认不走这条路:默认的 `consent` 模式用每一次扫描的勾选框代替清单。)

匹配规则是"按标签的后缀匹配",由 `merge.is_within` 实现:
写 `example.com` 覆盖 `a.example.com`,但**绝不**覆盖 `badexample.com`。
少写那个点就是把别人的域名当成自己的资产 —— 这类 bug 在安全工具里不可接受。

两种刻意支持的写法(都是为了让人**不必**去写 `scope=any`)
------------------------------------------------------
1. **有效期** `host:YYYY-MM-DD`
   为一次演练/一次测试加的授权,不该永远有效。授权清单是这个工具里法务属性最强的
   配置,"临时加一条然后忘了"是它最可能的失败方式 —— 到期日把"记得删"变成机器的事。
   日期当天仍然有效(含当天),次日起失效。

   **同名条目按"最晚到期"合并**(与书写顺序无关)。这一条不是美化:CLI 的
   `--authorize` 是把新条目**追加到清单末尾**的,所以排障时最常见的动作 ——
   ".env 里留了一条过期授权,现场再授权一次" —— 恰好把新条目录在后面。按"先到先得"
   去重会让它被过期条目吞掉,用户看到"我明明授权了却不生效",而这正是把 `scope`
   改成 `any` 的那条路。安全方向必须同时守住:只有用户真的写了**无到期日**的那一条,
   才允许永久有效;两条都写了日期时取较晚的一条,绝不因为去重把"过期"变成"永久"。

2. **网段** `10.0.0.0/24`
   有实验室网段的人如果只能一条条列 IP,他最终一定会把策略改成 `any`。
   **一个严格到没法用的控制等于没有控制**,而且它是被"太麻烦"逼开的 ——
   这种放开在事后评审里根本看不出来。所以宁可支持网段。

被丢弃的条目会进 ``summary()["rejected"]``
----------------------------------------
写错的条目(如 `*`、`https://`、`10.0.0.0/99`)以前是静默丢掉的。静默丢掉的后果是
"我以为我授权了,结果一次都没跑" —— 这种"安全控制看起来生效了、其实没有"的沉默失败,
比明确报错危险得多。现在它们会出现在 API 与 CLI 的授权状态里。
"""

import ipaddress
import re
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import date, datetime
from typing import Any, Dict, Iterator, List, Optional, Tuple

from app.services.adapters import merge

SCOPE_OFF = "off"
SCOPE_ALLOWLIST = "allowlist"
SCOPE_ANY = "any"
#: 逐次确认(1.1.7 起的默认)。见模块 docstring 末尾那一节。
SCOPE_CONSENT = "consent"
VALID_SCOPES = (SCOPE_CONSENT, SCOPE_ALLOWLIST, SCOPE_OFF, SCOPE_ANY)

#: 本次调用是否处在一个**用户勾过「主动探测」**的扫描阶段里。
#:
#: 为什么用 contextvar 而不是参数一路传下去:`_gate_reason` 在 19 个适配器基类里
#: 被调用,给它加参数等于改 19 处签名与所有测试;而它需要知道的只有"我这一次
#: 调用是不是被允许的"。contextvar 随 `asyncio.create_task` / `asyncio.to_thread`
#: 自动复制到子任务,所以适配器进程拿到的就是阶段入口设定的那个值。
#: 默认 False:任何**没经过阶段入口**的调用(测试、脚本、直接 `adapter.run()`)都按
#: "没有确认过"处理 —— 免得这道闸在绕过管线的路径上变成摆设。
_CONSENT: ContextVar[bool] = ContextVar("reconifyx_active_consent", default=False)


@contextmanager
def consent_scope(enabled: bool) -> Iterator[None]:
    """标记"接下来这一段是被允许的主动探测"(仅 consent 模式读它)。

    进入时设定、退出时还原(token 复位),所以嵌套调用(Ultra 里再调一个主动阶段)
    不会把外层的状态漏出去。
    """
    token = _CONSENT.set(bool(enabled))
    try:
        yield
    finally:
        _CONSENT.reset(token)


def consent_granted() -> bool:
    """当前调用是否处在一个已确认的主动探测阶段里。"""
    return bool(_CONSENT.get())


#: RFC 2606 / 6761 保留域:没有真实所有者,扫它们不会伤到任何人,
#: 所以无论 allowlist 怎么配都放行(用来做冒烟测试最安全)。
RESERVED_TLDS = (".test", ".example", ".invalid", ".localhost")

#: 出厂授权清单,与 `Settings.ADAPTER_ACTIVE_ALLOWLIST` 的默认值保持一致。
#: 这里再写一份是为了让文档、UI、报错信息能引用同一份"出厂事实",而不是各自抄一遍。
DEFAULT_TEST_TARGETS = (
    "scanme.nmap.org",
    "scanme.sh",
    "example.com",
    "example.net",
    "example.org",
)

_ENTRY_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")

#: 这些字面量表示"清单显式清空",不是笔误,因此不进 ``rejected``。
#: `--revoke` 撤掉最后一条授权时写的就是 ``none``(见 cli._apply_adapter_overrides)。
_EMPTY_TOKENS = frozenset({"none", "off", "disabled"})

#: 条目末尾的 ``:YYYY-MM-DD``(有效期)。刻意要求完整日期:
#: ``example.com:8443`` 里的 8443 是端口,不能被误读成"到期年份 8443"。
_EXPIRY_RE = re.compile(r"^(?P<host>.+):(?P<date>\d{4}-\d{2}-\d{2})$")


def _today() -> date:
    return datetime.now().date()


@dataclass(frozen=True)
class AllowEntry:
    """清单里的一条授权。

    ``network`` 非空表示这是网段条目(``10.0.0.0/24``),此时 ``target`` 只按 IP 归属判定;
    否则按域名后缀判定。``expires`` 为空表示长期有效。
    """

    target: str
    expires: Optional[date] = None
    network: Optional[Any] = None

    @property
    def is_network(self) -> bool:
        return self.network is not None

    def active_on(self, today: date) -> bool:
        # 含到期当天:写 2026-12-31 表示"这一天还能用",不是"这一天已经不能用了"。
        return self.expires is None or today <= self.expires

    def describe(self) -> str:
        if self.expires is None:
            return self.target
        return f"{self.target}:{self.expires.isoformat()}"


def normalize_target(value: str) -> str:
    """把用户/CLI/URL 里拿到的主机名归一成小写裸主机名。

    容忍 `https://a.example.com:8443/x` 这种"直接粘了条 URL"的输入 ——
    运维在命令行里粘贴 URL 是常态,我们要么正确理解它,要么明确拒绝,
    绝不能把 `https://...` 字符串当成域名去比后缀(那永远匹配不上,而用户
    会以为"我明明授权了却不生效")。
    """
    text = (value or "").strip().lower()
    if not text:
        return ""
    if "//" in text:
        text = text.split("//", 1)[1]
    text = text.split("/", 1)[0]
    # 端口:IPv6 除外(这里只处理 host[:port] 的常见形态)
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text.strip().rstrip(".").lstrip("*.")


def _as_ip(value: str):
    """能解析成 IP 就返回 ip_address,否则 None。

    用标准库而不是 `merge.is_ip`:后者服务的是"输出里这一串像不像 IP"的粗判,
    而这里是安全判定,可解析性必须是唯一标准(IPv6 尤甚)。
    """
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _as_network(value: str):
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def _split_expiry(item: str) -> tuple:
    """把 ``host:YYYY-MM-DD`` 拆成 (host, date, 是否写坏了日期)。

    第三种返回值为 True 时表示"看起来像有效期,但日期不存在"。这种情况必须走拒绝,
    绝不能退回"当端口处理 = 永久有效" —— 一个写错的到期日变成"永不到期",
    正好是这个功能最坏的一种失效方式。
    """
    match = _EXPIRY_RE.match(item.strip())
    if not match:
        return item, None, False
    try:
        return match.group("host"), date.fromisoformat(match.group("date")), False
    except ValueError:
        return match.group("host"), None, True


def _prefer_later(current: AllowEntry, candidate: AllowEntry) -> AllowEntry:
    """两条同名授权取"到期更晚"的那条。无到期日(永久)视为最晚。

    安全方向是这条规则的全部重点:只有用户**真的写了**没有到期日的那一条,才允许
    永久有效。两条都写了日期时取较晚的 —— 绝不能因为去重就把一条过期授权变成永久,
    那等于"删掉一行日期就悄悄放开了整个生命周期"。
    """
    if current.expires is None:
        return current
    if candidate.expires is None:
        return candidate
    return candidate if candidate.expires > current.expires else current


def _parse(raw: Any) -> tuple:
    """解析清单,返回 (有效条目, 被丢弃的原文)。

    宁可丢掉一条看不懂的条目,也不要让它变成"意外放行了整个互联网":
    曾被写进配置的 `*` / `.` / `https://` 都会被这里剔掉。但**剔掉不等于装作没发生**:
    原文会进第二个返回值,由 ``summary()`` 暴露给人和 API。

    同名条目不做"先到先得"跳过,而是按 `_prefer_later()` 合并成一条。顺序仍按首次
    出现的位置保留(用户写的顺序在 CLI / API 里还有意义),但同一 target 的**生效
    到期日**与书写顺序无关。
    """
    if raw is None:
        return [], []
    if isinstance(raw, (list, tuple, set)):
        items = [str(item) for item in raw]
    else:
        items = re.split(r"[,;\s]+", str(raw))

    by_key: Dict[Tuple[str, str], AllowEntry] = {}
    rejected: List[str] = []
    for original in items:
        text = (original or "").strip()
        if not text:
            continue
        # 字面量 none / off / disabled = "显式清空",与另外两条工具白名单同一套约定。
        # 为什么需要它:`--revoke` 撤掉最后一条授权时必须写一个**非空**的值
        # (空串会被 config 的 env_ignore_empty 当成"没填",退回出厂清单),而这个
        # 值不该在报告的 `rejected` 里显示成"一条看不懂的条目" —— 它不是笔误,
        # 是用户明确的意图:一条都不授权。
        if text.lower() in _EMPTY_TOKENS:
            continue
        host_part, expires, bad_date = _split_expiry(text)
        if bad_date:
            rejected.append(text)
            continue

        # 网段必须在 normalize_target 之前判:`normalize_target` 会把 "/" 之后当路径切掉
        # (它要容忍 `https://host/path`),拿切完的字符串去解析网段永远解析不出来,
        # 于是 `10.0.0.0/24` 会被静默丢掉 —— 用户以为授权了整个网段,其实一条都没生效。
        candidate = host_part.strip().lower().rstrip(".")
        network = _as_network(candidate) if "/" in candidate else None
        if network is None and "/" in candidate and _as_ip(candidate.split("/", 1)[0]) is not None:
            # 形如 IP 又带 "/",但解析不出网段(如 10.0.0.0/99):必须拒绝。
            # 否则 normalize_target 会把它当 URL 路径切掉,变成"只授权 10.0.0.0 一台" ——
            # 用户以为授权了整段,实际只授权了一个地址,而且没有任何提示。
            # 只对"斜杠前是 IP"的情况生效,这样 `https://a.example.com/x` 这种
            # 粘 URL 的老习惯仍然被正确理解。
            rejected.append(text)
            continue
        if network is not None:
            # 显示成规范化写法(10.0.0.5/24 → 10.0.0.0/24)
            target = str(network)
            key: Tuple[str, str] = ("network", target)
            entry = AllowEntry(target=target, expires=expires, network=network)
        else:
            host = normalize_target(host_part)
            if not host:
                rejected.append(text)
                continue
            if _as_ip(host) is None:
                if "." not in host or not _ENTRY_RE.match(host):
                    rejected.append(text)
                    continue
            key = ("host", host)
            entry = AllowEntry(target=host, expires=expires)

        existing = by_key.get(key)
        by_key[key] = entry if existing is None else _prefer_later(existing, entry)
    return list(by_key.values()), rejected


def parse_allowlist(raw: Any) -> List[str]:
    """逗号/空白分隔的授权清单 → 归一后的目标列表(含网段,不含有效期后缀)。

    保留这个函数是因为"把这些字符串列出来"在文档、报错、CLI 里到处都要用;
    真正的授权判定走 ``_parse()``,那里才带着有效期与网段类型。
    """
    return [entry.target for entry in _parse(raw)[0]]


def describe_allowlist(entries: Optional[List[AllowEntry]] = None) -> List[str]:
    """带有效期的可读形式,给 CLI / API 展示用。"""
    return [entry.describe() for entry in (entries or [])]


def scope_mode(settings: Any) -> str:
    """当前策略。写错值(如 `allow-list`)时退化成最安全的 `allowlist`。

    注意"最安全"仍然是 allowlist 而不是 consent:allowlist 会把不在清单里的域
    **挡掉**,而 consent 放行任何域(只要那一次扫描勾了主动)。写错一个值时,
    让工具变成"什么都不打"比"什么都能打"要好。
    """
    raw = str(getattr(settings, "ADAPTER_ACTIVE_SCOPE", SCOPE_CONSENT) or "").strip().lower()
    if raw in ("off", "none", "false", "0"):
        return SCOPE_OFF
    if raw in ("any", "all", "*"):
        return SCOPE_ANY
    if raw in ("consent", "confirm", "per-scan", "per_scan"):
        return SCOPE_CONSENT
    return SCOPE_ALLOWLIST


def allowlist(settings: Any) -> List[str]:
    """当前**生效**的授权目标(过期条目不在此列)。"""
    today = _today()
    return [entry.target for entry in _parse(getattr(settings, "ADAPTER_ACTIVE_ALLOWLIST", ""))[0]
            if entry.active_on(today)]


def entries(settings: Any) -> List[AllowEntry]:
    """全部条目,含已过期的(调用方自己决定怎么展示)。"""
    return _parse(getattr(settings, "ADAPTER_ACTIVE_ALLOWLIST", ""))[0]


def expired_entries(settings: Any, today: Optional[date] = None) -> List[AllowEntry]:
    when = today or _today()
    return [entry for entry in entries(settings) if not entry.active_on(when)]


def rejected_entries(settings: Any) -> List[str]:
    return _parse(getattr(settings, "ADAPTER_ACTIVE_ALLOWLIST", ""))[1]


def is_reserved(host: str) -> bool:
    """是否是 RFC 保留的测试域(任何人扫都无害)。"""
    return any(host == tld.lstrip(".") or host.endswith(tld) for tld in RESERVED_TLDS)


def is_authorized(target: str, settings: Any, today: Optional[date] = None) -> bool:
    """这个目标是否允许主动扫描。

    1.1.7 注意:`consent` 模式下它**不看目标**,一律 True —— 那套策略里"这个目标
    有没有被排除"这个问题本身不存在,限制发生在每一次扫描的勾选上。真正决定
    "这一次能不能打"的是 `active_scope_reason()`(它读 contextvar)。
    """
    mode = scope_mode(settings)
    if mode == SCOPE_ANY:
        return True
    if mode == SCOPE_CONSENT:
        # 目标层面无限制:授权由每一次扫描的 modes.active 提供(见 consent_scope)。
        return True
    if mode == SCOPE_OFF:
        return False

    host = normalize_target(target)
    if not host:
        return False
    when = today or _today()
    live = [entry for entry in entries(settings) if entry.active_on(when)]

    ip = _as_ip(host)
    if ip is not None:
        # 裸 IP 只能靠同一条 IP 或包含它的网段放行 —— 后缀匹配对 IP 毫无意义,
        # 而 `10.0.0.5` endswith `0.0.5` 这种"巧合匹配"是最危险的一类假阳性。
        for entry in live:
            if entry.is_network:
                if ip.version == entry.network.version and ip in entry.network:
                    return True
            elif entry.target == host:
                return True
        return False

    if is_reserved(host):
        return True
    return any(
        not entry.is_network and merge.is_within(host, entry.target) for entry in live
    )


def active_scope_reason(
    settings: Any, target: str, today: Optional[date] = None
) -> Optional[str]:
    """主动扫描被拒绝时的理由;允许则返回 None。

    这条字符串会原样出现在 `enrichment.sources[].reason` 里,所以要求:
    说清楚**发生了什么**、**为什么**、**怎么改**。运维只看这一段就能修好。
    """
    mode = scope_mode(settings)
    if mode == SCOPE_OFF:
        return "active scanning disabled by policy (ADAPTER_ACTIVE_SCOPE=off)"
    if mode == SCOPE_CONSENT:
        if consent_granted():
            return None
        # 这条文案会出现在 enrichment.sources[].reason 与 probe_note 里。
        # 必须点明"不是没授权,是这一次没勾" —— 否则用户会去翻 allowlist。
        return (
            "active scanning is per-scan consent in this deployment "
            "(ADAPTER_ACTIVE_SCOPE=consent) and this call did not ask for it; "
            "select Active probing (or pass --mode active|both) to allow HTTP/TCP to the target"
        )
    if is_authorized(target, settings, today=today):
        return None

    when = today or _today()
    live = [entry for entry in entries(settings) if entry.active_on(when)]
    parts: List[str] = []
    if live:
        shown = ", ".join(entry.describe() for entry in live[:6])
        parts.append(f"currently: {shown}{'…' if len(live) > 6 else ''}")
    else:
        parts.append("ADAPTER_ACTIVE_ALLOWLIST is empty")

    # 过期与被丢弃的条目必须点名:否则用户看到"清单里明明有这一条"却仍被拒,
    # 只会得出"工具坏了"这个结论,然后去把 scope 改成 any。
    expired = [entry.describe() for entry in expired_entries(settings, when)]
    if expired:
        parts.append(f"expired: {', '.join(expired[:4])}{'…' if len(expired) > 4 else ''}")
    rejected = rejected_entries(settings)
    if rejected:
        parts.append(
            f"ignored (unparseable): {', '.join(rejected[:4])}{'…' if len(rejected) > 4 else ''}"
        )

    return (
        f"target {normalize_target(target)} is not in the active-scan scope; "
        f"add it to ADAPTER_ACTIVE_ALLOWLIST ({'; '.join(parts)}). "
        "passive results are unaffected"
    )


def active_verdict(
    settings: Any, target: str, today: Optional[date] = None
) -> Tuple[bool, str]:
    """阶段入口的一次性判定:这一轮能不能向这个目标发 HTTP/TCP?

    返回 ``(允许, 原因)``,允许时原因为空串。

    为什么要有这一层(而不是每个调用点自己判一次)
    --------------------------------------------
    Pro/Ultra 里有**四条**独立的出网通道:适配器层(Pipeline)、自研探活
    (`probe_service`)、TLS 握手(`tls_service`,由探活顺带调用)、接管正文抓取。
    在每一处各写一遍判定,就会有四处漂移的可能 —— 1.1.2 的现实是四个里只有一个判了。

    所以判定放在**阶段入口**算一次,结果直接决定"跑 / 不跑",四通道一起生效。
    `base._gate_reason` 里那道检查仍然保留,作用是防止有人绕过管线直接调
    `adapter.run()`(测试、脚本、以后新增的入口)。
    """
    if not getattr(settings, "ADAPTER_ACTIVE_ENABLED", False):
        # 第一层闸:运营者本人的偏好。关掉它意味着"这台机器上不发主动包",
        # 这与目标归属无关 —— 所以理由必须说清是"关了开关",不是"没授权"。
        return False, (
            "active scanning disabled by operator (ADAPTER_ACTIVE_ENABLED=false); "
            "passive results only"
        )
    reason = active_scope_reason(settings, target, today=today)
    if reason:
        return False, reason
    return True, ""


def summary(settings: Any, target: str = "", today: Optional[date] = None) -> Dict[str, Any]:
    """给 API / CLI / 报告用的授权状态快照。"""
    when = today or _today()
    mode = scope_mode(settings)
    all_entries = entries(settings)
    live = [entry for entry in all_entries if entry.active_on(when)]
    expired = [entry for entry in all_entries if not entry.active_on(when)]

    payload: Dict[str, Any] = {
        "mode": mode,
        "allowlist": [entry.target for entry in live],        # 带有效期的人类可读形式:CLI/UI 都应该显示"这条什么时候到期",
        # 因为"我授权过"和"我现在还有效"是两个不同的问题。
        "allowlist_detail": [entry.describe() for entry in live],
        "expired": [entry.describe() for entry in expired],
        "rejected": rejected_entries(settings),
        "networks": [entry.target for entry in live if entry.is_network],
        # 有效期是按哪一天判定的。存证与排障时"当时本机认为是哪天"本身也是证据 ——
        # 服务器时钟漂了一天,所有到期判断都会跟着漂,而那是最难想到的一种原因。
        "checked_on": when.isoformat(),
        "defaults": list(DEFAULT_TEST_TARGETS),
        "reserved_tlds": list(RESERVED_TLDS),
        "active_enabled": bool(getattr(settings, "ADAPTER_ACTIVE_ENABLED", False)),
    }
    if target:
        host = normalize_target(target)
        payload["target"] = host
        payload["authorized"] = is_authorized(host, settings, today=when)
        # consent 模式下 reason 恒为 None:目标层面没有"被拒"这回事。若这里再去
        # 调 active_scope_reason(),报告会同时出现 authorized=true + "did not ask
        # for it" —— 读者只能理解为工具坏了。这一次到底有没有发包,由
        # probe_note / modes 如实回答,那是另一个问题。
        payload["reason"] = (
            None if mode == SCOPE_CONSENT
            else active_scope_reason(settings, host, today=when)
        )
    return payload


def note(settings: Any, target: str, today: Optional[date] = None) -> str:
    """一句话人读说明,写进 `enrichment.note`(只在需要提醒时非空)。"""
    mode = scope_mode(settings)
    if mode == SCOPE_ANY:
        return (
            "active scope = any: target authorization is NOT checked "
            "(ADAPTER_ACTIVE_SCOPE=any)"
        )
    if mode == SCOPE_CONSENT:
        return (
            "active scope = per-scan consent: no domain allowlist is consulted; "
            "HTTP/TCP is sent only when the scan itself selects Active probing "
            "(ADAPTER_ACTIVE_SCOPE=consent)"
        )
    if mode == SCOPE_OFF:
        return "active scanning disabled by policy (ADAPTER_ACTIVE_SCOPE=off)"
    if is_authorized(target, settings, today=today):
        return ""
    return (
        f"active scan skipped for {normalize_target(target)}: not in the authorized "
        "scope (see ADAPTER_ACTIVE_ALLOWLIST). Passive coverage is unaffected"
    )


def today_iso() -> str:
    """给 API 用的"今天是哪天" —— 过期判定依赖本机时钟,调用方有权知道它算的是哪天。"""
    return _today().isoformat()
