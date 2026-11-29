"""主动扫描的授权范围 —— "只打自己的域,或者明确允许被测试的域"。

为什么需要这一层
----------------
被动测绘是零包的:我们查 CT 日志、查第三方情报库,目标主机一个字节都收不到。
主动测绘不同 —— httpx / naabu / nmap / whatweb / nuclei 每一下都是**直连目标**,
目标方的 WAF、IDS、运维值班手机都看得见。对一个不属于自己的域名做这些事,
在几乎所有司法辖区都不只是"不礼貌"。

所以本模块只回答一个问题:**这个目标,允许主动打吗?**

三层闸,各自回答不同的问题(缺一层都会出事):

    ADAPTER_ACTIVE_ENABLED   这台机器上的运营者想不想主动扫描?(偏好)
    ADAPTER_ACTIVE_SCOPE     用什么策略判定目标归属?(策略)
    ADAPTER_ACTIVE_ALLOWLIST 具体哪些域是授权的?(事实)

把它们合成一个开关就一定会错:偏好不该能覆盖法律边界,而"我记得我配过"
也不该替代一份可核对的清单。

出厂值刻意只放行"官方公开测试靶"与 RFC 保留域
-------------------------------------------
    scanme.nmap.org        Nmap 官方测试机,其页面明确写明"欢迎扫描"
    scanme.sh              ProjectDiscovery 官方提供的公开测试目标
    example.com/.net/.org  RFC 2606 保留给文档使用,没有真实业务承载
    *.test / *.example / *.invalid / *.localhost
                           RFC 2606 / 6761 保留,不属于任何人

也就是说:**什么都不配的情况下,主动扫描打不到任何一个真实业务系统**。
要扫自己的服务器,必须显式把域名加进 `ADAPTER_ACTIVE_ALLOWLIST`
(或 CLI `--authorize <域名>`)—— 这一步就是"我知道我在打谁"的签字。

匹配规则是"按标签的后缀匹配",由 `merge.is_within` 实现:
写 `example.com` 覆盖 `a.example.com`,但**绝不**覆盖 `badexample.com`。
少写那个点就是把别人的域名当成自己的资产 —— 这类 bug 在安全工具里不可接受。
"""

import re
from typing import Any, Dict, List, Optional

from app.services.adapters import merge

SCOPE_OFF = "off"
SCOPE_ALLOWLIST = "allowlist"
SCOPE_ANY = "any"
VALID_SCOPES = (SCOPE_ALLOWLIST, SCOPE_OFF, SCOPE_ANY)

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


def parse_allowlist(raw: Any) -> List[str]:
    """解析逗号/空白分隔的授权清单,去掉不合法的条目。

    宁可丢掉一条看不懂的条目,也不要让它变成"意外放行了整个互联网":
    曾被写进配置的 `*` / `.` / `https://` 都会被这里剔掉。
    """
    if raw is None:
        return []
    if isinstance(raw, (list, tuple, set)):
        items = [str(item) for item in raw]
    else:
        items = re.split(r"[,;\s]+", str(raw))
    out: List[str] = []
    seen = set()
    for item in items:
        host = normalize_target(item)
        if not host or host in seen:
            continue
        # 允许裸 IP;域名必须有至少一个点,且只含 host 合法字符
        if not merge.is_ip(host):
            if "." not in host or not _ENTRY_RE.match(host):
                continue
        seen.add(host)
        out.append(host)
    return out


def scope_mode(settings: Any) -> str:
    """当前策略。写错值(如 `allow-list`)时退化成最安全的 `allowlist`。"""
    raw = str(getattr(settings, "ADAPTER_ACTIVE_SCOPE", SCOPE_ALLOWLIST) or "").strip().lower()
    if raw in ("off", "none", "false", "0"):
        return SCOPE_OFF
    if raw in ("any", "all", "*"):
        return SCOPE_ANY
    return SCOPE_ALLOWLIST


def allowlist(settings: Any) -> List[str]:
    return parse_allowlist(getattr(settings, "ADAPTER_ACTIVE_ALLOWLIST", ""))


def is_reserved(host: str) -> bool:
    """是否是 RFC 保留的测试域(任何人扫都无害)。"""
    return any(host == tld.lstrip(".") or host.endswith(tld) for tld in RESERVED_TLDS)


def is_authorized(target: str, settings: Any) -> bool:
    """这个目标是否允许主动扫描。"""
    mode = scope_mode(settings)
    if mode == SCOPE_ANY:
        return True
    if mode == SCOPE_OFF:
        return False

    host = normalize_target(target)
    if not host:
        return False
    # 裸 IP 只能靠清单里的同一条 IP 放行 —— 后缀匹配对 IP 毫无意义,
    # 而 `10.0.0.5` endswith `0.0.5` 这种"巧合匹配"是最危险的一类假阳性。
    if merge.is_ip(host):
        return host in set(allowlist(settings))
    if is_reserved(host):
        return True
    return any(isinstance(entry, str) and merge.is_within(host, entry) for entry in allowlist(settings))


def active_scope_reason(settings: Any, target: str) -> Optional[str]:
    """主动扫描被拒绝时的理由;允许则返回 None。

    这条字符串会原样出现在 `enrichment.sources[].reason` 里,所以要求:
    说清楚**发生了什么**、**为什么**、**怎么改**。运维只看这一段就能修好。
    """
    mode = scope_mode(settings)
    if mode == SCOPE_OFF:
        return "active scanning disabled by policy (ADAPTER_ACTIVE_SCOPE=off)"
    if is_authorized(target, settings):
        return None
    allowed = allowlist(settings)
    hint = (
        f"add it to ADAPTER_ACTIVE_ALLOWLIST (currently: {', '.join(allowed[:6])}"
        f"{'…' if len(allowed) > 6 else ''})"
        if allowed
        else "ADAPTER_ACTIVE_ALLOWLIST is empty"
    )
    return (
        f"target {normalize_target(target)} is not in the active-scan scope; {hint}. "
        "passive results are unaffected"
    )


def summary(settings: Any, target: str = "") -> Dict[str, Any]:
    """给 API / CLI / 报告用的授权状态快照。"""
    mode = scope_mode(settings)
    allowed = allowlist(settings)
    payload: Dict[str, Any] = {
        "mode": mode,
        "allowlist": allowed,
        "defaults": list(DEFAULT_TEST_TARGETS),
        "reserved_tlds": list(RESERVED_TLDS),
        "active_enabled": bool(getattr(settings, "ADAPTER_ACTIVE_ENABLED", False)),
    }
    if target:
        host = normalize_target(target)
        payload["target"] = host
        payload["authorized"] = is_authorized(host, settings)
        payload["reason"] = active_scope_reason(settings, host)
    return payload


def note(settings: Any, target: str) -> str:
    """一句话人读说明,写进 `enrichment.note`(只在需要提醒时非空)。"""
    mode = scope_mode(settings)
    if mode == SCOPE_ANY:
        return (
            "active scope = any: target authorization is NOT checked "
            "(ADAPTER_ACTIVE_SCOPE=any)"
        )
    if mode == SCOPE_OFF:
        return "active scanning disabled by policy (ADAPTER_ACTIVE_SCOPE=off)"
    if is_authorized(target, settings):
        return ""
    return (
        f"active scan skipped for {normalize_target(target)}: not in the authorized "
        "scope (see ADAPTER_ACTIVE_ALLOWLIST). Passive coverage is unaffected"
    )
