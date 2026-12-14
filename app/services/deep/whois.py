"""域名注册情报(WHOIS / RDAP)—— 这个域名是谁的、还能用多久。

为什么值得做
------------
域名过期比服务器漏洞更致命:证书能续、端口能关,而一个忘记续费的域名会在到期后被
任何人在几秒内注册走,连同上面所有的子域、邮箱与证书历史。但"到期"这件事不会报错、
不会告警,它只是每天静默倒计时。所以 ASM 的第一份清单里,``expires_in_days`` 是少数
几个"现在不看、以后一定后悔"的数字。

为什么 RDAP 优先
----------------
RDAP(RFC 7480)是 WHOIS 的结构化替代:JSON、注册事件有明确语义(``registration`` /
``expiration`` / ``last changed``)、状态与实体是数组,不用解析自由文本,也不会因为
各注册局排版不同而错行。所以先问 RDAP,拿不到再退 WHOIS:43 的文本 —— 后者今天仍然
是覆盖率最高的那一半(ccTLD 尤其明显)。

两种来源必须能被区分,所以 ``source`` 写 ``rdap:<server>`` / ``whois:<server>`` /
``none``:读者据此判断"字段为空"该怪谁 —— 是注册局没提供,还是我们没解析出来。

为什么"查不到"返回对象而不是 None
--------------------------------
``None`` 在本仓库里已经定型为"这一轮根本没查"(见 ``ScanData.whois`` 的字段说明)。
把"查了,但注册信息为空 / 两个来源都失败"也塞进 ``None``,读者看到的就成了"没查",
一次注册局抽风会被读成"这个域没有注册信息"。所以只有 ``DEEP_WHOIS_ENABLED=False``
才返回 None,其余情况一律把失败写进 ``WhoisInfo(source="none", error=...)``。
``lookup`` 外面还多兜一层 ``except``:注册信息查不到,永远不该把整次扫描带下去。

为什么跟 refer 只跳一跳
----------------------
``whois.iana.org`` 对 ``github.com`` 的回答其实是 **.com 这个 TLD 的记录**,外加一行
``refer: whois.verisign-grs.com``。真正的域名记录在 refer 指向的注册局那里。所以照
refer 跟一次;但**只跟一次** —— 链式跳转会变成"谁都能让我们去打任意主机",而这一步
本来只是个兜底。
"""

import asyncio
import re
from datetime import date, datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

import httpx

from app.core.config import Settings
from app.schemas.scan import WhoisInfo

# 与 basic.py 用同一个 UA:同一台机器发出的被动请求应该是同一个身份,否则对方的
# 速率策略会把我们当两拨人,而用户看到的失败原因会莫名其妙。
_USER_AGENT = "ReconifyX/0.1 (+asm-discovery)"

# RFC 3912 没有长度字段:一个坏掉(或恶意)的 WHOIS 服务可以一直往外发,而我们的
# 读取循环只有在 EOF 时才停。给一道上限,超出的部分直接丢弃 —— 注册记录没有这么大。
_MAX_WHOIS_BYTES = 256 * 1024

#: whois 文本里的键名 → 我们模型里的字段。键名已归一化(小写、多空格压成一个)。
#: 为什么用一张表而不是一堆 if:各注册局的写法是"同一含义、不同大小写/复数",用表
#: 才能一眼看出哪些变体被覆盖,新增一个变体也只改一行。
_WHOIS_KEYS: Dict[str, str] = {
    "registrar": "registrar",
    "registrar name": "registrar",
    "sponsoring registrar": "registrar",
    "registry expiry date": "expires",
    "registrar registration expiration date": "expires",
    "expiry date": "expires",
    "expiration date": "expires",
    "expiration time": "expires",
    "expires": "expires",
    "expires on": "expires",
    "renewal date": "expires",
    "creation date": "created",
    "created": "created",
    "created on": "created",
    "created date": "created",
    "registered on": "created",
    "registered": "created",
    "registration time": "created",
    "updated date": "updated",
    "last updated": "updated",
    "last modified": "updated",
    "last change": "updated",
    "changed": "updated",
    "modified": "updated",
    "name server": "nameserver",
    "nameserver": "nameserver",
    "name servers": "nameserver",
    "nserver": "nameserver",
    "domain status": "status",
    "status": "status",
    "registrar abuse contact email": "abuse",
    "abuse-mailbox": "abuse",
    "abuse email": "abuse",
    # 注册人分两档:organization 比 name 更像"这个域归哪家公司",所以两者分开存,
    # 最后 organization 优先 —— 真实记录里 "Registrant Name: REDACTED" 往往排在
    # 代理公司名前面,谁先出现就信谁会把报告填成一串 REDACTED。
    "registrant organization": "registrant_org",
    "registrant org": "registrant_org",
    "registrant name": "registrant_name",
    "registrant": "registrant_name",
}

#: RDAP 的 eventAction → 我们的字段。刻意用**精确匹配**:注册局还会给
#: ``last update of RDAP database`` 这种"数据库自身刷新时间",它不是域名的变更时间,
#: 模糊匹配会把它当成 updated,报告里就会凭空出现一个刚改过的域名。
_EVENT_FIELDS: Dict[str, str] = {
    "registration": "created",
    "registered": "created",
    "expiration": "expires",
    "expiry": "expires",
    "last changed": "updated",
    "last change": "updated",
    "last update": "updated",
    "last updated": "updated",
}

#: 只有这些值算"注册人被隐去",不是真实名字。列成白名单而不是反过来猜:
#: 把 "Privacy service provided by ..." 这类代理公司名当隐私占位符吞掉,会丢掉一条
#: 真实可用的归属线索。
_REDACTED_VALUES = {
    "redacted",
    "[redacted]",
    "redacted for privacy",
    "redacted for privacy.",
    "not disclosed",
    "data protected",
    "statutory masking enabled",
    "no registrant listed",
    "n/a",
    "none",
}

#: 解析日期用的兜底格式(ISO 之外)。放在模块级常量里,是因为注册局的日期格式是
#: 一小撮固定变体,散落在函数里迟早会漏。
_EXTRA_DATE_FORMATS = ("%d-%b-%Y", "%Y.%m.%d", "%Y/%m/%d", "%d %b %Y", "%b %d %Y")

#: 域名合法性。这不只是输入校验:domain 会被 format 进 RDAP 的 URL 路径,
#: 放任 ``../`` 或 ``?`` 过去等于让用户决定我们请求哪个地址。
_DOMAIN_RE = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+")


class _BadStatus(Exception):
    """RDAP 返回了非 200。

    单独一个异常类型,是为了把"服务说这个域没有记录(404)"与"网络没通"分开:
    前者是**结论**,后者是**失败**,在报告里该说成两句不同的话。
    """

    def __init__(self, status: int) -> None:
        super().__init__(f"http {status}")
        self.status = status


class _BadPayload(Exception):
    """响应不是 RDAP JSON 对象(被中间设备改写成 HTML / 返回了错误页)。"""


# ==================== 小工具 ====================


def _clean_domain(value: Any) -> str:
    """归一化成小写裸域;不合法返回空串(调用方据此给 error,不发起任何网络)。"""
    text = str(value or "").strip().lower().rstrip(".")
    return text if _DOMAIN_RE.fullmatch(text) else ""


def _host_label(value: Any) -> str:
    """把 ``whois://host:43/a``、``HOST.`` 之类的写法收敛成裸主机名。"""
    text = str(value or "").strip()
    if "//" in text:
        text = urlsplit(text).hostname or ""
    text = text.split("/")[0].split()[0] if text.split() else ""
    if ":" in text:
        text = text.split(":", 1)[0]
    return text.strip().rstrip(".").lower()


def _valid_host(value: Any) -> str:
    """收下一个"像主机名"的值,否则给空串。

    名字服务器列表里混进 ``7``、``[REDACTED]`` 这类东西是真实存在的(注册局的数据
    不全可信),照原样收进报告只会让前端显示一堆非主机名。
    """
    host = _host_label(value)
    if host and "." in host and re.fullmatch(r"[a-z0-9.-]+", host):
        return host
    return ""


def _server_label(value: Any) -> str:
    """``source`` 里那个 ``<server>``:URL 只留主机名,免得报告里出现整条长 URL。"""
    return _host_label(value) or str(value or "").strip()


def _norm_ws(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip()


def _short_exc(exc: BaseException) -> str:
    """异常 → 一行人读文本。截断是因为有些网络异常的 str 能带出整段 HTML。"""
    text = _norm_ws(exc)
    if len(text) > 120:
        text = text[:117] + "..."
    return f"{type(exc).__name__}: {text}" if text else type(exc).__name__


def _timeout(settings: Settings) -> float:
    """单次查询超时。夹在 [1, 60] 里:0 会让 wait_for 立即超时(看起来像"域名坏了"),
    60 秒以上则等于让一个不响应的注册局占住整轮扫描。"""
    try:
        value = float(getattr(settings, "DEEP_WHOIS_TIMEOUT_SECONDS", 8.0) or 8.0)
    except (TypeError, ValueError):
        value = 8.0
    return max(1.0, min(value, 60.0))


def _parse_date(value: Any) -> Optional[date]:
    """把注册局/ RDAP 的日期字符串解析成 UTC 日期;解析不出来返回 None。

    解析不出来**不是错误**:ccTLD 的文本里有 "sometime in 2019" 这类东西,那时
    保留原串给读者看,比猜一个日期或塞 None 都诚实。
    """
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        parsed = None
    if parsed is not None:
        # 带时区的要换算到 UTC 再取日期:同一个到期时刻在不同时区可以差一天,
        # 而 expires_in_days 是按天算的,时区一漂就会差 1。
        return (parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed).date()
    for fmt in _EXTRA_DATE_FORMATS:
        try:
            return datetime.strptime(text, fmt).date()
        except ValueError:
            continue
    return None


def _iso_or_raw(value: Any) -> Optional[str]:
    """日期统一裁成 ``YYYY-MM-DD``;解析不了就保留原串。

    两个来源必须同一种格式:RDAP 给的是带时分秒的 ISO 时间,WHOIS 各家排版不同,
    不统一的话前端要对同一列写两套渲染,而且"哪个更精确"会变成误读。
    """
    text = str(value or "").strip()
    if not text:
        return None
    parsed = _parse_date(text)
    return parsed.isoformat() if parsed else text


def _days_from_utc_today(target: Optional[date]) -> Optional[int]:
    """与 UTC 今天的整日差,用于"还剩多少天"。``expires_in_days`` 已过期则为负 ——
    **不 clamp 到 0**:"过期 3 天"和"今天到期"对读者的意义完全不同,抹平就是撒谎。"""
    if target is None:
        return None
    return (target - datetime.now(timezone.utc).date()).days


def _epp_status(value: Any) -> str:
    """RDAP 的状态值是 ``client transfer prohibited`` 这种带空格的写法,WHOIS 是
    ``clientTransferProhibited``。同一个字段不该有两种长相,所以统一成后者。"""
    text = _norm_ws(value)
    if not text:
        return ""
    if any(char.isupper() for char in text):
        return text  # 已经是 EPP 驼峰写法,别再动它
    parts = [part for part in re.split(r"[^A-Za-z0-9]+", text) if part]
    if not parts:
        return text
    return parts[0].lower() + "".join(part.capitalize() for part in parts[1:])


def _is_redacted(value: str) -> bool:
    return _norm_ws(value).lower() in _REDACTED_VALUES


def _finish(info: WhoisInfo) -> WhoisInfo:
    """按 UTC 今天补齐 age_days / expires_in_days。两个解析入口都走这一处,
    免得"RDAP 有天数字段、WHOIS 没有"这种不对称漂出来。

    两个数字方向相反、都以"今天"为零点:``age_days`` 数的是已过去多少天(老域名是
    正数),``expires_in_days`` 数的是还剩多少天(已过期是负数)。用同一个函数硬算
    会得到"年龄 -7006 天"这种一眼就知道错了的结论,所以这里刻意分开。
    """
    created = _parse_date(info.created)
    info.age_days = None if created is None else (datetime.now(timezone.utc).date() - created).days
    info.expires_in_days = _days_from_utc_today(_parse_date(info.expires))
    return info


def _is_sparse(info: WhoisInfo) -> bool:
    """"字段太空":既没有注册商,也没有注册/到期时间。

    为什么偏偏是这三项:它们正好是这一节要回答的两个问题("谁的" / "还能用多久")。
    一条只有 nameserver 的 RDAP 记录看起来有内容,却一个都答不上 —— 这种时候必须
    继续问 WHOIS,而不是拿半张表交差。
    """
    return not (info.registrar or info.created or info.expires)


def _richness(info: Optional[WhoisInfo]) -> int:
    """非空字段个数,用来在"两边都不完整"时挑信息更多的那个。"""
    if info is None:
        return 0
    scalars = (
        info.registrar,
        info.registrant,
        info.created,
        info.updated,
        info.expires,
        info.abuse_email,
    )
    return sum(1 for value in scalars if value) + (1 if info.statuses else 0) + (
        1 if info.nameservers else 0
    )


def _richer(first: Optional[WhoisInfo], second: Optional[WhoisInfo]) -> Optional[WhoisInfo]:
    """取信息更多的那个;一样多时优先第一个(RDAP 是结构化数据,字段更可信)。"""
    first_score, second_score = _richness(first), _richness(second)
    if first_score == 0 and second_score == 0:
        return None
    return second if second_score > first_score else first


def _join_note(*parts: str) -> str:
    return "; ".join(part for part in parts if part)


# ==================== WHOIS 文本解析 ====================


def _iter_pairs(text: str):
    """逐行产出 ``(归一化键, 值)``。注释行(``%`` / ``#``)整行丢掉 ——
    whois.iana.org 的注释里就带冒号,不排除会被当成字段。"""
    for raw_line in str(text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("%", "#")):
            continue
        key, separator, value = line.partition(":")
        if not separator:
            continue
        key = _norm_ws(key).lower()
        if not key:
            continue
        yield key, value.strip()


def _record_domain(text: str) -> Optional[str]:
    """文本自己声明的域名(``Domain Name:`` / ``domain:``)。

    它存在的意义是**核对**:whois.iana.org 的回答里写着 ``domain: COM``,而我们要查的
    是 github.com —— 那是 TLD 的记录,把它当域名的注册信息填进报告,就会报出
    "github.com 的 NS 是 a.gtld-servers.net" 这种彻底错误的东西。
    """
    for key, value in _iter_pairs(text):
        if key in ("domain name", "domain") and value:
            return value.split()[0].strip().rstrip(".")
    return None


def _refer_server(text: str) -> Optional[str]:
    """从文本里读 ``refer:`` 指向的下一跳主机。

    值必须长得像主机名才收:它会直接被拿去 connect,一个畸形值不该变成一次奇怪的
    连接尝试,更不该被当成别的什么东西。
    """
    for key, value in _iter_pairs(text):
        if key not in ("refer", "referralserver"):
            continue
        host = _host_label(value)
        if host and "." in host and re.fullmatch(r"[a-z0-9.-]+", host):
            return host
    return None


def parse_whois_text(text: str, domain: str, server: str) -> WhoisInfo:
    """把 WHOIS:43 的自由文本解析成 WhoisInfo。

    键名大小写与写法各家不同(``Registrar:`` / ``created:`` / ``Registry Expiry Date:``),
    所以全部经 ``_WHOIS_KEYS`` 归一化;``Name Server:`` 与 ``Domain Status:`` 会出现多条,
    按出现顺序累积去重。

    本函数**不做网络**,也不校验"这段文本是不是这个域名的"以外的任何东西:如果文本里
    声明的域名与入参不符(典型例子是 IANA 的 TLD 记录),字段全部丢弃、只在 ``note``
    里说明 —— 上面的 ``lookup`` 会据此决定要不要跟 ``refer``。
    """
    info = WhoisInfo(domain=domain, source=f"whois:{_server_label(server)}")

    record = _record_domain(text)
    if record and _host_label(record) != _host_label(domain):
        info.note = f"whois answered for {record}, not {domain}; field(s) ignored"
        return info

    registrant_org: Optional[str] = None
    registrant_name: Optional[str] = None
    redacted = False

    for key, value in _iter_pairs(text):
        if not value:
            continue
        field = _WHOIS_KEYS.get(key)
        if field is None:
            continue

        if field == "status":
            # 值后面常跟一段 ICANN 的说明链接(epp#...),那不是状态的一部分
            status = _epp_status(value.split()[0])
            if status and status not in info.statuses:
                info.statuses.append(status)
        elif field == "nameserver":
            host = _valid_host(value.split()[0])
            if host and host not in info.nameservers:
                info.nameservers.append(host)
        elif field == "registrar":
            if info.registrar is None:
                info.registrar = value
        elif field == "expires":
            if info.expires is None:
                info.expires = _iso_or_raw(value)
        elif field == "created":
            if info.created is None:
                info.created = _iso_or_raw(value)
        elif field == "updated":
            if info.updated is None:
                info.updated = _iso_or_raw(value)
        elif field == "abuse":
            if info.abuse_email is None:
                info.abuse_email = value
        elif field in ("registrant_org", "registrant_name"):
            if _is_redacted(value):
                # 隐私保护占位符不是注册人。留着会让报告把 "REDACTED" 当成公司名,
                # 但"空着不解释"又会被读成解析失败 —— 所以空着 + 写进 note。
                redacted = True
                continue
            if field == "registrant_org" and registrant_org is None:
                registrant_org = value
            elif field == "registrant_name" and registrant_name is None:
                registrant_name = value

    info.registrant = registrant_org or registrant_name
    if info.registrant is None and redacted:
        info.note = _join_note(info.note, "registrant is redacted by the registry")
    return _finish(info)


# ==================== RDAP 解析 ====================


def _roles(entity: Any) -> List[str]:
    raw = entity.get("roles") if isinstance(entity, dict) else None
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        return []
    return [str(item or "").strip().lower() for item in raw if str(item or "").strip()]


def _entity_by_role(entities: Any, role: str) -> Optional[Dict[str, Any]]:
    if not isinstance(entities, (list, tuple)):
        return None
    for entity in entities:
        if isinstance(entity, dict) and role in _roles(entity):
            return entity
    return None


def _vcard_value(entity: Any, *names: str) -> Optional[str]:
    """从 ``vcardArray`` 里取 fn / email / org 这类属性的值。

    结构是 ``["vcard", [["fn", {}, "text", "MarkMonitor Inc."], ...]]`` —— 属性名在
    ``[0]``、值在 ``[3]``。取不到就 None,不猜。
    """
    if not isinstance(entity, dict):
        return None
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, (list, tuple)) or len(vcard) < 2:
        return None
    props = vcard[1]
    if not isinstance(props, (list, tuple)):
        return None
    wanted = {name.lower() for name in names}
    for prop in props:
        if not isinstance(prop, (list, tuple)) or len(prop) < 4:
            continue
        if _norm_ws(prop[0]).lower() not in wanted:
            continue
        value = prop[3]
        if isinstance(value, (list, tuple)):  # 少数实现把 fn 拆成了数组
            value = value[0] if value else None
        text = _norm_ws(value)
        if text:
            return text
    return None


def _abuse_email(entities: Any) -> Optional[str]:
    """abuse 邮箱:先看顶层,再看任意实体的嵌套层。

    RFC 9083 允许它挂在注册商实体下面(Verisign 的 github.com 就是这样),但不少
    注册局放在顶层 —— 只认一种写法,等于对一半的域名报"没有 abuse 邮箱"。
    """
    direct = _entity_by_role(entities, "abuse")
    if direct is not None:
        value = _vcard_value(direct, "email")
        if value:
            return value
    if not isinstance(entities, (list, tuple)):
        return None
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        nested = _entity_by_role(entity.get("entities"), "abuse")
        if nested is not None:
            value = _vcard_value(nested, "email")
            if value:
                return value
    return None


def _event_dates(payload: Dict[str, Any]) -> Dict[str, str]:
    events = payload.get("events")
    if not isinstance(events, (list, tuple)):
        return {}
    found: Dict[str, str] = {}
    for event in events:
        if not isinstance(event, dict):
            continue
        field = _EVENT_FIELDS.get(_norm_ws(event.get("eventAction")).lower())
        value = event.get("eventDate")
        if field and field not in found and isinstance(value, str) and value.strip():
            found[field] = value.strip()
    return found


def parse_rdap(payload: dict, domain: str, server: str) -> WhoisInfo:
    """把 RDAP 的 JSON 解析成 WhoisInfo。纯函数,不联网。

    解析的口径是"注册局说了什么就记什么":取不到的一律 None,不从别的字段倒推
    (比如用 nameservers 的域猜注册商),因为 RDAP 的字段语义是明确的,猜测只会
    制造看起来很像真的假数据。
    """
    info = WhoisInfo(domain=domain, source=f"rdap:{_server_label(server)}")
    if not isinstance(payload, dict):
        info.error = "rdap: payload is not a JSON object"
        return info

    error_code = payload.get("errorCode")
    if error_code not in (None, "", 0):
        # 注册局的错误对象(最常见的 404 = "这个域不在我这")没有可读字段,
        # 记下原因让上层决定要不要退 WHOIS。
        description = payload.get("description")
        title = _norm_ws(payload.get("title"))
        hint = title or (_norm_ws(description[0]) if isinstance(description, (list, tuple)) and description else "")
        info.error = f"rdap: error {error_code}{f' ({hint})' if hint else ''}"
        return info

    dates = _event_dates(payload)
    info.created = _iso_or_raw(dates.get("created"))
    info.updated = _iso_or_raw(dates.get("updated"))
    info.expires = _iso_or_raw(dates.get("expires"))

    entities = payload.get("entities")
    registrar = _entity_by_role(entities, "registrar")
    if registrar is not None:
        info.registrar = _vcard_value(registrar, "fn")
    info.abuse_email = _abuse_email(entities)
    registrant = _entity_by_role(entities, "registrant")
    if registrant is not None:
        raw = _vcard_value(registrant, "fn", "org")
        if raw and not _is_redacted(raw):
            info.registrant = raw

    raw_status = payload.get("status")
    if isinstance(raw_status, str):
        raw_status = [raw_status]
    statuses: List[str] = []
    if isinstance(raw_status, (list, tuple)):
        for item in raw_status:
            status = _epp_status(item) if isinstance(item, str) else ""
            if status and status not in statuses:
                statuses.append(status)
    info.statuses = statuses

    raw_nameservers = payload.get("nameservers")
    nameservers: List[str] = []
    if isinstance(raw_nameservers, (list, tuple)):
        for item in raw_nameservers:
            # 标准是 {"ldhName": "..."},但容忍裸字符串(手工构造/老实现)
            name = item.get("ldhName") if isinstance(item, dict) else item
            host = _valid_host(name)
            if host and host not in nameservers:
                nameservers.append(host)
    info.nameservers = nameservers

    return _finish(info)


# ==================== 网络:RDAP ====================


async def _fetch_rdap(url: str, timeout: float) -> Tuple[Dict[str, Any], str]:
    """取 RDAP 响应,返回 ``(payload, 最终 URL)``。

    ``follow_redirects=True`` 是 RDAP 的正常工作方式:引导地址会 302 到各注册局自己的
    RDAP 端点。不跟随就只能拿到一个 302,然后把它当失败 —— 白查一次。
    最终 URL 要一起带回来,因为 ``source`` 必须写"数据其实来自谁",而不是我们问的入口。
    """
    headers = {"User-Agent": _USER_AGENT, "Accept": "application/rdap+json"}
    async with httpx.AsyncClient(
        headers=headers, follow_redirects=True, timeout=timeout
    ) as client:
        response = await client.get(url)
        status = int(getattr(response, "status_code", 0) or 0)
        if status != 200:
            raise _BadStatus(status)
        try:
            payload = response.json()
        except ValueError as exc:
            raise _BadPayload("response is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise _BadPayload("payload is not a JSON object")
    return payload, str(getattr(response, "url", "") or url)


#: IANA 官方 RDAP 引导文件:TLD -> 该注册局的 RDAP 基址。
#:
#: 为什么必须走它,而不是写死某个注册局的 URL(这个坑 1.1.9 踩过):
#: 一开始的默认值是 ``https://rdap.iana.org/domain/{domain}``,而 IANA 的 RDAP 服务
#: **只提供 TLD 对象**(``/domain/com`` 才 200),对真实域名一律 404 —— 于是 RDAP 这一层
#: 从来没成功过,每次白花一次请求再退回 WHOIS。IANA 自己给的正确答案是这个引导文件:
#: 一次 70 KB 的 JSON,把 .com 指到 verisign、.org 指到 PIR、.dev 指到 Google。
#: 进程内缓存一次(它一天变一次都算频繁)。
_RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
_rdap_bootstrap: Dict[str, Any] = {"services": None, "ts": 0.0}
#: 拿不到引导、或该 TLD 不在引导里时的兜底。它只是"再试一个",不是主路径:
#: 主路径永远是注册局自己的 RDAP。
_RDAP_FALLBACK = "https://www.rdap.net/domain/{domain}"


def _rdap_base_for(tld: str) -> Optional[str]:
    """从已缓存的引导数据里取某个 TLD 的 RDAP 基址。纯 CPU。"""
    services = _rdap_bootstrap.get("services")
    if not services:
        return None
    tld = (tld or "").strip().lower()
    for patterns, urls in services:
        try:
            if tld in {str(p).lower() for p in patterns} and urls:
                return str(urls[0])
        except Exception:  # noqa: BLE001 - 畸形条目跳过即可
            continue
    return None


async def _load_rdap_bootstrap(timeout: float) -> bool:
    """拉一次 IANA 引导文件并缓存。失败返回 False(后续走兜底)。"""
    if _rdap_bootstrap.get("services"):
        return True
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            resp = await client.get(_RDAP_BOOTSTRAP_URL)
            resp.raise_for_status()
            payload = resp.json()
    except Exception:  # noqa: BLE001 - 引导拿不到就走兜底/WHOIS,不该冒泡
        return False
    services = payload.get("services") if isinstance(payload, dict) else None
    if not isinstance(services, list) or not services:
        return False
    _rdap_bootstrap["services"] = services
    return True


async def _rdap_urls(domain: str, settings: Settings, timeout: float) -> List[str]:
    """按优先级给出要尝试的 RDAP URL。

    顺序:用户显式配置 → IANA 引导出的注册局 RDAP → 社区兜底。
    配置留空 = 用引导(推荐);配了 = 完全按用户说的来(内网自建 RDAP 也能用)。
    """
    tld = domain.rsplit(".", 1)[-1] if "." in domain else ""
    template = str(getattr(settings, "DEEP_RDAP_URL", "") or "").strip()
    if template:
        try:
            return [template.format(domain=domain, tld=tld)]
        except (KeyError, IndexError, ValueError):
            # 占位符写错是配置问题:收敛成"这一层没查到",不能让整次扫描炸掉
            return []
    urls: List[str] = []
    if await _load_rdap_bootstrap(timeout):
        base = _rdap_base_for(tld)
        if base:
            urls.append(f"{base.rstrip('/')}/domain/{domain}")
    urls.append(_RDAP_FALLBACK.format(domain=domain))
    return urls


async def _rdap_lookup(
    domain: str, settings: Settings, timeout: float
) -> Tuple[Optional[WhoisInfo], Optional[str]]:
    urls = await _rdap_urls(domain, settings, timeout)
    if not urls:
        return None, "rdap: no usable endpoint (check DEEP_RDAP_URL)"

    last_error = ""
    for url in urls:
        try:
            payload, final_url = await _fetch_rdap(url, timeout)
        except _BadStatus as exc:
            if exc.status == 404:
                # 404 在 RDAP 里是"我这里没有这个域" —— 这是结论,换端点也一样
                return None, "rdap: no record (http 404)"
            last_error = f"rdap: http {exc.status}"
            continue
        except _BadPayload as exc:
            last_error = f"rdap: {exc}"
            continue
        except (httpx.TimeoutException, asyncio.TimeoutError):
            last_error = f"rdap: timeout after {timeout:g}s"
            continue
        except httpx.HTTPError as exc:
            last_error = f"rdap: {_short_exc(exc)}"
            continue
        except Exception as exc:  # noqa: BLE001 - 任何异常都只影响这一层
            last_error = f"rdap: {_short_exc(exc)}"
            continue

        record = parse_rdap(payload, domain, final_url)
        # "字段太空"也是失败的一种:个别注册局的 RDAP 只回一个壳。这时继续试下一个
        # 端点,比拿一份空记录去冒充"查到了"要好。
        if record.registrar or record.created or record.expires or record.nameservers:
            return record, None
        if len(urls) == 1:
            return record, None
        last_error = "rdap: endpoint returned no useful field"

    return None, last_error or "rdap: no endpoint answered"


# ==================== 网络:WHOIS:43 ====================


async def _whois_query(server: str, query: str, timeout: float, *, port: int = 43) -> str:
    """按 RFC 3912 问一次 WHOIS:发一行查询,读到 EOF 为止。

    ``port`` 只为测试存在:测试要在 127.0.0.1 上起一个假注册局,而 43 端口不是谁都能
    监听。生产路径永远用默认值。
    """
    reader, writer = await asyncio.wait_for(asyncio.open_connection(server, port), timeout=timeout)
    chunks: List[bytes] = []
    total = 0
    try:
        writer.write((query + "\r\n").encode("ascii", "ignore"))
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        while total < _MAX_WHOIS_BYTES:
            try:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout)
            except asyncio.TimeoutError:
                # 有的 WHOIS 服务不回 FIN,只把数据推完就挂着。已经读到的部分仍然有用,
                # 但**一个字节都没读到**时要把超时原样报上去,不能说成"空响应"。
                if not chunks:
                    raise
                break
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:  # noqa: BLE001 - 对端已断开时会抛,忽略
            pass
    # 注册局的文本编码不统一(有 latin-1、有 UTF-8),替换字符比整体失败好
    return b"".join(chunks).decode("utf-8", "replace")


async def _query_guard(server: str, domain: str, timeout: float) -> Tuple[str, Optional[str]]:
    """一次 WHOIS 查询的失败隔离:永远返回 ``(text, error)``,不抛。"""
    try:
        text = await _whois_query(server, domain, timeout)
    except asyncio.TimeoutError:
        return "", f"whois: {server}: timeout after {timeout:g}s"
    except OSError as exc:
        # 连接被拒 / DNS 查不到 / 网络不可达都是这一类:一个字都没拿到
        return "", f"whois: {server}: {type(exc).__name__}"
    except Exception as exc:  # noqa: BLE001
        return "", f"whois: {server}: {_short_exc(exc)}"
    if not text.strip():
        return "", f"whois: {server}: empty response"
    return text, None


async def _whois_lookup(
    domain: str, settings: Settings, timeout: float
) -> Tuple[Optional[WhoisInfo], Optional[str]]:
    server = _host_label(getattr(settings, "DEEP_WHOIS_SERVER", "") or "whois.iana.org")
    if not server:
        server = "whois.iana.org"
    errors: List[str] = []

    text, error = await _query_guard(server, domain, timeout)
    if error:
        errors.append(error)
    info = parse_whois_text(text, domain, server) if text else None
    if info is not None and _richness(info) == 0:
        # 只有 note 没有字段(典型:IANA 回了 TLD 的记录)—— 把它当成"没查到",
        # 但把它的解释带进 error,否则读报告的人不知道我们为什么什么都没写。
        errors.append(info.note or f"whois: {server}: no registration data")
        info = None

    refer = _refer_server(text) if text else None
    if refer and refer != server and (info is None or _is_sparse(info)):
        refer_text, refer_error = await _query_guard(refer, domain, timeout)
        if refer_error:
            errors.append(refer_error)
        refer_info = parse_whois_text(refer_text, domain, refer) if refer_text else None
        if refer_info is not None and _richness(refer_info) == 0:
            errors.append(refer_info.note or f"whois: {refer}: no registration data")
            refer_info = None
        if refer_info is not None and _richness(refer_info) > _richness(info):
            refer_info.note = _join_note(refer_info.note, f"referral followed: {server} -> {refer}")
            info = refer_info

    return info, ("; ".join(dict.fromkeys(errors)) if errors else None)


# ==================== 对外入口 ====================


async def lookup(domain: str, settings: Settings) -> Optional[WhoisInfo]:
    """查一个域名的注册信息。**只有** ``DEEP_WHOIS_ENABLED=False`` 时返回 None。

    返回 ``WhoisInfo(source="none", error=...)`` 的意思是"查了,但没拿到" —— 它和
    "没查"是两件必须能被读者分开的事(见模块 docstring)。
    """
    if not bool(getattr(settings, "DEEP_WHOIS_ENABLED", True)):
        return None
    cleaned = _clean_domain(domain)
    if not cleaned:
        return WhoisInfo(
            domain=str(domain or "").strip(),
            source="none",
            error=f"not a registrable domain: {str(domain or '')!r}",
        )
    try:
        return await _lookup(cleaned, settings)
    except Exception as exc:  # noqa: BLE001 - 与 tls_service.inspect 同一原则:不外抛
        return WhoisInfo(
            domain=cleaned, source="none", error=f"whois lookup failed: {_short_exc(exc)}"
        )


async def _lookup(domain: str, settings: Settings) -> WhoisInfo:
    timeout = _timeout(settings)
    errors: List[str] = []

    rdap_info, rdap_error = await _rdap_lookup(domain, settings, timeout)
    if rdap_info is not None and not _is_sparse(rdap_info):
        return rdap_info
    if rdap_error:
        errors.append(rdap_error)

    whois_info, whois_error = await _whois_lookup(domain, settings, timeout)
    if whois_error:
        errors.append(whois_error)
    if whois_info is not None and not _is_sparse(whois_info):
        if rdap_info is not None:
            # RDAP 回了一条"没有时间也没有注册商"的记录,最后结论来自 WHOIS ——
            # 读者有权知道这个结论不是结构化数据给的。
            whois_info.note = _join_note(
                whois_info.note, f"{rdap_info.source} had no registration data"
            )
        return whois_info

    best = _richer(rdap_info, whois_info)
    if best is not None:
        # 两边都没有完整结论,但仍有部分字段:保留它,并把两边的原因一起写进 error,
        # 让"这份数据为什么这么少"可追溯(部分数据比没有好,但必须带解释)。
        best.error = "; ".join(dict.fromkeys(errors)) or "no registration data"
        return best

    return WhoisInfo(
        domain=domain,
        source="none",
        error="; ".join(dict.fromkeys(errors)) or "no registration data",
    )
