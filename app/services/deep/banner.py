"""服务横幅 + SNMP sysDescr —— "这台机器到底是什么"最便宜的两条硬证据。

为什么值得单独一个模块
----------------------
资产清单里其它字段几乎都是"别人说的":InternetDB 的端口是别人扫的,ASN 是注册库里抄的,
页面标题是 HTTP 自己写的。横幅不一样 —— 它是**对面主动发过来的第一句话**:
``SSH-2.0-ROS`` 一句话就说明对面是 MikroTik,``220 (vsFTPd 3.0.3)`` 连版本都给了,
``+OK Dovecot ready`` 说明是自建邮局。全程不需要登录、不需要口令、不触发任何漏洞特征。
SNMP 的 sysDescr 更硬:Cisco / 华为的描述串里直接写着型号。

代价必须钉死
------------
横幅抓取是**唯一会碰目标**的那一类动作(见 config.py 里 DEEP_BANNER_ENABLED 那一段),
所以每一层上限都放在**执行点**上,不指望调用方各自自觉:
  - 端口集合先按 DEEP_BANNER_PORTS 白名单筛一遍 —— 不做全端口探测,那是端口扫描器的活;
  - 每端口只连**一次**:先被动读 0.8 秒,读不到才按协议发一个探针;
  - 并发上限 8、单连接 DEEP_BANNER_TIMEOUT_SECONDS、整体 budget 到点就放弃,
    已经拿到的照样返回(部分结果比没有结果有用)。
连不上就**静默跳过**,不产生条目 —— 端口清单里"知道它开着"很可能只是三个月前别人扫到的
结果,给它写一条 "connection refused" 等于让过期数据看起来像刚刚验证过的资产。

为什么不引入 pysnmp
-------------------
这里需要的只有"编一个 GetRequest、解一个 GetResponse":两个 OID、一种取值类型
(OCTET STRING)。pysnmp 为了这件事要拖进 pyasn1 与一整套传输层抽象,而 PyInstaller
对它的动态 import 一直打不平 —— 发布包平白多几 MB,换来的能力这里一样都用不上。
所以下面一百来行把 BER 编解码写死,再由 tests/test_banner_service.py 用**手工字节**
钉住:编码结果对照手算的十六进制,解码对照一个逐字节手写的 GetResponse。
"""

import asyncio
import re
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from app.core.config import Settings
from app.schemas.scan import ServiceBanner

#: 单批横幅抓取的并发上限。8 是"够快、又不像端口扫描"的折中:一台主机通常只有 6 个待抓
#: 端口(DEEP_MAX_BANNER_PORTS),8 正好一波打完;再高也不会更快 —— 瓶颈是那 0.8 秒被动读,
#: 而不是本机 socket。
_MAX_CONCURRENCY = 8

#: 被动读等待(秒)。为什么先读再问:绝大多数服务是**先说后听**的(SSH/FTP/SMTP/POP3/
#: IMAP/MySQL 都会在连接建立后立刻发问候),主动问一句反而可能让服务记一条"未知协议"告警。
#: 0.8 秒是经验值:跨城链路 RTT 通常在 100ms 内,0.8 秒足够让第一行到达,又不至于让
#: 一个不说话的端口白占 4 秒超时。
_PASSIVE_READ_SECONDS = 0.8

#: 只有"服务等客户端先开口"的协议才需要探针。刻意只放三个:
#:   6379  Redis 说完 ``+PONG`` 就没别的了(不认证时 PING 必定有回);
#:   11211 Memcached 不打招呼,``stats`` 一次就能拿到版本;
#:   9200  Elasticsearch 是 HTTP,不发请求连一个字节都不会回来。
#: 其它端口一律不猜:FTP/SSH 之类会自己开口,乱发字节只会被当成扫描;3306 是服务端先发
#: 握手包;465/993/995 走 TLS,发明文等于给对方日志里送一条协议错误。
_PROBE_PAYLOADS: Dict[int, bytes] = {
    6379: b"PING\r\n",
    11211: b"stats\r\n",
    9200: b"GET / HTTP/1.0\r\n\r\n",
}

#: SNMP 标准端口。写成模块常量是为了让测试能把它换成系统分配的端口(测试不能抢 161)。
_SNMP_PORT = 161

#: 单次 UDP 收包上限。两个 varbind 的 GetResponse 通常只有几百字节;4 KiB 足够,
#: 而畸形/恶意 agent 也撑不爆内存。
_SNMP_MAX_BYTES = 4096

#: sysDescr / sysName 的 OID(SNMPv2c 的 MIB-2 system 组,实例号 .0)。
_OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
_OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"

#: sysDescr 落进报告前截到多少字符。有的固件把整段启动日志塞进 sysDescr(几 KB),
#: 而证据行只有一行 —— 400 字符足够放下已知最长的型号串。
_SYS_DESCR_MAX_CHARS = 400


# ==================== 横幅字段清洗 ====================
#
# 这一节只做一件事:把任意字节流变成**一行**可打印、可截断、可进报告/JSON 的文本。
# 它和"识别是什么服务"分开,是因为前者要绝对保真(版本号就在里面),后者只做推断。

_LINE_SPLIT_RE = re.compile(r"\r\n|\r|\n")


def _default_max_bytes() -> int:
    """``DEEP_BANNER_MAX_BYTES`` 的配置默认值。

    为什么不去构造一个 ``Settings()``:``parse_banner`` 是纯函数(测试直接调它、不传
    settings),而构造 Settings 会读 .env —— 那是 import 期副作用,``deep/__init__.py``
    明确要求本包 import 时不碰环境。所以从模型字段的默认值取:截断上限仍然只有一个来源。
    """
    try:
        return max(64, int(Settings.model_fields["DEEP_BANNER_MAX_BYTES"].default))
    except Exception:  # noqa: BLE001 - 取不到就退回常量,不能让 parse_banner 因此抛异常
        return 2048


def _first_line(raw: str) -> str:
    """横幅只留第一行非空内容。

    为什么不是"整段都留":报告里 banner 是表格中的一格,换行会把表格切坏;而第一行恰好
    就是问候语本身(FTP/SSH/SMTP 的标识都在第一行)。HTTP 那种多行响应也没关系 ——
    版本号由解析器去全体 raw 里找,这里只负责"给人看的那一行"。
    """
    for line in _LINE_SPLIT_RE.split(raw or ""):
        if line.strip():
            return line
    return ""


def _escape(text: str, limit: int) -> str:
    """把控制字符转义成 ``\\xNN``,并按**转义后**的长度截断。

    为什么按转义后的长度切:一个 ``\\x0a`` 是 4 个字符,若按原始字符数截断,截出来的
    尾巴可能是 ``\\x0`` —— 报告里出现一个无法解释的半截转义,读者只会以为工具坏了。
    所以逐字符累加,配额不够一个完整转义就停下。
    """
    pieces: List[str] = []
    used = 0
    for char in text:
        code = ord(char)
        piece = "\\x%02x" % code if code < 0x20 or code == 0x7F else char
        if used + len(piece) > limit:
            break
        pieces.append(piece)
        used += len(piece)
    return "".join(pieces).strip()


def _banner_field(raw: str, limit: int) -> str:
    return _escape(_first_line(raw), limit)


def _clean_version(text: Optional[str]) -> Optional[str]:
    """版本号的边角料去掉(尾部标点/括号);空串算"没读到"。"""
    if not text:
        return None
    cleaned = text.strip().strip("()[],;:").strip()
    return cleaned or None


# ==================== 服务识别(纯 CPU) ====================

#: 版本号在横幅里的三种常见写法,按可信度排序:
#:   1) 明写 "version 4.0.5"(最可靠);
#:   2) 用括号括起来 "(vsFTPd 3.0.3)";
#:   3) 裸的就近数字 "ProFTPD 1.3.5"。裸数字必须要求至少一个点,
#:      否则 "Microsoft Exchange Server 2003" 里的年份会被当成版本号。
_VERSION_PATTERNS: Tuple["re.Pattern[str]", ...] = (
    re.compile(r"[Vv]ersion[:\s]+(?P<v>\d+\.\d+(?:\.\d+)*[\w.+-]*)"),
    re.compile(r"\((?P<v>\d+\.\d+(?:\.\d+)*[\w.+-]*)\)"),
    re.compile(r"(?P<v>\d+\.\d+(?:\.\d+)*[\w.+-]*)"),
)

#: 版本号只在产品名之后这么远的窗口里找:再远就可能是别的字段(另一台主机名、另一个产品)。
_VERSION_WINDOW = 60

#: 已知 FTP 产品名。为什么用"已知产品名表"而不是"取横幅里的第一个词":
#: ``220 Service ready for new user.`` 的第一个词是 Service,写进 product 会让读者以为
#: 对面跑着一个叫 Service 的软件。认不出就留 None —— "FTP,产品未知"是实话。
_FTP_PRODUCTS: Tuple[str, ...] = (
    "Microsoft FTP Service",
    "FileZilla Server",
    "Serv-U FTP Server",
    "Pure-FTPd",
    "vsFTPd",
    "ProFTPD",
    "Wu-FTPD",
    "Xlight",
    "DiskStation",
    "Serv-U",
)

#: 已知邮件类(POP3 / IMAP / SMTP)产品名。邮件横幅是一段自由英文,
#: ``+OK The POP3 server is ready`` 里根本没有产品名,这时必须允许 product=None。
_MAIL_PRODUCTS: Tuple[str, ...] = (
    "Microsoft Exchange",
    "Microsoft ESMTP",
    "Microsoft",
    "Dovecot",
    "Courier",
    "Cyrus",
    "Zimbra",
    "MailEnable",
    "hMailServer",
    "IceWarp",
    "Kerio",
    "Postfix",
    "Exim",
    "Sendmail",
    "qmail",
    "Haraka",
    "OpenSMTPD",
    "Sun-Java",
    "CommuniGate",
    "Merak",
)


def _compile_products(products: Sequence[str]) -> "re.Pattern[str]":
    # 长的放前面:``Microsoft Exchange`` 必须先于 ``Microsoft`` 命中,否则产品名会被截短。
    return re.compile("|".join(re.escape(p) for p in products), re.IGNORECASE)


_FTP_PRODUCT_RE = _compile_products(_FTP_PRODUCTS)
_MAIL_PRODUCT_RE = _compile_products(_MAIL_PRODUCTS)

#: FTP 问候行(``220-`` 是续行,``220 `` 是首行;两行都可能带产品名)。
_FTP_GREETING_RE = re.compile(r"^220[- ](?P<text>.*)$", re.MULTILINE)

#: IMAP 的能力清单 ``[CAPABILITY IMAP4rev1 LITERAL+ ...]``。解析产品名前要先摘掉它:
#: 里面是一堆协议关键字,和产品名混淆的风险远大于价值。
_CAPABILITY_RE = re.compile(r"\[[^\]]*\]")

#: SSH 的协议标识行。取 `software` 段(``OpenSSH_8.9p1`` / ``ROS`` / ``Cisco-1.25``)。
_SSH_BANNER_RE = re.compile(r"SSH-(?P<proto>\d+\.\d+)-(?P<software>\S+)")

#: SSH 软件段没有下划线时的 "厂商-版本" 形式(MikroTik 的 ``Cisco-1.25``、``ROS``)。
_SSH_DASH_VERSION_RE = re.compile(r"^(?P<product>.+?)-(?P<version>\d+(?:\.\d+)*)$")

#: MySQL 握手包的第一个字节是协议版本号(当前只有 10,即 0x0A)。
_MYSQL_PROTOCOL_10 = "\x0a"

#: MySQL 握手包里的版本号。尾部允许 ``-MariaDB-0ubuntu0.18.04.1`` 这类发行版后缀,
#: 因为它本身就说明"这是 MariaDB 而不是 Oracle MySQL"。
_MYSQL_VERSION_RE = re.compile(r"(\d+\.\d+\.\d+[-\w.]*)")

#: MariaDB 为了骗过老客户端,会把版本号报成 ``5.5.5-10.3.34-MariaDB-...``。
#: 前五字节是兼容前缀,不是真实版本 —— 不剥掉,报告里就会出现一个不存在的 5.5.5。
_MARIADB_PREFIX = "5.5.5-"

_ES_VERSION_RE = re.compile(r'"number"\s*:\s*"([^"]+)"')

_MEMCACHED_VERSION_RE = re.compile(r"^STAT version (\S+)\s*$", re.MULTILINE)
_MEMCACHED_VERSION_LINE_RE = re.compile(r"^VERSION (\S+)\s*$", re.MULTILINE)

#: VNC 的问候语(服务端先发,``RFB 003.008`` = RFB 协议 3.8)。
_RFB_RE = re.compile(r"^RFB\s+(\d{3}\.\d{3})", re.MULTILINE)


def _looks_like_ip(value: str) -> bool:
    """``192.168.1.1`` 这种四段数字不是版本号 —— 但裸版本正则会把它们当成版本号。"""
    parts = value.split(".")
    return len(parts) == 4 and all(p.isdigit() and int(p) <= 255 for p in parts)


def _find_product(
    text: str, products: Sequence[str], pattern: "re.Pattern[str]"
) -> Tuple[Optional[str], int]:
    """在产品名表里找第一个命中,返回 (规范写法, 命中结束位置)。

    返回结束位置是为了限定版本号的搜索窗口:``2.4.41`` 只有紧跟在产品名后面才可信。
    """
    match = pattern.search(text)
    if not match:
        return None, 0
    matched = match.group(0)
    canonical = next((p for p in products if p.lower() == matched.lower()), matched)
    return canonical, match.end()


def _find_version(text: str, start: int = 0) -> Optional[str]:
    window = text[start: start + _VERSION_WINDOW]
    for pattern in _VERSION_PATTERNS:
        for match in pattern.finditer(window):
            candidate = match.group("v").rstrip(".")
            if _looks_like_ip(candidate):
                continue  # 那是网关地址,不是版本号
            return candidate
    return None


def _parse_ssh(raw: str) -> Tuple[Optional[str], Optional[str]]:
    match = _SSH_BANNER_RE.search(raw)
    if not match:
        return None, None
    software = match.group("software")
    product, _, version = software.partition("_")
    if not version:
        # ``Cisco-1.25`` / ``IPSSH-6.25``:没有下划线时,末尾的 -x.y 是版本。
        dashed = _SSH_DASH_VERSION_RE.match(software)
        if dashed:
            product, version = dashed.group("product"), dashed.group("version")
    if version and not version[0].isdigit():
        # Windows 自带的 OpenSSH 写作 ``OpenSSH_for_Windows_8.6``:下划线切出来的
        # "版本"是一串英文,真正的版本号在最后。
        tail = re.search(r"(\d+(?:\.\d+)+[\w.]*)$", version)
        if tail:
            version = tail.group(1)
    return (product.strip() or None), _clean_version(version)


def _parse_ftp(raw: str) -> Tuple[Optional[str], Optional[str]]:
    match = _FTP_GREETING_RE.search(raw)
    text = match.group("text") if match else raw
    product, end = _find_product(text, _FTP_PRODUCTS, _FTP_PRODUCT_RE)
    if product is None:
        return None, None
    return product, _find_version(text, end)


def _parse_mail(raw: str) -> Tuple[Optional[str], Optional[str]]:
    """SMTP / POP3 / IMAP 共用。三者的横幅结构完全一样:一句英文问候 + 可选产品名。"""
    text = _CAPABILITY_RE.sub(" ", raw)
    product, end = _find_product(text, _MAIL_PRODUCTS, _MAIL_PRODUCT_RE)
    if product is None:
        # 认不出产品就不报版本:``220 mx.google.com ESMTP`` 里没有版本,
        # 而下面任何数字都可能是主机名/IP 的一部分。
        return None, None
    return product, _find_version(text, end)


def _parse_mysql(raw: str) -> Tuple[Optional[str], Optional[str]]:
    if not raw.strip():
        return None, None
    match = _MYSQL_VERSION_RE.search(raw)
    if "mariadb" in raw.lower():
        product = "MariaDB"
    elif raw[:1] == _MYSQL_PROTOCOL_10 or match:
        # 首字节 0x0A 是握手包的协议版本 10;有的设备(或中间设备)会先发一行提示
        # 再发握手,所以"版本号命中"同样能确认这是 MySQL 系。
        product = "MySQL"
    else:
        # 3306 上跑着别的东西(反代 / 误配):只按端口记 service,不编产品名。
        return None, None
    if not match:
        # 握手包读到了但版本段没读全(被防火墙截断 / 读得太早):报产品,版本留空。
        return product, None
    version = match.group(1).rstrip(".")
    if version.startswith(_MARIADB_PREFIX):
        version = version[len(_MARIADB_PREFIX):]
    return product, _clean_version(version)


def _parse_redis(raw: str) -> Tuple[Optional[str], Optional[str]]:
    text = raw or ""
    if "NOAUTH" in text:
        # 认证状态本身是情报:说明 6379 对内网开着,而且没配 ACL 访问限制。
        return "redis (auth required)", None
    if "DENIED" in text and "protected mode" in text.lower():
        return "redis (protected mode)", None
    # RESP 的每一句回答都以 + - : $ * 开头。用这个当门槛,是为了不在"6379 上其实
    # 挂着别的服务"时给对面贴一个 redis 标签。
    if text.lstrip()[:1] in ("+", "-", ":", "$", "*"):
        return "redis", None
    return None, None


def _parse_elastic(raw: str) -> Tuple[Optional[str], Optional[str]]:
    text = raw or ""
    match = _ES_VERSION_RE.search(text)
    if match or '"cluster_name"' in text or "you know, for search" in text:
        product = "OpenSearch" if "opensearch" in text.lower() else "Elasticsearch"
        return product, _clean_version(match.group(1) if match else None)
    # 9200 上回了 HTTP 但不是 ES 的 JSON(401 / 反代错误页):产品名不猜。
    return None, None


def _parse_memcached(raw: str) -> Tuple[Optional[str], Optional[str]]:
    text = raw or ""
    match = _MEMCACHED_VERSION_RE.search(text) or _MEMCACHED_VERSION_LINE_RE.search(text)
    if match:
        return "memcached", _clean_version(match.group(1))
    if "memcached" in text.lower() or text.lstrip().startswith(
        ("STAT ", "ERROR", "CLIENT_ERROR", "SERVER_ERROR")
    ):
        return "memcached", None
    return None, None


def _parse_vnc(raw: str) -> Tuple[Optional[str], Optional[str]]:
    match = _RFB_RE.search(raw or "")
    if not match:
        return None, None
    # RFB 问候里只有协议版本,没有厂商 —— 所以 product 只写 VNC,不猜 RealVNC/TightVNC。
    return "VNC", match.group(1)


#: 横幅里没有文本、只能按端口号记一笔的服务。
#: 这里写的 service 不是"猜软件",而是 IANA 登记的服务名:报告里写 "3389/tcp rdp"
#: 比什么都不写有用,而且不会被误读成"识别出了型号"(型号只看 product/version)。
#: 27017 也在这里:MongoDB 要发 BSON 才能拿到版本,而它不值得为"读一句横幅"去实现协议。
_SERVICE_ONLY_PORTS: Dict[int, str] = {
    23: "telnet",
    445: "smb",
    3389: "rdp",
    5432: "postgresql",
    5060: "sip",
    2375: "docker",
    27017: "mongodb",
}

_Parser = Callable[[str], Tuple[Optional[str], Optional[str]]]

#: 端口 → (服务名, 横幅解析器)。
#: 为什么服务名放在这张表里而不是解析器里:同一个 SMTP 会出现在 25/465/587,
#: 让每个解析器各自拼一个服务名,迟早会出现 "smtps" / "smtp" / "SMTP" 三种写法。
_SERVICE_PARSERS: Dict[int, Tuple[str, _Parser]] = {
    21: ("ftp", _parse_ftp),
    22: ("ssh", _parse_ssh),
    25: ("smtp", _parse_mail),
    110: ("pop3", _parse_mail),
    143: ("imap", _parse_mail),
    465: ("smtp", _parse_mail),
    587: ("smtp", _parse_mail),
    993: ("imap", _parse_mail),
    995: ("pop3", _parse_mail),
    3306: ("mysql", _parse_mysql),
    5900: ("vnc", _parse_vnc),
    6379: ("redis", _parse_redis),
    9200: ("elasticsearch", _parse_elastic),
    11211: ("memcached", _parse_memcached),
}


def _parse_banner(port: int, raw: str, limit: int) -> ServiceBanner:
    entry = _SERVICE_PARSERS.get(port)
    if entry is not None:
        service, parser = entry
        product, version = parser(raw or "")
    else:
        service = _SERVICE_ONLY_PORTS.get(port)
        product, version = None, None
    return ServiceBanner(
        port=port,
        protocol="tcp",
        service=service,
        product=product,
        version=version,
        banner=_banner_field(raw or "", limit),
        source="banner",
    )


def parse_banner(port: int, raw: str) -> ServiceBanner:
    """按端口 + 横幅内容识别服务/产品/版本 —— 纯函数,不发任何包。

    测试和 WebUI 都能直接调它:同样的 (port, raw) 永远得到同样的结果。
    """
    return _parse_banner(port, raw, _default_max_bytes())


# ==================== TCP 横幅抓取 ====================


def _read_limit(settings: Settings) -> int:
    # 下限 64:配置被写成 0 时不该让"抓到了横幅"变成"一条空字符串"。
    return max(64, int(settings.DEEP_BANNER_MAX_BYTES))


def _allowed_ports(settings: Settings) -> Optional[set]:
    """``DEEP_BANNER_PORTS`` 解析成集合;空串 = 不限制(返回 None)。

    空串表示"不限制"而不是"一个都不许",因为空值在 .env 里太容易被写成
    ``DEEP_BANNER_PORTS=``(想表达"用默认"),那种情况退回默认更符合直觉 —— 而真正的
    "不许碰目标"由 DEEP_BANNER_ENABLED 负责,一个字符串不该兼任总闸。
    """
    raw = (settings.DEEP_BANNER_PORTS or "").strip()
    if not raw:
        return None
    allowed = set()
    for chunk in raw.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            allowed.add(int(chunk))
        except ValueError:
            continue  # 写错一个端口号(如 "22," 后面多一个空格)不该让整轮横幅静默失效
    return allowed or None


def _select_ports(ports: Sequence[int], settings: Settings) -> List[int]:
    """去重 → 白名单 → 截到 DEEP_MAX_BANNER_PORTS。保留调用方给的顺序。

    上限放在执行点,是因为调用方给的是并集(InternetDB + nmap + naabu 可能几十个端口),
    每个调用方各写一遍截断,迟早有一个漏掉 —— 那一次扫描就会把几万个连接打到目标上。
    保留顺序(而不是排序)是让调用方能表达优先级:它排在前面,就是它更值得抓。
    """
    allowed = _allowed_ports(settings)
    cap = max(1, int(settings.DEEP_MAX_BANNER_PORTS))
    selected: List[int] = []
    seen = set()
    for value in ports:
        try:
            port = int(value)
        except (TypeError, ValueError):
            continue
        if not 0 < port < 65536 or port in seen:
            continue
        if allowed is not None and port not in allowed:
            continue
        seen.add(port)
        selected.append(port)
    return selected[:cap]


def _decode(data: bytes) -> str:
    if not data:
        return ""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        # MySQL 握手、VNC 问候里都有非 UTF-8 字节。latin-1 能把字节 1:1 还原成字符,
        # 而控制字符稍后会被转义成 \xNN —— 用 errors="replace" 会把版本号里的字节抹成
        # 问号,那才是真的丢信息。
        return data.decode("latin-1")


async def _read(reader: asyncio.StreamReader, limit: int, timeout: float) -> str:
    if timeout <= 0:
        return ""
    try:
        data = await asyncio.wait_for(reader.read(limit), timeout=timeout)
    except (asyncio.TimeoutError, OSError):
        return ""
    return _decode(data)


async def _probe_port(
    ip: str,
    port: int,
    settings: Settings,
    deadline: float,
    sem: asyncio.Semaphore,
) -> Optional[ServiceBanner]:
    """抓一个端口的横幅。任何失败都返回 None(调用方据此"不产生条目")。"""
    async with sem:
        loop = asyncio.get_running_loop()
        per_op = float(settings.DEEP_BANNER_TIMEOUT_SECONDS)
        limit = _read_limit(settings)
        left = min(per_op, deadline - loop.time())
        if left <= 0:
            return None  # 预算已经用完:连都不连 —— 连上也只会立刻被取消
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port), timeout=left
            )
        except (asyncio.TimeoutError, OSError):
            # 端口连不上:静默跳过。端口清单可能来自三个月前的第三方数据,
            # 报一条"connection refused"等于把过期数据写进报告当成资产。
            return None
        except Exception:  # noqa: BLE001 - 单端口异常不外溢(见模块 docstring)
            return None

        raw = ""
        try:
            raw = await _read(
                reader, limit, min(_PASSIVE_READ_SECONDS, deadline - loop.time())
            )
            payload = _PROBE_PAYLOADS.get(port)
            if not raw.strip() and payload is not None:
                # 读不到东西才问:能先说后听的服务在上一行就已经结束了,
                # 走到这里说明对面在等客户端开口(Redis/Memcached/HTTP)。
                left = min(per_op, deadline - loop.time())
                if left > 0:
                    writer.write(payload)
                    await asyncio.wait_for(writer.drain(), timeout=left)
                    raw = await _read(
                        reader, limit, min(per_op, deadline - loop.time())
                    )
        except Exception:  # noqa: BLE001 - 超时/断链:保住已经读到的部分
            # 有的服务发完横幅立刻 RST;那半条横幅仍然能说明对面是什么,
            # 所以这里不把 raw 清空。
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:  # noqa: BLE001 - 关连接失败与结果无关
                pass
        return _parse_banner(port, raw, limit)


async def grab(
    ip: str,
    ports: Sequence[int],
    settings: Settings,
    *,
    budget: Optional[float] = None,
) -> List[ServiceBanner]:
    """并发抓一组端口的横幅,返回按端口升序的实体列表。

    ``budget`` 是**整体**墙钟上限(默认给两个单连接超时:一波 8 个端口就算走最慢的
    探针路径也能跑完)。到点就取消剩余任务并返回已拿到的那些 —— 调用方(资产清单)
    宁可拿到 3 条横幅 + 3 条没抓,也不要为了第 6 条多等 40 秒。
    """
    if not ip or not settings.DEEP_BANNER_ENABLED:
        return []
    targets = _select_ports(ports, settings)
    if not targets:
        return []

    loop = asyncio.get_running_loop()
    timeout = float(settings.DEEP_BANNER_TIMEOUT_SECONDS)
    if budget is None:
        budget = 2.0 * timeout
    deadline = loop.time() + max(0.1, float(budget))

    sem = asyncio.Semaphore(_MAX_CONCURRENCY)
    tasks = [
        asyncio.create_task(_probe_port(ip, port, settings, deadline, sem))
        for port in targets
    ]
    done, pending = await asyncio.wait(tasks, timeout=max(0.1, float(budget)))
    for task in pending:
        task.cancel()
    if pending:
        # 取消后必须等它们真的结束,否则事件循环关闭时会报 "Task was destroyed"。
        await asyncio.gather(*pending, return_exceptions=True)

    banners: List[ServiceBanner] = []
    for task in done:
        try:
            result = task.result()
        except Exception:  # noqa: BLE001 - 单端口失败不影响其余端口
            continue
        if isinstance(result, ServiceBanner):
            banners.append(result)
    banners.sort(key=lambda item: item.port)
    return banners


# ==================== 手写 SNMPv2c(BER) ====================
#
# 只用实现"GetRequest → GetResponse"这一条路径,所以 BER 子集很小:
#   SEQUENCE(0x30) / INTEGER(0x02) / OCTET STRING(0x04) / NULL(0x05) / OID(0x06) / PDU(0xA0,0xA2)
# 长度字段两种形式都必须支持:短形式(单字节 < 0x80)是常态,但一个 sysDescr 超过 127 字节
# 的设备(华为/H3C 的启动串很常见)一定用长形式 —— 不实现长形式,解码会直接读错边界。


class BerError(ValueError):
    """BER 结构不合法(截断、长度字段畸形、PDU 类型不对)。"""


def _ber_len(length: int) -> bytes:
    """BER 长度字段:短形式 1 字节,长形式 0x8X + X 字节大端。"""
    if length < 0:
        raise BerError("长度不能为负")
    if length < 0x80:
        return bytes([length])
    body = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _ber_tlv(tag: int, payload: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(payload)) + payload


def _ber_uint(value: int) -> bytes:
    """非负整数的最小两补码编码。

    最高位是 1 时必须补一个 0x00:BER 的 INTEGER 是有符号的,不补的话
    ``0x80`` 会被对端读成 -128(很多 agent 会直接回 badValue)。
    """
    if value < 0:
        raise BerError("这里只编码非负整数")
    if value == 0:
        return b"\x00"
    body = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return body


def _base128(value: int) -> bytes:
    """OID 每段(以及 PDU 里其它多字节整数)的 base-128 编码。"""
    if value < 0:
        raise BerError("OID 段不能为负")
    chunk = [value & 0x7F]
    value >>= 7
    while value:
        chunk.append((value & 0x7F) | 0x80)
        value >>= 7
    return bytes(reversed(chunk))


def _ber_oid(oid: str) -> bytes:
    """点分 OID → BER 内容字节(不含 0x06 标签)。

    ``1.3.6.1.2.1.1.1.0`` → ``2b 06 01 02 01 01 01 00``:
    前两段按 ``40*X+Y`` 合成一个字节,其余每段 base-128 续位编码。
    """
    try:
        parts = [int(piece) for piece in oid.strip().split(".")]
    except ValueError as exc:
        raise BerError(f"OID 不是点分数字: {oid!r}") from exc
    if len(parts) < 2:
        raise BerError(f"OID 至少要有两段: {oid!r}")
    if parts[0] not in (0, 1, 2) or (parts[0] < 2 and parts[1] > 39):
        raise BerError(f"OID 前两段不合法: {oid!r}")
    body = bytearray(_base128(parts[0] * 40 + parts[1]))
    for arc in parts[2:]:
        body.extend(_base128(arc))
    return bytes(body)


def _read_tlv(data: bytes, offset: int) -> Tuple[int, bytes, int]:
    """读一个 TLV,返回 (标签, 内容字节, 下一个位置)。任何越界都抛 BerError。"""
    if offset >= len(data):
        raise BerError("标签处已到末尾")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise BerError("长度字段处已到末尾")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0:
            # 不定长只存在于 BER 的分块构造里,SNMP 从不用它 —— 支持它只会让解析器更难验证。
            raise BerError("不支持不定长形式(0x80)")
        if count > 4:
            raise BerError(f"长度字段过长({count} 字节)")
        if offset + count > len(data):
            raise BerError("长度字段被截断")
        length = int.from_bytes(data[offset: offset + count], "big")
        offset += count
    if offset + length > len(data):
        raise BerError(f"内容被截断:声明 {length} 字节,只剩 {len(data) - offset}")
    return tag, data[offset: offset + length], offset + length


def _decode_int(value: bytes) -> int:
    return int.from_bytes(value, "big", signed=True) if value else 0


def _decode_oid(value: bytes) -> str:
    if not value:
        raise BerError("OID 内容为空")
    numbers: List[int] = []
    current = 0
    pending = False
    for byte in value:
        current = (current << 7) | (byte & 0x7F)
        pending = True
        if not byte & 0x80:
            numbers.append(current)
            current = 0
            pending = False
    if pending:
        raise BerError("OID 最后一个字节还带着续位")
    first = numbers[0]
    head = min(2, first // 40)
    return ".".join(str(item) for item in [head, first - head * 40] + numbers[1:])


def _decode_value(tag: int, value: bytes) -> str:
    """把 varbind 的取值统一成字符串(报告里只存文本)。"""
    if tag == 0x04:  # OCTET STRING
        return value.decode("utf-8", errors="replace")
    if tag == 0x02:  # INTEGER
        return str(_decode_int(value))
    if tag == 0x05:  # NULL
        return ""
    if tag in (0x41, 0x42, 0x43, 0x46):  # Counter32 / Gauge32 / TimeTicks / Counter64
        return str(int.from_bytes(value, "big"))
    if tag == 0x40:  # IpAddress:四个字节就是点分十进制
        return ".".join(str(byte) for byte in value)
    if tag == 0x06:
        return _decode_oid(value)
    return value.hex()


def _ber_get_request(community: bytes, request_id: int, oids: Sequence[str]) -> bytes:
    """构造一个 SNMPv2c GetRequest(一次问多个 OID,少一个来回)。"""
    varbinds = b"".join(
        _ber_tlv(0x30, _ber_tlv(0x06, _ber_oid(oid)) + _ber_tlv(0x05, b"")) for oid in oids
    )
    pdu = _ber_tlv(
        0xA0,
        _ber_tlv(0x02, _ber_uint(request_id))
        + _ber_tlv(0x02, _ber_uint(0))  # error-status:请求里必须是 0
        + _ber_tlv(0x02, _ber_uint(0))  # error-index
        + _ber_tlv(0x30, varbinds),
    )
    return _ber_tlv(
        0x30,
        _ber_tlv(0x02, _ber_uint(1))  # version:SNMPv2c = 1
        + _ber_tlv(0x04, community)
        + pdu,
    )


def _parse_response(data: bytes, request_id: int) -> Dict[str, str]:
    """解一个 GetResponse,返回 ``{OID: 取值文本}``。

    对不上的响应一律返回空字典而不是抛异常:UDP 没有连接概念,同一个 socket 上完全
    可能先收到上一次(另一个 community)的迟到应答;把别人的 sysDescr 当成本次结果,
    比"这一轮没查到"危险得多。
    """
    if not data:
        return {}
    tag, message, _end = _read_tlv(data, 0)
    if tag != 0x30:
        raise BerError(f"SNMP 报文外层不是 SEQUENCE(0x{tag:02x})")
    offset = 0
    _version_tag, _version, offset = _read_tlv(message, offset)
    _community_tag, _community, offset = _read_tlv(message, offset)
    pdu_tag, pdu, offset = _read_tlv(message, offset)
    if pdu_tag in (0xA1, 0xA8):  # GetNext / GetBulk 的响应:不是我们发的,不解释
        return {}
    if pdu_tag != 0xA2:
        raise BerError(f"PDU 类型不是 GetResponse(0x{pdu_tag:02x})")

    inner = 0
    _id_tag, id_value, inner = _read_tlv(pdu, inner)
    _err_tag, err_value, inner = _read_tlv(pdu, inner)
    _idx_tag, _idx_value, inner = _read_tlv(pdu, inner)
    _list_tag, varbind_list, inner = _read_tlv(pdu, inner)
    if _decode_int(id_value) != request_id:
        return {}
    if _decode_int(err_value) != 0:
        # noSuchName(2)= 这个 community 读不到这个 OID(通常就是 community 不对)。
        return {}

    values: Dict[str, str] = {}
    position = 0
    while position < len(varbind_list):
        vb_tag, varbind, position = _read_tlv(varbind_list, position)
        if vb_tag != 0x30:
            continue
        cursor = 0
        oid_tag, oid_value, cursor = _read_tlv(varbind, cursor)
        if oid_tag != 0x06:
            continue
        value_tag, value, cursor = _read_tlv(varbind, cursor)
        values[_decode_oid(oid_value)] = _decode_value(value_tag, value)
    return values


#: 递增的 request-id。为什么不用随机数:回包要拿它和请求对账(见 _parse_response),
#: 递增至少能保证"同一进程里两次请求不会撞号",而随机数在小空间里会撞。
_REQUEST_ID = 0


def _next_request_id() -> int:
    global _REQUEST_ID
    _REQUEST_ID = (_REQUEST_ID % 0x7FFFFFFF) + 1
    return _REQUEST_ID


class _SnmpUdpProtocol(asyncio.DatagramProtocol):
    """把"收到一个包"变成"一个 future 完成"。

    用 DatagramProtocol 而不是 loop.sock_recvfrom:后者在 Windows 的 Proactor 上
    并不可靠(selector 才完整实现),而这个工具是要在 Windows 上双击运行的。
    """

    def __init__(self, future: "asyncio.Future[bytes]") -> None:
        self._future = future

    def datagram_received(self, data: bytes, addr) -> None:
        if not self._future.done():
            self._future.set_result(data)

    def error_received(self, exc: Exception) -> None:
        # ICMP port unreachable:对面根本没开 SNMP,不必等满超时。
        if not self._future.done():
            self._future.set_exception(exc)


async def _udp_exchange(ip: str, payload: bytes, timeout: float) -> bytes:
    """发一个 UDP 包并等一个回包;超时/不可达一律返回空字节串。"""
    loop = asyncio.get_running_loop()
    future: "asyncio.Future[bytes]" = loop.create_future()
    try:
        transport, _protocol = await loop.create_datagram_endpoint(
            lambda: _SnmpUdpProtocol(future), remote_addr=(ip, _SNMP_PORT)
        )
    except OSError:
        return b""
    try:
        transport.sendto(payload)
        return await asyncio.wait_for(future, timeout=max(0.05, timeout))
    except (asyncio.TimeoutError, OSError):
        return b""
    finally:
        transport.close()


def _one_line(value: str) -> str:
    """把 SNMP 文本折成一行。

    为什么不转义:sysDescr 要交给 device.py 的型号正则去匹配,``\\n`` 转义会打断匹配;
    折成空格既能保持可搜索,又不会把报告里的证据行切成两行。
    """
    if not value:
        return ""
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", value)
    return re.sub(r"\s+", " ", text).strip()[:_SYS_DESCR_MAX_CHARS]


def _communities(settings: Settings) -> List[str]:
    raw = settings.DEEP_SNMP_COMMUNITIES or ""
    return [item.strip() for item in raw.split(",") if item.strip()]


async def snmp_descr(
    ip: str,
    settings: Settings,
    community: Optional[str] = None,
) -> Optional[str]:
    """读一个 IP 的 sysDescr(附 sysName)。

    ``community=None`` 时按 ``DEEP_SNMP_COMMUNITIES`` 依次试;传了具体值就只试这一个 ——
    调用方(active.py)在**同一个并发槽**里自己循环 community 时,需要这一句只做一次
    UDP 往返,而不是每次重新调度一个协程。

    返回:``"<sysDescr>"`` 或 ``"<sysDescr> | sysName=<sysName>"``;什么都没读到 → None。
    """
    if not ip or not settings.DEEP_SNMP_ENABLED:
        return None
    candidates = [community] if community else _communities(settings)
    if not candidates:
        return None

    timeout = float(settings.DEEP_SNMP_TIMEOUT_SECONDS)
    for current in candidates:
        request_id = _next_request_id()
        payload = _ber_get_request(
            current.encode("utf-8", errors="replace"),
            request_id,
            (_OID_SYS_DESCR, _OID_SYS_NAME),
        )
        raw = await _udp_exchange(ip, payload, timeout)
        if not raw:
            continue  # 超时/不可达:换下一个 community
        try:
            values = _parse_response(raw, request_id)
        except (BerError, ValueError):
            # 中间设备改写、agent 半截回应:换下一个 community 再试,不要炸掉整轮扫描。
            continue
        descr = _one_line(values.get(_OID_SYS_DESCR, ""))
        name = _one_line(values.get(_OID_SYS_NAME, ""))
        if descr:
            return f"{descr} | sysName={name}" if name else descr
        # 只拿到 sysName 时返回 None:这个函数的结果会被当成"型号证据"(sysDescr)喂给
        # device.py,把主机名冒充成描述串会让报告里的证据行说谎,而 sysName 本身
        # 几乎不携带厂商/型号信息。
    return None
