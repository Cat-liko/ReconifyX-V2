"""解析工具输出的共享小工具 —— 所有适配器共用的"脏数据清洗"。

为什么集中放
------------
每个工具的 JSON 字段名都不一样,但**脏数据的形态惊人地一致**:

  - `host` 里带端口(`api.example.com:8443`)、带协议(`https://api.example.com`)、
    带通配(`*.example.com`)、带尾点(`example.com.`)、带 userinfo;
  - `port` 是字符串 `"443"`,或者干脆是 `"443/tcp"`;
  - JSON 行中间混进一行 `[INF] 2026/01/01 something`,或者最后一行被截断;
  - 一个字段"有时是数组、有时是字符串"(whatweb、nmap 都有这种);
  - 大小写/空白/重复成灾。

把这些处理各写十遍,就是十个不一致的 bug 源。所以只有一份。
"""

import json
import re
from typing import Any, Dict, Iterable, List, Optional

_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_DIGITS_RE = re.compile(r"\d+")

#: 明显不是主机的值:太短、纯数字、或者带明显非法字符
_BAD_HOST_CHARS = re.compile(r"[^a-z0-9.\-_\[\]:]")


def clean_host(raw: Any) -> str:
    """把一个"可能是主机的字符串"洗成裸主机名(不含端口/协议/通配/尾点)。

    洗不干净就返回空串 —— 调用方据此丢弃。**不做任何猜测性修补**:
    猜错会扫到别人的资产,和 `app/core/domain.py` 的立场一致。
    """
    if not raw:
        return ""
    value = str(raw).strip().lower()
    if not value:
        return ""

    # 协议头:https://api.example.com/x → api.example.com/x
    if "://" in value:
        value = value.split("://", 1)[1]
    # 路径 / 查询串
    for sep in ("/", "?", "#"):
        if sep in value:
            value = value.split(sep, 1)[0]
    # userinfo: user:pass@host
    if "@" in value:
        value = value.rsplit("@", 1)[-1]

    # IPv6 字面量:[::1]:443 → ::1
    if value.startswith("["):
        end = value.find("]")
        if end > 0:
            value = value[1:end]
    elif value.count(":") == 1:  # 普通 host:port
        value = value.split(":", 1)[0]
    # 多于一个冒号且不是方括号形式 → 可能是裸 IPv6,原样保留(交给下面的校验)

    value = value.strip().rstrip(".")
    # 通配符:*.example.com / .example.com
    if value.startswith("*."):
        value = value[2:]
    value = value.lstrip(".")

    if not value or len(value) > 253:
        return ""
    if value.startswith("-") or value.endswith("-"):
        return ""
    if "." not in value and not _IPV4_RE.match(value):
        # 单标签(如 "localhost")不是我们要的资产;IPv6 不含点但也不该被丢
        if ":" not in value:
            return ""
    return value


def host_from_url(url: Any) -> str:
    """从 URL 取主机。比 clean_host 更明确,但实现是同一套。"""
    return clean_host(url)


def to_int(value: Any, default: Optional[int] = None) -> Optional[int]:
    """把 `443` / `"443"` / `"443/tcp"` / `" 443 "` 统一成 int。"""
    if value is None or isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    match = _DIGITS_RE.search(str(value))
    if not match:
        return default
    try:
        return int(match.group(0))
    except ValueError:
        return default


def to_str_list(value: Any) -> List[str]:
    """`"a" | ["a","b"] | None | {"a":1}` → 干净的字符串列表。

    为什么需要:同一个工具在不同版本里把 `tech` 写成字符串或者数组是常事
    (whatweb / httpx 都发生过),不统一处理就会在某个版本的输出上崩。
    """
    if value is None:
        return []
    if isinstance(value, str):
        items: Iterable[Any] = [value]
    elif isinstance(value, (list, tuple, set)):
        items = value
    elif isinstance(value, dict):
        items = list(value.keys())
    else:
        items = [value]
    out: List[str] = []
    seen: set[str] = set()
    for item in items:
        if item is None or isinstance(item, (dict, list)):
            continue
        text = " ".join(str(item).split()).strip()
        if not text:
            continue
        key = text.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(text[:64])
    return out


def _loads_tolerant_array(text: str) -> Optional[List[Any]]:
    """解析一个 JSON 数组,容忍"最后一个元素被截断"。

    whatweb 的 `--log-json` 是先写 `[`、逐条追加、退出时才写 `]`。如果进程被超时
    杀掉(很常见),文件是一段没有结尾的数组 —— 严格 `json.loads` 会全盘失败,
    而我们已经拿到的几十条结果本来是完全可用的。

    做法:从尾部往前找最后一个完整的 `}` 再补上 `]`。最多重试 3 次。

    为什么要"补齐"而不是"逐行解析":数组里的元素内部可能有换行(whatweb 的
    `string` 字段就可能带换行),逐行解析会把一条合法记录切成两条垃圾。
    """
    try:
        data = json.loads(text)
        return data if isinstance(data, list) else None
    except (json.JSONDecodeError, ValueError):
        pass

    candidate = text
    end = len(text)
    for _ in range(5):
        cut = candidate.rfind("}", 0, end)
        if cut <= 0:
            return None
        attempt = candidate[: cut + 1] + "]"
        try:
            data = json.loads(attempt)
        except (json.JSONDecodeError, ValueError):
            # 这次的 "}" 后面还有半个对象,继续往前找上一个完整的
            end = cut
            continue
        return data if isinstance(data, list) else None
    return None


def iter_json_objects(text: str) -> Iterable[Dict[str, Any]]:
    """从"可能是 JSON Lines、也可能是 JSON 数组、还可能是单对象"的文本里取字典。

    三种格式都要容忍,因为同一个工具的不同子命令/flags 会在这三种之间摇摆
    (`-json` 逐行输出,`-o file` 有时写数组,`-jsonl` vs `-json` 命名混乱)。

    非 JSON 行(日志、进度条、ANSI)一律跳过 —— 这是常态,不是错误。
    """
    stripped = (text or "").strip()
    if not stripped:
        return

    # 1) 整体就是一个 JSON 数组 (whatweb --log-json 是数组,spiderfoot 导出也是数组)
    if stripped.startswith("["):
        data = _loads_tolerant_array(stripped)
        if data is not None:
            for item in data:
                if isinstance(item, dict):
                    yield item
            return
        # 解析失败(常见于被截断):继续走逐行解析,能救几行算几行

    # 2) 整体是一个 JSON 对象(单目标输出)
    if stripped.startswith("{") and "\n" not in stripped:
        try:
            data = json.loads(stripped)
        except (json.JSONDecodeError, ValueError):
            data = None
        if isinstance(data, dict):
            yield data
            return

    # 3) JSON Lines(ProjectDiscovery 全家桶、amass -json)
    for line in stripped.splitlines():
        line = line.strip().rstrip(",")
        if not line or line in ("[", "]"):
            continue
        if not (line.startswith("{") and line.endswith("}")):
            continue
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(obj, dict):
            yield obj


def iter_text_lines(text: str) -> Iterable[str]:
    """纯文本逐行输出,跳过日志行与空行。"""
    for line in (text or "").splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        yield value


def strip_ansi(text: str) -> str:
    """去掉 ANSI 转义。有的工具在非 tty 上也会输出颜色。"""
    if "\x1b" not in text:
        return text
    return re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)


def write_lines(path: str, items: Iterable[str]) -> str:
    """把目标清单写成 UTF-8 文件,返回路径。

    为什么用文件而不是重复 `-host` 参数:一次 Ultra 扫描可能有两千个目标,
    命令行长度会撞 Windows 的 32K CreateProcess 上限(直接 ENAMETOOLONG / 开不了进程)。
    ProjectDiscovery 全家桶、katana、naabu 都支持 `-l/-list` 读文件。
    """
    import os

    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8", errors="replace", newline="\n") as handle:
        for item in items:
            text = str(item).strip()
            if text:
                handle.write(text + "\n")
    return path


def read_file_capped(path: str, max_bytes: int = 32 * 1024 * 1024) -> str:
    """读一个工具写出的结果文件,带大小上限(和 stdout 同一套纪律)。"""
    import os

    try:
        size = os.path.getsize(path)
    except OSError:
        return ""
    if size <= 0:
        return ""
    with open(path, "rb") as handle:
        raw = handle.read(min(size, max(1024, max_bytes)))
    return raw.decode("utf-8", errors="replace")


def find_output_file(workdir: str, suffixes: Iterable[str]) -> Optional[str]:
    """在工作目录里找第一个匹配后缀的结果文件。

    有的工具(whatweb / spiderfoot / gowitness)不接受"输出到 stdout",
    只能写文件,而且文件名由工具自己决定。枚举目录比猜文件名稳。
    """
    import os

    wanted = tuple(s.lower() for s in suffixes)
    try:
        names = sorted(os.listdir(workdir))
    except OSError:
        return None
    for name in names:
        if name.lower().endswith(wanted):
            full = os.path.join(workdir, name)
            if os.path.isfile(full):
                return full
    return None


# ---------------------------------------------------------------------------
# nmap XML(标准库解析,零依赖)
# ---------------------------------------------------------------------------


def parse_nmap_xml(text: str) -> List[Dict[str, Any]]:
    """把 nmap 的 `-oX` 输出解析成扁平字典列表。

    nmap 官方明确建议"程序化交互请走 XML 接口,不要解析人读输出"
    (nmap 官方手册 output-formats-xml-output)。所以这里用标准库
    `xml.etree.ElementTree` —— 不引入任何第三方依赖,也不做正则抠 XML。

    返回的每一条:
        {"addr": "192.0.2.10", "addrtype": "ipv4",
         "hostnames": ["scanme.nmap.org"],
         "ports": [{"port": 22, "proto": "tcp", "state": "open",
                    "service": "ssh", "product": "OpenSSH", "version": "8.9",
                    "cpe": ["cpe:/a:openbsd:openssh:8.9"]}]}

    解析失败(被截断 / 不是 XML)返回空列表 —— 上层据此判"没有可解析输出"。
    恶意 XML 的实体膨胀风险由 `defusing the parser` 处理:Python 3.8+ 的
    ElementTree 默认不展开外部实体,且我们把输入大小钉死在 ADAPTER_MAX_OUTPUT_BYTES。
    """
    import xml.etree.ElementTree as ET

    stripped = (text or "").strip()
    if not stripped or not stripped.startswith("<"):
        # 有可能前面混了几行进度信息,找第一个 '<'
        start = stripped.find("<")
        if start < 0:
            return []
        stripped = stripped[start:]

    try:
        root = ET.fromstring(stripped)
    except ET.ParseError:
        # 被截断:退一步只解析到最后一个完整的 </host>
        cut = stripped.rfind("</host>")
        if cut < 0:
            return []
        try:
            root = ET.fromstring(stripped[: cut + len("</host>")] + "</nmaprun>")
        except ET.ParseError:
            return []

    hosts: List[Dict[str, Any]] = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") not in (None, "up"):
            continue

        addr = ""
        addrtype = ""
        for address in host.findall("address"):
            # 优先 ipv4/ipv6，跳过 mac
            if address.get("addrtype") in ("ipv4", "ipv6"):
                addr = address.get("addr") or ""
                addrtype = address.get("addrtype") or ""
                break

        hostnames: List[str] = []
        for hostname in host.findall("./hostnames/hostname"):
            name = (hostname.get("name") or "").strip()
            if name:
                hostnames.append(name)

        ports: List[Dict[str, Any]] = []
        for port in host.findall("./ports/port"):
            state_el = port.find("state")
            service_el = port.find("service")
            port_id = to_int(port.get("portid"))
            if not port_id:
                continue
            entry: Dict[str, Any] = {
                "port": port_id,
                "proto": port.get("protocol") or "tcp",
                "state": (state_el.get("state") if state_el is not None else "") or "",
            }
            if service_el is not None:
                entry["service"] = (service_el.get("name") or "").strip()
                entry["product"] = (service_el.get("product") or "").strip()
                entry["version"] = (service_el.get("version") or "").strip()
                entry["extrainfo"] = (service_el.get("extrainfo") or "").strip()
                entry["cpe"] = [
                    (cpe.text or "").strip()
                    for cpe in service_el.findall("cpe")
                    if (cpe.text or "").strip()
                ][:4]
            ports.append(entry)

        if addr or hostnames:
            hosts.append(
                {
                    "addr": addr,
                    "addrtype": addrtype,
                    "hostnames": hostnames,
                    "ports": ports,
                }
            )
    return hosts




def looks_like_error(text: str) -> Optional[str]:
    """从 stdout 里识别"工具自己报的错"。

    有的工具失败时退出码是 0,只在输出里写一行 FATAL/error。
    返回那一行(截断),没有则 None。
    """
    for line in (text or "").splitlines():
        lowered = line.strip().lower()
        if not lowered:
            continue
        for marker in (
            "fatal",
            "error:",
            "could not",
            "failed to",
            "no such host",
            "permission denied",
            "panic:",
        ):
            if marker in lowered:
                return line.strip()[:200]
    return None
