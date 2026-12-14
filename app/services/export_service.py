"""结果导出 —— 一份扫描结果,三种落地形态。

为什么要做
----------
工具在网页里看是一回事,交付给同事 / 写进工单 / 贴到周报里是另一回事。三种形态各有
明确用途,不是"多导出几个格式"的凑数:

  json  机器可读的完整快照(与 ``res/*.json`` 落盘内容逐字节一致),给脚本和 SIEM 用;
  csv   一行一个主机,给表格 / Excel / 数据透视用(带 UTF-8 BOM,Excel 直接认中文);
  md    人读报告,给工单 / PR / Wiki 用,可直接粘进任意 Markdown 渲染器。

所有渲染都是纯函数(输入就是落盘的那份 dict),因此可以在线程里跑,也不依赖 FastAPI。
"""

import csv
import io
import json
import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger("reconifyx.export")

#: 支持的导出格式 → (MIME, 扩展名)
EXPORT_FORMATS = {
    "json": ("application/json; charset=utf-8", "json"),
    "csv": ("text/csv; charset=utf-8", "csv"),
    "md": ("text/markdown; charset=utf-8", "md"),
}

# CSV 列顺序:先身份(host/ip),再存活证据,再风险信号,最后来源
#
# 1.1.9 的深度情报列**只能追加在末尾**:这张表已经有人用
# `cut -d, -f1-5` / pandas `usecols=[0,1,2]` 这类按列位置解析的方式消费了,
# 往中间插一列等于悄悄改掉所有下游脚本的意思。所以 `in_assets` 之后才是
# 资产清单那一组列,而老版本导出的行在新代码下仍然落在同样的位置上。
_CSV_COLUMNS = [
    "host",
    "ip",
    "ports",
    "url",
    "status_code",
    "title",
    "server",
    "content_type",
    "tls_verified",
    "tls_subject",
    "tls_issuer",
    "tls_days_left",
    "tls_error",
    "headers_grade",
    "headers_score",
    "takeover_confidence",
    "takeover_provider",
    "email_risk",
    "in_subdomains",
    "in_assets",
    # ---- 资产清单(1.1.9 追加,位置固定,勿再前移)----
    "status",
    "cname",
    "ips",
    "device_vendor",
    "device_model",
    "device_category",
    "device_confidence",
    "device_note",
    "asn",
    "asn_name",
    "country",
    "cloud",
    "ptr",
    "tech",
    "roles",
    "sources",
    "services",
]

#: 一格里最多列几条服务横幅。全塞进去(某些主机 40+ 端口)在 Excel 里就没法看了,
#: 而 CSV 的价值恰恰是"能一眼扫过"。完整列表在 json 的 inventory.rows[].services。
_BANNER_CELL_MAX = 6

#: Markdown 各段的明细上限。报告给人"扫一眼",完整数据在 json/csv —— 这个分工
#: 从 1.1.0 起就是这份文件的既定口径,新加的三张表沿用同一套数字。
_MD_INVENTORY_ROWS = 60
_MD_DEVICE_ROWS = 30
_MD_IP_INTEL_ROWS = 25


def _md_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ").strip()


def _limit(items: List[Any], n: int) -> List[Any]:
    return items[:n]


def _as_dict(value: Any) -> Dict[str, Any]:
    """把"应该是 dict"的字段收敛成 dict。

    为什么值得有:导出层的输入是**落盘的旧 JSON**,不是当轮 Pydantic 对象。
    1.1.8 及更早的文件里 `inventory` / `whois` 根本不存在(读到的是 None),
    而手改过的、或半次写入残留的文件里它们可能是别的类型。渲染器不能因此抛异常 ——
    导出一份三个月前的报告是常规操作,不是边界情况。
    """
    return value if isinstance(value, dict) else {}


def _str_list(value: Any) -> List[str]:
    """标量 / 列表 → 字符串列表。老 payload 里这些键可能是 None,也可能压根没有。"""
    if not value:
        return []
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if item not in (None, "")]
    return [str(value)]


def _join(value: Any) -> str:
    return ",".join(_str_list(value))


def _ip_intel_map(result: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """把 IP 画像索引成 ``{ip: intel}``。

    唯一的落点是 ``result["inventory"]["ip_intel"]``(1.1.9 起由 Inventory 带着走):
    它按 IP 索引,不挂在任何一台主机上 —— 一台主机解析到多个 IP 时共用同一份画像。
    读不到就是空字典:1.1.8 的结果里没有这个键,此时 asn/country/cloud/ptr 那几列
    留空、Markdown 的「IP 画像」段不出现,而不是渲染失败。
    """
    raw = _as_dict(_as_dict(result.get("inventory")).get("ip_intel"))
    index: Dict[str, Dict[str, Any]] = {}
    for ip, intel in raw.items():
        entry = _as_dict(intel)
        if entry:
            index[str(entry.get("ip") or ip)] = entry
    return index


def _service_line(banner: Any) -> str:
    """一条服务横幅 → ``22/ssh:OpenSSH 8.2``。

    产品和版本都可能为空(只抓到端口、或者横幅里只有服务名):那时只留
    ``端口/服务``,而不是拼出 ``22/ssh:`` 这种没人能读的半截东西。
    """
    entry = _as_dict(banner)
    if not entry:
        return ""
    service = str(entry.get("service") or "?")
    port = entry.get("port")
    label = f"{port}/{service}" if port is not None else service
    detail = " ".join(
        part for part in (str(entry.get("product") or "").strip(), str(entry.get("version") or "").strip()) if part
    )
    return f"{label}:{detail}" if detail else label


def _services_cell(services: Any) -> str:
    """服务横幅列表 → ``22/ssh:OpenSSH 8.2; 3306/mysql:5.7.33``(最多 6 项)。"""
    lines = [line for line in (_service_line(item) for item in (services or [])) if line]
    return "; ".join(lines[:_BANNER_CELL_MAX])


# ==================== JSON ====================


def render_json(payload: Dict[str, Any]) -> str:
    """完整快照。缩进 2 空格:人也能看,机器也能解析。"""
    return json.dumps(payload, ensure_ascii=False, indent=2)


# ==================== CSV ====================


def _blank_row() -> Dict[str, Any]:
    return {col: "" for col in _CSV_COLUMNS}


def render_csv(payload: Dict[str, Any]) -> str:
    """一行一个主机。把散落在各章节的信息按 host/IP 聚到一起。"""
    result: Dict[str, Any] = payload.get("result") or {}
    rows: Dict[str, Dict[str, Any]] = {}

    def row_for(key: str) -> Dict[str, Any]:
        row = rows.get(key)
        if row is None:
            row = rows[key] = _blank_row()
        return row

    # 1) 子域名清单(即使没探活也要有一行,否则"发现了但没探"的资产会凭空消失)
    for host in result.get("subdomains") or []:
        row = row_for(str(host))
        row["host"] = host
        row["in_subdomains"] = "yes"

    # 2) IP 资产。优先挂到它的主机名那一行(表格里"一个主机一行"最好用),
    #    没有主机名的裸 IP 才单独成行 —— 否则有价值的端口/指纹会被孤立在另一行。
    for asset in result.get("assets") or []:
        ip = str(asset.get("ip") or "")
        if not ip:
            continue
        ports = ",".join(str(p) for p in (asset.get("ports") or []))
        hosts = [str(h) for h in (asset.get("hostnames") or []) if h]
        for key in hosts or [ip]:
            row = row_for(key)
            row["in_assets"] = "yes"
            if not row["ip"]:
                row["ip"] = ip
            elif ip not in row["ip"].split(","):
                # 一个主机名挂多个 IP(CDN / 双栈)时全部保留,而不是后写覆盖前写
                row["ip"] = f"{row['ip']},{ip}"
            if ports:
                row["ports"] = ports

    # 3) 存活资产
    for live in result.get("live_assets") or []:
        url = str(live.get("url") or "")
        host = str(live.get("host") or "")
        key = host or url
        if not key:
            continue
        # 同一个 host 可能同时出现在子域名清单里,按 host 合并
        row = row_for(key)
        if not row["host"]:
            row["host"] = host
        row["url"] = url
        row["status_code"] = live.get("status_code", "")
        row["title"] = live.get("title") or ""
        row["server"] = live.get("server") or ""
        row["content_type"] = live.get("content_type") or ""
        tls = live.get("tls") or {}
        if tls:
            row["tls_verified"] = tls.get("verified", "")
            row["tls_subject"] = tls.get("subject") or ""
            row["tls_issuer"] = tls.get("issuer") or ""
            if tls.get("days_left") is not None:
                row["tls_days_left"] = tls.get("days_left")
            row["tls_error"] = tls.get("verification_error") or tls.get("error") or ""
        security = live.get("security") or {}
        if security:
            row["headers_grade"] = security.get("grade", "")
            row["headers_score"] = security.get("score", "")

    # 4) 接管
    takeover = result.get("takeover") or {}
    for finding in takeover.get("findings") or []:
        host = str(finding.get("domain") or "")
        if not host:
            continue
        row = row_for(host)
        row["host"] = row["host"] or host
        row["takeover_confidence"] = finding.get("confidence", "")
        row["takeover_provider"] = finding.get("matched_provider") or ""

    # 5) 邮件审计(子域降噪结论)
    email = result.get("email_audit") or {}
    for sub in email.get("subdomains") or []:
        host = str(sub.get("domain") or "")
        if not host:
            continue
        row = row_for(host)
        row["host"] = row["host"] or host
        row["email_risk"] = sub.get("risk_level", "")
    primary = email.get("primary") or {}
    if primary.get("domain"):
        row = row_for(str(primary["domain"]))
        row["host"] = row["host"] or primary["domain"]
        row["email_risk"] = primary.get("risk_level", "")

    # 6) 资产清单(1.1.9)。它排在最后,因为前五段是**原始证据**,而这一段是
    #    inventory.py 把名字 / IP / 端口 / HTTP / 型号 join 之后的合并视图:
    #    同一个 host 落到已有行上(下游按 host 读,没理由多出重复行)。
    #    段序也不能提前 —— "这一行来自哪张表"是靠 in_subdomains / in_assets
    #    这些标记列回答的,而它们由上面的段落填写。
    inventory = _as_dict(result.get("inventory"))
    intel_by_ip = _ip_intel_map(result)
    for asset in inventory.get("rows") or []:
        entry = _as_dict(asset)
        host = str(entry.get("host") or "")
        if not host:
            continue
        row = row_for(host)
        row["host"] = row["host"] or host
        row["status"] = entry.get("status") or ""
        row["cname"] = _join(entry.get("cname"))
        ips = _str_list(entry.get("ips"))
        row["ips"] = ",".join(ips)
        device = _as_dict(entry.get("device"))
        if device:
            row["device_vendor"] = device.get("vendor") or ""
            row["device_model"] = device.get("model") or ""
            row["device_category"] = device.get("category") or ""
            row["device_confidence"] = device.get("confidence") or ""
        else:
            # 没识别出型号时,"为什么"写在**独立的一列**(device_note)里,不写进形状列。
            #
            # 这版一开始把 `未识别:<原因>` 塞进 device_model,于是任何
            # `COUNTIF(device_model<>"")` 的下游统计都会把"没型号"的算成"有型号"。
            # 一列同时承载"型号"和"原因",机器就没法只按型号聚合了。
            # 但空白也不能留:空白会被读成"漏采",所以原因必须出现在某处。
            row["device_note"] = str(entry.get("device_note") or "")
        # IP 画像只取第一个 IP:一列里塞多个 IP 的 ASN 会变成一坨 JSON,
        # 而 Excel 里看的人只想知道"这台机器大致在谁家、在哪个国家"。
        intel = intel_by_ip.get(ips[0]) if ips else None
        if intel:
            row["asn"] = intel.get("asn") or ""
            row["asn_name"] = intel.get("asn_name") or ""
            row["country"] = intel.get("country") or ""
            row["cloud"] = intel.get("cloud") or ""
            row["ptr"] = _join(intel.get("ptr"))
        row["tech"] = _join(entry.get("tech"))
        row["roles"] = _join(entry.get("roles"))
        row["sources"] = _join(entry.get("sources"))
        row["services"] = _services_cell(entry.get("services"))

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=_CSV_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    for key in sorted(rows):
        writer.writerow(rows[key])
    # BOM:Excel 在 Windows 上按系统代码页打开无 BOM 的 UTF-8 会乱码
    return "\ufeff" + buf.getvalue()


# ==================== Markdown ====================


def _ip_sort_key(ip: str) -> tuple:
    """按数值排 IPv4(纯字符串排序会把 10.0.0.1 排到 9.0.0.1 前面)。

    IPv6 不解析:它在报告里是少数,而且这里只需要一个稳定顺序 ——
    为它引入 ipaddress 的失败分支不值得。
    """
    parts = ip.split(".")
    if len(parts) == 4:
        try:
            return (0, tuple(int(part) for part in parts), "")
        except ValueError:
            pass
    return (1, (), ip)


def _devices_without_model_reasons(rows: List[Dict[str, Any]]) -> Dict[str, int]:
    """没有型号的主机**为什么**没有 —— 按 device_note 聚合计数。

    只列一行"未识别"而不给原因,读者会去查一遍才发现"它们全在 CDN 后面"
    (那本来就是这个工具该告诉我它的)。按出现次数排序,只展示前几条。
    """
    reasons: Dict[str, int] = {}
    for row in rows:
        device = _as_dict(row.get("device"))
        if device.get("vendor") or device.get("model"):
            continue
        note = str(row.get("device_note") or "").strip() or "未给出未识别原因"
        reasons[note] = reasons.get(note, 0) + 1
    return reasons


def _reason_line(reasons: Dict[str, int], limit: int = 3) -> str:
    ordered = sorted(reasons.items(), key=lambda item: (-item[1], item[0]))
    shown = "、".join(f"{note} ×{count}" for note, count in ordered[:limit])
    if len(ordered) > limit:
        shown += " 等"
    return f"未识别型号 {sum(reasons.values())} 台:{shown}"


def render_markdown(payload: Dict[str, Any]) -> str:
    """人读报告。刻意限制明细条数:报告是给人"扫一眼"的,完整数据在 json/csv 里。"""
    result: Dict[str, Any] = payload.get("result") or {}
    info = payload.get("info") or {}
    domain = payload.get("domain") or info.get("domain") or "unknown"
    plan = payload.get("plan") or info.get("plan") or "?"
    inventory = _as_dict(result.get("inventory"))
    lines: List[str] = []

    lines.append(f"# ReconifyX 扫描报告 — `{domain}`")
    lines.append("")
    lines.append(f"- **计划**: {plan}")
    # 探测方式(1.1.7):报告第一屏就要能回答"这一轮到底碰没碰目标"。
    # 缺了它,一份"存活主机 0"的 md 可以被读成"目标没有活服务器",
    # 而真相是"这一轮只勾了被动,一个 HTTP 包都没发"。
    modes = payload.get("modes") or {}
    if modes:
        if modes.get("passive") and modes.get("active"):
            mode_text = "被动 + 主动"
        elif modes.get("passive"):
            mode_text = "仅被动(未向目标发 HTTP/TCP)"
        else:
            mode_text = "仅主动(未做被动发现)"
        line = f"- **探测方式**: {mode_text}"
        requested = payload.get("plan_requested")
        if requested:
            line += f"(计划由 {requested} 升为 {plan})"
        lines.append(line)
    # 扫描深度(1.1.10):与「探测方式」同一类自述信息,而且更隐蔽 —— 深度档与
    # 普通档可能给出**完全一样的子域清单**,差别只在清单里 unchecked 的数量。
    # 不写这一行,两份报告在归档目录里就无法区分,也解释不了
    # "为什么这次活了 40 台、上次只有 12 台"。
    depth = str(payload.get("depth") or "normal")
    if depth != "normal":
        depth_text = "深度(预算放大)" if depth == "deep" else depth
        line = f"- **扫描深度**: {depth_text}"
        note = str(payload.get("depth_note") or "")
        if note:
            line += f"\n  - {note}"
        lines.append(line)
    lines.append(f"- **任务**: `{payload.get('job_id', '-')}`")
    lines.append(f"- **创建时间**: {payload.get('created_at', '-')}")
    lines.append(f"- **完成时间**: {payload.get('finished_at', '-')}")
    if payload.get("from_cache"):
        lines.append("- **数据来源**: 缓存命中(非本次新算)")
    if payload.get("degraded"):
        lines.append("- **⚠️ 数据完整性**: 骨干数据源降级,结果可能不完整")
    # ---- 主动扫描的授权与覆盖度(1.1.4)----
    #
    # 这两行以前只存在于 JSON 和 WebUI 里,报告(md)漏了。后果非常具体:一份
    # "授权闸拦掉了探活"的报告,"存活主机"一栏是 0,读报告的人得出的结论是
    # "这个域没有活的服务器" —— 而真相是"按策略一个包都没发"。同一件事在
    # 不同输出面上说了不同的话,是这份文档里反复出现的同一类错误。
    #
    # 授权结论有两个可能的落点(1.1.4 起):扫描结果根上的 `active_scope`
    # (Pro/Ultra 一定有,与适配层是否启用无关),以及适配层账本里的同名字段
    # (1.1.3 及更早的结果只有这一处)。先读根,再退回账本 —— 老结果照样能出报告。
    enrichment = result.get("enrichment") or {}
    scope = (
        result.get("active_scope")
        or (enrichment.get("active_scope") if isinstance(enrichment, dict) else None)
        or {}
    )
    if scope:
        line = f"- **主动扫描授权**: 模式 `{scope.get('mode') or '?'}`"
        authorized = scope.get("authorized")
        if authorized is not None:
            line += " · 本域" + ("已授权" if authorized else "**未授权**")
        if scope.get("target"):
            line += f"(判定目标 `{scope['target']}`)"
        lines.append(line)
        # 未授权时 note 里是"为什么没放行"(不在清单里 / 条目过期 / 策略 off)。
        # 只给一个"未授权"而不给依据,读者除了猜没有别的办法。
        if authorized is False and scope.get("note"):
            lines.append(f"- **未授权原因**: {_md_cell(scope['note'])}")
    probe_note = result.get("probe_note")
    if probe_note:
        # 探活覆盖度:全量探测 / 被 cap 截断 / 根本没探,三种都在这句里
        lines.append(f"- **主动探活**: {_md_cell(probe_note)}")
    lines.append("")

    # ---- 概览 ----
    lines.append("## 概览")
    lines.append("")
    lines.append("| 指标 | 数值 |")
    lines.append("|---|---|")
    lines.append(f"| 子域名 | {result.get('total_found', 0)} |")
    lines.append(f"| IP 资产 | {result.get('total_assets', 0)} |")
    if "total_live" in result:
        lines.append(f"| 存活主机 | {result.get('total_live', 0)} |")
    # 1.1.9 的两行只在**这一轮真的算了清单**时出现:1.1.8 的老结果没有 inventory,
    # 凭空多出两行 "资产清单 0 / 识别到型号 0" 会被读成"扫了但没有资产",
    # 而真相是"这个版本还没有清单这一层"。老报告的字节级回归靠这个判断保住。
    if inventory:
        rows_total = len(inventory.get("rows") or [])
        # `or 0`:手改过 / 半次写入的 json 里这些计数可能是 null,而 "None 台"
        # 会让整张概览表失去可信度。
        cell = f"{inventory.get('total') or 0} 台"
        if inventory.get("truncated"):
            # 截断时两个数字都要给:只有 total 会让人以为明细也是全的,
            # 只有行数会让人以为总共就这么多主机。
            cell += f"(已截断,共 {rows_total} 行明细)"
        lines.append(f"| 资产清单 | {cell} |")
        lines.append(f"| 识别到型号 | {inventory.get('devices_identified') or 0} |")
        # 通配(2.0):只在真出现时占一行。恒写"通配剔除 0"会让 1.1.10 的报告
        # 字节级回归失败,也会让读者以为"这一版开始有通配这个概念,只是这次没有"。
        if inventory.get("wildcard"):
            wildcard_cell = f"{inventory.get('wildcard')} 台"
            if inventory.get("wildcard_kept"):
                wildcard_cell += f"(另有 {inventory.get('wildcard_kept')} 台有证书证据,按真名保留)"
            lines.append(f"| 通配剔除 | {wildcard_cell} |")
    takeover = result.get("takeover") or {}
    if takeover:
        lines.append(f"| 可接管子域(高危) | {takeover.get('vulnerable_count', 0)} |")
    email = result.get("email_audit") or {}
    if email:
        lines.append(f"| 可伪造邮件子域 | {email.get('spoofable_subdomains', 0)} |")
    risk = result.get("risk") or {}
    if risk:
        lines.append(f"| 风险分 | {risk.get('risk_score', 0)}/100 ({risk.get('grade', '-')}) |")
    lines.append("")

    # ---- 风险清单 ----
    items = risk.get("items") or []
    if items:
        lines.append("## 风险清单")
        lines.append("")
        lines.append("| 严重度 | 代码 | 命中数 | 示例主体 |")
        lines.append("|---|---|---|---|")
        for item in _limit(items, 20):
            lines.append(
                f"| {_md_cell(item.get('severity'))} | `{_md_cell(item.get('code'))}` "
                f"| {item.get('count', 0)} | {_md_cell(item.get('subject')) or '-'} |"
            )
        lines.append("")

    # ---- 域名注册(WHOIS / RDAP,1.1.9)----
    #
    # 放在 DNS 之前:它回答的是"这个域是谁的、还能用多久",而到期日是这个工具里
    # 唯一一个**每天都在倒计时**的指标 —— 域名过期比任何服务器漏洞都更致命。
    # source == "none"(RDAP 与 WHOIS 都没给出可用字段)**不跳过**:查询失败本身
    # 就是要给读者看的信息,静默省略会让人以为"没有注册信息这回事"。
    whois = _as_dict(result.get("whois"))
    if whois:
        lines.append("## 域名注册(WHOIS)")
        lines.append("")
        lines.append("| 项目 | 值 |")
        lines.append("|---|---|")
        # 这六项**空值也照写**(用 "-"):它们有"查了但没有"和"压根没查"两种语义,
        # 而 schema 用 source 区分这两者 —— 少写一行就少一条证据。
        for label, key in (
            ("注册商", "registrar"),
            ("注册人", "registrant"),
            ("创建", "created"),
            ("到期", "expires"),
        ):
            lines.append(f"| {label} | {_md_cell(whois.get(key)) or '-'} |")
        days = whois.get("expires_in_days")
        if days is None:
            lines.append("| 距到期天数 | - |")
        elif days < 0:
            # 负数保留原义(不要 clamp 成 0):"已过期 3 天"和"今天到期"是两件事
            lines.append(f"| 距到期天数 | **已过期**(过期 {-days} 天) |")
        else:
            lines.append(f"| 距到期天数 | {days} 天 |")
        statuses = _str_list(whois.get("statuses"))
        if statuses:
            lines.append(f"| 状态 | {_md_cell(', '.join(statuses))} |")
        nameservers = _str_list(whois.get("nameservers"))
        if nameservers:
            lines.append(f"| NS | {_md_cell(', '.join(nameservers))} |")
        source = str(whois.get("source") or "")
        lines.append(f"| 数据来源 | {_md_cell(source) or '-'} |")
        if whois.get("abuse_email"):
            lines.append(f"| 滥用举报 | {_md_cell(whois['abuse_email'])} |")
        if whois.get("note"):
            lines.append(f"| 备注 | {_md_cell(whois['note'])} |")
        if source == "none":
            reason = whois.get("error") or "RDAP 与 WHOIS 都没有返回可用字段"
            lines.append(f"| 查询失败 | {_md_cell(reason)} |")
        lines.append("")

    # ---- DNS ----
    dns = result.get("dns") or {}
    if dns:
        lines.append("## DNS 记录")
        lines.append("")
        lines.append("| 类型 | 值 |")
        lines.append("|---|---|")
        for rtype, key in (
            ("A", "a"),
            ("AAAA", "aaaa"),
            ("NS", "ns"),
            ("MX", "mx"),
            ("CAA", "caa"),
        ):
            for value in dns.get(key) or []:
                lines.append(f"| {rtype} | `{_md_cell(value)}` |")
        if dns.get("soa"):
            lines.append(f"| SOA | `{_md_cell(dns['soa'])}` |")
        for value in _limit(list(dns.get("txt") or []), 10):
            lines.append(f"| TXT | `{_md_cell(value)}` |"
                         )
        lines.append("")

    # ---- DNS 深度(1.1.9,同一次查询里顺带问的)----
    #
    # 这一段的每一项都是"零成本但能直接画出对方 IT 栈"的推断:自建 SIP 说明有台
    # 没人看管的 PBX,NS 指向 Cloudflare 说明改记录得去别人家后台,TXT 里的
    # Zoom/Docusign 令牌说明这家组织确实在用那些 SaaS。空值一律不写行 ——
    # 与上面 WHOIS 段相反:这里缺一项只说明"没配置/没查到",没有"查了没有"的语义。
    deep_rows: List[tuple[str, str]] = []
    srv = _str_list(dns.get("srv"))
    if srv:
        for value in _limit(srv, 6):
            deep_rows.append(("SRV", _md_cell(value)))
    dnssec = str(dns.get("dnssec") or "")
    if dnssec:
        cell = dnssec
        if dnssec == "unknown":
            # 单独解释:unknown 是"没查到",不是"没启用"。少这一句,一次解析器
            # 抽风就会被读成"这个域没做 DNSSEC"。
            cell = "unknown(没查到,不等于未启用)"
        deep_rows.append(("DNSSEC", cell))
    if dns.get("mail_provider"):
        deep_rows.append(("邮件服务商", _md_cell(dns["mail_provider"])))
    if dns.get("ns_provider"):
        deep_rows.append(("DNS 托管商", _md_cell(dns["ns_provider"])))
    saas = _str_list(dns.get("saas"))
    if saas:
        deep_rows.append(("SaaS 令牌", _md_cell("、".join(_limit(saas, 12)))))
    dns_ptr = _str_list(dns.get("ptr"))
    if dns_ptr:
        deep_rows.append(("反解(PTR)", _md_cell("、".join(_limit(dns_ptr, 6)))))
    if deep_rows:
        lines.append("## DNS 深度")
        lines.append("")
        lines.append("| 项目 | 值 |")
        lines.append("|---|---|")
        for label, cell in deep_rows:
            lines.append(f"| {label} | {cell} |")
        lines.append("")

    # ---- 接管 ----
    findings = takeover.get("findings") or []
    if findings:
        lines.append("## 子域名接管")
        lines.append("")
        lines.append(f"检测 {takeover.get('total_checked', 0)} 个子域,"
                     f"有信号 {len(findings)} 个。")
        lines.append("")
        lines.append("| 子域 | 置信度 | 托管商 | 可接管 | 状态码 |")
        lines.append("|---|---|---|---|---|")
        for f in _limit(findings, 30):
            lines.append(
                f"| `{_md_cell(f.get('domain'))}` | {_md_cell(f.get('confidence'))} "
                f"| {_md_cell(f.get('matched_provider')) or '-'} "
                f"| {'✅ 是' if f.get('is_vulnerable') else '待复核'} "
                f"| {f.get('status_code', '-') if f.get('status_code') is not None else '-'} |"
            )
        lines.append("")

    # ---- 存活资产 ----
    live = result.get("live_assets") or []
    if live:
        lines.append("## 存活资产")
        lines.append("")
        lines.append("| URL | 状态 | 标题 | Server | 证书 | 安全头 |")
        lines.append("|---|---|---|---|---|---|")
        for asset in _limit(live, 50):
            tls = asset.get("tls") or {}
            if tls.get("expired"):
                tls_txt = "已过期"
            elif tls.get("verified"):
                tls_txt = f"有效({tls.get('days_left', '?')}d)"
            elif tls.get("verification_error"):
                tls_txt = "验证失败"
            else:
                tls_txt = "-"
            security = asset.get("security") or {}
            lines.append(
                f"| `{_md_cell(asset.get('url'))}` | {asset.get('status_code', '-')} "
                f"| {_md_cell(asset.get('title')) or '-'} "
                f"| {_md_cell(asset.get('server')) or '-'} "
                f"| {tls_txt} | {security.get('grade', '-')} |"
            )
        if len(live) > 50:
            lines.append("")
            lines.append(f"*(其余 {len(live) - 50} 条见 CSV / JSON 导出)*")
        lines.append("")

    # ---- 资产清单(1.1.9 的主产出)----
    #
    # 这一段是整份报告里唯一"一行就是一台机器"的表:前面几段各回答一个问题
    # (名字 / IP / 存活),而这里把答案并到一起。它排在三张原始表之后 ——
    # 先看证据,再看结论。
    inv_rows = [_as_dict(row) for row in (inventory.get("rows") or []) if isinstance(row, dict)]
    if inventory:
        lines.append("## 资产清单")
        lines.append("")
        if inv_rows:
            lines.append("| 主机 | IP | 端口 | 型号 | 类别 | 标题/Server | 角色 |")
            lines.append("|---|---|---|---|---|---|---|")
            for row in _limit(inv_rows, _MD_INVENTORY_ROWS):
                device = _as_dict(row.get("device"))
                model = " ".join(
                    part
                    for part in (str(device.get("vendor") or ""), str(device.get("model") or ""))
                    if part
                )
                http = _as_dict(row.get("http"))
                title = str(http.get("title") or http.get("server") or "")
                # 通配行在表里和真主机长得一样(同样有 IP),必须当场标出来 ——
                # 它代表的不是一台机器,而是一条"*.example.com"记录。
                host_cell = str(row.get("host") or "")
                if str(row.get("status") or "") == "wildcard":
                    host_cell += " (通配)"
                lines.append(
                    f"| `{_md_cell(host_cell)}` "
                    f"| {_md_cell(', '.join(_str_list(row.get('ips')))) or '-'} "
                    f"| {_md_cell(', '.join(str(p) for p in (row.get('ports') or []))) or '-'} "
                    f"| {_md_cell(model) or '-'} "
                    f"| {_md_cell(device.get('category')) or '-'} "
                    f"| {_md_cell(title) or '-'} "
                    f"| {_md_cell(', '.join(_str_list(row.get('roles')))) or '-'} |"
                )
        else:
            lines.append("*本轮没有可展示的主机(清单为空)。*")
        # 清单自己也可能被 INVENTORY_MAX_ROWS 截断,和"报告只列前 60 行"是两件事,
        # 必须分别说清楚:一个说"这里只展示一部分",另一个说"数据本身只有一部分"。
        parts: List[str] = []
        if inventory.get("truncated"):
            parts.append(f"清单本身已截断(全量 {inventory.get('total') or 0} 台)")
        if len(inv_rows) > _MD_INVENTORY_ROWS:
            parts.append(f"仅显示前 {_MD_INVENTORY_ROWS} 行 / 共 {len(inv_rows)} 行")
        if parts:
            lines.append("")
            lines.append("> " + ",".join(parts + ["完整数据见 json/csv"]))
        if inventory.get("note"):
            # inventory.note 是英文的覆盖度说明(截断 / 解析预算),和 probe_note 同调性:
            # 它是"这份清单有多可信"的唯一一句话,不能只留在 json 里。
            lines.append("")
            lines.append(f"> {_md_cell(inventory['note'])}")
        lines.append("")

    # ---- 泛解析(2.0)----
    #
    # 这一段回答的是"那 N 个名字凭什么被剔除"。只给一个计数,读者没法判断该不该
    # 去翻那些名字;给出通配基域、命中率、样本 IP 与 TTL,读者可以自己复核这个判断
    # —— 一个会改变资产数量的结论,必须留下复核所需的全部依据。
    zones = [
        _as_dict(zone)
        for zone in (inventory.get("wildcard_zones") or [])
        if isinstance(zone, dict)
    ]
    if inventory and zones:
        lines.append("## 泛解析(Wildcard DNS)")
        lines.append("")
        lines.append("| 通配基域 | 所在 zone | 命中率 | 样本 IP | TTL | 命中主机 | 其中按真名保留 |")
        lines.append("|---|---|---|---|---|---|---|")
        for zone in zones:
            rate = zone.get("hit_rate")
            try:
                rate_cell = f"{round(float(rate) * 100)}%"
            except (TypeError, ValueError):
                rate_cell = "-"
            samples = zone.get("samples")
            if samples:
                rate_cell += f"({samples} 个随机标签)"
            ips = _str_list(zone.get("ips"))
            lines.append(
                f"| `{_md_cell(zone.get('label') or ('*.' + str(zone.get('parent') or '')))}` "
                f"| {_md_cell(zone.get('zone')) or '-'} "
                f"| {_md_cell(rate_cell)} "
                f"| {_md_cell(', '.join(ips[:4])) or '-'} "
                f"| {zone.get('ttl') or '-'} "
                f"| {zone.get('hosts') or 0} "
                f"| {zone.get('kept') or 0} |"
            )
        lines.append("")
        lines.append(
            "> 命中率 = 随机标签里能解析成功的比例(≥80% 才判定为通配)。这些名字**仍然留在清单里**"
            "(标 `(通配)`、排在最后),但不算作资产、不进探活队列;"
            "证书透明度日志里出现过的名字按真名保留(计入「解析到 IP」)。"
        )
        lines.append("")

    # ---- 主机型号 / 设备 ----
    #
    # 这一段刻意**永远出现**(只要有 inventory):一份"型号全空"的清单不给解释,
    # 读者会以为功能坏了;而真相通常是"这些主机都在 CDN 后面"或"没有开放端口证据"。
    # 理由来自 device_note,由 inventory.py 在组装时写好。
    if inventory:
        lines.append("## 主机型号 / 设备")
        lines.append("")
        identified = [
            row
            for row in inv_rows
            if _as_dict(row.get("device")).get("vendor") or _as_dict(row.get("device")).get("model")
        ]
        if identified:
            lines.append("| 主机 | 厂商 | 型号 | 类别 | 置信度 |")
            lines.append("|---|---|---|---|---|")
            for row in _limit(identified, _MD_DEVICE_ROWS):
                device = _as_dict(row.get("device"))
                lines.append(
                    f"| `{_md_cell(row.get('host'))}` "
                    f"| {_md_cell(device.get('vendor')) or '-'} "
                    f"| {_md_cell(device.get('model')) or '-'} "
                    f"| {_md_cell(device.get('category')) or '-'} "
                    f"| {_md_cell(device.get('confidence')) or '-'} |"
                )
            if len(identified) > _MD_DEVICE_ROWS:
                lines.append("")
                lines.append(
                    f"> 仅显示前 {_MD_DEVICE_ROWS} 行 / 共 {len(identified)} 行,完整数据见 json/csv"
                )
        else:
            lines.append("*本轮没有任何主机给出厂商/型号证据。*")
        reasons = _devices_without_model_reasons(inv_rows)
        if reasons:
            lines.append("")
            lines.append(_reason_line(reasons))
        lines.append("")
        lines.append("> 型号由 SNMP/CPE/横幅/响应头推断,置信度 low 的行仅供参考。")
        lines.append("")

    # ---- IP 画像 ----
    #
    # 数据来自 Team Cymru(ASN/国家)与 Shodan InternetDB(端口)。后者是**别人**
    # 扫到的结果,措辞必须写清楚:它不是本次扫描的结论,只是"这个 IP 上曾有这些端口"。
    intel_by_ip = _ip_intel_map(result)
    if intel_by_ip:
        lines.append("## IP 画像")
        lines.append("")
        lines.append("| IP | ASN | 国家 | 云/CDN | PTR | 第三方端口 |")
        lines.append("|---|---|---|---|---|---|")
        ordered_ips = sorted(intel_by_ip, key=_ip_sort_key)
        for ip in _limit(ordered_ips, _MD_IP_INTEL_ROWS):
            intel = intel_by_ip[ip]
            ports = ",".join(str(port) for port in (intel.get("internetdb_ports") or []))
            lines.append(
                f"| `{_md_cell(ip)}` | {_md_cell(intel.get('asn')) or '-'} "
                f"| {_md_cell(intel.get('country')) or '-'} "
                f"| {_md_cell(intel.get('cloud')) or '-'} "
                f"| {_md_cell(', '.join(_str_list(intel.get('ptr')))) or '-'} "
                f"| {_md_cell(ports) or '-'} |"
            )
        lines.append("")
        notes = ["第三方端口来自 Shodan InternetDB,非本次扫描结果"]
        if len(ordered_ips) > _MD_IP_INTEL_ROWS:
            notes.append(f"仅显示前 {_MD_IP_INTEL_ROWS} 个 IP / 共 {len(ordered_ips)} 个")
        lines.append("> " + ",".join(notes))
        lines.append("")

    # ---- 邮件 ----
    if email:
        lines.append("## 邮件伪造风险")
        lines.append("")
        p = email.get("primary") or {}
        lines.append(
            f"- 主域 `{p.get('domain', domain)}`: **{p.get('risk_level', '-')}** "
            f"(可伪造: {'是' if p.get('is_spoofable') else '否'})"
        )
        lines.append(f"- DMARC 子域策略: {email.get('subdomain_policy') or '无'}")
        lines.append(
            f"- 子域审计: {email.get('total_subdomains_audited', 0)} 个,"
            f"其中可伪造 {email.get('spoofable_subdomains', 0)} 个"
        )
        lines.append("")
        risky = [
            s
            for s in (email.get("subdomains") or [])
            if s.get("risk_level") in ("Critical", "Warning")
        ]
        if risky:
            lines.append("| 子域 | 等级 | 自有 SPF | 自有 MX |")
            lines.append("|---|---|---|---|")
            for sub in _limit(risky, 30):
                lines.append(
                    f"| `{_md_cell(sub.get('domain'))}` | {_md_cell(sub.get('risk_level'))} "
                    f"| {'是' if sub.get('has_own_spf') else '否'} "
                    f"| {'是' if sub.get('has_own_mx') else '否'} |"
                )
            lines.append("")

    # ---- 品牌 / 身份面(Sherlock,1.1.8)----
    #
    # 放在"数据源健康"之前、"邮件伪造风险"之后:它和邮件审计同属"社会面",
    # 又不属于任何一类资产表。标题刻意写"线索"而不是"发现" —— 报告里唯一
    # 没被证实的东西必须一眼看得出来。
    identity = enrichment.get("identity") if isinstance(enrichment, dict) else None
    if identity and (identity.get("usernames") or []):
        lines.append("## 品牌 / 身份面(线索)")
        lines.append("")
        checked = identity.get("sites_checked") or 0
        lines.append(
            "- **检查的用户名**: "
            + ", ".join(f"`{_md_cell(name)}`" for name in identity["usernames"])
        )
        lines.append(f"- **平台数**: {checked if checked else '全部(未限制)'}")
        accounts = identity.get("accounts") or []
        lines.append(f"- **命中**: {len(accounts)} 个已存在的账号")
        lines.append("")
        if identity.get("note"):
            lines.append(f"> {_md_cell(identity['note'])}")
            lines.append("")
        if accounts:
            lines.append("| 用户名 | 平台 | 主页 |")
            lines.append("|---|---|---|")
            for account in _limit(accounts, 60):
                url = account.get("url") or ""
                cell = f"[{_md_cell(url)}]({url})" if url else "-"
                lines.append(
                    f"| `{_md_cell(account.get('username'))}` "
                    f"| {_md_cell(account.get('platform'))} | {cell} |"
                )
            lines.append("")

    # ---- 数据源 ----
    sources = payload.get("sources") or []
    if sources:
        lines.append("## 数据源健康")
        lines.append("")
        lines.append("| 源 | 状态 | 条数 | 备注 |")
        lines.append("|---|---|---|---|")
        for src in sources:
            # 三态,不是两态:ok / skipped / 失败。
            # "跳过"(未配 key、或正处 429 冷却)以前会被写成"失败",而冷却本身
            # 存在的理由就是消除这种假故障 —— 展示层把它写回"失败",等于白做。
            if src.get("ok"):
                status = "ok"
            elif src.get("skipped"):
                status = "跳过"
            else:
                status = "失败"
            lines.append(
                f"| {_md_cell(src.get('name'))} | {status} "
                f"| {src.get('count', 0)} | {_md_cell(src.get('detail')) or '-'} |"
            )
        lines.append("")

    lines.append("---")
    lines.append("")
    lines.append(
        "由 [ReconifyX](https://github.com/Cat-liko/ReconifyX-V2) 生成。"
        "请仅对已授权的目标使用本工具。"
    )
    lines.append("")
    return "\n".join(lines)


# ==================== 分发 ====================


def render(fmt: str, payload: Dict[str, Any]) -> tuple[str, str, str]:
    """按格式渲染,返回 (内容, MIME, 扩展名)。未知格式由调用方提前拦掉。"""
    if fmt == "csv":
        return render_csv(payload), *EXPORT_FORMATS["csv"]
    if fmt == "md":
        return render_markdown(payload), *EXPORT_FORMATS["md"]
    return render_json(payload), *EXPORT_FORMATS["json"]


def suggested_filename(payload: Dict[str, Any], fmt: str) -> str:
    """``example.com_Ultra_20260101_120000.json`` 这种稳定、可排序的名字。"""
    domain = str(payload.get("domain") or "result")
    plan = str(payload.get("plan") or "")
    # 探测方式进文件名(1.1.7):同一个域名同一天各导出一次"仅被动"和"全量",
    # 名字只差时间戳的话,两次导出的文件放进同一个归档目录就分不清哪份是哪份了。
    modes = payload.get("modes") or {}
    if modes and not (modes.get("passive") and modes.get("active")):
        plan += "-passive" if modes.get("passive") else "-active"
    # 深度同样进文件名(1.1.10):同一天各导出一份普通档和深度档,
    # 名字只差时间戳会让归档目录里分不清哪份是哪份。
    if str(payload.get("depth") or "normal") == "deep":
        plan += "-deep"
    stamp: Optional[str] = None
    finished = payload.get("finished_at") or payload.get("created_at")
    if isinstance(finished, str) and len(finished) >= 19:
        stamp = (
            finished[:19]
            .replace("-", "")
            .replace(":", "")
            .replace("T", "_")
        )
    if not stamp:
        stamp = "result"
    ext = EXPORT_FORMATS.get(fmt, EXPORT_FORMATS["json"])[1]
    safe = "".join(c if (c.isalnum() or c in ".-_") else "_" for c in domain)
    # 去掉首尾的 "." 与 "_":既避免生成隐藏文件(. 开头),也避免 ".." 这种名字
    safe = "_".join(part for part in safe.strip("._").split("_") if part)[:80] or "result"
    return f"{safe}_{plan or 'scan'}_{stamp}.{ext}"


#: 本工具自己写出的结果文件名长什么样。
#:
#: 两种形态都要覆盖(它们是历史原因造成的两种命名,谁都没错,只是没统一):
#:   API:  ``example.com_Basic_20260101_120000_ab12cd34.json``(末尾 8 位 job_id)
#:   CLI:  ``example.com_Basic_20260101_120000.json``
#:
#: 清理只认这个模式 —— 在 `res/` 里放东西的人可能放任何东西,
#: 而"我删了用户一个文件"是那种无法挽回的错。
_RESULT_NAME_RE = re.compile(r"_\d{8}_\d{6}(_[0-9a-f]{8})?\.json$")

#: 原子写残留的临时文件后缀(``_write_text_atomic`` 先写 ``*.json.tmp`` 再 replace)。
_ATOMIC_TMP_SUFFIX = ".tmp"


def _is_result_artifact(name: str) -> bool:
    """这个文件名是不是"本工具写出来的产物"(正式文件或它的原子写临时件)。

    为什么要把 ``.json.tmp`` 也算进来(1.1.4):临时文件是"写完之后、rename 之前
    进程被杀"或"rename 失败(Windows 上目标文件被查看器占着)"留下的。它长得和
    正式文件一样只多一个后缀,而上一版的候选集只匹配 ``\\.json$``,于是这些残留
    **既不会被保留期清掉、也不计入保有量**,res/ 会一直堆积,用户也无从判断哪些
    是垃圾。它们本来就是本工具造的,由本工具收拾。
    """
    if _RESULT_NAME_RE.search(name):
        return True
    if name.endswith(_ATOMIC_TMP_SUFFIX):
        return _RESULT_NAME_RE.search(name[: -len(_ATOMIC_TMP_SUFFIX)]) is not None
    return False


def prune_results(out_dir: Any, keep: int) -> List[Path]:
    """结果目录只保留最近 ``keep`` 个文件,返回被删掉的路径。

    ``keep <= 0`` 表示不清理。只动本工具自己写出来的产物(见
    :func:`_is_result_artifact`):子目录、用户自己放进来的文件一律不碰。
    任何一步失败都只是少删一个,绝不抛异常 —— 清理是卫生工作,不是扫描的一部分。
    """
    if not keep or keep <= 0:
        return []
    try:
        directory = Path(out_dir)
        candidates = [
            path
            for path in directory.iterdir()
            if path.is_file() and _is_result_artifact(path.name)
        ]
    except OSError:
        return []
    if len(candidates) <= keep:
        return []

    def _mtime(path: Path) -> float:
        try:
            return path.stat().st_mtime
        except OSError:
            return 0.0

    candidates.sort(key=_mtime, reverse=True)  # 新的在前
    removed: List[Path] = []
    for path in candidates[keep:]:
        try:
            path.unlink()
            removed.append(path)
        except OSError:
            logger.debug("could not prune %s", path)
    if removed:
        logger.info("pruned %d old result file(s) from %s", len(removed), out_dir)
    return removed

