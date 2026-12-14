"""命令行入口 —— 让 ReconifyX 既是 WebUI,也是一个能进管道的普通工具。

为什么值得有 CLI
----------------
WebUI 适合"看一眼";但真正要接进 CI / 定时任务 / 运维脚本时,需要的是:

    reconifyx scan example.com -p ultra --json out.json --md report.md

一个能返回退出码、能把结果写到指定文件、能静默运行的命令。此时起一个 HTTP 服务再让
脚本去轮询,纯属多此一举。

两种执行方式
------------
``scan`` / ``dns`` 默认**在进程内**直接跑管线(不起服务),复用与 API 完全相同的
函数,因此缓存、single-flight、降级语义都一致。
``serve`` 起 HTTP 服务,对应 WebUI。
"""

import argparse
import asyncio
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence
from uuid import uuid4

from app.core.console import ensure_safe_streams

#: 退出码:脚本据此判断结果,不要用 1 表示"扫到了风险" —— 那和"出错了"混在一起。
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
#: 扫到了**变化**(仅 --fail-on-new 时)。单独一个码,是为了让计划任务能区分
#: "跑完了,什么都没变"(0) 与 "跑完了,多了东西,去看一眼"(3)。
#: 用 1 表示变化是最省事的写法,也是最坏的一种:调度器会把它标成"任务失败",
#: 于是真正的失败和正常的变化看起来一模一样,几天之后就没人看了。
EXIT_CHANGED = 3

_PLAN_CHOICES = ("basic", "pro", "ultra")

# ANSI 颜色
_COLORS = {
    "red": "\033[31m",
    "yellow": "\033[33m",
    "green": "\033[32m",
    "cyan": "\033[36m",
    "dim": "\033[2m",
    "bold": "\033[1m",
    "reset": "\033[0m",
}


class _Painter:
    """极简着色器:非 tty 或 --no-color 时自动退化为纯文本。"""

    def __init__(self, enabled: bool):
        self.enabled = enabled

    def __call__(self, text: Any, *styles: str) -> str:
        text = str(text)
        if not self.enabled or not styles:
            return text
        prefix = "".join(_COLORS.get(s, "") for s in styles)
        return f"{prefix}{text}{_COLORS['reset']}"


def _version() -> str:
    from app.core.config import get_settings

    return get_settings().VERSION


def _project_name() -> str:
    from app.core.config import get_settings

    return get_settings().PROJECT_NAME


# ==================== 输出 ====================


def _fmt_int(value: Any) -> str:
    if value is None:
        return "0"
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return str(value)


def _fmt_wait(seconds: Any) -> str:
    """把"还剩多少秒"写成 45m / 6.0h。冷却时长是可读的运维信息。"""
    try:
        left = float(seconds or 0)
    except (TypeError, ValueError):
        return "?"
    if left <= 0:
        return "0m"
    if left < 3600:
        return f"{max(1, int(left // 60))}m"
    return f"{left / 3600:.1f}h"


def _as_dict(value: Any) -> Dict[str, Any]:
    """把"应该是 dict"的字段收敛成 dict。

    深情报这一层的字段在 1.1.8 的老结果里根本不存在(读到 None),在半次写入的
    文件里可能是别的类型。终端输出不能因为翻一份旧报告就崩。
    """
    return value if isinstance(value, dict) else {}


def _clip(text: Any, width: int) -> str:
    """按**字符数**截断并补空格。

    中文是双宽字符,所以含中文的列在终端里仍不会严格对齐 —— 这是终端对齐的老问题,
    为它引入 wcwidth 不值得;能截断、不撑破版面就够用了。
    """
    value = "" if text is None else str(text)
    if len(value) > width:
        return value[: max(1, width - 1)] + "…"
    return value.ljust(width)


def _section(title: str, p: _Painter, stream: Any = None) -> None:
    """打印一个小节标题。``stream`` 默认 stdout;给 stderr 时用于"stdout 已被
    机器可读内容占用"的场合(见 _do_scan 里的「已写出」段)。"""
    out = stream if stream is not None else sys.stdout
    print(file=out)
    print(p(title, "bold", "cyan"), file=out)
    print(p("─" * 60, "dim"), file=out)


def _unique_report_path(path: Path, payload: Dict[str, Any]) -> Path:
    """报告文件名已被占用时,插入 job_id 短码,绝不覆盖已有报告。

    为什么必须做:``suggested_filename`` 的时间戳只精确到秒
    (``domain_plan_YYYYmmdd_HHMMSS.json``),而两个计划任务重叠、或脚本失败后
    立刻重跑,完全可能在同一秒收尾。后一次会静默覆盖前一次,**两次退出码都是 0**。
    报告是审计证据,被覆盖等于丢失,而且丢的是"出事前那一刻"的那一份。

    正常情况(同一秒只有一次)不改变文件名,保持可读性。
    """
    if not path.exists():
        return path
    # 后缀必须是 8 位十六进制:export_service.prune_results 只认
    # `..._YYYYmmdd_HHMMSS_<8位hex>.json` 这种命名,别的形状不会被保留期清理,
    # 于是会在 res/ 里越积越多。
    suffix = str(payload.get("job_id") or "").replace("cli-", "")[:8]
    if not re.fullmatch(r"[0-9a-f]{8}", suffix):
        suffix = uuid4().hex[:8]
    candidate = path.with_name(f"{path.stem}_{suffix}{path.suffix}")
    while candidate.exists():
        candidate = path.with_name(f"{path.stem}_{uuid4().hex[:8]}{path.suffix}")
    return candidate


def _kv(label: str, value: Any, p: _Painter, level: Optional[str] = None) -> None:
    pad = "  " + label.ljust(14)
    text = _fmt_int(value)
    if level == "critical":
        text = p(text, "red", "bold")
    elif level == "warn":
        text = p(text, "yellow")
    print(f"{pad}{text}")


def _print_summary(
    payload: Dict[str, Any], sources: Sequence[Any], p: _Painter, show_subdomains: int = 15
) -> None:
    result: Dict[str, Any] = payload.get("result") or {}
    domain = payload.get("domain", "?")
    plan = payload.get("plan", "?")
    modes = payload.get("modes") or {}
    # 探测方式必须出现在标题行:一份"存活 0"的报告,读者第一件事就是要确认
    # "这一轮到底发没发 HTTP"。计划升级也写在这里,否则用户会以为自己点的是 Basic。
    mode_label = ""
    if modes:
        if modes.get("passive") and modes.get("active"):
            mode_label = "被动 + 主动"
        elif modes.get("passive"):
            mode_label = "仅被动(未发 HTTP/TCP)"
        else:
            mode_label = "仅主动(未做被动发现)"
    depth = str(payload.get("depth") or "normal")
    if depth == "deep":
        mode_label = (mode_label + " · 深度扫描") if mode_label else "深度扫描"
    requested = payload.get("plan_requested")
    heading_extra = f"  ·  {mode_label}" if mode_label else ""
    if requested:
        heading_extra += f"  ·  计划由 {requested} 升为 {plan}"

    print()
    print(
        p(f"{_project_name()} v{_version()}", "bold")
        + p(f"  ·  {plan}  ·  {domain}", "dim")
        + p(heading_extra, "dim")
    )

    _section("概览", p)
    _kv("子域名", result.get("total_found", 0), p)
    # 单源证据:只有一个数据源看到、没有第二个源佐证。不单独说出来的话,用户会在
    # 变化监控里把它当成"新资产"或"资产消失",而每次都是一场虚惊。
    weak = result.get("single_source_subdomains") or []
    if weak:
        _kv("其中单源证据", len(weak), p, "dim")
    _kv("IP 资产", result.get("total_assets", 0), p)
    if "total_live" in result:
        _kv("存活主机", result.get("total_live", 0), p)
    takeover = result.get("takeover") or {}
    if takeover:
        count = takeover.get("vulnerable_count", 0)
        _kv("可接管", count, p, "critical" if count else None)
    email = result.get("email_audit") or {}
    if email:
        # 主域也要算进去:badssl.com 这类"主域可伪造、子域干净"的目标,
        # 只数 spoofable_subdomains 会显示 0,和它自己 email_audit 里的
        # primary.is_spoofable=true 直接矛盾。
        primary_spoof = bool((email.get("primary") or {}).get("is_spoofable"))
        count = (email.get("spoofable_subdomains", 0) or 0) + (1 if primary_spoof else 0)
        _kv("可伪造邮件域", count, p, "warn" if count else None)
    risk = result.get("risk") or {}
    if risk:
        _kv("风险分", f"{risk.get('risk_score', 0)}/100 ({risk.get('grade', '-')})", p)

    if payload.get("degraded"):
        print()
        print(p("⚠ 数据源降级:结果可能不完整(骨干证书透明度源全部失败)", "yellow"))

    # ---- 资产清单 / 域名注册(1.1.9)----
    #
    # 位置在概览之后、风险项之前:风险项回答"要修什么",这两段回答"我扫到了什么"。
    # 顺序反过来,读者会先看到一串待办,再回头找它们各自对应哪台机器。
    # 老 payload(1.1.8 及更早)没有这两个键,这里一个字都不打 —— 输出与升级前
    # 逐字节相同。
    inventory = _as_dict(result.get("inventory"))
    if inventory:
        _print_inventory(inventory, p)
    whois = _as_dict(result.get("whois"))
    if whois:
        _print_whois(whois, p)

    # ---- 风险项 ----
    items: List[Dict[str, Any]] = risk.get("items") or []
    if items:
        _section("风险项", p)
        for item in items[:12]:
            sev = str(item.get("severity") or "")
            style = "red" if sev == "Critical" else ("yellow" if sev == "Warning" else "dim")
            subject = item.get("subject") or "-"
            print(
                "  "
                + p(sev.ljust(8), style)
                + " "
                + p(str(item.get("code", "")).ljust(28), "bold")
                + p(f"x{item.get('count', 0)}", "dim")
                + "  "
                + subject
            )

    # ---- 接管 ----
    findings = takeover.get("findings") or []
    if findings:
        _section("子域名接管", p)
        for f in findings[:15]:
            flag = p("VULN", "red", "bold") if f.get("is_vulnerable") else p("REVIEW", "yellow")
            provider = f.get("matched_provider") or "-"
            print(f"  {flag}  {f.get('domain', ''):<45} {provider}")

    # ---- 子域名样本 ----
    subdomains = result.get("subdomains") or []
    if subdomains and show_subdomains > 0:
        _section(f"子域名(前 {min(show_subdomains, len(subdomains))} 个)", p)
        for host in subdomains[:show_subdomains]:
            print("  " + host)
        if len(subdomains) > show_subdomains:
            print(p(f"  … 其余 {len(subdomains) - show_subdomains} 个见导出文件", "dim"))

    # ---- DNS ----
    dns = result.get("dns") or {}
    if dns:
        _section("DNS", p)
        for key, label in (("a", "A"), ("aaaa", "AAAA"), ("ns", "NS"), ("mx", "MX")):
            values = dns.get(key) or []
            if values:
                print(f"  {label.ljust(6)} {', '.join(str(v) for v in values[:4])}")
        flags = []
        if dns.get("has_spf"):
            flags.append("SPF")
        if dns.get("has_dmarc"):
            flags.append("DMARC")
        if dns.get("caa"):
            flags.append("CAA")
        print("  记录   " + (", ".join(flags) if flags else p("无 SPF/DMARC/CAA", "yellow")))
        if dns.get("null_mx"):
            print(p("  Null MX 该域声明不接收邮件(RFC 7505)", "dim"))
        # SRV / DNSSEC / 服务商 / SaaS 与记录在同一段里打印:它们来自同一次查询,
        # 分开成两个小节反而让人以为这是两次探测的结果。
        _print_dns_depth(dns, p)

    # ---- 数据源 ----
    if sources:
        _section("数据源", p)
        for src in sources:
            ok = bool(getattr(src, "ok", False))
            # 三态:ok / skip / fail。"skip" 是这一轮没发请求(未配 key 或在 429 冷却),
            # 与"跑了但坏了"必须分开画 —— 冷却存在的意义就是别让人把正常休息的源当故障。
            skipped = bool(getattr(src, "skipped", False))
            if ok:
                mark = p("ok  ", "green")
            elif skipped:
                mark = p("skip", "yellow")
            else:
                mark = p("fail", "red")
            detail = getattr(src, "detail", "") or ""
            print(
                f"  {mark}  {str(getattr(src, 'name', '?')):<12}"
                f"{_fmt_int(getattr(src, 'count', 0)):>8}  {p(detail, 'dim')}"
            )

    # ---- 外部工具适配层 ----
    _print_enrichment(result.get("enrichment"), p)


#: 变化段里每类最多列几个名字。列表是给人"扫一眼"的,完整数据在 JSON 里。
_DIFF_PREVIEW = 8


def _print_diff(diff: Any, p: _Painter, history_enabled: bool = True) -> None:
    """打印本次相对上一次的变化。

    分两段画,是因为它们的**后果不同**:上半段是"该看一眼"的强变化,下半段是
    "知道就行"的弱证据。混在一起打印的结果,是第一周还看,第三周就整体略过 ——
    而漏掉的那一条往往就在噪声里。

    `diff is None` 时什么都不打印(调用方自己决定要不要提示"没有基线")。
    """
    if diff is None:
        return

    _section("变化", p)
    if not history_enabled:
        # 关掉历史库时"永远没有基线"。不点明的话,用户会以为是第一次跑,
        # 于是反复跑、反复看到同一句话,却始终等不到变化。
        print(
            "  "
            + p(
                "历史库已关闭(HISTORY_ENABLED=false),本次没有基线,也不会记录变化",
                "yellow",
            )
        )
        return
    if getattr(diff, "baseline", False):
        print("  " + p("首次记录,本次已写入基线;下次扫描后这里会显示变化", "dim"))
        return

    def bucket(label: str, items: Sequence[Any], level: str = "") -> None:
        names = [str(item) for item in items or []]
        if not names:
            return
        shown = "、".join(names[:_DIFF_PREVIEW])
        more = f"… 另有 {len(names) - _DIFF_PREVIEW} 条" if len(names) > _DIFF_PREVIEW else ""
        head = f"  {label:<10}{len(names):>4}  "
        print(p(head, level) + p(shown + ("  " + more if more else ""), level or "dim"))

    compared = getattr(diff, "compared_to_job_id", None) or "-"
    when = getattr(diff, "compared_at", None) or "-"
    print("  " + p(f"对比对象 {compared} @ {when}", "dim"))
    if getattr(diff, "baseline_skipped_degraded", False):
        # 不加这句,"新增 4" 会被理解成"自上一条记录以来新增 4"。而实际上紧邻的
        # 上一次是降级跑、被跳过了,基线取自更早的一次 —— 中间那段时间没被参照。
        print(
            "  "
            + p(
                "注:紧邻的上一次扫描是降级跑,已跳过;本次基线取自更早的一次健康扫描",
                "yellow",
            )
        )
    if not getattr(diff, "weakness_known", True):
        print(
            "  "
            + p(
                "⚠ 上次快照是旧版本写的,没有证据强度 —— 下面的「消失」分不清"
                "真消失与源侧抖动",
                "yellow",
            )
        )

    bucket("新增子域", getattr(diff, "new_subdomains", []))
    bucket("消失子域", getattr(diff, "removed_subdomains", []))
    bucket("新增存活", getattr(diff, "new_live_urls", []))
    bucket("新增 IP", getattr(diff, "new_ip_assets", []))
    bucket(
        "新接管信号",
        getattr(diff, "new_takeover_domains", []),
        "red" if getattr(diff, "new_takeover_domains", None) else "",
    )

    weak_new = getattr(diff, "weak_new_subdomains", []) or []
    weak_gone = getattr(diff, "weak_removed_subdomains", []) or []
    if weak_new or weak_gone:
        print()
        print(
            "  "
            + p(
                f"单源证据:{len(weak_new)} 新增 / {len(weak_gone)} 消失"
                " —— 只有一个源看到,不计入变化报警(--fail-on-new 不算它)",
                "dim",
            )
        )
        if weak_new:
            print("    " + p("新增:" + "、".join(weak_new[:_DIFF_PREVIEW]), "dim"))
        if weak_gone:
            print("    " + p("消失:" + "、".join(weak_gone[:_DIFF_PREVIEW]), "dim"))

    total = sum(
        1
        for field in (
            "new_subdomains",
            "removed_subdomains",
            "new_live_urls",
            "new_ip_assets",
            "new_takeover_domains",
        )
        if getattr(diff, field, None)
    )
    if not total and not (weak_new or weak_gone):
        print("  " + p("没有变化", "green"))



def _print_active_scope(scope_info: Any, p: _Painter) -> None:
    """打印主动扫描的授权结论 —— "这一下会不会打到别人家的服务器"。

    四档要说清楚,因为它们的后果差别极大:
      consent + 本次勾了主动 = 会真的发包给这个域(1.1.7 的默认策略);
      consent + 本次没勾     = 一个包都不发(被动结果照旧);
      allowlist + 授权       = 会真的发包给这个域;
      allowlist + 未授权     = 一个包都不发;
      any                    = 不检查目标(必须让用户看到,不能默默发生)。
    """
    if not scope_info:
        return
    mode = str(scope_info.get("mode") or "consent")
    target = str(scope_info.get("target") or "")
    allow = scope_info.get("allowlist") or []
    authorized = bool(scope_info.get("authorized"))

    _section("主动扫描授权", p)
    if mode == "any":
        print("  " + p("any —— 不检查目标归属(仅在已获书面授权时使用)", "red"))
    elif mode == "off":
        print("  " + p("off —— 主动扫描已被策略关闭", "yellow"))
    elif mode == "consent":
        # consent 模式没有"未授权"这回事:目标层面不设限,是否发包由本次的
        # --mode 决定。所以这里只能说策略,不能替用户宣称"打了/没打"。
        print(
            f"  consent —— {p(target, 'bold')} 不校验域名清单;"
            + p("是否发包由本次 --mode 决定", "dim")
        )
    elif authorized:
        print(f"  allowlist —— {p(target, 'bold')} 在授权范围内,允许主动扫描")
    else:
        print(
            f"  allowlist —— {p(target, 'bold')} "
            + p("不在授权范围内,本次只做被动测绘", "yellow")
        )
    if allow and mode == "allowlist":
        shown = ", ".join(allow[:6]) + (" …" if len(allow) > 6 else "")
        print("  " + p(f"授权清单 {len(allow)} 条:{shown}", "dim"))
    note = scope_info.get("note") or ""
    if note:
        print("  " + p(note, "dim"))


def _print_enrichment(enrichment: Any, p: _Painter) -> None:
    """打印外部工具适配层的总账。

    刻意把"跑了没产出"(ok=false, skipped=false)与"根本没装"(skipped=true)分开显示:
    前者要人去查,后者什么都不用做。混在一起打印会让人以为环境坏了。
    """
    if not enrichment:
        return

    # 授权状态先打印:它决定了"外部工具"那一段里为什么有的工具是 `--`(跳过)。
    # 放在最后会让人先看到一串跳过、再去找原因。
    _print_active_scope(enrichment.get("active_scope"), p)

    rows = enrichment.get("sources") or []
    if not rows:
        return

    _section("外部工具", p)
    for row in rows:
        name = str(row.get("name") or "?")
        reason = row.get("reason") or ""
        version = row.get("version") or ""
        label = f"{name}{('/' + str(version)) if version else ''}"
        if row.get("ok"):
            mark = p("ok  ", "green")
        elif row.get("skipped"):
            mark = p("--  ", "dim")
        elif row.get("degraded"):
            mark = p("降级", "red")
        else:
            # 跑了、退出码正常、但这一轮什么都没找到。**这不是失败**:nuclei 在
            # 一个没有接管问题的域上就是 0 条。把它染成红色 `fail` 会让用户以为
            # 工具坏了,然后去重装一套其实完全正常的工具链(1.1.8 修)。
            mark = p("空  ", "dim")
            reason = reason or "ran fine; nothing found this round"
        print(
            f"  {mark}  {label:<22}"
            f"{_fmt_int(row.get('count', 0)):>7}"
            f"  {p(reason, 'dim')}"
        )

    bits = []
    for key, label in (
        ("subdomains_added", "新增子域"),
        ("assets_added", "新增 IP"),
        ("endpoints_added", "存活端点"),
        ("urls_found", "URL"),
        ("emails_found", "邮箱"),
        ("tech_hosts", "带指纹主机"),
    ):
        value = enrichment.get(key) or 0
        if value:
            bits.append(f"{label} {_fmt_int(value)}")
    memory = enrichment.get("dns_memory") or {}
    if memory:
        recalled = memory.get("recalled") or 0
        new_hosts = memory.get("new_hosts") or 0
        if recalled:
            bits.append(f"记忆补回 {_fmt_int(recalled)}")
        if new_hosts:
            bits.append(f"首次出现 {_fmt_int(new_hosts)}")
    if bits:
        print("  " + p("  ".join(bits), "cyan"))
    note = enrichment.get("note") or ""
    if note:
        print("  " + p(note, "dim"))

    _print_identity(enrichment.get("identity"), p)


def _print_identity(identity: Any, p: "_Painter") -> None:
    """品牌 / 身份面(Sherlock,1.1.8)。

    单独一段而不是并进"外部工具"表:那张表的数字是**资产**,这一段的数字是
    **线索**。混在一起打印,读报告的人会把"7 个账号已存在"当成 7 个资产。
    """
    if not identity:
        return
    usernames = identity.get("usernames") or []
    accounts = identity.get("accounts") or []
    if not usernames:
        return

    _section("品牌 / 身份面", p)
    checked = identity.get("sites_checked") or 0
    print(
        f"  检查用户名 {p(', '.join(str(name) for name in usernames), 'bold')}"
        f"  ·  平台 {checked if checked else '全部'}"
        f"  ·  命中 {_fmt_int(len(accounts))}"
    )
    if not accounts:
        print("  " + p("这些名字在配置的平台上都还没有被占用(或平台都在限流)", "dim"))
    for row in accounts[:12]:
        platform = str(row.get("platform") or "?")
        url = str(row.get("url") or "")
        print(f"  {p('hit ', 'yellow')}{platform:<20}{p(url, 'dim')}")
    if len(accounts) > 12:
        print("  " + p(f"… 另外 {len(accounts) - 12} 条(见导出文件)", "dim"))
    print(
        "  "
        + p(
            "注意:命中只说明这个用户名在该平台**存在**,不代表被人冒用;"
            "个别平台对任意用户名都返回存在,请自行打开链接确认归属",
            "dim",
        )
    )


# ==================== 深度情报(1.1.9) ====================

#: 资产清单表格最多打几行。CLI 是"扫一眼"的出口,完整清单在 md/csv/json 里,
#: 和子域名样本(15 行)同一个口径。
_INVENTORY_ROWS = 20


def _device_label(row: Dict[str, Any]) -> str:
    """一行资产 → ``Cisco C2960S`` / ``Cisco`` / ``""``。

    厂商能认出来、型号认不出来是有价值的结论("这是一台 Cisco,型号未知"),
    所以这里不要求 model 存在。
    """
    device = _as_dict(row.get("device"))
    label = " ".join(
        str(part) for part in (device.get("vendor"), device.get("model")) if part
    )
    # CDN 边缘要显式标注:否则表格里出现"Cloudflare"会被读成"这台设备的型号是
    # Cloudflare",而它真正的意思是"你看到的不是原站"。
    if label and str(device.get("category") or "").strip().lower() == "cdn":
        return f"{label} (CDN 边缘)"
    return label


def _missing_model_reasons(rows: List[Dict[str, Any]]) -> Dict[str, int]:
    """没有型号的主机**为什么**没有(按 device_note 聚合)。

    只打一行"未识别"而不给原因,用户会以为是功能没生效;而真相通常是
    "它们全在 CDN 后面,型号本来就看不到"。原因由 inventory.py 写在 device_note 里。
    """
    reasons: Dict[str, int] = {}
    for row in rows:
        device = _as_dict(row.get("device"))
        if device.get("vendor") or device.get("model"):
            continue
        note = str(row.get("device_note") or "").strip() or "未给出未识别原因"
        reasons[note] = reasons.get(note, 0) + 1
    return reasons


def _print_inventory(inventory: Dict[str, Any], p: _Painter) -> None:
    """资产清单(1.1.9):一行一台主机的合并视图。

    这一段真正的价值在第一行,而不是下面的表格:5503 个头里多少解析到了 IP、
    多少"无记录"、多少 DNS 不存在、多少因为预算用尽**没查**。只看清单长度会把
    "我们没查"读成"目标没有" —— 那正是这份清单最容易撒的谎。
    """
    if not inventory:
        return

    total = inventory.get("total") or 0
    rows = [_as_dict(row) for row in (inventory.get("rows") or []) if isinstance(row, dict)]
    counts = (
        f"解析 {_fmt_int(inventory.get('resolved', 0))}"
        f" / 无记录 {_fmt_int(inventory.get('unresolved', 0))}"
        f" / 不存在 {_fmt_int(inventory.get('nxdomain', 0))}"
        f" / 未查 {_fmt_int(inventory.get('unchecked', 0))}"
    )
    # 通配只在真出现时占一个数字(2.0):恒写 "/ 通配 0" 会让历史对比的每一行都变,
    # 而"这次有没有通配"本身就是一个值得单独看一眼的信号。
    wildcard_count = inventory.get("wildcard") or 0
    if wildcard_count:
        counts += f" / 通配 {_fmt_int(wildcard_count)}"
    _section("资产清单", p)
    print(f"  资产清单: {p(_fmt_int(total), 'bold')} 台({counts})")
    zones = [
        _as_dict(zone)
        for zone in (inventory.get("wildcard_zones") or [])
        if isinstance(zone, dict)
    ]
    if zones:
        # 这一行回答的是"凭什么说那 N 个名字是噪音":哪个区、命中几台、几台有证书证据。
        # 只给一个"通配 4000"的数字,读者没法判断该不该去看那些名字。
        parts = []
        for zone in zones[:3]:
            label = str(zone.get("label") or f"*.{zone.get('parent') or '?'}")
            part = f"{label} 命中 {_fmt_int(zone.get('hosts', 0))}"
            if zone.get("kept"):
                part += f"(其中 {_fmt_int(zone.get('kept'))} 台有证书证据,按真名保留)"
            parts.append(part)
        if len(zones) > 3:
            parts.append(f"等 {len(zones)} 个区")
        print("  " + p("泛解析: " + "、".join(parts), "dim"))

    if rows:
        print("  " + p(_clip("主机", 40) + _clip("IP", 18) + _clip("型号", 24) + "标题", "dim"))
        for row in rows[:_INVENTORY_ROWS]:
            device = _as_dict(row.get("device"))
            model = _device_label(row)
            if not model and device.get("category"):
                # 只有类别没有厂商:端口组合能定"这是台打印机",定不了是谁家的
                model = f"({device['category']})"
            ips = [str(ip) for ip in (row.get("ips") or [])]
            http = _as_dict(row.get("http"))
            title = str(http.get("title") or http.get("server") or "")
            host_cell = str(row.get("host") or "")
            # 通配行必须当场标出来:它在表里和真主机长得一模一样(同样有 IP),
            # 不标的话读者会把"*.example.com 合成的一行"当成一台机器。
            if str(row.get("status") or "") == "wildcard":
                host_cell += "(通配)"
            print(
                "  "
                + _clip(host_cell, 40)
                + _clip(ips[0] if ips else "", 18)
                + _clip(model or "—", 24)
                + p(title or "—", "dim")
            )
        shown = min(len(rows), _INVENTORY_ROWS)
        if len(rows) > shown or inventory.get("truncated"):
            parts = []
            if len(rows) > shown:
                parts.append(f"仅显示前 {shown} 行(共 {len(rows)} 行)")
            if inventory.get("truncated"):
                # "报告只列前 N 行"和"清单本身被上限截断"是两件事,必须分别说:
                # 只有前者时数据是全的,只有后者时连 JSON 里都只有一部分。
                parts.append(f"清单已按上限截断,全量主机 {_fmt_int(total)} 台")
            print("  " + p(",".join(parts), "dim"))

    reasons = _missing_model_reasons(rows)
    if reasons:
        ordered = sorted(reasons.items(), key=lambda item: (-item[1], item[0]))
        shown_reasons = "、".join(f"{note} ×{count}" for note, count in ordered[:3])
        if len(ordered) > 3:
            shown_reasons += " 等"
        print("  " + p(f"— 表示未识别型号:{shown_reasons}", "dim"))

    # 型号分布单独一行:它回答的是"这份清单里有几台是能叫出名字的设备"。
    # devices_identified 由 inventory.py 计数(纯 CDN 不算),这里只补类别分布。
    identified = inventory.get("devices_identified") or 0
    categories: Dict[str, int] = {}
    for row in rows:
        device = _as_dict(row.get("device"))
        if not (device.get("vendor") or device.get("model")):
            continue
        name = str(device.get("category") or "未知")
        categories[name] = categories.get(name, 0) + 1
    if identified:
        dist = " / ".join(
            f"{name} {count}"
            for name, count in sorted(categories.items(), key=lambda item: (-item[1], item[0]))
        )
        line = f"识别到型号: {_fmt_int(identified)} 台" + (f"(其中 {dist})" if dist else "")
        print("  " + p(line, "cyan"))
    else:
        print("  " + p("识别到型号: 0 台(没有任何主机给出厂商/型号证据)", "dim"))

    if inventory.get("note"):
        # 英文的覆盖度说明(截断 / 解析预算),与 probe_note 同调性:
        # 它是"这份清单有多可信"的唯一一句话,不能只留在 json 里。
        print("  " + p(inventory["note"], "dim"))


def _print_whois(whois: Dict[str, Any], p: _Painter) -> None:
    """域名注册信息(RDAP / WHOIS,1.1.9)。

    只打四行:注册商 / 到期 / 剩余天数 / 来源。到期日是这一层里唯一**每天都在
    变坏**的数字(域名过期比任何服务器漏洞都更致命),所以负数必须染红。
    """
    if not whois:
        return

    _section("域名注册", p)
    _kv("注册商", whois.get("registrar") or "-", p)
    _kv("到期", whois.get("expires") or "-", p)
    days = whois.get("expires_in_days")
    if days is None:
        _kv("剩余天数", "-", p)
    elif days < 0:
        # 保留负数的原义:"已过期 3 天"和"今天到期"是两件不同的事
        _kv("剩余天数", f"已过期 {-days} 天", p, "critical")
    elif days <= 30:
        _kv("剩余天数", f"{days} 天", p, "warn")
    else:
        _kv("剩余天数", f"{days} 天", p)
    source = str(whois.get("source") or "")
    _kv("来源", source or "-", p, "dim")
    if source == "none":
        # 查不到**不是**"没有注册信息":RDAP 和 WHOIS 都失败时读者必须能看到
        # 失败原因,否则会以为这个域干净到连注册商都没有。
        print(
            "  "
            + p(
                f"查询失败:{whois.get('error') or 'RDAP 与 WHOIS 都没有返回可用字段'}",
                "yellow",
            )
        )


def _print_dns_depth(dns: Dict[str, Any], p: _Painter) -> None:
    """DNS 深度(1.1.9):SRV / DNSSEC / 邮件服务商 / DNS 托管商 / SaaS 令牌 / PTR。

    这几项几乎都是同一次查询里顺带问出来的,但后果不小:自建 SIP 记录往往连着
    一台没人看管的 PBX;NS 托管商决定了改一条记录要去谁家后台;TXT 里的域校验
    令牌是"这家组织确实在用这个 SaaS"的直接证据。空值不打印 —— 这里的"没有"
    只意味着没配置/没查到,写一行空的除了让输出更长没有任何信息量。
    """
    if not dns:
        return

    def emit(label: str, text: str, level: str = "") -> None:
        print(f"  {label:<8} {p(text, level) if level else text}")

    srv = [str(item) for item in (dns.get("srv") or []) if item]
    for index, value in enumerate(srv[:6]):
        emit("SRV" if index == 0 else "", value)
    dnssec = str(dns.get("dnssec") or "")
    if dnssec == "signed":
        emit("DNSSEC", "signed(已启用)", "green")
    elif dnssec == "unsigned":
        emit("DNSSEC", "unsigned(未启用)")
    elif dnssec == "unknown":
        # unknown 不是"没启用":一次解析器抽风就会把它写成那个结论,而运维
        # 会照着它去关掉一个其实已经配好的 DNSSEC。措辞必须留着。
        emit("DNSSEC", "unknown(没查到,不等于未启用)", "yellow")
    if dns.get("mail_provider"):
        emit("邮件服务商", str(dns["mail_provider"]))
    if dns.get("ns_provider"):
        emit("DNS 托管商", str(dns["ns_provider"]))
    saas = [str(item) for item in (dns.get("saas") or []) if item]
    if saas:
        emit("SaaS 令牌", "、".join(saas[:10]))
    ptr = [str(item) for item in (dns.get("ptr") or []) if item]
    if ptr:
        emit("反解(PTR)", "、".join(ptr[:6]))


# ==================== 子命令 ====================


def _apply_adapter_overrides(args: argparse.Namespace) -> None:
    """把 CLI 的适配层开关写进环境变量,并清掉 Settings 缓存。

    为什么必须走环境变量:`app.main` 在 import 时就绑定了 `settings = get_settings()`,
    而 `get_settings` 是 `lru_cache`。所以覆盖只能在 `import app.main` **之前**做 ——
    这也保证了"CLI 参数"与"用户自己 export 环境变量"是同一套机制,没有两个真值来源。

    `--no-adapters` 优先于其它开关:用户明确要求关掉时,不该被别的默认值重新打开。
    """
    from app.core.config import get_settings

    pairs: List[tuple] = []

    # `--no-sources` 与"外部工具适配层"是两个不同的东西(1.1.4 修的):它管的是
    # 冗余被动源(PASSIVE_EXTRA_SOURCES,1.1.8 起 13 个),与 ADAPTERS_ENABLED 无关。
    # 以前它被写在 `--no-adapters` 的 else 分支里,于是
    # `--no-adapters --no-sources` 一起给时,**后者被静默丢掉** —— 用户照着帮助
    # 文本想"输出与 1.0 一致、收窄暴露面",实际仍在向十几个第三方源发请求,
    # 而且没有任何提示。所以它必须留在 if 之外。
    if getattr(args, "no_sources", False):
        # 只保留 1.0 的三个源。这是"我只想要原来那份结果"时的开关,
        # 也是排查"是不是某个新源把脏数据带进来了"的第一招。
        pairs.append(("PASSIVE_EXTRA_SOURCES", "none"))

    if getattr(args, "no_adapters", False):
        pairs.append(("ADAPTERS_ENABLED", "false"))
    else:
        route = getattr(args, "route", None)
        if getattr(args, "active", False):
            pairs.append(("ADAPTER_ACTIVE_ENABLED", "true"))
            # `--active` 必须同时放开路线闸,否则用户会看到"我明明加了 --active,
            # 怎么一个主动工具都没跑"——因为默认 ADAPTER_ROUTE=passive 会把
            # active 路线的适配器整批过滤掉。显式给了 --route 时以它为准。
            if not route:
                pairs.append(("ADAPTER_ROUTE", "both"))
        if route:
            pairs.append(("ADAPTER_ROUTE", route))
        tools = getattr(args, "tools", None)
        if tools:
            # 同一个清单同时喂三条白名单:用户说"只跑这几个",就是只跑这几个
            for field in ("ADAPTER_PASSIVE_TOOLS", "ADAPTER_DNS_TOOLS", "ADAPTER_ACTIVE_TOOLS"):
                pairs.append((field, tools))
        if getattr(args, "no_memory", False):
            pairs.append(("ADAPTER_DNS_MEMORY_ENABLED", "false"))

    # ---- 主动扫描的授权范围 ----
    # 这一段**必须留在 `if no_adapters` 之外**(1.1.4 修的)。
    #
    # 它管的是"允不允许向这个目标发主动包",而 1.1.3 起这道闸覆盖**全部**出网通道:
    # 外部工具适配器 + 自研探活(HTTP)+ TLS 握手 + 接管正文抓取。也就是说
    # `reconifyx scan corp.example.com --no-adapters --scope off`
    # 的合理预期是"一个主动包都不发",而旧代码把它写在适配层的 else 分支里 ——
    # 于是 --scope off 被静默丢掉,自研探活照样往目标打,报告还写着"允许主动扫描"。
    # 一个安全开关在同一条命令里被另一个无关的开关默默关掉,是最坏的一类失败。
    #
    # --authorize / --revoke / --scope 都写进环境变量,而不是另开一套内存里的真值:
    # 环境变量是唯一真值来源,报告里记录的也是最终生效的那份清单。
    #
    # 增删都在**同一份草稿**上做,而不是"先 --authorize 再读环境变量 --revoke":
    # 环境变量在最后才写入,中途回读只会读到旧值,两个参数同时给时会互相看不见。
    authorize = getattr(args, "authorize", None)
    revoke = getattr(args, "revoke", None)
    scope_choice = getattr(args, "scope", None)
    if authorize or revoke:
        from app.services.adapters import scope as adapter_scope

        current = str(get_settings().ADAPTER_ACTIVE_ALLOWLIST or "")
        draft = [item for item in re.split(r"[,;\s]+", current) if item.strip()]
        for chunk in authorize or []:
            draft.extend(
                part.strip()
                for part in str(chunk).replace(";", ",").split(",")
                if part.strip()
            )
        if revoke:
            # 撤销要能吃掉限时写法:用户写 --revoke test.corp.com 时,
            # 清单里那条 `test.corp.com:2026-12-31` 也必须一起消失,
            # 否则"撤销了却还在打"是最坏的一种意外。
            dropped = set()
            for chunk in revoke:
                dropped.update(adapter_scope.parse_allowlist(chunk))
            draft = [
                item
                for item in draft
                if not (set(adapter_scope.parse_allowlist(item)) & dropped)
            ]
        if draft:
            pairs.append(("ADAPTER_ACTIVE_ALLOWLIST", ",".join(draft)))
        elif revoke:
            # 撤到空 == 一条都不授权。这里必须**显式**写一个值(1.1.4):
            #   1) 不写的话环境变量保持 .env 里的旧值 —— 用户撤了唯一的授权,
            #      下一次扫描照样打那个域,而报告里还写着"在授权范围内";
            #   2) 写空字符串也不行:空值会被 config 的 env_ignore_empty 当成
            #      "没填",于是退回**出厂清单**(scanme.nmap.org 等测试靶),
            #      用户看到的允许列表不是他以为的那份。
            # `none` 与 ADAPTER_PASSIVE_TOOLS / ADAPTER_ACTIVE_TOOLS 是同一套
            # 约定:字面量 none = 显式清空。
            pairs.append(("ADAPTER_ACTIVE_ALLOWLIST", "none"))
        if authorize:
            # 授权了却不打开主动,等于白授权 —— 用户显然是想打这个域,替他打开。
            pairs.append(("ADAPTER_ACTIVE_ENABLED", "true"))
            if not getattr(args, "route", None):
                pairs.append(("ADAPTER_ROUTE", "both"))
            # --authorize 的含义就是"按清单放行" —— 但 1.1.7 的默认策略是 consent
            # (不查清单)。给了 --authorize 却仍走 consent,这个参数就完全不起作用,
            # 而用户会以为"我授权了所以只会打这个域"。所以它必须把策略切回 allowlist;
            # 显式给了 --scope 时以 --scope 为准(下面的 scope_choice 会覆盖)。
            if not scope_choice:
                pairs.append(("ADAPTER_ACTIVE_SCOPE", "allowlist"))
    if scope_choice:
        pairs.append(("ADAPTER_ACTIVE_SCOPE", scope_choice))

    for key, value in pairs:
        os.environ[key] = str(value)
    if pairs:
        get_settings.cache_clear()


def _do_preflight(args: argparse.Namespace) -> int:
    """启动预检:那批默认工具到底能不能跑。

    和 `tools` 的分工 —— 两个命令都在回答"装没装好",但问的不是同一件事:

    - `tools`:完整能力矩阵 + 被动源 + 主动授权范围,给人坐下来逐项排查;
    - `preflight`:只有一件事 —— 这次启动该有的工具,有几个真的**能执行**,
      剩下的要跑哪条命令才能装上。

    后者才是每次开机该看的那一眼。它同时也是"预热":探测本身就是一次真实
    调用,Go 工具的进程启动、Python 入口的 `.pyc` 编译都发生在这里,而不是
    发生在那次你真正在等的扫描里。
    """
    from app.core import config
    from app.services.adapters import preflight as adapter_preflight

    settings = config.get_settings()
    report = asyncio.run(adapter_preflight.run(settings, force=args.refresh))

    if args.json:
        print(json.dumps(adapter_preflight.to_dict(report), ensure_ascii=False, indent=2))
    elif args.quiet:
        # 只留一行:给脚本/监控用(退出码才是真正的结论)
        print(adapter_preflight.summary_line(report))
    else:
        p = _Painter(_use_color(args))
        adapter_preflight.render(
            report, paint=lambda text, level: p(text, level)
        )
        print(
            p(
                "  提示:被动源、主动授权范围等完整矩阵见 `reconifyx tools`。",
                "dim",
            )
        )

    if args.strict:
        problem = adapter_preflight.strict_failure(report)
        if problem:
            print(f"error: {problem}", file=sys.stderr)
            return EXIT_ERROR
    return EXIT_OK


def _do_tools(args: argparse.Namespace) -> int:
    """列出外部工具适配层的能力矩阵与实际可用性。

    这是"到底装没装好"的唯一权威答案 —— 比让用户去翻日志、猜 PATH 强。
    `reason` 字段是一句可以直接照做的话。
    """
    from app.core import config
    from app.services import sources as passive_sources
    from app.services.adapters import pipeline as adapter_pipeline
    from app.services.adapters import scope as adapter_scope

    settings = config.get_settings()
    rows = asyncio.run(adapter_pipeline.adapter_health(settings, force=args.refresh))
    scope_rows = adapter_scope.summary(settings)
    passive_rows = passive_sources.describe(settings)

    if args.json:
        print(
            json.dumps(
                {
                    "enabled": bool(settings.ADAPTERS_ENABLED),
                    "route": str(settings.ADAPTER_ROUTE),
                    "active_enabled": bool(settings.ADAPTER_ACTIVE_ENABLED),
                    "safe_mode": bool(settings.ADAPTER_SAFE_MODE),
                    "active_scope": scope_rows,
                    "passive_sources": passive_rows,
                    "adapters": rows,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return EXIT_OK

    p = _Painter(_use_color(args))
    print()
    print(p(f"{_project_name()} v{_version()} · 外部工具适配层", "bold"))
    print(p("─" * 78, "dim"))
    mode = "启用" if settings.ADAPTERS_ENABLED else p("已关闭", "yellow")
    active = "开" if settings.ADAPTER_ACTIVE_ENABLED else p("关", "dim")
    print(
        f"  适配层 {mode}   路线 {settings.ADAPTER_ROUTE}   主动扫描 {active}   "
        f"安全模式 {settings.ADAPTER_SAFE_MODE}"
    )
    print(
        p(
            "  被动 = 一个包都不打目标;主动 = 直连目标主机,需显式打开",
            "dim",
        )
    )

    # ---- 主动扫描的授权范围(比"有没有装工具"更容易出事)----
    mode = str(scope_rows.get("mode") or "allowlist")
    allowed = scope_rows.get("allowlist") or []
    print()
    if mode == "any":
        print("  " + p("主动授权 any —— 不检查目标归属,仅在已获书面授权时使用", "red"))
    elif mode == "off":
        print("  " + p("主动授权 off —— 主动扫描已被策略关闭", "yellow"))
    elif mode == "consent":
        # 1.1.7 的默认策略。必须说清"没有清单可看"不是配置漏了。
        print(
            "  "
            + p(
                "主动授权 consent —— 不校验域名清单;每次扫描自己决定"
                "(网页上勾「主动探测」,命令行 --mode active|both)",
                "green",
            )
        )
        print(
            "  "
            + p(
                "想要静态清单(例如无人值守的批量任务):--scope allowlist --authorize <域>",
                "dim",
            )
        )
    else:
        # 显示"带有效期"的那一版:光说"这几个域被放行"不够,
        # 还要说"放到什么时候" —— 临时授权忘了删是这个功能最可能的失败方式。
        detail = scope_rows.get("allowlist_detail") or allowed
        print(
            f"  主动授权 allowlist —— 只打这 {len(allowed)} 个目标(及其子域/网段):"
        )
        for entry in detail[:10]:
            print("    " + p(entry, "dim"))
        if len(detail) > 10:
            print("    " + p(f"… 以及另外 {len(detail) - 10} 条", "dim"))

        # 过期与被丢弃的条目必须显式列出。它们都是"配置里看得见、实际不生效"的状态,
        # 不点名的话用户只会得出"我明明配了却不生效"这个结论,然后去把 scope 改成 any。
        expired = scope_rows.get("expired") or []
        if expired:
            print(
                "  "
                + p(f"⚠ 已过期、本次不放行 {len(expired)} 条:", "yellow")
            )
            for entry in expired[:5]:
                print("    " + p(entry, "dim"))
        rejected = scope_rows.get("rejected") or []
        if rejected:
            print(
                "  "
                + p(f"⚠ 无法解析、已忽略 {len(rejected)} 条(等于没授权):", "yellow")
            )
            for entry in rejected[:5]:
                print("    " + p(entry, "dim"))

        print(
            "  "
            + p(
                "要扫自己的服务器:reconifyx scan <域> --authorize <域>"
                "(或写进 ADAPTER_ACTIVE_ALLOWLIST)",
                "dim",
            )
        )
        print(
            "  "
            + p(
                "限时授权:<域>:2026-12-31;网段:10.0.0.0/24;撤销 --revoke <域>",
                "dim",
            )
        )

    # ---- 被动源(1.1.1 的冗余)----
    # "在用"只数**这一轮真的会发请求**的源。冷却中的源配着、选着,但一个请求都不发;
    # 把它们算进"在用",用户看到的"13/13"就是个虚数,而"到底有几个源在替我干活"
    # 恰恰是他最需要的一个数。
    cooling = [r for r in passive_rows if r.get("cooldown_seconds")]
    ready_passive = [
        r
        for r in passive_rows
        if r["configured"] and r["selected"] and not r.get("cooldown_seconds")
    ]
    pending = [r for r in passive_rows if not r["configured"]]
    default_off = [
        r for r in passive_rows if r["configured"] and not r["selected"]
    ]
    print()
    print(
        f"  被动冗余源 {len(ready_passive)}/{len(passive_rows)} 在用"
        + (f"(未配 key:{', '.join(r['name'] for r in pending[:8])})" if pending else "")
    )
    if cooling:
        print(
            "  "
            + p(
                "  冷却中:"
                + ", ".join(f"{r['name']}({_fmt_wait(r['cooldown_seconds'])})" for r in cooling)
                + " —— 上游刚限流过,这段时间不发请求;不是故障",
                "dim",
            )
        )
    if default_off:
        print(
            "  "
            + p(
                f"  默认关闭:{', '.join(r['name'] for r in default_off)}"
                " —— 上游当前不可用;点名即可启用",
                "dim",
            )
        )
    print("  " + p(f"PASSIVE_EXTRA_SOURCES={settings.PASSIVE_EXTRA_SOURCES}", "dim"))

    if not rows:
        print()
        print(p("  适配层已关闭(ADAPTERS_ENABLED=false)", "yellow"))
        return EXIT_OK

    print()
    header = f"  {'状态':<6}{'工具':<14}{'能力':<12}{'路线':<9}{'版本':<12}说明"
    print(p(header, "bold"))
    for row in rows:
        if row["available"]:
            mark = p("就绪", "green")
        elif row["enabled"]:
            mark = p("缺失", "yellow")
        else:
            mark = p("未启用", "dim")
        reason = row.get("reason") or ""
        if row["available"]:
            reason = p("ok", "dim")
        print(
            f"  {mark:<6}{row['name']:<14}{row['capability']:<12}"
            f"{row['route']:<9}{str(row.get('version') or '-'):<12}{reason}"
        )

    ready = sum(1 for row in rows if row["available"] and row["enabled"])
    enabled = sum(1 for row in rows if row["enabled"])
    print()
    print(
        f"  共 {len(rows)} 个适配器,本次配置启用 {enabled} 个,其中 {ready} 个就绪。"
    )
    missing = [row for row in rows if row["enabled"] and not row["available"]]
    if missing:
        print()
        print(p("  已启用但不可用:", "yellow"))
        for row in missing[:8]:
            hint = row.get("install_hint") or ""
            print(f"    {row['name']:<14}{p(hint, 'dim')}")
    print()
    print(p("  提示:用 `reconifyx tools --json` 可机器读取;`--refresh` 强制重新探测。", "dim"))
    return EXIT_OK


def _do_scan(args: argparse.Namespace) -> int:
    _apply_adapter_overrides(args)

    from app.main import build_payload, settings
    from app.schemas.scan import modes_from_choice
    from app.services import export_service, monitor_service

    p = _Painter(_use_color(args))

    # --mode 先解析:未知取值必须在开扫之前报错,而不是扫完才发现参数没生效。
    try:
        modes = modes_from_choice(getattr(args, "mode", "plan"))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    # --depth 同理:argparse 的 choices 已挡一层,这里再归一一次,让
    # `--depth 深度` 这类写法也给出一致的错误文案(而不是 argparse 的英文提示)。
    from app.core import depth as depth_profile

    try:
        level = depth_profile.normalize(getattr(args, "depth", "normal"))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    # 导出目标先看:有任何一个落到 stdout 时,人类可读的摘要必须让路,
    # 否则 `reconifyx scan x --json - | jq` 拿到的是"报告 + JSON",不是 JSON。
    # (原来的写法先打摘要再判断导出,注释写着"不打印摘要",行为却是反的。)
    targets = (args.json, args.csv, args.md)
    to_stdout = [fmt for fmt, t in zip(("json", "csv", "md"), targets) if t == "-"]
    if len(to_stdout) > 1:
        print(
            f"error: only one format can go to stdout, got {', '.join(to_stdout)}",
            file=sys.stderr,
        )
        return EXIT_USAGE


    try:
        outcome = asyncio.run(
            monitor_service.scan_with_baseline(
                args.domain, args.plan, modes=modes, depth=level
            )
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001 - CLI 边界:任何异常都变成可读错误 + 退出码
        print(f"error: scan failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_ERROR

    data = outcome["data"]
    degraded = outcome["degraded"]
    sources = outcome["sources"]
    diff = outcome["diff"]
    finished = outcome["finished_at"]
    payload = build_payload(
        job_id=outcome["job_id"],
        domain_key=outcome["domain"],
        plan_norm=outcome["plan"],
        result=data,
        degraded=degraded,
        sources=sources,
        created_at=outcome["started_at"],
        finished_at=finished,
        elapsed_ms=int((finished - outcome["started_at"]) * 1000),
        modes=modes,
        plan_key=outcome.get("plan_key"),
        plan_requested=outcome.get("plan_requested"),
        depth=outcome.get("depth") or level,
    )
    # 差异一并塞进落盘结果:三个月后翻这份 JSON 的人,最想知道的不是
    # "当时有多少子域",而是"当时比上一次多了什么"。快照里有集合,但没有结论。
    if diff is not None:
        payload["diff"] = diff.model_dump()

    # stdout 上有导出内容时,摘要让路(判定已在扫描前做过)
    if not args.quiet and not to_stdout:
        _print_summary(payload, sources, p)
        _print_diff(diff, p, outcome.get("history_enabled", True))

    # ---- 导出 ----
    written: List[Path] = []
    # 默认落盘(没指定任何导出格式时的 "写一份 json 到结果目录")是否失败。
    # 单独记一个标志的原因见下面那段的注释。
    default_save_failed = False
    out_dir = Path(args.outdir or settings.RESULT_DIR)
    requests = {
        "json": args.json,
        "csv": args.csv,
        "md": args.md,
    }
    for fmt, target in requests.items():
        if target is None:
            continue
        content, _mime, _ext = export_service.render(fmt, payload)
        if target == "-":
            # 写 stdout 时不打印摘要,避免机器解析被人类文案污染
            sys.stdout.write(content if content.endswith("\n") else content + "\n")
            continue
        path = Path(target)
        if path.is_dir():
            path = _unique_report_path(
                path / export_service.suggested_filename(payload, fmt), payload
            )
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            # newline="" 必须写:csv 模块自己产出 `\r\n` 行尾,而文本模式默认会把
            # `\n` 再翻译成 `\r\n`,于是每一行后面多出一个空行(实测 5005 行的 CSV
            # 落盘成 10010 行)。`csv.reader` 与 pandas 都会把它读成"隔一行是空记录"。
            # 三个格式都用 newline="":导出文件应当与 render() 产出的内容逐字节一致。
            path.write_text(content, encoding="utf-8", newline="")
        except OSError as exc:
            print(f"error: cannot write {path}: {exc}", file=sys.stderr)
            return EXIT_ERROR
        written.append(path)

    # 没指定任何导出时,默认落一份 json 到结果目录(与 API 行为一致)
    if not any(v is not None for v in requests.values()) and not args.no_save:
        content, _mime, _ext = export_service.render("json", payload)
        path = _unique_report_path(
            out_dir / export_service.suggested_filename(payload, "json"), payload
        )
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            written.append(path)
        except OSError as exc:
            # 这里以前只 warn 然后照样退出 0(1.1.4 修)。
            #
            # 默认落盘是**承诺过**的行为("结果会保存在 res/"),而它是用户这次运行
            # 唯一拿到的产物(显式导出失败早就返 EXIT_ERROR 了)。写不进去还回 0,
            # 计划任务与 CI 拿到的是"报告写好了、没有变化",而磁盘上什么都没有 ——
            # 三种真实触发路径都验证过:-o 指到已有文件、-o NUL、exe 放在只读目录。
            # 宁可失败得响,也不要"成功"得空。
            print(f"error: cannot write {path}: {exc}", file=sys.stderr)
            default_save_failed = True
        # 只在**默认结果目录**里做保留期清理。用户自己用 -o 指的目录不碰:
        # 那里可能是他的归档盘,清理规则不该由一个安全扫描工具替他决定。
        if not args.outdir:
            export_service.prune_results(out_dir, settings.RESULT_MAX_FILES)

    if written and not args.quiet:
        # stdout 上是机器可读内容时,"已写出"这类人类文案必须走 stderr:
        # 否则 `reconifyx scan x --json - --md report.md | jq .` 会因为尾部多了
        # 一段"已写出 + 路径"而解析失败。CLI 自己在上文承诺了 stdout 只放数据。
        stream = sys.stderr if to_stdout else sys.stdout
        _section("已写出", p, stream=stream)
        for path in written:
            print("  " + str(path), file=stream)

    if default_save_failed:
        return EXIT_ERROR

    if getattr(args, "fail_on_new", False) and not (
        outcome.get("history_enabled", False) and outcome.get("history_ready", False)
    ):
        # --fail-on-new 的全部意义是"和上次比有没有新增"。历史库没启用、或者
        # 打开了却没能初始化(目录只读、路径写错)时,这个比较永远不可能发生,
        # 而退出码会是 0 —— 对调度器来说,"判不了"和"没有变化"完全同码,
        # 监控可以绿一整年。用法/环境错误就用退出码说出来。
        print(
            "error: --fail-on-new needs a working history DB to compare against, "
            "but history is disabled or could not be opened "
            "(check HISTORY_ENABLED / HISTORY_DB_PATH)",
            file=sys.stderr,
        )
        return EXIT_USAGE

    if degraded and not args.allow_degraded:
        # 数据不可信时不要静默返回 0:CI 里这应该是一次失败
        print(
            "error: result is degraded (backbone sources failed); "
            "pass --allow-degraded to accept it anyway",
            file=sys.stderr,
        )
        return EXIT_ERROR

    if getattr(args, "fail_on_new", False) and monitor_service.has_new_assets(diff):
        # 变化不是失败。用独立退出码,调度器才能把它和"任务出错"分开。
        if not args.quiet and not to_stdout:
            print()
            print(p("  有新增资产(详见上面的「变化」段)", "yellow"))
        return EXIT_CHANGED

    return EXIT_OK


def _do_diff(args: argparse.Namespace) -> int:
    """`reconifyx diff`:不重新扫描,直接读历史库看最近两次的变化。

    为什么不重扫:看变化这件事应该是**免费的**。如果每次 `diff` 都要打一轮上游,
    人就会因为"只是想看一下"而消耗配额,SC 之后连真正该跑的那次都没额度了。
    要新数据就跑 `scan`(它顺便把历史写了)。
    """
    from app.core.domain import normalize_domain
    from app.schemas.scan import modes_from_choice
    from app.services import monitor_service

    p = _Painter(_use_color(args))
    try:
        domain_key = normalize_domain(args.domain)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    try:
        modes = modes_from_choice(getattr(args, "mode", "plan"))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    try:
        outcome = asyncio.run(
            monitor_service.diff_latest(
                domain_key, args.plan, modes=modes, depth=getattr(args, "depth", "normal")
            )
        )
    except Exception as exc:  # noqa: BLE001 - CLI 边界
        print(f"error: cannot read history: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_ERROR

    diff = outcome.diff
    if diff is None:
        # 三种"没有差异"的下一步完全不同,所以必须分开说 —— 只回一句
        # "没有变化"会让用户以为跑过了,其实一次都没跑。
        if not outcome.history_enabled:
            print(
                "历史库已关闭(HISTORY_ENABLED=false),`diff` 没有可读的基线。",
                file=sys.stderr,
            )
            print(
                f"打开它再扫一次:{domain_key} 的历史才会被记录",
                file=sys.stderr,
            )
            return EXIT_USAGE if getattr(args, "fail_on_new", False) else EXIT_OK
        if not outcome.history_ready:
            # 开着但没打开成功(目录只读 / 路径写错 / 磁盘满)。说清楚是哪一步,
            # 否则用户会以为是"没扫过"。
            print(
                "历史库打不开(检查 HISTORY_DB_PATH 是否可写),`diff` 没有可读的基线。",
                file=sys.stderr,
            )
            return EXIT_USAGE if getattr(args, "fail_on_new", False) else EXIT_OK
        # 1.1.7:基线是按 (计划, 探测方式) 分开存的。提示里必须带上 --mode,
        # 否则用户照着提示再跑一次 `-p pro`(不带 --mode)写进的是另一条基线,
        # 「再跑一次」这句话就永远不兑现。
        mode_arg = getattr(args, "mode", "plan")
        where = f"{args.plan}" if mode_arg == "plan" else f"{args.plan} · {mode_arg}"
        rerun = f"reconifyx scan {domain_key} -p {args.plan}"
        if mode_arg != "plan":
            rerun += f" --mode {mode_arg}"
        if outcome.usable == 0:
            print(f"{domain_key}({where})还没有扫描记录。", file=sys.stderr)
            print(f"先跑一次让它有基线:{rerun}", file=sys.stderr)
        else:
            print(f"{domain_key}({where})只有 1 次可用记录,还没有可对比的基线。", file=sys.stderr)
            print(f"再跑一次就可以对比:{rerun}", file=sys.stderr)
        if outcome.degraded_skipped:
            # 有记录、但都是降级跑 —— 这和"只跑过一次"是两件事,不能混成一句。
            # 用户看到"只有 1 次可用记录"会以为自己只跑过一次,其实跑了三次。
            print(
                f"注意:最近 {outcome.degraded_skipped} 次扫描是降级跑(骨干源失败),"
                "已跳过它们 —— 残缺数据不能当基线。",
                file=sys.stderr,
            )
        if getattr(args, "fail_on_new", False):
            # --fail-on-new 问的是"有没有新增"。没有基线时答案是**判不了**,
            # 而退出码 0 的含义是"判过了,没有新增"。两者混成同一个码,
            # 一个敲错的域名就能让计划任务永远绿着 —— 监控最坏的失效方式。
            print(
                "error: 没有可用基线,--fail-on-new 无法判断有没有新增"
                "(不会把「判不了」当成「没有变化」)",
                file=sys.stderr,
            )
            return EXIT_ERROR
        return EXIT_OK

    if args.json:
        body = {"domain": domain_key, "plan": args.plan, "diff": diff.model_dump()}
        text = json.dumps(body, ensure_ascii=False, indent=2)
        if args.json == "-":
            sys.stdout.write(text + "\n")
        else:
            try:
                path = Path(args.json)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text + "\n", encoding="utf-8")
            except OSError as exc:
                print(f"error: cannot write {args.json}: {exc}", file=sys.stderr)
                return EXIT_ERROR

    if not args.json or args.json != "-":
        print()
        print(p(f"{_project_name()} v{_version()}", "bold") + p(f"  ·  变化  ·  {domain_key}", "dim"))
        _print_diff(diff, p)

    if args.fail_on_new and monitor_service.has_new_assets(diff):
        return EXIT_CHANGED
    return EXIT_OK


def _do_dns(args: argparse.Namespace) -> int:
    from app.core.config import get_settings
    from app.core.domain import normalize_domain
    from app.services import dns_service

    settings = get_settings()
    try:
        domain_key = normalize_domain(args.domain)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    try:
        intel = asyncio.run(dns_service.collect(domain_key, settings))
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # noqa: BLE001
        print(f"error: dns lookup failed: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if intel is None:
        print("error: DNS intel is disabled (DNS_INTEL_ENABLED=false)", file=sys.stderr)
        return EXIT_ERROR

    if args.json:
        print(json.dumps(intel.model_dump(), ensure_ascii=False, indent=2))
        return EXIT_OK

    p = _Painter(_use_color(args))
    print()
    print(p(f"DNS · {domain_key}", "bold"))
    _section("记录", p)
    for key, label in (
        ("a", "A"),
        ("aaaa", "AAAA"),
        ("ns", "NS"),
        ("mx", "MX"),
        ("txt", "TXT"),
        ("caa", "CAA"),
    ):
        values = getattr(intel, key) or []
        if not values:
            continue
        for idx, value in enumerate(values):
            prefix = label.ljust(6) if idx == 0 else " " * 6
            print(f"  {prefix} {value}")
    if intel.soa:
        print(f"  {'SOA':<6} {intel.soa}")
    print()
    print(
        "  "
        + (p("SPF", "green") if intel.has_spf else p("no SPF", "yellow"))
        + "  "
        + (p("DMARC", "green") if intel.has_dmarc else p("no DMARC", "yellow"))
        + "  "
        + (p("CAA", "green") if intel.caa else p("no CAA", "yellow"))
        + ("  " + p("resolved", "dim") if intel.resolved else "  " + p("no A/AAAA", "red"))
    )
    # 单独一行,否则只有一行 "MX 0 ." 时没人看得懂那个点是什么意思
    if getattr(intel, "null_mx", False):
        print(p("  Null MX:该域声明不接收邮件(RFC 7505)", "dim"))
    # 深度项单独打印:它们在这里是"顺手多问了几句"的结果,和上面的记录同源,
    # 但更新的字段(1.1.9 之前没有这些键)在旧版本里是空的,不能假设存在。
    _print_dns_depth(intel.model_dump(), p)
    return EXIT_OK


def _print_paths(p: "_Painter", settings: Any) -> None:
    """打印"这次到底用哪份配置、写哪个目录"。

    1.1.3 把所有相对路径钉到了 exe/仓库根(`app.core.config.base_dir`),所以这几行
    现在是可以相信的 —— 而在那之前,同样的命令从快捷方式、任务计划和命令行启动会
    读到三份不同的 .env。把路径打出来,是让这类问题**在启动时就暴露**,而不是
    在三个月后表现为"配置没生效"。
    """
    from pathlib import Path

    from app.core.config import BASE_DIR

    env_path = Path(BASE_DIR) / ".env"
    data_dir = Path(str(settings.HISTORY_DB_PATH)).parent
    print(p(f"  基准目录 {BASE_DIR}", "dim"))
    print(
        p(f"  配置文件 {env_path}", "dim")
        + (p("", "dim") if env_path.exists() else p("  (不存在,使用出厂值)", "yellow"))
    )
    print(p(f"  数据目录 {data_dir}", "dim"))
    print(p(f"  结果目录 {settings.RESULT_DIR}", "dim"))


def _do_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from app.core.config import get_settings
    from app.core.net import PREFERRED_PORTS, bind_or_explain

    settings = get_settings()
    host = args.host or settings.HOST

    # 和桌面模式(双击 exe)走同一段预检代码:两条启动路径给出两种行为,是这个
    # 项目里最容易反复踩的一类坑。放在 bind 之前 —— 先让人看到"工具齐不齐",
    # 再看到"服务在哪个地址"。
    from app.services.adapters import preflight as adapter_preflight

    paint = _Painter(_use_color(args))
    adapter_preflight.run_for_startup(
        settings, paint=lambda text, level: paint(text, level)
    )

    if host not in ("127.0.0.1", "localhost", "::1") and not settings.API_KEY:
        print(
            "warning: binding to a non-loopback address without API_KEY. "
            "Anyone who can reach this port can use it to probe arbitrary domains. "
            "Set API_KEY before exposing it.",
            file=sys.stderr,
        )

    if args.reload:
        # --reload 是开发用:uvicorn 需要自己管理进程与 socket,不能把
        # 预先 bind 好的 socket 塞给它。这里退回最朴素的方式。
        port = args.port or settings.PORT
        print(f"{_project_name()} v{_version()} → http://{host}:{port}/  (reload)")
        try:
            uvicorn.run(
                "app.main:app",
                host=host,
                port=port,
                log_level=args.log_level,
                reload=True,
            )
        except KeyboardInterrupt:
            return EXIT_OK
        return EXIT_OK

    # 与桌面模式(双击 exe)走同一条路径:先 bind 成功,再把同一个 socket
    # 交给 uvicorn,彻底避免 check-then-bind 竞态。
    # --port 显式给出时不做退让(占不到就直接报错,免得用户对着错误的地址调试)。
    fallback = tuple(dict.fromkeys((settings.PORT, *PREFERRED_PORTS)))
    try:
        sock = bind_or_explain(host, args.port, fallback)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    port = sock.getsockname()[1]
    print(f"{_project_name()} v{_version()} → http://{host}:{port}/")
    _print_paths(_Painter(_use_color(args)), settings)
    try:
        from app.main import app as asgi_app

        config = uvicorn.Config(
            asgi_app, log_level=args.log_level, access_log=False
        )
        uvicorn.Server(config).run(sockets=[sock])
    except KeyboardInterrupt:
        return EXIT_OK
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return EXIT_OK


def _do_version(_args: argparse.Namespace) -> int:
    print(f"{_project_name()} {_version()}")
    return EXIT_OK


# ==================== argparse ====================


def _use_color(args: argparse.Namespace) -> bool:
    if getattr(args, "no_color", False):
        return False
    try:
        return sys.stdout.isatty()
    except Exception:  # noqa: BLE001 - 某些打包环境下 stdout 没有 isatty
        return False


def registry_route_choices():
    """argparse 的 choices 必须在 build_parser 阶段就确定。

    延迟 import 是因为 `app.services.adapters` 会连带 import 完 20 个适配器模块 ——
    `reconifyx --help` 不该为此付代价。
    """
    return ("passive", "both", "active", "none")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reconifyx",
        description="ReconifyX —— 本地攻击面管理:子域名发现 / 探活审计 / 接管检测",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例:\n"
            "  reconifyx scan example.com            # Basic,最快\n"
            "  reconifyx scan example.com -p ultra   # 全家桶\n"
            "  reconifyx scan example.com --json out.json --md report.md\n"
            "  reconifyx scan example.com --fail-on-new   # 定时任务:有新增就退出 3\n"
            "  reconifyx diff example.com           # 不重扫,看最近两次的变化\n"
            "  reconifyx dns example.com\n"
            "  reconifyx serve --port 8000\n"
            "\n"
            "退出码:0=正常 1=出错 2=用法错 3=有新增(--fail-on-new)\n"
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {_version()}"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # ---- scan ----
    scan = sub.add_parser("scan", help="扫描一个域名并输出结果")
    scan.add_argument("domain", help="主域名,如 example.com(可粘贴完整 URL)")
    scan.add_argument(
        "-p",
        "--plan",
        default="basic",
        choices=_PLAN_CHOICES,
        help="扫描深度(默认 basic)",
    )
    scan.add_argument("-o", "--outdir", help="默认 json 落盘目录(默认 res/)")
    scan.add_argument(
        "--mode",
        default="plan",
        choices=("plan", "passive", "active", "both"),
        help=(
            "探测方式(默认 plan = 跟随计划):"
            "plan=Basic 只被动 / Pro、Ultra 两个都跑;"
            "passive=只跑第三方源与 DNS,一个 HTTP 包都不发;"
            "active=只向目标发 HTTP/TCP(不查第三方源,目标就是这一个域名);"
            "both=两个都跑(注意:与 -p basic 一起用会自动按 pro 执行)"
        ),
    )
    scan.add_argument(
        "--depth",
        default="normal",
        choices=("normal", "deep"),
        help=(
            "扫描深度(默认 normal):normal=默认力度,与 1.1.9 一致;"
            "deep=把解析 / IP 画像 / 横幅 / SNMP 的预算放大 3~5 倍,"
            "慢一些但『未查』更少。它只缩放预算,是否向目标发包由 --mode 决定"
        ),
    )
    scan.add_argument("--json", metavar="PATH", help="导出 JSON(PATH 为 - 时写到 stdout)")
    scan.add_argument("--csv", metavar="PATH", help="导出 CSV(一行一个主机)")
    scan.add_argument("--md", metavar="PATH", help="导出 Markdown 报告")
    scan.add_argument("--no-save", action="store_true", help="不写任何文件")
    scan.add_argument(
        "--allow-degraded",
        action="store_true",
        help="即使骨干数据源降级也返回退出码 0(默认判失败,便于 CI 感知)",
    )
    scan.add_argument("-q", "--quiet", action="store_true", help="不打印人类可读摘要")
    scan.add_argument("--no-color", action="store_true", help="禁用 ANSI 颜色")
    scan.add_argument(
        "--fail-on-new",
        action="store_true",
        help=(
            "扫到**新增**资产时以退出码 3 结束(新增子域 / 存活 / 接管信号 / IP)。"
            "给 cron / 计划任务用:「跑一次,有变化就叫我」。"
            "只看强证据 —— 单源抖出来的主机不算(见 docs/ADAPTERS.md §20)。"
            "数据源降级时仍然返回 1(不完整的数据不该用来判断变化)。"
        ),
    )
    # ---- 外部工具适配层(1.1.0)----
    scan.add_argument(
        "--active",
        action="store_true",
        help=(
            "打开主动扫描(端口 / 探活 / 爬取 / 接管探测)。默认已开;"
            "1.1.7 起是否真的发包由 --mode 决定(默认 plan = 跟随计划)"
        ),
    )
    scan.add_argument(
        "--route",
        choices=registry_route_choices(),
        help="适配层路线:both(默认) / passive / active / none",
    )
    scan.add_argument(
        "--authorize",
        metavar="DOMAINS",
        action="append",
        help=(
            "声明本次扫描已获授权的目标(逗号分隔,可重复)。"
            "支持限时 <域>:2026-12-31 与网段 10.0.0.0/24。"
            "给了它就等于切换成 allowlist 策略:只有落在授权范围内的目标才会被主动扫描。"
            "⚠ 只影响本次运行,不会写进 .env。"
            "1.1.7 起默认策略是 consent(每次扫描勾选即可),通常不再需要这个参数。"
        ),
    )
    scan.add_argument(
        "--revoke",
        metavar="DOMAINS",
        action="append",
        help=(
            "本次运行内撤销授权(即使它已经在 ADAPTER_ACTIVE_ALLOWLIST 里)。"
            "用于「今天就是不想碰这台机器」的场合;永久撤销请从配置里删掉那一条。"
        ),
    )
    scan.add_argument(
        "--scope",
        choices=("consent", "allowlist", "any", "off"),
        help=(
            "主动扫描的授权策略:consent(默认 —— 不校验域名清单,是否发包由本次"
            " --mode 决定)/ allowlist(只打 --authorize 或 ADAPTER_ACTIVE_ALLOWLIST "
            "里的域)/ off(一律不主动)/ any(不检查也不确认 —— 只有你已获书面授权"
            "且是无人值守的批量任务时才用)"
        ),
    )
    scan.add_argument(
        "--tools",
        metavar="LIST",
        help="只跑这些外部工具,逗号分隔(如 subfinder,amass,dnsx)",
    )
    scan.add_argument(
        "--no-adapters",
        action="store_true",
        help=(
            "只关外部工具适配层(输出与 1.0 一致);自研探活照常,"
            "要连主动发包一起停请加 --scope off"
        ),
    )
    scan.add_argument(
        "--no-sources",
        action="store_true",
        help="只跑 1.0 的三个内置被动源,不跑冗余源(PASSIVE_EXTRA_SOURCES)",
    )
    scan.add_argument(
        "--no-memory",
        action="store_true",
        help="本轮不读写被动 DNS 记忆库",
    )
    scan.set_defaults(func=_do_scan)

    # ---- diff ----
    diff = sub.add_parser(
        "diff",
        help="看最近两次扫描之间的变化(不重新扫描,直接读本地历史)",
        description=(
            "读本地历史库,对比同一域名最近两次扫描。不发起任何网络请求 —— "
            "想拿新数据请先跑一次 scan(scan 会自动写历史)。"
        ),
    )
    diff.add_argument("domain", help="主域名(与 scan 时用的同一个)")
    diff.add_argument(
        "-p",
        "--plan",
        default="basic",
        choices=_PLAN_CHOICES,
        help="看哪个计划的历史(默认 basic;历史是按 域+计划 分开存的)",
    )
    diff.add_argument(
        "--mode",
        default="plan",
        choices=("plan", "passive", "active", "both"),
        help="看哪一组探测方式的历史(默认 plan = 与当初扫描时的默认行为一致)",
    )
    diff.add_argument(
        "--depth",
        default="normal",
        choices=("normal", "deep"),
        help="看哪个深度档的历史(默认 normal;历史按 域+计划+深度 分开存)",
    )
    diff.add_argument(
        "--json", metavar="PATH", help="把差异写成 JSON(PATH 为 - 时写到 stdout)"
    )
    diff.add_argument(
        "--fail-on-new",
        action="store_true",
        help="有**新增**资产时以退出码 3 结束(与 scan --fail-on-new 语义一致)",
    )
    diff.add_argument("--no-color", action="store_true", help="禁用 ANSI 颜色")
    diff.set_defaults(func=_do_diff)

    # ---- tools ----
    tools = sub.add_parser("tools", help="查看外部工具适配层:哪些就绪、哪些没装、怎么装")
    tools.add_argument("--json", action="store_true", help="输出 JSON")
    tools.add_argument(
        "--refresh", action="store_true", help="强制重新探测(默认缓存 5 分钟)"
    )
    tools.add_argument("--no-color", action="store_true", help="禁用 ANSI 颜色")
    tools.set_defaults(func=_do_tools)

    # ---- preflight ----
    pre = sub.add_parser(
        "preflight",
        help="启动预检:外部工具真的能跑吗(缺什么、什么版本、怎么装)",
    )
    pre.add_argument("--json", action="store_true", help="输出 JSON")
    pre.add_argument("--quiet", action="store_true", help="只打一行摘要")
    pre.add_argument(
        "--refresh",
        action="store_true",
        help="忽略缓存,强制重新探测(默认复用 6 小时内的结果:二进制没变就不重跑)",
    )
    pre.add_argument(
        "--strict",
        action="store_true",
        help="有工具缺失时以退出码 1 结束(CI / 装机验收用)",
    )
    pre.add_argument("--no-color", action="store_true", help="禁用 ANSI 颜色")
    pre.set_defaults(func=_do_preflight)

    # ---- dns ----
    dns = sub.add_parser("dns", help="只查 DNS 记录(不跑子域名发现)")
    dns.add_argument("domain", help="主域名")
    dns.add_argument("--json", action="store_true", help="输出 JSON")
    dns.add_argument("--no-color", action="store_true", help="禁用 ANSI 颜色")
    dns.set_defaults(func=_do_dns)

    # ---- serve ----
    serve = sub.add_parser("serve", help="启动 HTTP 服务 + WebUI")
    serve.add_argument("--host", help="监听地址(默认取 HOST 配置,通常是 127.0.0.1)")
    serve.add_argument("--port", type=int, help="监听端口(默认取 PORT 配置)")
    serve.add_argument(
        "--log-level",
        default="info",
        choices=("critical", "error", "warning", "info", "debug", "trace"),
        help="uvicorn 日志级别",
    )
    serve.add_argument("--reload", action="store_true", help="开发模式:改动自动重载")
    serve.set_defaults(func=_do_serve)

    # ---- version ----
    ver = sub.add_parser("version", help="打印版本")
    ver.set_defaults(func=_do_version)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI 入口。返回退出码(不直接 sys.exit,便于测试与作为库调用)。"""
    # 必须在 argparse 打印帮助之前:否则 `--help | more` 在英文 Windows
    # 上会因为 locale 编不出中文而抛 UnicodeEncodeError。见 app/core/console.py
    ensure_safe_streams()

    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        return int(args.func(args))
    except BrokenPipeError:
        # 被 `| head` 之类截断:安静退出,不要刷一堆 traceback
        return EXIT_OK
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
