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
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence
from uuid import uuid4

from app.core.console import ensure_safe_streams

#: 退出码:脚本据此判断结果,不要用 1 表示"扫到了风险" —— 那和"出错了"混在一起。
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2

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


def _section(title: str, p: _Painter) -> None:
    print()
    print(p(title, "bold", "cyan"))
    print(p("─" * 60, "dim"))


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

    print()
    print(p(f"{_project_name()} v{_version()}", "bold") + p(f"  ·  {plan}  ·  {domain}", "dim"))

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

    # ---- 数据源 ----
    if sources:
        _section("数据源", p)
        for src in sources:
            ok = bool(getattr(src, "ok", False))
            mark = p("ok  ", "green") if ok else p("fail", "red")
            detail = getattr(src, "detail", "") or ""
            print(
                f"  {mark}  {str(getattr(src, 'name', '?')):<12}"
                f"{_fmt_int(getattr(src, 'count', 0)):>8}  {p(detail, 'dim')}"
            )

    # ---- 外部工具适配层 ----
    _print_enrichment(result.get("enrichment"), p)


def _print_active_scope(scope_info: Any, p: _Painter) -> None:
    """打印主动扫描的授权结论 —— "这一下会不会打到别人家的服务器"。

    三档要说清楚,因为它们的后果差别极大:
      allowlist + 授权 = 会真的发包给这个域;
      allowlist + 未授权 = 一个包都不发(被动结果照旧);
      any = 不检查目标(必须让用户看到,不能默默发生)。
    """
    if not scope_info:
        return
    mode = str(scope_info.get("mode") or "allowlist")
    target = str(scope_info.get("target") or "")
    allow = scope_info.get("allowlist") or []
    authorized = bool(scope_info.get("authorized"))

    _section("主动扫描授权", p)
    if mode == "any":
        print("  " + p("any —— 不检查目标归属(仅在已获书面授权时使用)", "red"))
    elif mode == "off":
        print("  " + p("off —— 主动扫描已被策略关闭", "yellow"))
    elif authorized:
        print(f"  allowlist —— {p(target, 'bold')} 在授权范围内,允许主动扫描")
    else:
        print(
            f"  allowlist —— {p(target, 'bold')} "
            + p("不在授权范围内,本次只做被动测绘", "yellow")
        )
    if allow:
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
        else:
            mark = p("fail", "red")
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
        if getattr(args, "no_sources", False):
            # 只保留 1.0 的三个源。这是"我只想要原来那份结果"时的开关,
            # 也是排查"是不是某个新源把脏数据带进来了"的第一招。
            pairs.append(("PASSIVE_EXTRA_SOURCES", "none"))

        # ---- 主动扫描的授权范围 ----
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
            if authorize:
                # 授权了却不打开主动,等于白授权 —— 用户显然是想打这个域,替他打开。
                pairs.append(("ADAPTER_ACTIVE_ENABLED", "true"))
                if not getattr(args, "route", None):
                    pairs.append(("ADAPTER_ROUTE", "both"))
        if scope_choice:
            pairs.append(("ADAPTER_ACTIVE_SCOPE", scope_choice))

    for key, value in pairs:
        os.environ[key] = str(value)
    if pairs:
        get_settings.cache_clear()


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
    ready_passive = [r for r in passive_rows if r["configured"] and r["selected"]]
    pending = [r for r in passive_rows if not r["configured"]]
    default_off = [
        r for r in passive_rows if r["configured"] and not r["selected"]
    ]
    print()
    print(
        f"  被动冗余源 {len(ready_passive)}/{len(passive_rows)} 在用"
        + (f"(未配 key:{', '.join(r['name'] for r in pending[:8])})" if pending else "")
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

    from app.main import build_payload, scan_domain, settings
    from app.services import export_service

    p = _Painter(_use_color(args))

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

    started = time.time()
    try:
        domain_key, plan_norm, data, degraded, sources = asyncio.run(
            scan_domain(args.domain, args.plan)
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

    finished = time.time()
    payload = build_payload(
        job_id=f"cli-{uuid4().hex[:12]}",
        domain_key=domain_key,
        plan_norm=plan_norm,
        result=data,
        degraded=degraded,
        sources=sources,
        created_at=started,
        finished_at=finished,
        elapsed_ms=int((finished - started) * 1000),
    )

    # stdout 上有导出内容时,摘要让路(判定已在扫描前做过)
    if not args.quiet and not to_stdout:
        _print_summary(payload, sources, p)

    # ---- 导出 ----
    written: List[Path] = []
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
            path = path / export_service.suggested_filename(payload, fmt)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write {path}: {exc}", file=sys.stderr)
            return EXIT_ERROR
        written.append(path)

    # 没指定任何导出时,默认落一份 json 到结果目录(与 API 行为一致)
    if not any(v is not None for v in requests.values()) and not args.no_save:
        content, _mime, _ext = export_service.render("json", payload)
        path = out_dir / export_service.suggested_filename(payload, "json")
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            written.append(path)
        except OSError as exc:
            print(f"warning: cannot write {path}: {exc}", file=sys.stderr)

    if written and not args.quiet:
        _section("已写出", p)
        for path in written:
            print("  " + str(path))

    if degraded and not args.allow_degraded:
        # 数据不可信时不要静默返回 0:CI 里这应该是一次失败
        print(
            "error: result is degraded (backbone sources failed); "
            "pass --allow-degraded to accept it anyway",
            file=sys.stderr,
        )
        return EXIT_ERROR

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
    return EXIT_OK


def _do_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from app.core.config import get_settings
    from app.core.net import PREFERRED_PORTS, bind_or_explain

    settings = get_settings()
    host = args.host or settings.HOST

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

    延迟 import 是因为 `app.services.adapters` 会连带 import 完 19 个适配器模块 ——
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
            "  reconifyx dns example.com\n"
            "  reconifyx serve --port 8000\n"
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
    # ---- 外部工具适配层(1.1.0)----
    scan.add_argument(
        "--active",
        action="store_true",
        help="打开主动扫描(端口 / 探活 / 爬取 / 接管探测)。默认已开,但仍受 --authorize 授权范围约束。",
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
            "只有落在授权范围内的目标才会被主动扫描;出厂值只含官方公开测试靶。"
            "⚠ 只影响本次运行,不会写进 .env。"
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
        choices=("allowlist", "any", "off"),
        help=(
            "主动扫描的授权策略:allowlist(默认,只打授权域)/ off(一律不主动)/ "
            "any(不检查目标 —— 只有你已获书面授权时才用)"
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
        help="完全关闭外部工具适配层(输出与 1.0 一致)",
    )
    scan.add_argument(
        "--no-sources",
        action="store_true",
        help="只跑 1.0 的三个内置被动源,不跑 12 个冗余源",
    )
    scan.add_argument(
        "--no-memory",
        action="store_true",
        help="本轮不读写被动 DNS 记忆库",
    )
    scan.set_defaults(func=_do_scan)

    # ---- tools ----
    tools = sub.add_parser("tools", help="查看外部工具适配层:哪些就绪、哪些没装、怎么装")
    tools.add_argument("--json", action="store_true", help="输出 JSON")
    tools.add_argument(
        "--refresh", action="store_true", help="强制重新探测(默认缓存 5 分钟)"
    )
    tools.add_argument("--no-color", action="store_true", help="禁用 ANSI 颜色")
    tools.set_defaults(func=_do_tools)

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
