"""ReconifyX —— 本地自部署的攻击面管理(ASM)平台。

一个输入口(主域名),三条逐渐加深的管线(Basic / Pro / Ultra),统一输出
"资产清单 + 邮件伪造风险 + 子域名接管风险 + 风险总账 + 与上次扫描的差异"。

本模块只做**编排**,不实现任何检测逻辑:
    basic.py            被动子域名发现(证书透明度 + FOFA)
    dns_service.py      主域 DNS 情报
    probe_service.py    高并发 HTTP 探活(+ 安全响应头)
    tls_service.py      TLS 证书情报
    audit_service.py    SPF / DMARC 邮件伪造审计
    takeover_service.py 子域名接管检测(CNAME × 正文指纹)
    risk_service.py     把以上发现汇成风险分
    diff_service.py     与上一次扫描的集合差异
    export_service.py   JSON / CSV / Markdown 导出

编排层要解决的四件事:
  1) **延迟**:Pro/Ultra 的三条支线(HTTP 探活 / DNS 审计 / DNS 扇出)必须并发,
     墙钟取 max 而不是求和;发现层的 DNS 情报与子域名发现也要并发。
  2) **上游抖动**:stale-while-revalidate 缓存 + single-flight 合并并发请求 +
     降级快照永远判 STALE(立刻返回 + 后台刷新)。
  3) **长任务**:POST /scan 毫秒级返回 job_id,客户端轮询;job 有 TTL 与淘汰策略。
  4) **安全边界**:域名校验、落盘文件名消毒、可选 API Key、每 IP 限流。
"""

import asyncio
import json
import logging
import os
import re
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4

from fastapi import FastAPI, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response

from app.core import cache, i18n
from app.core import depth as depth_profile
from app.core.config import Settings, get_settings
from app.core.domain import normalize_domain
from app.core.guards import TokenBucket, api_key_ok, requires_guard, requires_rate_limit
from app.core.history import HistoryStore
from app.core.jobs import COMPLETED, FAILED, QUEUED, RUNNING, Job, job_store
from app.core.loop_hygiene import quiet_windows_reset_noise
from app.core.metrics import METRICS, normalize_path, observe_request, render_text
from app.core.singleflight import SingleFlight
from app.schemas.scan import (
    ApiMeta,
    BatchScanAccepted,
    BatchScanCreate,
    DepthCapability,
    DnsIntel,
    HistoryEntry,
    PlanCapability,
    PlanNotAvailableResponse,
    ProScanData,
    ProScanResponse,
    ScanData,
    ScanDiff,
    ScanInfo,
    ScanJobAccepted,
    ScanJobCreate,
    ScanJobStatus,
    ScanModes,
    ScanResponse,
    SourceHealth,
    UltraScanData,
    UltraScanResponse,
    modes_from_choice,
    utcnow_iso,
)
from app.services import (
    audit_service,
    basic,
    diff_service,
    dns_service,
    export_service,
    probe_service,
    risk_service,
    takeover_service,
)

# 外部工具适配层(1.1.0)—— 只做"调用工具 + 合并结果",不改本模块的编排结构。
# 设计见 docs/ADAPTERS.md,pipeline 里的每个 augment_* 都保证不抛异常。
from app.services.adapters import dns_memory as adapter_dns_memory
from app.services.adapters import pipeline as adapter_pipeline
from app.services.adapters import preflight as adapter_preflight
from app.services.adapters import scope as adapter_scope

# 深度情报层(1.1.9)—— 资产清单 / 主机型号 / IP 画像 / 域名注册。
# 各子模块互不认识,只由本模块编排(见 app/services/deep/__init__.py 的分工说明)。
from app.services.deep import active as deep_active
from app.services.deep import inventory as deep_inventory
from app.services.deep import ip_intel as deep_ip_intel
from app.services.deep import resolve as deep_resolve
from app.services.deep import whois as deep_whois
from app.services.deep import wildcard as deep_wildcard

settings = get_settings()

logger = logging.getLogger("reconifyx")

if not logging.getLogger().handlers:
    # 只在没有任何 handler 时配置(uvicorn / pytest 各自会配),避免重复输出
    logging.basicConfig(
        level=getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )

# httpx / httpcore 默认每条请求打一条 INFO。一次 Ultra 扫描可能有上千次请求,
# 这些"HTTP Request: GET ..."会淹没真正要看的东西(CLI 的 stderr、服务端日志都是)。
# 协议层细节只在 LOG_LEVEL=debug 时才放开。
if settings.LOG_LEVEL.upper() != "DEBUG":
    for _noisy in ("httpx", "httpcore"):
        logging.getLogger(_noisy).setLevel(logging.WARNING)

# 后台刷新去重:同一缓存键同时只跑一个刷新任务,避免 stale 命中风暴打爆上游。
# 注意这与 single-flight 是两道不同的闸:这里是"别开新任务",single-flight 是
# "开了也合流"。两者叠加才能保证上游只会看到一次请求。
_refreshing: set[str] = set()
# 后台刷新冷却:键 → 下次允许拉起刷新的时刻。
#
# 只靠 _refreshing 只能挡住"同时",挡不住"接连" —— 一个降级快照是以 fresh_ttl=0
# 存的,它永远判 STALE,于是**每一次**读请求都会再拉起一次全量刷新。用脚本轮询
# /debug/scan 就等于持续重扫:crt.sh、CertSpotter、15 个被动源全部重复打一遍,
# 而这正是 single-flight 当初要解决的问题。加一个最小间隔把"每次"变成"最多这么频繁"。
_refresh_after: Dict[str, float] = {}
_REFRESH_MIN_INTERVAL_SECONDS = 120.0

# 后台任务强引用集合。asyncio 文档明确要求保存 create_task 的返回值:事件循环
# 只持有弱引用,任务在等待 I/O 时可能被 GC 回收,表现成"后台刷新偶发不执行"。
_tasks: set[asyncio.Task] = set()

# single-flight:发现层一把,完整管线各一把(键都带计划前缀,互不干扰)
_discovery_sf = SingleFlight()
_pipeline_sf: Dict[str, SingleFlight] = {
    "basic": SingleFlight(),
    "pro": SingleFlight(),
    "ultra": SingleFlight(),
}

# 扫描历史(SQLite)。所有方法在 history 未就绪时都是安全空操作。
history = HistoryStore(
    path=settings.HISTORY_DB_PATH,
    enabled=settings.HISTORY_ENABLED,
    max_per_domain=settings.HISTORY_MAX_SCANS_PER_DOMAIN,
)

# 每 IP 令牌桶
_limiter = TokenBucket(settings.RATE_LIMIT_PER_MINUTE, settings.RATE_LIMIT_BURST)


# ==================== 小工具 ====================


def _spawn(coro) -> asyncio.Task:
    """创建后台任务并登记强引用,任务结束后自动注销。"""
    task = asyncio.create_task(coro)
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    return task


def _cfg(cfg: Optional[Settings] = None) -> Settings:
    """本次扫描生效的配置。

    ``None`` = 进程级 ``settings``(老调用方、脚本、测试打补丁都还能生效)。
    深度扫描传进来的是一份**配置副本**(见 `app/core/depth.py`),它只放大预算,
    不改全局单例 —— 两个不同深度的扫描并发跑时各看各的,不会互相污染。

    为什么要把它做成显式参数而不是"在入口改一下全局":改全局在单进程里就是改所有
    并发请求的配置,而且改法是**静默**的:普通档那一轮的报告会写着 normal,预算却是
    深度档的。那种 bug 不会报错,只会让某次扫描莫名其妙慢五倍。
    """
    return settings if cfg is None else cfg


def _discovery_key(domain_key: str, cfg: Settings) -> str:
    """被动发现层的缓存/合流键。

    深度档必须与普通档分开:两边解析的子域数量差一个数量级(1200 vs 5000),
    共用一份缓存等于让先跑的那一次决定后一次看到什么 —— 用户点了"深度扫描",
    秒回到一份只解析了 1200 个名字的旧结果,而报告上明明写着 deep。
    """
    if depth_profile.depth_of(cfg) == depth_profile.DEEP:
        return f"{domain_key}::deep"
    return domain_key


def _plan_display(plan_norm: str) -> str:
    """计划键 → 对外展示的计划名。

    1.1.7 起它也可能收到**带后缀**的键(`pro-passive` / `ultra-active` / 1.1.10 的
    `pro-deep` / `pro-passive-deep`) —— 历史库按 `plan_key` 存,`/history` 直接把库里
    那列丢进来。不认这种形式的话,一条"Pro 只被动"的历史记录会被兜底成 Basic,
    而那正是最容易让人得出"历史记错了"的显示错误。

    后缀可能有多个(模式 + 深度),所以按 `-` 逐段识别,不能只看第一段 —— 1.1.7 的
    写法是 ``raw.partition("-")``,遇到 `pro-passive-deep` 会把 tag 读成
    "passive-deep",然后就地显示成"Pro（仅主动）",正好说反。
    """
    raw = (plan_norm or "").strip().lower()
    base, _, rest = raw.partition("-")
    name = {
        "basic": settings.PLAN_BASIC,
        "pro": settings.PLAN_PRO,
        "ultra": settings.PLAN_ULTRA,
    }.get(base, settings.PLAN_BASIC)
    tags = [t for t in rest.split("-") if t] if rest else []
    marks: List[str] = []
    if depth_profile.DEEP in tags:
        marks.append("深度")
    if "passive" in tags:
        marks.append("仅被动")
    elif "active" in tags:
        marks.append("仅主动")
    if not marks:
        return name
    return f"{name}（{' · '.join(marks)}）"


def _valid_plans() -> Tuple[str, ...]:
    return (
        settings.PLAN_BASIC.lower(),
        settings.PLAN_PRO.lower(),
        settings.PLAN_ULTRA.lower(),
    )


def _resolve_modes(plan_norm: str, modes: Optional[ScanModes]) -> ScanModes:
    """没传 modes = **跟随计划**(与 1.1.6 完全一致):Basic 只被动,Pro/Ultra 两段全跑。

    为什么默认值必须是"跟随计划"而不是"两个都选":CLI 的 `scan` 默认 `-p basic`,
    如果默认两个都选,一次 `reconifyx scan example.com` 就会开始向目标发 HTTP ——
    一个升级包不该悄悄改变**默认出网行为**。只有调用方明确勾了主动,才改变它。
    """
    if modes is not None:
        return modes
    return ScanModes(passive=True, active=plan_norm != "basic")


def _modes_tag(modes: Optional[ScanModes]) -> str:
    """缓存/历史键里的模式段。**没传 modes 时为空**(继续用 1.1.6 的键)。

    注意这里看的是"调用方有没有明确点过",而不是 `_resolve_modes` 的结果:
    老调用方(不传 modes、plan=basic)本来就在用裸域名键写缓存与历史,
    升级后必须继续命中同一份,否则第一次 CLI 扫描会凭空多出一条历史基线。
    """
    return modes.tag() if modes is not None else ""


def _plan_cache_key(
    domain_key: str,
    plan_norm: str,
    modes: Optional[ScanModes] = None,
    depth: Optional[str] = None,
) -> str:
    """缓存键 = [深度:][模式:]计划前缀 + 域名。

    模式段(1.1.7)只在**只选了一种探测方式**时出现。这不是省钱,是正确性:
    "Ultra 全量"和"Ultra 只被动"是两份内容完全不同的结果,共用同一个键会让
    后跑的那一次把前一次覆盖掉 —— 用户第二次打开页面看到的是 0 个存活主机,
    而他在十分钟前明明看到过 300 个。

    深度段(1.1.10)同理,而且更隐蔽:深度档只是"同一个计划跑得更狠",两次结果
    的子域集合可能一模一样,**只有清单里 unchecked 的数量不同**。共用键的表现是
    "点了深度扫描,秒出结果,清单里还有 3800 个未查" —— 而那正是深度档要解决的问题。

    "两个都选"与"没传 modes"继续沿用 1.1.6 的键;**普通档也沿用 1.1.9 的键**:
    升级不该让旧缓存与历史基线失效。
    """
    depth_tag = "deep:" if (depth or "").strip().lower() == depth_profile.DEEP else ""
    tag = _modes_tag(modes)
    prefix = ""
    if plan_norm == "pro":
        prefix = "pro::"
    elif plan_norm == "ultra":
        prefix = "ultra::"
    return f"{depth_tag}{tag}:{prefix}{domain_key}" if tag else f"{depth_tag}{prefix}{domain_key}"


def _plan_key(
    plan_norm: str, modes: Optional[ScanModes] = None, depth: Optional[str] = None
) -> str:
    """(计划, 模式, 深度) 的可读复合键:任务去重、历史快照、落盘文件名都用它。

    为什么历史也要分开:被动那一轮的子域清单和"两个都跑"那一轮**可能一样长**,
    但存活主机数差几百个。混在同一条历史线上,下一次日常巡检的 diff 会报出
    "300 个存活 URL 消失了" —— 一个纯粹由用户自己的操作方式造成的假警报,
    掉进最不该有噪声的"变化监控"里。

    深度档单独一条历史线(1.1.10)也是同一个道理:它解析的主机名多得多,和普通档
    放在一起 diff,会把"这次多查了 3000 个名字"报成"突然多了 3000 个资产"。
    """
    tag = _modes_tag(modes)
    parts = [plan_norm] + ([tag] if tag else [])
    if (depth or "").strip().lower() == depth_profile.DEEP:
        parts.append("deep")
    return "-".join(parts)


def _effective_plan(
    plan_norm: str, modes: Optional[ScanModes]
) -> Tuple[str, Optional[str]]:
    """勾了主动探测、但计划本身没有主动阶段 → 升到 Pro。

    Basic 是纯被动计划(见 `_runner_for`),它没有"主动档"可跑。三种处理都不理想,
    这里选了第三种:

      1) 静默忽略勾选 —— 用户看着"主动探测"打着勾,结果一个包都没发;
      2) 报错退回 —— 他却得回到上面重选计划,而他刚刚才选过;
      3) **升到 Pro 并在结果里如实写明** —— 本次按 Pro 执行,`plan_requested`
         保留他点的那个;前端的弹窗在提交**之前**就会把这件事写出来。

    返回 ``(生效计划, 原计划或 None)``;没有升级时第二项为 None。

    注意 `modes is None`(跟随计划)时**不会**升级:那种情况下 Basic 本来就只有
    被动,没有"勾了主动却没处跑"这件事。
    """
    if modes is not None and modes.active and plan_norm == "basic":
        return "pro", plan_norm
    return plan_norm, None


def _probe_coverage_note(
    total: int,
    complete: bool,
    blocked: str = "",
    filtered: str = "",
    cfg: Optional[Settings] = None,
) -> str:
    cfg = _cfg(cfg)
    if blocked:
        return f"Active probing skipped: {blocked}"
    cap = cfg.PRO_MAX_PROBE_TARGETS
    if complete:
        head = f"Full coverage: probed all {total} targets (cap {cap})."
    else:
        head = (
            f"Partial coverage: cap {cap} targets — probed the first {cap} of {total} "
            f"({total - cap} skipped). Raise the cap or re-query for full coverage."
        )
    return f"{head} {filtered}".strip() if filtered else head


# ==================== 深度情报编排(1.1.9) ====================


def _deep_enabled(cfg: Optional[Settings] = None) -> bool:
    cfg = _cfg(cfg)
    return bool(getattr(cfg, "DEEP_SCAN_ENABLED", True))


async def _lookup_whois(domain_key: str, cfg: Optional[Settings] = None):
    cfg = _cfg(cfg)
    if not _deep_enabled(cfg) or not getattr(cfg, "DEEP_WHOIS_ENABLED", True):
        return None
    try:
        return await deep_whois.lookup(domain_key, cfg)
    except Exception:  # noqa: BLE001 - 注册信息是增强,不能影响主流程
        logger.warning("whois lookup failed for %s", domain_key, exc_info=True)
        return None


async def _ip_intel_pass(
    resolutions: Dict[str, Any], assets: List[Any], cfg: Optional[Settings] = None
) -> Dict[str, Any]:
    cfg = _cfg(cfg)
    if not _deep_enabled(cfg) or not getattr(cfg, "DEEP_IP_INTEL_ENABLED", True):
        return {}

    weight: Dict[str, int] = {}
    for res in (resolutions or {}).values():
        if not getattr(res, "resolved", False):
            continue
        for ip in getattr(res, "ips", []) or []:
            weight[ip] = weight.get(ip, 0) + 1
    ordered = [ip for ip, _n in sorted(weight.items(), key=lambda kv: (-kv[1], kv[0]))]
    for asset in assets or []:
        ip = str(getattr(asset, "ip", "") or "")
        if ip and ip not in weight:
            ordered.append(ip)

    if not ordered:
        return {}
    try:
        return await deep_ip_intel.collect(ordered, cfg)
    except Exception:  # noqa: BLE001 - 画像失败只是少几列,不能毁掉扫描
        logger.warning("ip intel pass failed", exc_info=True)
        return {}


def _build_inventory(
    domain_key: str,
    subdomains: List[str],
    assets: List[Any],
    resolutions: Dict[str, Any],
    intel: Dict[str, Any],
    host_sources: Dict[str, List[str]],
    resolve_note: str,
    cfg: Optional[Settings] = None,
) -> Optional[Any]:
    """组装资产清单。任何异常都退化回 None(老的四张表照常可用)。"""
    cfg = _cfg(cfg)
    if not _deep_enabled(cfg):
        return None
    try:
        return deep_inventory.build(
            domain=domain_key,
            subdomains=subdomains,
            assets=assets,
            live_assets=[],
            resolutions=resolutions,
            ip_intel=intel,
            host_sources=host_sources,
            resolve_note=resolve_note,
            settings=cfg,
        )
    except Exception:  # noqa: BLE001 - 清单是增强层,坏了也得先把子域清单交出去
        logger.warning("inventory build failed for %s", domain_key, exc_info=True)
        return None


async def _inventory_for_active_only(
    domain_key: str, cfg: Optional[Settings] = None
) -> Optional[Any]:
    cfg = _cfg(cfg)
    if not _deep_enabled(cfg):
        return None
    resolutions, resolve_note = await deep_resolve.resolve_hosts(
        [domain_key], domain_key, cfg, budget=3.0
    )
    intel = await _ip_intel_pass(resolutions, [], cfg)
    inventory = _build_inventory(
        domain_key,
        [domain_key],
        [],
        resolutions,
        intel,
        {domain_key: ["user-input"]},
        resolve_note,
        cfg=cfg,
    )
    if inventory is not None:
        inventory.note = (
            (inventory.note or "")
            + "; passive discovery was not run in this scan (active only): "
            "only the submitted domain was resolved, so the asset list has one row"
        ).strip("; ")
    return inventory


def _probe_targets(
    targets: List[str], inventory_in: Optional[Any]
) -> Tuple[List[str], str]:
    """从"所有发现的子域"收敛出"真的值得探活的那批"。

    1.1.8 的实测:example.com 的 5503 个子域里只有 3 个能解析出 IP,而探活对着
    全部 1000 个挨个发连接 —— 79.8 秒换回 0 条结果。那 79 秒不是"网络慢",
    是**对不存在的主机做 TCP 握手**。

    现在只探"本轮解析到 IP"的那批(顺序已经是按情报丰富度排好的)。四条边界:

      - 清单里一个 resolved 都没有 → **退回全量**。解析整体失败时按解析结果过滤,
        等于把整次主动扫描变成空转,而读者只会看到"存活 0";
      - 清单为空(只主动那一轮 / 深度层关掉)→ 原样返回,行为与 1.1.8 一致;
      - 通配行(status=wildcard)天然被排除:它解析得出来,但不构成一台机器(2.0);
      - 返回的第二个值是给报告用的说明,它必须能回答"那 5000 个名字去哪了"。
        所以被挡掉的名字要**按原因分开数**:以前一律写 "no A record",而通配合成
        的名字明明有 A 记录 —— 那句话是假的,读者会照着它去查解析器。
    """
    if inventory_in is None or not getattr(inventory_in, "rows", None):
        return list(targets), ""
    by_status = {row.host: row.status for row in inventory_in.rows}
    if set(by_status.values()) <= {"unchecked"}:
        # 这一轮压根没做解析(只勾主动 / 解析器起不来):按解析结果过滤等于空转,
        # 所以原样返回,也不写说明 —— 没有发生过的过滤不值得在报告里占一句。
        return list(targets), ""
    resolved = [host for host in targets if by_status.get(host) == "resolved"]
    skipped = len(targets) - len(resolved)

    # 按原因分桶。三个桶加起来必须等于 skipped,否则说明清单里有我们没算过的状态
    # (例如以后再加第六态)—— 那种时候宁可把差额单独说出来,也不要让数字对不上。
    counts = {"resolved": 0, "wildcard": 0, "no_record": 0, "unchecked": 0, "other": 0}
    for host in targets:
        status = by_status.get(host) or "missing"
        if status == "resolved":
            counts["resolved"] += 1
        elif status == "wildcard":
            counts["wildcard"] += 1
        elif status in ("unresolved", "nxdomain"):
            counts["no_record"] += 1
        elif status == "unchecked":
            counts["unchecked"] += 1
        else:
            counts["other"] += 1

    if not resolved and counts["wildcard"]:
        # 全都解析成了通配名(2.0)。这时**不能**走下面那条"退回全量"的兜底:
        # 那些名字确实解析得出来,只是每个名字都解析到同一批地址 —— 探它们
        # 等于对同一个 IP 发几千次握手,而那也是兜底本来想避免的事。
        return [], (
            f"all {counts['wildcard']} resolvable name(s) were synthesized by a wildcard zone, "
            "so there was nothing distinct to probe"
        )

    if not resolved:
        return list(targets), (
            "no discovered host resolved to an IP, so every name was probed "
            "(that is usually a resolver problem, not a target problem)"
        )

    note = (
        f"Targets narrowed to {len(resolved)} host(s) known to resolve; "
        f"{skipped} name(s) were not probed"
    )
    reasons: List[str] = []
    if counts["wildcard"]:
        reasons.append(f"{counts['wildcard']} synthesized by a wildcard zone")
    if counts["no_record"]:
        reasons.append(f"{counts['no_record']} with no A record")
    if counts["unchecked"]:
        reasons.append(f"{counts['unchecked']} not checked this round")
    if counts["other"]:
        reasons.append(f"{counts['other']} without a usable status")
    if reasons:
        note += " (" + ", ".join(reasons) + ")"
    if counts["unchecked"]:
        # 只有"没查到"才是调 INVENTORY_MAX_RESOLVE 能解决的;通配与无记录调它没用。
        note += " (raise INVENTORY_MAX_RESOLVE to check more names)"
    return resolved, note


async def _wildcard_discover(
    hosts: List[str],
    domain_key: str,
    cfg: Optional[Settings] = None,
    *,
    known: Optional[Any] = None,
    limit: Optional[int] = None,
) -> Any:
    """泛解析探测(2.0)。**这个函数不会抛异常**:探测失败只意味着"没有通配结论",
    不能让整次发现失败(清单会退化成 1.1.10 的样子,但仍然可用)。"""
    report = known if known is not None else deep_wildcard.WildcardReport()
    try:
        cfg = _cfg(cfg)
        if not _deep_enabled(cfg) or not bool(getattr(cfg, "WILDCARD_ENABLED", True)):
            return report
        return await deep_wildcard.discover(hosts, domain_key, cfg, known=report, limit=limit)
    except Exception:  # noqa: BLE001 - 增强层失败不该拖垮主流程
        logger.warning("wildcard probe failed for %s", domain_key, exc_info=True)
        return report


def _apply_wildcard(
    resolutions: Dict[str, Any],
    report: Any,
    host_sources: Dict[str, List[str]],
    cfg: Optional[Settings] = None,
) -> Dict[str, int]:
    """把通配结论写回解析结果。纯内存计算,失败不影响清单(只是少了降级)。"""
    cfg = _cfg(cfg)
    profiles = getattr(report, "profiles", None) or {}
    if not profiles:
        return {}
    try:
        return deep_wildcard.apply(
            resolutions, profiles, sources=host_sources, settings=cfg
        )
    except Exception:  # noqa: BLE001
        logger.warning("wildcard apply failed", exc_info=True)
        return {}


async def _deep_active_phase(
    inventory: Optional[Any],
    live_assets: List[Any],
    assets: List[Any],
    blocked: str,
    discovered: int = 0,
    cfg: Optional[Settings] = None,
) -> Optional[Any]:
    """主动深度:横幅 + SNMP + 型号识别,并把证据补进清单。

    只在该跑的时候跑:未授权(`blocked` 非空)时一个包都不发,也不假装跑过 ——
    清单上的 device_note 会如实写"没有开放端口证据",而 `Inventory.note` 会写明
    这一轮跳过了主动深度。
    """
    cfg = _cfg(cfg)
    if not _deep_enabled(cfg):
        return inventory
    if blocked:
        if inventory is not None:
            inventory.note = (
                (inventory.note or "")
                + f"; active depth skipped: {blocked}"
            ).strip("; ")
        return inventory
    if inventory is None:
        return None

    intel = dict(getattr(inventory, "ip_intel", {}) or {})
    alive = deep_active.live_hosts(live_assets)
    banner_on = bool(getattr(cfg, "DEEP_BANNER_ENABLED", True))
    ports = deep_active.ports_by_ip(inventory.rows, assets, intel, cfg) if banner_on else {}
    candidates = (
        deep_active.candidate_ips(inventory.rows, ports, alive, cfg) if ports else []
    )

    # SNMP 目标:活着的主机,或已知挂着端口的 IP —— 但**剔掉 CDN / 云厂商的地址**。
    # 那些地址是别人的边缘节点,既不会回 SNMP,也不可能是"目标主机";
    # 对它们发 25 个 UDP 包只会白等 3 秒,再把"没响应"写进报告。
    live_ips: List[str] = []
    for row in inventory.rows:
        if not row.ips:
            continue
        if row.host not in alive and not row.ports:
            continue
        for ip in row.ips:
            info = intel.get(ip)
            if info is not None and getattr(info, "cloud", None):
                continue
            if ip not in live_ips:
                live_ips.append(ip)

    services_by_ip: Dict[str, Any] = {}
    snmp_by_ip: Dict[str, str] = {}
    notes: List[str] = []
    if candidates or live_ips:
        # 两条线并发:横幅(TCP)与 SNMP(UDP)互不依赖,串行等于白等一轮。
        tasks = []
        if candidates:
            tasks.append(
                deep_active.collect_services(candidates, ports, cfg)
            )
        if live_ips and getattr(cfg, "DEEP_SNMP_ENABLED", True):
            tasks.append(deep_active.collect_snmp(live_ips, cfg))
        results = await asyncio.gather(*tasks, return_exceptions=True)
        idx = 0
        if candidates:
            result = results[idx] if idx < len(results) else None
            idx += 1
            if isinstance(result, tuple):
                services_by_ip, note = result
                if note:
                    notes.append(note)
        if len(tasks) > idx:
            result = results[idx] if idx < len(results) else None
            if isinstance(result, tuple):
                snmp_by_ip, note = result
                if note:
                    notes.append(note)

    services_by_host = deep_active.host_keyed(services_by_ip, inventory.rows)
    snmp_by_host = deep_active.host_keyed(snmp_by_ip, inventory.rows)
    try:
        enriched = deep_active.enrich_inventory(
            inventory,
            live_assets=live_assets,
            services_by_host=services_by_host,
            snmp_by_host=snmp_by_host,
            intel=intel,
            settings=cfg,
        )
    except Exception:  # noqa: BLE001 - 补细节失败不该毁掉已算好的清单
        logger.warning("inventory enrichment failed", exc_info=True)
        return inventory
    if enriched is not None and notes:
        enriched.note = (enriched.note or "") + "; " + "; ".join(notes)
    # 主动工具(httpx / katana / gau 等)可能在清单已经组装完之后又发现新的主机名。
    # 那时报告里会同时出现"子域名 5,961"与"资产清单 5,507" —— 两个数字并列却没人
    # 解释,读者只能怀疑其中一个是 bug。所以差多少就写多少。
    if enriched is not None and discovered and enriched.total < discovered:
        missing = discovered - enriched.total
        enriched.note = (
            (enriched.note or "")
            + f"; {missing} name(s) were discovered by active tools after the inventory "
            "was built, so they are not listed here"
        ).strip("; ")
    return enriched


def _epoch_to_iso(ts: Optional[float]) -> Optional[str]:
    """epoch 秒转 ISO 字符串,与 utcnow_iso() 同风格(UTC + Z 后缀)。"""
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).replace(tzinfo=None).isoformat() + "Z"


def _error(
    status: int,
    message: str,
    headers: Optional[Dict[str, str]] = None,
    **extra: Any,
) -> JSONResponse:
    """统一的错误响应体。前端与 CLI 都靠 ``message`` 字段拿人读文案。"""
    content: Dict[str, Any] = {"status": "error", "message": message}
    content.update(extra)
    return JSONResponse(status_code=status, content=content, headers=headers)


# ==================== 缓存写入策略 ====================


async def _store_cached(key: str, payload: Any, degraded: bool) -> None:
    """把结果写进缓存,并区分"完整快照"与"降级快照"。

    降级快照(骨干源全挂)不是没用:它比"接口失败"好,也比"故障期间每个请求都重打
    一遍上游"好。但它不该在 12 小时内被当成权威结果。所以:
      - 用 ``fresh_ttl=0`` 存 → 立刻判 STALE:本次能秒回给用户,同时触发后台刷新;
      - 若已有一份**完整**快照,不覆盖(拿残缺结果盖掉好数据是纯粹的倒退)。

    1.1.4 把第二句的判断从"只挡 FRESH"扩到"挡 FRESH 与 STALE":12 小时~7 天窗口
    里的旧快照仍然是完整的,一次上游抖动就把它换成降级数据之后,再也拿不回那一份。
    而"先返回旧的完整数据"正是 stale 机制存在的全部理由 —— 只保护 FRESH 等于说
    "我承诺保留好数据,但只在它还很新的时候"。
    """
    if degraded:
        _state, existing = await cache.get_with_state(key)
        if isinstance(existing, tuple) and len(existing) >= 2 and not existing[1]:
            return
        await cache.set(key, payload, fresh_ttl=0)
    else:
        await cache.set(key, payload)


# ==================== 三条管线 ====================


def _still_present(hosts: Optional[List[str]], final: List[str]) -> List[str]:
    """只保留仍然出现在最终清单里的主机,并保持原顺序。

    为什么要过滤:被动层的"单源证据"账本是在适配器之前算出来的。适配器(或去噪)
    之后清单可能变了 —— 一个已经不在清单里的主机如果还留在"弱证据"里,报告就会
    声称一个本次并不存在的资产证据薄弱,那是自相矛盾。
    """
    if not hosts:
        return []
    keep = set(final or [])
    return [host for host in hosts if host in keep]


async def _run_discovery(domain_key: str, cfg: Optional[Settings] = None):
    cfg = _cfg(cfg)
    replaced_by = await adapter_pipeline.builtin_replacement(cfg)

    # 出参字典:basic.discover 会把"每台主机被哪些源看到"填进来(1.1.9 资产清单的来源列)。
    host_sources: Dict[str, List[str]] = {}

    # 域名注册信息(RDAP / WHOIS)与子域发现完全独立,放进同一个 gather 等于免费。
    (
        (subdomains, assets, degraded, sources, single_source),
        dns_intel,
        whois_info,
    ) = await asyncio.gather(
        basic.discover(
            domain_key,
            cfg,
            skip_backbone_sources=bool(replaced_by),
            host_sources=host_sources,
        ),
        dns_service.collect(domain_key, cfg),
        _lookup_whois(domain_key, cfg),
    )

    if replaced_by:
        # 如实登记"内置源这次没跑,由谁替代" —— 用户看清单时必须知道数据来自谁
        sources = list(sources or []) + [
            SourceHealth(
                name="builtin-subdomains",
                ok=False,
                count=0,
                detail=f"replaced by adapter: {replaced_by}",
            )
        ]

    # 深度被动第一段:主机名解析在**适配器跑的同时**进行。
    # 为什么能并行:适配器只往清单里加名字,而"名字 -> IP"的解析与名字有多少个无关。
    # 让它串在适配器后面,等于把解析预算与适配器的 20~60 秒叠成两次串行等待。
    resolve_task: Optional[asyncio.Task] = None
    wildcard_task: Optional[asyncio.Task] = None
    if _deep_enabled(cfg):
        resolve_task = asyncio.create_task(
            deep_resolve.resolve_hosts(subdomains, domain_key, cfg)
        )
        # 泛解析探测(2.0)与解析并行:它只发 100 次 A 查询(约 0.5~1 秒),而解析
        # 要跑好几秒。串在解析前面等于白加一次等待。用当前这批名字算候选父域 ——
        # 第一段看到的父域通常已经覆盖了最有价值的那几个(apex 一定是其中一个)。
        wildcard_task = asyncio.create_task(_wildcard_discover(subdomains, domain_key, cfg))

    enrichment, subdomains, assets, sources, degraded = await adapter_pipeline.augment_passive(
        domain_key, subdomains, assets, degraded, sources, cfg
    )

    inventory = None
    if resolve_task is not None:
        resolutions, resolve_note = await resolve_task
        report = await wildcard_task if wildcard_task is not None else None
        # 适配器后加进来的主机补一轮解析(通常几十个)。这是唯一一次二次解析:
        # 它们本来就是"另一条通道"的产物,不值得为它们再开一次 8 秒预算。
        delta = [host for host in subdomains if host not in resolutions]
        if delta:
            # 第二轮也要有自己的说明。早先这里写的是 "+N name(s) ... were checked",
            # 而 N 是**返回的条数**(含没轮到的 unchecked)—— 实测 example.com 时
            # 报告上出现"of 4 host(s)"与"+5000 were checked"并存,两句话互相否认。
            second_budget = max(1.0, float(cfg.INVENTORY_RESOLVE_BUDGET_SECONDS) / 3)
            # 深度档给第二次解析**全额**预算(1.1.10)。1.1.9 的 1/3 是因为当时
            # "适配器后加进来的主机通常几十个",不值得再开一次完整预算。实测
            # example.com 深度档时这条不成立了:第一轮只看到 584 个名字(它先跑,
            # 适配器还在出数据),第二轮面对的是**剩下 5000 个** —— 用 8.3 秒的零头
            # 去查 5000 个名字,结果就是清单里还挂着 3532 个"未查",而那正是用户
            # 选深度档想消灭的东西。所以深度档把 INVENTORY_RESOLVE_BUDGET_SECONDS
            # 原样再给一次;普通档保持 1/3 不变(1.1.9 行为不动的承诺)。
            if depth_profile.depth_of(cfg) == depth_profile.DEEP:
                second_budget = max(
                    second_budget, float(cfg.INVENTORY_RESOLVE_BUDGET_SECONDS)
                )
            # 第二轮同时补采通配父域(2.0):1.1.9 实测的 5504 个名字里,绝大多数是
            # dns-memory 在适配器阶段才补进清单的 —— 第一段探测压根没见过它们,
            # 也就没机会发现 `*.dev.example.com` 这类中层通配。这里只补采**新**父域
            # (known 里已有的跳过),上限 WILDCARD_REFINE_PARENTS,最多 6×5 次查询。
            # 两件事互不依赖,所以一起等:谁先跑完都不影响另一个的结论。
            (extra, extra_note), report = await asyncio.gather(
                deep_resolve.resolve_hosts(delta, domain_key, cfg, budget=second_budget),
                _wildcard_discover(
                    delta,
                    domain_key,
                    cfg,
                    known=report,
                    limit=int(getattr(cfg, "WILDCARD_REFINE_PARENTS", 6) or 6),
                ),
            )
            resolutions.update(extra)
            resolve_note = f"{resolve_note}; second pass over {len(delta)} later name(s): {extra_note}"

        # 通配判定写回解析结果(2.0)。**必须在 _ip_intel_pass 与清单之前**:降级
        # 之后这些名字不再算"解析到 IP 的主机",IP 画像的权重、`_probe_targets`
        # 的收敛、清单的五个计数都跟着它们走。
        stats = _apply_wildcard(resolutions, report, host_sources, cfg)
        wildcard_note = deep_wildcard.note(
            report if report is not None else deep_wildcard.WildcardReport(), stats
        )
        # 用列表拼而不是 f"{resolve_note}; {extra}":resolve_note 可能为空(解析器
        # 起不来 / 一个名字都没有),那会在报告里留下一个孤零零的 "; " 开头。
        resolve_note = "; ".join(part for part in (resolve_note, wildcard_note) if part)

        intel = await _ip_intel_pass(resolutions, assets, cfg)
        # 来源补白:走到这里仍没有来源记录的主机,来自**被动发现之后**才出现的那两条通道:
        # 外部工具适配器,或被动 DNS 记忆库(上一轮见过、这一轮所有源都没给出)。
        # 两者对读者的意义完全不同,所以按实际是哪一条来标注 —— 一律写 "adapter"
        # 会让"这 5000 个名字是记忆库补回来的"被读成"某个工具刚发现的"。
        memory = getattr(enrichment, "dns_memory", None) if enrichment is not None else None
        recalled = int(getattr(memory, "recalled", 0) or 0) if memory is not None else 0
        later_label = "dns-memory" if recalled else "adapter"
        for host in subdomains:
            host_sources.setdefault(host, [later_label])
        inventory = _build_inventory(
            domain_key,
            subdomains,
            assets,
            resolutions,
            intel,
            host_sources,
            resolve_note,
            cfg=cfg,
        )
        # 被动阶段也做一次型号推断:InternetDB 的 `cpe:/h:` 本来就落在 intel 里,
        # 那是**别人扫到的硬件指纹**,不需要我们向目标发一个包。不做的话,Basic 的
        # 清单里"型号"一列永远是空的 —— 而这一列是用户最想先看到的东西。
        if inventory is not None:
            inventory = deep_active.enrich_inventory(
                inventory,
                live_assets=[],
                intel=intel,
                settings=cfg,
                active=False,
            )

    data = ScanData(
        total_found=len(subdomains),
        subdomains=subdomains,
        # 适配器可能刚补进新子域:那些是"另一条通道"的产物,既不在单源证据账本里,
        # 也不该被它牵连。所以这里按最终清单过滤一遍,而不是原样带过去。
        single_source_subdomains=_still_present(single_source, subdomains),
        total_assets=len(assets),
        assets=assets,
        dns=dns_intel,
        enrichment=enrichment,
        whois=whois_info,
        inventory=inventory,
    )
    data.risk = risk_service.assess(data)
    # 把风险代码写回清单的每一行(1.1.9)。`assess` 的 items 是**跨主机聚合**的,
    # 它回答"这次扫描整体有什么问题";看清单的人问的是"这一台有什么问题"。
    # 两个视图共用一份数据,但必须都产出 —— 早先漏了这一步,`risk_flags` 恒为空。
    risk_service.attach_flags(data)
    await _store_cached(_discovery_key(domain_key, cfg), (data, degraded, sources), degraded)
    return data, degraded, sources


async def _ensure_discovery(domain_key: str, cfg: Optional[Settings] = None):
    """拿一份可用的发现结果:FRESH 直接复用,否则走 single-flight 重拉。

    Pro / Ultra 复用 Basic 的发现结果有两个好处:
      1) 先 Basic 后 Pro 的场景不会白打一遍上游;
      2) 并发的 Basic/Pro/Ultra 请求会合流到同一次发现(而不是三份)。

    键是 `_discovery_key` 而不是裸域名(1.1.10):深度档那份多解析了几千个名字,
    与普通档合流等于把普通档的答案交给深度档(理由同 `_plan_cache_key`)。
    """
    cfg = _cfg(cfg)
    key = _discovery_key(domain_key, cfg)
    state, cached = await cache.get_with_state(key)
    if state == cache.FRESH and cached is not None:
        return cached
    return await _discovery_sf.do(key, lambda: _run_discovery(domain_key, cfg))


_ACTIVE_NOT_REQUESTED = (
    "this scan selected passive probing only (active probing was not ticked); "
    "passive results are unaffected"
)


def _skipped_passive_sources(domain_key: str) -> List[SourceHealth]:
    """只勾了主动探测时,被动那一层要留下"没跑",而不是留一片空白。

    `SourceHealth.skipped` 就是为这种情形设计的字段(装了但没启用的适配器也用它)。
    为什么不写进 `degraded`:降级意味着"我该拿到却没拿到",而这里用户明确要求不要
    被动数据 —— 把主动选择标成故障,会让后续每一次报告都带着一个假的黄灯。
    """
    return [
        SourceHealth(
            name="passive-discovery",
            ok=False,
            count=0,
            detail=(
                "skipped: this scan selected active probing only (passive probing was not ticked); "
                f"active targets reduced to {domain_key}"
            ),
            skipped=True,
        )
    ]


async def _run_pro_discovery(
    domain_key: str, modes: Optional[ScanModes] = None, cfg: Optional[Settings] = None
):
    cfg = _cfg(cfg)
    modes = _resolve_modes("pro", modes)
    passive, active = modes.passive, modes.active

    # 阶段入口即"签字处":consent 模式下,只有在这里设定的 contextvar 才能让
    # `active_scope_reason` / 每个适配器的 `_gate_reason` 放行(见 scope.py)。
    with adapter_scope.consent_scope(active):
        if passive:
            base, degraded, sources = await _ensure_discovery(domain_key, cfg)
            subdomains_in = list(base.subdomains)
            assets_in = list(base.assets)
            # `base.enrichment` 来自缓存,必须深拷贝 —— 否则会改掉缓存里 Basic 结果的那一份。
            enrichment_in = base.enrichment.model_copy(deep=True) if base.enrichment else None
            single_source_in = list(base.single_source_subdomains or [])
            dns_in = base.dns
            # 清单与注册信息同样来自缓存,而本阶段要在清单上补主动证据,
            # 所以必须深拷贝:改到缓存里那份,下一次读 Basic 会看到没跑过的主动结果。
            inventory_in = base.inventory.model_copy(deep=True) if base.inventory else None
            whois_in = base.whois
        else:
            subdomains_in = [domain_key]
            assets_in = []
            enrichment_in = None
            single_source_in = []
            dns_in = None
            whois_in = None
            # 只勾主动:这一轮没有被动发现,就没有"清单"可言。但仍然造一份只有一行的
            # 清单挂上 HTTP 证据 -- 否则用户勾了主动,反而什么都看不到。
            inventory_in = await _inventory_for_active_only(domain_key, cfg)
            degraded, sources = False, _skipped_passive_sources(domain_key)

        targets = subdomains_in or [domain_key]
        if active:
            allowed, blocked = adapter_scope.active_verdict(cfg, domain_key)
        else:
            allowed, blocked = False, _ACTIVE_NOT_REQUESTED

        # 探活目标收敛(1.1.9):只打"真的解析出 IP"的名字。理由与实测数据见
        # _probe_targets 的 docstring -- 那 79 秒换 0 条结果的探活,大头就在这一步。
        probe_targets, probe_filter_note = _probe_targets(targets, inventory_in)

        email_report = None
        live_assets, probe_complete = [], False
        if allowed:
            if passive:
                (live_assets, probe_complete), email_report = await asyncio.gather(
                    probe_service.probe_liveness(probe_targets, cfg),
                    audit_service.audit_email_security_full(
                        domain_key, subdomains_in, cfg
                    ),
                )
            else:
                # 只勾主动:探活照跑(它就是"主动"这件事本身),只是不做被动发现、
                # 也不发 DNS 邮件审计 —— 后者是 DNS(被动)活。
                live_assets, probe_complete = await probe_service.probe_liveness(
                    targets, cfg
                )
        elif passive:
            # 一个 HTTP 包都不发。但报告里必须留下**为什么** —— 只给空清单的话,
            # 用户看到的是"Pro 跑了但 0 个存活",会去查网络、查工具装没装。
            email_report = await audit_service.audit_email_security_full(
                domain_key, subdomains_in, cfg
            )

        # 外部工具主动增强:技术指纹 / 端口 / TLS SAN 扩张 / 历史 URL / OSINT。
        # `live_assets` 是本次新造的对象,可以就地补 `tech`。
        enrichment, subdomains, assets, live_assets, sources, degraded = (
            await adapter_pipeline.augment_active(
                domain_key,
                subdomains_in,
                assets_in,
                live_assets,
                enrichment_in,
                degraded,
                sources,
                cfg,
                band="pro",
            )
        )

        # 主动深度阶段(1.1.9):横幅 / SNMP / 型号,并把证据补进清单。
        inventory = await _deep_active_phase(
            inventory_in, live_assets, assets, blocked, len(subdomains), cfg=cfg
        )

        data = ProScanData(
            total_found=len(subdomains),
            subdomains=subdomains,
            single_source_subdomains=_still_present(single_source_in, subdomains),
            total_assets=len(assets),
            assets=assets,
            dns=dns_in,
            enrichment=enrichment,
            total_live=len(live_assets),
            live_assets=live_assets,
            probe_complete=probe_complete,
            probe_note=_probe_coverage_note(
                len(probe_targets),
                probe_complete,
                blocked,
                probe_filter_note,
                cfg=cfg,
            ),
            whois=whois_in,
            inventory=inventory,
            # 授权结论挂在**扫描结果**上(1.1.4)。以前只在 EnrichmentReport 里,而适配层
            # 关闭时 enrichment 是 None —— 于是 `--no-adapters` 跑出来的报告一条授权记录
            # 都没有。那恰恰是最需要说清"这一轮到底有没有被允许向目标发包"的场合:
            # 报告里"存活主机 0"既可以读成"没有活主机",也可以读成"本来就不许探"。
            active_scope=adapter_pipeline.active_scope_summary(domain_key, cfg),
            email_audit=email_report,
        )
    data.risk = risk_service.assess(data)
    risk_service.attach_flags(data)
    key = _plan_cache_key(domain_key, "pro", modes, depth_profile.depth_of(cfg))
    await _store_cached(key, (data, degraded, sources), degraded)
    return data, degraded, sources


async def _run_ultra_discovery(
    domain_key: str, modes: Optional[ScanModes] = None, cfg: Optional[Settings] = None
):
    cfg = _cfg(cfg)
    modes = _resolve_modes("ultra", modes)
    passive, active = modes.passive, modes.active

    with adapter_scope.consent_scope(active):
        if passive:
            base, degraded, sources = await _ensure_discovery(domain_key, cfg)
            subdomains_in = list(base.subdomains)
            assets_in = list(base.assets)
            enrichment_in = base.enrichment.model_copy(deep=True) if base.enrichment else None
            single_source_in = list(base.single_source_subdomains or [])
            dns_in = base.dns
            inventory_in = base.inventory.model_copy(deep=True) if base.inventory else None
            whois_in = base.whois
        else:
            subdomains_in = [domain_key]
            assets_in = []
            enrichment_in = None
            single_source_in = []
            dns_in = None
            whois_in = None
            inventory_in = await _inventory_for_active_only(domain_key, cfg)
            degraded, sources = False, _skipped_passive_sources(domain_key)

        targets = subdomains_in or [domain_key]
        if active:
            allowed, blocked = adapter_scope.active_verdict(cfg, domain_key)
        else:
            allowed, blocked = False, _ACTIVE_NOT_REQUESTED

        probe_targets, probe_filter_note = _probe_targets(targets, inventory_in)

        email_report = None
        cname_fanout: Any = {}
        # 注意分支条件是 `allowed`(政策+本次确认),不是 `active`(用户勾了):
        # 勾了主动但政策禁止(ADAPTER_ACTIVE_ENABLED=false / scope=off)时,一个包
        # 都不能发 —— 这一条是 1.1.3 那次回归的同一个坑,别退回去。
        if allowed and passive:
            probe_result, email_report, cname_fanout = await asyncio.gather(
                probe_service.probe_liveness_with_bodies(probe_targets, cfg),
                audit_service.audit_email_security_full(domain_key, subdomains_in, cfg),
                takeover_service.fanout_cname(domain_key, subdomains_in, cfg),
            )
            live_assets, probe_bodies, probe_complete = probe_result
        elif allowed:
            live_assets, probe_bodies, probe_complete = (
                await probe_service.probe_liveness_with_bodies(probe_targets, cfg)
            )
        else:
            # 未授权 / 只被动:不发 HTTP。CNAME 扇出与邮件审计都是纯 DNS,照跑 ——
            # 它们的结论不依赖正文,缺的只是"已确认"那一档。
            live_assets, probe_bodies, probe_complete = [], {}, False
            if passive:
                email_report, cname_fanout = await asyncio.gather(
                    audit_service.audit_email_security_full(
                        domain_key, subdomains_in, cfg
                    ),
                    takeover_service.fanout_cname(domain_key, subdomains_in, cfg),
                )

        takeover_report = (
            takeover_service.assemble_takeover(cname_fanout, probe_bodies, cfg)
            if passive
            else None
        )

        # 外部工具增强(Ultra = Pro 阶段 + 接管阶段,与上面的支线结构一一对应)
        enrichment, subdomains, assets, live_assets, sources, degraded = (
            await adapter_pipeline.augment_active(
                domain_key,
                subdomains_in,
                assets_in,
                live_assets,
                enrichment_in,
                degraded,
                sources,
                cfg,
                band="ultra",
            )
        )
        if passive:
            # 接管档外部工具(nuclei takeover / subjack / 截图)需要子域清单才有的可查,
            # 只主动那一轮清单就是一个域名,跑了也只是一次无意义的探测。
            enrichment, subdomains = await adapter_pipeline.augment_takeover(
                domain_key, subdomains, enrichment, cfg
            )

        inventory = await _deep_active_phase(
            inventory_in, live_assets, assets, blocked, len(subdomains), cfg=cfg
        )

        data = UltraScanData(
            total_found=len(subdomains),
            subdomains=subdomains,
            single_source_subdomains=_still_present(single_source_in, subdomains),
            total_assets=len(assets),
            assets=assets,
            dns=dns_in,
            enrichment=enrichment,
            total_live=len(live_assets),
            live_assets=live_assets,
            probe_complete=probe_complete,
            probe_note=_probe_coverage_note(
                len(probe_targets),
                probe_complete,
                blocked,
                probe_filter_note,
                cfg=cfg,
            ),
            whois=whois_in,
            inventory=inventory,
            active_scope=adapter_pipeline.active_scope_summary(domain_key, cfg),
            email_audit=email_report,
            takeover=takeover_report,
        )
    data.risk = risk_service.assess(data)
    risk_service.attach_flags(data)
    key = _plan_cache_key(domain_key, "ultra", modes, depth_profile.depth_of(cfg))
    await _store_cached(key, (data, degraded, sources), degraded)
    return data, degraded, sources


def _runner_for(plan_norm: str):
    """计划名 → 管线入口。签名统一为 ``(domain_key, modes)``。

    Basic 刻意不在这里:它没有主动阶段,等价于"只跑发现层",由 ``_run_plan``
    直接走 ``_ensure_discovery`` —— 这样 Basic / Pro / Ultra 共享同一次上游发现。
    """
    if plan_norm == "pro":
        return _run_pro_discovery
    if plan_norm == "ultra":
        return _run_ultra_discovery
    return None


async def _run_plan(
    domain_key: str,
    plan_norm: str,
    modes: Optional[ScanModes] = None,
    depth: Optional[str] = None,
):
    """带 single-flight 的完整管线执行。同 (域名, 计划, 模式, 深度) 并发只跑一次。

    Basic 刻意**不**走 ``_pipeline_sf["basic"]``,而是走 ``_ensure_discovery``:
    Basic、Pro、Ultra 最终都要先做同一件事(被动发现),但它们原本持有不同的
    single-flight 实例 —— Basic 在 ``_pipeline_sf["basic"]``,Pro/Ultra 在
    ``_discovery_sf``。于是"同一域名同时来一个 Basic 和一个 Pro"会让发现层跑
    两遍:crt.sh、CertSpotter、FOFA 与 15 个被动源全部翻倍,其中几个是有每日
    配额的,还有几个带 429 冷却 —— 白白消耗额度,并提高被上游限流的概率。
    这恰恰是 single-flight 存在的目的,所以把发现层收敛到唯一入口。

    single-flight 的键(1.1.7)是**缓存键**而不是裸域名:"Ultra 只被动"和
    "Ultra 全量"是两份不同结果,让它们合流等于把其中一份的答案交给另一份。

    深度档(1.1.10)在这里被翻译成一份**配置副本** `cfg`,然后沿三条管线显式传下去:
    这是"不影响并发扫描"的关键 —— 改全局 settings 会让另一个正在跑的扫描看到
    被改过的预算(见 ``_cfg``)。
    """
    # 注意不要在这里把 None 变成 ScanModes():"跟随计划"必须原样保留到
    # `_effective_plan`,否则 basic + 默认值会被误判成"勾了主动"而升到 pro。
    cfg = depth_profile.apply(settings, depth)
    plan_norm, _requested = _effective_plan(plan_norm, modes)
    resolved = _resolve_modes(plan_norm, modes)
    if plan_norm == "basic":
        # _ensure_discovery 内部已经做完缓存判断与合流,返回的也是同样的三元组
        return await _ensure_discovery(domain_key, cfg)
    runner = _runner_for(plan_norm) or _run_pro_discovery
    sf = _pipeline_sf.get(plan_norm, _pipeline_sf["basic"])
    key = _plan_cache_key(domain_key, plan_norm, modes, depth_profile.depth_of(cfg))
    return await sf.do(key, lambda: runner(domain_key, resolved, cfg))


def _maybe_background_refresh(
    key: str,
    domain_key: str,
    plan: str,
    modes: Optional[ScanModes] = None,
    depth: Optional[str] = None,
) -> bool:
    """需要的话拉起一次后台刷新,返回是否真的拉起了。

    两道闸缺一不可:``_refreshing`` 挡"同时"(并发去重),``_refresh_after`` 挡
    "接连"(最小间隔)。只有前者时,一个以 ``fresh_ttl=0`` 存的降级快照会被**每一次**
    读请求各拉起一次全量刷新 —— 轮询一个降级域名的脚本,等于不停地重扫上游。

    刷新必须带着**同一个深度**重跑(1.1.10):键里已经含深度段,但重跑时如果丢掉
    深度,就会用普通档的预算去刷新一份深度档的缓存键 —— 刷出来的内容与键不符,
    下一次读的人会拿到一份"标着 deep、只解析了 1200 个名字"的结果。
    """
    now = time.monotonic()
    if key in _refreshing or now < _refresh_after.get(key, 0.0):
        return False
    _refreshing.add(key)
    _refresh_after[key] = now + _REFRESH_MIN_INTERVAL_SECONDS
    _spawn(_background_refresh(key, domain_key, plan, modes, depth))
    return True


async def _background_refresh(
    key: str,
    domain_key: str,
    plan: str = "basic",
    modes: Optional[ScanModes] = None,
    depth: Optional[str] = None,
) -> None:
    """stale 命中时后台静默重拉;失败也不影响已返回给用户的旧数据。"""
    try:
        await _run_plan(domain_key, plan, modes, depth)
    except Exception:  # noqa: BLE001 - 后台任务,旧数据仍在,只记日志不外溢
        logger.warning(
            "background refresh failed for %s (plan=%s); serving stale cache",
            domain_key,
            plan,
            exc_info=True,
        )
    finally:
        # 用传进来的 key 而不是重算一遍:重算一旦与调用方用的不一致(模式不同),
        # 这个集合就会永远留着那个键,该域的后续刷新从此被永久跳过。
        _refreshing.discard(key)


# ==================== 同步端点(/debug/scan)的缓存分级 ====================


def _info(
    domain: str,
    plan_norm: str,
    *,
    cached: bool,
    degraded: bool,
    sources: Any,
    stale: bool = False,
    elapsed_ms: Optional[int] = None,
    depth: Optional[str] = None,
) -> ScanInfo:
    """组装 `info` 元信息。

    ``depth`` / ``depth_note``(1.1.10)在这里统一填,而不是让每个调用方各带一份:
    普通档写 ``normal`` + 空串(默认行为不需要解释),深度档写放大了哪几个数字。
    这两项是报告自证"按什么力度跑的"的唯一依据,漏一处就会出现"深度扫描的报告
    看起来和普通扫描一模一样"。
    """
    level = depth_profile.normalize(depth)
    return ScanInfo(
        domain=domain,
        plan=_plan_display(plan_norm),
        timestamp=utcnow_iso(),
        cached=cached,
        degraded=degraded,
        stale=stale,
        sources=sources or [],
        version=settings.VERSION,
        depth=level,
        depth_note=depth_profile.note(settings, level),
        elapsed_ms=elapsed_ms,
    )


async def _serve_cached(
    domain_key: str,
    plan_norm: str,
    response_cls: Any,
    label: str,
    modes: Optional[ScanModes] = None,
    depth: Optional[str] = None,
) -> Any:
    """Basic / Pro / Ultra 共用的 stale-while-revalidate 读路径。

    三种计划的缓存语义完全一致,只有"跑哪条管线"和"包哪个响应模型"不同。把它们
    复制三遍是 bug 温床(以前就出现过 Pro/Ultra 两处兜底逻辑逐渐漂移)。这里收成一份。

    深度(1.1.10)进 `_reply`:它既进缓存键("deep:" 前缀),也要写进 `info` ——
    **缓存命中的那一份同样要标 deep**,否则"我明明选了深度扫描,报告却写着普通"
    会让人以为设置没生效,而真相是命中了缓存。
    """
    # 不把 None 归一成 ScanModes():None = "跟随计划",它决定用哪条缓存键、
    # 也决定 basic 要不要升 pro。归一化会让 /debug/scan?plan=basic 变成 pro。
    started = time.perf_counter()
    level = depth_profile.normalize(depth)
    key = _plan_cache_key(domain_key, plan_norm, modes, level)

    def _reply(data, *, cached: bool, degraded: Any, sources: Any, stale: bool = False):
        """统一出口:把深度与耗时写进 info,六个分支共用。"""
        return response_cls(
            info=_info(
                domain_key,
                plan_norm,
                depth=level,
                cached=cached,
                degraded=degraded,
                sources=sources,
                stale=stale,
                elapsed_ms=int((time.perf_counter() - started) * 1000),
            ),
            data=data,
        )

    state, cached = await cache.get_with_state(key)

    if state == cache.FRESH and cached is not None:
        data, degraded, sources = cached
        return _reply(data, cached=True, degraded=degraded, sources=sources)

    if state == cache.STALE and cached is not None:
        data, degraded, sources = cached
        # 后台刷新去重 + 最小间隔,见 _maybe_background_refresh
        _maybe_background_refresh(key, domain_key, plan_norm, modes, level)
        return _reply(data, cached=True, degraded=degraded, sources=sources, stale=True)

    # --- MISS:同步现拉 ---
    try:
        data, degraded, sources = await _run_plan(domain_key, plan_norm, modes, level)
    except Exception as exc:  # noqa: BLE001 - 兜底,避免 500 泄漏内部细节
        stale_cached = await cache.peek_stale(key)
        if stale_cached is not None:
            s_data, s_degraded, s_sources = stale_cached
            return _reply(s_data, cached=True, degraded=s_degraded, sources=s_sources, stale=True)
        logger.warning("%s pipeline failed for %s", label, domain_key, exc_info=True)
        return _error(502, f"{label} discovery/audit pipeline failed: {exc}")

    # 现拉成功但骨干源全挂:优先返回略旧但完整的 stale 快照
    if degraded:
        stale_cached = await cache.peek_stale(key)
        # 排除"我们自己刚写进去的那一份":降级快照以 fresh_ttl=0 存,必然判 STALE,
        # 于是刚刚花整条管线算出来的结果会被描述成"缓存里的旧数据"
        # (info.cached=true + info.stale=true)。客户端与脚本据此会以为拿到的是旧值,
        # 反而去怀疑数据过期。本次结果就是本次算的,如实标成 fresh + degraded。
        if stale_cached is not None and stale_cached[0] is data:
            stale_cached = None
        if stale_cached is not None:
            s_data, s_degraded, s_sources = stale_cached
            return _reply(
                s_data, cached=True, degraded=s_degraded, sources=s_sources, stale=True
            )

    return _reply(data, cached=False, degraded=degraded, sources=sources)


# ==================== 结果落盘 ====================


def build_payload(
    *,
    job_id: str,
    domain_key: str,
    plan_norm: str,
    result: Any,
    degraded: Optional[bool],
    sources: Any,
    created_at: float,
    finished_at: Optional[float] = None,
    from_cache: bool = False,
    elapsed_ms: Optional[int] = None,
    modes: Optional[ScanModes] = None,
    plan_key: Optional[str] = None,
    plan_requested: Optional[str] = None,
    depth: Optional[str] = None,
) -> Dict[str, Any]:
    """把一次扫描的产物组装成自包含 dict。

    落盘 / 导出 / diff 全都用这一份,避免三处各写一遍字段顺序与命名。
    CLI 没有 Job 对象时也直接调它。

    ``modes`` 是 1.1.7 新增的自述字段:三个月后翻这份 JSON 的人必须能一眼看出
    "这一轮到底只跑了被动,还是两个都跑了"。缺了它,一份"存活 0"的报告可以被
    读成"目标没有存活主机",而真相是"这一轮压根没发 HTTP"。

    ``depth``(1.1.10)是同一类自述字段,而且更必要:深度档与普通档**可能给出
    完全一样的子域清单**,差别只在清单里 unchecked 的数量。没有这个字段,两份
    报告在磁盘上无法区分,复盘时也说不清"为什么这次活了 40 台、上次只有 12 台"。
    """
    resolved = _resolve_modes(plan_norm, modes)
    level = depth_profile.normalize(depth)
    payload: Dict[str, Any] = {
        "job_id": job_id,
        "domain": domain_key,
        "plan": _plan_display(plan_norm),
        # plan_key 是**身份键**(缓存/历史/去重同源),modes 是**这次真跑了什么**。
        # 两者必须分开:老调用方不传 modes 时身份键仍是裸计划名(继续命中历史基线),
        # 而 modes 要如实写成"仅被动"。
        "plan_key": plan_key or _plan_key(plan_norm, modes, level),
        "modes": {"passive": resolved.passive, "active": resolved.active},
        "depth": level,
        "depth_note": depth_profile.note(settings, level),
        "status": COMPLETED,
        "created_at": _epoch_to_iso(created_at),
        "finished_at": _epoch_to_iso(finished_at),
        "elapsed_ms": elapsed_ms,
        "from_cache": from_cache,
        "degraded": degraded,
        "sources": [
            s.model_dump() if hasattr(s, "model_dump") else dict(s) for s in (sources or [])
        ],
        "result": result.model_dump() if result is not None else None,
    }
    if plan_requested:
        # 只有真的升过级才写这个字段:每份报告都带一个 "plan_requested: Ultra"
        # 会让"这次被升级了"这件事变得看不出来。
        payload["plan_requested"] = _plan_display(plan_requested)
    return payload


def _job_payload(job: Job) -> Dict[str, Any]:
    """Job → 自包含 dict(落盘、导出、diff 共用)。"""
    return build_payload(
        job_id=job.job_id,
        domain_key=job.domain_key,
        plan_norm=job.plan,
        result=job.result,
        degraded=job.degraded,
        sources=job.sources,
        created_at=job.created_at,
        finished_at=job.finished_at,
        from_cache=job.from_cache,
        elapsed_ms=job.elapsed_ms,
        modes=job.modes,
        plan_key=job.plan_key or None,
        plan_requested=job.plan_requested,
        depth=job.depth,
    )


# 落盘文件名里允许出现的字符:域名只可能是这些,其余一律替换掉。
_UNSAFE_FILENAME_CHARS = re.compile(r"[^a-z0-9.-]")


def _write_text_atomic(out_dir: Path, fname: str, text: str) -> Path:
    """原子写:先写临时文件再 rename。中途崩溃/断电不会留下半个 JSON。"""
    out_dir.mkdir(parents=True, exist_ok=True)
    path = (out_dir / fname).resolve()
    # 兜底:解析后的路径必须仍在 out_dir 之内(防 `..` / 盘符 / 绝对路径逃逸)
    if path.parent != out_dir.resolve():
        raise ValueError(f"refusing to write outside {out_dir!r}: {path!r}")
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)
    return path


async def _save_result(job: Job) -> None:
    """把实际扫描完成的结果落盘到 res/ 目录。

    两处关键设计:
      1) **放到线程里**。一次千级子域的 Ultra 结果有数 MB,JSON 序列化 + 磁盘写入放在
         事件循环上会卡住所有并发请求几十到上百毫秒 —— 这段时间里所有轮询都在排队。
      2) **文件名纵深防御**。domain 是攻击者可控值,API 层已校验,这里再做一次字符消毒
         + 目录包含性校验。文件名是外部输入进入文件系统的最后一跳。
    """
    try:
        payload = _job_payload(job)
        out_dir = Path(settings.RESULT_DIR)
        ts = datetime.fromtimestamp(job.finished_at or time.time()).strftime("%Y%m%d_%H%M%S")
        safe_domain = _UNSAFE_FILENAME_CHARS.sub("_", job.domain_key)[:100] or "domain"
        # 文件名里带上模式后缀(如 `ultra-passive`):同一个域名同一天跑两次不同模式,
        # 两份结果的文件名必须不同,否则第二份会覆盖第一份 —— 而 res/ 是用户唯一的存档。
        safe_plan = _UNSAFE_FILENAME_CHARS.sub("_", job.plan_key or job.plan)[:30] or "plan"
        fname = f"{safe_domain}_{safe_plan}_{ts}_{job.job_id[:8]}.json"

        text = await asyncio.to_thread(
            lambda: json.dumps(payload, ensure_ascii=False, indent=2)
        )
        size = len(text.encode("utf-8"))
        if size > settings.RESULT_MAX_BYTES:
            logger.warning(
                "job %s result is %d bytes (> RESULT_MAX_BYTES=%d); not writing to disk",
                job.job_id,
                size,
                settings.RESULT_MAX_BYTES,
            )
            return
        path = await asyncio.to_thread(_write_text_atomic, out_dir, fname, text)
        job.saved_path = str(path)
        # 落盘之后顺手做一次保留期清理。放在 to_thread 里:删一堆文件是同步 IO,
        # 不能挂在事件循环上。失败只记日志 —— 清理是卫生工作,不影响这次扫描。
        await asyncio.to_thread(
            export_service.prune_results, out_dir, settings.RESULT_MAX_FILES
        )
    except Exception:  # noqa: BLE001 - 落盘失败不阻塞扫描结果,但要留痕
        logger.warning("failed to save result for job %s", job.job_id, exc_info=True)


# ==================== job 执行 ====================


async def _finalize_completed(job: Job) -> None:
    """扫描完成后的收尾:落盘 + 写历史快照。两件事都不允许影响 job 的成败。"""
    await _save_result(job)

    if job.result is None:
        return
    try:
        risk = getattr(job.result, "risk", None)
        snapshot = diff_service.build_snapshot(
            domain=job.domain_key,
            # 快照按 (计划, 模式) 分线:只被动的那一轮与两段全跑的那一轮不该互相
            # 比较 —— 它们在"存活主机"这一维上天然差一个数量级,混在一起会让每次
            # 日常巡检 diff 都报出几百条"消失了"。
            plan=job.plan_key or job.plan,
            job_id=job.job_id,
            finished_at=job.finished_at or time.time(),
            result=job.result,
            risk_score=int(getattr(risk, "risk_score", 0) or 0),
            degraded=bool(job.degraded),
        )
        await history.record(snapshot)
    except Exception:  # noqa: BLE001 - 历史是增强,不能影响主流程
        logger.warning("failed to record history for job %s", job.job_id, exc_info=True)


async def _execute_job(job: Job) -> None:
    """后台跑一次扫描:复用 _run_plan,零重写检测逻辑。

    job 是可变对象,这里直接改字段;无论成败都落 finished_at 并释放去重索引,
    让同 (domain, plan, 模式) 的下一次 POST 能开新任务。

    一个刻意的顺序:**先落盘 + 写历史,最后才把状态翻成 completed**。
    反过来(状态先 completed,副作用后做)会产生一个真实竞态 —— 客户端轮询到
    completed、立刻去读 saved_path,拿到的却是 None,再刷新一次又出现了。
    """

    job.status = RUNNING
    job.started_at = time.time()
    started = job.started_at
    try:
        job.result, job.degraded, job.sources = await _run_plan(
            job.domain_key, job.plan, job.modes, job.depth
        )
        job.finished_at = time.time()
        await _finalize_completed(job)
        job.status = COMPLETED
        METRICS.inc("reconifyx_scans_total", plan=job.plan)
    except Exception as exc:  # noqa: BLE001 - 失败落到 failed 状态,GET 时透出
        job.error = str(exc)
        job.status = FAILED
        METRICS.inc("reconifyx_scan_failures_total", plan=job.plan)
        logger.warning("scan job %s failed", job.job_id, exc_info=True)
    finally:
        if job.finished_at is None:
            job.finished_at = time.time()
        METRICS.inc("reconifyx_scan_seconds_sum", job.finished_at - started)
        await job_store.release_active(
            job.domain_key, job.plan_key or job.plan, job.job_id
        )


async def _create_job(
    domain_key: str,
    plan_norm: str,
    modes: Optional[ScanModes] = None,
    depth: Optional[str] = None,
) -> ScanJobAccepted:
    """提交一次扫描。三级决策:
      1) 缓存 FRESH 命中 → 秒回 completed job(result 来自缓存),不打上游;
      2) 同 (domain, plan, 模式) 已有未完成任务 → 复用其 job_id,防重复打爆上游;
      3) 否则开后台 asyncio 任务跑检测,客户端轮询 GET /scan/{job_id}。

    计划升级(1.1.7):勾了主动探测但计划是 Basic 时,`_effective_plan` 会把它升到
    Pro —— 这里记下 `plan_requested`,报告里才能回答"我明明选的是 Basic"。
    """
    # 不在这里把 None 归一成 ScanModes():None = "跟随计划" —— 它既不触发计划升级,
    # 也继续用 1.1.6 的缓存键/历史键。
    effective, requested = _effective_plan(plan_norm, modes)
    level = depth_profile.normalize(depth)
    plan_key = _plan_key(effective, modes, level)
    resolved = _resolve_modes(effective, modes)
    ckey = _plan_cache_key(domain_key, effective, modes, level)
    state, cached = await cache.get_with_state(ckey)
    if state == cache.FRESH and cached is not None:
        data, degraded, sources = cached
        now = time.time()
        job = Job(
            job_id=uuid4().hex,
            domain_key=domain_key,
            plan=effective,
            status=COMPLETED,
            created_at=now,
            started_at=now,
            finished_at=now,
            from_cache=True,
            result=data,
            degraded=degraded,
            sources=sources,
            modes=resolved,
            plan_key=plan_key,
            plan_requested=requested,
            depth=level,
        )
        await job_store.add(job)
        return ScanJobAccepted(
            job_id=job.job_id,
            status=COMPLETED,
            domain=domain_key,
            plan=effective,
            modes=resolved,
            plan_requested=requested,
            depth=level,
        )

    job = Job(
        job_id=uuid4().hex,
        domain_key=domain_key,
        plan=effective,
        status=QUEUED,
        created_at=time.time(),
        modes=resolved,
        plan_key=plan_key,
        plan_requested=requested,
        depth=level,
    )
    # 原子占坑:判断与登记在同一次加锁内完成,不给"两个请求同时判定为空"留窗口
    existing = await job_store.reserve_active(domain_key, plan_key, job.job_id)
    if existing:
        return ScanJobAccepted(
            job_id=existing,
            status=QUEUED,
            domain=domain_key,
            plan=effective,
            modes=resolved,
            plan_requested=requested,
            depth=level,
        )

    await job_store.add(job)
    _spawn(_execute_job(job))
    return ScanJobAccepted(
        job_id=job.job_id,
        status=QUEUED,
        domain=domain_key,
        plan=effective,
        modes=resolved,
        plan_requested=requested,
        depth=level,
    )


# ==================== 静态资源 ====================


def _static_dir() -> Path:
    """WebUI 静态目录。

    PyInstaller 把 ``app/static`` 解包到 ``sys._MEIPASS``;普通 Python 运行时文件就在
    本模块旁边。同一段逻辑同时支持源码运行与 ReconifyX.exe。
    """
    import sys

    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS) / "app" / "static"
    return Path(__file__).parent / "static"


STATIC_DIR = _static_dir()


# ==================== 应用 ====================


@asynccontextmanager
async def lifespan(_app: FastAPI):
    quiet_windows_reset_noise()
    await history.init()
    # 被动 DNS 记忆:建库。失败只记日志并自我停用 —— 记忆是增强,不能拖死服务。
    try:
        await adapter_dns_memory.get_store(settings).init()
    except Exception:  # noqa: BLE001
        logger.warning("adapter dns memory init failed", exc_info=True)
    METRICS.gauge(
        "reconifyx_build_info", 1, version=settings.VERSION, project=settings.PROJECT_NAME
    )
    logger.info("%s v%s ready", settings.PROJECT_NAME, settings.VERSION)
    try:
        yield
    finally:
        await history.close()
        try:
            await adapter_dns_memory.get_store(settings).close()
        except Exception:  # noqa: BLE001
            pass


app = FastAPI(
    title=f"{settings.PROJECT_NAME} API",
    description=(
        "攻击面管理 · 发现引擎 (Basic / Pro / Ultra)。"
        "所有端点默认只服务本机;对外暴露时请设置 API_KEY。"
    ),
    version=settings.VERSION,
    lifespan=lifespan,
)


@app.middleware("http")
async def _guard_middleware(request: Request, call_next):
    """鉴权 + 限流 + 安全响应头 + 访问计时的统一入口。

    放在中间件里而不是逐端点 Depends:保护的是"路径族",新增端点时不会漏。
    """
    path = request.url.path
    started = time.perf_counter()

    if requires_guard(path):
        if not api_key_ok(settings.API_KEY, request.headers.get("x-api-key")):
            METRICS.inc("reconifyx_auth_failed_total")
            # RFC 7235:401 必须带 WWW-Authenticate,否则客户端不知道该用哪种
            # 方案重试。这里用自定义 scheme,和 X-API-Key 头对上。
            return _error(
                401,
                "missing or invalid X-API-Key",
                headers={"WWW-Authenticate": 'ApiKey realm="reconifyx", header="X-API-Key"'},
            )
        # 令牌只扣"真会干活"的调用。只读轮询(/scan/{id} 的状态/导出/差异、历史列表)
        # 不扣:它们不消耗上游配额,却最容易被正常的并发轮询放大成 429。
        if requires_rate_limit(path, request.method):
            client = request.client.host if request.client else "unknown"
            if not _limiter.allow(client):
                METRICS.inc("reconifyx_rate_limited_total")
                response = _error(429, "rate limit exceeded, slow down")
                response.headers["Retry-After"] = str(_limiter.retry_after_seconds(client))
                return response

    response = await call_next(request)

    # 安全响应头:本服务只提供 JSON + 一个自带资源的页面,可以配得很紧
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy", "geolocation=(), camera=(), microphone=(), payment=()"
    )
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; "
        "style-src 'self'; script-src 'self'; connect-src 'self'; "
        "base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    )
    # API 结果里含目标域名与资产信息,不该被浏览器/中间代理缓存
    response.headers.setdefault("Cache-Control", "no-store")

    # 指标标签必须是**路由模板**,不能是原始 URL path:后者由客户端完全控制,
    # 随机路径能无限新建时间序列,把内存和 /metrics 的渲染时间一起打爆
    # (而 /metrics 既不免鉴权也不限流)。见 app/core/metrics.normalize_path。
    route = request.scope.get("route")
    path_label = getattr(route, "path", None) or normalize_path(path)
    observe_request(path_label, response.status_code, time.perf_counter() - started)
    return response


# ---------------- 页面与静态资源 ----------------


def _asset(name: str, media_type: str) -> Response:
    path = STATIC_DIR / name
    if not path.is_file():
        return _error(500, f"UI asset missing: {name}")
    return FileResponse(path, media_type=media_type)


@app.get("/", include_in_schema=False)
async def index():
    """本地 WebUI:选计划 + 传主域名,前端轮询异步扫描并展示结果。"""
    return _asset("index.html", "text/html; charset=utf-8")


@app.get("/app.js", include_in_schema=False)
async def ui_script():
    return _asset("app.js", "application/javascript; charset=utf-8")


@app.get("/i18n.js", include_in_schema=False)
async def ui_i18n_script():
    """WebUI 的英文词典(2.1.0)。静态资源,不参与扫描,也不需要鉴权。"""
    return _asset("i18n.js", "application/javascript; charset=utf-8")


@app.get("/style.css", include_in_schema=False)
async def ui_style():
    return _asset("style.css", "text/css; charset=utf-8")


@app.get("/favicon.svg", include_in_schema=False)
async def favicon():
    return _asset("favicon.svg", "image/svg+xml")


# ---------------- 元信息 ----------------


def _api_meta(lang: str = "zh") -> ApiMeta:
    # 深度档生效后的真实配置:只算一次,别在 limits 里反复 model_copy。
    deep_cfg = depth_profile.apply(settings, depth_profile.DEEP)
    meta = ApiMeta(
        name=settings.PROJECT_NAME,
        version=settings.VERSION,
        auth_required=bool(settings.API_KEY),
        rate_limit_per_minute=settings.RATE_LIMIT_PER_MINUTE,
        history_enabled=bool(settings.HISTORY_ENABLED),
        tls_enabled=bool(settings.PROBE_TLS_ENABLED),
        plans=[
            PlanCapability(
                name=settings.PLAN_BASIC,
                title="发现",
                description="被动子域名发现 + DNS 情报",
                # Basic 是唯一的纯被动计划:它没有主动阶段。前端据此在"勾了主动却
                # 选了 Basic"时当场提示会升到 Pro,而不是等结果出来才发现计划变了。
                has_active=_runner_for("basic") is not None,
                features=[
                    "证书透明度(crt.sh + CertSpotter 互为热备)",
                    "FOFA 增强(IP / 端口 / 指纹,可选)",
                    "A / AAAA / NS / MX / TXT / CAA / SOA",
                    "SRV / DNSSEC / PTR / 邮件与 DNS 服务商 / SaaS 令牌",
                    "资产清单(主机 / IP / 端口 / 角色 / 来源)",
                    "泛解析识别(通配区剔除,清单不再虚高)",
                    "IP 画像(ASN / 网段 / 国家 / 云厂商 / 反解)",
                    "域名注册信息(RDAP / WHOIS,含到期倒计时)",
                ],
            ),
            PlanCapability(
                name=settings.PLAN_PRO,
                title="发现 + 探活审计",
                description="在 Basic 之上做高并发 HTTP 探活与全域邮件审计",
                features=[
                    "HTTP 探活(状态码 / 标题 / Server)",
                    "TLS 证书情报(有效期 / 信任链)",
                    "安全响应头评估(HSTS / CSP / Cookie)",
                    "SPF + DMARC 全域邮件伪造审计",
                    "主机型号识别(SNMP / CPE / SSH 横幅 / Server 头,带证据与置信度)",
                    "服务横幅与端口指纹(只打已知开放的端口)",
                    "技术栈指纹(自研识别,不依赖外部工具)",
                ],
            ),
            PlanCapability(
                name=settings.PLAN_ULTRA,
                title="发现 + 探活审计 + 接管检测",
                description="在 Pro 之上做子域名接管检测(CNAME × 正文指纹双信号)",
                features=[
                    "CNAME 链解析与托管商识别",
                    "悬空页面指纹交叉验证",
                    "High / Low 置信度分级,严控误报",
                    "以上全部 + 资产清单里的型号 / 画像 / 角色",
                ],
            ),
        ],
        # 扫描深度(1.1.10)。改由后端下发而不是前端写死:档位名、标题、每一项
        # 放大的具体数字都来自 app/core/depth.py,前端只负责画。
        depths=[
            DepthCapability(
                name=item["name"],
                title=item["title"],
                description=item["description"],
                features=item["features"],
                requires_active=item["requires_active"],
            )
            for item in depth_profile.describe(settings)
        ],
        limits={
            "probe_targets": settings.PRO_MAX_PROBE_TARGETS,
            "probe_concurrency": settings.PROBE_CONCURRENCY_CAP,
            "audit_targets": settings.PRO_MAX_AUDIT_TARGETS,
            "takeover_targets": settings.ULTRA_MAX_TAKEOVER_TARGETS,
            "tls_targets": settings.PROBE_TLS_MAX_TARGETS,
            "batch_domains": settings.BATCH_MAX_DOMAINS,
            "inventory_max_rows": settings.INVENTORY_MAX_ROWS,
            "inventory_max_resolve": settings.INVENTORY_MAX_RESOLVE,
            "deep_max_ip_enrich": settings.DEEP_MAX_IP_ENRICH,
            "deep_max_banner_hosts": settings.DEEP_MAX_BANNER_HOSTS,
            # 深度档生效后的真实数字(1.1.10)。前端用它显示"深度扫描会用到 5000",
            # 而不是自己去猜一个 —— 猜的数字和实际不一致时,用户只会觉得这功能没用。
            "deep_inventory_max_resolve": deep_cfg.INVENTORY_MAX_RESOLVE,
            "deep_max_ip_enrich_effective": deep_cfg.DEEP_MAX_IP_ENRICH,
            "deep_max_banner_hosts_effective": deep_cfg.DEEP_MAX_BANNER_HOSTS,
            # 泛解析(2.0):前端/CLI 用它解释"这次探了几个父域、深度档会探几个"。
            "wildcard_enabled": bool(settings.WILDCARD_ENABLED),
            "wildcard_samples": settings.WILDCARD_SAMPLES,
            "wildcard_max_parents": settings.WILDCARD_MAX_PARENTS,
            "deep_wildcard_max_parents_effective": deep_cfg.WILDCARD_MAX_PARENTS,
            "depths": list(depth_profile.DEPTHS),
            "job_ttl_seconds": settings.JOB_TTL_SECONDS,
            "cache_ttl_seconds": settings.CACHE_TTL_SECONDS,
            "cache_stale_max_seconds": settings.CACHE_STALE_MAX_SECONDS,
            # 外部工具适配层的成本上限(见 docs/ADAPTERS.md §12)
            "adapter_max_targets": settings.ADAPTER_MAX_TARGETS,
            "adapter_max_new_subdomains": settings.ADAPTER_MAX_NEW_SUBDOMAINS,
            "adapter_timeout_seconds": settings.ADAPTER_TIMEOUT_SECONDS,
            "adapter_active_enabled": bool(settings.ADAPTER_ACTIVE_ENABLED),
            # 主动授权策略(1.1.7:默认 consent = 逐次勾选,不校验域名清单)。
            # 前端据此决定"主动探测"勾选框下面那句提示写什么。
            "active_scope_mode": adapter_scope.scope_mode(settings),
        },
    )
    # 2.1.0:界面语言。计划/深度的说明由后端生成(与配置一致),因此翻译也在这里做;
    # 默认 zh 返回原文,老客户端的响应不变。
    if i18n.normalize_language(lang) == "en":
        meta.plans = i18n.localize_plans(meta.plans, lang)
        meta.depths = i18n.localize_depths(meta.depths, lang)
    return meta


@app.get("/api/meta", response_model=ApiMeta, tags=["meta"])
async def api_meta(lang: str = Query("zh", description="界面语言 / interface language: zh / en")):
    """给 WebUI / CLI 的能力与限额元信息。前端据此渲染计划卡片与鉴权输入框。"""
    return _api_meta(lang)


# 强制重新探测工具可用性的最小间隔。版本探测要 exec 十几个子进程,不能让一个
# 未鉴权的端点被反复触发(它会拉起真实进程)。缓存本身是 300s,这里再兜一道。
_ADAPTER_PROBE_MIN_INTERVAL = 60.0
_last_adapter_probe = 0.0


def _passive_sources_summary(*, rows: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """被动源的配置状态(纯本地判断,不发请求)。

    为什么放在 `/api/adapters` 而不是另开端点:运维要回答的问题只有一个 ——
    "这个功能现在到底能干点什么"。拆成两个端点,他就一定只看其中一个。

    ``rows`` 可由调用方预先在**线程里**取好(1.1.4):``describe()`` 会读一次
    ``source_state.json``,放在请求路径上同步读盘就是"为了显示一串数字而卡住
    整个事件循环"。调用方用 ``asyncio.to_thread`` 取,这里只做组装。
    """
    from app.services import sources as passive_sources

    if rows is None:
        rows = passive_sources.describe(settings)
    return {
        "total": len(rows),
        "configured": sum(1 for row in rows if row["configured"]),
        "selected": sum(1 for row in rows if row["configured"] and row["selected"]),
        "mode": str(getattr(settings, "PASSIVE_EXTRA_SOURCES", "auto")),
        "items": rows,
    }


@app.get("/api/adapters", tags=["meta"])
async def api_adapters(refresh: bool = Query(False, description="强制重新探测工具可用性")):
    """外部工具适配层的能力矩阵 + 实际可用性。

    这是"这个功能到底装没装好"的唯一权威答案:前端面板与 `reconifyx tools`
    都读它。字段里的 `reason` 是一句可以直接照做的话(缺哪个二进制、需要什么 key、
    或者"PATH 上那个 httpx 是 Python 的")。
    """
    global _last_adapter_probe
    force = bool(refresh) and (time.time() - _last_adapter_probe) > _ADAPTER_PROBE_MIN_INTERVAL
    if force:
        _last_adapter_probe = time.time()

    rows = await adapter_pipeline.adapter_health(settings, force=force)
    # 被动源的冷却状态存在一个小 JSON 文件里。读它必须在**线程里**做:
    # 请求路径上同步读盘会把整个事件循环卡住(Windows 上还可能被安全软件扫一遍)。
    from app.services import sources as passive_sources

    passive_rows = await asyncio.to_thread(passive_sources.describe, settings)
    return {
        "status": "ok",
        "enabled": bool(settings.ADAPTERS_ENABLED),
        "route": str(settings.ADAPTER_ROUTE),
        "active_enabled": bool(settings.ADAPTER_ACTIVE_ENABLED),
        "safe_mode": bool(settings.ADAPTER_SAFE_MODE),
        # 主动扫描的授权范围。放在这里是刻意的:前端要能一句话回答
        # "我现在点一下,会不会有包打到别人家的服务器上"。
        "active_scope": adapter_scope.summary(settings),
        "passive_sources": _passive_sources_summary(rows=passive_rows),
        "replace_builtin": bool(settings.ADAPTER_REPLACE_BUILTIN_SUBDOMAINS),
        "dns_memory_enabled": bool(settings.ADAPTER_DNS_MEMORY_ENABLED),
        "count": len(rows),
        "enabled_count": sum(1 for row in rows if row.get("enabled")),
        "available_count": sum(
            1 for row in rows if row.get("enabled") and row.get("available")
        ),
        "adapters": rows,
    }


@app.get("/api/preflight", tags=["meta"])
async def api_preflight(refresh: bool = Query(False, description="强制重新探测工具")):
    """启动预检的快照:那批默认工具里哪些真的能跑,缺的该怎么装。

    和 `/api/adapters` 的分工:那个是完整能力矩阵(19 个适配器 + 被动源 +
    主动授权范围),给人逐项排查用;这个是"这次启动到底带上了哪些工具",
    适合放在页面顶部当一条状态 —— 一张 19 行的表没人会天天看,一行
    "工具 17/17 就绪"才会被看见。

    `available=false` 的行一律带一句能直接照做的 `reason`:`not installed
    (no `subfinder` on PATH)`、`found ... but could not read a version`、
    或者"缺 nmap-services 数据文件"。判据与扫描时用的是同一套(`locate.py`),
    所以这里说就绪,扫描时就不会突然找不到工具。
    """
    report = await adapter_preflight.run(settings, force=bool(refresh))
    return {"status": "ok", **adapter_preflight.to_dict(report)}


# ---------------- 健康检查与指标 ----------------


@app.get("/healthz", include_in_schema=False)
async def healthz():
    """存活探针:只证明进程还能响应,不触碰任何外部依赖。"""
    return {"status": "ok", "version": settings.VERSION}


@app.get("/readyz", include_in_schema=False)
async def readyz():
    """就绪探针:额外检查历史库是否可用(不可用时服务仍可扫描,只是没有 diff)。"""
    return {
        "status": "ok",
        "version": settings.VERSION,
        "history": bool(history.enabled),
        "auth_required": bool(settings.API_KEY),
    }


@app.get("/metrics", include_in_schema=False)
async def metrics_endpoint():
    """Prometheus 文本格式指标。高频拉取,因此不计入限流。"""
    jobs = await job_store.stats()
    hist = await history.stats()
    METRICS.gauge("reconifyx_jobs", jobs["inflight"], state="inflight")
    METRICS.gauge("reconifyx_jobs", jobs["total"], state="total")
    METRICS.gauge("reconifyx_cache_entries", await cache.size())
    for state, value in cache.stats().items():
        # 绝对赋值,不是 inc:cache.stats() 返回的就是**进程内累计值**,拿它去叠加
        # 等于每抓一次 /metrics 就把历史总量再加一遍 —— 计数器变成"抓取次数 ×
        # 真实事件数",rate()/increase() 全失真,缓存命中率面板永远是错的。
        METRICS.counter_set("reconifyx_cache_events_total", value, outcome=state)
    for phase, value in _discovery_sf.stats().items():
        METRICS.gauge("reconifyx_singleflight_total", value, scope="discovery", phase=phase)
    METRICS.gauge("reconifyx_history_scans", hist.get("scans", 0))
    METRICS.gauge("reconifyx_history_domains", hist.get("domains", 0))
    return Response(content=render_text(), media_type="text/plain; version=0.0.4; charset=utf-8")


# ---------------- 扫描:异步 job ----------------


@app.post(
    "/scan",
    response_model=ScanJobAccepted,
    status_code=202,
    tags=["scan"],
    responses={400: {"model": PlanNotAvailableResponse}},
)
async def create_scan(body: ScanJobCreate):
    """提交一次异步扫描,毫秒级返回 job_id。

    domain 已由 ScanJobCreate 归一化 + 校验为合法 FQDN(它会进入缓存键与结果文件名)。
    """
    plan_norm = body.plan.strip().lower()

    # 未知计划兜底:及时返回 400 + 可用计划清单,而不是给出一个永远轮询不到结果的 job
    if plan_norm not in _valid_plans():
        return JSONResponse(
            status_code=400,
            content=PlanNotAvailableResponse(
                requested_plan=body.plan,
                message=f"Unsupported plan '{body.plan}'. Available: Basic / Pro / Ultra.",
            ).model_dump(),
        )

    return await _create_job(body.domain, plan_norm, body.modes, body.depth)


@app.post(
    "/scan/batch",
    response_model=BatchScanAccepted,
    status_code=202,
    tags=["scan"],
)
async def create_batch_scan(body: BatchScanCreate):
    """批量提交:同一个计划 + 多个域名。

    语义是"尽量都排上":每个域名独立成一个 job(独立轮询、独立去重),不会因为其中
    一个域名缓存命中就整批秒回。上限由 ``BATCH_MAX_DOMAINS`` 控制。
    """
    plan_norm = body.plan.strip().lower()
    if plan_norm not in _valid_plans():
        return JSONResponse(
            status_code=400,
            content=PlanNotAvailableResponse(
                requested_plan=body.plan,
                message=f"Unsupported plan '{body.plan}'. Available: Basic / Pro / Ultra.",
            ).model_dump(),
        )
    if len(body.domains) > settings.BATCH_MAX_DOMAINS:
        return _error(
            400,
            f"too many domains ({len(body.domains)}); limit is {settings.BATCH_MAX_DOMAINS}",
        )

    jobs = [
        await _create_job(domain, plan_norm, body.modes, body.depth)
        for domain in body.domains
    ]
    return BatchScanAccepted(plan=plan_norm, jobs=jobs)


@app.get("/scan/{job_id}", response_model=ScanJobStatus, tags=["scan"])
async def get_scan(job_id: str):
    """轮询任务状态。completed 时携带完整结果;过期/不存在返 404。"""
    job = await job_store.get(job_id)  # 内部懒清理:过期即删并返 None
    if job is None:
        return _error(404, "job not found or expired")
    return ScanJobStatus(
        job_id=job.job_id,
        domain=job.domain_key,
        plan=_plan_display(job.plan),
        status=job.status,
        modes=job.modes,
        plan_requested=_plan_display(job.plan_requested) if job.plan_requested else None,
        depth=job.depth,
        created_at=_epoch_to_iso(job.created_at) or "",
        finished_at=_epoch_to_iso(job.finished_at),
        from_cache=job.from_cache,
        degraded=job.degraded,
        sources=job.sources if job.sources is not None else [],
        error=job.error,
        saved_path=job.saved_path,
        elapsed_ms=job.elapsed_ms,
        result=job.result,
    )


async def _completed_job(job_id: str):
    """取一个已完成且有结果的 job;失败时返回 (None, 错误响应)。"""
    job = await job_store.get(job_id)
    if job is None:
        return None, _error(404, "job not found or expired (results are kept for a limited time)")
    if job.status == FAILED:
        return None, _error(409, f"job failed: {job.error or 'unknown error'}")
    if job.status != COMPLETED or job.result is None:
        return None, _error(409, f"job is not finished yet (status={job.status})")
    return job, None


@app.get("/scan/{job_id}/export", tags=["scan"])
async def export_scan(
    job_id: str,
    format: str = Query("json", description="json / csv / md"),
    lang: str = Query("zh", description="Markdown report language: zh / en"),
):
    """导出结果:json(完整快照)/ csv(一行一个主机)/ md(人读报告)。"""
    fmt = format.strip().lower()
    if fmt not in export_service.EXPORT_FORMATS:
        return _error(400, f"unsupported format '{format}'; use json / csv / md")

    job, err = await _completed_job(job_id)
    if err is not None:
        return err

    payload = _job_payload(job)
    content, media_type, _ext = await asyncio.to_thread(
        export_service.render, fmt, payload, lang=i18n.normalize_language(lang)
    )
    filename = export_service.suggested_filename(payload, fmt)
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/scan/{job_id}/diff", response_model=ScanDiff, tags=["scan"])
async def scan_diff(job_id: str):
    """本次结果与同域名上一次扫描的差异(新增/消失的子域、URL、接管信号、IP)。"""
    job, err = await _completed_job(job_id)
    if err is not None:
        return err

    risk = getattr(job.result, "risk", None)
    current = diff_service.build_snapshot(
        domain=job.domain_key,
        plan=job.plan_key or job.plan,
        job_id=job.job_id,
        finished_at=job.finished_at or time.time(),
        result=job.result,
        risk_score=int(getattr(risk, "risk_score", 0) or 0),
        degraded=bool(job.degraded),
    )
    previous = await history.previous(
        job.domain_key,
        job.plan_key or job.plan,
        job.job_id,
        before=job.finished_at,
        healthy_only=True,
    )
    return diff_service.compute_diff(job.domain_key, previous, current)


# ---------------- 历史 / DNS ----------------


@app.get("/history", tags=["history"])
async def list_history(
    domain: str = Query(..., description="主域名"),
    limit: int = Query(20, ge=1, le=200, description="返回条数"),
):
    """某域名的历史扫描列表(新的在前)。用于看风险分随时间的变化。"""
    try:
        domain_key = normalize_domain(domain)
    except ValueError as exc:
        return _error(400, str(exc))

    rows = await history.recent(domain_key, limit)
    entries = [
        HistoryEntry(
            job_id=str(row.get("job_id") or ""),
            plan=_plan_display(str(row.get("plan") or "basic")),
            finished_at=_epoch_to_iso(row.get("finished_at")) or "",
            risk_score=int(row.get("risk_score") or 0),
            degraded=bool(row.get("degraded")),
            total_found=int(row.get("total_found") or 0),
            total_live=int(row.get("total_live") or 0),
        )
        for row in rows
    ]
    return {"status": "success", "domain": domain_key, "count": len(entries), "entries": entries}


@app.get("/dns", response_model=DnsIntel, tags=["dns"])
async def dns_lookup(domain: str = Query(..., description="主域名")):
    """只查 DNS 情报(A/AAAA/NS/MX/TXT/CAA/SOA),不跑子域名发现。

    这是"轻量一眼":判断域名托管在哪、有没有 CAA、邮件记录齐不齐,
    几百毫秒就能回答,不需要等整个扫描。
    """
    try:
        domain_key = normalize_domain(domain)
    except ValueError as exc:
        return _error(400, str(exc))

    key = f"dns::{domain_key}"
    state, cached = await cache.get_with_state(key)
    if state == cache.FRESH and cached is not None:
        return cached

    intel = await dns_service.collect(domain_key, settings)
    # DNS 记录变化远没子域名快,单独用一个 5 分钟窗口,避免把 namespace 挤满
    if intel is not None:
        await cache.set(key, intel, fresh_ttl=300)
        return intel
    return _error(503, "DNS intel is disabled (DNS_INTEL_ENABLED=false)")


# ---------------- 同步调试端点 ----------------


@app.get(
    "/debug/scan",
    # 不锁死 response_model:同一端点按 plan 返回 ScanResponse / ProScanResponse /
    # UltraScanResponse 三种结构。锁死会把 Pro 的 live_assets/email_audit 裁掉。
    responses={200: {"model": ScanResponse}, 502: {}},
    tags=["debug"],
)
async def scan(
    domain: str = Query(..., min_length=3, description="待测绘的主域名,如 example.com"),
    plan: str = Query("Basic", description="订阅计划:Basic / Pro / Ultra"),
    mode: str = Query(
        "plan",
        description="探测方式:plan(跟随计划,默认)/ passive / active / both",
    ),
    depth: str = Query(
        "normal",
        description="扫描深度:normal(默认)/ deep。deep 放大解析 / 画像 / 横幅预算",
    ),
):
    """同步扫描(阻塞至完成)。适合脚本与调试;生产请用 POST /scan + 轮询。

    1.1.7 起多一个 `mode` 参数:`plan`(默认,等价于旧行为)/ `passive` / `active` /
    `both`。只想要其中一种时显式选它 —— 默认不选就是"跟随计划",不会因为升级
    就突然开始向目标发 HTTP。
    """
    plan_norm = plan.strip().lower()

    # 同步调试端点也要过同一套域名校验:它同样会把 domain 写进缓存键。
    try:
        domain_key = normalize_domain(domain)
    except ValueError as exc:
        return _error(400, str(exc))

    try:
        modes = modes_from_choice(mode)
    except ValueError as exc:
        return _error(400, str(exc))

    try:
        level = depth_profile.normalize(depth)
    except ValueError as exc:
        return _error(400, str(exc))

    # 未知计划:与 POST /scan 保持一致返回 400(以前这里返回 200,前端会当成成功)
    if plan_norm not in _valid_plans():
        return JSONResponse(
            status_code=400,
            content=PlanNotAvailableResponse(
                requested_plan=plan,
                message=f"Unsupported plan '{plan}'. Available: Basic / Pro / Ultra.",
            ).model_dump(),
        )

    effective, _requested = _effective_plan(plan_norm, modes)
    if effective == "pro":
        return await _serve_cached(
            domain_key, effective, ProScanResponse, "Pro", modes, level
        )
    if effective == "ultra":
        return await _serve_cached(
            domain_key, effective, UltraScanResponse, "Ultra", modes, level
        )
    return await _serve_cached(domain_key, effective, ScanResponse, "Basic", modes, level)


# ---------------- 编程入口(CLI / 库调用)----------------


async def scan_domain(
    domain: str,
    plan: str = "Basic",
    modes: Optional[ScanModes] = None,
    depth: Optional[str] = None,
):
    """直接跑一次完整管线,不经过 HTTP 与 job 编排。

    供 CLI 与把 ReconifyX 当库用的脚本调用。返回
    ``(domain_key, plan_norm, data, degraded, sources)``;``plan_norm`` 是**生效**
    的计划(勾了主动却选了 Basic 时会升到 pro,见 `_effective_plan`)。

    与 API 路径共享同一条管线函数,所以缓存、single-flight、降级语义完全一致:
    CLI 跑过的域名,紧接着用 API 查会直接命中缓存。
    """
    domain_key = normalize_domain(domain)
    plan_norm = (plan or "basic").strip().lower()
    if plan_norm not in _valid_plans():
        raise ValueError(
            f"unsupported plan {plan!r}; use one of {', '.join(_valid_plans())}"
        )
    plan_norm, _requested = _effective_plan(plan_norm, modes)
    # CLI 路径不经过 FastAPI 的 lifespan,这里自己装一次(幂等)
    quiet_windows_reset_noise()
    data, degraded, sources = await _run_plan(
        domain_key, plan_norm, modes, depth_profile.normalize(depth)
    )
    return domain_key, plan_norm, data, degraded, sources


@app.get("/api/plans", include_in_schema=False)
async def plans_alias():
    """兼容别名:部分脚本先探测能力再提交扫描。"""
    return _api_meta()


# ---------------- HTTP 语义:让 GET 路由同时接受 HEAD ----------------
#
# 为什么要有这一段:``curl -I``、只发 HEAD 的 uptime 监控、以及不少负载均衡的
# 健康检查全用 HEAD 探活。当前 FastAPI 版本不再给 GET 路由自动补 HEAD,于是
# ``HEAD /healthz`` 返回 **405** —— 一个"服务好得很"的进程被监控判成不可用,
# 而 405 看起来还像"这个路由不存在",排查方向完全跑偏(GET /healthz 是 200)。
#
# 为什么在这里统一补,而不是给每个端点写 @app.head:后者一定会漏,而且以后每加
# 一个 GET 端点都得记得加 —— 这是一条会随代码增长而退化的规则。放在所有路由
# 注册完之后扫一遍,新端点自动生效。
for _route in app.router.routes:  # pragma: no cover - 纯注册逻辑
    _methods = getattr(_route, "methods", None)
    if _methods and "GET" in _methods and "HEAD" not in _methods:
        _methods.add("HEAD")


# 让 `python -m app.main` 也能直接起服务(打包后的 exe 走 launcher.py)
if __name__ == "__main__":  # pragma: no cover
    import uvicorn

    uvicorn.run(app, host=settings.HOST, port=settings.PORT, log_level=settings.LOG_LEVEL)


# 显式导出,方便测试与外部脚本 `from app.main import app`
__all__ = [
    "app",
    "build_payload",
    "history",
    "job_store",
    "scan_domain",
    "settings",
]
