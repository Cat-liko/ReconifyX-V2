"""适配层与三条管线的接缝 —— `main.py` 唯一需要调用的入口。

设计原则：**这一层永不抛异常。**
--------------------------------
`main.py` 里每个 `augment_*` 调用都夹在核心管线中间。如果它抛异常，一次扫描就
500 了 —— 而适配器只是"增强"，不是必需品。所以每个函数体都包在
`try/except Exception` 里，失败时**原样返回入参**，让管线退化成 1.0 的行为。

三个阶段的划分（按能力，不按工具）
----------------------------------
    augment_passive   SUBDOMAIN + DNS            ← Basic 阶段
    augment_active    HTTP + TECH + PORT + TLS
                      + WAF + URL + OSINT        ← Pro 阶段
    augment_takeover  TAKEOVER + SCREENSHOT
                      + ORCHESTRATE              ← Ultra 阶段

Ultra = Pro 阶段 + 接管阶段（与 `_run_ultra_discovery` 的结构一致）。
每个能力只属于一个阶段，所以同一个工具在一次扫描里**不会被跑两次** ——
这条约束很实际：naabu 跑两次 = 双倍端口扫描流量。

并发控制
--------
`ADAPTER_MAX_CONCURRENCY`（默认 4）个信号量。为什么不把十几个适配器全部并发：
每个都是一个独立进程，同时起十几个会在低配机器上把 CPU 和句柄打满，而且那一瞬间
的出站流量特征非常"扫描器"。4 个是"够快又不显眼"的折中。
"""

import asyncio
import logging
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from app.schemas.scan import (
    ActiveScopeSummary,
    AssetRecord,
    DnsMemorySummary,
    EnrichmentReport,
)
from app.services.adapters import dns_memory, merge, registry, scope
from app.services.adapters.base import (
    AdapterObservation,
    AdapterOptions,
    AdapterResult,
    BaseAdapter,
    Capability,
    Route,
)

logger = logging.getLogger("reconifyx.adapters")

#: 三个阶段各自负责的能力。**每个能力只能出现在一个集合里**(见模块 docstring)。
_PASSIVE_CAPS = {Capability.SUBDOMAIN, Capability.DNS}
_ACTIVE_CAPS = {
    Capability.HTTP,
    Capability.TECH,
    Capability.PORT,
    Capability.TLS,
    Capability.WAF,
    Capability.URL,
    Capability.OSINT,
}
_TAKEOVER_CAPS = {
    Capability.TAKEOVER,
    Capability.SCREENSHOT,
    Capability.ORCHESTRATE,
}

#: 1.0 就有的三个内置源 + 适配层的汇总项。判断"谁算骨干之外的第二证据源"时排除它们。
_LEGACY_SOURCE_NAMES = frozenset(
    {"crt.sh", "certspotter", "fofa", "builtin-subdomains", "adapters", "unknown"}
)


@dataclass
class _Phase:
    """一个阶段跑完的增量。"""

    results: List[AdapterResult]
    subdomains_added: int = 0
    assets_added: int = 0
    endpoints_added: int = 0
    urls_found: int = 0
    emails_found: int = 0
    tech_hosts: int = 0
    truncated: bool = False
    memory: Optional[DnsMemorySummary] = None


def _route_mode(settings: Any) -> str:
    return str(getattr(settings, "ADAPTER_ROUTE", "passive") or "passive").strip().lower()


def _active_scope(domain: str, settings: Any) -> ActiveScopeSummary:
    """主动授权结论 —— 每次都记,不管这次有没有真的跑主动工具。

    理由:用户看 Basic 报告时就应该知道"这个域现在允许被主动扫吗"。
    等他在 Ultra 阶段发现"怎么什么主动工具都没跑"再回头查配置,已经晚了。
    """
    payload = scope.summary(settings, domain)
    return ActiveScopeSummary(
        mode=str(payload.get("mode") or "allowlist"),
        authorized=bool(payload.get("authorized", False)),
        target=str(payload.get("target") or ""),
        allowlist=list(payload.get("allowlist") or []),
        allowlist_detail=list(payload.get("allowlist_detail") or []),
        expired=list(payload.get("expired") or []),
        rejected=list(payload.get("rejected") or []),
        networks=list(payload.get("networks") or []),
        checked_on=scope.today_iso(),
        note=scope.note(settings, domain),
    )


def _report(settings: Any, domain: str = "") -> EnrichmentReport:
    report = EnrichmentReport(enabled=True, route=_route_mode(settings))
    if domain:
        report.active_scope = _active_scope(domain, settings)
    return report


def _extend(report: EnrichmentReport, phase: _Phase) -> None:
    """把一个阶段的增量并进总账(就地改,EnrichmentReport 是可变的 pydantic 模型)。"""
    report.sources.extend(merge.build_sources(phase.results))
    report.subdomains_added += phase.subdomains_added
    report.assets_added += phase.assets_added
    report.endpoints_added += phase.endpoints_added
    report.urls_found += phase.urls_found
    report.emails_found += phase.emails_found
    report.tech_hosts += phase.tech_hosts
    report.truncated = report.truncated or phase.truncated
    if phase.memory is not None:
        previous = report.dns_memory or DnsMemorySummary()
        report.dns_memory = DnsMemorySummary(
            total_known=max(previous.total_known, phase.memory.total_known),
            recalled=previous.recalled + phase.memory.recalled,
            new_hosts=previous.new_hosts + phase.memory.new_hosts,
        )
    if any(result.degraded for result in phase.results):
        report.degraded = True


def _options(domain: str, settings: Any, *, band: str, targets: Sequence[str]) -> AdapterOptions:
    return AdapterOptions(
        domain=domain,
        targets=list(targets or []),
        band=band,
        deep=band == "ultra",
        max_targets=int(getattr(settings, "ADAPTER_MAX_TARGETS", 2000) or 2000),
        rate_limit=int(getattr(settings, "ADAPTER_ACTIVE_RATE_LIMIT", 50) or 50),
    )


# ---------------------------------------------------------------------------
# 执行
# ---------------------------------------------------------------------------


async def _run_adapters(
    adapters: Sequence[BaseAdapter], target: str, options: AdapterOptions, settings: Any
) -> List[AdapterResult]:
    """并发(受信号量约束)跑一组适配器。单个失败不拖累其它。"""
    if not adapters:
        return []

    limit = max(1, int(getattr(settings, "ADAPTER_MAX_CONCURRENCY", 4) or 4))
    semaphore = asyncio.Semaphore(limit)

    async def one(adapter: BaseAdapter) -> AdapterResult:
        async with semaphore:
            try:
                return await adapter.run(target, options)
            except Exception as exc:  # noqa: BLE001 - 基类已兜底,这里是双保险
                logger.warning("adapter %s crashed", adapter.name, exc_info=True)
                return AdapterResult.failed_result(
                    source_name=adapter.name,
                    capability=adapter.capability.value,
                    route=adapter.route.value,
                    reason=f"adapter crashed: {type(exc).__name__}: {exc}",
                )

    return list(await asyncio.gather(*(one(adapter) for adapter in adapters)))


def _select(settings: Any, *, band: str, caps: Set[Capability]) -> List[BaseAdapter]:
    """挑出该阶段要跑的适配器(能力过滤 + 注册表的全部条件)。"""
    chosen = registry.select(settings, band=band)
    return [adapter for adapter in chosen if adapter.capability in caps]


# ---------------------------------------------------------------------------
# 阶段 1:被动发现(Basic)
# ---------------------------------------------------------------------------


async def builtin_replacement(settings: Any) -> Optional[str]:
    """是否该用适配器**替换**内置子域名源。返回替换者名字,否则 None。

    只有同时满足三个条件才替换:
      1. `ADAPTER_REPLACE_BUILTIN_SUBDOMAINS=true`(用户明确要求);
      2. 至少一个 passive 子域名适配器在配置里被启用;
      3. 它**真的就绪**(二进制存在 + 版本指纹通过,不是"配置里写了")。

    第 3 条是整个设计的关键。如果只按配置判断,用户把 subfinder 写进白名单却没装,
    我们会跳过 crt.sh / CertSpotter,然后拿到一份空清单 —— 那是比不替换糟糕得多的
    结果。"绝不假装扫完了"是这个项目的底线(见 docs/DESIGN.md §5)。
    """
    if not getattr(settings, "ADAPTERS_ENABLED", True):
        return None
    if not getattr(settings, "ADAPTER_REPLACE_BUILTIN_SUBDOMAINS", False):
        return None

    try:
        candidates = [
            adapter
            for adapter in _select(settings, band="basic", caps={Capability.SUBDOMAIN})
            if adapter.route is Route.PASSIVE
        ]
        if not candidates:
            return None
        from app.services.adapters import locate

        candidates.sort(key=lambda a: (-a.priority, a.name))
        infos = await locate.probe_many(candidates, settings)
        for adapter, info in zip(candidates, infos):
            if info.ok:
                return adapter.name
    except Exception:  # noqa: BLE001 - 替换是优化,判定失败就当不替换
        logger.warning("adapter replacement check failed", exc_info=True)
    return None


async def augment_passive(
    domain: str,
    subdomains: List[str],
    assets: List[AssetRecord],
    degraded: bool,
    sources: List[Any],
    settings: Any,
) -> Tuple[Optional[EnrichmentReport], List[str], List[AssetRecord], List[Any], bool]:
    """Basic 增强:被动子域 + 解析 + 被动 DNS 记忆。

    返回值与入参一一对应(多一个 report),方便 `main.py` 里做元组重绑定。
    **任何异常都返回入参原值。**
    """
    if not getattr(settings, "ADAPTERS_ENABLED", True):
        return None, subdomains, assets, sources, degraded

    try:
        adapters = _select(settings, band="basic", caps=_PASSIVE_CAPS)
        options = _options(domain, settings, band="basic", targets=subdomains or [domain])
        results = await _run_adapters(adapters, domain, options, settings)

        accumulator = merge.EnrichmentAccumulator(domain, settings)
        for result in results:
            accumulator.feed(result)

        # ---- 被动 DNS 记忆:先召回,再记录 ----
        memory_summary: Optional[DnsMemorySummary] = None
        recalled_hosts: Set[str] = set()
        store = None
        if getattr(settings, "ADAPTER_DNS_MEMORY_ENABLED", True):
            try:
                store = dns_memory.get_store(settings)
                if not store._ready:
                    await store.init()
                if store.enabled:
                    known = await store.recall(domain)
                    recalled_hosts = {
                        host
                        for host in known
                        if merge.is_acceptable_host(
                            host, domain, int(getattr(settings, "ADAPTER_MAX_SUB_DEPTH", 6) or 6)
                        )
                    }
            except Exception:  # noqa: BLE001 - 记忆是增强
                logger.warning("dns memory recall failed", exc_info=True)
                store = None

        cap = int(getattr(settings, "ADAPTER_MAX_NEW_SUBDOMAINS", 5000) or 5000)
        merged_subs, added, truncated = merge.merge_subdomains(
            subdomains, accumulator.subdomains, cap=cap
        )
        # 召回:只在"在线源没给出"时才补 —— 已经是子域的不用再算一次
        missing = sorted(recalled_hosts - set(merged_subs))
        recalled_count = 0
        if missing:
            merged_subs, recalled_count, recalled_truncated = merge.merge_subdomains(
                merged_subs, missing, cap=cap
            )
            truncated = truncated or recalled_truncated
            added += recalled_count

        merged_assets, assets_added = merge.merge_assets(assets, list(accumulator.extra_assets.values()))

        # ---- 写回记忆库(把内置源与适配器的并集一起记) ----
        if store is not None and store.enabled:
            try:
                delta = await store.remember(domain, merged_subs, source="scan")
                memory_summary = DnsMemorySummary(
                    total_known=delta.total_known,
                    recalled=recalled_count,
                    new_hosts=delta.new_hosts,
                )
            except Exception:  # noqa: BLE001
                logger.warning("dns memory write failed", exc_info=True)

        phase = _Phase(
            results=results,
            subdomains_added=added - recalled_count if added >= recalled_count else added,
            assets_added=assets_added,
            truncated=truncated,
            memory=memory_summary,
        )
        report = _report(settings, domain)
        _extend(report, phase)

        note_bits = []
        if truncated:
            note_bits.append(
                f"new subdomains capped at {cap}; the rest were dropped"
            )
        if recalled_count:
            note_bits.append(f"{recalled_count} host(s) recalled from local DNS memory")
        # 骨干挂但冗余源还在出货:这是 1.1.1 加冗余之后最常见的"半残"现场。
        # 必须同时说两句话 ——(a) 有别的源看到了东西,(b) 覆盖仍然不完整。
        # 只说 (a) 会让人误以为没事,只说 (b) 又解释不了为什么清单不是空的。
        if degraded:
            secondary = [
                src
                for src in (sources or [])
                if src.ok and src.name not in _LEGACY_SOURCE_NAMES
            ]
            if secondary:
                found = sum(int(getattr(src, "count", 0) or 0) for src in secondary)
                note_bits.append(
                    f"certificate-transparency sources failed, but "
                    f"{len(secondary)} secondary source(s) still reported "
                    f"{found} host(s); coverage is likely incomplete"
                )
        report.note = "; ".join(note_bits)

        # ---- degraded:适配器接住了内置源的缺口,就不该再报 degraded ----
        if degraded and merged_subs:
            healthy = [r for r in results if r.ok and not r.degraded]
            if healthy:
                names = ", ".join(r.source_name for r in healthy[:4])
                degraded = False
                note = (
                    f"built-in discovery sources failed; {names} supplied "
                    f"{len(merged_subs)} host(s)"
                )
                report.note = _append_note(report.note, note)
                sources = list(sources or [])
                sources.append(_source_health("adapters", True, len(merged_subs), note))

        return report, merged_subs, merged_assets, sources, degraded
    except Exception:  # noqa: BLE001 - 适配层永不拖垮管线
        logger.warning("passive adapter phase failed for %s", domain, exc_info=True)
        return None, subdomains, assets, sources, degraded


# ---------------------------------------------------------------------------
# 阶段 2:主动增强(Pro / Ultra)
# ---------------------------------------------------------------------------


async def augment_active(
    domain: str,
    subdomains: List[str],
    assets: List[AssetRecord],
    live_assets: List[Any],
    report: Optional[EnrichmentReport],
    degraded: bool,
    sources: List[Any],
    settings: Any,
    *,
    band: str = "pro",
) -> Tuple[
    Optional[EnrichmentReport], List[str], List[AssetRecord], List[Any], List[Any], bool
]:
    """Pro/Ultra 增强:探活指纹、端口、TLS/SAN、URL、OSINT。

    返回 (report, subdomains, assets, live_assets, sources, degraded)。

    **为什么端口/IP 必须在这里真的合并进去**(而不是只记一个计数):
    naabu / nmap 的全部价值就是"`192.0.2.10:443/tcp nginx 1.24.0`"。如果不把它们
    并进 `assets`，用户会在报告里看到"新增 IP 2"却找不到任何一个端口 —— 那是
    "计数器说谎"这一类最难发现的 bug。所以 `_merge_asset` 的产物在这里落库。

    主动阶段也可能发现**新主机**(TLS SAN 扩张、OSINT 的 vhost)，所以子域清单同样
    要并回来，并受 `ADAPTER_MAX_NEW_SUBDOMAINS` 约束。
    """
    if not getattr(settings, "ADAPTERS_ENABLED", True):
        if report is not None:
            report.active_scope = _active_scope(domain, settings)
        return report, subdomains, assets, live_assets, sources, degraded

    # 授权结论必须**当场重算**,不能沿用 Basic 那一份。
    # Pro/Ultra 的 report 是 `base.enrichment.model_copy(deep=True)` —— 而 Basic
    # 结果可能来自 12 小时的缓存。这期间会发生两件事:授权清单里的条目可能过期了,
    # 或者用户刚把域名加进来。存证材料里最不该错的就是"这一轮到底允不允许",
    # 它必须等于本轮真实的判定,而不是几小时前那次的判定。
    # 放在"没装任何外部工具就早退"之前,因为这件事与装没装工具无关。
    if report is not None:
        report.active_scope = _active_scope(domain, settings)

    try:
        adapters = _select(settings, band=band, caps=_ACTIVE_CAPS)
        if not adapters:
            return report, subdomains, assets, live_assets, sources, degraded

        options = _options(domain, settings, band=band, targets=subdomains or [domain])
        results = await _run_adapters(adapters, domain, options, settings)

        accumulator = merge.EnrichmentAccumulator(domain, settings)
        for result in results:
            accumulator.feed(result)

        tech_hosts = merge.attach_technologies(live_assets, accumulator.tech_by_host())

        cap = int(getattr(settings, "ADAPTER_MAX_NEW_SUBDOMAINS", 5000) or 5000)
        merged_subs, added, truncated = merge.merge_subdomains(
            subdomains, accumulator.subdomains, cap=cap
        )
        merged_assets, assets_added = merge.merge_assets(
            assets, list(accumulator.extra_assets.values())
        )

        phase = _Phase(
            results=results,
            subdomains_added=added,
            assets_added=assets_added,
            endpoints_added=len(accumulator.endpoints),
            urls_found=accumulator.urls_total(),
            emails_found=len(accumulator.emails),
            tech_hosts=tech_hosts,
            truncated=truncated,
        )
        target_report = report if report is not None else _report(settings, domain)
        if report is None:
            target_report.enabled = True
        _extend(target_report, phase)

        # 授权状态:即使这次一个主动工具都没装,也要告诉用户"这个域允不允许被
        # 主动扫"。skipped 的适配器已经在 sources 里各给了一条 reason,这里再给一句
        # 能直接照做的总结 —— 否则用户看到"主动 0 条"只会以为工具没装好。
        scope_note = scope.note(settings, domain)
        if scope_note:
            target_report.note = _append_note(target_report.note, scope_note)

        bits = []
        if phase.tech_hosts:
            bits.append(f"{phase.tech_hosts} host(s) got technology fingerprints")
        if phase.urls_found:
            bits.append(f"{phase.urls_found} URL(s) collected")
        if phase.emails_found:
            bits.append(f"{phase.emails_found} email(s) found")
        if phase.assets_added:
            bits.append(f"{phase.assets_added} new IP asset(s) with port data")
        if bits:
            target_report.note = _append_note(target_report.note, "; ".join(bits))

        if any(r.degraded for r in results):
            sources = list(sources or [])
            failed = [r.source_name for r in results if r.degraded]
            sources.append(
                _source_health(
                    "adapters",
                    False,
                    sum(len(r.results) for r in results),
                    "degraded: " + ", ".join(failed[:4]),
                )
            )
        return target_report, merged_subs, merged_assets, live_assets, sources, degraded
    except Exception:  # noqa: BLE001
        logger.warning("active adapter phase failed for %s", domain, exc_info=True)
        return report, subdomains, assets, live_assets, sources, degraded


# ---------------------------------------------------------------------------
# 阶段 3:接管交叉验证(Ultra)
# ---------------------------------------------------------------------------


async def augment_takeover(
    domain: str,
    subdomains: List[str],
    report: Optional[EnrichmentReport],
    settings: Any,
) -> Tuple[Optional[EnrichmentReport], List[str]]:
    """Ultra 增强:nuclei(tags=takeover)/ subjack / 截图 / 编排器。

    返回 (report, subdomains)。

    注意这里**不改** `takeover.vulnerable_count`。自研的双信号判定仍然是唯一的
    "可接管"结论来源;外部工具的命中只进 enrichment,作为人工复核的第二意见
    (理由见 docs/DESIGN.md §6:假阳性是安全工具最贵的错误)。
    """
    if not getattr(settings, "ADAPTERS_ENABLED", True):
        return report, subdomains

    try:
        adapters = _select(settings, band="ultra", caps=_TAKEOVER_CAPS)
        if not adapters:
            return report, subdomains

        options = _options(domain, settings, band="ultra", targets=subdomains or [domain])
        results = await _run_adapters(adapters, domain, options, settings)

        accumulator = merge.EnrichmentAccumulator(domain, settings)
        for result in results:
            accumulator.feed(result)

        cap = int(getattr(settings, "ADAPTER_MAX_NEW_SUBDOMAINS", 5000) or 5000)
        merged_subs, added, _truncated = merge.merge_subdomains(
            subdomains, accumulator.subdomains, cap=cap
        )

        phase = _Phase(results=results, subdomains_added=added)
        target_report = report if report is not None else _report(settings, domain)
        _extend(target_report, phase)

        if accumulator.takeover_hints:
            names = sorted(accumulator.takeover_hints)[:8]
            target_report.note = _append_note(
                target_report.note,
                f"{len(accumulator.takeover_hints)} host(s) flagged by external "
                f"takeover tools for manual review ({', '.join(names)})",
            )
        return target_report, merged_subs
    except Exception:  # noqa: BLE001
        logger.warning("takeover adapter phase failed for %s", domain, exc_info=True)
        return report, subdomains


# ---------------------------------------------------------------------------
# 可观测性
# ---------------------------------------------------------------------------


async def adapter_health(settings: Any, *, force: bool = False) -> List[Dict[str, Any]]:
    """能力矩阵 + 每个工具的实际可用性。给 `/api/adapters` 与 `reconifyx tools`。"""
    from app.services.adapters import locate

    if not getattr(settings, "ADAPTERS_ENABLED", True):
        return []

    adapters = registry.all_adapters(settings)
    chosen = {a.name for a in registry.select(settings)}
    try:
        infos = await locate.probe_many(adapters, settings, force=force)
    except Exception:  # noqa: BLE001
        infos = []

    by_name = {info.name: info for info in infos}
    rows: List[Dict[str, Any]] = []
    for adapter in adapters:
        info = by_name.get(adapter.name)
        rows.append(
            {
                "name": adapter.name,
                "capability": adapter.capability.value,
                "route": adapter.route.value,
                "binary": adapter.binary,
                "priority": adapter.priority,
                "plans": list(adapter.plans),
                "needs_root": bool(adapter.needs_root),
                "requires_api_key": adapter.requires_api_key,
                "enabled": adapter.name in chosen,
                "available": bool(info.ok) if info is not None else False,
                "version": info.version if info is not None else None,
                "path": info.path if info is not None else None,
                "reason": info.reason if info is not None else "probe skipped",
                "install_hint": adapter.install_hint,
            }
        )
    return rows


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------


def _append_note(existing: str, extra: str) -> str:
    if not extra:
        return existing or ""
    return f"{existing}; {extra}" if existing else extra


def _source_health(name: str, ok: bool, count: int, detail: str) -> Any:
    """构造一个 `SourceHealth`(延迟 import,避免 schema 循环)。"""
    from app.schemas.scan import SourceHealth

    return SourceHealth(name=name, ok=ok, count=count, detail=detail)


def observations_from(result: AdapterResult) -> List[AdapterObservation]:
    """测试便利函数:取一个结果里的观测。"""
    return list(result.results)
