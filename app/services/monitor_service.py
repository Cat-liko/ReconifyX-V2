"""扫描 → 历史快照 → 差异:给 CLI / 定时任务用的一条龙。

为什么需要这个模块
------------------
WebUI 里这条路是分三段走的:POST /scan 建 job → job 完成后
`_finalize_completed` 写历史 → GET /scan/{id}/diff 现算差异。三段之间靠 job 串起来。

CLI 没有 job。而"变化监控"这件事在运维现场就是**一条计划任务命令**:
每天跑一次,有新东西就以非零退出码告诉调度器。所以 CLI 这条路必须自己把三段
接起来,否则:

    - `reconifyx scan x` 不写历史 → 永远没有基线 → 永远没有"变化";
    - 没有 `diff` 子命令 → 想知道变化必须起一个常驻 WebUI;
    - 退出码恒为 0 → 计划任务无法区分"什么都没有"和"多了 12 个子域"。

1.1.3 之前这三条全部成立。这个模块就是把它们补上,而且**不引入守护进程**:
一条命令跑一次,跑完就退出,交给系统的 cron / 任务计划去重复。

为什么不塞进 `app/main.py`
--------------------------
`main.py` 已经 1300 行,且承担 HTTP 层。这里全是"进程内的编排 + 落库",
与请求生命周期无关,放在服务层能被 CLI 直接复用,也方便单测(不需要起 FastAPI)。
"""

import logging
import time
import uuid
from typing import Any, Dict, NamedTuple, Optional, Sequence

from app.core import history as history_module
from app.services import diff_service

logger = logging.getLogger("reconifyx.monitor")


def _new_job_id() -> str:
    """CLI 扫描的 job_id。

    前缀刻意用 `cli-`:数据库里一眼能看出这条基线是命令行跑的还是网页跑的,
    排查"为什么网页上没有这次记录"时省一次翻日志。
    """
    return f"cli-{uuid.uuid4().hex[:12]}"


async def open_store(settings: Any):
    """拿到可用的历史库(必要时 init 一次)。

    幂等:WebUI 已经 init 过就直接还回去。失败只返回一个未就绪的 store,
    调用方按"没有历史"处理 —— 历史是增强,它挂了不能拦住一次扫描。
    """
    store = history_module.HistoryStore(
        path=settings.HISTORY_DB_PATH,
        enabled=settings.HISTORY_ENABLED,
        max_per_domain=settings.HISTORY_MAX_SCANS_PER_DOMAIN,
    )
    await store.init()
    return store


async def scan_with_baseline(
    domain: str,
    plan: str = "Basic",
    *,
    modes: Any = None,
    depth: str = "normal",
    settings: Any = None,
    store: Any = None,
) -> Dict[str, Any]:
    """扫描一次、写快照、并返回本次相对上次的差异。

    返回 dict(而不是元组):调用方要用到的东西已经有六七个,位置参数会让
    "第 4 个是什么"变成每次都要翻签名的问题。

    ``modes``(1.1.7)是这次扫描勾选的探测方式。它同时决定两件事:
      - 实际跑哪几段管线(见 main._run_pro_discovery);
      - 历史基线分到哪条线 —— 只被动与两段全跑的结果不可比,混着比会让
        变化监控天天报"几百个存活主机消失了"。

    ``depth``(1.1.10)同理,而且更容易踩:深度档解析的主机名多一个数量级,
    如果和普通档共用一条历史基线,下一次巡检会把『这次多查了 3000 个名字』
    报成"突然多了 3000 个资产"。所以它既进 plan_key,也原样回传。
    """
    from app.main import _plan_key, scan_domain
    from app.main import settings as api_settings

    settings = settings or api_settings
    raw_plan = (plan or "basic").strip().lower()
    started = time.time()
    # modes 原样传下去(None = 跟随计划)。不要在这里归一成 ScanModes():
    # 那会让 CLI 默认的 `-p basic` 被当成"勾了主动"而升到 pro。
    domain_key, plan_norm, data, degraded, sources = await scan_domain(
        domain, plan, modes, depth
    )
    plan_key = _plan_key(plan_norm, modes, depth)
    # scan_domain 已经做过计划升级,这里只回填"用户原本点的那个计划"(没升级则 None)。
    plan_requested = raw_plan if plan_norm != raw_plan else None
    finished = time.time()

    job_id = _new_job_id()
    risk = getattr(data, "risk", None)
    snapshot = diff_service.build_snapshot(
        domain=domain_key,
        plan=plan_key,
        job_id=job_id,
        finished_at=finished,
        result=data,
        risk_score=int(getattr(risk, "risk_score", 0) or 0),
        degraded=bool(degraded),
    )

    owns_store = store is None
    store = store if store is not None else await open_store(settings)
    history_on = bool(getattr(store, "enabled", False))
    history_ready = bool(getattr(store, "ready", False))
    previous: Optional[Dict[str, Any]] = None
    baseline_skipped_degraded = False
    try:
        # 先在写之前取基线。虽然 `previous()` 会按 job_id 排除本次,
        # 但"读旧、写新"这个顺序没有歧义,以后改查询也不用担心。
        latest = await store.previous(domain_key, plan_key, job_id, before=finished)
        if latest is not None and latest.get("degraded"):
            # 上一次是**降级**跑:它不能当基线(见下面那段长注释),往前找最近一次
            # 健康的。找不到就当作"还没有基线",而不是拿残缺数据硬比。
            baseline_skipped_degraded = True
            previous = await store.previous(
                domain_key, plan_key, job_id, before=finished, healthy_only=True
            )
        else:
            previous = latest
        await store.record(snapshot)
    except Exception:  # noqa: BLE001 - 历史是增强,不能影响扫描本身
        logger.warning("failed to record baseline for %s", domain_key, exc_info=True)
    finally:
        if owns_store:
            await store.close()

    diff = diff_service.compute_diff(
        domain_key, previous, snapshot, baseline_skipped_degraded=baseline_skipped_degraded
    )

    return {
        "domain": domain_key,
        "plan": plan_norm,
        "plan_key": plan_key,
        "plan_requested": plan_requested,
        "modes": modes,
        "depth": depth,
        "job_id": job_id,
        "data": data,
        "degraded": bool(degraded),
        "sources": sources,
        "snapshot": snapshot,
        "previous": previous,
        "diff": diff,
        "history_enabled": history_on,
        "history_ready": history_ready,
        "started_at": started,
        "finished_at": finished,
    }


def strong_changes(diff: Any) -> Dict[str, Sequence[str]]:
    """差异里"值得叫醒人"的那几项(弱证据不算)。

    这里的取舍就是 1.1.2 那个单源证据机制的目的:一个源抖一下就会让主机"出现"
    又"消失",如果这也算变化,计划任务会在第一周就被人关掉。
    """
    if diff is None:
        return {}
    return {
        "new_subdomains": list(getattr(diff, "new_subdomains", []) or []),
        "removed_subdomains": list(getattr(diff, "removed_subdomains", []) or []),
        "new_live_urls": list(getattr(diff, "new_live_urls", []) or []),
        "new_takeover_domains": list(getattr(diff, "new_takeover_domains", []) or []),
        "new_ip_assets": list(getattr(diff, "new_ip_assets", []) or []),
    }


def has_new_assets(diff: Any) -> bool:
    """有没有**新增**(不含消失)。退出码只对"多出来的东西"敏感。

    为什么只看新增:"资产消失"有一半是对方下线/迁移,属于正常运维;而"多了一个
    子域/一条接管信号"是必须当天看一眼的事。把两者混成一个退出码,会让本来
    该处理的那次淹没在噪声里。想连消失一起看,用 `diff` 子命令的人读输出。
    """
    if diff is None:
        return False
    return bool(
        getattr(diff, "new_subdomains", None)
        or getattr(diff, "new_live_urls", None)
        or getattr(diff, "new_takeover_domains", None)
        or getattr(diff, "new_ip_assets", None)
    )


class DiffOutcome(NamedTuple):
    """``diff_latest()`` 的结果。字段比元组多,所以给名字而不是下标。

    前两个字段就是"有没有可比的东西"的三态来源,后两个字段让调用方能区分
    "历史库关着"和"历史库开着但一条记录都没有" —— 这两种下一步动作完全不同。
    """

    diff: Optional[Any]
    usable: int          # 可用的健康快照数(0/1/2)
    degraded_skipped: int  # 最近两条里有几条是降级跑(已跳过)
    history_enabled: bool  # 历史功能开没开
    history_ready: bool    # 库到底打开成功了没(目录只读/路径错时会 False)


async def diff_latest(
    domain: str,
    plan: str = "basic",
    *,
    modes: Any = None,
    depth: str = "normal",
    settings: Any = None,
) -> DiffOutcome:
    """不算扫描:直接拿库里最近两次快照做差异(供 `reconifyx diff`)。

    三态必须分开告诉用户,因为下一步动作完全不同:
      - ``usable == 0``:"从来没跑过 / 跑过但历史没开",去跑一次;
      - ``usable == 1``:"只有一次,还没有基线",再跑一次;
      - ``degraded_skipped > 0``:最近有几次是降级跑,不能拿来比。

    ``plan`` 在这里**必须归一化成小写**(1.1.4 修的):写库的时候存的是
    `basic`/`pro`/`ultra`(scan_domain 会 `.lower()`),而这个函数的默认参数以前
    写的是展示名 `Basic`。走默认参数调用就一条也查不到,`diff` 永远说
    "还没有扫描记录",而库里明明有两条。CLI 之所以没暴露,是因为 argparse 的
    choices 是小写并显式传参 —— 任何库调用方都会踩。

    ``modes``(1.1.7)必须与当初扫描时一致,否则查到的是另一条基线。

    ``depth``(1.1.10)也是基线的一部分:深度档单独一条历史线(见
    ``scan_with_baseline``)。默认 normal,所以老脚本读到的还是老基线。
    """
    from app.main import _plan_key
    from app.main import settings as api_settings
    from app.schemas.scan import ScanModes

    settings = settings or api_settings
    modes = modes or ScanModes()
    plan_norm = (plan or "basic").strip().lower()
    plan_key = _plan_key(plan_norm, modes, depth)
    store = await open_store(settings)
    try:
        enabled = bool(getattr(store, "enabled", False))
        ready = bool(getattr(store, "ready", False))
        rows = await store.snapshots(domain, plan_key, limit=2, healthy_only=True)
        # 再取一次不限健康度的:只为告诉用户"我跳过了几条",不是拿来比较的
        recent = await store.snapshots(domain, plan_key, limit=2)
    finally:
        await store.close()

    degraded_skipped = sum(1 for row in recent if row.get("degraded"))
    if len(rows) < 2:
        return DiffOutcome(None, len(rows), degraded_skipped, enabled, ready)
    current, previous = rows[0], rows[1]
    return DiffOutcome(
        diff_service.compute_diff(domain, previous, current),
        len(rows),
        degraded_skipped,
        enabled,
        ready,
    )
