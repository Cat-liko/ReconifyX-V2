"""429 冷却状态的持久化 —— 让"上游让我等一会儿"跨进程、跨次扫描记住。

为什么需要它
------------
被动源大多是免费额度。上游回 429 时通常还会带一句 `Retry-After: 600`,
意思是"600 秒内别来"。可我们以前是:记一句 `rate-limited (429)` 就结束,
下一次扫描(可能是十分钟后的人工重试,也可能是日更定时任务)照样敲门。
对上游来说这是持续骚扰,对我们来说是被封 —— 而"日更监控跑一周就被封死"
会让这个工具的监控功能在最需要它的时候失效。

所以这里存两件事:哪个源被限流、到什么时候为止。下一次扫描开始时,
还在冷却期的源直接跳过并如实写明"为什么没跑、还有多久"。

几个刻意的边界
--------------
1. **状态坏了就当没有**。这个文件是缓存不是资产:读不出来只记 debug 日志,
   绝不能让一次扫描因为"冷却文件损坏"而失败。
2. **写入是原子的(temp + os.replace)**。否则进程在写到一半被杀,留下半个 JSON,
   下一次读就是"文件损坏" —— 那会把所有源的冷却状态一起丢掉。
3. **冷却时间有上限,而且写入侧和读取侧都有**。上游的 `Retry-After` 可能是任意
   大的数(甚至误配)。一个源被锁 24 小时,用户只会觉得"这个源坏了",然后关掉
   整层冗余。上限换来的是"最多等多久"这个可预期的承诺。
   读取侧同样要夹:这个文件是普通 JSON,时钟前跳(VM 快照恢复、CMOS 故障)或手改
   都能造出一条 `until` 在明年的记录,而读取侧不设上限时它会让该源被静默跳过
   数月,报告里只有一句 `cooling down for 277777777.8h`。非有限值(Infinity/NaN)
   一律当作"没有冷却"—— `json` 两种都接受,`int(inf)` 会抛 `OverflowError`,
   那等于让一次扫描因为冷却文件损坏而失败,与第 1 条承诺正好相反。
4. **不做共享锁**。这里只会被一次扫描写一次(best-effort),两次并发扫描最坏
   互相覆盖掉一条冷却记录 —— 代价是少跳过一次请求,可以接受;
   为此引入文件锁,换来的是"扫描卡住"这种更难查的故障。
"""

import json
import logging
import math
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterable, Optional, Tuple

logger = logging.getLogger(__name__)

#: 状态文件格式版本。以后改结构时用它决定"要不要兼容老文件"。
_VERSION = 1


def enabled(settings: Any) -> bool:
    return bool(getattr(settings, "PASSIVE_COOLDOWN_ENABLED", True))


def state_path(settings: Any) -> Path:
    """状态文件路径。显式配置优先,否则挂在 HISTORY_DB_PATH 同目录的数据目录下。

    跟着数据目录而不是临时目录:冷却状态的价值就在于跨进程活着,
    放进 %TEMP% 等于每次重启就忘。
    """
    explicit = str(getattr(settings, "PASSIVE_STATE_PATH", "") or "").strip()
    if explicit:
        return Path(explicit)
    db_path = Path(str(getattr(settings, "HISTORY_DB_PATH", "data/reconifyx.db")))
    return db_path.parent / "source_state.json"


def default_cooldown(settings: Any) -> float:
    try:
        value = float(getattr(settings, "PASSIVE_COOLDOWN_SECONDS", 900.0) or 900.0)
    except (TypeError, ValueError):
        value = 900.0
    return max(60.0, value)


def max_cooldown(settings: Any) -> float:
    try:
        value = float(getattr(settings, "PASSIVE_COOLDOWN_MAX_SECONDS", 21600.0) or 21600.0)
    except (TypeError, ValueError):
        value = 21600.0
    return max(60.0, value)


def load(settings: Any) -> Dict[str, Dict[str, Any]]:
    """读状态。文件缺失/损坏/权限不足 一律返回空 dict(不抛异常)。"""
    if not enabled(settings):
        return {}
    path = state_path(settings)
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except UnicodeDecodeError:
        # 二进制垃圾(磁盘故障、被别的程序覆盖过):**不是** OSError,以前会一路
        # 抛到调用方。这是"缓存坏了就当没有"最典型的一种,只该记 debug。
        logger.debug("source state is not valid utf-8, ignoring: %s", path)
        return {}
    except OSError as exc:
        logger.debug("source state unreadable (%s): %s", path, type(exc).__name__)
        return {}
    try:
        payload = json.loads(raw)
    except (ValueError, TypeError):
        # 损坏:当作空,并让下一次写入把它覆盖成合法内容。
        logger.debug("source state is corrupt, ignoring: %s", path)
        return {}
    if not isinstance(payload, dict) or payload.get("version") != _VERSION:
        return {}
    sources = payload.get("sources")
    return sources if isinstance(sources, dict) else {}


def save(settings: Any, data: Dict[str, Dict[str, Any]]) -> None:
    """原子写入。失败只记日志 —— 冷却状态写不进去不该影响扫描结果。"""
    if not enabled(settings):
        return
    path = state_path(settings)
    body = json.dumps({"version": _VERSION, "sources": data}, ensure_ascii=False, indent=2)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".source_state.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(body)
            os.replace(tmp, path)
        except BaseException:
            # 临时文件必须清掉:否则 data/ 下会慢慢堆满半个写入的文件。
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    except OSError as exc:
        logger.debug("failed to persist source state (%s): %s", path, type(exc).__name__)


def _clamp_span(settings: Any, requested: Any) -> float:
    """把一次登记的冷却秒数收进 ``[60, max_cooldown]``。

    非有限值按"默认冷却"处理而不是按字面夹:``min(max(60.0, nan), 21600.0)``
    在 NaN 上并不可靠(NaN 参与比较永远为 False,结果取决于操作数顺序),
    ``Infinity`` 则会原样写进 JSON、把读取侧推进 `int(inf)` 的坑里。
    """
    try:
        value = float(requested)
    except (TypeError, ValueError):
        value = default_cooldown(settings)
    if not math.isfinite(value):
        logger.debug("non-finite cooldown requested (%r); using default", requested)
        value = default_cooldown(settings)
    span = min(max(60.0, value), max_cooldown(settings))
    return span


def _remaining_seconds(
    settings: Any, record: Any, reference: float
) -> Optional[float]:
    """一条状态记录在 ``reference`` 时刻还剩多少秒;读不出来/已过期 → ``None``。

    读取侧是唯一还能见到"被写坏的历史文件"的地方,所以这里是最后一道闸:
    (a) 非有限值丢弃(``Infinity``/``NaN`` 会让 `int(inf)` 抛 `OverflowError`,
        把"跳过这个源"变成"整次扫描失败");
    (b) 剩余时间超过 ``max_cooldown`` 的记录**当作损坏丢掉**,而不是夹到上限。

    关于 (b) 为什么是"丢掉"而不是"夹住" —— 这里有个必须自洽的推理:写入侧
    (``note_rate_limits``)永远把 span 夹在 ``max_cooldown`` 以内,所以**任何**
    超过上限的剩余时间都不可能是本程序写的,只可能是时钟前跳(VM 快照恢复、
    CMOS 故障)或手改出来的。夹到上限会让那个源每轮都以"再等 6 小时"的面目出现,
    报告里写得合情合理,实际上要等几个月才恢复 —— 它把一个"数据坏了"的问题
    伪装成"上游还在限流",而后者看起来完全正常、没人会去查。
    丢掉这条记录 = 该源立刻恢复运行。最坏结果是"下次仍然 429、再记一条新冷却",
    代价是一次请求;另一个方向的代价是一个源静默失效几个月。
    """
    if not isinstance(record, dict):
        return None
    try:
        until = float(record.get("until") or 0)
    except (TypeError, ValueError):
        logger.debug("dropping malformed cooldown record: %r", record)
        return None
    if not math.isfinite(until):
        logger.debug("ignoring non-finite cooldown until=%r", until)
        return None
    remaining = until - reference
    if not math.isfinite(remaining):
        logger.debug("ignoring non-finite cooldown remainder for until=%r", until)
        return None
    if remaining <= 0:
        return 0.0
    ceiling = max_cooldown(settings)
    if remaining > ceiling:
        logger.warning(
            "cooldown record for until=%r is %.0fs away (> max %.0fs); "
            "treating it as corrupt and letting the source run",
            until,
            remaining,
            ceiling,
        )
        return None
    return remaining


def cooldown_remaining(settings: Any, name: str, now: Optional[float] = None) -> float:
    """这个源还要冷却多少秒(0 表示可以跑)。"""
    if not enabled(settings):
        return 0.0
    remaining = _remaining_seconds(
        settings, load(settings).get(str(name)), time.time() if now is None else now
    )
    return remaining or 0.0


def note_rate_limits(
    settings: Any,
    entries: Iterable[Tuple[str, Optional[int], str]],
    now: Optional[float] = None,
) -> Dict[str, float]:
    """一次登记多条限流:读一次、改多处、写一次。

    ``entries`` 是 ``(名字, 上游要求的秒数或 None, 原因)``,返回
    ``{名字: 本次登记的冷却秒数}``;冷却整体关闭时返回空 dict。

    为什么要有批量版本:每次落盘都是"读 + mkstemp + os.replace",而 Windows 上
    这三个动作各会被安全软件扫一遍(实测单次 15-25ms)。一次 Basic 扫描里 6 个源
    同时被限流就是 6 次同步写 —— 一百多毫秒的整段阻塞,期间 `/scan/{id}` 轮询、
    `/metrics`、`/healthz` 全部停摆。合并之后落盘次数与"被限流的源数"脱钩。
    同步函数 + 调用方 `asyncio.to_thread`,与 `history.py` / `main._save_result`
    处理写盘的方式一致。
    """
    if not enabled(settings):
        return {}
    reference = time.time() if now is None else now
    data = load(settings)
    spans: Dict[str, float] = {}
    for name, seconds, reason in entries:
        span = _clamp_span(
            settings, default_cooldown(settings) if seconds is None else seconds
        )
        key = str(name)
        data[key] = {
            # 向下取整，不能四舍五入：向上舍入能把 until 推到 reference + span 之后，
            # 刚记下的冷却就可能比申请的 span 多出不到 1ms；span 恰好等于上限时，
            # 读取侧还会把这条自己写的记录当成“超出上限的损坏数据”丢掉。
            "until": math.floor((reference + span) * 1000.0) / 1000.0,
            "seconds": round(span, 1),
            "noted_at": round(reference, 3),
            "reason": str(reason or "")[:120],
        }
        spans[key] = span
    if not spans:
        # 没有要登记的:连读盘都不做。一次"零个源被限流"的扫描不该碰状态文件。
        return spans

    # 顺手清掉已经过期的记录:这个文件只该装"现在还生效"的东西,
    # 否则几个月后它会攒满一堆无意义的条目(而且没人会去手洗)。
    #
    # 逐条判:一条手改坏的值(比如 "until": "tomorrow")以前会让 `float()` 抛异常,
    # 异常被上层吞掉 → 这次写入整个失败 → 冷却对所有源**永久失效且零信号**,
    # 与"缓存坏了就当没有"的承诺正好相反。坏一条只该丢一条。
    cleaned: dict = {}
    for key, value in data.items():
        remaining = _remaining_seconds(settings, value, reference)
        if remaining is None:
            logger.debug("dropping malformed cooldown for %s", key)
            continue
        if remaining > 0:
            cleaned[key] = value
    save(settings, cleaned)
    return spans


def note_rate_limit(
    settings: Any,
    name: str,
    seconds: Optional[int] = None,
    now: Optional[float] = None,
    reason: str = "",
) -> float:
    """登记一次限流,返回这条冷却将持续多少秒。

    上游给了 `Retry-After` 就按它来(它比我更清楚自己的窗口),
    没给就用默认值;两者都受上限约束。

    ``reason`` 会原样出现在下一次扫描的 health 行里 —— 只写"cooling down"而不写
    "因为它当天额度用完了",用户看到的仍然是一句没头没尾的话。

    批量实现见 `note_rate_limits`:这里是保留给"单条登记"调用方的薄包装
    (签名与返回值都没变,既有调用点不需要改)。
    """
    spans = note_rate_limits(settings, [(str(name), seconds, reason)], now=now)
    return spans.get(str(name), 0.0)


def clear(settings: Any, name: Optional[str] = None) -> None:
    """清掉冷却(全部或某一个)。给测试与"我手动确认这个源能用了"的场合。"""
    if name is None:
        save(settings, {})
        return
    data = load(settings)
    data.pop(str(name), None)
    save(settings, data)


def describe(settings: Any, now: Optional[float] = None) -> Dict[str, Dict[str, Any]]:
    """给 API/CLI 用:当前所有还在冷却期的源 → ``{剩余秒数, 上次的原因}``。

    剩余秒数已经过 `_remaining_seconds` 的夹取,所以调用方拿到的永远是一个
    有限的、不超过 `PASSIVE_COOLDOWN_MAX_SECONDS` 的数 —— 这个值会进
    `SourceHealth.cooldown_seconds` 和 `/api/adapters` 的 JSON,
    而 Starlette 的 `JSONResponse` 用 `allow_nan=False`:一个 `inf` 就是一次 500。
    """
    if not enabled(settings):
        return {}
    reference = time.time() if now is None else now
    out: Dict[str, Dict[str, Any]] = {}
    for name, record in load(settings).items():
        remaining = _remaining_seconds(settings, record, reference)
        if not remaining:
            continue
        out[str(name)] = {
            "seconds": round(remaining, 1),
            "reason": str(record.get("reason") or ""),
        }
    return out
