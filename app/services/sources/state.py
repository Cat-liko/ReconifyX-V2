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
3. **冷却时间有上限**。上游的 `Retry-After` 可能是任意大的数(甚至误配)。
   一个源被锁 24 小时,用户只会觉得"这个源坏了",然后关掉整层冗余。
   上限换来的是"最多等多久"这个可预期的承诺。
4. **不做共享锁**。这里只会被一次扫描写一次(best-effort),两次并发扫描最坏
   互相覆盖掉一条冷却记录 —— 代价是少跳过一次请求,可以接受;
   为此引入文件锁,换来的是"扫描卡住"这种更难查的故障。
"""

import json
import logging
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Optional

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


def cooldown_remaining(settings: Any, name: str, now: Optional[float] = None) -> float:
    """这个源还要冷却多少秒(0 表示可以跑)。"""
    if not enabled(settings):
        return 0.0
    record = load(settings).get(str(name))
    if not isinstance(record, dict):
        return 0.0
    try:
        until = float(record.get("until") or 0)
    except (TypeError, ValueError):
        return 0.0
    return max(0.0, until - (time.time() if now is None else now))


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
    """
    if not enabled(settings):
        return 0.0
    try:
        requested = float(seconds) if seconds is not None else default_cooldown(settings)
    except (TypeError, ValueError):
        requested = default_cooldown(settings)
    span = min(max(60.0, requested), max_cooldown(settings))

    reference = time.time() if now is None else now
    data = load(settings)
    data[str(name)] = {
        "until": round(reference + span, 3),
        "seconds": round(span, 1),
        "noted_at": round(reference, 3),
        "reason": str(reason or "")[:120],
    }
    # 顺手清掉已经过期的记录:这个文件只该装"现在还生效"的东西,
    # 否则几个月后它会攒满一堆无意义的条目(而且没人会去手洗)。
    #
    # 逐条 try:一条手改坏的值(比如 "until": "tomorrow")以前会让 `float()` 抛异常,
    # 异常被上层吞掉 → 这次写入整个失败 → 冷却对所有源**永久失效且零信号**,
    # 与"缓存坏了就当没有"的承诺正好相反。坏一条只该丢一条。
    cleaned: dict = {}
    for key, value in data.items():
        if not isinstance(value, dict):
            continue
        try:
            until = float(value.get("until") or 0)
        except (TypeError, ValueError):
            logger.debug("dropping malformed cooldown for %s", key)
            continue
        if until > reference:
            cleaned[key] = value
    save(settings, cleaned)
    return span


def clear(settings: Any, name: Optional[str] = None) -> None:
    """清掉冷却(全部或某一个)。给测试与"我手动确认这个源能用了"的场合。"""
    if name is None:
        save(settings, {})
        return
    data = load(settings)
    data.pop(str(name), None)
    save(settings, data)


def describe(settings: Any, now: Optional[float] = None) -> Dict[str, Dict[str, Any]]:
    """给 API/CLI 用:当前所有还在冷却期的源 → ``{剩余秒数, 上次的原因}``。"""
    if not enabled(settings):
        return {}
    reference = time.time() if now is None else now
    out: Dict[str, Dict[str, Any]] = {}
    for name, record in load(settings).items():
        if not isinstance(record, dict):
            continue
        try:
            remaining = float(record.get("until") or 0) - reference
        except (TypeError, ValueError):
            continue
        if remaining > 0:
            out[str(name)] = {
                "seconds": round(remaining, 1),
                "reason": str(record.get("reason") or ""),
            }
    return out
