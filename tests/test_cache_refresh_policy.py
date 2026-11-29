"""缓存写入与后台刷新的两条策略。

1.1.4 修的两个"看不见的放大":

  1. 降级快照会覆盖**略旧但完整**的快照。上一版只保护 FRESH(12 小时)那一档,
     于是 12 小时~7 天窗口里的完整快照,会被一次上游抖动换成残缺数据,之后再也
     拿不回那一份 —— 而"优先返回旧的完整数据"正是 stale 机制存在的全部理由。
  2. 降级快照以 fresh_ttl=0 存,永远判 STALE,于是**每一次**读请求都会再拉起一次
     全量刷新。用脚本轮询一个降级域名,等于不停地重扫上游(crt.sh + 15 个源)。
"""

import pytest

import app.main as main
from app.core import cache


def _payload(marker: str, degraded: bool):
    return ({"domain": marker}, degraded, [])


@pytest.fixture(autouse=True)
def _clean_cache():
    cache._backend._store.clear()
    main._refreshing.clear()
    main._refresh_after.clear()
    yield
    cache._backend._store.clear()
    main._refreshing.clear()
    main._refresh_after.clear()


async def test_degraded_result_does_not_overwrite_a_complete_stale_snapshot():
    """STALE 但完整 ≠ 可以丢。它只是"不够新",不是"不够好"。"""
    key = "example.com"
    good = _payload("complete", degraded=False)
    await cache.set(key, good, fresh_ttl=0)  # 直接存成 STALE
    assert (await cache.get_with_state(key))[0] == cache.STALE

    await main._store_cached(key, _payload("degraded", degraded=True), degraded=True)

    state, stored = await cache.get_with_state(key)
    assert state == cache.STALE
    assert stored[0]["domain"] == "complete", "降级结果把完整的旧快照盖掉了"


async def test_degraded_result_still_replaces_another_degraded_one():
    """都是残缺数据时,新的那一次仍然更有价值(可能补回了几个源)。"""
    key = "example.com"
    await cache.set(key, _payload("older-degraded", degraded=True), fresh_ttl=0)

    await main._store_cached(key, _payload("newer-degraded", degraded=True), degraded=True)

    _state, stored = await cache.get_with_state(key)
    assert stored[0]["domain"] == "newer-degraded"


async def test_complete_result_always_replaces_stale():
    """完整结果永远该覆盖旧的,不管旧的完整与否。"""
    key = "example.com"
    await cache.set(key, _payload("old", degraded=False), fresh_ttl=0)

    await main._store_cached(key, _payload("new", degraded=False), degraded=False)

    _state, stored = await cache.get_with_state(key)
    assert stored[0]["domain"] == "new"


async def test_background_refresh_is_throttled(monkeypatch):
    """并发去重挡"同时",最小间隔挡"接连"。缺前者会翻倍打上游,缺后者会无限打。"""

    spawned = []

    def _fake_spawn(coro):
        spawned.append(coro)
        coro.close()  # 不真的跑,但也不留"coroutine was never awaited"
        return _FakeTask()

    monkeypatch.setattr(main, "_spawn", _fake_spawn)

    key = "pro::example.com"
    assert main._maybe_background_refresh(key, "example.com", "pro") is True
    # 立刻再来一次:还在最小间隔内,不该再拉起
    assert main._maybe_background_refresh(key, "example.com", "pro") is False
    assert len(spawned) == 1

    # 模拟"上一次刷新已经跑完、而且冷却时间也过去了"
    main._refreshing.discard(key)
    main._refresh_after[key] = 0.0
    assert main._maybe_background_refresh(key, "example.com", "pro") is True
    assert len(spawned) == 2


async def test_inflight_refresh_blocks_a_second_one(monkeypatch):
    """同一个键正在刷新时,不管间隔过没过都不许再开一个。"""
    spawned = []

    def _fake_spawn(coro):
        spawned.append(coro)
        coro.close()
        return _FakeTask()

    monkeypatch.setattr(main, "_spawn", _fake_spawn)

    key = "pro::example.com"
    main._refreshing.add(key)             # 假装有一个正在跑
    main._refresh_after[key] = 0.0        # 且间隔已经过去

    assert main._maybe_background_refresh(key, "example.com", "pro") is False
    assert spawned == []


class _FakeTask:
    """_spawn 的返回值只被 add_done_callback 用过,这里只要有个对象就行。"""

    def cancel(self) -> None:
        pass
