"""冷却读取侧的边界:远期 `until` 要被夹住,`Infinity`/`NaN` 必须当作"没有冷却"。

缺陷(T3):`state.describe()` / `cooldown_remaining()` 直接
``float(record["until"]) - now``,既没有上限也不检查有限性。而写入侧明明有
``span = min(..., max_cooldown(settings))`` 并且注释承诺了"上限换来的是最多等多久"——
**读取侧完全没有对应的约束**。两个真实后果:

1. 时钟被前跳(VM 快照恢复、CMOS 故障)或有人手改 JSON 出一个明年的 `until`:
   该源被静默跳过数月,报告里只有一句 `cooling down for 277777777.8h`,
   而 `state.clear()` 没有暴露给 CLI/API —— 运维只能手删 JSON。
2. `until` 是 `1e999` 或 `Infinity`(Python 的 `json` 两种都接受):
   `int(max(0, inf))` 在 `_human_seconds` 里抛 `OverflowError`,**每次** Basic 扫描
   都直接失败;同一个 `inf` 还会流进 `SourceHealth.cooldown_seconds`,
   而 Starlette 的 `JSONResponse` 用 `allow_nan=False`,`/api/adapters` 变成 500。

`state.py` 的契约是"状态文件坏了就当没有,绝不能让一次扫描因为冷却文件损坏而失败"。
这两条测试就是让实现与那句话一致:坏值只表现为"这个源现在能跑",不表现为异常,
也不表现为一个荒唐的等待时间。
"""

import json
import math
import time

import pytest
from adapter_helpers import make_settings

from app.services import basic
from app.services import sources as passive_sources
from app.services.sources import state
from app.services.sources.base import SourceResult

_RECORD = '{{"version": 1, "sources": {{"{name}": {{"until": {until}, "reason": "{reason}"}}}}}}'


def cooldown_settings(tmp_path, **overrides):
    """冷却打开、状态文件在 tmp_path 里的 Settings。"""
    base = dict(
        PASSIVE_COOLDOWN_ENABLED=True,
        PASSIVE_STATE_PATH=str(tmp_path / "source_state.json"),
        PASSIVE_COOLDOWN_SECONDS=900.0,
        PASSIVE_COOLDOWN_MAX_SECONDS=21600.0,
    )
    base.update(overrides)
    return make_settings(**base)


def write_state(tmp_path, name, until, reason="clock jumped"):
    """直接写状态文件:模拟"别人写坏的"历史数据,不经过 note_rate_limit 的夹取。"""
    path = tmp_path / "source_state.json"
    path.write_text(
        _RECORD.format(name=name, until=until, reason=reason), encoding="utf-8"
    )
    return path


def _ok_fetch(name, hosts=()):
    async def _fetch(client, domain, settings):
        result = SourceResult(name)
        for host in hosts:
            result.add_host(host)
        return result.finalize(True)

    return _fetch


class _OkSource:
    def __init__(self, name, hosts=()):
        self.name = name
        self._hosts = list(hosts)

    async def fetch(self, client, domain, settings):
        result = SourceResult(self.name)
        for host in self._hosts:
            result.add_host(host)
        return result.finalize(True)


def _stub_legacy(monkeypatch):
    monkeypatch.setattr(basic, "_fetch_crtsh", _ok_fetch("crt.sh", ["a.example.com"]))
    monkeypatch.setattr(basic, "_fetch_certspotter", _ok_fetch("certspotter"))
    monkeypatch.setattr(basic, "_fetch_fofa", _ok_fetch("fofa"))


def _patch_sources(monkeypatch, sources):
    monkeypatch.setattr(
        basic.passive_sources, "select_sources", lambda settings: (list(sources), [])
    )


# ===========================================================================
# 1) 远期 until:读取侧当作损坏丢掉(而不是夹到上限)
# ===========================================================================


def test_far_future_until_is_treated_as_corrupt(tmp_path):
    """一条十一年后的冷却记录不可能是本程序写的 —— 写入侧永远夹在 max 以内。

    所以读取侧看到它只有一个合理结论:**数据坏了**,丢掉它让源恢复运行。
    夹到上限看似温和,实际是把"坏数据"伪装成"上游还在限流":那个源会每轮都以
    "再等 6 小时"的面目出现,报告写得合情合理,实际要等几个月才恢复。
    """
    settings = cooldown_settings(tmp_path, PASSIVE_COOLDOWN_MAX_SECONDS=21600.0)
    write_state(tmp_path, "wayback", time.time() + 10 * 365 * 86400)

    remaining = state.cooldown_remaining(settings, "wayback")
    assert remaining == 0.0
    assert math.isfinite(remaining)
    # 也不要出现在 describe() 里:那会让 /api/adapters 显示一个不存在的冷却
    assert "wayback" not in state.describe(settings)


async def test_far_future_record_does_not_stop_the_source(monkeypatch, tmp_path):
    """整条链路上:记录坏了 → 该源照常跑,而不是被"冷却"几个月。"""
    settings = cooldown_settings(tmp_path, PASSIVE_COOLDOWN_MAX_SECONDS=21600.0)
    write_state(tmp_path, "wayback", time.time() + 10 * 365 * 86400)
    _stub_legacy(monkeypatch)
    _patch_sources(monkeypatch, [_OkSource("wayback", ["gone.example.com"])])

    subdomains, _assets, _degraded, health, _single = await basic.discover(
        "example.com", settings
    )

    row = next(src for src in health if src.name == "wayback")
    assert row.skipped is False
    assert row.cooldown_seconds == 0.0
    assert "gone.example.com" in subdomains  # 它跑了,而且数据进来了
    # Starlette 的 JSONResponse 就是 allow_nan=False
    json.dumps([item.model_dump() for item in health], allow_nan=False)


# ===========================================================================
# 2) Infinity / NaN:当作"没有冷却",并且不能让扫描失败
# ===========================================================================


@pytest.mark.parametrize("raw", ["Infinity", "1e999", "NaN", "-Infinity"])
def test_non_finite_until_is_treated_as_no_cooldown(tmp_path, raw):
    """非有限值一律丢弃(只记 debug 日志),不是"无限期冷却"。"""
    settings = cooldown_settings(tmp_path)
    write_state(tmp_path, "urlscan", raw)

    assert state.cooldown_remaining(settings, "urlscan") == 0.0
    assert state.describe(settings) == {}


async def test_infinity_in_the_state_file_does_not_break_a_scan(monkeypatch, tmp_path):
    """`inf` 曾经会让每次 Basic 扫描都抛 OverflowError(报告文案里的 int(inf))。

    现在这个源只是"没有冷却"——照常跑,照常出数据,`health` 还能 `allow_nan=False`
    序列化(否则 `/scan` 和 `/api/adapters` 都是 500)。
    """
    settings = cooldown_settings(tmp_path)
    write_state(tmp_path, "urlscan", "Infinity")
    _stub_legacy(monkeypatch)
    _patch_sources(monkeypatch, [_OkSource("urlscan", ["b.example.com"])])

    subdomains, _assets, _degraded, health, _single = await basic.discover(
        "example.com", settings
    )

    assert "b.example.com" in subdomains
    row = next(src for src in health if src.name == "urlscan")
    assert row.skipped is False
    assert row.cooldown_seconds == 0.0
    json.dumps([item.model_dump() for item in health], allow_nan=False)


def test_adapters_endpoint_payload_stays_finite(tmp_path):
    """/api/adapters 用的是 `sources.describe()`:其中的冷却秒数必须是有限数。"""
    settings = cooldown_settings(tmp_path)
    write_state(tmp_path, "urlscan", "Infinity")
    # 同一份文件里再放一条远期记录:两个缺陷叠在一起也得是有限值
    path = tmp_path / "source_state.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["sources"]["wayback"] = {"until": time.time() + 10 * 365 * 86400}
    path.write_text(json.dumps(payload), encoding="utf-8")

    rows = passive_sources.describe(settings)
    json.dumps(rows, allow_nan=False)
    by_name = {row["name"]: row for row in rows}
    # 两个都不可信:一个非有限、一个超出上限(= 不是本程序写的)
    assert by_name["urlscan"]["cooldown_seconds"] == 0
    assert by_name["wayback"]["cooldown_seconds"] == 0


def test_a_legitimate_cooldown_is_still_reported(tmp_path):
    """别把闸开太大:正常范围内的冷却必须照常显示。"""
    settings = cooldown_settings(tmp_path, PASSIVE_COOLDOWN_MAX_SECONDS=21600.0)
    write_state(tmp_path, "otx", time.time() + 900)

    assert state.cooldown_remaining(settings, "otx") == pytest.approx(900.0, abs=5)
    described = state.describe(settings)
    assert described["otx"]["seconds"] == pytest.approx(900.0, abs=5)
    assert basic._human_seconds(described["otx"]["seconds"]) == "15m"


def test_human_seconds_never_raises_on_non_finite():
    """最后一道保险:报告文案不该成为"整次扫描失败"的原因。"""
    assert basic._human_seconds(float("inf")) == "0s"
    assert basic._human_seconds(float("nan")) == "0s"


# ===========================================================================
# 3) 写入侧:坏值不该被写进文件(否则读取侧要永远替它兜底)
# ===========================================================================


@pytest.mark.parametrize("requested", [float("inf"), float("-inf"), float("nan")])
def test_non_finite_cooldown_write_falls_back_to_default(tmp_path, requested):
    settings = cooldown_settings(tmp_path, PASSIVE_COOLDOWN_SECONDS=900.0)

    span = state.note_rate_limit(settings, "otx", requested)

    assert span == 900.0
    raw = (tmp_path / "source_state.json").read_text(encoding="utf-8")
    assert "Infinity" not in raw
    assert "NaN" not in raw
    assert state.cooldown_remaining(settings, "otx") > 0


def test_malformed_until_is_dropped_without_failing_the_next_write(tmp_path):
    """一条手改坏的值只该丢一条,不该让整次写入失败(冷却全员永久失效)。"""
    settings = cooldown_settings(tmp_path)
    write_state(tmp_path, "broken", '"tomorrow"')
    path = tmp_path / "source_state.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["sources"]["keep"] = {"until": time.time() + 600}
    path.write_text(json.dumps(payload), encoding="utf-8")

    assert state.cooldown_remaining(settings, "broken") == 0.0
    # 写一条新的:坏记录被清掉,好的那条保留
    assert state.note_rate_limit(settings, "fresh", 600) == 600
    data = state.load(settings)
    assert "broken" not in data
    assert "keep" in data and "fresh" in data


async def test_binary_garbage_state_file_is_ignored(monkeypatch, tmp_path):
    """状态文件是二进制垃圾时 `read_text` 抛 `UnicodeDecodeError`,不是 `OSError`。

    这条同样属于"状态坏了就当没有"的契约:以前它不在 `load()` 的捕获范围里,
    会一路抛到调用方。读取侧只该表现为"没有任何源在冷却"。
    """
    settings = cooldown_settings(tmp_path)
    (tmp_path / "source_state.json").write_bytes(b"\xff\xfe\x00not json at all")
    _stub_legacy(monkeypatch)
    _patch_sources(monkeypatch, [_OkSource("urlscan", ["c.example.com"])])

    assert state.load(settings) == {}
    assert state.cooldown_remaining(settings, "urlscan") == 0.0
    assert state.describe(settings) == {}

    subdomains, _assets, _degraded, health, _single = await basic.discover(
        "example.com", settings
    )
    assert "c.example.com" in subdomains
    json.dumps([item.model_dump() for item in health], allow_nan=False)
