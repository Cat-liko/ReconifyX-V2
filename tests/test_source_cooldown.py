"""429 冷却:让"上游让我等一会儿"这件事跨次扫描被记住。

为什么值得一整套测试:被动源的免费额度是有限的,而"日更监控"是重复扫描 ——
这两件事放在一起,唯一的结果就是被限流。如果 429 只是一行红色文字、
下一次扫描照样敲门,那这个工具在最需要它的时候会先把自己封掉。

这里覆盖四件事:
  1. `Retry-After` 的两种格式都要读得懂(秒数 + HTTP 日期);
  2. 冷却状态能跨进程活着(写文件 / 读文件 / 原子替换);
  3. 状态文件坏了不能拖垮扫描(缓存不是资产);
  4. 真接进 `discover` 之后:冷却中的源**不发请求**,但仍然出现在报告里。
"""

import json

import httpx
import pytest
from adapter_helpers import make_settings

from app.services import basic
from app.services.sources import state
from app.services.sources.base import SourceResult, parse_retry_after, rate_limited


def cooldown_settings(tmp_path, **overrides):
    base = dict(
        PASSIVE_COOLDOWN_ENABLED=True,
        PASSIVE_STATE_PATH=str(tmp_path / "source_state.json"),
        PASSIVE_COOLDOWN_SECONDS=900.0,
        PASSIVE_COOLDOWN_MAX_SECONDS=21600.0,
    )
    base.update(overrides)
    return make_settings(**base)


class TestParseRetryAfter:
    @pytest.mark.parametrize("raw,expected", [("600", 600), (600, 600), ("0", 0)])
    def test_seconds(self, raw, expected):
        assert parse_retry_after(raw) == expected

    def test_http_date(self):
        """RFC 7231 允许日期格式。只认秒数的话,这类服务等于没读到。"""
        import datetime as dt
        from email.utils import format_datetime

        when = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=300)
        seconds = parse_retry_after(format_datetime(when))
        assert seconds is not None and 280 <= seconds <= 320

    @pytest.mark.parametrize("raw", [None, "", "  ", "soon", "Wed, 99 Xyz 2026"])
    def test_garbage_is_none(self, raw):
        assert parse_retry_after(raw) is None


class TestRateLimited:
    def test_without_header_keeps_the_old_wording(self):
        """没有 Retry-After 时 detail 必须保持原样 —— 测试与文档都引用它。"""
        res = rate_limited(SourceResult("otx"))
        assert res.health.detail == "rate-limited (429)"
        assert res.retry_after is None

    def test_with_header_records_the_wait(self):
        resp = httpx.Response(429, headers={"Retry-After": "120"})
        res = rate_limited(SourceResult("otx"), resp)
        assert res.retry_after == 120
        assert "retry after 120s" in res.health.detail


class TestStateFile:
    def test_roundtrip(self, tmp_path):
        settings = cooldown_settings(tmp_path)
        # 固定一个毫秒小数部分会“四舍五入进位”的时刻：until 曾经用 round(..., 3)
        # 写回，可能比额定 span 多出不到 1ms，Linux/macOS 的 CI 上因此偶发红。
        now = 1_000_000.0006
        span = state.note_rate_limit(settings, "hackertarget", 600, now=now)

        assert span == 600
        assert 590 <= state.cooldown_remaining(settings, "hackertarget", now=now) <= 600
        assert state.cooldown_remaining(settings, "wayback") == 0

    def test_default_cooldown_when_upstream_is_silent(self, tmp_path):
        settings = cooldown_settings(tmp_path, PASSIVE_COOLDOWN_SECONDS=1200.0)
        assert state.note_rate_limit(settings, "otx", None) == 1200

    def test_cooldown_is_capped(self, tmp_path):
        """上游给一个荒唐的大数时要有上限,否则用户只会觉得"这个源坏了"。"""
        settings = cooldown_settings(tmp_path, PASSIVE_COOLDOWN_MAX_SECONDS=3600.0)
        assert state.note_rate_limit(settings, "urlscan", 999999) == 3600

    def test_state_survives_a_new_process(self, tmp_path):
        """核心诉求:跨进程。这里用"重新读文件"模拟换了一个进程。"""
        settings = cooldown_settings(tmp_path)
        state.note_rate_limit(settings, "rapiddns", 300)

        raw = json.loads((tmp_path / "source_state.json").read_text(encoding="utf-8"))
        assert raw["version"] == 1
        assert "rapiddns" in raw["sources"]

    def test_corrupt_file_is_ignored_and_recoverable(self, tmp_path):
        """状态文件是缓存不是资产:坏了只能丢缓存,不能丢扫描。"""
        path = tmp_path / "source_state.json"
        path.write_text("this is not json", encoding="utf-8")
        settings = cooldown_settings(tmp_path)

        assert state.cooldown_remaining(settings, "otx") == 0
        assert state.note_rate_limit(settings, "otx", 60) == 60
        assert json.loads(path.read_text(encoding="utf-8"))["version"] == 1

    def test_disabled_means_no_file_at_all(self, tmp_path):
        settings = cooldown_settings(tmp_path, PASSIVE_COOLDOWN_ENABLED=False)

        assert state.note_rate_limit(settings, "otx", 60) == 0
        assert not (tmp_path / "source_state.json").exists()

    def test_expired_records_are_pruned_on_write(self, tmp_path):
        """这个文件只该装"现在还生效"的记录,否则几个月后它会攒满无意义的条目。"""
        import time

        settings = cooldown_settings(tmp_path)
        state.note_rate_limit(settings, "old", 60, now=time.time() - 7200)  # 两小时前的冷却
        state.note_rate_limit(settings, "keep", 600)

        data = state.load(settings)
        assert "keep" in data
        assert "old" not in data

    def test_describe_lists_only_active_cooldowns(self, tmp_path):
        settings = cooldown_settings(tmp_path)
        state.note_rate_limit(settings, "a", 600, reason="quota exceeded")

        described = state.describe(settings)
        assert list(described) == ["a"]
        assert described["a"]["seconds"] > 0
        # 原因要带过来:否则报告里只有一句"cooling down",用户还得自己猜为什么
        assert described["a"]["reason"] == "quota exceeded"

    def test_clear_one_and_clear_all(self, tmp_path):
        settings = cooldown_settings(tmp_path)
        state.note_rate_limit(settings, "a", 600)
        state.note_rate_limit(settings, "b", 600)

        state.clear(settings, "a")
        assert state.cooldown_remaining(settings, "a") == 0
        assert state.cooldown_remaining(settings, "b") > 0

        state.clear(settings)
        assert state.load(settings) == {}


class _LimitedSource:
    """每次都回 429、并带 Retry-After 的源替身。"""

    def __init__(self, name, retry_after="600"):
        self.name = name
        self._retry_after = retry_after
        self.calls = 0

    async def fetch(self, client, domain, settings):
        self.calls += 1
        resp = httpx.Response(429, headers={"Retry-After": self._retry_after})
        return rate_limited(SourceResult(self.name), resp)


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
    def make(name, hosts):
        async def _fetch(client, domain, settings):
            result = SourceResult(name)
            for host in hosts:
                result.add_host(host)
            return result.finalize(True, "")

        return _fetch

    monkeypatch.setattr(basic, "_fetch_crtsh", make("crt.sh", ["a.example.com"]))
    monkeypatch.setattr(basic, "_fetch_certspotter", make("certspotter", ["a.example.com"]))
    monkeypatch.setattr(basic, "_fetch_fofa", make("fofa", []))


def _patch_sources(monkeypatch, sources):
    monkeypatch.setattr(
        basic.passive_sources, "select_sources", lambda settings: (list(sources), [])
    )


class TestDiscoverIntegration:
    async def test_rate_limited_source_is_remembered(self, monkeypatch, tmp_path):
        settings = cooldown_settings(tmp_path)
        _stub_legacy(monkeypatch)
        _patch_sources(monkeypatch, [_LimitedSource("urlscan")])

        await basic.discover("example.com", settings)

        assert state.cooldown_remaining(settings, "urlscan") > 0

    async def test_quota_exhausted_without_429_also_cools_down(self, monkeypatch, tmp_path):
        """限额不总走 429:hackertarget 额度用完时回 200 + 一行文字。

        只看 429 的判据会让这种源每一轮都被重试(实测同一天连续三轮同一句
        `quota exceeded`)。所以"源自己给了 retry_after"也要能触发冷却。
        """

        class _QuotaSource:
            name = "hackertarget"

            async def fetch(self, client, domain, settings):
                result = SourceResult(self.name)
                result.retry_after = 3600
                return result.finalize(False, "quota exceeded")

        settings = cooldown_settings(tmp_path)
        _stub_legacy(monkeypatch)
        _patch_sources(monkeypatch, [_QuotaSource()])

        _subs, _assets, _degraded, health, _single = await basic.discover("example.com", settings)

        assert state.cooldown_remaining(settings, "hackertarget") > 0
        row = next(src for src in health if src.name == "hackertarget")
        assert row.detail == "quota exceeded"  # 原始原因不被冷却机制改写

        # 下一次扫描:跳过,而且要把"为什么在冷却"一起说出来 ——
        # 只写 cooling down 而不写原因,用户下一次还得去翻日志。
        _subs, _assets, _degraded, health, _single = await basic.discover("example.com", settings)
        row = next(src for src in health if src.name == "hackertarget")
        assert "cooling down" in row.detail
        assert "quota exceeded" in row.detail

    async def test_cooling_source_is_not_called_again(self, monkeypatch, tmp_path):
        """冷却期的意义就是不发电请求。照跑等于没做这件事。"""
        settings = cooldown_settings(tmp_path)
        _stub_legacy(monkeypatch)
        limited = _LimitedSource("urlscan")
        _patch_sources(monkeypatch, [limited])

        await basic.discover("example.com", settings)
        assert limited.calls == 1

        _subs, _assets, _degraded, health, _single = await basic.discover("example.com", settings)
        assert limited.calls == 1  # 第二次没跑
        row = next(src for src in health if src.name == "urlscan")
        assert row.ok is False
        assert row.detail.startswith("skipped: cooling down")

    async def test_cooling_source_is_still_visible_in_the_report(self, monkeypatch, tmp_path):
        """跳过必须"看得见":只写日志会让用户以为这个源坏了,然后关掉整层冗余。"""
        settings = cooldown_settings(tmp_path)
        state.note_rate_limit(settings, "wayback", 600)
        _stub_legacy(monkeypatch)
        _patch_sources(monkeypatch, [_OkSource("wayback", ["b.example.com"])])

        subdomains, _assets, _degraded, health, _single = await basic.discover(
            "example.com", settings
        )

        row = next(src for src in health if src.name == "wayback")
        assert "cooling down" in row.detail
        assert "b.example.com" not in subdomains  # 它确实没跑

    async def test_other_sources_are_unaffected(self, monkeypatch, tmp_path):
        settings = cooldown_settings(tmp_path)
        state.note_rate_limit(settings, "wayback", 600)
        _stub_legacy(monkeypatch)
        _patch_sources(
            monkeypatch,
            [_OkSource("wayback", ["gone.example.com"]), _OkSource("otx", ["fresh.example.com"])],
        )

        subdomains, _assets, degraded, _health, _single = await basic.discover(
            "example.com", settings
        )

        assert "fresh.example.com" in subdomains
        assert degraded is False  # 冷却不是降级:骨干还在,覆盖没有严重缺失


class TestHumanSeconds:
    @pytest.mark.parametrize(
        "seconds,expected",
        [(45, "45s"), (600, "10m"), (3120, "52m"), (7200, "2.0h")],
    )
    def test_formats(self, seconds, expected):
        assert basic._human_seconds(seconds) == expected
