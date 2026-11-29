"""源健康的三态:ok / skipped / 失败 —— 尤其是"跳过"不许被画成"失败"。

为什么这条值得单独一套测试
--------------------------
1.1.2 加了 429 冷却,目的是让"上游让我等一会儿"看起来像**正常休息**,而不是故障。
但数据层加了这个意思,展示层有没有跟上,是完全另一件事:三处渲染(报告 Markdown /
CLI 摘要 / WebUI)当时都只读 `ok`,于是冷却中的源在报告里写着"失败"。

后果不是"不够美观",而是**冷却机制被自己的人肉操作抵消**:运维看到 3 个源失败,
去把冗余源关掉,而下一次那 3 个源本来就该恢复。所以这里测的是展示层,
不是数据层 —— 数据层在 tests/test_source_cooldown.py 里。

复用 `test_source_cooldown` 的桩:造"冷却中的源"需要写状态文件、桩掉骨干源,
那套东西已经在那边验证过了,这里不复制第二份。
"""

from test_source_cooldown import (  # noqa: F401 - 复用夹具/桩,见模块文档
    _OkSource,
    _patch_sources,
    _stub_legacy,
    cooldown_settings,
)

from app.schemas.scan import SourceHealth
from app.services import basic, export_service
from app.services.sources import state


class _FailingSource:
    """跑了但坏了:与"跳过"必须区分开。"""

    def __init__(self, name):
        self.name = name
        self.calls = 0

    async def fetch(self, client, domain, settings):
        from app.services.sources.base import SourceResult

        self.calls += 1
        return SourceResult(self.name).finalize(False, "timeout")


# ===========================================================================
# 1) 数据层:三种状态的标记必须真的落到 SourceHealth 上
# ===========================================================================


async def test_cooling_source_is_marked_skipped(monkeypatch, tmp_path):
    settings = cooldown_settings(tmp_path)
    state.note_rate_limit(settings, "wayback", 600)
    _stub_legacy(monkeypatch)
    _patch_sources(monkeypatch, [_OkSource("wayback", [])])

    _subs, _assets, _degraded, health, _single = await basic.discover("example.com", settings)
    row = next(src for src in health if src.name == "wayback")

    assert row.ok is False
    assert row.skipped is True
    # 剩余秒数要能传出去,否则前端只能从 detail 里正则抠数字
    assert row.cooldown_seconds > 0


async def test_successful_source_is_not_skipped(monkeypatch, tmp_path):
    settings = cooldown_settings(tmp_path)
    _stub_legacy(monkeypatch)
    _patch_sources(monkeypatch, [_OkSource("otx", ["a.example.com"])])

    _subs, _assets, _degraded, health, _single = await basic.discover("example.com", settings)
    row = next(src for src in health if src.name == "otx")
    assert row.ok is True
    assert row.skipped is False


async def test_failed_source_is_not_skipped(monkeypatch, tmp_path):
    """关键反向断言:真坏了必须是 skipped=False。

    如果这里也返回 skipped=True,那就变成了另一种更糟的谎话 ——
    "什么都跳过"会让所有源看起来在休息,而结果为空没人解释。
    """
    settings = cooldown_settings(tmp_path)
    _stub_legacy(monkeypatch)
    _patch_sources(monkeypatch, [_FailingSource("urlscan")])

    _subs, _assets, _degraded, health, _single = await basic.discover("example.com", settings)
    row = next(src for src in health if src.name == "urlscan")
    assert row.ok is False
    assert row.skipped is False
    assert "timeout" in row.detail


async def test_missing_key_source_is_skipped(monkeypatch, tmp_path):
    """点名了却没配 key:没发请求,所以是跳过,不是失败。"""
    settings = cooldown_settings(tmp_path, PASSIVE_EXTRA_SOURCES="virustotal")
    _stub_legacy(monkeypatch)
    monkeypatch.setattr(
        basic.passive_sources,
        "select_sources",
        lambda s: ([], [("virustotal", "requires VIRUSTOTAL_API_KEY")]),
    )

    _subs, _assets, _degraded, health, _single = await basic.discover("example.com", settings)
    row = next(src for src in health if src.name == "virustotal")
    assert row.skipped is True
    assert row.cooldown_seconds == 0.0


# ===========================================================================
# 2) 报告 Markdown:跳过写成"跳过",失败写成"失败"
# ===========================================================================


def _payload(sources):
    return {
        "domain": "example.com",
        "plan": "Basic",
        "job_id": "job-1",
        "result": {"total_found": 0, "subdomains": []},
        "sources": sources,
    }


def test_markdown_distinguishes_skipped_from_failed():
    md = export_service.render_markdown(
        _payload(
            [
                {"name": "otx", "ok": True, "count": 3, "detail": ""},
                {
                    "name": "wayback",
                    "ok": False,
                    "skipped": True,
                    "count": 0,
                    "detail": "skipped: cooling down for 10m, last run: rate-limited (429)",
                },
                {"name": "urlscan", "ok": False, "count": 0, "detail": "timeout"},
            ]
        )
    )

    row_ok = next(line for line in md.splitlines() if "| otx |" in line)
    row_skip = next(line for line in md.splitlines() if "| wayback |" in line)
    row_fail = next(line for line in md.splitlines() if "| urlscan |" in line)

    assert "| ok |" in row_ok
    assert "| 跳过 |" in row_skip, row_skip
    assert "失败" not in row_skip
    assert "| 失败 |" in row_fail


# ===========================================================================
# 3) CLI 摘要:同样三态
# ===========================================================================


def test_cli_summary_prints_skip_not_fail(capsys):
    from reconifyx.cli import _Painter, _print_summary

    sources = [
        SourceHealth(name="otx", ok=True, count=3),
        SourceHealth(
            name="wayback",
            ok=False,
            skipped=True,
            cooldown_seconds=600,
            detail="skipped: cooling down for 10m, last run: rate-limited (429)",
        ),
        SourceHealth(name="urlscan", ok=False, detail="timeout"),
    ]

    _print_summary(_payload([]), sources, _Painter(False))
    out = capsys.readouterr().out

    def row_of(name: str) -> str:
        return next(line for line in out.splitlines() if name in line)

    # 状态词必须能一眼分开:"skip" 不是 "fail"
    assert "skip" in row_of("wayback")
    assert "fail" not in row_of("wayback")
    assert "fail" in row_of("urlscan")
    assert "ok" in row_of("otx")


def test_cli_wait_formatting():
    from reconifyx.cli import _fmt_wait

    assert _fmt_wait(0) == "0m"
    assert _fmt_wait(90) == "1m"
    assert _fmt_wait(3600) == "1.0h"
    assert _fmt_wait(None) == "0m"
