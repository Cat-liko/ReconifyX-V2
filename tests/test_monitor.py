"""变化监控的下半场:CLI 写历史、`diff` 只看历史、退出码 3、res/ 保留期。

为什么这一组测试重要
--------------------
1.1.2 把"变化对比"做对了(强/弱证据分流),但它只能在一个常驻 WebUI 里看到:
`reconifyx scan` 不写历史,没有 `diff` 子命令,退出码恒为 0。也就是说
**"风险变化监控"这个定位只有网页能走完** —— 而运维现场做监控靠的是计划任务。

这里的测试盯三件事:

  1. `scan` 必须留下基线(否则永远没有"变化"可看);
  2. `diff` 必须能在**不重新扫描**的前提下给出变化(不能因为"看一下"就烧配额);
  3. 有新增时退出码必须是 3,而不是 1/0 —— 3 让调度器能把"有东西"与"出错了"分开。
"""

import asyncio
import json
import time

import pytest

from app.core.config import Settings
from app.main import ScanData
from app.services import export_service, monitor_service
from reconifyx import cli


def _settings(tmp_path, **overrides):
    settings = Settings()
    settings.HISTORY_ENABLED = True
    settings.HISTORY_DB_PATH = str(tmp_path / "history.db")
    settings.HISTORY_MAX_SCANS_PER_DOMAIN = 10
    settings.ADAPTERS_ENABLED = False
    settings.ADAPTER_DNS_MEMORY_ENABLED = False
    settings.RESULT_MAX_FILES = 0
    for key, value in overrides.items():
        setattr(settings, key, value)
    return settings


def _data(*subdomains: str) -> ScanData:
    return ScanData(
        total_found=len(subdomains),
        subdomains=list(subdomains),
        total_assets=0,
        assets=[],
    )


@pytest.fixture
def patched_scan(monkeypatch, tmp_path):
    """把扫描层换成可控的序列,并把历史库指到 tmp_path。

    返回一个函数:`set([...])` 决定接下来每次扫描返回的子域清单。
    """
    import app.main as app_main

    settings = _settings(tmp_path)
    monkeypatch.setattr(app_main, "settings", settings, raising=False)

    queue = [[], []]
    calls = {"n": 0}

    async def fake_scan(domain, plan, modes=None, depth=None):
        index = min(calls["n"], len(queue) - 1)
        calls["n"] += 1
        return domain, str(plan).lower(), _data(*queue[index]), False, []

    monkeypatch.setattr(app_main, "scan_domain", fake_scan)

    def set_results(*rows):
        queue.clear()
        queue.extend([list(row) for row in rows])

    return set_results, calls, settings


# ===========================================================================
# 1) scan 写历史:没有基线就没有变化
# ===========================================================================


def test_scan_records_a_snapshot(patched_scan):
    set_results, _calls, settings = patched_scan
    set_results(["a.example.com"])

    code = cli.main(["scan", "example.com", "--no-save", "--no-color", "-q"])
    assert code == cli.EXIT_OK

    from app.core.history import HistoryStore

    async def rows():
        store = HistoryStore(
            path=settings.HISTORY_DB_PATH,
            enabled=True,
            max_per_domain=10,
        )
        await store.init()
        try:
            return await store.snapshots("example.com", "basic", limit=5)
        finally:
            await store.close()

    snapshots = asyncio.run(rows())
    assert len(snapshots) == 1
    assert snapshots[0]["subdomains"] == ["a.example.com"]
    # job_id 带 cli- 前缀:数据库里能一眼看出这条基线是命令行跑的还是网页跑的
    assert snapshots[0]["job_id"].startswith("cli-")


def test_second_scan_reports_the_change(patched_scan, capsys):
    set_results, _calls, _settings_obj = patched_scan
    set_results(["a.example.com"], ["a.example.com", "b.example.com"])

    cli.main(["scan", "example.com", "--no-save", "--no-color", "-q"])
    capsys.readouterr()

    code = cli.main(["scan", "example.com", "--no-save", "--no-color"])
    out = capsys.readouterr().out

    assert code == cli.EXIT_OK
    assert "变化" in out
    assert "b.example.com" in out
    assert "首次记录" not in out


def test_first_scan_says_it_is_a_baseline(patched_scan, capsys):
    set_results, _calls, _s = patched_scan
    set_results(["a.example.com"])

    cli.main(["scan", "example.com", "--no-save", "--no-color"])
    out = capsys.readouterr().out
    assert "首次记录" in out


# ===========================================================================
# 2) 退出码:3 才是"有变化"
# ===========================================================================


def test_fail_on_new_uses_dedicated_exit_code(patched_scan):
    set_results, _calls, _s = patched_scan
    set_results(["a.example.com"], ["a.example.com", "b.example.com"])

    first = cli.main(
        ["scan", "example.com", "--no-save", "--no-color", "-q", "--fail-on-new"]
    )
    second = cli.main(
        ["scan", "example.com", "--no-save", "--no-color", "-q", "--fail-on-new"]
    )

    # 第一次只有基线,没有"新增"可言 → 0;第二次多了 b → 3
    assert first == cli.EXIT_OK
    assert second == cli.EXIT_CHANGED


def test_weak_only_change_does_not_trigger_fail_on_new(patched_scan, monkeypatch):
    """单源证据不算变化。

    这是 1.1.2 那套强/弱分流的全部意义:一个源抖一下就会让主机"出现"又"消失"。
    如果这也能让退出码变 3,计划任务第一周就会被人关掉。
    """
    set_results, _calls, _s = patched_scan
    import app.main as app_main

    # 第一次:空基线
    set_results([])
    cli.main(["scan", "example.com", "--no-save", "--no-color", "-q", "--fail-on-new"])

    async def fake_scan(domain, plan, modes=None, depth=None):
        data = _data("flaky.example.com")
        # 只有一个源看到、没有骨干源佐证 → 弱证据
        data.single_source_subdomains = ["flaky.example.com"]
        return domain, "basic", data, False, []

    monkeypatch.setattr(app_main, "scan_domain", fake_scan)
    code = cli.main(
        ["scan", "example.com", "--no-save", "--no-color", "-q", "--fail-on-new"]
    )

    assert code == cli.EXIT_OK


# ===========================================================================
# 3) diff:不重新扫描,只读历史
# ===========================================================================


def _two_snapshots(patched_scan, before, after):
    set_results, _calls, _s = patched_scan
    set_results(before, after)
    cli.main(["scan", "example.com", "--no-save", "--no-color", "-q"])
    cli.main(["scan", "example.com", "--no-save", "--no-color", "-q"])


def test_diff_reads_history_without_scanning(patched_scan, capsys):
    _two_snapshots(patched_scan, ["a.example.com"], ["a.example.com", "b.example.com"])
    set_results, calls, _s = patched_scan
    before_calls = calls["n"]
    capsys.readouterr()

    code = cli.main(["diff", "example.com", "--no-color"])

    out = capsys.readouterr().out
    assert code == cli.EXIT_OK
    assert calls["n"] == before_calls, "diff 不该触发任何扫描"
    assert "新增子域" in out
    assert "b.example.com" in out


def test_diff_exit_code_three_when_fail_on_new(patched_scan):
    _two_snapshots(patched_scan, ["a.example.com"], ["a.example.com", "b.example.com"])
    assert cli.main(["diff", "example.com", "--no-color", "--fail-on-new"]) == (
        cli.EXIT_CHANGED
    )


def test_diff_json_is_machine_readable(patched_scan, capsys):
    _two_snapshots(patched_scan, [], ["b.example.com"])
    capsys.readouterr()

    code = cli.main(["diff", "example.com", "--json", "-", "--no-color"])
    out = capsys.readouterr().out

    assert code == cli.EXIT_OK
    payload = json.loads(out)
    assert payload["diff"]["new_subdomains"] == ["b.example.com"]


def test_diff_without_history_tells_you_to_scan_first(patched_scan, capsys):
    code = cli.main(["diff", "nothing.example.com", "--no-color"])
    err = capsys.readouterr().err

    assert code == cli.EXIT_OK
    assert "还没有扫描记录" in err
    # 必须给出下一步命令,否则用户只知道"没有",不知道该做什么
    assert "reconifyx scan" in err


def test_diff_with_a_single_snapshot_explains_the_baseline(patched_scan, capsys):
    set_results, _calls, _s = patched_scan
    set_results(["a.example.com"])
    cli.main(["scan", "example.com", "--no-save", "--no-color", "-q"])
    capsys.readouterr()

    code = cli.main(["diff", "example.com", "--no-color"])
    err = capsys.readouterr().err

    assert code == cli.EXIT_OK
    # "可用"两个字是刻意的:降级跑留下的记录不算可用基线(见 cases 里的降级用例),
    # 所以不能说"只有 1 次记录" —— 那会让人以为只跑过一次。
    assert "只有 1 次可用记录" in err


# ===========================================================================
# 4) res/ 保留期:只删自己写的文件
# ===========================================================================


def test_prune_results_keeps_newest_and_spares_user_files(tmp_path):
    now = time.time()
    names = [
        "example.com_Basic_20260101_120000.json",
        "example.com_Basic_20260102_120000.json",
        "example.com_Basic_20260103_120000.json",
        "example.com_Basic_20260104_120000_ab12cd34.json",
    ]
    for index, name in enumerate(names):
        path = tmp_path / name
        path.write_text("{}", encoding="utf-8")
        # 排好顺序:index 越大越新
        import os

        os.utime(path, (now + index, now + index))

    user_file = tmp_path / "my-own-notes.json"
    user_file.write_text("{}", encoding="utf-8")
    user_md = tmp_path / "example.com_Basic_20260101_120000.md"
    user_md.write_text("x", encoding="utf-8")

    removed = export_service.prune_results(tmp_path, keep=2)

    remaining = sorted(p.name for p in tmp_path.iterdir())
    assert len(removed) == 2
    assert "example.com_Basic_20260104_120000_ab12cd34.json" in remaining
    assert "example.com_Basic_20260103_120000.json" in remaining
    assert "my-own-notes.json" in remaining
    assert "example.com_Basic_20260101_120000.md" in remaining


def test_prune_results_zero_disables_cleanup(tmp_path):
    for name in ("a_Basic_20260101_120000.json", "b_Basic_20260102_120000.json"):
        (tmp_path / name).write_text("{}", encoding="utf-8")

    assert export_service.prune_results(tmp_path, keep=0) == []
    assert len(list(tmp_path.iterdir())) == 2


# ===========================================================================
# 5) has_new_assets:只看"新增"
# ===========================================================================


def test_has_new_assets_ignores_removals(tmp_path):
    settings = _settings(tmp_path)
    store = asyncio.run(monitor_service.open_store(settings))
    asyncio.run(store.close())

    from app.services.diff_service import compute_diff

    previous = {"subdomains": ["a.example.com", "b.example.com"], "job_id": "old"}
    current = {"subdomains": ["a.example.com"], "job_id": "new"}
    diff = compute_diff("example.com", previous, current)

    assert diff.removed_subdomains == ["b.example.com"]
    assert monitor_service.has_new_assets(diff) is False
    # 但"消失"仍然要在输出里能看见 —— 只是不该用它决定退出码
    assert monitor_service.strong_changes(diff)["removed_subdomains"] == ["b.example.com"]
