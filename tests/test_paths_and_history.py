"""1.1.3 的四处小修:路径、基线方向、证据强度未知、冷却坏值。

这四条单独看都很便宜,共同点是**它们都不会报错**:出问题时只是一句看起来正常的
结论(配置没生效 / 方向反了的变化 / "消失 34 个" / 冷却静默失效)。所以每一条都
配一个"复现原来那个错误行为"的断言 —— 改回去必须让测试变红。
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from adapter_helpers import make_settings

from app.core.config import BASE_DIR, Settings
from app.core.history import HistoryStore
from app.services import diff_service

# ===========================================================================
# 1) 路径不再跟着 CWD 走
# ===========================================================================


def test_base_dir_is_absolute_and_independent_of_cwd(tmp_path):
    """换一个工作目录启动,配置与数据路径必须不变。

    这正是 1.1.2 及以前的缺陷:`.env` / `data/` / `res/` 全是相对路径,于是
    双击 exe、任务计划(System32)、快捷方式("起始位置")会得到三份不同的环境,
    而且没有任何报错。
    """
    root = Path(__file__).resolve().parent.parent
    script = (
        "import os;"
        "from app.core.config import get_settings, BASE_DIR;"
        "s=get_settings();"
        "print(BASE_DIR);"
        "print(s.HISTORY_DB_PATH);"
        "print(s.RESULT_DIR)"
    )
    env = dict(os.environ, PYTHONPATH=str(root), PYTHONIOENCODING="utf-8")
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(tmp_path),  # ← 故意换成一个不相干的目录
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert proc.returncode == 0, proc.stderr
    base, db_path, result_dir = proc.stdout.strip().splitlines()

    assert base == str(root)
    assert Path(db_path).is_absolute()
    assert str(tmp_path) not in db_path, "数据路径不该跟着 CWD 跑"
    assert Path(result_dir).is_absolute()
    assert Path(result_dir).parent == Path(base)


def test_env_file_is_anchored_to_base_dir():
    """`.env` 必须从基准目录读 —— 否则"我改了配置没生效"会变成常态。"""
    env_file = Settings.model_config.get("env_file")
    assert env_file is not None
    assert Path(str(env_file)).is_absolute()
    assert Path(str(env_file)).parent == Path(BASE_DIR)


def test_absolute_override_still_wins(tmp_path):
    """把路径钉死是默认值,不是硬编码:绝对路径覆盖依然生效。"""
    target = tmp_path / "elsewhere.db"
    settings = Settings(HISTORY_DB_PATH=str(target))
    assert settings.HISTORY_DB_PATH == str(target)


# ===========================================================================
# 2) 基线的方向:永远取"更早"的那次
# ===========================================================================


def _snapshot(job_id: str, finished_at: float, subdomains) -> dict:
    return {
        "domain": "example.com",
        "plan": "basic",
        "job_id": job_id,
        "finished_at": finished_at,
        "subdomains": list(subdomains),
    }


@pytest.fixture
def store(tmp_path):
    import asyncio

    instance = HistoryStore(
        path=str(tmp_path / "h.db"), enabled=True, max_per_domain=20
    )
    asyncio.get_event_loop_policy()
    asyncio.run(instance.init())
    yield instance
    asyncio.run(instance.close())


async def test_previous_respects_before(store):
    """对历史里某次旧任务做对比时,基线必须是它之前那次,不能是"最新那次"。

    原来只按 `finished_at DESC` 取,于是 A(最早)的对比基线会是 C(最新)——
    新增/消失的方向整体倒置:显示"多了",其实是"后来没了"。
    """
    await store.record(_snapshot("a", 100.0, ["a.example.com"]))
    await store.record(_snapshot("b", 200.0, ["a.example.com", "b.example.com"]))
    await store.record(_snapshot("c", 300.0, ["a.example.com"]))

    # 对比 b:基线必须是 a(而不是 c)
    prev = await store.previous("example.com", "basic", "b", before=200.0)
    assert prev is not None and prev["job_id"] == "a"

    # 对比 a:a 之前什么都没有 → 没有基线
    assert await store.previous("example.com", "basic", "a", before=100.0) is None


async def test_previous_ignores_non_object_snapshot(tmp_path):
    """一行坏数据不该让某个域的变化对比**永久 500**。

    取舍:坏行占据"最近一次"的位置时,这一轮就没有基线(返回 None → 报告里显示
    "首次记录"),而不是往更早的好行上退。退回去会悄悄拿两周前的状态当"上次",
    那比"这一轮比不了"更难发现。下一次扫描插入新快照后自动恢复。
    """
    import sqlite3

    store = HistoryStore(path=str(tmp_path / "h.db"), enabled=True, max_per_domain=20)
    await store.init()
    try:
        await store.record(_snapshot("good", 100.0, ["a.example.com"]))
        # 手写一行"合法 JSON 但不是对象"的坏快照
        conn = sqlite3.connect(str(tmp_path / "h.db"))
        conn.execute(
            "INSERT INTO scans (domain, plan, job_id, finished_at, snapshot)"
            " VALUES (?,?,?,?,?)",
            ("example.com", "basic", "bad", 200.0, "[]"),
        )
        conn.commit()
        conn.close()

        # 不抛异常:坏行被跳过,这一轮没有基线
        prev = await store.previous("example.com", "basic", "newest", before=300.0)
        assert prev is None

        # 下游也不会因为 None 崩:拿到的是一份 baseline 差异
        diff = diff_service.compute_diff("example.com", prev, _snapshot("n", 300.0, []))
        assert diff.baseline is True
    finally:
        await store.close()


# ===========================================================================
# 3) 老快照没有证据强度:要标"判不了",不能假装"判过了"
# ===========================================================================


def test_weakness_known_false_promotes_removals_to_strong():
    """升级后第一次对比:上次的快照没有 single_source_subdomains。

    行为上只能把它们全算成强消失(这是刻意的取舍:宁吵不哑),
    但必须给出 `weakness_known=false`,让读者知道这一轮**分不了强弱**。
    """
    previous = {
        "job_id": "old",
        "finished_at": 100.0,
        "subdomains": ["a.example.com", "flaky.example.com"],
    }
    current = {
        "job_id": "new",
        "finished_at": 200.0,
        "subdomains": ["a.example.com"],
        "single_source_subdomains": [],
    }

    diff = diff_service.compute_diff("example.com", previous, current)

    assert diff.weakness_known is False
    assert diff.removed_subdomains == ["flaky.example.com"]
    assert diff.weak_removed_subdomains == []


def test_weakness_known_true_when_baseline_is_new(store):
    previous = {
        "job_id": "old",
        "finished_at": 100.0,
        "subdomains": ["a.example.com", "flaky.example.com"],
        "single_source_subdomains": ["flaky.example.com"],
    }
    current = {
        "job_id": "new",
        "finished_at": 200.0,
        "subdomains": ["a.example.com"],
        "single_source_subdomains": [],
    }

    diff = diff_service.compute_diff("example.com", previous, current)

    assert diff.weakness_known is True
    assert diff.removed_subdomains == []
    assert diff.weak_removed_subdomains == ["flaky.example.com"]


# ===========================================================================
# 4) 冷却状态里的坏值:丢一条,不要连坐整个功能
# ===========================================================================


def test_malformed_cooldown_entry_does_not_disable_everything(tmp_path):
    """一条手改坏的 until 曾会让整次写入抛异常,被吞掉 → 冷却永久失效。

    症状极隐蔽:没有任何日志、没有任何提示,只是从此再也不冷却、每轮都去敲门。
    """
    from app.services.sources import state

    settings = make_settings(
        PASSIVE_COOLDOWN_ENABLED=True,
        PASSIVE_STATE_PATH=str(tmp_path / "state.json"),
    )
    path = Path(settings.PASSIVE_STATE_PATH)
    # 好条目必须落在正常范围内:写入侧永远夹在 PASSIVE_COOLDOWN_MAX_SECONDS 以内,
    # 所以"1e12 这种远期值"现在被读侧判定为坏数据(见 state._remaining_seconds)。
    good_until = time.time() + 600
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "sources": {
                    "otx": {"until": good_until, "seconds": 600, "reason": "ok"},
                    "broken": {"until": "tomorrow", "seconds": 600},
                },
            }
        ),
        encoding="utf-8",
    )

    # 不该抛异常
    state.note_rate_limit(settings, "urlscan", 600, reason="rate-limited (429)")

    data = state.load(settings)
    assert "otx" in data, "好条目必须活下来"
    assert "urlscan" in data
    assert "broken" not in data, "坏条目要被丢掉"
    assert state.cooldown_remaining(settings, "urlscan") > 0
