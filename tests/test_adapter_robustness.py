"""执行层健壮性回归(A1 / A2 与 `ADAPTER_BIN_DIR` 传递)。

为什么这里要真的起子进程
------------------------
A1(64 KiB stderr 把子进程 tree 杀掉)和 A2(超时丢掉已经拿到的产出)都发生在
**进程边界**上。如果像普通适配器测试那样把 `runner.execute` 换成一个返回
`CommandResult` 的桩,被测代码根本不会去读管道、也不会去 kill 任何东西 ——
缺陷就复现不出来,测试也就守不住它。

所以下面几个用例真的 exec **Python 自己**(离线、免费、跨平台),只把
`locate.resolve` 换成"这个工具已就绪"。不 exec 任何外部工具:与
docs/ADAPTERS.md §15 的离线约束一致,装了 subfinder 的开发机上跑 pytest 也不会
真的去扫域名。
"""

import os
import sys
import time

from adapter_helpers import make_settings

from app.services.adapters import locate, parsers, runner
from app.services.adapters.base import (
    AdapterObservation,
    AdapterOptions,
    BaseAdapter,
    Capability,
    Route,
)

TARGET = "example.com"

#: 先打一行结果 → 灌 ~200 KiB stderr → 睡 1 秒 → 再打第二行。
#: 这就是 amass / whatweb / Ruby 工具的真实形态:stderr 被警告刷满,stdout 还在慢慢出。
_STDERR_FLOOD = (
    "import sys, time\n"
    "sys.stdout.write('first\\n'); sys.stdout.flush()\n"
    "chunk = 'warning: ' + 'x' * 4093\n"
    "for _ in range(50):\n"
    "    sys.stderr.write(chunk + '\\n')\n"
    "    sys.stderr.flush()\n"
    "time.sleep(1.0)\n"
    "sys.stdout.write('second\\n'); sys.stdout.flush()\n"
)

#: 失控的 stdout:吐 400 KiB 之后挂住。读满上限必须**立即**回收,不能等超时。
_STDOUT_FLOOD = (
    "import sys, time\n"
    "sys.stdout.write('x' * 400000); sys.stdout.flush()\n"
    "time.sleep(30)\n"
)

#: 完整地吐两条 JSON 再挂住 —— 超时被杀时这两条已经可解析了。
_PARTIAL_THEN_HANG = (
    "import json, sys, time\n"
    "for index in range(2):\n"
    "    print(json.dumps({'host': 'h%d.example.com' % index}), flush=True)\n"
    "time.sleep(30)\n"
)


# ---------------------------------------------------------------------------
# 测试替身:真实解析,不碰外部工具
# ---------------------------------------------------------------------------


class _LineAdapter(BaseAdapter):
    """把逐行输出当主机名的最小适配器。"""

    name = "line-tool"
    capability = Capability.SUBDOMAIN
    route = Route.PASSIVE
    binary = "line-tool"

    def _build_argv(self, target, options, binary, workdir):
        return [binary, target]

    def _parse(self, output, target, options):
        return [
            AdapterObservation(host=line.strip())
            for line in output.splitlines()
            if line.strip()
        ]


class _JsonlSalvageAdapter(_LineAdapter):
    """模拟 whatweb / nmap:输出是 JSON 行,被杀时最后一条可能不完整。"""

    name = "salvage-tool"
    binary = "salvage-tool"
    #: 类属性覆盖 ADAPTER_TIMEOUT_SECONDS:这个"工具"永远跑不完
    timeout = 1.5

    def _build_argv(self, target, options, binary, workdir):
        return [binary, "-c", _PARTIAL_THEN_HANG]

    def _parse(self, output, target, options):
        return [
            AdapterObservation(host=obj["host"]) for obj in parsers.iter_json_objects(output)
        ]


def _locate_ready(monkeypatch, path=sys.executable):
    """把"工具已就绪"打桩,但**保留**真实的 runner.execute。"""

    async def fake_resolve(tool_name, **kwargs):
        return locate.ToolInfo(
            name=tool_name, path=path, version="3.10.0", ok=True, reason="ok"
        )

    monkeypatch.setattr(locate, "resolve", fake_resolve)


# ---------------------------------------------------------------------------
# A1:stderr 超限只丢 stderr,绝不杀进程
# ---------------------------------------------------------------------------


class TestStderrBudget:
    async def test_flooding_stderr_does_not_kill_the_tool(self):
        """stderr 灌 200 KiB 之后,工具必须还能跑完并给出后半段结果。"""
        started = time.perf_counter()
        result = await runner.execute(
            [sys.executable, "-c", _STDERR_FLOOD], timeout=30, max_bytes=1024 * 1024
        )
        wall = time.perf_counter() - started

        assert result.timed_out is False, "stderr 超限不该变成超时(那说明它被阻塞了)"
        assert result.returncode == 0, f"子进程被自己人杀了:returncode={result.returncode}"
        assert "first" in result.stdout
        assert "second" in result.stdout, "第二行结果丢了 —— 工具在 1 秒的 sleep 前就被杀了"
        # 64 KiB 是 stderr 自己的诊断预算,截断标记要落在 stderr 上,不是 stdout 上
        assert result.stderr_truncated is True
        assert result.truncated is False, "stderr 超限不是 stdout 超限"
        assert len(result.stderr.encode("utf-8")) <= runner._STDERR_MAX_BYTES
        assert len(result.stderr.encode("utf-8")) >= 60 * 1024, "stderr 预算没被用满就丢了"
        assert wall >= 0.9, f"进程只活了 {wall:.2f}s,说明它被杀在 stderr 上"

    async def test_runaway_stdout_is_still_killed_immediately(self):
        """stdout 超限仍然立即回收 —— 这是刻意保留的行为(失控输出会吃光内存)。"""
        started = time.perf_counter()
        result = await runner.execute(
            [sys.executable, "-c", _STDOUT_FLOOD], timeout=25, max_bytes=4096
        )
        wall = time.perf_counter() - started

        assert result.truncated is True
        assert result.stderr_truncated is False
        assert result.timed_out is False, "stdout 超限应该直接 kill,不该拖到超时"
        assert wall < 10, f"stdout 超限没有立即回收进程,等了 {wall:.1f}s"

    async def test_base_reports_stderr_truncation_as_stderr(self, monkeypatch):
        """报告里不能把 64 KiB stderr 写成 32 MiB stdout 超标。"""
        _locate_ready(monkeypatch)

        async def fake_execute(argv, **kwargs):
            return runner.CommandResult(
                argv=[str(a) for a in argv],
                returncode=0,
                stdout="a.example.com\n",
                stderr="warning: noisy tool\n" * 100,
                truncated=False,
                stderr_truncated=True,
            )

        monkeypatch.setattr(runner, "execute", fake_execute)
        result = await _LineAdapter(make_settings()).run(
            TARGET, AdapterOptions(domain=TARGET)
        )

        assert result.ok is True
        assert result.degraded is False, "stderr 话多不影响产出,不该降级"
        assert result.truncated is False
        assert result.stderr_truncated is True
        joined = " ".join(result.notes)
        assert "stderr" in joined
        # 旧行为把 stderr 超限当成 stdout 超标,报的是 ADAPTER_MAX_OUTPUT_BYTES 的值。
        assert "exceeded 33554432" not in joined
        assert "stdout" not in joined


# ---------------------------------------------------------------------------
# A2:超时也要抢救已经产出的记录
# ---------------------------------------------------------------------------


class TestTimeoutSalvage:
    async def test_records_produced_before_the_kill_are_kept(self, monkeypatch):
        """工具先吐两条再挂住:ok=False(没跑完),但这两条必须回来。"""
        _locate_ready(monkeypatch)

        result = await _JsonlSalvageAdapter(
            make_settings(ADAPTER_TIMEOUT_SECONDS=1.5)
        ).run(TARGET, AdapterOptions(domain=TARGET))

        assert result.ok is False, "工具确实没跑完 —— 不能变成成功源"
        assert result.degraded is True
        assert "timed out" in (result.degraded_reason or "")
        assert [row.host for row in result.results] == ["h0.example.com", "h1.example.com"]
        assert result.records == 2
        assert any(
            "timed out" in note and "kept 2" in note for note in result.notes
        ), f"缺少'超时但保留了 N 条'的说明: {result.notes}"

    async def test_salvaged_output_is_what_the_parsers_can_already_read(self):
        """抢救不是玄学:同一段输出本来就能被 parsers 解出来,只是以前被丢掉了。"""
        partial = '{"host": "a.example.com"}\n{"host": "b.example.com"}\n'
        rows = list(parsers.iter_json_objects(partial))
        assert [row["host"] for row in rows] == ["a.example.com", "b.example.com"]

    async def test_timeout_without_output_stays_degraded_and_invents_nothing(
        self, monkeypatch
    ):
        """空输出的超时不能凭空造记录 —— degraded + 0 条才是事实。"""
        _locate_ready(monkeypatch)

        async def fake_execute(argv, **kwargs):
            return runner.CommandResult(
                argv=[str(a) for a in argv],
                returncode=None,
                stdout="",
                stderr="",
                timed_out=True,
            )

        monkeypatch.setattr(runner, "execute", fake_execute)
        result = await _LineAdapter(make_settings()).run(
            TARGET, AdapterOptions(domain=TARGET)
        )

        assert result.ok is False
        assert result.degraded is True
        assert result.results == []
        assert result.records == 0
        assert not any("kept" in note for note in result.notes)


# ---------------------------------------------------------------------------
# 顺手修:_build_env 也要认 Settings 里的 ADAPTER_BIN_DIR
# ---------------------------------------------------------------------------


class TestBinDirReachesChild:
    @staticmethod
    def _path_probe():
        return [sys.executable, "-c", "import os; print(os.environ.get('PATH', ''))"]

    async def test_settings_bin_dir_is_prepended_to_child_path(self, monkeypatch, tmp_path):
        """.env 里配的便携工具目录必须进子进程 PATH,否则工具 spawn 子工具就找不到。"""
        monkeypatch.delenv("ADAPTER_BIN_DIR", raising=False)
        bin_dir = str(tmp_path / "portable-tools")

        result = await runner.execute(
            self._path_probe(),
            timeout=20,
            max_bytes=1024 * 1024,
            settings=make_settings(ADAPTER_BIN_DIR=bin_dir),
        )

        first = result.stdout.strip().split(os.pathsep)[0]
        assert first == bin_dir, f"PATH 第一段应是 {bin_dir},实际是 {first!r}"

    async def test_environment_bin_dir_still_works(self, monkeypatch, tmp_path):
        """从 shell export 的那一份不能因为改成优先读 Settings 而失效。"""
        bin_dir = str(tmp_path / "env-tools")
        monkeypatch.setenv("ADAPTER_BIN_DIR", bin_dir)

        result = await runner.execute(
            self._path_probe(),
            timeout=20,
            max_bytes=1024 * 1024,
            settings=make_settings(ADAPTER_BIN_DIR=""),
        )

        first = result.stdout.strip().split(os.pathsep)[0]
        assert first == bin_dir

    async def test_no_bin_dir_leaves_path_untouched(self, monkeypatch):
        monkeypatch.delenv("ADAPTER_BIN_DIR", raising=False)

        result = await runner.execute(
            self._path_probe(),
            timeout=20,
            max_bytes=1024 * 1024,
            settings=make_settings(ADAPTER_BIN_DIR=""),
        )

        assert os.environ.get("PATH", "") == result.stdout.strip()
