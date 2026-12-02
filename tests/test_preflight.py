"""启动预检(1.1.5):那 17 个外部工具在启动时到底能不能用。

这一层的全部价值在"说真话",所以三条规则各配一组反例:

1. **缺工具不能挡住启动** —— 内置数据源不依赖它们。把"少装一个工具"变成
   启动失败,是把一个可降级的问题升级成不可用。
2. **"文件在"不等于"能用"** —— SpiderFoot 的入口是 `sf.py`,依赖装错、Python
   版本不对都表现为"文件在,一跑就炸"。这类失败在扫描里完全不出声。
3. **"预检自己出错"不等于"工具全丢了"** —— 两个结论的下一步动作相反:前者
   该去修预检,后者该去装工具。混成一个,用户会去重装一个其实没问题的工具。

另外守一条回归:`subjack` 没有版本旗标,要求"必须抠出版本号"会让一个装好的
subjack 永远显示缺失 —— 而它此前确实就是这样。
"""

import asyncio
from pathlib import Path
from typing import Dict, Tuple

import pytest
from adapter_helpers import make_settings

import app.core.config as config
from app.services.adapters import locate, preflight, registry, runner

#: 本机可能真的装着工具,所以每个用例都必须打桩,绝不落到真实探测上
ALL_OK_VERSION = "9.9.9"


def _install(
    monkeypatch,
    *,
    ready: Tuple[str, ...] = (),
    smoke: Dict[str, Tuple[str, str]] = None,
) -> None:
    """把 locate.resolve 与 runner.execute 都换成桩。

    `ready` 里的工具判为"定位成功",其余一律判为"没装"。
    `smoke` 给没有版本旗标的工具提供 `-h` 的输出(stdout, stderr)。
    """
    ready_set = set(ready)
    smoke = smoke or {}

    async def fake_resolve(tool_name, **kwargs):
        available = tool_name in ready_set
        return locate.ToolInfo(
            name=tool_name,
            path=f"/opt/reconifyx/{tool_name}" if available else None,
            version=ALL_OK_VERSION if available else None,
            ok=available,
            reason="ok" if available else f"not installed (no `{tool_name}` on PATH)",
        )

    async def fake_execute(argv, **kwargs):
        # 冒烟命令有两种形状:`[工具, -h]` 和 `[python, 脚本, -h]`。倒数第二个
        # 参数在两种情况下都是"被测工具",这样两边的桩可以用同一份键。
        tool = Path(str(argv[-2])).stem
        stdout, stderr = smoke.get(tool, (f"Usage: {tool} [options]", ""))
        return runner.CommandResult(
            argv=[str(a) for a in argv],
            returncode=0,
            stdout=stdout,
            stderr=stderr,
        )

    monkeypatch.setattr(locate, "resolve", fake_resolve)
    monkeypatch.setattr(runner, "execute", fake_execute)


@pytest.fixture(autouse=True)
def _isolate_home(monkeypatch, tmp_path):
    """把 `~` 指到空目录:否则在真的装了 nuclei 的机器上,模板检查会读到真实目录。"""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setattr(config, "BASE_DIR", tmp_path / "base")
    monkeypatch.delenv("NUCLEI_TEMPLATES", raising=False)


class TestExpectedList:
    def test_default_configuration_expects_eighteen(self):
        """18 不是硬编码的数字:注册表有 20 个,减去两个默认不跑的。

        1.1.8 起是 18:新增了 sherlock(用户名 → 社交平台账号)。
        """
        names = {adapter.name for adapter in preflight.expected_adapters(make_settings())}
        assert len(names) == 18

    def test_gowitness_and_sn1per_are_not_expected(self):
        """把永远装不上的两个留在清单里,这张表很快就会被无视。"""
        names = {adapter.name for adapter in preflight.expected_adapters(make_settings())}
        assert "gowitness" not in names
        assert "sn1per" not in names
        assert set(preflight.SKIPPED_BY_DEFAULT) == {"gowitness", "sn1per"}
        # 两个都要有理由 —— 只写"跳过"等于没解释
        assert all(reason for reason in preflight.SKIPPED_BY_DEFAULT.values())

    def test_subjack_does_not_require_a_version_flag(self):
        """回归:subjack 的 `-version` 被 Go flag 包直接拒绝,抠不出版本号。"""
        adapters = {a.name: a for a in registry.all_adapters(make_settings())}
        assert adapters["subjack"].requires_version is False
        assert adapters["subjack"].version_argvs == ()


class TestRun:
    def test_counts_ready_and_missing(self, monkeypatch):
        settings = make_settings()
        _install(monkeypatch, ready=("subfinder", "httpx", "nuclei"))

        report = asyncio.run(preflight.run(settings, force=True, depth=False))

        assert report.total == 18
        assert report.ready == 3
        assert len(report.missing) == 15
        assert report.all_ready is False
        assert report.error == ""
        assert {row.name for row in report.rows} >= {"subfinder", "httpx", "nuclei"}

    def test_all_ready_is_reported_as_such(self, monkeypatch):
        settings = make_settings()
        _install(monkeypatch, ready=tuple(a.name for a in preflight.expected_adapters(settings)))

        report = asyncio.run(preflight.run(settings, force=True, depth=False))

        assert report.ready == report.total == 18
        assert report.all_ready is True

    def test_missing_tools_keep_the_actionable_reason(self, monkeypatch):
        """缺什么不是重点,`怎么装`才是 —— reason 必须原样透传。"""
        settings = make_settings()
        _install(monkeypatch, ready=())

        report = asyncio.run(preflight.run(settings, force=True, depth=False))

        assert report.ready == 0
        assert all("not installed" in row.reason for row in report.rows)

    def test_rows_are_sorted_by_priority_like_the_tools_command(self, monkeypatch):
        """两张表(`tools` 与 `preflight`)顺序一致才方便对着看。"""
        settings = make_settings()
        _install(monkeypatch, ready=())

        report = asyncio.run(preflight.run(settings, force=True, depth=False))

        priorities = [
            {a.name: a.priority for a in preflight.expected_adapters(settings)}[row.name]
            for row in report.rows
        ]
        assert priorities == sorted(priorities, reverse=True)

    def test_adapters_disabled_short_circuits(self):
        settings = make_settings(ADAPTERS_ENABLED=False)

        report = asyncio.run(preflight.run(settings))

        assert report.rows == []
        assert report.total == 0
        assert report.adapters_enabled is False
        assert "已关闭" in preflight.summary_line(report)

    def test_probe_exception_is_reported_as_error_not_as_empty_list(self, monkeypatch):
        """一个探测异常被读成"18 个工具全没了",是这一层最容易犯的错。"""

        async def boom(*args, **kwargs):
            raise RuntimeError("probe exploded")

        monkeypatch.setattr(locate, "resolve", boom)
        report = asyncio.run(preflight.run(make_settings(), force=True))

        assert report.error and "probe exploded" in report.error
        assert report.rows == []
        assert "预检未完成" in preflight.summary_line(report)


class TestSmokeForToolsWithoutVersion:
    """没有版本号旗标的工具:文件存在 → 必须真跑一次。"""

    def test_present_file_that_crashes_is_not_healthy(self, monkeypatch):
        settings = make_settings()
        _install(
            monkeypatch,
            ready=("spiderfoot",),
            smoke={
                "spiderfoot": (
                    "",
                    "Traceback (most recent call last):\n"
                    "ModuleNotFoundError: No module named 'cherrypy'",
                )
            },
        )

        report = asyncio.run(preflight.run(settings, force=True, depth=False))
        row = {r.name: r for r in report.rows}["spiderfoot"]

        assert row.available is False
        assert "ModuleNotFoundError" in row.reason

    def test_real_help_output_counts_as_healthy(self, monkeypatch):
        settings = make_settings()
        _install(
            monkeypatch,
            ready=("spiderfoot", "assetfinder"),
            smoke={
                "spiderfoot": ("SpiderFoot 4.0 — usage: sf.py [-h]", ""),
                "assetfinder": ("Usage: assetfinder [options] domain", ""),
            },
        )

        report = asyncio.run(preflight.run(settings, force=True, depth=False))

        assert {r.name: r.available for r in report.rows}["spiderfoot"] is True
        assert {r.name: r.available for r in report.rows}["assetfinder"] is True

    def test_silent_run_is_not_healthy(self, monkeypatch):
        settings = make_settings()
        _install(monkeypatch, ready=("subjack",), smoke={"subjack": ("", "")})

        report = asyncio.run(preflight.run(settings, force=True, depth=False))
        row = {r.name: r for r in report.rows}["subjack"]

        assert row.available is False
        assert "没有任何输出" in row.reason

    def test_spiderfoot_without_interpreter_says_so(self, monkeypatch):
        """打包后 `sys.executable` 是 exe 本身 —— 这里必须报"没有解释器"。"""
        settings = make_settings()
        _install(monkeypatch, ready=("spiderfoot",))
        monkeypatch.setattr(runner, "python_bin", lambda settings=None: "")

        report = asyncio.run(preflight.run(settings, force=True, depth=False))
        row = {r.name: r for r in report.rows}["spiderfoot"]

        assert row.available is False
        assert "Python" in row.reason


class TestDepthChecks:
    """能执行 ≠ 能干活:nuclei 的模板库、nmap 的数据文件。"""

    def test_nuclei_without_templates_is_flagged(self, tmp_path, monkeypatch):
        monkeypatch.setattr(config, "BASE_DIR", tmp_path)
        row = preflight.PreflightRow(
            name="nuclei", available=True, path=str(tmp_path / "tools" / "bin" / "nuclei.exe")
        )

        note = preflight._depth_note(row)

        assert "模板库不存在" in note
        assert "update-templates" in note

    def test_nuclei_with_empty_templates_is_flagged(self, tmp_path, monkeypatch):
        monkeypatch.setattr(config, "BASE_DIR", tmp_path)
        (tmp_path / "tools" / "nuclei-templates" / "http").mkdir(parents=True)
        row = preflight.PreflightRow(
            name="nuclei", available=True, path=str(tmp_path / "tools" / "bin" / "nuclei.exe")
        )

        assert "空" in preflight._depth_note(row)

    def test_nuclei_with_populated_templates_is_quiet(self, tmp_path, monkeypatch):
        monkeypatch.setattr(config, "BASE_DIR", tmp_path)
        templates = tmp_path / "tools" / "nuclei-templates" / "http"
        templates.mkdir(parents=True)
        (templates / "takeover-http.yaml").write_text("id: x\n", encoding="utf-8")
        row = preflight.PreflightRow(
            name="nuclei", available=True, path=str(tmp_path / "tools" / "bin" / "nuclei.exe")
        )

        assert preflight._depth_note(row) == ""

    def test_nmap_without_data_files_is_flagged(self, tmp_path):
        tool_dir = tmp_path / "nmap"
        tool_dir.mkdir()
        (tool_dir / "nmap.exe").write_bytes(b"MZ")
        row = preflight.PreflightRow(name="nmap", available=True, path=str(tool_dir / "nmap.exe"))

        note = preflight._depth_note(row)

        assert "-sV" in note and "nmap-services" in note

    def test_nmap_with_data_files_is_quiet(self, tmp_path):
        tool_dir = tmp_path / "nmap"
        tool_dir.mkdir()
        for name in ("nmap.exe", "nmap-services", "nmap-service-probes"):
            (tool_dir / name).write_bytes(b"MZ")
        row = preflight.PreflightRow(name="nmap", available=True, path=str(tool_dir / "nmap.exe"))

        assert preflight._depth_note(row) == ""

    def test_missing_tool_has_no_depth_note(self):
        row = preflight.PreflightRow(name="nuclei", available=False, reason="not installed")
        assert preflight._depth_note(row) == ""


class TestStartupPath:
    """`run_for_startup` 是启动路径上唯一的入口,它绝不能抛。"""

    def test_disabled_by_config_does_not_probe(self, monkeypatch, capsys):
        called = []
        monkeypatch.setattr(preflight, "run", lambda *a, **k: called.append(1))

        report = preflight.run_for_startup(make_settings(PREFLIGHT_ENABLED=False))

        assert called == []
        assert report.rows == []
        assert "已关闭" in capsys.readouterr().out

    def test_exception_from_run_becomes_error_report(self, monkeypatch, capsys):
        async def boom(*args, **kwargs):
            raise RuntimeError("kaboom")

        monkeypatch.setattr(preflight, "run", boom)

        report = preflight.run_for_startup(make_settings())

        assert "kaboom" in report.error
        assert "预检未完成" in capsys.readouterr().out

    def test_render_failure_does_not_propagate(self, monkeypatch):
        async def fake_run(settings, **kwargs):
            return preflight.PreflightReport(rows=[])

        def boom_render(*args, **kwargs):
            raise RuntimeError("cannot print")

        monkeypatch.setattr(preflight, "run", fake_run)
        monkeypatch.setattr(preflight, "render", boom_render)

        # 不抛就是通过
        preflight.run_for_startup(make_settings())


class TestStrict:
    def test_all_ready_means_no_problem(self):
        report = preflight.PreflightReport(
            rows=[preflight.PreflightRow(name="subfinder", available=True)]
        )
        assert preflight.strict_failure(report) == ""

    def test_missing_tools_are_named(self):
        report = preflight.PreflightReport(
            rows=[
                preflight.PreflightRow(name="subfinder", available=True),
                preflight.PreflightRow(name="nmap", available=False),
            ]
        )
        problem = preflight.strict_failure(report)
        assert "1 个" in problem and "nmap" in problem

    def test_probe_error_is_not_reported_as_missing_tools(self):
        report = preflight.PreflightReport(error="RuntimeError: probe exploded")
        assert "预检未完成" in preflight.strict_failure(report)

    def test_disabled_layer_is_not_a_failure(self):
        report = preflight.PreflightReport(adapters_enabled=False, rows=[])
        assert preflight.strict_failure(report) == ""


class TestOutput:
    def test_display_width_handles_cjk(self):
        assert preflight.display_width("abc") == 3
        assert preflight.display_width("就绪") == 4
        assert preflight.display_width("a就绪") == 5

    def test_render_marks_status_and_shows_reason(self, monkeypatch, capsys):
        report = preflight.PreflightReport(
            bin_dir="/opt/bin",
            rows=[
                preflight.PreflightRow(
                    name="subfinder", capability="subdomain", available=True, version="2.17.0"
                ),
                preflight.PreflightRow(
                    name="nmap",
                    capability="port",
                    available=False,
                    reason="not installed (no `nmap` on PATH)",
                ),
            ],
        )

        preflight.render(report)

        out = capsys.readouterr().out
        assert "就绪" in out and "缺失" in out
        assert "subfinder" in out and "2.17.0" in out
        assert "not installed" in out
        assert "1/2" in out

    def test_render_says_when_layer_is_disabled(self, capsys):
        preflight.render(preflight.PreflightReport(adapters_enabled=False))

        assert "已关闭" in capsys.readouterr().out

    def test_render_distinguishes_error_from_missing(self, capsys):
        preflight.render(preflight.PreflightReport(error="RuntimeError: kaboom"))

        out = capsys.readouterr().out
        assert "kaboom" in out
        assert "不等于工具没装" in out

    def test_to_dict_is_json_ready(self):
        report = preflight.PreflightReport(
            rows=[
                preflight.PreflightRow(
                    name="subfinder",
                    capability="subdomain",
                    route="passive",
                    available=True,
                    version="2.17.0",
                    path="/opt/bin/subfinder",
                    duration_ms=120,
                )
            ]
        )

        payload = preflight.to_dict(report)

        assert payload["total"] == 1 and payload["ready"] == 1
        assert payload["tools"][0]["name"] == "subfinder"
        assert payload["tools"][0]["duration_ms"] == 120
        # 服务端要能直接序列化
        import json

        assert json.loads(json.dumps(payload))["all_ready"] is True
