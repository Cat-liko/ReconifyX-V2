"""工具定位(1.1.5):零配置找到便携包里的工具,且不把"文件在"当成"能跑"。

两条规则各有一个反例,都是这个项目真实踩过的形状:

1. **目录约定优先于配置**。工具就装在 exe 旁边的 `tools` 目录里,用户不该为了
   让它被认出来再抄一遍绝对路径 —— 那种写法一挪目录就全坏,而症状是"工具明明在
   旁边,程序说没装"。

2. **同名文件不等于可执行文件**。WhatWeb 仓库里有一个**没有后缀**的 `whatweb`
   文件(必须由 ruby 执行)。把它当成工具入口,下一次调用就会以
   `WinError 193` 结束,而这通常发生在扫描中途,读起来像"工具偶发失败"。
"""

import asyncio
import sys
from pathlib import Path

import pytest
from adapter_helpers import make_settings

import app.core.config as config
from app.services.adapters import locate, runner


@pytest.fixture
def base(tmp_path, monkeypatch):
    """把基准目录换成临时目录 —— 否则测试会读到本机真实的 `tools\\`。"""
    monkeypatch.setattr(config, "BASE_DIR", tmp_path)
    monkeypatch.delenv("ADAPTER_BIN_DIR", raising=False)
    return tmp_path


def _touch(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"MZ")
    return path


class TestLayoutDiscovery:
    def test_finds_tool_that_keeps_its_own_directory(self, base):
        """nmap 必须整个目录一起用(exe 旁边还有 service-probes 等数据文件)。"""
        exe = _touch(base / "tools" / "nmap" / "nmap.exe")

        assert locate._layout_binary("nmap", "nmap") == str(exe)

    def test_finds_python_entry_point(self, base):
        """SpiderFoot 的入口是 sf.py,没有可执行后缀但确实能跑。"""
        script = base / "tools" / "spiderfoot" / "sf.py"
        script.parent.mkdir(parents=True)
        script.write_text("print('hi')\n", encoding="utf-8")

        assert locate._layout_binary("spiderfoot", "sf.py") == str(script)

    def test_finds_batch_shim(self, base):
        """Python/Ruby 工具的入口靠 .bat 转发(ruby.exe + whatweb 脚本)。"""
        shim = base / "tools" / "whatweb" / "whatweb.bat"
        shim.parent.mkdir(parents=True)
        shim.write_text("@echo off\n", encoding="utf-8")

        assert locate._layout_binary("whatweb", "whatweb") == str(shim)

    def test_ignores_a_bare_script_without_usable_suffix(self, base):
        """WhatWeb 仓库里那个无后缀 `whatweb` 不能直接 exec —— 绝不能当选。"""
        script = base / "tools" / "whatweb" / "whatweb"
        script.parent.mkdir(parents=True)
        script.write_text("#!/usr/bin/env ruby\n", encoding="utf-8")

        assert locate._layout_binary("whatweb", "whatweb") is None

    def test_exe_wins_over_the_bare_script_next_to_it(self, base):
        folder = base / "tools" / "whatweb"
        folder.mkdir(parents=True)
        (folder / "whatweb").write_text("#!/usr/bin/env ruby\n", encoding="utf-8")
        exe = _touch(folder / "whatweb.exe")

        assert locate._layout_binary("whatweb", "whatweb") == str(exe)

    def test_finds_binary_inside_a_nested_bin_folder(self, base):
        """有的工具发布包多套一层 bin\\。"""
        exe = _touch(base / "tools" / "gau" / "bin" / "gau.exe")

        assert locate._layout_binary("gau", "gau") == str(exe)

    def test_returns_none_when_layout_is_absent(self, base):
        assert locate._layout_binary("subfinder", "subfinder") is None


class TestEffectiveBinDir:
    def test_defaults_to_the_portable_layout(self, base):
        (base / "tools" / "bin").mkdir(parents=True)

        assert locate.effective_bin_dir(make_settings()) == str(base / "tools" / "bin")

    def test_returns_empty_when_there_is_no_tools_folder(self, base):
        """不存在的目录不要写进 PATH 诊断里,否则排查时会多出一条不存在的配置。"""
        assert locate.effective_bin_dir(make_settings()) == ""

    def test_explicit_configuration_wins(self, base):
        (base / "tools" / "bin").mkdir(parents=True)

        settings = make_settings(ADAPTER_BIN_DIR=r"C:\custom\bin")

        assert locate.effective_bin_dir(settings) == r"C:\custom\bin"


class TestChildProcessPath:
    def test_default_bin_dir_is_prepended_to_child_path(self, base):
        (base / "tools" / "bin").mkdir(parents=True)

        env = runner._build_env(settings=make_settings(ADAPTER_BIN_DIR=""))

        assert str(base / "tools" / "bin") in env["PATH"]

    def test_absent_default_bin_dir_is_not_mentioned(self, base):
        env = runner._build_env(settings=make_settings(ADAPTER_BIN_DIR=""))

        assert str(base / "tools" / "bin") not in env.get("PATH", "")


class TestShellEchoNoise:
    """`.bat` 转发壳的回显行会把当前目录里的数字送进版本号(1.1.5 实测)。

    现场是这样的:`cmd` 执行 `.bat` 时把命令行连同**当前目录**一起回显,于是

        D:\\网络扫描\\ReconifyX-V2-1.0.0>"C:\\ruby.exe" "...\\whatweb" --version

    这一行里的 `1.0.0`(目录名的一部分)被版本正则先匹配到,wafw00f / whatweb /
    theHarvester 三个工具因此全都显示"版本 1.0.0"。方向才要命:**如果转发壳自己
    失败了,回显行里的数字仍然能让一个跑不起来的工具显示"就绪"**。
    """

    ECHO = (
        '\r\nD:\\网络扫描\\ReconifyX-V2-1.0.0>"C:\\ruby.exe" "whatweb" --version \r\n'
        "WhatWeb version 0.6.4 ( https://morningstarsecurity.com/research/whatweb/ )\r\n"
    )

    def test_cmd_echo_line_is_stripped(self):
        cleaned = locate._strip_shell_echo(self.ECHO)

        assert "1.0.0" not in cleaned
        assert "0.6.4" in cleaned

    def test_normal_output_is_untouched(self):
        assert locate._strip_shell_echo("subfinder v2.17.0\n") == "subfinder v2.17.0\n"

    def test_usage_path_version_is_not_mistaken_for_tool_version(self, monkeypatch):
        """解压目录带 9.9.9 时，`Usage of D:\\...\\9.9.9\\gau.exe` 不能冒充版本。"""
        tool = r"C:\ReconifyX-9.9.9\tools\bin\gau.exe"
        probe = (
            "unknown shorthand flag: 'v' in -version\n"
            f"Usage of {tool}:\n      --blacklist strings\n"
            "gau version: 2.2.4\n"
        )

        async def fake_execute(argv, **kwargs):
            return runner.CommandResult(
                argv=[str(a) for a in argv], returncode=2, stdout=probe, stderr=""
            )

        monkeypatch.setattr(runner, "execute", fake_execute)
        monkeypatch.setattr(runner, "which", lambda name, extra_dir="": tool)
        locate.clear_cache()

        info = asyncio.run(
            locate.resolve(
                "gau",
                settings=make_settings(),
                binary="gau",
                version_argv=(("--version",),),
            )
        )

        assert info.ok is True
        assert info.version == "2.2.4"  # 不是目录名里的 9.9.9

    def test_error_traceback_path_cannot_make_a_broken_tool_ready(self, monkeypatch):
        """Ruby 的 LoadError 把带版本号的安装目录打进错误信息的路径里。"""
        tool = r"C:\ReconifyX-2.2.0-windows-x64-full\tools\bin\whatweb.cmd"
        probe = (
            "<internal:C:/ReconifyX-2.2.0-windows-x64-full/tools/ruby/lib/ruby/"
            "3.3.0/rubygems/core_ext/kernel_require.rb>:136:in `require': "
            "cannot load such file -- lib/whatweb (LoadError)\n"
        )

        async def fake_execute(argv, **kwargs):
            return runner.CommandResult(
                argv=[str(a) for a in argv], returncode=1, stdout=probe, stderr=""
            )

        monkeypatch.setattr(runner, "execute", fake_execute)
        monkeypatch.setattr(runner, "which", lambda name, extra_dir="": tool)
        locate.clear_cache()

        info = asyncio.run(
            locate.resolve(
                "whatweb",
                settings=make_settings(),
                binary="whatweb",
                version_argv=(("--version",),),
            )
        )

        assert info.ok is False
        assert info.version is None

    def test_resolve_reads_the_real_version_not_the_directory_name(self, monkeypatch):
        async def fake_execute(argv, **kwargs):
            return runner.CommandResult(
                argv=[str(a) for a in argv], returncode=0, stdout=self.ECHO, stderr=""
            )

        monkeypatch.setattr(runner, "execute", fake_execute)
        monkeypatch.setattr(runner, "which", lambda name, extra_dir="": r"C:\tools\whatweb.bat")
        locate.clear_cache()

        info = asyncio.run(
            locate.resolve(
                "whatweb",
                settings=make_settings(),
                binary="whatweb",
                version_argv=(("--version",),),
            )
        )

        assert info.ok is True
        assert info.version == "0.6.4"

    """打包后 `sys.executable` 是 exe 本身 —— 拿它跑 sf.py 必然失败。"""

class TestPythonInterpreter:
    """打包后 `sys.executable` 是 exe 本身 —— 拿它跑 sf.py 必然失败。"""

    def test_frozen_prefers_the_portable_venv(self, base, monkeypatch):
        python = _touch(base / "tools" / "py310" / "Scripts" / "python.exe")
        monkeypatch.setattr(sys, "frozen", True, raising=False)

        assert runner.python_bin(make_settings()) == str(python)

    def test_frozen_finds_a_full_portable_python_root(self, base, monkeypatch):
        """全量便携包内嵌完整 Python：解释器在根目录，不在 venv 的 Scripts 里。"""
        python = _touch(base / "tools" / "py310" / "python.exe")
        monkeypatch.setattr(sys, "frozen", True, raising=False)

        assert runner.python_bin(make_settings()) == str(python)

    def test_frozen_never_returns_the_exe_itself(self, base, monkeypatch):
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        monkeypatch.setattr(runner.shutil, "which", lambda name: None)

        assert runner.python_bin(make_settings()) == ""

    def test_source_run_uses_the_running_interpreter(self, base, monkeypatch):
        monkeypatch.setattr(sys, "frozen", False, raising=False)

        assert runner.python_bin(make_settings()) == sys.executable

    def test_explicit_configuration_wins(self, base, monkeypatch):
        _touch(base / "tools" / "py310" / "Scripts" / "python.exe")
        monkeypatch.setattr(sys, "frozen", True, raising=False)

        settings = make_settings(PYTHON_BIN=r"C:\python\python.exe")

        assert runner.python_bin(settings) == r"C:\python\python.exe"

    def test_python_ok_follows_the_same_resolution(self, base, monkeypatch):
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        monkeypatch.setattr(runner.shutil, "which", lambda name: None)
        assert runner.python_ok(make_settings()) is False

        _touch(base / "tools" / "py310" / "Scripts" / "python.exe")
        assert runner.python_ok(make_settings()) is True
