"""离线联调工具链 —— 造一批"假的外部工具",用于在没有外网、没有装任何工具的情况下
端到端验证适配层。

为什么需要它
------------
单测把 `runner.execute` 打桩了,证明的是"解析 + 合并"对不对。
但真实的接线里还有一段没被覆盖:**真的起一个子进程、真的读它的 stdout / 真的等它
退出**。这一段恰恰是适配层最容易在别人机器上翻车的地方(编码、换行、路径、退出码)。

这个脚本在本机装上 19 个只有几十字节的"工具"(`subfinder` / `dnsx` / `httpx` …),
它们各自输出 `tests/fixtures/adapters/` 里那份固定文本,行为与真工具的参数形态一致
(有的写文件、有的打 stdout)。于是:

    python scripts/fake_tools.py --install ./tools
    ADAPTER_BIN_DIR=./tools reconifyx scan example.com

就能走完整条真实管线 —— 一个网络包都不发。

它 **不是** 生产代码路径的一部分:只在开发/验证时用,`scripts/` 不参与打包。
在 Windows 上装的是 `.cmd` 垫片(实测 CreateProcess 能直接执行 .cmd),POSIX 上是
`#!/bin/sh` 脚本。两者都只是 `python fake_tools.py <tool> "$@"` 的一行转发。
"""

import os
import stat
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _fixtures_root() -> Path:
    """fixture 目录。

    安装后这个脚本会被复制到工具目录里,`parents[1]` 就不再是仓库了 ——
    所以安装器会在同目录写一个 `_fixtures_path.txt`(UTF-8),或者用环境变量
    `FAKE_TOOLS_FIXTURES` 覆盖。

    为什么不用环境变量写进 .cmd 垫片:仓库路径可能含中文(本机就是 `D:\\网络扫描`),
    而 Windows 的 `cmd.exe` 按 OEM 代码页(cp936)解析批处理文件,把 UTF-8 路径写进去
    会直接变成乱码。垫片只保留纯 ASCII,路径单独走文件,这样两边都不受限。
    """
    override = os.environ.get("FAKE_TOOLS_FIXTURES", "").strip()
    if override:
        return Path(override)
    pointer = Path(__file__).resolve().parent / "_fixtures_path.txt"
    if pointer.is_file():
        try:
            value = pointer.read_text(encoding="utf-8").strip()
            if value:
                return Path(value)
        except OSError:
            pass
    return REPO / "tests" / "fixtures" / "adapters"


FIXTURES = _fixtures_root()

#: 每个工具:版本串 + fixture 文件 + 结果落盘方式
#:   stdout  = 直接打到标准输出(默认)
#:   flag    = 把内容写进某个 flag 指向的文件(如 whatweb 的 --log-json=)
#:   prefix  = 把内容写进 "<prefix>.json"(theHarvester 的 -f)
TOOLS = {
    "subfinder": {"version": "subfinder v2.6.6", "fixture": "subfinder/basic.jsonl"},
    "amass": {"version": "OWASP Amass v5.0.0", "fixture": "amass/v5_scope.txt"},
    "assetfinder": {"version": None, "fixture": "assetfinder/basic.txt"},
    "findomain": {"version": "findomain 9.0.4", "fixture": "findomain/basic.txt"},
    "gau": {"version": "gau v2.2.3", "fixture": "gau/basic.txt"},
    "theHarvester": {
        "version": "theHarvester 4.11.1",
        "fixture": "theharvester/harvest.json",
        "mode": "prefix",
        "flag": "-f",
    },
    "sf.py": {"version": None, "fixture": "spiderfoot/events.json", "name": "spiderfoot"},
    "dnsx": {"version": "dnsx v1.2.1", "fixture": "dnsx/basic.jsonl"},
    "tlsx": {"version": "tlsx v1.1.7", "fixture": "tlsx/basic.jsonl"},
    "httpx": {"version": "httpx v1.6.0", "fixture": "httpx/basic.jsonl"},
    "naabu": {"version": "naabu v2.3.1", "fixture": "naabu/basic.jsonl"},
    "nmap": {
        "version": "Nmap version 7.94 ( https://nmap.org )",
        "fixture": "nmap/basic.xml",
        "mode": "flag",
        "flag": "-oX",
    },
    "whatweb": {
        "version": "Version 0.5.5",
        "fixture": "whatweb/basic.json",
        "mode": "flag-prefix",
        "flag": "--log-json=",
    },
    "wafw00f": {
        "version": "0.2.2",
        "fixture": "wafw00f/basic.json",
        "mode": "flag",
        "flag": "-o",
    },
    "katana": {"version": "katana v1.1.0", "fixture": "katana/basic.jsonl"},
    "subjack": {
        "version": "subjack 1.0.1",
        "fixture": "subjack/basic.json",
        "mode": "flag",
        "flag": "-o",
    },
    "nuclei": {"version": "nuclei v3.1.0", "fixture": "nuclei/basic.jsonl"},
    "gowitness": {
        "version": "gowitness 3.0.5",
        "fixture": "gowitness/basic.jsonl",
        "mode": "cwd",
        "filename": "gowitness.jsonl",
    },
}

_VERSION_FLAGS = ("-version", "--version", "-v", "-V", "-h", "--help")


def _emit(tool: str, argv: list) -> int:
    spec = TOOLS[tool]
    fixture = FIXTURES / spec["fixture"]
    try:
        content = fixture.read_text(encoding="utf-8")
    except OSError:
        content = ""

    # ---- 版本探测:只带一个版本旗标、没有其它参数 ----
    if len(argv) == 1 and argv[0] in _VERSION_FLAGS:
        if spec.get("version"):
            print(spec["version"])
            return 0
        print(f"usage: {tool} [-h] [--subs-only]", file=sys.stderr)
        return 2

    mode = spec.get("mode", "stdout")
    if mode == "stdout":
        sys.stdout.write(content)
        return 0

    if mode == "flag":
        flag = spec["flag"]
        target = None
        for index, arg in enumerate(argv):
            if arg == flag and index + 1 < len(argv):
                target = argv[index + 1]
                break
            if arg.startswith(flag) and arg != flag:
                target = arg[len(flag) :]
                break
        if target:
            Path(target).write_text(content, encoding="utf-8")
        return 0

    if mode == "flag-prefix":
        prefix = spec["flag"]
        target = None
        for arg in argv:
            if arg.startswith(prefix):
                target = arg[len(prefix) :]
                break
        if target:
            Path(target).write_text(content, encoding="utf-8")
        return 0

    if mode == "prefix":
        flag = spec["flag"]
        base = None
        for index, arg in enumerate(argv):
            if arg == flag and index + 1 < len(argv):
                base = argv[index + 1]
                break
        if base:
            Path(base + ".json").write_text(content, encoding="utf-8")
        return 0

    if mode == "cwd":
        Path(spec["filename"]).write_text(content, encoding="utf-8")
        return 0

    return 0


def _install(dest: Path) -> int:
    dest.mkdir(parents=True, exist_ok=True)
    dispatcher = dest / "_fake_tool.py"
    dispatcher.write_text(Path(__file__).read_text(encoding="utf-8"), encoding="utf-8")

    fixtures = _fixtures_root()
    (dest / "_fixtures_path.txt").write_text(str(fixtures), encoding="utf-8")
    print(f"fixtures: {fixtures}")

    # 垫片必须是纯 ASCII(见 _fixtures_root 的注释)。Python 解释器路径也顺带检查。
    python = sys.executable or "python"
    if not python.isascii():
        python = "python"

    count = 0
    for tool in TOOLS:
        if tool.endswith(".py"):
            # 入口本身就是 Python 脚本(SpiderFoot 的 sf.py)。适配器会用
            # `[sys.executable, sf.py, ...]` 去跑它,所以它必须是**真的 .py 文件**,
            # 不能是 .cmd 垫片(否则 Python 会试图把批处理当脚本解析)。
            script = dest / tool
            script.write_text(
                "import os\n"
                "import subprocess\n"
                "import sys\n"
                "HERE = os.path.dirname(os.path.abspath(__file__))\n"
                f"sys.exit(subprocess.call([sys.executable, os.path.join(HERE, '_fake_tool.py'), {tool!r}] + sys.argv[1:]))\n",
                encoding="utf-8",
            )
            count += 1
            continue
        if os.name == "nt":
            shim = dest / f"{tool}.cmd"
            shim.write_text(
                "@echo off\r\n" f'"{python}" "%~dp0_fake_tool.py" {tool} %*\r\n',
                encoding="ascii",
                errors="replace",
            )
        else:
            shim = dest / tool
            shim.write_text(
                "#!/bin/sh\n"
                f'exec "{python}" "$(dirname "$0")/_fake_tool.py" {tool} "$@"\n',
                encoding="utf-8",
            )
            shim.chmod(shim.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
        count += 1

    print(f"installed {count} fake tools into {dest}")
    print()
    print("try:")
    print(f'  ADAPTER_BIN_DIR="{dest}" python -m reconifyx.cli tools')
    print(f'  ADAPTER_BIN_DIR="{dest}" python -m reconifyx.cli scan example.com --no-color')
    return 0


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print(__doc__)
        return 2
    if args[0] == "--install":
        if len(args) < 2:
            print("usage: fake_tools.py --install <DIR>", file=sys.stderr)
            return 2
        return _install(Path(args[1]).resolve())
    tool = args[0]
    if tool not in TOOLS:
        print(f"unknown fake tool: {tool}", file=sys.stderr)
        return 2
    return _emit(tool, args[1:])


if __name__ == "__main__":
    sys.exit(main())
