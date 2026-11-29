"""统一入口 —— 打包后的 ``ReconifyX.exe`` 与源码运行都走这里。

行为
----
  - 不带参数(双击 exe)        → 起本地服务 + 自动打开浏览器
  - 带子命令(scan/dns/serve/version) → 交给命令行实现
  - 带选项(如 ``--port 9000``)→ 等价于 ``serve --port 9000``

为什么把端口选择改成"直接 bind"
--------------------------------
旧实现是"先用 ``connect_ex`` 探一下端口空不空,空了再让 uvicorn 去 bind"。
这是经典的 check-then-bind 竞态:两次系统调用之间,另一个进程完全可能把端口占掉,
于是 uvicorn 抛 ``OSError: address already in use``,用户看到的是闪退。

现在改成**先自己 bind 成功,再把 socket 交给 uvicorn**(``Server.run(sockets=[sock])``)。
拿到手的就是同一个 socket,中间没有任何窗口可以被抢。四个首选端口全被占用时,
退化为让操作系统分配一个空闲端口(port 0)—— 总比直接失败好。
"""

import socket
import sys
import threading
import time
import webbrowser
from typing import List, Optional, Sequence

# 端口占用的实现放在 app/core/net.py:CLI 的 `serve` 与桌面模式共用同一套
# "先 bind 成功、再把同一个 socket 交给 uvicorn" 的逻辑,避免两边行为不一致
# (一边没有 check-then-bind 竞态、另一边有,是这次修 bug 时发现的)。
from app.core.net import PREFERRED_PORTS, address_family, pick_socket

#: 桌面模式的兜底监听地址。真正的地址取自 ``settings.HOST`` —— 这个常量只在
#: 拿设置失败时用得上(见 serve 里的注释)。
HOST = "127.0.0.1"

#: 顶层选项:必须原样透传,不能补 ``serve`` 前缀(argparse 的子命令解析器不认识它们)
TOP_LEVEL_FLAGS = frozenset({"-h", "--help", "--version"})


def is_subcommand(name: str) -> bool:
    """这个名字是不是一个真正的 CLI 子命令?

    这里以前是一份硬编码的 frozenset,注释写着"新增子命令时必须同步这里"。
    1.1.3 加 `diff` 时果然忘了同步 —— 于是 `ReconifyX.exe diff example.com`
    被当成"不带子命令" → **起了一个本地服务并打开浏览器**,命令行永远不返回。
    单元测试全绿(它们测的是 `reconifyx.cli.main`,不经过 launcher),是打包冒烟
    里的 `diff --help` 那一条把它逮住的。

    所以改成问 argparse 本身:**单一事实来源是 `build_parser()`,不是第二份清单**。
    靠人记住"要同步"的约定,迟早会再破一次。
    """
    return name in cli_subcommands()


def cli_subcommands() -> frozenset:
    """解析器里真实存在的子命令集合(每次现算,故意不做缓存)。

    现算的代价是构造一个 argparse 对象(微秒级),收益是**永远不会与解析器不一致**。
    缓存它就等于又引入一份可能过期的清单。
    """
    import argparse

    from reconifyx.cli import build_parser

    for action in build_parser()._actions:
        if isinstance(action, argparse._SubParsersAction):
            return frozenset(action.choices)
    return frozenset()


def _open_browser_when_ready(host: str, port: int, timeout: float = 20.0) -> None:
    """等端口真的能连上再开浏览器,而不是睡固定时长赌它已经起来了。"""
    family = address_family(host)
    deadline = time.time() + timeout
    while time.time() < deadline:
        probe = socket.socket(family, socket.SOCK_STREAM)
        try:
            probe.settimeout(0.5)
            if probe.connect_ex((host, port)) == 0:
                webbrowser.open(f"http://{host}:{port}/", new=1)
                return
        finally:
            probe.close()
        time.sleep(0.15)


def _port_order(configured: int, fallback: Sequence[int]) -> List[int]:
    """配置里的端口排最前,再依次退让到 8000-8003。去重但保持顺序。"""
    ordered: List[int] = []
    for value in (configured, *fallback):
        if value and value not in ordered:
            ordered.append(value)
    return ordered


def run_preflight(settings) -> None:
    """进主系统之前,先把外部工具体检一遍并打印出来。

    具体实现放在 `app/services/adapters/preflight.py`,为的是让 `reconifyx serve`
    与桌面模式走同一段代码 —— 两条启动路径给出两种行为,是这个项目里反复出现的
    那类坑(见 `is_subcommand` 的注释)。
    """
    from app.services.adapters import preflight as adapter_preflight

    adapter_preflight.run_for_startup(settings)


def serve(open_browser: bool = True, ports: Sequence[int] = PREFERRED_PORTS) -> int:
    """起服务(阻塞直到 Ctrl+C)。返回进程退出码。

    监听地址与端口都取自配置(1.1.4):以前桌面模式把 ``HOST`` 和四个首选端口
    写死在代码里,于是 ``.env`` 里配了 ``PORT=9000`` 的部署,双击 exe 仍然起在
    8000 —— 而 ``reconifyx serve`` 子命令是认这个配置的。同一个程序两条启动路径
    给出两个不同的地址,是最难排的一类问题(防火墙放行的是 9000,你却在查 8000)。
    """
    import uvicorn

    from app.core.config import get_settings
    from app.main import app

    settings = get_settings()

    # 先体检,再进主系统(1.1.5)。顺序是刻意的:引擎还在预热的时候,用户看到的是
    # "我的工具都装好了没",而不是先跳出一个地址、两秒后再补一段告警。
    run_preflight(settings)

    host = (settings.HOST or HOST).strip() or HOST
    sock = pick_socket(host, _port_order(settings.PORT, ports))
    port = sock.getsockname()[1]

    print()
    print(f"  {settings.PROJECT_NAME} v{settings.VERSION}")
    print(f"  本地地址: http://{host}:{port}/")
    print(f"  数据目录: {settings.RESULT_DIR}/")
    print("  停止服务: Ctrl+C")
    print()

    if open_browser:
        threading.Thread(
            target=_open_browser_when_ready, args=(host, port), daemon=True
        ).start()

    config = uvicorn.Config(
        app, host=host, port=port, log_level=settings.LOG_LEVEL, access_log=False
    )
    server = uvicorn.Server(config)
    server.run(sockets=[sock])
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    """入口。返回退出码。"""
    # 桌面模式的启动横幅是中文的;先修好编码,否则英文 Windows 上
    # 重定向/管道会直接抛 UnicodeEncodeError。见 app/core/console.py
    from app.core.console import ensure_safe_streams

    ensure_safe_streams()

    args = list(sys.argv[1:] if argv is None else argv)

    # --- 子命令 / 选项:交给 CLI ---
    # 真子命令原样透传,裸选项(如 --port 9000)补 serve 前缀,
    # 空参数才落到下面的桌面模式(双击场景)。
    if args:
        from reconifyx.cli import main as cli_main

        if args[0].startswith("-"):
            # --help / --version 是顶层选项,不能补 serve;其余裸选项是 serve 的参数
            forwarded = args if args[0] in TOP_LEVEL_FLAGS else ["serve"] + args
        elif is_subcommand(args[0]):
            forwarded = args
        else:
            # 既不认识的单词、也不是选项:以前这里会**静默起一个服务**。一个拼错的
            # 子命令变成"双击模式"是最糟的失败方式 —— 用户以为命令在跑,其实在等一个
            # 永远不会返回的服务器。宁可明确报错。
            print(
                f"unknown command: {args[0]}\n"
                f"可用子命令:{', '.join(cli_subcommands()) or '(见 --help)'}\n"
                "不带任何参数运行会启动桌面模式(本地服务 + 打开浏览器)。",
                file=sys.stderr,
            )
            return 2

        try:
            return cli_main(forwarded)
        except SystemExit as exc:  # argparse 的 --help / --version 走这条路
            return int(exc.code or 0)

    # --- 无参数:桌面模式 ---
    try:
        return serve()
    except KeyboardInterrupt:
        return 0
    except Exception as exc:  # noqa: BLE001 - 双击 exe 时错误必须留在窗口里
        print(f"startup failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        try:
            input("按回车键退出…")
        except (EOFError, KeyboardInterrupt):
            pass
        return 1


if __name__ == "__main__":
    sys.exit(main())
