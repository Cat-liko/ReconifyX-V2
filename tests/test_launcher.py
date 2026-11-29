"""启动器:端口绑定不能有 check-then-bind 竞态,参数转发要正确。"""

import socket

import launcher


def test_pick_socket_returns_a_listening_port():
    sock = launcher.pick_socket()
    try:
        port = sock.getsockname()[1]
        assert port > 0
        # 真的在 listen:连得上
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.settimeout(1.0)
            assert probe.connect_ex(("127.0.0.1", port)) == 0
        finally:
            probe.close()
    finally:
        sock.close()


def test_occupied_port_is_skipped():
    """首选端口被占时不能用同一个端口,必须换下一个 —— 这是旧实现崩掉的场景。"""
    first = launcher.pick_socket(ports=(0,))
    taken = first.getsockname()[1]
    try:
        second = launcher.pick_socket(ports=(taken, 0))
        try:
            assert second.getsockname()[1] != taken
        finally:
            second.close()
    finally:
        first.close()


def test_pick_socket_accepts_explicit_port():
    sock = launcher.pick_socket(ports=(0,))
    port = sock.getsockname()[1]
    sock.close()

    again = launcher.pick_socket(ports=(port,))
    try:
        assert again.getsockname()[1] == port
    finally:
        again.close()


def test_help_flag_is_forwarded_as_top_level(capsys):
    """`ReconifyX.exe --help` 必须打印顶层帮助,而不是 serve 的帮助。"""
    code = launcher.main(["--help"])
    assert code == 0
    out = capsys.readouterr().out
    assert "serve" in out and "scan" in out


def test_version_flag_is_forwarded_as_top_level(capsys):
    code = launcher.main(["--version"])
    assert code == 0
    assert "reconifyx" in capsys.readouterr().out.lower()


def test_bare_option_is_forwarded_as_serve(monkeypatch):
    """`ReconifyX.exe --port 9000` 等价于 `serve --port 9000`(不真的起服务)。"""
    captured = {}

    def fake_main(argv=None):
        captured["argv"] = list(argv or [])
        return 0

    monkeypatch.setattr("reconifyx.cli.main", fake_main)

    assert launcher.main(["--port", "9000"]) == 0
    assert captured["argv"] == ["serve", "--port", "9000"]


def test_subcommand_is_forwarded_verbatim(monkeypatch):
    captured = {}

    def fake_main(argv=None):
        captured["argv"] = list(argv or [])
        return 0

    monkeypatch.setattr("reconifyx.cli.main", fake_main)

    assert launcher.main(["scan", "example.com", "-p", "ultra"]) == 0
    assert captured["argv"] == ["scan", "example.com", "-p", "ultra"]


def test_every_cli_subcommand_is_recognized(monkeypatch):
    """**每一个** argparse 子命令都必须被 launcher 认出来。

    1.1.3 的真事故:launcher 里原先有一份硬编码的子命令清单,加 `diff` 时没同步,
    于是 `ReconifyX.exe diff example.com` 被当成"双击"(无子命令)→ 起服务 +
    打开浏览器,命令行永远不返回。单元测试全绿 —— 因为它们测的是
    `reconifyx.cli.main`,不经过 launcher。

    所以这里不写死清单:直接遍历解析器里真实的子命令,逐个断言"被原样透传"。
    """
    import argparse

    from reconifyx.cli import build_parser

    parser = build_parser()
    names = []
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            names = sorted(action.choices)
            break
    assert "diff" in names, "解析器里没有 diff?那 1.1.3 的监控子命令根本没注册"

    captured = {}

    def fake_main(argv=None):
        captured["argv"] = list(argv or [])
        return 0

    monkeypatch.setattr("reconifyx.cli.main", fake_main)

    for name in names:
        captured.clear()
        assert launcher.is_subcommand(name) is True, name
        assert launcher.main([name, "--help"]) == 0
        assert captured["argv"] == [name, "--help"], name


def test_unknown_word_is_a_usage_error_not_desktop_mode(monkeypatch, capsys):
    """拼错的子命令必须是明确的用法错误,不能静默起一个服务。

    1.1.3 之前 `ReconifyX.exe diff example.com`(diff 还没被登记进 launcher)
    会走桌面模式:起服务 + 打开浏览器 + 命令行永远不返回。用户以为在对比变化,
    其实在等一个服务器。宁可报错。
    """
    called = {"serve": 0}

    def fake_serve(*_args, **_kwargs):
        called["serve"] += 1
        return 0

    monkeypatch.setattr(launcher, "serve", fake_serve)

    assert launcher.main(["scna", "example.com"]) == 2
    assert called["serve"] == 0
    err = capsys.readouterr().err
    assert "unknown command" in err
    assert "diff" in err  # 错误信息要能告诉用户有哪些子命令


def test_desktop_mode_honours_the_configured_port(monkeypatch):
    """双击 exe 也必须用 `.env` 里的 PORT(1.1.4)。

    以前桌面模式把端口写死成 8000-8003,而 `reconifyx serve` 子命令认配置 ——
    同一个程序两条启动路径给出两个不同的地址。运维为防火墙/反代把端口配成 9000,
    双击 exe 却起在 8000,而横幅上那一行是他唯一的线索。
    """
    monkeypatch.setenv("PORT", "9000")
    from app.core import config as config_module

    config_module.get_settings.cache_clear()

    captured = {}

    class _FakeSock:
        def getsockname(self):
            return ("127.0.0.1", captured["ports"][0])

    def fake_pick_socket(host, ports):
        captured["host"] = host
        captured["ports"] = list(ports)
        return _FakeSock()

    monkeypatch.setattr(launcher, "pick_socket", fake_pick_socket)

    class _Stop(Exception):
        pass

    def fake_server_run(**_kwargs):
        raise _Stop  # 不要真的起服务:拿到参数就退出

    import sys
    import types

    fake_uvicorn = types.ModuleType("uvicorn")
    fake_uvicorn.Config = lambda *a, **k: types.SimpleNamespace()
    fake_uvicorn.Server = lambda cfg: types.SimpleNamespace(run=fake_server_run)
    monkeypatch.setitem(sys.modules, "uvicorn", fake_uvicorn)

    try:
        launcher.serve(open_browser=False)
    except _Stop:
        pass
    finally:
        config_module.get_settings.cache_clear()

    # 配置里的端口排在最前,旧的首选端口作为退让保留在后面
    assert captured["ports"][0] == 9000
    assert 8000 in captured["ports"]
    assert captured["host"] == "127.0.0.1"


def test_port_order_dedupes_and_keeps_order():
    assert launcher._port_order(8000, (8000, 8001)) == [8000, 8001]
    assert launcher._port_order(9000, (8000, 9000, 8001)) == [9000, 8000, 8001]
