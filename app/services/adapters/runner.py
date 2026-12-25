"""外部子进程执行器 —— 超时、输出上限、进程树回收、环境净化。

为什么不用 `subprocess.run(..., timeout=)` / `check_output`
----------------------------------------------------------
三条都踩过:

  1. **`timeout=` 只等进程退出,不管 pipe**。一个不停输出的子进程可以靠 pipe 反压把
     父进程的读取端永久挂住;`timeout` 触发时 `subprocess` 还会先 kill 再 `communicate()`,
     在 Windows 上偶发死锁(读到 stream 已关闭)。
  2. **`check_output` 先收全部再返回**。一个吐 2 GB 的坏二进制会先把内存吃光 ——
     本项目的目标机是"用户自己的笔记本",OOM 就是事故。
  3. **`shell=True`**。目标域名是攻击者可控值,拼进 shell 字符串等于开放命令注入。

本模块用 `asyncio.create_subprocess_exec` + **边读边计数**,读满上限立即 kill,
超时也 kill 整棵进程树。两条 stream 并发读取,避免经典的单 pipe 死锁。

stdout 与 stderr 的超限处理**必须不一样**
--------------------------------------------
两个上限的用途完全不同,把它们塞进同一段"读满就杀"的逻辑会造成两类事故:

  - **stdout 超限 = 工具失控**。32 MiB 的 stdout 说明这个二进制不干正事(或者被
    目标喂了畸形响应),继续读下去只会吃光内存。这里继续 kill,行为刻意保留。
  - **stderr 超限 = 只是话多**。64 KiB 的用途仅仅是"留够解释失败的部分" ——
    Ruby/Python 运行时告警、amass 每个数据源报一行错、whatweb 的弃用提示,
    都能轻松超过它。为此杀掉进程等于"话多的工具永远跑不完",而且后半段结果全丢。

所以 stderr 超限只**继续读取并丢弃**,绝不杀进程。丢弃时必须继续读:管道写满会让
子进程阻塞在 write 上,最后仍然变成超时 —— 那比一开始就杀更糟(同样是 0 结果,
却要多等一个完整超时)。

环境变量白名单
--------------
外部工具是第三方代码。全量继承环境意味着本进程里任何 `AWS_SECRET_ACCESS_KEY` /
`GITHUB_TOKEN` / `DATABASE_URL` 都会漏给它。默认最小权限:只给能跑起来所必需的,
再加代理(否则企业网里工具全连不上)。
"""

import asyncio
import os
import shutil
import signal
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

#: 单次 read 的块大小。64 KiB 是 pipe buffer 的常见上限附近,再大也不会更快。
_READ_CHUNK = 64 * 1024

#: stderr 单独限 64 KiB。它只用来解释"为什么失败",不需要全量。
_STDERR_MAX_BYTES = 64 * 1024

#: kill 之后等进程真正消失的宽限时间。超过就放弃等待(不阻塞管线)。
_KILL_GRACE_SECONDS = 5.0

#: 白名单:子进程能拿到的父进程环境变量(大小写都保留,Windows 不区分但两者都可能存在)
_ENV_WHITELIST = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "OS",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "USER",
    "USERNAME",
    "LOGNAME",
    "SHELL",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
)

#: 代理:企业网里没有它,所有外部工具会"连不上",用户会误以为工具坏了
_PROXY_VARS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
)

#: 恒定注入:关掉颜色 / 关掉 Python 的编码坑 / 关掉交互式提问
_CONST_ENV = {
    "NO_COLOR": "1",
    "CLICOLOR": "0",
    "TERM": "dumb",
    "PYTHONIOENCODING": "utf-8",
    "PYTHONUNBUFFERED": "1",
    "PYTHONDONTWRITEBYTECODE": "1",
    "GIT_TERMINAL_PROMPT": "0",
}

#: 第三方数据源的 API key 环境变量名。
#:
#: 为什么必须单独列出来:我们对子进程用的是**白名单**环境(见模块 docstring),
#: 而大多数工具只从环境变量读 key。如果不在白名单里,用户在 shell 里
#: `export SHODAN_API_KEY=...` 之后跑扫描,key 会被我们默默剥掉 —— 表现是
#: "怎么一个子域都没有",而且没有任何报错。这类故障极难查,所以宁可显式列全。
_KEY_ENV_NAMES = (
    "SHODAN_API_KEY",
    "CENSYS_API_ID",
    "CENSYS_API_SECRET",
    "VIRUSTOTAL_API_KEY",
    "VT_API_KEY",
    "SECURITYTRAILS_API_KEY",
    "BINARYEDGE_API_KEY",
    "GITHUB_TOKEN",
    "URLSCAN_API_KEY",
    "CHAOS_KEY",
    "HUNTER_API_KEY",
    "FOFA_EMAIL",
    "FOFA_KEY",
    "SPYSE_API_TOKEN",
    "FB_APP_ID",
    "FB_APP_SECRET",
    "PDCP_API_KEY",
)

#: Windows 上禁止弹控制台窗口。本项目会以 exe 形态双击运行,弹一堆黑窗不可接受。
_CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


@dataclass
class CommandResult:
    """一次子进程调用的结果。**不含**任何解码后的业务判断。

    `truncated` 与 `stderr_truncated` 刻意分成两个字段,因为它们对"结果是否可信"
    的含义相反:stdout 被截断意味着**产出丢了**(工具还在吐东西就被我们杀了),
    而 stderr 被截断只是"失败的线索没留全",产出一条不少。合成一个布尔值的话,
    报告里就会出现"64 KiB stderr 被写成 32 MiB stdout 超标"这种与事实不符的说明。
    """

    argv: List[str]
    returncode: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    #: stdout 触发 `max_bytes` 上限(工具失控,读到这里就 kill 了)
    truncated: bool = False
    #: stderr 触发 64 KiB 诊断预算(只丢 stderr 的尾部,进程没被杀)
    stderr_truncated: bool = False
    duration_ms: int = 0
    error: Optional[str] = None


class _Buffers:
    """读缓冲。可变对象,超时被取消时仍能取回已读到的部分。"""

    __slots__ = ("stdout", "stderr", "stdout_truncated", "stderr_truncated")

    def __init__(self) -> None:
        self.stdout = bytearray()
        self.stderr = bytearray()
        self.stdout_truncated = False
        self.stderr_truncated = False


def _build_env(
    extra: Optional[Dict[str, str]] = None, settings: Any = None
) -> Dict[str, str]:
    """组装子进程环境:白名单继承 + 恒定项 + 调用方追加(API key 在这里进)。

    `ADAPTER_BIN_DIR` 有两个来源,必须都认:从 shell 里 export 的(在 `os.environ`),
    以及写进 `.env` 的(只存在于 Settings,不会进 `os.environ`)。只读前者的话,
    "把便携版工具解到某个目录、再写进 .env"这个最自然的用法对**子进程**无效 ——
    用户自己的 PATH 看着没问题,但工具内部再 spawn 子工具(amass → 各种解析器、
    sn1per → nmap)时就找不到它们,表现为"这个工具跑一半就没数据了"。
    """
    env: Dict[str, str] = {}
    source = os.environ
    for key in _ENV_WHITELIST + _PROXY_VARS + _KEY_ENV_NAMES:
        value = source.get(key)
        if value:
            env[key] = value
    env.update(_CONST_ENV)

    # ADAPTER_BIN_DIR 前置到 PATH:用户把便携版工具解到某个目录时,不需要改系统 PATH
    bin_dirs: List[str] = []
    for candidate in (
        (source.get("ADAPTER_BIN_DIR") or "").strip(),
        str(getattr(settings, "ADAPTER_BIN_DIR", "") or "").strip() if settings else "",
        _default_bin_dir_if_present(),
    ):
        if candidate and candidate not in bin_dirs:
            bin_dirs.append(candidate)
    if bin_dirs:
        env["PATH"] = os.pathsep.join([*bin_dirs, env.get("PATH", "")])

    for key, value in (extra or {}).items():
        if value:
            env[str(key)] = str(value)
    return env


# ---------------------------------------------------------------------------
# 一次性工作目录
# ---------------------------------------------------------------------------


def make_workdir(prefix: str = "reconifyx-adapter-") -> str:
    """建一次性工作目录。

    为什么必须隔离:whatweb / spiderfoot / gowitness 这类工具默认往 cwd 或 $HOME
    丢文件。用固定路径在并发扫描时会互相覆盖(同一域名被 Basic+Pro 同时扫是常态),
    写用户 home 更是不可接受。
    """
    return tempfile.mkdtemp(prefix=prefix)


def drop_workdir(path: str) -> None:
    """删除工作目录。失败静默:临时目录残留不该影响扫描结果。"""
    if not path:
        return
    shutil.rmtree(path, ignore_errors=True)


# ---------------------------------------------------------------------------
# 进程管理
# ---------------------------------------------------------------------------


def _spawn_kwargs() -> Dict[str, Any]:
    """平台相关的 spawn 参数。

    POSIX 用 `start_new_session` 让子进程自成一个进程组 —— kill 时能整组回收,
    否则 `sh -c "a | b"` 形态会留下孤儿进程继续跑(继续打目标,用户却以为扫完了)。
    """
    kwargs: Dict[str, Any] = {
        "stdin": asyncio.subprocess.DEVNULL,
        "stdout": asyncio.subprocess.PIPE,
        "stderr": asyncio.subprocess.PIPE,
    }
    if os.name == "nt":
        kwargs["creationflags"] = _CREATE_NO_WINDOW
    else:
        kwargs["start_new_session"] = True
    return kwargs


async def _kill_tree(proc: asyncio.subprocess.Process) -> None:
    """回收整棵进程树。永远不抛异常 —— 清理失败不能盖掉真正的原因。"""
    if proc.returncode is not None:
        return

    # Windows: taskkill /T 是唯一可靠的"连同子进程一起杀"的方式。
    # 顺序很重要 —— 先 taskkill,它会把整棵树带走;之后再 proc.kill() 兜底。
    if os.name == "nt":
        try:
            killer = await asyncio.create_subprocess_exec(
                "taskkill",
                "/PID",
                str(proc.pid),
                "/T",
                "/F",
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
                creationflags=_CREATE_NO_WINDOW,
            )
            await asyncio.wait_for(killer.wait(), 3.0)
        except Exception:  # noqa: BLE001 - 没有 taskkill 就退化成单进程 kill
            pass
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:  # noqa: BLE001
            pass

    try:
        proc.kill()
    except ProcessLookupError:
        pass
    except Exception:  # noqa: BLE001
        pass

    try:
        await asyncio.wait_for(proc.wait(), _KILL_GRACE_SECONDS)
    except Exception:  # noqa: BLE001 - 放弃等待,不让一次清理拖住管线
        pass

    # 显式关闭 transport。
    # 不关的话:进程对象被 GC 时,`BaseSubprocessTransport.__del__` 会
    # `loop.call_soon(...)`;如果那时事件循环已经关闭(测试、或服务关停),
    # 就会抛 "Event loop is closed" 的无关警告。这里提前收尾,GC 就没事可做。
    transport = getattr(proc, "_transport", None)
    if transport is not None:
        try:
            transport.close()
        except Exception:  # noqa: BLE001
            pass


async def _pump(proc: asyncio.subprocess.Process, buf: _Buffers, max_bytes: int) -> None:
    """并发读 stdout / stderr,边读边计数。

    两条 stream 的"读满"动作**刻意不同**(见模块 docstring 里 stdout/stderr 分工一节):

      - stdout 读满 → **立即置标记并 kill**,让另一条 stream 尽快 EOF。
        不这么做的话:被截断的那条不再读、子进程写不进去而阻塞、另一条永远等不到
        EOF,整体只能靠超时收场 —— 而超时会把已经读到的好数据一起丢掉。
      - stderr 读满 → 只置标记,**继续读并丢弃**。stderr 只是"解释为什么失败",
        话多的工具(Ruby/Python 告警、amass 每个源一行报错)不该因此被自己人杀掉;
        而且必须继续读,否则管道写满会让子进程卡在 write 上,最后仍然超时。
    """

    async def drain(stream: Any, store: bytearray, limit: int, *, kill_on_overflow: bool) -> None:
        while True:
            chunk = await stream.read(_READ_CHUNK)
            if not chunk:
                return
            room = limit - len(store)
            if room <= 0:
                if kill_on_overflow:
                    buf.stdout_truncated = True
                    await _kill_tree(proc)
                    return
                # stderr:丢掉这一段,接着读 —— 活着比留全更重要
                buf.stderr_truncated = True
                continue
            store.extend(chunk[:room])
            if len(chunk) > room:
                if kill_on_overflow:
                    buf.stdout_truncated = True
                    await _kill_tree(proc)
                    return
                buf.stderr_truncated = True

    await asyncio.gather(
        drain(proc.stdout, buf.stdout, max_bytes, kill_on_overflow=True),
        drain(proc.stderr, buf.stderr, _STDERR_MAX_BYTES, kill_on_overflow=False),
    )


def _decode(raw: bytes) -> str:
    """按 UTF-8 解,坏字节替换而不是抛异常。

    工具输出编码是外部输入:中文 Windows 上 Python 工具默认 cp936,某些工具还会输出
    Latin-1 的证书主体。解不动就替换 —— 丢几个字符远好过整条结果 failed。
    """
    return (raw or b"").decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# 主入口
# ---------------------------------------------------------------------------


async def execute(
    argv: Sequence[str],
    *,
    timeout: float,
    max_bytes: int,
    cwd: Optional[str] = None,
    env_extra: Optional[Dict[str, str]] = None,
    settings: Any = None,
) -> CommandResult:
    """执行一个外部命令。**永不抛异常**,所有问题都落在返回值里。

    这是整个适配层唯一的外部命令出口 —— 测试只需要 mock 这一个函数,就能让任意
    适配器在离线下"跑起来"(见 docs/ADAPTERS.md §15)。

    `settings` 只用来补齐 `ADAPTER_BIN_DIR`(写进 `.env` 的那一份不会出现在
    `os.environ` 里)。传 None 时行为与旧版完全一致,`locate` 的版本探测就是这样
    调用的 —— 探测不需要子进程再找别的工具。
    """
    argv_list = [str(a) for a in argv]
    started = time.perf_counter()

    def elapsed() -> int:
        return int((time.perf_counter() - started) * 1000)

    if not argv_list:
        return CommandResult(argv=[], error="empty command line", duration_ms=elapsed())

    buf = _Buffers()
    proc: Optional[asyncio.subprocess.Process] = None
    timed_out = False

    try:
        proc = await asyncio.create_subprocess_exec(
            *argv_list,
            cwd=cwd or None,
            env=_build_env(env_extra, settings),
            **_spawn_kwargs(),
        )
    except FileNotFoundError:
        return CommandResult(
            argv=argv_list,
            error=f"executable not found at run time: {argv_list[0]}",
            duration_ms=elapsed(),
        )
    except OSError as exc:
        return CommandResult(
            argv=argv_list,
            error=f"failed to start process: {type(exc).__name__}: {exc}",
            duration_ms=elapsed(),
        )
    except Exception as exc:  # noqa: BLE001 - 任何 spawn 异常都不该炸管线
        return CommandResult(
            argv=argv_list,
            error=f"failed to start process: {type(exc).__name__}",
            duration_ms=elapsed(),
        )

    try:
        try:
            await asyncio.wait_for(_pump(proc, buf, max(1024, max_bytes)), timeout)
            # stream 已 EOF,进程退出应该几乎瞬时;仍给宽限防止极端情况挂住
            try:
                await asyncio.wait_for(proc.wait(), _KILL_GRACE_SECONDS)
            except asyncio.TimeoutError:
                timed_out = True
                await _kill_tree(proc)
        except asyncio.TimeoutError:
            timed_out = True
            await _kill_tree(proc)
    except asyncio.CancelledError:
        # 上层被取消(客户端断开 / 服务关停):一定要把子进程带走,否则它继续打目标
        await _kill_tree(proc)
        raise
    except Exception as exc:  # noqa: BLE001
        await _kill_tree(proc)
        return CommandResult(
            argv=argv_list,
            returncode=proc.returncode,
            stdout=_decode(bytes(buf.stdout)),
            stderr=_decode(bytes(buf.stderr)),
            truncated=buf.stdout_truncated,
            stderr_truncated=buf.stderr_truncated,
            duration_ms=elapsed(),
            error=f"execution failed: {type(exc).__name__}: {exc}",
        )

    result = CommandResult(
        argv=argv_list,
        returncode=proc.returncode,
        stdout=_decode(bytes(buf.stdout)),
        stderr=_decode(bytes(buf.stderr)),
        timed_out=timed_out,
        truncated=buf.stdout_truncated,
        stderr_truncated=buf.stderr_truncated,
        duration_ms=elapsed(),
    )
    if timed_out and not result.stdout and not result.stderr:
        result.error = f"timed out after {timeout:g}s (no output)"
    return result


def which(name: str, extra_dir: str = "") -> Optional[str]:
    """在 PATH(+ ADAPTER_BIN_DIR)里找可执行文件。"""
    if not name:
        return None
    if extra_dir:
        candidate = Path(extra_dir) / name
        if candidate.is_file():
            return str(candidate)
        for suffix in (".exe", ".cmd", ".bat"):
            candidate = Path(extra_dir) / (name + suffix)
            if candidate.is_file():
                return str(candidate)
    found = shutil.which(name)
    return found or None


def python_ok(settings: Any = None) -> bool:
    """Python 解释器是否可用(SpiderFoot 的 sf.py 依赖它)。"""
    path = python_bin(settings)
    return bool(path) and Path(path).is_file()


def _default_bin_dir_if_present() -> str:
    """`<基准目录>/tools/bin` —— 便携包的工具目录,存在才返回。

    只在目录真的存在时前置:一个不存在的目录进了 PATH 不会有害,但会让诊断输出
    里凭空多出一条"我什么时候配过这个",排查时反而增加噪声。
    """
    try:
        from app.core.config import default_bin_dir

        path = default_bin_dir()
        return path if Path(path).is_dir() else ""
    except Exception:  # noqa: BLE001 - 取不到基准目录不是错误,只是没有默认值
        return ""


def _python_layout_candidates() -> tuple:
    """便携包里可能放着解释器的位置(见 config.default_tool_dir 的目录约定)。"""
    try:
        from app.core.config import default_tool_dir

        base = default_tool_dir()
    except Exception:  # noqa: BLE001
        return ()
    return (
        base / "py310" / "Scripts" / "python.exe",
        base / "py310" / "python.exe",
        base / "python" / "Scripts" / "python.exe",
        base / "python" / "python.exe",
        base / "py310" / "bin" / "python",
    )


def python_bin(settings: Any = None) -> str:
    """给"入口是 .py 而不是 .exe"的工具挑一个解释器。**绝不返回 exe 自己**。

    为什么单独一个函数
    ------------------
    1.1.4 之前 spiderfoot 适配器写的是 ``sys.executable``。源码运行时那正好是
    python 解释器,一切正常;打包成单文件 exe 之后它是 **ReconifyX.exe** 本身,
    于是命令行变成 ``[ReconifyX.exe, sf.py, -s ...]`` —— exe 不认识这些参数,
    立刻退出,而适配器只观察到"没有输出"。结果就是本地测试全过、交付版里
    这个工具**从来没有真正跑起来过一次**,而报告只会说"这类工具没产出"。

    顺序:显式 ``PYTHON_BIN`` → 便携包里的 venv → 非打包时的 ``sys.executable``
    → PATH 上的 python。
    """
    explicit = str(getattr(settings, "PYTHON_BIN", "") or "").strip()
    if explicit:
        return explicit
    for candidate in _python_layout_candidates():
        try:
            if Path(candidate).is_file():
                return str(candidate)
        except OSError:
            continue
    if not getattr(sys, "frozen", False) and sys.executable:
        return sys.executable
    return shutil.which("python") or shutil.which("python3") or ""
