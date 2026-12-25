"""工具定位与身份校验 —— 专治"同名但不同程序"。

为什么单独一层
--------------
`shutil.which()` 只回答"PATH 上有这么个名字",不回答"它是不是我要的那个程序"。

最典型的事故:本机装了 Python 的 `httpx` 包,`PATH` 上就有 `httpx.exe`;而
ProjectDiscovery 也把它自己的 HTTP 探活工具叫 `httpx`。盲信 `which("httpx")` 的
后果是拿一个完全不相干的程序去跑 `-l targets.txt -json -tech-detect`,得到一堆
argparse 错误,然后被误判成"工具坏了"。

实测(Python 3.10 + httpx 0.28,Windows):

    $ httpx -version
    The httpx command line client could not run because the required dependencies
    were not installed.                       (rc=1)

它连版本号都没有。所以"版本探测必须成功"本身就是一道有效身份闸。

三道防线
--------
1. **版本探测**:依次尝试 `-version` / `--version` / `-v` / `-h`,输出里必须能抠出
   一个版本号。名字对了但版本抠不出来 → 判 `skipped` 并**把实际输出片段原样告诉
   用户**,让他自己看清"PATH 上那个 httpx 是 Python 的"。
2. **可选指纹**:`fingerprint` 正则,输出里必须命中(用于区分同版本号的同名工具)。
3. **显式路径**:`<TOOL>_BIN` / `ADAPTER_BIN_DIR` 覆盖,想用哪个就是哪个。

结果缓存 `ADAPTER_PROBE_TTL_SECONDS`(默认 300s):一次 Ultra 扫描里 10 个适配器
各自 exec 一次 `-version` 是纯浪费。二进制文件消失时自动失效。
"""

import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from app.services.adapters import runner

#: 版本探测的输出上限。有的工具 `-h` 会吐几十 KiB 帮助文本,取头部够用。
_PROBE_MAX_BYTES = 1024 * 1024

#: 版本探测的单次超时。工具卡住不该拖住扫描 —— 探测失败就当没装。
_PROBE_TIMEOUT_SECONDS = 10.0

#: 全角版/半角版的默认候选参数,按"最可能先命中"的顺序排列
DEFAULT_VERSION_ARGVS: Tuple[Tuple[str, ...], ...] = (
    ("-version",),
    ("--version",),
    ("-v",),
    ("-h",),
)

#: 典型的"参数不被接受"痕迹。命中即说明这个程序不认识我们要的 flag,
#: 版本号即便抠出来也大概率是帮助文本里的别的东西。
_ARG_ERROR_PATTERNS = re.compile(
    r"(?i)(unrecognized arguments|unknown option|invalid option|"
    r"no such option|usage:\s*\S+\s+\[-h\]|could not run because)"
)

#: `cmd.exe` 执行 `.bat` 时会把自己的命令行连同**当前目录**一起回显,形如::
#:
#:     D:\网络扫描\ReconifyX-V2-1.0.0>"C:\...\ruby.exe" "...\whatweb" --version
#:
#: 1.1.5 实测到的事故:版本正则在回显行里先匹配到目录名中的 `1.0.0`,于是
#: wafw00f / whatweb / theHarvester 三个工具全都"版本 1.0.0"。更糟的是方向 ——
#: 如果转发壳自己失败了,回显行里的数字仍然能让一个跑不起来的工具显示"就绪"。
#: 所以匹配版本号之前先把这类回显行整行去掉。
_CMD_ECHO_LINE = re.compile(r"(?m)^[^\n]*[A-Za-z]:\\[^\n>]*>[^\n]*$")


def _strip_shell_echo(text: str) -> str:
    """去掉 `cmd.exe` 回显的命令行(它带着当前目录,会被误当成版本号)。"""
    if not text or ">" not in text:
        return text
    return _CMD_ECHO_LINE.sub("", text)


def _strip_tool_path(text: str, path: str) -> str:
    """把探测输出里的工具路径换成占位符，再匹配版本号。

    一些工具不接受 `-version`，报错后会打印 `Usage of <完整路径>:`；如果用户把
    整包放在 `D:\\ReconifyX-2.2.0\\...` 这种带版本号的目录里，路径中的 `2.2.0`
    会先被版本正则命中，真实的版本反而永远读不到。完整便携包正好会要求用户
    解压到某个目录，这个问题不能依赖“别把目录起成数字”来规避。
    """
    if not text or not path:
        return text
    variants = {path, path.replace("\\", "/"), path.replace("/", "\\")}
    for variant in sorted(variants, key=len, reverse=True):
        if variant:
            text = re.sub(re.escape(variant), "<tool>", text, flags=re.IGNORECASE)
    return text


_VERSION_PATH_RX = re.compile(
    r"(?i)[a-z]:[\\/][^\r\n<>\"']*"
    r"|\\\\[^\s<>\"']+"
    r"|(?<!\S)/(?:[^\s/]+/)+[^\s<>\"']*"
    r"|https?://[^\s<>\"']+"
)


def _strip_any_paths(text: str) -> str:
    """版本匹配前去掉所有绝对路径/URL。

    只屏蔽“工具自己的入口路径”不够：Ruby 的 LoadError、Python traceback 会把
    入口所在目录里的版本号（例如 `ReconifyX-2.2.0-.../kernel_require.rb`）原样
    打在错误信息里。失败进程同样会被读到输出，不能让它靠错误信息冒充“就绪”。
    """
    return _VERSION_PATH_RX.sub("<path>", text) if text else text


@dataclass
class ToolInfo:
    """一个外部工具的定位结果。"""

    name: str
    path: Optional[str] = None
    version: Optional[str] = None
    ok: bool = False
    reason: str = ""
    probe: str = ""          # 版本探测输出的头部(诊断用)
    checked_at: float = 0.0
    from_cache: bool = False

    @property
    def available(self) -> bool:
        return self.ok and bool(self.path)


#: (name, version_argvs, fingerprint) → (ToolInfo, expires_at)
_CACHE: Dict[Tuple[str, Tuple[str, ...], str], Tuple[ToolInfo, float]] = {}


def clear_cache() -> None:
    """清空探测缓存。测试与 `reconifyx tools --refresh` 用。"""
    _CACHE.clear()


def _cache_key(name: str, binary: str, argvs: Sequence[Sequence[str]], fingerprint: str,
               requires_version: bool) -> Tuple[str, Tuple[str, ...], str]:
    """版本探测的内存缓存键。

    与 `resolve()` 里那句 `cache_key = ...` 必须**完全一致** —— 否则 `seed()` 写进去
    的条目永远不会被读到,而那种 bug 的表现是"缓存写了但没生效",没有任何报错。
    所以两边共用这一个函数。
    """
    if not requires_version:
        return (binary, (), "nover")
    return (binary, tuple(tuple(a) for a in argvs), fingerprint)


def seed(
    adapter: Any,
    *,
    path: str,
    version: Optional[str] = None,
    reason: str = "ok",
    ttl: Optional[float] = None,
    settings: Any = None,
) -> bool:
    """把一条**已经在别处验证过**的工具身份塞进内存缓存。

    为什么需要它:启动预检把"18 个工具都就绪"写进了 `data/preflight-cache.json`,
    但那份缓存只有 `preflight.run` 认识。扫描路径走的是 `resolve()`,它只看
    进程内缓存 —— 于是**每次启动后的第一次扫描**都要把 18 个工具的版本探测
    重新 exec 一遍(实测约 4~5 秒,其中 SpiderFoot 的 `sf.py -h` 占一半),
    而这个代价刚刚在启动时付过一次。

    只有"文件还在、大小与 mtime 都没变"的条目才该被塞进来 —— 调用方
    (preflight)已经校验过这一点,这里再校验一次是廉价的保险。
    """
    try:
        if not path or not _still_there(path):
            return False
        binary = getattr(adapter, "binary", None) or adapter.name
        requires_version = bool(getattr(adapter, "requires_version", True))
        key = _cache_key(
            adapter.name,
            binary,
            getattr(adapter, "version_argvs", DEFAULT_VERSION_ARGVS),
            getattr(adapter, "fingerprint", ""),
            requires_version,
        )
        now = time.time()
        if ttl is None:
            ttl = 300.0
            if settings is not None:
                ttl = float(getattr(settings, "ADAPTER_PROBE_TTL_SECONDS", 300) or 300)
        info = ToolInfo(
            name=adapter.name,
            path=path,
            version=version,
            ok=True,
            reason=reason,
            checked_at=now,
            from_cache=True,
        )
        _CACHE[key] = (info, now + max(0.0, float(ttl)))
        return True
    except Exception:  # noqa: BLE001 - 播种失败只是慢一点,不能影响扫描
        return False


def _binary_override(name: str, settings: Any) -> str:
    """`<TOOL>_BIN` 显式路径覆盖,其次 `ADAPTER_BIN_DIR`。"""
    field = f"{name.upper().replace('-', '_')}_BIN"
    value = getattr(settings, field, "") or ""
    return str(value).strip()


def effective_bin_dir(settings: Any) -> str:
    """实际生效的单文件工具目录。

    显式 ``ADAPTER_BIN_DIR`` 优先;没配时退回便携包的 ``<基准目录>/tools/bin``
    —— 工具就装在 exe 旁边,用户不该为了让它被认出来再抄一遍绝对路径。
    """
    explicit = str(getattr(settings, "ADAPTER_BIN_DIR", "") or "").strip()
    if explicit:
        return explicit
    try:
        from app.core.config import default_bin_dir

        path = default_bin_dir()
        return path if Path(path).is_dir() else ""
    except Exception:  # noqa: BLE001 - 取不到基准目录就当作没配
        return ""


def _layout_candidates(folder: Path, binary: str) -> Iterator[Path]:
    if binary.lower().endswith(".py"):
        yield folder / binary
    for suffix in (".exe", ".cmd", ".bat", ".com"):
        yield folder / (binary + suffix)
    if os.name != "nt" and not binary.lower().endswith(".py"):
        # POSIX 上无后缀的二进制可以直接执行，但“文件在”仍不等于“能跑”：
        # 仓库里那个 0644 的 WhatWeb `whatweb` 脚本不能被当成可直接执行的入口。
        bare = folder / binary
        try:
            if bare.is_file() and os.access(bare, os.X_OK):
                yield bare
        except OSError:
            pass


def _layout_binary(name: str, binary: str) -> Optional[str]:
    """按便携包的目录约定找工具入口(`tools/<适配器名>/`)。

    为什么要区分"文件存在"和"文件能跑"
    ----------------------------------
    `tools/` 下会同时躺着两类东西:一类是可以直接 exec 的 `nmap.exe`,另一类是
    仓库原样克隆下来的脚本 —— 比如 WhatWeb 仓库里那个**没有后缀**的 `whatweb`
    文件(它必须由 ruby 执行)。把"存在同名文件"一律当成"这个工具就绪",下一次
    真正调用时就会以 `WinError 193 (不是有效的 Win32 应用程序)` 结束,而那
    通常出现在扫描中途,读起来像"工具偶发失败"。所以 Windows 上只认
    `.exe/.cmd/.bat/.com`,加上按约定真的能跑的 `.py`(SpiderFoot 的 `sf.py`);
    POSIX 源码运行时的无后缀候选还必须有执行位。
    """
    try:
        from app.core.config import default_tool_dir

        base = default_tool_dir()
    except Exception:  # noqa: BLE001
        return None
    for folder in (base / name, base / name / "bin"):
        for candidate in _layout_candidates(folder, binary):
            try:
                if candidate.is_file():
                    return str(candidate)
            except OSError:
                continue
    return None


async def resolve(
    name: str,
    *,
    settings: Any,
    binary: Optional[str] = None,
    version_argv: Sequence[Tuple[str, ...]] = DEFAULT_VERSION_ARGVS,
    version_regex: str = r"v?(\d+\.\d+(?:\.\d+)?)",
    fingerprint: str = "",
    requires_version: bool = True,
    force: bool = False,
    timeout: float = 0.0,
) -> ToolInfo:
    """定位一个工具并校验身份。**永不抛异常**。

    `name` 是适配器名(决定 `<NAME>_BIN` 覆盖项与缓存键),`binary` 是 PATH 上要找的
    可执行文件名。两者通常相同,但不必相同 —— SpiderFoot 的入口叫 `sf.py` 而不是
    `spiderfoot`,它的覆盖项仍然应该是 `SPIDERFOOT_BIN`。

    返回的 `ToolInfo.ok=False` 一定是"没装 / 装了但不是它",原因写在 `reason` 里,
    足够让用户直接行动(安装命令、或"PATH 上那个是同名程序")。

    `requires_version=False` 用于本来就没有版本号旗标的工具(assetfinder):
    此时只校验"二进制存在",并在 `probe` 里如实标注未做身份校验 ——
    比把它永远判成不可用诚实。
    """
    binary = binary or name
    argvs = tuple(tuple(a) for a in version_argv) or DEFAULT_VERSION_ARGS_FALLBACK()
    cache_key = _cache_key(name, binary, argvs, fingerprint, requires_version)
    now = time.time()
    ttl = float(getattr(settings, "ADAPTER_PROBE_TTL_SECONDS", 300) or 300)
    probe_timeout = float(timeout) if timeout and timeout > 0 else _PROBE_TIMEOUT_SECONDS

    if not force:
        cached = _CACHE.get(cache_key)
        if cached is not None:
            info, expires_at = cached
            # 二进制文件还在才复用缓存 —— 用户可能刚删掉/挪走
            if expires_at > now and (not info.path or _still_there(info.path)):
                cached_info = ToolInfo(**{**info.__dict__, "from_cache": True})
                return cached_info

    override = _binary_override(name, settings)
    path: Optional[str] = None
    if override:
        path = runner.which(override) or (override if _still_there(override) else None)
        if not path:
            info = ToolInfo(
                name=name,
                ok=False,
                reason=f"{name.upper()}_BIN points to a path that does not exist: {override}",
                checked_at=now,
            )
            _CACHE[cache_key] = (info, now + ttl)
            return info
    else:
        path = _layout_binary(name, binary) or runner.which(
            binary, extra_dir=effective_bin_dir(settings)
        )

    if not path:
        info = ToolInfo(
            name=name,
            ok=False,
            reason=f"not installed (no `{binary}` on PATH)",
            checked_at=now,
        )
        _CACHE[cache_key] = (info, now + ttl)
        return info

    # ---- 没有版本旗标的工具:只校验存在 ----
    if not requires_version:
        info = ToolInfo(
            name=name,
            path=path,
            version=None,
            ok=True,
            reason="ok (tool has no version flag; presence only)",
            probe="identity check skipped: this tool exposes no version flag",
            checked_at=now,
        )
        _CACHE[cache_key] = (info, now + ttl)
        return info

    # ---- 身份校验:版本探测 ----
    combined = ""
    version: Optional[str] = None
    for argv in argvs:
        probe = await runner.execute(
            [path, *argv],
            timeout=probe_timeout,
            max_bytes=_PROBE_MAX_BYTES,
        )
        # 先去掉 cmd 的回显行:那一行带着当前目录,目录名里的数字会被当成版本号
        combined = _strip_shell_echo(f"{probe.stdout}\n{probe.stderr}".strip())
        if not combined:
            continue
        # 版本只从“去掉工具完整路径”的文本里读：Usage 路径可能含 2.2.0 这类
        # 目录名，否则它会被当成工具版本（真实事故：gau 2.2.4 被报成 2.2.0）。
        version_text = _strip_any_paths(_strip_tool_path(combined, path))
        match = re.search(version_regex, version_text)
        if match:
            version = match.group(1) if match.groups() else match.group(0)
            break

    head = _condense(combined)

    if version is None:
        # 名字对了、程序不对(或这个版本没有 -version)—— 如实说明,不要含糊地叫"失败"
        hint = ""
        if _ARG_ERROR_PATTERNS.search(combined):
            hint = (
                "; the program on PATH rejected our flags, so it is probably a "
                f"different program with the same name ({path})"
            )
        info = ToolInfo(
            name=name,
            path=path,
            ok=False,
            reason=f"found {path} but could not read a version from it{hint}",
            probe=head,
            checked_at=now,
        )
        _CACHE[cache_key] = (info, now + ttl)
        return info

    if fingerprint and not re.search(fingerprint, combined):
        info = ToolInfo(
            name=name,
            path=path,
            version=version,
            ok=False,
            reason=(
                f"found {path} (version {version}) but it does not match the expected "
                f"fingerprint for {name}"
            ),
            probe=head,
            checked_at=now,
        )
        _CACHE[cache_key] = (info, now + ttl)
        return info

    info = ToolInfo(
        name=name,
        path=path,
        version=version,
        ok=True,
        reason="ok",
        probe=head,
        checked_at=now,
    )
    _CACHE[cache_key] = (info, now + ttl)
    return info


def DEFAULT_VERSION_ARGS_FALLBACK() -> Tuple[Tuple[str, ...], ...]:
    """把模块常量包成函数,避免可变默认值被调用方改掉。"""
    return DEFAULT_VERSION_ARGVS


def _still_there(path: str) -> bool:
    try:
        import os

        return os.path.isfile(path)
    except Exception:  # noqa: BLE001
        return False


def _condense(text: str, limit: int = 300) -> str:
    """把探测输出压成一行,给用户看"我到底连上了什么"。"""
    flat = " ".join((text or "").split())
    return flat[:limit]


async def probe_many(
    adapters: Sequence[Any], settings: Any, *, force: bool = False
) -> List[ToolInfo]:
    """批量探测(给 `/api/adapters` 与 `reconifyx tools` 用)。

    **并发**探测:十几个工具串行 exec 要好几秒,Web 界面会明显卡顿。
    """
    import asyncio

    async def one(adapter: Any) -> ToolInfo:
        return await resolve(
            adapter.name,
            settings=settings,
            binary=getattr(adapter, "binary", None) or adapter.name,
            version_argv=getattr(adapter, "version_argvs", DEFAULT_VERSION_ARGVS),
            version_regex=getattr(adapter, "version_regex", r"v?(\d+\.\d+(?:\.\d+)?)"),
            fingerprint=getattr(adapter, "fingerprint", ""),
            requires_version=getattr(adapter, "requires_version", True),
            force=force,
        )

    return list(await asyncio.gather(*(one(a) for a in adapters)))
