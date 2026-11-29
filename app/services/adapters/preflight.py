"""启动预检 —— 进主系统之前,先证明那 17 个外部工具真的能跑。

为什么要有这一层
----------------
`locate.py` 已经能回答"PATH 上有没有叫这个名字的程序、它是不是它"。但它只在
**真正要用某个工具的那一刻**才被调用,结论也只出现在那一次扫描的 notes 里。
对一个"装好就没人再管"的东西,这意味着三种失败都要等到很久以后才暴露:

1. **装了但跑不起来** —— 缺 VC++ 运行库、缺 Ruby、nmap 只拷了 exe 没拷数据文件。
2. **装了但版本对不上** —— 新版本删掉/改名了我们依赖的 flag。
3. **压根没装** —— 报告里只会是"这类工具没有产出",和目标本身就没有这些资产
   长得一模一样。

对"失败也不出声"的东西,唯一有效的办法是**在有人看着的时候先跑一遍**,并把它
变成一句人能看懂的话。这就是本模块的全部职责。

它不做的三件事
--------------
- **不安装、不修复**。缺什么就说什么,附带一条能直接照做的命令。
- **不放行**。缺工具不是致命错误:内置数据源不依赖它们,扫描照样能出结果。
  真正的门禁(`--strict`)只在用户显式要求时才把"缺工具"变成退出码。
- **不改配置**。工具路径靠目录约定自动发现(见 `config.default_tool_dir`),
  不往 `.env` 里写绝对路径 —— 那种写法一挪目录就全坏。

"预热"是什么意思
----------------
这 17 个都是**一次性命令行工具**:给目标、跑完、退出。它们没有常驻进程,所以
"先把它们启动起来"只能是"先把它们各跑一次"。这一次跑不是白跑:

- Go/Rust 工具的进程启动 + 版本打印是真实冷启动成本;
- Python 入口(SpiderFoot / theHarvester / wafw00f)第一次运行要编译 `.pyc`;
- 版本探测**同时**完成了身份校验 —— 这正是要证明的东西。

实测报告里会带上每个工具的耗时,把"第一次扫描为什么慢"提前变成可见的事实。
"""

from __future__ import annotations

import asyncio
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

#: 17 个之外的另外两个适配器:**默认配置下不会运行**,所以不在预检清单里。
#:
#: 它们本身没坏。把它们算进"应该有 N 个工具"，会让每次启动都提示两个永远
#: 不会消失的"缺失"—— 用户很快就不再看这张表了,那比没有这张表更糟。
SKIPPED_BY_DEFAULT: Dict[str, str] = {
    "gowitness": "默认关闭:截图要先下几百 MB 的 Chrome(ADAPTER_SCREENSHOTS_ENABLED)",
    "sn1per": "只有 Linux 版,且需要 root",
}

#: nuclei 模板库里一定存在的子目录(用来判断"库不是空的")
_NUCLEI_TEMPLATE_SUBDIRS = ("http", "dns", "network", "ssl", "headless", "javascript", "file")

#: 超过这个耗时就值得在报告里点一句(人会觉得"启动有点慢")
_SLOW_MS = 400


@dataclass
class PreflightRow:
    """一个工具在启动时的体检结论。"""

    name: str
    capability: str = ""
    route: str = ""
    plans: List[str] = field(default_factory=list)
    enabled: bool = False
    available: bool = False
    path: Optional[str] = None
    version: Optional[str] = None
    reason: str = ""
    duration_ms: int = 0
    #: 深度检查的结论。**只在有问题时**才非空 —— 一条"一切正常"的注释
    #: 每行都重复一遍,很快就没人看了。
    note: str = ""

    @property
    def status(self) -> str:
        return "就绪" if self.available else "缺失"


@dataclass
class PreflightReport:
    rows: List[PreflightRow] = field(default_factory=list)
    skipped: List[Dict[str, str]] = field(default_factory=list)
    adapters_enabled: bool = True
    bin_dir: str = ""
    python_bin: str = ""
    duration_ms: int = 0
    checked_at: float = 0.0
    #: 预检自身出错时的说明。"预检失败" 和 "没有工具" 必须能区分开 ——
    #: 否则一个异常会被读成 17 个工具全丢了。
    error: str = ""

    @property
    def total(self) -> int:
        return len(self.rows)

    @property
    def ready(self) -> int:
        return sum(1 for row in self.rows if row.available)

    @property
    def missing(self) -> List[PreflightRow]:
        return [row for row in self.rows if not row.available]

    @property
    def all_ready(self) -> bool:
        return bool(self.rows) and not self.missing

    @property
    def slowest(self) -> Optional[PreflightRow]:
        if not self.rows:
            return None
        return max(self.rows, key=lambda row: row.duration_ms)

    def enabled_count(self) -> int:
        return sum(1 for row in self.rows if row.enabled)


# ---------------------------------------------------------------------------
# 深度检查:能执行 ≠ 能干活
# ---------------------------------------------------------------------------


def _looks_like_templates(path: Path) -> bool:
    """模板库目录里得有真正的子目录内容,空目录不算。"""
    try:
        if not path.is_dir():
            return False
        for name in _NUCLEI_TEMPLATE_SUBDIRS:
            sub = path / name
            if sub.is_dir():
                with os.scandir(sub) as it:
                    if any(True for _ in it):
                        return True
    except OSError:
        return False
    return False


def find_nuclei_templates(binary_path: Optional[str]) -> Tuple[Optional[str], bool]:
    """找 nuclei 的模板库。返回 (目录, 是否非空)。

    为什么要单独查:nuclei 被调用时带 `-tags takeover` 且**禁用自动更新**。模板库
    是空的时候它不报错,直接返回 0 条 —— 报告里看起来就是"没有发现接管风险"。
    这是本层最难自己发现的一种失败:命令成功、退出码 0、结论错。
    """
    candidates: List[Path] = []
    env = os.environ.get("NUCLEI_TEMPLATES", "").strip()
    if env:
        candidates.append(Path(env))
    if binary_path:
        exe = Path(binary_path)
        candidates.append(exe.parent.parent / "nuclei-templates")
    try:
        from app.core.config import default_tool_dir

        candidates.append(default_tool_dir() / "nuclei-templates")
    except Exception:  # noqa: BLE001
        pass
    try:
        home = Path.home()
        candidates.append(home / "nuclei-templates")
        candidates.append(home / ".config" / "nuclei" / "templates")
    except Exception:  # noqa: BLE001
        pass

    for candidate in candidates:
        try:
            if candidate.is_dir():
                return str(candidate), _looks_like_templates(candidate)
        except OSError:
            continue
    return None, False


def _nmap_data_missing(binary_path: Optional[str]) -> bool:
    """nmap.exe 单独拷出来用不了:服务/OS 探测全靠同目录下的数据文件。"""
    if not binary_path:
        return False
    folder = Path(binary_path).parent
    required = ("nmap-services", "nmap-service-probes")
    try:
        return not all((folder / name).is_file() for name in required)
    except OSError:
        return False


def _depth_note(row: PreflightRow) -> str:
    """在"能执行"之后再确认它**能不能真的干活**。返回一句给人看的话。"""
    if not row.available:
        return ""
    if row.name == "nuclei":
        folder, non_empty = find_nuclei_templates(row.path)
        if folder is None:
            return "模板库不存在;-tags takeover 会返回 0 条,且不会报错(修:nuclei -update-templates)"
        if not non_empty:
            return f"模板库是空的({folder});修:nuclei -update-templates"
        return ""
    if row.name == "nmap":
        if _nmap_data_missing(row.path):
            return "缺少 nmap-services / nmap-service-probes;-sV 会静默失效(需要整个 nmap 目录)"
        return ""
    return ""


# ---------------------------------------------------------------------------
# 探测
# ---------------------------------------------------------------------------


def expected_adapters(settings: Any) -> List[Any]:
    """应该就绪的那批适配器(默认 17 个)。**从注册表推导**,不写死名字。

    写死名字的话,以后每加一个适配器就要记得回来改这里 —— 而"忘了改"的表现是
    新工具永远不出现在启动检查里,没人会发现。排除项同样从注册表里滤掉。
    """
    from app.services.adapters import registry

    return [
        adapter
        for adapter in registry.all_adapters(settings)
        if adapter.name not in SKIPPED_BY_DEFAULT
    ]


#: 一次 `-h` 冒烟里出现这些字样就说明"文件在,但跑不起来"
_SMOKE_FAILURES = re.compile(
    r"(?i)(traceback \(most recent call last\)|ModuleNotFoundError|No module named|"
    r"ImportError:|WinError 193|is not a valid Win32 application|"
    r"is not recognized as an internal or external command)"
)


async def _smoke(adapter: Any, info: Any, settings: Any, timeout: float) -> Tuple[bool, int, str]:
    """对"没有版本旗标"的工具真跑一次。返回 (是否健康, 耗时ms, 失败说明)。

    为什么不能只看文件在不在
    ------------------------
    这类工具(assetfinder / subjack 没有版本号,SpiderFoot 的 `sf.py -V` 只打横幅)
    本来只能验"文件存在"。可"文件存在"离"能用"很远:

    - SpiderFoot 是 Python 脚本,缺一个模块、Python 版本不对,都表现为一跑就炸;
    - 从互联网下载的 exe 会被带 Mark-of-the-Web 的拦截策略挡住。

    这些失败在扫描里全都不出声。所以退一步:跑一次 `-h`,要求它**真的吐出了自己
    的帮助**,且输出里没有 traceback / 缺模块 / "不是有效的 Win32 应用"这类硬失败
    痕迹。判据不完美,但比"文件在就算成功"强得多 —— 而且这一次运行同时完成了
    预热(Python 入口的 `.pyc` 就是在这里编译的)。
    """
    from app.services.adapters import runner

    path = getattr(info, "path", None)
    if not path:
        return False, 0, "定位到了工具却没有路径"

    argv: List[str] = [path, "-h"]
    if adapter.name == "spiderfoot":
        python = runner.python_bin(settings)
        if not python:
            return False, 0, "找不到 Python 解释器(设置 PYTHON_BIN,或先装上 Python)"
        argv = [python, path, "-h"]

    started = time.perf_counter()
    try:
        result = await runner.execute(argv, timeout=timeout, max_bytes=512 * 1024)
    except Exception as exc:  # noqa: BLE001 - 探测失败一律当"不可用"
        return False, int((time.perf_counter() - started) * 1000), f"{type(exc).__name__}: {exc}"
    elapsed = int((time.perf_counter() - started) * 1000)

    text = f"{getattr(result, 'stdout', '')}\n{getattr(result, 'stderr', '')}".strip()
    match = _SMOKE_FAILURES.search(text)
    if match:
        flat = " ".join(text.split())[:160]
        return False, elapsed, f"跑起来了但失败({match.group(1)}):{flat}"
    if not text:
        code = getattr(result, "returncode", "?")
        return False, elapsed, f"跑了一次却没有任何输出(退出码 {code})"
    return True, elapsed, ""


async def _probe_one(adapter: Any, settings: Any, *, force: bool, timeout: float) -> Tuple[Any, Any, int]:
    """探测一个工具,顺便记下耗时(它同时就是"预热"的耗时)。"""
    from app.services.adapters import locate

    started = time.perf_counter()
    info = await locate.resolve(
        adapter.name,
        settings=settings,
        binary=getattr(adapter, "binary", None) or adapter.name,
        version_argv=getattr(adapter, "version_argvs", locate.DEFAULT_VERSION_ARGVS),
        version_regex=getattr(adapter, "version_regex", r"v?(\d+\.\d+(?:\.\d+)?)"),
        fingerprint=getattr(adapter, "fingerprint", ""),
        requires_version=getattr(adapter, "requires_version", True),
        force=force,
        timeout=timeout,
    )
    # 没有版本旗标的工具:定位成功 ≠ 能跑,再真跑一次(见 _smoke)
    if getattr(info, "ok", False) and not getattr(adapter, "requires_version", True):
        healthy, smoke_ms, why = await _smoke(adapter, info, settings, timeout)
        if not healthy:
            info.ok = False
            info.reason = why
        elif smoke_ms:
            started -= smoke_ms / 1000.0  # 冒烟耗时算进这一行,而不是重复计时
    return adapter, info, int((time.perf_counter() - started) * 1000)


async def run(
    settings: Any, *, force: bool = True, depth: bool = True
) -> PreflightReport:
    """跑一遍预检。**永不抛异常** —— 启动路径上一个异常比一张不完美的表更糟。"""
    from app.services.adapters import registry, runner

    started = time.perf_counter()
    report = PreflightReport(
        skipped=[{"name": k, "why": v} for k, v in SKIPPED_BY_DEFAULT.items()],
        adapters_enabled=bool(getattr(settings, "ADAPTERS_ENABLED", True)),
        checked_at=time.time(),
    )
    try:
        from app.services.adapters import locate

        report.bin_dir = locate.effective_bin_dir(settings)
    except Exception:  # noqa: BLE001
        report.bin_dir = ""
    try:
        report.python_bin = runner.python_bin(settings)
    except Exception:  # noqa: BLE001
        report.python_bin = ""

    if not report.adapters_enabled:
        report.duration_ms = int((time.perf_counter() - started) * 1000)
        return report

    timeout = float(getattr(settings, "PREFLIGHT_PROBE_TIMEOUT_SECONDS", 10) or 10)
    try:
        adapters = expected_adapters(settings)
        if not adapters:
            report.error = "注册表里没有适配器(适配层可能没被导入)"
            return report
        try:
            chosen = {adapter.name for adapter in registry.select(settings)}
        except Exception:  # noqa: BLE001 - 白名单解析失败不该挡住预检
            chosen = {adapter.name for adapter in adapters}
        triples = await asyncio.gather(
            *(_probe_one(a, settings, force=force, timeout=timeout) for a in adapters)
        )
    except Exception as exc:  # noqa: BLE001
        report.error = f"{type(exc).__name__}: {exc}"
        report.duration_ms = int((time.perf_counter() - started) * 1000)
        return report

    rows: List[PreflightRow] = []
    for adapter, info, elapsed in triples:
        rows.append(
            PreflightRow(
                name=adapter.name,
                capability=adapter.capability.value,
                route=adapter.route.value,
                plans=list(adapter.plans),
                enabled=adapter.name in chosen,
                available=bool(getattr(info, "ok", False)),
                path=getattr(info, "path", None),
                version=getattr(info, "version", None),
                reason=getattr(info, "reason", ""),
                duration_ms=elapsed,
            )
        )
    # 按"优先级降序 + 名字升序":和 `reconifyx tools` 同一套顺序,两张表能对着看
    by_name = {a.name: a for a in adapters}
    rows.sort(key=lambda r: (-(by_name[r.name].priority if r.name in by_name else 0), r.name))
    if depth:
        for row in rows:
            row.note = _depth_note(row)
    report.rows = rows
    report.duration_ms = int((time.perf_counter() - started) * 1000)
    return report


# ---------------------------------------------------------------------------
# 输出
# ---------------------------------------------------------------------------

Paint = Optional[Callable[[str, str], str]]


def _paint(paint: Paint) -> Callable[[str, str], str]:
    if paint is None:
        return lambda text, _level: text
    return paint


def display_width(text: str) -> int:
    """终端里这段文字占几列。

    中文占两列,`str.ljust` 按"字符数"补空格 —— 于是所有含中文的表头都比数据
    行短一截,看起来像列错位。项目里已有的几张表就有这个毛病(它们的表头第一列
    是中文、数据列是 ASCII,恰好蒙对了),这里顺手做对,新表就不用继承它。
    """
    import unicodedata

    return sum(2 if unicodedata.east_asian_width(ch) in "WF" else 1 for ch in text)


def _pad(text: str, width: int) -> str:
    """按**显示列宽**左对齐。颜色码不算宽度(所以染色要在补空格之后做)。"""
    return text + " " * max(0, width - display_width(text))


def summary_line(report: PreflightReport) -> str:
    """一行摘要,给启动横幅用。"""
    if not report.adapters_enabled:
        return "外部工具适配层已关闭(ADAPTERS_ENABLED=false),跳过预检"
    if report.error:
        return f"预检未完成:{report.error}"
    if not report.rows:
        return "预检没有探测到任何工具"
    return f"外部工具 {report.ready}/{report.total} 就绪"


def render(report: PreflightReport, paint: Paint = None, stream: Any = None) -> None:
    """把预检结果打成人能读的表。"""
    import sys

    out = stream if stream is not None else sys.stdout
    p = _paint(paint)

    print(file=out)
    print(p("  ── 启动预检 · " + summary_line(report), "bold"), file=out)

    if report.bin_dir:
        print(f"  工具目录 {report.bin_dir}", file=out)
    if report.python_bin and report.adapters_enabled:
        print(f"  解释器   {report.python_bin}", file=out)

    if not report.adapters_enabled or report.error or not report.rows:
        if report.error:
            print(p(f"  预检本身出错:{report.error}", "yellow"), file=out)
            print(p("  (这不等于工具没装 —— 扫描仍会尝试,只是「能不能用」要等第一次调用)", "dim"), file=out)
        print(file=out)
        return

    print(file=out)
    widths = (6, 14, 11, 11, 9)
    print(
        "  "
        + _pad("状态", widths[0])
        + _pad("工具", widths[1])
        + _pad("能力", widths[2])
        + _pad("版本", widths[3])
        + _pad("耗时", widths[4])
        + "说明",
        file=out,
    )
    for row in report.rows:
        # 状态格先补空格再染色:ANSI 转义序列会被 len() 算进宽度里
        mark = p(row.status, "green" if row.available else "yellow")
        status_cell = mark + " " * max(0, widths[0] - display_width(row.status))
        detail = row.note or ("" if row.available else row.reason)
        if row.available and not row.enabled:
            detail = detail or p("本次配置不会用到(路线/白名单限制)", "dim")
        print(
            "  "
            + status_cell
            + _pad(row.name, widths[1])
            + _pad(row.capability, widths[2])
            + _pad(str(row.version or "-"), widths[3])
            + _pad(f"{row.duration_ms}ms", widths[4])
            + detail,
            file=out,
        )

    print(file=out)
    if report.all_ready:
        print(p(f"  {report.ready}/{report.total} 全部就绪", "green"), file=out)
    else:
        print(
            p(
                f"  {report.ready}/{report.total} 就绪,缺 {len(report.missing)} 个"
                "(不影响启动:内置数据源不依赖它们)",
                "yellow",
            ),
            file=out,
        )
        for row in report.missing[:10]:
            print(f"    {row.name:<14}{p(row.reason, 'dim')}", file=out)

    slowest = report.slowest
    if slowest is not None and slowest.duration_ms >= _SLOW_MS:
        print(
            p(
                f"  预热完成:最慢 {slowest.name} {slowest.duration_ms}ms"
                "(首次调用要编译 .pyc / 解压模板;之后快得多)",
                "dim",
            ),
            file=out,
        )
    if report.skipped:
        print(
            p(
                "  不在清单里:"
                + ";".join(f"{item['name']}({item['why']})" for item in report.skipped),
                "dim",
            ),
            file=out,
        )
    if report.enabled_count() and report.enabled_count() < report.total:
        print(
            p(
                f"  注意:本次配置只会用到其中 {report.enabled_count()} 个"
                "(路线/白名单/计划档位决定,其余装了也不跑)",
                "dim",
            ),
            file=out,
        )
    print(file=out)


def to_dict(report: PreflightReport) -> Dict[str, Any]:
    """给 `--json` 和 `/api/preflight` 用的结构。"""
    return {
        "enabled": report.adapters_enabled,
        "ready": report.ready,
        "total": report.total,
        "all_ready": report.all_ready,
        "bin_dir": report.bin_dir,
        "python_bin": report.python_bin,
        "duration_ms": report.duration_ms,
        "checked_at": report.checked_at,
        "error": report.error,
        "skipped": report.skipped,
        "tools": [
            {
                "name": row.name,
                "capability": row.capability,
                "route": row.route,
                "enabled": row.enabled,
                "available": row.available,
                "version": row.version,
                "path": row.path,
                "reason": row.reason,
                "note": row.note,
                "duration_ms": row.duration_ms,
            }
            for row in report.rows
        ],
    }


def strict_failure(report: PreflightReport) -> str:
    """`--strict` 的结论:有问题返回一行错误说明,一切正常返回空串。

    单独抽出来是为了能被测:退出码是脚本唯一看得懂的结论,"缺工具要不要算失败"
    这件事一旦写错(比如把"预检自己出错"也当成"缺工具"),定时任务就会在没有任何
    人看的时候一直报错,或者一直沉默。
    """
    if report.error:
        return f"预检未完成:{report.error}"
    if not report.adapters_enabled:
        return ""
    missing = report.missing
    if missing:
        return f"缺 {len(missing)} 个外部工具:" + ", ".join(row.name for row in missing)
    return ""


def run_for_startup(settings: Any, paint: Paint = None) -> PreflightReport:
    """启动路径上的预检(同步、**永不抛异常**、顺带打印结果)。

    给 `launcher.serve()`(双击 exe / `serve`)和 CLI 的 `serve` 共用,免得两条
    启动路径给出两套行为 —— 那是本项目最容易反复踩的一类坑。

    预检本身出错(比如某个工具把版本探测卡死)只打印一行原因就继续启动:
    内置数据源不依赖这些工具,一个体检 bug 不该让整个程序起不来。反过来,
    把这类异常吞成"17 个工具全缺"才是真麻烦 —— 所以 `PreflightReport.error`
    和"缺失"是两个不同的字段,渲染时也分开说。
    """
    if not getattr(settings, "PREFLIGHT_ENABLED", True):
        print("  启动预检已关闭(PREFLIGHT_ENABLED=false),工具可用性将在第一次调用时才暴露")
        return PreflightReport(adapters_enabled=bool(getattr(settings, "ADAPTERS_ENABLED", True)))
    try:
        report = asyncio.run(run(settings))
    except Exception as exc:  # noqa: BLE001 - 体检失败不能挡住启动
        print(f"  启动预检未完成({type(exc).__name__}: {exc});继续启动")
        return PreflightReport(error=f"{type(exc).__name__}: {exc}")
    try:
        render(report, paint)
    except Exception as exc:  # noqa: BLE001 - 打印失败也不该影响启动
        print(f"  启动预检结果无法显示({type(exc).__name__}: {exc})")
    return report
