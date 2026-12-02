"""启动预检 —— 进主系统之前,先证明那 18 个外部工具真的能跑。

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
这 18 个都是**一次性命令行工具**:给目标、跑完、退出。它们没有常驻进程,所以
"先把它们启动起来"只能是"先把它们各跑一次"。这一次跑不是白跑:

- Go/Rust 工具的进程启动 + 版本打印是真实冷启动成本;
- Python 入口(SpiderFoot / theHarvester / wafw00f)第一次运行要编译 `.pyc`;
- 版本探测**同时**完成了身份校验 —— 这正是要证明的东西。

实测报告里会带上每个工具的耗时,把"第一次扫描为什么慢"提前变成可见的事实。
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

#: 18 个之外的另外两个适配器(gowitness / sn1per):**默认配置下不会运行**,不在预检清单里。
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
    #: 这一行取自磁盘缓存(二进制没变过),没有真的再跑一次
    cached: bool = False
    #: 这一行**实际探测**的时间戳。缓存行的 here 用的是上次真跑的时间 ——
    #: 否则每次启动都会把它刷新一遍,缓存就永远不会过期。
    checked_at: float = 0.0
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
    #: 有多少行直接来自磁盘缓存(没有真的执行)
    cached: int = 0
    #: 预检自身出错时的说明。"预检失败" 和 "没有工具" 必须能区分开 ——
    #: 否则一个异常会被读成 18 个工具全丢了。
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


def _depth_note(row: PreflightRow, settings: Any = None) -> str:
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
    if row.name == "spiderfoot":
        return _spiderfoot_note(settings)
    return ""


def _spiderfoot_note(settings: Any) -> str:
    """SpiderFoot 的模块清单是它唯一"配错了也不报错"的地方。

    配了会接触目标的模块本身不算错误(路线会自动变成主动、走授权闸),但用户必须
    知道:从这一刻起这个工具会真的向目标发包,而不是"只查第三方"。
    """
    if settings is None:
        return ""
    try:
        from app.services.adapters.spiderfoot_adapter import SpiderfootAdapter

        modules = SpiderfootAdapter._resolve_modules(settings)
        if not modules:
            return "SPIDERFOOT_MODULES 为空,跑完不会有任何产出(填模块名即可)"
        slow = [m for m in modules if m in SpiderfootAdapter.SLOW_MODULES]
        if slow:
            return (
                SpiderfootAdapter.SLOW_MODULES[slow[0]]
                + ";建议同时调大 ADAPTER_TIMEOUT_SECONDS"
            )
        unsafe = [m for m in modules if m not in SpiderfootAdapter.PASSIVE_MODULES]
        if unsafe:
            return (
                "这些模块会主动接触目标:"
                + ",".join(unsafe[:4])
                + "(已按主动路线处理,需要授权)"
            )
    except Exception:  # noqa: BLE001 - 读配置失败不该让整张表消失
        return ""
    return ""


# ---------------------------------------------------------------------------
# 探测
# ---------------------------------------------------------------------------


def expected_adapters(settings: Any) -> List[Any]:
    """应该就绪的那批适配器(默认 18 个)。**从注册表推导**,不写死名字。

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


# ---------------------------------------------------------------------------
# 磁盘缓存
#
# 为什么必须有这一层:探测要真的执行每个工具一次,而 SpiderFoot 是 Python 框架,
# 光 import 就要 2.7 秒 —— 整段预检因此约 3 秒。每次双击都付这个钱太贵,而
# "工具装完就不会变"是这个场景里最稳的假设。
#
# 缓存只收**已就绪**的行:它们的代价是一次真实 exec;"没装"的探测只是一次
# which(),便宜到不值得缓存 —— 也就避免"刚装好却还显示缺失"这种最烦的错。
# ---------------------------------------------------------------------------

_CACHE_FILE = "preflight-cache.json"


def _cache_path(settings: Any) -> Optional[Path]:
    """缓存文件:`<基准目录>/data/preflight-cache.json`(与历史库同一条规则)。"""
    try:
        from app.core.config import BASE_DIR

        return Path(BASE_DIR) / "data" / _CACHE_FILE
    except Exception:  # noqa: BLE001
        return None


def _load_cache(settings: Any) -> Dict[str, Dict[str, Any]]:
    path = _cache_path(settings)
    if path is None:
        return {}
    try:
        if not path.is_file():
            return {}
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    tools = payload.get("tools") if isinstance(payload, dict) else None
    return tools if isinstance(tools, dict) else {}


def _entry_valid(entry: Optional[Dict[str, Any]], ttl: float, now: float) -> bool:
    """缓存条目还能用吗:没超期、文件还在、大小与修改时间都没变。

    为什么要比 `size + mtime_ns`:"同一个路径换了个版本"是这里最可能的失效方式
    (升级工具、或把 1.0 换成 2.0)。只比路径的话,升级之后表里会一直显示**旧版本
    号**,而版本号恰恰是这张表最容易被信以为真的字段。
    """
    if not entry or not entry.get("ok") or ttl <= 0:
        return False
    try:
        if now - float(entry.get("checked_at", 0)) > ttl:
            return False
        raw_path = entry.get("path")
        if not raw_path:
            return False
        stat = os.stat(str(raw_path))
        return (
            int(stat.st_size) == int(entry.get("size", -1))
            and int(stat.st_mtime_ns) == int(entry.get("mtime_ns", -1))
        )
    except (OSError, TypeError, ValueError):
        return False


def _save_cache(settings: Any, rows: List[PreflightRow]) -> None:
    """把"就绪"的行写回缓存。**永不抛异常** —— 写不了只是下次慢一点。"""
    path = _cache_path(settings)
    if path is None:
        return
    now = time.time()
    tools: Dict[str, Any] = {}
    try:
        for row in rows:
            if not row.available or not row.path:
                continue
            stat = os.stat(row.path)
            tools[row.name] = {
                "path": row.path,
                "version": row.version,
                "reason": row.reason,
                "ok": True,
                "checked_at": float(row.checked_at or now),
                "size": int(stat.st_size),
                "mtime_ns": int(stat.st_mtime_ns),
            }
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(
            json.dumps({"version": 1, "tools": tools}, ensure_ascii=False),
            encoding="utf-8",
        )
        os.replace(tmp, path)
    except (OSError, TypeError, ValueError):
        return


def _seed_locate(adapter: Any, entry: Dict[str, Any], settings: Any) -> None:
    """把一条命中的磁盘缓存同步进 `locate` 的进程内缓存。**永不抛异常**。

    为什么值得多写这一段:预检与扫描用的是两套缓存(磁盘 / 进程内)。只写磁盘的
    后果是"启动刚验完 18 个工具,第一次扫描又全部重验一遍" —— 用户点下"开始扫描"
    之后先白等 4~5 秒,而且没有任何地方会告诉他这 5 秒花在什么上。
    """
    try:
        from app.services.adapters import locate

        locate.seed(
            adapter,
            path=str(entry.get("path") or ""),
            version=entry.get("version"),
            reason=str(entry.get("reason") or "ok"),
            settings=settings,
        )
    except Exception:  # noqa: BLE001
        return


async def run(
    settings: Any, *, force: bool = False, depth: bool = True
) -> PreflightReport:
    """跑一遍预检。**永不抛异常** —— 启动路径上一个异常比一张不完美的表更糟。

    `force=False`(默认)时优先用磁盘缓存:二进制没变过的工具不再执行一遍。
    这是启动路径该有的行为 —— 探测一次要 2~3 秒(SpiderFoot 的 import 占了大头),
    每次双击都付这个钱没有意义。`preflight --refresh` 强制重测。
    """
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
    ttl = float(getattr(settings, "PREFLIGHT_CACHE_TTL_SECONDS", 21600) or 0)
    cache = {} if force else _load_cache(settings)
    now = time.time()
    try:
        adapters = expected_adapters(settings)
        if not adapters:
            report.error = "注册表里没有适配器(适配层可能没被导入)"
            return report
        try:
            chosen = {adapter.name for adapter in registry.select(settings)}
        except Exception:  # noqa: BLE001 - 白名单解析失败不该挡住预检
            chosen = {adapter.name for adapter in adapters}

        # 命中缓存的直接跳过:**只有"已就绪"的工具才值得缓存**,因为探测它们的
        # 代价是一次真实的 exec(SpiderFoot 2.7 秒),而"没装"的探测只是一次
        # which(),便宜到没有缓存的必要 —— 也就不会出现"刚装好却还显示缺失"。
        usable: Dict[str, Dict[str, Any]] = {}
        pending: List[Any] = []
        for adapter in adapters:
            entry = cache.get(adapter.name)
            if _entry_valid(entry, ttl, now):
                usable[adapter.name] = entry
            else:
                pending.append(adapter)

        triples = (
            await asyncio.gather(
                *(_probe_one(a, settings, force=force, timeout=timeout) for a in pending)
            )
            if pending
            else []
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
                checked_at=now,
            )
        )
    for adapter in adapters:
        entry = usable.get(adapter.name)
        if entry is None:
            continue
        # 顺手播种:把"这份磁盘缓存已经验证过的工具身份"塞进 locate 的进程内缓存。
        # 不这么做的话,启动刚证明"18 个工具都能跑",第一次扫描还要再 exec 一遍
        # 版本探测(实测 4~5 秒),而那正是用户点"开始扫描"之后等的第一段时间。
        _seed_locate(adapter, entry, settings)
        rows.append(
            PreflightRow(
                name=adapter.name,
                capability=adapter.capability.value,
                route=adapter.route.value,
                plans=list(adapter.plans),
                enabled=adapter.name in chosen,
                available=True,
                path=entry.get("path"),
                version=entry.get("version"),
                reason=entry.get("reason") or "ok",
                duration_ms=0,
                cached=True,
                checked_at=float(entry.get("checked_at", 0) or 0),
            )
        )
    report.cached = len(usable)

    # 按"优先级降序 + 名字升序":和 `reconifyx tools` 同一套顺序,两张表能对着看
    by_name = {a.name: a for a in adapters}
    rows.sort(key=lambda r: (-(by_name[r.name].priority if r.name in by_name else 0), r.name))
    if depth:
        for row in rows:
            row.note = _depth_note(row, settings)
    report.rows = rows
    if ttl > 0:
        _save_cache(settings, rows)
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
            + _pad("缓存" if row.cached else f"{row.duration_ms}ms", widths[4])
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
    if report.cached:
        print(
            p(
                f"  其中 {report.cached}/{report.total} 行来自缓存(二进制没变过);"
                "`preflight --refresh` 强制重测",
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
        "cached": report.cached,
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
                "cached": row.cached,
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
    把这类异常吞成"18 个工具全缺"才是真麻烦 —— 所以 `PreflightReport.error`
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
