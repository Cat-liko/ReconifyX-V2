"""适配器契约层 —— 规定"一个外部工具怎么被调用、怎么回话"的唯一标准。

为什么要有这一层
----------------
直接把 `subprocess.run("subfinder ...")` 写进 `main.py` 会带来四类事故,而且都会在
线上才暴露:

  1. **挂住整条管线**:外部工具卡住不返回,`discover()` 永不完成,API 一直 500。
  2. **吐爆内存**:一个畸形输出能让进程吐几个 GB,`check_output` 会先吃光内存。
  3. **污染 schema**:工具的原始字段名各不相同(`host` / `name` / `input` /
     `domain`),直接塞进 `ScanData` 会让 `extra="forbid"` 全部报错,或者更糟 ——
     静默丢掉。
  4. **编码错乱**:中文 Windows 上,Python 写的工具默认 cp936 输出,混进 UTF-8 解析器。

所以本模块把"调用"抽象成一个**模板方法**:子类只写 `_build_argv`(怎么调)和
`_parse`(怎么读),超时/限额/进程回收/环境净化/异常兜底全部由 `BaseAdapter.run()`
一次写对。

三态语义(全层最容易写错的地方)
------------------------------
把"失败"拆成三种,因为它们对用户的意义完全不同:

    ok=True,  skipped=False, degraded=False   正常产出
    ok=False, skipped=False, degraded=True    跑了但结果不可信(超时/崩溃/解析失败/截断)
    ok=False, skipped=True,  degraded=False   根本没跑(未启用/没装/需要 root)

"没装工具"**不算** degraded。默认配置下用户没装 subfinder 是常态;如果那算降级,
每次 Basic 扫描都会 `degraded=true`,而 `degraded` 在本项目里意味着"骨干数据源全挂、
子域名可能严重缺失"。把两者混在一起,`degraded` 这个信号就废了 —— 用户会开始
无意识地忽略它。宁可少一个信号,不能弄脏已有的信号。

`run()` 永不抛异常
------------------
适配器是"增强",它挂掉不能让一次扫描 500。基类统一兜底,子类不需要重复写 try/except。
"""

import enum
import time
from dataclasses import dataclass, field
from typing import Any, ClassVar, Dict, List, Optional, Sequence, Tuple

from pydantic import BaseModel, ConfigDict, Field

# ---------------------------------------------------------------------------
# 枚举:能力与路线
# ---------------------------------------------------------------------------

#: 一条观测最多带多少个指纹 / 端口 / URL。外部工具会给出离谱的值(某站点 600 个
#: 端口、某 WAF 页 200 个 tech),不设上限会让一份 JSON 涨到几十 MB。
MAX_PRODUCTS = 40
MAX_PORTS = 512
MAX_URLS = 32

#: 会以环境变量形式注入子进程的 API key 名单。和 `runner._KEY_ENV_NAMES` 保持一致 ——
#: 那边负责"从 os.environ 继承",这边负责"从 Settings(.env)注入",两边都不为空才算通。
_API_KEY_ENV_NAMES = (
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
    "PDCP_API_KEY",
)


class Capability(str, enum.Enum):
    """适配器覆盖的能力。合并层按能力决定"这条观测该并到哪里去"。"""

    SUBDOMAIN = "subdomain"      # 被动子域名发现
    DNS = "dns"                  # 解析 / 被动 DNS 记忆 / 证书 SAN 反推
    TLS = "tls"                  # 证书情报(含 SAN 子域扩张)
    PORT = "port"                # 端口与协议
    HTTP = "http"                # 存活探测
    TECH = "tech"                # 技术指纹
    URL = "url"                  # 历史 URL / 爬取
    OSINT = "osint"              # 邮箱 / 组织 / 泄露线索
    TAKEOVER = "takeover"        # 子域名接管信号
    WAF = "waf"                  # WAF 识别
    SCREENSHOT = "screenshot"    # 截图存证
    ORCHESTRATE = "orchestrate"  # 编排型(内部再调多个工具)


class Route(str, enum.Enum):
    """工具的曝光面。

    "被动/主动"是用户语言,实现上分三档 —— 因为"被动"这个词在安全圈被滥用得厉害,
    说清楚比说好听重要:

        PASSIVE  一个包都不打目标。只查第三方库 / 证书日志 / 搜索引擎。
                 第三方 API 运营方看得见我们,目标看不见。
        DNS      只发 DNS 查询:目标的**权威 NS** 能看到递归解析器出口 IP,
                 但看不到任何 TCP 连接。当前只有 dnsx,而且它只解析**我们已经知道
                 的**名字(没有 wordlist,不是字典爆破)—— 与"在浏览器里访问一下
                 这个域名"同级,所以它不属于授权闸的对象(见 scope.py 的边界说明)。
        ACTIVE   TCP/UDP 直连目标主机。目标的 WAF / IDS / 运维看得一清二楚。

    用户侧只有两个开关(`ADAPTER_ROUTE=passive|both`),DNS 档默认随 passive 一起跑。
    tlsx 在 1.1.3 从 DNS 档挪到了 ACTIVE 档:它拿数据的方式是 443 端口握手,
    不是 DNS 查询,"结果只是元数据"不能成为豁免一次 TCP 连接的理由。
    """

    PASSIVE = "passive"
    DNS = "dns"
    ACTIVE = "active"

    @property
    def is_passive_band(self) -> bool:
        """是否属于"被动路线"(零 TCP 连接)。"""
        return self in (Route.PASSIVE, Route.DNS)


# ---------------------------------------------------------------------------
# 统一的观测模型
# ---------------------------------------------------------------------------


class AdapterObservation(BaseModel):
    """标准化后的"一条资产" —— 所有工具输出的共同归宿。

    刻意扁平、可选字段多:不同工具能给出的信息量差一个数量级(subfinder 只知道一个
    域名,httpx 能给出 URL + 状态码 + 指纹 + CDN)。`host` 必填是因为合并层用它做
    join 键 —— 一个工具就算只贡献"这个域名存在"也是有价值的一比特,不该因为
    "字段不全"被丢掉。
    """

    model_config = ConfigDict(extra="forbid")

    host: str = Field(..., description="FQDN 或裸 IP(已小写、去尾点、剥通配符与端口)")
    kind: str = Field(
        "subdomain",
        description="subdomain / ip / endpoint / url / email —— 合并层据此分流",
    )
    ip: Optional[str] = Field(None, description="解析到的 IP(工具给出时)")
    ports: List[int] = Field(default_factory=list, description="开放端口")
    products: List[str] = Field(
        default_factory=list,
        description="技术 / 产品指纹。httpx tech、whatweb、FOFA products 在这里同义",
    )
    urls: List[str] = Field(default_factory=list, description="该 host 上的完整 URL")
    cnames: List[str] = Field(default_factory=list, description="CNAME 目标")
    title: Optional[str] = Field(None, description="页面 <title>(截断)")
    server: Optional[str] = None
    status_code: Optional[int] = None
    emails: List[str] = Field(default_factory=list, description="OSINT 源给出的邮箱")
    detail: Dict[str, Any] = Field(
        default_factory=dict,
        description="工具特有、但不进 schema 的上下文(如 naabu 的 tls 标记、nmap 的版本串)",
    )

    def clamp(self) -> "AdapterObservation":
        """就地裁掉离谱长的列表。外部输入不可信,这里是最后一道长度闸。"""
        if len(self.products) > MAX_PRODUCTS:
            self.products = self.products[:MAX_PRODUCTS]
        if len(self.ports) > MAX_PORTS:
            self.ports = self.ports[:MAX_PORTS]
        if len(self.urls) > MAX_URLS:
            self.urls = self.urls[:MAX_URLS]
        return self


class AdapterResult(BaseModel):
    """一次外部工具调用的完整结果(也是唯一会进报告的对象)。

    规范要求的四字段是 `results` / `degraded` / `degraded_reason` / `source_name`;
    实际字段更多,因为**可观测性是这个工具的核心卖点**(见 docs/DESIGN.md §5):
    用户必须能一眼看出"这份报告里哪些数字来自外部工具、哪些工具挂了、为什么"。
    """

    model_config = ConfigDict(extra="forbid")

    source_name: str = Field(..., description="适配器名,如 subfinder")
    capability: str = Field(..., description="Capability 的 value")
    route: str = Field(..., description="Route 的 value")

    ok: bool = Field(True, description="本次是否真的产出了可解析数据")
    skipped: bool = Field(False, description="根本没跑(未启用 / 没装 / 需要 root)")
    degraded: bool = Field(False, description="跑了但结果不可信(超时/崩溃/解析失败/截断)")
    degraded_reason: Optional[str] = Field(None, description="降级或跳过的具体原因(英文)")

    results: List[AdapterObservation] = Field(
        default_factory=list, description="标准化后的资产列表"
    )
    records: int = Field(0, description="解析出的原始记录数(可能大于 results,因过滤)")

    duration_ms: int = Field(0, description="实际耗时(毫秒)")
    tool_version: Optional[str] = None
    source_path: Optional[str] = Field(None, description="实际调用的二进制绝对路径")
    argv: List[str] = Field(default_factory=list, description="实际命令行(不含任何 key)")
    stderr_tail: str = Field("", description="stderr 末段,给'为什么失败'提供线索")
    #: 只表示 **stdout 触发 ADAPTER_MAX_OUTPUT_BYTES**。stderr 有自己的 64 KiB
    #: 诊断预算,超了不算"输出超标"(见 stderr_truncated) —— 把两者混在一起,
    #: 报告就会把"工具话多"说成"工具吐了 32 MiB",而那句话会让人去查一个不存在的
    #: 内存问题。
    truncated: bool = Field(False, description="stdout 触发 ADAPTER_MAX_OUTPUT_BYTES 被截断")
    stderr_truncated: bool = Field(
        False, description="stderr 触发 64 KiB 诊断预算(只丢 stderr 尾部,进程未被杀)"
    )
    notes: List[str] = Field(default_factory=list, description="人读补充说明")

    @property
    def count(self) -> int:
        return len(self.results)

    @classmethod
    def skipped_result(
        cls,
        source_name: str,
        capability: str,
        route: str,
        reason: str,
        *,
        notes: Optional[List[str]] = None,
        duration_ms: int = 0,
    ) -> "AdapterResult":
        return cls(
            source_name=source_name,
            capability=capability,
            route=route,
            ok=False,
            skipped=True,
            degraded=False,
            degraded_reason=reason,
            notes=notes or [],
            duration_ms=duration_ms,
        )

    @classmethod
    def failed_result(
        cls,
        source_name: str,
        capability: str,
        route: str,
        reason: str,
        *,
        stderr_tail: str = "",
        argv: Optional[Sequence[str]] = None,
        duration_ms: int = 0,
        truncated: bool = False,
        stderr_truncated: bool = False,
        tool_version: Optional[str] = None,
        source_path: Optional[str] = None,
        results: Optional[List[AdapterObservation]] = None,
        notes: Optional[List[str]] = None,
    ) -> "AdapterResult":
        """构造一条"跑了但没跑好"的结果。

        `results` / `notes` 是给**超时抢救**用的:进程确实没跑完(`ok=False`、
        `degraded=True`),但它被杀之前已经吐出来的记录仍然是有效证据,不该跟着
        进程一起被丢掉 —— `parsers` 里那几处"容忍截断"的逻辑全是为这个场景写的。
        """
        salvaged = list(results or [])
        return cls(
            source_name=source_name,
            capability=capability,
            route=route,
            ok=False,
            skipped=False,
            degraded=True,
            degraded_reason=reason,
            results=salvaged,
            records=len(salvaged),
            stderr_tail=(stderr_tail or "")[-2048:],
            argv=list(argv or []),
            duration_ms=duration_ms,
            truncated=truncated,
            stderr_truncated=stderr_truncated,
            tool_version=tool_version,
            source_path=source_path,
            notes=list(notes or []),
        )


class AdapterSkip(Exception):
    """在 `_build_argv` 里主动请求"跳过本次调用"。

    典型场景:目标数少于该工具能接受的最小批量、或者本机缺少必需的 API key。
    这不是失败,基类会转成 `skipped_result`,不污染 degraded。
    """


# ---------------------------------------------------------------------------
# 调用参数
# ---------------------------------------------------------------------------


@dataclass
class AdapterOptions:
    """一次适配器调用的上下文。

    刻意用 dataclass 而不是 pydantic:它只在内存里流转、从不出现在响应里,
    不需要校验与序列化开销。

    `targets` 是"已经发现的主机清单" —— httpx / naabu / nuclei 这类工具的价值
    全在于批量喂入,它们对单个域名做单点探测远不如自研的 probe_service。
    """

    domain: str
    targets: List[str] = field(default_factory=list)
    band: str = "basic"              # basic / pro / ultra
    deep: bool = False               # 深度模式(Ultra / --deep)
    max_targets: int = 2000
    rate_limit: int = 50
    extra: Dict[str, Any] = field(default_factory=dict)

    def seed_targets(self) -> List[str]:
        """喂给批量工具的目标列表:去空、去重、限量、保持稳定顺序。

        稳定顺序很重要:限量截断之后如果顺序随机,"这次比上次少扫了 200 个"就会变成
        每次都不同的噪声,diff 就废了。
        """
        seen: set[str] = set()
        out: List[str] = []
        for raw in self.targets or []:
            host = (raw or "").strip().lower()
            if not host or host in seen:
                continue
            seen.add(host)
            out.append(host)
            if len(out) >= max(1, self.max_targets):
                break
        if not out:
            out = [self.domain]
        return out


# ---------------------------------------------------------------------------
# 基类
# ---------------------------------------------------------------------------


class BaseAdapter:
    """外部工具的基类。子类只实现 `_build_argv` 与 `_parse`。

    类属性说明(全部可在子类覆盖):

        name            适配器名,同时是 `AdapterResult.source_name`
        capability      能力,合并层按它分流
        route           曝光面,决定是否需要 `ADAPTER_ACTIVE_ENABLED`
        binary          可执行文件名(不是路径)
        version_argvs   探测版本用的参数组,按顺序尝试直到抠出版本号
        version_regex   从版本输出里抠版本号的正则
        fingerprint     版本输出里**必须**出现的特征正则。用于识别"同名但不同程序"

        plans           在哪些计划里启用。默认全部
        priority        重合能力时谁说了算(见 docs/ADAPTERS.md §8)
        timeout         单次调用超时(秒);0 = 用 ADAPTER_TIMEOUT_SECONDS
        needs_root      是否必须 root / 管理员(Windows 上级 SYN 扫描等)
        requires_api_key Settings 字段名;非空时该字段为空即跳过
        writes_file     结果是否必须从文件读(而非 stdout)
    """

    name: ClassVar[str] = ""
    capability: ClassVar[Capability] = Capability.SUBDOMAIN
    route: ClassVar[Route] = Route.PASSIVE

    binary: ClassVar[str] = ""
    #: 按顺序尝试,直到某个参数组的输出里能抠出版本号。
    #: 不同工具/不同版本对 `-version` / `--version` / `-v` 的支持很不一致
    #: (`nmap` 只认 `--version`,`findomain` 的 `-v` 是 verbose,版本是 `-V`),
    #: 逐个试比猜一个稳。
    version_argvs: ClassVar[Tuple[Tuple[str, ...], ...]] = (
        ("-version",),
        ("--version",),
        ("-v",),
        ("-h",),
    )
    version_regex: ClassVar[str] = r"v?(\d+\.\d+(?:\.\d+)?)"
    fingerprint: ClassVar[str] = ""
    #: 工具是否提供版本号。`assetfinder` 整个 flag 面只有一个 `--subs-only`,
    #: 没有 `-version`,硬要求版本号会把它永远判成"不可用"。
    #: 置 False 时只校验"二进制存在",并在 `probe` 里如实标注"未做身份校验"。
    requires_version: ClassVar[bool] = True

    plans: ClassVar[Tuple[str, ...]] = ("basic", "pro", "ultra")
    priority: ClassVar[int] = 50
    timeout: ClassVar[float] = 0.0
    needs_root: ClassVar[bool] = False
    requires_api_key: ClassVar[str] = ""
    writes_file: ClassVar[bool] = False

    #: 官方安装命令 —— 二进制缺失时原样告诉用户,别让人去猜
    install_hint: ClassVar[str] = ""

    def __init__(self, settings: Any) -> None:
        self._settings = settings
        # 实例级 route 覆盖:像 naabu 的 `-passive`(shodan internetdb)是**零包**
        # 的纯第三方查询,同一个二进制在不同配置下曝光面完全不同。
        # 子类可以在 __init__ 里改 self.route 来反映真实曝光面。
        self.route = type(self).route
        # 由 run() 在调用 _build_argv 之前填好,供需要按版本分支的适配器使用
        # (amass v4 与 v5 的枚举参数是两套完全不同的契约)。
        self._tool_version: Optional[str] = None
        self._tool_path: Optional[str] = None

    # -- 供子类实现 -------------------------------------------------------

    def _build_argv(
        self, target: str, options: AdapterOptions, binary: str, workdir: str
    ) -> List[str]:
        """构造命令行。严禁 `shell=True`,必须返回 argv 列表。

        需要写文件的工具把路径拼到 `workdir` 里(基类会给一个一次性临时目录),
        然后在 `_collect_output` 里读回来。
        """
        raise NotImplementedError

    def _parse(self, output: str, target: str, options: AdapterOptions) -> List[AdapterObservation]:
        """解析工具输出。解析失败直接抛异常,基类会转成 degraded。"""
        raise NotImplementedError

    # -- 可选覆盖 ---------------------------------------------------------

    def _collect_output(self, stdout: str, workdir: str) -> str:
        """默认取 stdout。写文件的工具覆盖它,从 `workdir` 读结果。"""
        return stdout

    def _env_extra(self) -> Dict[str, str]:
        """要额外注入子进程的环境变量(API key 走这里,**永不进 argv**)。

        argv 会进日志、进 `AdapterResult.argv`、进报错信息 —— 把 key 放 argv 等于
        把 key 写进磁盘和屏幕。

        默认实现把 Settings 里的 key 字段与同名环境变量合并后注入。子类可以覆盖
        (SpiderFoot 会用 `SPIDERFOOT_DATA` 把它的 SQLite 库指进一次性目录)。
        """
        import os

        out: Dict[str, str] = {}
        for name in _API_KEY_ENV_NAMES:
            value = str(getattr(self._settings, name, "") or "").strip()
            if not value:
                value = str(os.environ.get(name, "") or "").strip()
            if value:
                out[name] = value
        return out

    def is_available(self, options: Optional[AdapterOptions] = None) -> bool:
        """配置层面是否启用。二进制是否存在由 runner/locate 判定。"""
        return True

    def _preflight(self, options: AdapterOptions) -> None:
        """执行前的最后检查。不满足就 `raise AdapterSkip(...)`。"""
        return None

    def _post_check(self, output: str, result: "AdapterResult") -> None:
        """执行后的收尾体检(**默认什么都不做**)。

        给"参数被工具整体拒收、但退出码是 0、输出里也没有可解析内容"这一类失败
        一个落脚点:子类可以就地把它标成 degraded,让报告说出真正的原因。
        只读 `result`,想改就改 —— 返回值被忽略。
        """
        return None

    # -- 固定流程 ---------------------------------------------------------

    async def run(self, target: str, options: AdapterOptions) -> AdapterResult:
        """模板方法。**永不抛异常** —— 任何问题都变成 skipped / degraded 结果。"""
        from app.services.adapters import locate, runner

        started = time.perf_counter()
        base_kwargs = {
            "source_name": self.name,
            "capability": self.capability.value,
            "route": self.route.value,
        }

        def elapsed() -> int:
            return int((time.perf_counter() - started) * 1000)

        # ---- 1) 硬闸:主动扫描总闸 / 授权范围 / root / API key ----
        try:
            reason = self._gate_reason(target)
        except Exception:  # noqa: BLE001 - 闸门自身出错不能炸管线
            reason = "adapter gate raised; skipped"
        if reason:
            return AdapterResult.skipped_result(
                **base_kwargs, reason=reason, duration_ms=elapsed()
            )

        # ---- 2) 定位 + 指纹 ----
        info = await locate.resolve(
            self.name,
            settings=self._settings,
            binary=self.binary,
            version_argv=self.version_argvs,
            version_regex=self.version_regex,
            fingerprint=self.fingerprint,
            requires_version=self.requires_version,
        )
        if not info.ok:
            notes = [self.install_hint] if self.install_hint else []
            return AdapterResult.skipped_result(
                **base_kwargs, reason=info.reason, notes=notes, duration_ms=elapsed()
            )
        self._tool_version = info.version
        self._tool_path = info.path

        # ---- 3) 建 argv(含一次性临时目录) ----
        workdir = runner.make_workdir()
        try:
            try:
                self._preflight(options)
                argv = self._build_argv(target, options, info.path or self.binary, workdir)
            except AdapterSkip as exc:
                return AdapterResult.skipped_result(
                    **base_kwargs, reason=str(exc), duration_ms=elapsed()
                )
            except Exception as exc:  # noqa: BLE001 - 构造命令失败=适配器自身 bug
                return AdapterResult.failed_result(
                    **base_kwargs,
                    reason=f"failed to build command line: {type(exc).__name__}: {exc}",
                    duration_ms=elapsed(),
                    tool_version=info.version,
                    source_path=info.path,
                )
            if not argv:
                return AdapterResult.failed_result(
                    **base_kwargs,
                    reason="empty argv",
                    duration_ms=elapsed(),
                    tool_version=info.version,
                    source_path=info.path,
                )

            # ---- 4) 执行(超时 / 输出上限 / 进程树回收) ----
            timeout = self.timeout or float(
                getattr(self._settings, "ADAPTER_TIMEOUT_SECONDS", 120.0)
            )
            max_bytes = int(
                getattr(self._settings, "ADAPTER_MAX_OUTPUT_BYTES", 32 * 1024 * 1024)
            )
            cmd = await runner.execute(
                argv,
                timeout=timeout,
                max_bytes=max_bytes,
                cwd=workdir,
                env_extra=self._env_extra(),
                # .env 里的 ADAPTER_BIN_DIR 只存在于 Settings,不在 os.environ 里;
                # 不传下去的话,子进程 PATH 少一段(见 runner._build_env 的说明)。
                settings=self._settings,
            )

            # ---- 5) 收集输出(写文件的工具在这里读回来) ----
            try:
                output = self._collect_output(cmd.stdout, workdir)
            except Exception as exc:  # noqa: BLE001
                return AdapterResult.failed_result(
                    **base_kwargs,
                    reason=f"failed to read output file: {type(exc).__name__}",
                    stderr_tail=cmd.stderr,
                    argv=argv,
                    duration_ms=elapsed(),
                    truncated=cmd.truncated,
                    stderr_truncated=cmd.stderr_truncated,
                    tool_version=info.version,
                    source_path=info.path,
                )

            # ---- 6) 解析 ----
            # 注意顺序:**先解析,再判超时**。超时不等于"什么都没有拿到":nmap 被
            # 超时杀掉时 XML 没有 `</nmaprun>`,whatweb 的 JSON 数组没有结尾 ——
            # `parsers` 里专门为这两种形态写了抢救逻辑,但我们以前在超时就
            # `return failed_result(...)` 了,那些逻辑成了永不可达的死代码。
            parse_error: Optional[str] = None
            try:
                observations = self._parse(output, target, options) or []
            except Exception as exc:  # noqa: BLE001 - 畸形输出不该拖垮扫描
                observations = []
                parse_error = f"failed to parse output: {type(exc).__name__}: {exc}"

            observations = [o.clamp() for o in observations if o and o.host]

            if cmd.timed_out:
                # 保持 ok=False(工具确实没跑完,不能当成功源),但把已经产出的记录
                # 带回去 —— 这些记录与被杀掉的进程无关,它们已经在内存里了。
                notes = []
                if observations:
                    notes.append(
                        f"timed out after {timeout:g}s; kept {len(observations)} "
                        "record(s) already produced"
                    )
                return AdapterResult.failed_result(
                    **base_kwargs,
                    reason=f"timed out after {timeout:g}s",
                    stderr_tail=cmd.stderr or output[:2048],
                    argv=argv,
                    duration_ms=elapsed(),
                    truncated=cmd.truncated,
                    stderr_truncated=cmd.stderr_truncated,
                    tool_version=info.version,
                    source_path=info.path,
                    results=observations,
                    notes=notes,
                )
            if cmd.error:
                return AdapterResult.failed_result(
                    **base_kwargs,
                    reason=cmd.error,
                    stderr_tail=cmd.stderr,
                    argv=argv,
                    duration_ms=elapsed(),
                    truncated=cmd.truncated,
                    stderr_truncated=cmd.stderr_truncated,
                    tool_version=info.version,
                    source_path=info.path,
                )
            if parse_error is not None:
                return AdapterResult.failed_result(
                    **base_kwargs,
                    reason=parse_error,
                    stderr_tail=cmd.stderr or output[:2048],
                    argv=argv,
                    duration_ms=elapsed(),
                    truncated=cmd.truncated,
                    stderr_truncated=cmd.stderr_truncated,
                    tool_version=info.version,
                    source_path=info.path,
                )

            # ---- 7) 组装 ----
            # 退出码非 0 但有产出(some tools 用 1 表示 "no results"):接受产出,
            # 只记 note。没产出且退出码非 0 才算降级。
            notes: List[str] = []
            if cmd.returncode not in (0, None) and observations:
                notes.append(f"exit code {cmd.returncode} but parsed {len(observations)} records")
            if cmd.truncated:
                notes.append(f"stdout exceeded {max_bytes} bytes; tail dropped")
            if cmd.stderr_truncated:
                # 说清楚这是 **stderr**:它不影响产出,只影响"为什么失败"的线索量。
                # 以前这里会把 64 KiB stderr 写成 32 MiB stdout 超标,把人引向内存问题。
                notes.append(
                    "stderr exceeded its 64 KiB diagnostic budget; only the first part "
                    "is kept (the tool itself was not killed)"
                )

            degraded = False
            reason = None
            if not observations:
                if cmd.returncode not in (0, None):
                    degraded = True
                    reason = f"exit code {cmd.returncode} with no parsable output"
                elif cmd.truncated:
                    degraded = True
                    reason = f"output exceeded {max_bytes} bytes and nothing parsable was kept"
                else:
                    notes.append("no records found (normal for small or quiet targets)")

            result = AdapterResult(
                **base_kwargs,
                ok=bool(observations),
                skipped=False,
                degraded=degraded,
                degraded_reason=reason,
                results=observations,
                records=len(observations),
                duration_ms=elapsed(),
                tool_version=info.version,
                source_path=info.path,
                argv=argv,
                stderr_tail=(cmd.stderr or "")[-2048:],
                truncated=cmd.truncated,
                stderr_truncated=cmd.stderr_truncated,
                notes=notes,
            )
            # ---- 8) 收尾体检(可选)----
            # 有一类失败**带着 0 条产出、退出码 0、stderr 干净**:参数被工具整体拒收
            # (sherlock 的 "Desired sites not found" 就是这样 —— 一个站名写错就一个站
            # 都不查)。这不属于"解析失败",也不能让它安静地变成 "ok · 0 条"。
            # 钩子放在这里而不是塞进每个 _parse:解析器只管"输出里有什么"。
            try:
                self._post_check(output, result)
            except Exception:  # noqa: BLE001 - 体检自身出错不能盖掉真正的结果
                pass
            return result
        finally:
            runner.drop_workdir(workdir)

    # -- 内部 -------------------------------------------------------------

    def _gate_reason(self, target: Optional[str] = None) -> Optional[str]:
        """返回跳过原因;None 表示可以继续。

        `target` 只有主动路线用得上 —— 被动工具不需要知道目标归属,
        主动工具必须知道"这一下要打在谁身上、那个人允不允许"。
        """
        settings = self._settings

        # 适配器自己的开关(gowitness 需要同意下载浏览器、sn1per 需要显式启用)。
        # 注册表的 select() 已经过滤过一次,这里是第二道 —— 直接调用 run() 的路径
        # (测试、或未来某个脚本)也不该绕过用户明确关掉的东西。
        if not self.is_available():
            return "disabled by its own adapter setting"

        # 主动路线:两道闸,回答两个不同的问题。
        #   1) 运营者想不想主动扫描?(偏好)
        #   2) 这个目标归不归他管?(法律边界)
        # 合成一个开关一定会错 —— 偏好不该覆盖边界,见 scope.py 的说明。
        #
        # 这里是**第二道**。第一道在阶段入口(`scope.active_verdict`,由
        # main 的 Pro/Ultra 调用):不通过就整段不跑,连自研探活一起停。
        # 留这一道是为了防"绕过管线直接调 adapter.run()"的路径(测试、脚本、
        # 以后新增的入口),不是重复劳动。
        if self.route is Route.ACTIVE:
            if not getattr(settings, "ADAPTER_ACTIVE_ENABLED", False):
                return "active route disabled (set ADAPTER_ACTIVE_ENABLED=true)"
            from app.services.adapters import scope

            scope_reason = scope.active_scope_reason(settings, target or "")
            if scope_reason:
                return scope_reason

        if self.needs_root:
            if getattr(settings, "ADAPTER_SAFE_MODE", True) and not getattr(
                settings, "ADAPTER_ALLOW_ROOT_ACTIVE", False
            ):
                return "needs raw socket / root; blocked by ADAPTER_SAFE_MODE"
            if not runner_is_admin():
                return "needs root/administrator privileges"

        if self.requires_api_key:
            if not (getattr(settings, self.requires_api_key, "") or "").strip():
                return f"requires {self.requires_api_key} (not configured)"

        return None


def runner_is_admin() -> bool:
    """当前进程是否 root / 管理员。只用于"需要 raw socket"的工具闸门。"""
    try:
        import os

        if os.name == "nt":
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        return os.geteuid() == 0  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - 判定不了就当没有权限,结论更保守
        return False
