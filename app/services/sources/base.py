"""被动数据源的统一契约 —— 一个源一个文件,全部遵守 `PassiveSource`。

为什么要单独成一层
------------------
1.0 只有三个源(crt.sh / CertSpotter / FOFA),它们挤在 `basic.py` 里没问题。
1.1.1 起有十几个 —— 再挤在一个文件里,改一个源就要重新读懂另外十几个,
而且每个人解析 JSON 的方式都会悄悄漂移(有的清洗 host,有的不清洗;有的
自己判归属,有的不判),最后"某个源总能带进来别人的域名"这种 bug 没人查得出。

所以这里把契约钉死,把差异限制在**一个方法**里:

    class FooSource(PassiveSource):
        name = "foo"
        async def fetch(self, client, domain, settings) -> SourceResult:
            ...

这个层**只负责"取回并解析"**,不负责:
  - 清洗与归属校验(由 `basic.discover` 统一做,一处规则胜过多处);
  - 并发调度(由 `basic.discover` 的 `asyncio.gather` 统一做);
  - degraded 判定(骨干源名单也在 `basic.discover`,与这里无关)。

三个必须遵守的约定(违反任何一条都会让整层失去意义):

  1. **`fetch()` 永不抛异常**。任何失败都返回 `finalize(ok=False, detail=...)`。
     一个源挂了不该让 Basic 扫描 500 —— 这跟适配层的规矩是同一条。
  2. **detail 里绝不写 URL / query / API key**。异常信息里常常带完整 URL
     (httpx 会拼上 ?key=...),只记录 `type(exc).__name__` 或者一句人话。
  3. **必须限流**。返回前用 `cap_for(settings)` 截断(边解析边判,别先收完再截),
     否则泛解析域名能把一次 Basic 扫描撑成 MB 级 JSON。

为什么新源一个都不算"骨干"
--------------------------
`degraded` 在本项目里只有一个含义:**证书透明度骨干源全挂,子域清单可能严重
缺失**。新加的这些源覆盖都偏窄(Shodan 只看被扫过的 IP、Wayback 只看被爬过的
页面),让 12 个窄源去担保"结果完整",等于把这个信号变成"总有几源是好的"。
宁可让 degraded 保持稀少而可信。
"""

from typing import Any, ClassVar, Dict, Iterable, List, Optional, Set, Tuple

from app.schemas.scan import SourceHealth


def clean_host(value: str) -> str:
    """把各源五花八门的主机名写法归一成小写裸主机名。

    做四件事:去空白、转小写、去尾部根点、剥通配符前缀。
    **不做**归属校验 —— 那是 `basic.discover` 的活。这里只是让后续的
    set 去重与排序不会因为大小写/尾点差异把同一个主机算成两个。
    """
    host = (value or "").strip().lower().rstrip(".")
    if host.startswith("*."):
        host = host[2:]
    return host


def cap_for(settings: Any) -> int:
    """单源最多采纳多少条主机名(见 Settings.PASSIVE_MAX_RESULTS_PER_SOURCE)。"""
    try:
        return max(1, int(getattr(settings, "PASSIVE_MAX_RESULTS_PER_SOURCE", 3000) or 3000))
    except (TypeError, ValueError):
        return 3000


def parse_source_list(raw: Any) -> Optional[Set[str]]:
    """解析 `PASSIVE_EXTRA_SOURCES`。

    返回 `None` 表示 auto(能跑的都跑),空集合表示 none(一个都不跑)。
    这个 None / empty 的区分和 `registry.parse_tool_list` 保持一致,
    理由也一样:用户写 `PASSIVE_EXTRA_SOURCES=` 想表达"关掉",不能和
    "全都要"混为一谈,否则他就永远关不掉。
    """
    if raw is None:
        return None
    text = str(raw).strip().lower()
    if not text or text == "auto":
        return None
    if text in ("none", "-", "off", "false", "0"):
        return set()
    return {item.strip() for item in text.split(",") if item.strip()}


class SourceResult:
    """单源产出:主机名集合 + IP 映射 + 端口/指纹 + 健康状态。

    字段与 1.0 中 `basic._SourceResult` 完全一致(那里现在直接 alias 到本类),
    所以下游的合并逻辑一行都不用改。
    """

    __slots__ = ("name", "fqdns", "ip_by_fqdn", "ip_meta", "urls", "health")

    def __init__(self, name: str):
        self.name = name
        self.fqdns: Set[str] = set()
        # host → {ip}:同一台主机可能有多个 A 记录(轮询/双栈)
        self.ip_by_fqdn: Dict[str, Set[str]] = {}
        # ip → {"ports": set[int], "products": set[str]}:富资产元数据
        self.ip_meta: Dict[str, Dict[str, Set]] = {}
        self.urls: Set[str] = set()
        self.health = SourceHealth(name=name, ok=False, count=0, detail="")

    # -- 收数(全部带清洗,子类不需要自己处理大小写/尾点)------------------

    def add_host(self, value: str) -> None:
        host = clean_host(value)
        if host:
            self.fqdns.add(host)

    def add_ip(self, host: str, ip: str) -> None:
        """记录"这个主机名解析到这个 IP",同时把它当作一条主机名。"""
        host = clean_host(host)
        ip = (ip or "").strip()
        if not host or not ip:
            return
        self.fqdns.add(host)
        self.ip_by_fqdn.setdefault(host, set()).add(ip)

    def add_port(self, ip: str, port: Any) -> None:
        ip = (ip or "").strip()
        text = str(port or "").strip()
        if not ip or not text.isdigit():
            return
        meta = self.ip_meta.setdefault(ip, {"ports": set(), "products": set()})
        meta["ports"].add(int(text))

    def add_product(self, ip: str, product: str) -> None:
        ip = (ip or "").strip()
        text = (product or "").strip()
        if not ip or not text:
            return
        meta = self.ip_meta.setdefault(ip, {"ports": set(), "products": set()})
        meta["products"].add(text)

    def add_url(self, url: str) -> None:
        text = (url or "").strip()
        if text:
            self.urls.add(text)

    # -- 收尾 -------------------------------------------------------------

    def finalize(self, ok: bool, detail: str = "") -> "SourceResult":
        self.health.ok = ok
        self.health.count = len(self.fqdns)
        self.health.detail = detail
        return self

    def __repr__(self) -> str:  # pragma: no cover - 只为调试好看
        return f"<SourceResult {self.name} hosts={len(self.fqdns)} ok={self.health.ok}>"


class PassiveSource:
    """一个被动源的基类。子类只需要写 `name` 和 `fetch()`。

    类属性:

        name            源名,同时是 `SourceHealth.name`(报告里就是这个字符串)
        requires_key    Settings 字段名。非空且该字段为空 → 该源不跑
        requires_all    需要同时具备的多个 Settings 字段(如 Censys 的 id + secret)
        default_enabled 是否属于"auto"集合。留 True。
        timeout_mult    单源超时倍数。慢源(OTX 分页)可以放 2 倍。
    """

    name: ClassVar[str] = ""
    requires_key: ClassVar[str] = ""
    requires_all: ClassVar[Tuple[str, ...]] = ()
    default_enabled: ClassVar[bool] = True
    timeout_mult: ClassVar[float] = 1.0

    #: 用哪个 Settings 字段作为请求 URL(便于测试指向本地假服务器)
    url_field: ClassVar[str] = ""

    def is_configured(self, settings: Any) -> bool:
        """凭据是否齐备。不齐备的源在 auto 模式下静默跳过。"""
        for field in self.requires_all:
            if not str(getattr(settings, field, "") or "").strip():
                return False
        if self.requires_key and not str(
            getattr(settings, self.requires_key, "") or ""
        ).strip():
            return False
        return True

    def missing_reason(self, settings: Any) -> str:
        """凭据缺失时的说明(点名配置了却没 key 时用,帮用户理解为什么没跑)。"""
        for field in self.requires_all:
            if not str(getattr(settings, field, "") or "").strip():
                return f"requires {field} (not configured)"
        if self.requires_key and not str(
            getattr(settings, self.requires_key, "") or ""
        ).strip():
            return f"requires {self.requires_key} (not configured)"
        return ""

    def timeout(self, settings: Any) -> float:
        base = float(getattr(settings, "SOURCE_TIMEOUT_SECONDS", 12.0) or 12.0)
        return base * max(1.0, self.timeout_mult)

    def url(self, settings: Any, **kwargs: Any) -> str:
        """取本源的 URL(从 Settings 读,便于测试与自建镜像)。"""
        template = str(getattr(settings, self.url_field, "") or "")
        return template.format(**kwargs) if "{" in template else template

    async def fetch(self, client: Any, domain: str, settings: Any) -> SourceResult:
        """取回并解析。**永不抛异常**(实现者负责 try/except 兜底)。"""
        raise NotImplementedError


# ---------------------------------------------------------------------------
# 注册表
# ---------------------------------------------------------------------------

_REGISTRY: Dict[str, type] = {}


def source(cls: type) -> type:
    """把一个 `PassiveSource` 子类登记进注册表(模块被 import 时自动生效)。"""
    name = str(getattr(cls, "name", "") or "")
    if not name:
        raise ValueError(f"{cls.__name__} 缺少 name")
    _REGISTRY[name] = cls
    return cls


def registered_names() -> List[str]:
    return sorted(_REGISTRY)


def clear_registry() -> None:
    """只给测试用:清空后重新 import 各模块即可重建。"""
    _REGISTRY.clear()


def all_sources() -> List[PassiveSource]:
    """全部已注册的源实例,顺序稳定(按 name 升序),便于 diff。"""
    return [_REGISTRY[name]() for name in sorted(_REGISTRY)]


def select_sources(settings: Any) -> Tuple[List[PassiveSource], List[Tuple[str, str]]]:
    """挑出本次要跑的源。

    返回 `(要跑的源, [(名字, 跳过原因)])`。

    第二项只针对**点名了却没配凭据**的情况 —— 那是配置错误,必须让用户看见;
    auto 模式下没 key 的源直接不出现(那不是错误,是"没配就别跑")。这个
    区分和适配层的三态语义是同一条原则:别让"可选的没装"淹没"该有的出了问题"。
    """
    wanted = parse_source_list(getattr(settings, "PASSIVE_EXTRA_SOURCES", "auto"))
    if wanted is not None and not wanted:
        return [], []

    chosen: List[PassiveSource] = []
    missing: List[Tuple[str, str]] = []
    for inst in all_sources():
        # `default_enabled=False` 的源只受 auto 模式影响:点名写进
        # PASSIVE_EXTRA_SOURCES 依然可以启用它。否则"默认关掉"就变成了"永久删掉",
        # 而用户再想试一次时没有任何办法。
        if not inst.default_enabled and wanted is None:
            continue
        if wanted is not None and inst.name not in wanted:
            continue
        if not inst.is_configured(settings):
            if wanted is not None:  # 点名了才报,auto 模式下静默跳过
                missing.append((inst.name, inst.missing_reason(settings)))
            continue
        chosen.append(inst)
    return chosen, missing


def describe(settings: Any) -> List[Dict[str, Any]]:
    """给 `/api/meta` 与自检用:每个源的配置状态。"""
    wanted = parse_source_list(getattr(settings, "PASSIVE_EXTRA_SOURCES", "auto"))
    rows: List[Dict[str, Any]] = []
    for inst in all_sources():
        if wanted is None:
            selected = inst.default_enabled and inst.is_configured(settings)
        else:
            selected = bool(wanted) and inst.name in wanted and inst.is_configured(settings)
        reason = inst.missing_reason(settings)
        if not inst.default_enabled and not reason:
            reason = "off by default; name it in PASSIVE_EXTRA_SOURCES to enable"
        rows.append(
            {
                "name": inst.name,
                "configured": inst.is_configured(settings),
                "selected": selected,
                "reason": reason,
            }
        )
    return rows


def merge_ip_maps(target: Dict[str, Set[str]], src: Dict[str, Set[str]]) -> None:
    """把 src 的 host → IP 映射并进 target(原地)。"""
    for fqdn, ips in src.items():
        target.setdefault(fqdn, set()).update(ips)


def source_names(sources: Iterable[PassiveSource]) -> List[str]:
    return [s.name for s in sources]
