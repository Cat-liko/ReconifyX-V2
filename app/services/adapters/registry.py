"""适配器注册表与能力矩阵 —— 决定"这次扫描该跑哪些工具"。

设计要点
--------
1. **注册是副作用,不是配置**。每个 `{tool}_adapter.py` 在模块底部
   `@register` 自己的类;`adapters/__init__.py` 负责 import 一遍触发注册。
   新增一个工具 = 新增一个文件 + 在 `__init__` 里加一行 import,不需要改任何
   分发逻辑。

2. **选择是纯函数**。`select()` 只读 Settings 与类属性,不碰文件系统、不跑子进程
   (二进制是否存在由 `locate` 在执行前判定)。所以它可以被单测穷举。

3. **白名单语义严格区分"auto"与"点名"**:
   - `ADAPTER_PASSIVE_TOOLS=auto`(或空)→ 装了就跑,没装就当没配;
   - `ADAPTER_PASSIVE_TOOLS=subfinder,amass` → 只跑这两个;**点名了却缺失要在
     notes 里明确告知**,因为那是配置错误,不是"没装就跳过"。
   这两种语义混在一起,用户永远搞不清"为什么我的 amass 没跑"。

   第三条白名单 `ADAPTER_DNS_TOOLS` 单独管 DNS 档(目前只有 dnsx),它必须真的生效:
   DNS 档默认随 passive 一起跑,`ADAPTER_ROUTE=passive` 并不能把它关掉 ——
   用户想"零 DNS 静默"时唯一的旋钮就是它。以前这个字段没有任何代码读取,
   文档承诺的"`ADAPTER_DNS_TOOLS=`(空)即彻底静默"因此是个空开关。
   **它的空值语义与另外两条白名单不同**:空 = 一个都不跑,理由见 `_dns_allowlist()`。
"""

from typing import Any, Dict, Iterable, List, Optional, Sequence, Set

from app.services.adapters.base import BaseAdapter, Capability, Route

#: 适配器注册表:name → class
_REGISTRY: Dict[str, type] = {}

#: 合法路线取值
ROUTE_CHOICES = ("passive", "both", "none")


def register(cls: type) -> type:
    """装饰器:把一个适配器类登记进注册表。"""
    name = getattr(cls, "name", "") or cls.__name__
    if not getattr(cls, "binary", ""):
        raise ValueError(f"adapter {name} must define a non-empty `binary`")
    cls.name = name
    _REGISTRY[name] = cls
    return cls


def registered_names() -> List[str]:
    return sorted(_REGISTRY)


def clear_registry() -> None:
    """测试用:清空注册表。"""
    _REGISTRY.clear()


def all_adapters(settings: Any) -> List[BaseAdapter]:
    """实例化全部已注册适配器(按 name 排序,保证输出顺序稳定)。"""
    return [_REGISTRY[name](settings) for name in sorted(_REGISTRY)]


# ---------------------------------------------------------------------------
# 配置解析
# ---------------------------------------------------------------------------


def parse_tool_list(raw: Any) -> Optional[Set[str]]:
    """解析逗号分隔的工具名列表。

    返回 `None` 表示 "auto"(全都要),空集合表示"一个都不要"。
    这个 None / empty 的区分是刻意的:用户写 `ADAPTER_ACTIVE_TOOLS=` 想表达
    "关掉主动工具",如果和 `auto` 混为一谈,他就永远关不掉。
    """
    if raw is None:
        return None
    text = str(raw).strip().lower()
    if not text or text == "auto":
        return None
    if text in ("none", "-", "off", "false", "0"):
        return set()
    return {item.strip() for item in text.split(",") if item.strip()}


def _route_allowed(route: Route, mode: str) -> bool:
    """`ADAPTER_ROUTE` → 这条路线是否允许。"""
    mode = (mode or "passive").strip().lower()
    if mode == "none":
        return False
    if mode == "both":
        return True
    if mode == "active":
        return route is Route.ACTIVE
    # passive:被动 + DNS 解析档。DNS 的噪声是"一次 DNS 查询",收益是证书 SAN
    # 反推出的隐藏子域 —— 默认放行;要彻底静默就把它从 ADAPTER_DNS_TOOLS 里去掉。
    return route.is_passive_band


def _bucket(route: Route) -> str:
    """一条路线属于哪个配置白名单。"""
    return "passive" if route.is_passive_band else "active"


def _allowlist(settings: Any, bucket: str) -> Optional[Set[str]]:
    field = "ADAPTER_PASSIVE_TOOLS" if bucket == "passive" else "ADAPTER_ACTIVE_TOOLS"
    return parse_tool_list(getattr(settings, field, None))


def _dns_allowlist(settings: Any) -> Optional[Set[str]]:
    """`ADAPTER_DNS_TOOLS` → DNS 档的白名单。

    返回 None 表示"不限制",空集合表示"一个都不跑"。

    **为什么空串在这里是"全禁用",而另外两条白名单的空串是 auto**
    ----------------------------------------------------------
    这是本文件唯一一处刻意的不对称,原因有三条:

      1. `docs/ADAPTERS.md` §7 与 `.env.example` 都明写:想彻底静默就设
         `ADAPTER_DNS_TOOLS=`(空)。照另外两条的语义,空串等于没配,用户会以为
         自己关掉了 DNS,其实一次没关 —— "看起来生效了、其实没有"的安全控制
         比没有更糟。
      2. DNS 档没有别的出口:它属于 passive 路线,`ADAPTER_ROUTE=passive` 不会
         过滤它,`ADAPTER_PASSIVE_TOOLS` 又会连带把 subfinder/amass 一起关掉。
         空串是用户表达"只关 DNS"的唯一方式。
      3. 字段默认值是 `auto`,写成空只可能是有意为之 —— 不存在"手滑清空"的常见路径。

    未设置(字段不存在 / 为 None)仍然 = 不限制,这样直接构造的轻量配置对象
    (测试、脚本)不会被意外全关。
    """
    raw = getattr(settings, "ADAPTER_DNS_TOOLS", None)
    if raw is None:
        return None
    if not str(raw).strip():
        return set()
    return parse_tool_list(raw)


def _denylist(settings: Any) -> Set[str]:
    return parse_tool_list(getattr(settings, "ADAPTER_DISABLED_TOOLS", "")) or set()


def select(
    settings: Any,
    *,
    band: Optional[str] = None,
    capability: Optional[Capability] = None,
    routes: Optional[Iterable[Route]] = None,
) -> List[BaseAdapter]:
    """挑出本次该跑的适配器。

    过滤链(顺序即优先级):
        ADAPTERS_ENABLED → ADAPTER_ROUTE → plans → 白名单(passive/active) →
        DNS 白名单 → 黑名单 → capability/routes
    """
    if not getattr(settings, "ADAPTERS_ENABLED", True):
        return []

    mode = str(getattr(settings, "ADAPTER_ROUTE", "passive") or "passive")
    disabled = _denylist(settings)
    dns_allow = _dns_allowlist(settings)
    route_filter = set(routes) if routes is not None else None

    out: List[BaseAdapter] = []
    for adapter in all_adapters(settings):
        if adapter.name in disabled:
            continue
        if not _route_allowed(adapter.route, mode):
            continue
        if band is not None and band not in adapter.plans:
            continue
        if capability is not None and adapter.capability is not capability:
            continue
        if route_filter is not None and adapter.route not in route_filter:
            continue

        allow = _allowlist(settings, _bucket(adapter.route))
        if allow is not None and adapter.name not in allow:
            continue

        # DNS 档单独再过一道 `ADAPTER_DNS_TOOLS`。它与 passive 白名单是"且"关系:
        # 想让 dnsx 跑,两边都得放行 —— 否则"零 DNS 静默"会被 passive 白名单绕开。
        if adapter.route is Route.DNS and dns_allow is not None:
            if adapter.name not in dns_allow:
                continue

        if not adapter.is_available():
            continue
        out.append(adapter)

    # 优先级降序 + 名字升序:前者决定"谁说了算",后者保证输出稳定可 diff。
    # sorted 是稳定排序,两个 key 都写清楚,不依赖字典序的巧合。
    out.sort(key=lambda a: (-a.priority, a.name))
    return out


def by_capability(adapters: Sequence[BaseAdapter]) -> Dict[str, List[BaseAdapter]]:
    grouped: Dict[str, List[BaseAdapter]] = {}
    for adapter in adapters:
        grouped.setdefault(adapter.capability.value, []).append(adapter)
    return grouped


# ---------------------------------------------------------------------------
# 对外描述(给 /api/adapters 与 `reconifyx tools`)
# ---------------------------------------------------------------------------


def describe(settings: Any, *, selected: Optional[Sequence[BaseAdapter]] = None) -> List[Dict[str, Any]]:
    """导出能力矩阵(不含可用性探测结果 —— 那个必须 async,见 pipeline.adapter_health)。"""
    chosen = {a.name for a in (selected if selected is not None else select(settings))}
    rows: List[Dict[str, Any]] = []
    for adapter in all_adapters(settings):
        rows.append(
            {
                "name": adapter.name,
                "capability": adapter.capability.value,
                "route": adapter.route.value,
                "binary": adapter.binary,
                "priority": adapter.priority,
                "plans": list(adapter.plans),
                "needs_root": bool(adapter.needs_root),
                "requires_api_key": adapter.requires_api_key,
                "enabled": adapter.name in chosen,
                "install_hint": adapter.install_hint,
            }
        )
    return rows
