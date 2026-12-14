"""扫描深度档位(1.1.10):普通 / 深度。

为什么要有这一层
----------------
1.1.9 之后,"一次扫描能挖多深"完全由 `.env` 决定 —— 想深一点就得改配置、重启服务。
那对一个把这东西装在自己机器上的人来说是很别扭的事:同一个人,上午想快速看一眼
某个域名有没有上线,下午想把同一个域名翻个底朝天。这是**两次不同的意图**,不该
用同一份全局配置表达,更不该为它去改 `.env`。

所以把"深度"做成一次扫描的**参数**,和"计划(Basic/Pro/Ultra)""探测方式(被动/主动)"
并列。三者的分工:

    计划    决定**跑哪几段**(发现 / 探活审计 / 接管检测)
    探测方式 决定**允不允许出网打目标**(被动只问第三方DNS,主动直连目标)
    深度    决定**每段的预算给多大**(解析多少个名字、画像多少个 IP、抓多少横幅)

三者正交:你可以"Ultra + 只被动 + 深度"(只被动也能深 —— 深度放大的是解析与
画像的额度,不发包),也可以"Basic + 主动 + 普通"。

两个档位
--------
``normal``(普通扫描)
    默认值,**与 1.1.9 的行为逐字节一致**。升级不该改变默认出网行为,也不该改变
    默认耗时 —— 否则老用户会发现"我只是顺手扫一下,怎么从 1 分钟变 6 分钟了"。

``deep``(深度扫描)
    把每个预算/上限按 ``DEPTH_DEEP_*`` 放大(见下表的映射),并显式打开侵入式采集。
    主要差别是**覆盖面**,不是"多加了几项功能":解析上限 1200 → 5000,意味着
    example.com 那 5004 个名字这次真的会被挨个查一遍,而不是让 3800 个停在
    "未查";横幅从 40 台 → 200 台。

为什么是"配置副本"而不是"改全局 settings"
------------------------------------------
`settings` 是进程级单例,被所有协程共享。扫描 A 用深度档、扫描 B 用普通档,
如果 A 去改 `settings.INVENTORY_MAX_RESOLVE`,B 读到的就是被 A 改过的值 ——
两个并发扫描会互相污染,而且污染是**静默**的:B 的报告里会写着"普通扫描",
实际预算却是深度的。这类 bug 在报告里看不出来,只会在某天被人问"为什么这次
扫得特别久"。

所以 `apply()` 用 `model_copy(update=...)` 生成一份**本次扫描专用的副本**,沿
调用链显式传下去(`main._run_plan` → 三条管线 → 深度层)。三条管线本来就是
"配置当参数传"的写法(`basic.discover(domain, settings)`),所以这是最小改动;
并发扫描各看各的副本,不存在互相污染的可能。

代价要说清楚:凡是**读全局 settings 的代码**都不会感知档位。所以 `_run_plan`
以下的所有环节都必须用传进来的那份 `cfg`,不能用模块级 `settings` —— 这一点在
`main.py` 里靠"函数参数遮蔽"保证(见那几个函数的签名注释)。
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from app.core.config import Settings, get_settings

# 基座配置**惰性取**:本模块可能在 config 还没初始化完的时候被 import(测试、CLI、
# PyInstaller 的引导顺序都有这种可能),在模块顶层调 get_settings() 会让一次 import
# 变成一次配置校验,失败时栈还指向一个跟配置无关的文件。
_BASE: Optional[Settings] = None


def _base() -> Settings:
    global _BASE
    if _BASE is None:
        _BASE = get_settings()
    return _BASE

# 档位名。顺序即前端展示顺序("普通"在前,因为它是默认值)。
NORMAL = "normal"
DEEP = "deep"
DEPTHS: Tuple[str, ...] = (NORMAL, DEEP)

# 每个档位的中文名与一句话说明。前端与报告都从这里取,避免三处各写一份。
TITLES: Dict[str, str] = {
    NORMAL: "普通扫描",
    DEEP: "深度扫描",
}
DESCRIPTIONS: Dict[str, str] = {
    NORMAL: (
        "默认力度,与 1.1.9 一致。解析上限 1200 个主机名、IP 画像 120 个、"
        "横幅 40 台 —— 大多数域名够用,几十秒出结果。"
    ),
    DEEP: (
        "把每个预算拉到上限:解析 5000 个主机名、IP 画像 400 个、横幅 200 台、"
        "SNMP 100 台、PTR 400 条。多花多少时间取决于域名大小"
        "(外部工具占大头时差别会被摊薄),但『未查(unchecked)』会显著减少。"
    ),
}

# 档位 → (基础设置名, 深度设置名)。`apply()` 按这张表生成副本。
#
# 为什么取 max(基础, 深度):深度档的语义是"放大",不是"改成某个固定值"。用户如果
# 在 .env 里把 INVENTORY_MAX_RESOLVE 调到了 8000(他就是要更狠),切到深度档不该
# 把它按回 5000 —— 那会让"我已经调过了"这个事实消失。同理,把普通档的默认值调小
# (省资源)之后,深度档依然放大到 DEPTH_DEEP_* 的绝对值。
_LIMITS: Tuple[Tuple[str, str], ...] = (
    ("INVENTORY_MAX_RESOLVE", "DEPTH_DEEP_MAX_RESOLVE"),
    ("INVENTORY_RESOLVE_BUDGET_SECONDS", "DEPTH_DEEP_RESOLVE_BUDGET_SECONDS"),
    ("INVENTORY_RESOLVE_CONCURRENCY", "DEPTH_DEEP_RESOLVE_CONCURRENCY"),
    ("INVENTORY_MAX_ROWS", "DEPTH_DEEP_MAX_ROWS"),
    ("DEEP_MAX_IP_ENRICH", "DEPTH_DEEP_MAX_IP_ENRICH"),
    ("DEEP_IP_BUDGET_SECONDS", "DEPTH_DEEP_IP_BUDGET_SECONDS"),
    ("DEEP_IP_CONCURRENCY", "DEPTH_DEEP_IP_CONCURRENCY"),
    ("DEEP_MAX_BANNER_HOSTS", "DEPTH_DEEP_MAX_BANNER_HOSTS"),
    ("DEEP_MAX_BANNER_PORTS", "DEPTH_DEEP_MAX_BANNER_PORTS"),
    ("DEEP_BANNER_TIMEOUT_SECONDS", "DEPTH_DEEP_BANNER_TIMEOUT_SECONDS"),
    ("DEEP_MAX_SNMP_HOSTS", "DEPTH_DEEP_MAX_SNMP_HOSTS"),
    ("DEEP_SNMP_TIMEOUT_SECONDS", "DEPTH_DEEP_SNMP_TIMEOUT_SECONDS"),
    ("DEEP_MAX_PTR", "DEPTH_DEEP_MAX_PTR"),
    ("PRO_MAX_PROBE_TARGETS", "DEPTH_DEEP_MAX_PROBE_TARGETS"),
    # 2.0 泛解析:深度档的清单更大,父域也更多(普通档 20 个名额在 5000 个名字的
    # 域名上会漏掉中层的 `*.dev.example.com`)。这两个数字必须进表 —— 否则深度档
    # 会变成"只放大旧项目、新项目原地不动"的半成品。
    ("WILDCARD_MAX_PARENTS", "DEPTH_DEEP_MAX_PARENTS"),
    ("WILDCARD_REFINE_PARENTS", "DEPTH_DEEP_REFINE_PARENTS"),
    ("WILDCARD_BUDGET_SECONDS", "DEPTH_DEEP_WILDCARD_BUDGET_SECONDS"),
)

# 深度档才会打开的开关。它们**不会**关闭任何东西:普通档保持原值。
#
# 这里现在只有一项 —— 因为 1.1.9 的默认值已经是"全开",深度档不需要再开什么。
# 保留这张表是为了将来加"只在深度档才做"的采集(例如历史 PDNS、C 段扩扫)时,
# 不必再改 `apply()` 的结构。
_ENABLE_IN_DEEP: Tuple[str, ...] = ()

# 报告里允许出现的数字精度:预算秒数保留 1 位小数,其余整数。写进报告的数字必须
# 与真实生效值一致,`_fmt` 只负责别把 8.0 印成 8.0000000001。
_FLOAT_KEYS = {
    "INVENTORY_RESOLVE_BUDGET_SECONDS",
    "DEEP_IP_BUDGET_SECONDS",
    "DEEP_BANNER_TIMEOUT_SECONDS",
    "DEEP_SNMP_TIMEOUT_SECONDS",
    "WILDCARD_BUDGET_SECONDS",
}


def normalize(value: Any) -> str:
    """把外部输入归一成档位名。非法值抛 ``ValueError``(不静默兜底)。

    为什么不用"认不出来就当普通":深度档会明显拉长扫描时间,一个拼错的
    ``depth="dep"`` 被静默降级成普通档,用户会以为"深度档也没挖出什么"。
    400 比一个错误的结论便宜。
    """
    if value is None:
        return NORMAL
    raw = str(value).strip().lower()
    if raw in ("", "auto", "default"):
        # 空/auto = 跟随计划里的默认值(= 普通档)。这三种写法都表示"我没想特别指定",
        # 所以它们等价,不是非法值。
        return NORMAL
    if raw in DEPTHS:
        return raw
    raise ValueError(f"unsupported depth {value!r}; use one of: {', '.join(DEPTHS)}")


def is_deep(depth: str) -> bool:
    return normalize(depth) == DEEP


def _fmt(name: str, value: Any) -> str:
    if name in _FLOAT_KEYS:
        return f"{float(value):.1f}s"
    return str(int(value))


def overrides(base: Settings, depth: str) -> Dict[str, Any]:
    """深度档要改哪些设置。普通档返回空 dict(所以 `apply` 可以原样返回 base)。"""
    if not is_deep(depth):
        return {}
    out: Dict[str, Any] = {}
    for name, deep_name in _LIMITS:
        try:
            current = getattr(base, name)
            target = getattr(base, deep_name)
        except AttributeError:  # pragma: no cover - 只在 .env 版本不匹配时可能发生
            continue
        if target is None or current is None:
            continue
        try:
            out[name] = max(current, target)
        except TypeError:  # 混型的配置(比如 str/int)不该让整次扫描失败
            out[name] = target
    for name in _ENABLE_IN_DEEP:
        out[name] = True
    return out


def apply(base: Optional[Settings] = None, depth: Any = NORMAL) -> Settings:
    """算出**这一次扫描**生效的配置。

    普通档且基座本来就是普通档时直接返回 ``base``(同一个对象):默认路径不该因为
    多了这一层而多一次深拷贝,也不该让"对象是不是同一份"成为测试里的隐藏差异。
    """
    level = normalize(depth)
    base = _base() if base is None else base
    if level == NORMAL and getattr(base, "SCAN_DEPTH", NORMAL) == NORMAL:
        return base
    update: Dict[str, Any] = overrides(base, level)
    update["SCAN_DEPTH"] = level
    # model_copy 不做校验:值是本模块按上表算出来的,不是外部输入。
    return base.model_copy(update=update)


def changes(base: Settings, depth: str) -> List[str]:
    """人读的变更清单,形如 ``["INVENTORY_MAX_RESOLVE: 1200 → 5000", …]``。

    由 `overrides` 现算,不手写 —— 手写的清单一定会和代码漂移,而这份清单会被
    写进报告:"这次深度扫描到底多做了什么"必须以真实生效值为准。
    """
    rows = overrides(base, depth)
    out: List[str] = []
    for name, _deep_name in _LIMITS:
        if name not in rows:
            continue
        out.append(
            f"{name}: {_fmt(name, getattr(base, name))} → {_fmt(name, rows[name])}"
        )
    for name in rows:
        if name not in {n for n, _d in _LIMITS}:
            out.append(f"{name}: off → on")
    return out


def note(base: Settings, depth: str) -> str:
    """写进报告的一句话(report 字段 `info.depth_note`)。

    - 普通档:空串。默认行为不需要解释,一份每行都带一句"我是普通扫描"的报告
      只会让人跳过所有说明。
    - 深度档:把放大后的真实数字念一遍,并说明哪些采集仍然没做。
    """
    if not is_deep(depth):
        return ""
    rows = overrides(base, depth)
    parts = [f"{name} {_fmt(name, getattr(base, name))}→{_fmt(name, rows[name])}"
             for name, _d in _LIMITS if name in rows]
    text = "Deep scan: " + ", ".join(parts) + "."
    if not getattr(base, "DEEP_SCAN_ENABLED", True):
        # 总闸关着时,深度档只剩"预算放大",侵入式采集一项都没开。必须说出来,
        # 否则读报告的人会以为"深度扫描都跑了还是没发现型号"。
        text += (
            " DEEP_SCAN_ENABLED=false, so the deep intel layer (banner / SNMP / "
            "IP intel / whois) stayed off — only the budget caps were raised."
        )
    return text


def describe(base: Optional[Settings] = None) -> List[Dict[str, Any]]:
    """给 `/api/meta` 与 WebUI 用的档位说明。

    ``requires_active`` 是个真实的约束,不是提示文字:深度档里最有价值的两项
    (服务横幅、SNMP 型号)都是直连目标的动作,必须走主动探测的授权闸。前端据此
    在"深度 + 只被动"这个组合上给一句提示,而不是让它静默失效。
    """
    base = _base() if base is None else base
    rows = overrides(base, DEEP)
    deep_features: List[str] = []
    for name, _d in _LIMITS:
        if name in rows:
            deep_features.append(
                f"{name} {_fmt(name, getattr(base, name))} → {_fmt(name, rows[name])}"
            )
    return [
        {
            "name": NORMAL,
            "title": TITLES[NORMAL],
            "description": DESCRIPTIONS[NORMAL],
            "features": ["解析 / 画像 / 横幅都按默认上限跑", "耗时最短,适合日常巡检"],
            "requires_active": False,
        },
        {
            "name": DEEP,
            "title": TITLES[DEEP],
            "description": DESCRIPTIONS[DEEP],
            "features": deep_features,
            "requires_active": False,
        },
    ]


def depth_of(cfg: Settings) -> str:
    """从一份配置副本里读回档位(缓存键/报告要用)。

    `cfg` 可能是没有 SCAN_DEPTH 字段的老配置对象(测试里手工构造的假 settings),
    所以走 getattr 兜底,而不是 `cfg.SCAN_DEPTH`。
    """
    return normalize(getattr(cfg, "SCAN_DEPTH", NORMAL))
