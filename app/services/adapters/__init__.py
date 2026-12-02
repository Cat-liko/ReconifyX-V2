"""外部工具适配层 —— 把成熟开源 ASM 工具的产出翻译成 ReconifyX 的 schema。

用法（给 `main.py` 用，也只有它用）
----------------------------------
    from app.services.adapters import pipeline as adapters

    enrichment, subdomains, assets, sources, degraded = await adapters.augment_passive(...)
    enrichment, live_assets, sources, degraded = await adapters.augment_active(...)
    enrichment = await adapters.augment_takeover(...)

三条管线各加一行接线，评分逻辑与编排结构不动（见 docs/ADAPTERS.md §13）。

为什么这里要 import 一堆模块
---------------------------
适配器通过 `@register` 装饰器自注册。Python 不会自动 import 子模块，所以必须在这里
显式 import 一遍，注册表才填满。**新增一个工具 = 新增一个文件 + 在下面加一行**，
分发逻辑（registry）不需要改。

这个 import 有副作用（填注册表），但它是幂等的、纯内存的、不需要任何二进制存在 ——
`import` 本身不会跑子进程，也不会碰网络。真正的探测发生在 `locate.resolve()`，
只在确实要跑某个适配器时才发生。
"""

# ---- 契约与基础设施 ----
# ---- 被动路线（passive）：一个包都不打目标 ----
# ---- 解析路线（dns）：只打 DNS ----
# ---- 主动路线（active）：TCP/UDP 直连目标 ----
from app.services.adapters import (  # noqa: F401  # noqa: F401  # noqa: F401  # noqa: F401
    amass_adapter,
    assetfinder_adapter,
    dns_memory,
    dnsx_adapter,
    findomain_adapter,
    gau_adapter,
    gowitness_adapter,
    httpx_adapter,
    katana_adapter,
    locate,
    merge,
    naabu_adapter,
    nmap_adapter,
    nuclei_adapter,
    parsers,
    pipeline,  # noqa: F401
    registry,
    runner,
    sherlock_adapter,
    sn1per_adapter,
    spiderfoot_adapter,
    subfinder_adapter,
    subjack_adapter,
    theharvester_adapter,
    tlsx_adapter,
    wafw00f_adapter,
    whatweb_adapter,
)
from app.services.adapters.base import (  # noqa: F401
    AdapterObservation,
    AdapterOptions,
    AdapterResult,
    AdapterSkip,
    BaseAdapter,
    Capability,
    Route,
)

__all__ = [
    # 契约与基础设施
    "AdapterObservation",
    "AdapterOptions",
    "AdapterResult",
    "AdapterSkip",
    "BaseAdapter",
    "Capability",
    "Route",
    "pipeline",
    "registry",
    "merge",
    "locate",
    "runner",
    "parsers",
    "dns_memory",
    # 适配器模块（仅为触发自注册而 import；列在这里同时也告诉 pyflakes 它们是"被使用"的）
    "amass_adapter",
    "assetfinder_adapter",
    "dnsx_adapter",
    "findomain_adapter",
    "gau_adapter",
    "gowitness_adapter",
    "httpx_adapter",
    "katana_adapter",
    "naabu_adapter",
    "nmap_adapter",
    "nuclei_adapter",
    "sherlock_adapter",
    "sn1per_adapter",
    "spiderfoot_adapter",
    "subfinder_adapter",
    "subjack_adapter",
    "theharvester_adapter",
    "tlsx_adapter",
    "wafw00f_adapter",
    "whatweb_adapter",
]
