"""界面元信息的语言选择(2.1.0)。

WebUI 的按钮文案在 app/static/i18n.js 里;这里只负责**服务端下发的可读文案**
(计划卡片、扫描深度)。两者分开的原因:计划与深度描述必须和真实配置一起生成,
不能让前端再抄一份会漂移的文案。

默认 ``zh``,只对显式 ``lang=en`` 的调用返回英文。这是新增参数,没有改动任何
既有 API 的默认响应 —— 原来的客户端(CLI、脚本、测试)看到的中文一字不变。
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

LANGUAGES = ("zh", "en")
DEFAULT_LANGUAGE = "zh"


def normalize_language(value: Optional[str]) -> str:
    """把查询参数/请求头归一成受支持的语言。

    不认识的值回落到中文(既有行为),而不是 422:``lang`` 只是展示偏好,
    为它让整个元信息请求失败没有意义。
    """
    raw = (value or "").strip().lower().replace("_", "-")
    if raw == "en" or raw.startswith("en-"):
        return "en"
    return DEFAULT_LANGUAGE


# 与 app/main.py 的三张计划卡片逐项同序。英文版刻意保持同样的信息密度:
# 不是把功能名逐词直译,而是保持"这张卡告诉用户什么"。
PLAN_EN: List[Dict[str, Any]] = [
    {
        "title": "Discovery",
        "description": "Passive subdomain discovery + DNS intelligence",
        "features": [
            "Certificate Transparency (crt.sh + CertSpotter as hot standbys)",
            "FOFA enrichment (IP / ports / fingerprints, optional)",
            "A / AAAA / NS / MX / TXT / CAA / SOA",
            "SRV / DNSSEC / PTR / mail and DNS providers / SaaS tokens",
            "Inventory (hosts / IPs / ports / roles / sources)",
            "Wildcard-DNS detection (prunes synthetic names from the inventory)",
            "IP profiles (ASN / netblock / country / cloud / reverse DNS)",
            "Domain registration (RDAP / WHOIS, with expiry countdown)",
        ],
    },
    {
        "title": "Discovery + liveness audit",
        "description": "Adds high-concurrency HTTP probing and domain-wide email auditing on top of Basic",
        "features": [
            "HTTP liveness (status / title / Server)",
            "TLS certificate intel (validity / trust chain)",
            "Security-header assessment (HSTS / CSP / Cookie)",
            "SPF + DMARC spoofing audit across the domain",
            "Host model identification (SNMP / CPE / SSH banner / Server header, with evidence and confidence)",
            "Service banners and port fingerprints (only ports already known to be open)",
            "Technology-stack fingerprinting (built in, no external tools required)",
        ],
    },
    {
        "title": "Discovery + liveness audit + takeover detection",
        "description": "Adds subdomain takeover detection on top of Pro (CNAME × body fingerprint, two signals)",
        "features": [
            "CNAME chain resolution and provider identification",
            "Cross-checked dangling-page fingerprints",
            "High / Low confidence grading to keep false positives down",
            "Everything above plus models / profiles / roles in the inventory",
        ],
    },
]

DEPTH_EN: Dict[str, Dict[str, Any]] = {
    "normal": {
        "title": "Normal scan",
        "description": (
            "Default effort, the same as 1.1.9: 1200 hostnames resolved, 120 IP "
            "profiles and 40 banners — enough for most domains, in tens of seconds."
        ),
        "features": [
            "DNS / IP profiles / banners use the default caps",
            "Fastest; intended for routine checks",
        ],
    },
    "deep": {
        "title": "Deep scan",
        "description": (
            "Raises every budget to its ceiling: 5000 hostnames resolved, 400 IP "
            "profiles, 200 banners, 100 SNMP hosts and 400 PTR lookups. Runtime "
            "depends on domain size (external tools dominate); noticeably fewer "
            "hosts stay unchecked."
        ),
    },
}


def localize_plans(plans: Iterable[Any], lang: str) -> List[Any]:
    """把 PlanCapability 列表的标题/描述/功能清单换成请求语言。

    未知计划数量(比如用户只配置了两张卡)时按位置取英文,超出部分保持原样:
    少翻译几个 bullet 比吞掉整张计划卡安全。
    """
    items = list(plans)
    if normalize_language(lang) != "en":
        return items
    out: List[Any] = []
    for index, plan in enumerate(items):
        if index >= len(PLAN_EN):
            out.append(plan)
            continue
        copy = PLAN_EN[index]
        out.append(
            plan.model_copy(
                update={
                    "title": copy["title"],
                    "description": copy["description"],
                    "features": list(copy["features"]),
                }
            )
        )
    return out


def localize_depths(depths: Iterable[Any], lang: str) -> List[Any]:
    """把 DepthCapability 列表的档位标题/说明换成请求语言。"""
    items = list(depths)
    if normalize_language(lang) != "en":
        return items
    out: List[Any] = []
    for depth in items:
        copy = DEPTH_EN.get(getattr(depth, "name", ""))
        if copy is None:
            out.append(depth)
            continue
        update = {"title": copy["title"], "description": copy["description"]}
        if "features" in copy:
            update["features"] = list(copy["features"])
        out.append(depth.model_copy(update=update))
    return out
