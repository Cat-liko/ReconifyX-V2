"""扫描差异对比 —— 回答"这一次比上一次多了/少了什么"。

输入是两份"快照"(见 ``app/core/history.py`` 里写入的结构),输出的差异只做集合运算:

  新增子域名 / 消失子域名 / 新上线 URL / 不再存活 URL / 新出现接管信号 / 新增 IP

一条重要的产品决定:没有历史基线时 ``baseline=True``,所有 ``new_*`` 保持为空。
把"第一次看到的全部"渲染成"新增"是这类工具最常见的误导 —— 用户会以为一夜之间
冒出了几百个子域。

第二条产品决定(1.1.2):**"新增"必须是"有佐证的新增"**。
冗余源越多,"某个源今天多报了一条"的概率越高。如果差异对比只做集合差,
一次源侧抖动就会变成"新增了一个子域",下次再变回去又是"消失了" ——
用户第一天会紧张,第三天就会开始忽略整个变化列表。所以集合差之后要再分一次:
有 ≥2 个源佐证的变化才是 ``new_*`` / ``removed_*``,只有单源证据的进
``weak_new_subdomains`` / ``weak_removed_subdomains``,渲染上分开、报警上不算。
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from app.schemas.scan import ScanDiff

#: 单个清单字段最多返回多少条差异(超大域的变化列表本身也是噪音)
_MAX_ITEMS = 500


def _iso(ts: Optional[float]) -> Optional[str]:
    if ts is None:
        return None
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).replace(
        tzinfo=None
    ).isoformat() + "Z"


def _as_set(snapshot: Optional[Dict[str, Any]], field: str) -> Set[str]:
    if not snapshot:
        return set()
    value = snapshot.get(field)
    if not isinstance(value, list):
        return set()
    return {str(v) for v in value if v}


def _clamp(values: Set[str]) -> List[str]:
    return sorted(values)[:_MAX_ITEMS]


def compute_diff(
    domain: str,
    previous: Optional[Dict[str, Any]],
    current: Dict[str, Any],
    baseline_skipped_degraded: bool = False,
) -> ScanDiff:
    """对比两次快照。``current`` 是本次快照,``previous`` 是上一次(可缺省)。

    ``baseline_skipped_degraded`` 只是**如实转述**:调用方发现紧邻的上一次是降级
    跑并跳过了它,把这件事告诉读者。本函数不自己判断,因为"跳过"发生在选基线
    的那一刻,不在集合运算里 —— 只有调用方知道那条被跳过的记录存在。
    """
    if not previous:
        return ScanDiff(
            domain=domain,
            baseline=True,
            baseline_skipped_degraded=baseline_skipped_degraded,
        )

    cur_sub = _as_set(current, "subdomains")
    cur_live = _as_set(current, "live_urls")
    cur_takeover = _as_set(current, "takeover_domains")
    cur_ips = _as_set(current, "ip_assets")

    prev_sub = _as_set(previous, "subdomains")
    prev_live = _as_set(previous, "live_urls")
    prev_takeover = _as_set(previous, "takeover_domains")
    prev_ips = _as_set(previous, "ip_assets")

    # 单源证据集合:本次 / 上次各自"只有一个源看到"的那批子域。
    # 老快照没有这个字段 —— 此时集合为空 → 一切都按"有佐证"处理,
    # 行为与 1.1.1 完全一致(升级不该让历史对比突然变得更吵或更钝)。
    weak_now = _as_set(current, "single_source_subdomains")
    weak_prev = _as_set(previous, "single_source_subdomains")
    # 上次那份快照到底有没有证据强度信息?没有的话,"消失"这一栏分不了强弱 ——
    # 必须让读者知道那是"判不了",而不是"判过了,都是强消失"。
    # 直接把两种含义画成同一种,升级后的第一次对比会被当成"一夜之间掉了 34 个资产"。
    weakness_known = "single_source_subdomains" in previous

    appeared = cur_sub - prev_sub
    vanished = prev_sub - cur_sub
    # 新出现 + 现在只有单源证据 → 弱新增;其余算真新增。
    weak_new = appeared & weak_now
    # 消失 + 上次也只有单源证据 → 弱消失。用"上次"的证据强度来判断,
    # 因为这次它已经不在了,拿这次的强度去解释它的消失是本末倒置。
    weak_removed = vanished & weak_prev

    return ScanDiff(
        domain=domain,
        baseline=False,
        baseline_skipped_degraded=baseline_skipped_degraded,
        weakness_known=weakness_known,
        compared_to_job_id=previous.get("job_id") or None,
        compared_at=_iso(previous.get("finished_at")),
        new_subdomains=_clamp(appeared - weak_new),
        removed_subdomains=_clamp(vanished - weak_removed),
        weak_new_subdomains=_clamp(weak_new),
        weak_removed_subdomains=_clamp(weak_removed),
        new_live_urls=_clamp(cur_live - prev_live),
        removed_live_urls=_clamp(prev_live - cur_live),
        # 接管只看"新出现":消失的接管信号不值得报警(可能只是 DNS 被清掉了)
        new_takeover_domains=_clamp(cur_takeover - prev_takeover),
        new_ip_assets=_clamp(cur_ips - prev_ips),
    )


def build_snapshot(
    *,
    domain: str,
    plan: str,
    job_id: str,
    finished_at: float,
    result: Any,
    risk_score: int,
    degraded: bool,
) -> Dict[str, Any]:
    """把一次扫描结果压成差异对比所需的快照。"""
    subdomains = list(getattr(result, "subdomains", []) or [])
    live_urls = [a.url for a in (getattr(result, "live_assets", []) or []) if a.url]
    ip_assets = [a.ip for a in (getattr(result, "assets", []) or []) if a.ip]

    takeover_domains: List[str] = []
    takeover = getattr(result, "takeover", None)
    if takeover is not None:
        takeover_domains = [f.domain for f in (takeover.findings or []) if f.domain]

    return {
        "domain": domain,
        "plan": plan,
        "job_id": job_id,
        "finished_at": finished_at,
        "risk_score": risk_score,
        "degraded": bool(degraded),
        "total_found": int(getattr(result, "total_found", 0) or 0),
        "total_live": int(getattr(result, "total_live", 0) or 0),
        "total_assets": int(getattr(result, "total_assets", 0) or 0),
        "subdomains": subdomains,
        # 存进快照,下次对比才有"上次有多强"这个参照。它是内部快照字段,
        # 不进 API 响应体(那份走 ScanData.single_source_subdomains)。
        "single_source_subdomains": list(
            getattr(result, "single_source_subdomains", []) or []
        ),
        "live_urls": live_urls,
        "takeover_domains": takeover_domains,
        "ip_assets": ip_assets,
    }
