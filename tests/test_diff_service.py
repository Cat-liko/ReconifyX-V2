"""扫描差异对比:集合运算 + "无基线"语义。"""

from types import SimpleNamespace as NS

from app.services import diff_service


def snapshot(
    job_id="job-1", finished=1000.0, subs=None, live=None, takeover=None, ips=None, weak=None
):
    return {
        "job_id": job_id,
        "finished_at": finished,
        "subdomains": subs or [],
        "live_urls": live or [],
        "takeover_domains": takeover or [],
        "ip_assets": ips or [],
        "single_source_subdomains": weak or [],
    }


def test_no_previous_means_baseline_and_no_fake_additions():
    diff = diff_service.compute_diff("example.com", None, snapshot(subs=["a.example.com"]))
    assert diff.baseline is True
    assert diff.new_subdomains == []
    assert diff.removed_subdomains == []
    assert diff.compared_to_job_id is None


def test_new_and_removed_sets():
    prev = snapshot(subs=["a.x.com", "b.x.com"], live=["https://a.x.com"], ips=["1.1.1.1"])
    cur = snapshot(subs=["b.x.com", "c.x.com"], live=["https://c.x.com"], ips=["2.2.2.2"])

    diff = diff_service.compute_diff("x.com", prev, cur)

    assert diff.baseline is False
    assert diff.new_subdomains == ["c.x.com"]
    assert diff.removed_subdomains == ["a.x.com"]
    assert diff.new_live_urls == ["https://c.x.com"]
    assert diff.removed_live_urls == ["https://a.x.com"]
    assert diff.new_ip_assets == ["2.2.2.2"]
    assert diff.compared_to_job_id == "job-1"
    assert diff.compared_at and diff.compared_at.endswith("Z")


def test_new_takeover_only_reports_appearances():
    """接管信号消失不值得报警(可能只是 DNS 被清掉了)。"""
    prev = snapshot(takeover=["old.x.com", "still.x.com"])
    cur = snapshot(takeover=["still.x.com", "new.x.com"])

    diff = diff_service.compute_diff("x.com", prev, cur)

    assert diff.new_takeover_domains == ["new.x.com"]


def test_diff_is_sorted_and_deterministic():
    prev = snapshot(subs=[])
    cur = snapshot(subs=["c.x.com", "a.x.com", "b.x.com"])
    diff = diff_service.compute_diff("x.com", prev, cur)
    assert diff.new_subdomains == ["a.x.com", "b.x.com", "c.x.com"]


def test_empty_previous_snapshot_is_treated_as_usable_baseline():
    """历史里可能存着早期版本写的空快照:缺字段要当空集合,不能崩。"""
    diff = diff_service.compute_diff("x.com", {"job_id": "old", "finished_at": 1.0}, snapshot(subs=["a.x.com"]))
    assert diff.baseline is False
    assert diff.new_subdomains == ["a.x.com"]


def test_build_snapshot_extracts_the_three_key_sets():
    result = NS(
        total_found=2,
        subdomains=["a.x.com", "b.x.com"],
        total_live=1,
        total_assets=1,
        live_assets=[NS(url="https://a.x.com")],
        assets=[NS(ip="1.2.3.4")],
        takeover=NS(findings=[NS(domain="a.x.com")]),
    )
    snap = diff_service.build_snapshot(
        domain="x.com",
        plan="ultra",
        job_id="j1",
        finished_at=1234.5,
        result=result,
        risk_score=42,
        degraded=False,
    )
    assert snap["subdomains"] == ["a.x.com", "b.x.com"]
    assert snap["live_urls"] == ["https://a.x.com"]
    assert snap["ip_assets"] == ["1.2.3.4"]
    assert snap["takeover_domains"] == ["a.x.com"]
    assert snap["risk_score"] == 42


def test_build_snapshot_without_probe_or_takeover():
    """Basic 计划没有 live_assets / takeover 字段,不能让 build 崩。"""
    result = NS(total_found=0, subdomains=[], total_assets=0, assets=[])
    snap = diff_service.build_snapshot(
        domain="x.com",
        plan="basic",
        job_id="j2",
        finished_at=1.0,
        result=result,
        risk_score=0,
        degraded=True,
    )
    assert snap["live_urls"] == []
    assert snap["takeover_domains"] == []
    assert snap["degraded"] is True


# ==================== 单源证据:差异必须区分"资产变了"与"源抖了" ====================


def test_previous_snapshot_without_weak_field_cannot_downgrade_removals():
    """升级兼容(旧→新):老快照没记证据强度,于是消失的主机一律按"有佐证"上报。

    这是刻意选的方向:宁可多报一条真的消失,也不要把整批消失静默降级 ——
    升级后发现监控突然变哑,比偶尔多一条噪音危险得多。
    """
    prev = {k: v for k, v in snapshot(subs=["a.x.com", "gone.x.com"]).items() if k != "single_source_subdomains"}
    diff = diff_service.compute_diff("x.com", prev, snapshot(subs=["a.x.com"]))
    assert diff.removed_subdomains == ["gone.x.com"]
    assert diff.weak_removed_subdomains == []


def test_current_snapshot_without_weak_field_reports_everything_as_added():
    """同一个道理的另一半:本次快照没记强度时,新增不能被当成弱证据。"""
    prev = snapshot(subs=["a.x.com"])
    cur = {
        k: v
        for k, v in snapshot(subs=["a.x.com", "b.x.com"]).items()
        if k != "single_source_subdomains"
    }
    diff = diff_service.compute_diff("x.com", prev, cur)
    assert diff.new_subdomains == ["b.x.com"]
    assert diff.weak_new_subdomains == []


def test_single_source_new_host_is_quarantined_not_reported_as_new():
    prev = snapshot(subs=["a.x.com"])
    cur = snapshot(subs=["a.x.com", "flaky.x.com"], weak=["flaky.x.com"])

    diff = diff_service.compute_diff("x.com", prev, cur)

    assert diff.new_subdomains == []
    assert diff.weak_new_subdomains == ["flaky.x.com"]


def test_corroborated_new_host_is_still_reported_in_the_main_bucket():
    """弱证据分流不能顺手把真新增也吞掉 —— 那会把误报换成漏报。"""
    prev = snapshot(subs=["a.x.com"], weak=["a.x.com"])
    cur = snapshot(subs=["a.x.com", "real.x.com"], weak=["a.x.com"])

    diff = diff_service.compute_diff("x.com", prev, cur)

    assert diff.new_subdomains == ["real.x.com"]
    assert diff.weak_new_subdomains == []


def test_weak_removal_uses_the_previous_scans_strength():
    """消失的判定依据是**上次有多强** —— 这次它已经不在,拿这次的强度解释说不通。"""
    prev = snapshot(subs=["a.x.com", "gone.x.com"], weak=["gone.x.com"])
    cur = snapshot(subs=["a.x.com"])

    diff = diff_service.compute_diff("x.com", prev, cur)

    assert diff.removed_subdomains == []
    assert diff.weak_removed_subdomains == ["gone.x.com"]


def test_strong_removal_stays_in_the_main_bucket_even_if_now_missing():
    prev = snapshot(subs=["a.x.com", "gone.x.com"])  # 上次是两个源都见过的
    cur = snapshot(subs=["a.x.com"])

    diff = diff_service.compute_diff("x.com", prev, cur)

    assert diff.removed_subdomains == ["gone.x.com"]
    assert diff.weak_removed_subdomains == []


def test_flapping_single_source_host_never_shows_up_as_asset_change():
    """同一个弱主机连续三次"出现又消失",三次差异里都不该有资产变化。

    这是这一整套改动的目的:抖动从头到尾不得进入 new/removed。
    """
    base = snapshot(subs=["a.x.com"])
    with_weak = snapshot(subs=["a.x.com", "flaky.x.com"], weak=["flaky.x.com"])

    first = diff_service.compute_diff("x.com", base, with_weak)
    second = diff_service.compute_diff("x.com", with_weak, base)

    for diff in (first, second):
        assert diff.new_subdomains == []
        assert diff.removed_subdomains == []
    assert first.weak_new_subdomains == ["flaky.x.com"]
    assert second.weak_removed_subdomains == ["flaky.x.com"]


def test_build_snapshot_carries_single_source_set():
    result = NS(
        total_found=2,
        subdomains=["a.x.com", "b.x.com"],
        single_source_subdomains=["b.x.com"],
        total_assets=0,
        assets=[],
    )
    snap = diff_service.build_snapshot(
        domain="x.com",
        plan="basic",
        job_id="j3",
        finished_at=1.0,
        result=result,
        risk_score=0,
        degraded=False,
    )
    assert snap["single_source_subdomains"] == ["b.x.com"]
