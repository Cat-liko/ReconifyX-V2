"""证据强度:哪些子域是有第二个源佐证的,哪些只是"某个源说过一次"。

为什么专门为一个"计数"写一整套测试:冗余源从 3 个加到 15 个之后,**抖动**成了主要
噪声来源。一个只有 RapidDNS 见过的子域今天出现、明天不见、后天又出现 —— 如果变化
对比把它当资产变化,用户会在第三天开始忽略整个变化列表,而那正是这个工具的核心功能。

这层的四个不变量(破了任何一个都会让它从"降噪"变成"制造噪音"):
  1. 失败/超时的源**不能**被当成"它没见过"的证据(否则骨干一挂,全场都变弱证据);
  2. 只有 1 个源成功时**什么都不能标**(那是"我们只问了一个人",不是"证据不足");
  3. 来源不明(support=0)的主机不判弱 —— 没有记账不等于证据薄弱;
  4. 骨干源(CT)见过的名字判**强** —— 这条是实测之后补的:第一版判据
     (support==1 就算弱)在 crt.sh 超时的那一轮把 148 个子域里的 125 个(84%)
     标成弱证据,监控会从"太吵"直接变成"哑了"。
"""

import pytest
from adapter_helpers import make_settings

from app.main import _still_present
from app.services import basic
from app.services.sources.base import SourceResult


def _ok(name, *hosts):
    result = SourceResult(name)
    for host in hosts:
        result.add_host(host)
    return result.finalize(True, "")


def _fail(name, detail="upstream 502"):
    return SourceResult(name).finalize(False, detail)


class _FakeSource:
    """最小源替身:固定返回一组主机,fetch 时立即返回。"""

    def __init__(self, name, hosts=(), *, ok=True):
        self.name = name
        self._hosts = list(hosts)
        self._ok = ok

    async def fetch(self, client, domain, settings):
        result = SourceResult(self.name)
        for host in self._hosts:
            result.add_host(host)
        return result.finalize(self._ok, "" if self._ok else "upstream 502")


def _stub_legacy(monkeypatch, *, crtsh=(), crtsh_ok=True, certspotter=(), certspotter_ok=True):
    def make(name, hosts, ok):
        async def _fetch(client, domain, settings):
            result = SourceResult(name)
            for host in hosts:
                result.add_host(host)
            return result.finalize(ok, "" if ok else "upstream 502")

        return _fetch

    monkeypatch.setattr(basic, "_fetch_crtsh", make("crt.sh", crtsh, crtsh_ok))
    monkeypatch.setattr(
        basic, "_fetch_certspotter", make("certspotter", certspotter, certspotter_ok)
    )
    monkeypatch.setattr(basic, "_fetch_fofa", make("fofa", (), False))


def _patch_sources(monkeypatch, sources):
    monkeypatch.setattr(
        basic.passive_sources, "select_sources", lambda settings: (list(sources), [])
    )


class TestSupportCounts:
    def test_failed_source_is_not_evidence_of_absence(self):
        """失败源里的主机不能进账本 —— 它压根没跑成,谈不上"见过"。"""
        results = [_ok("urlscan", "a.example.com"), _fail("rapiddns", "a.example.com")]

        support, backbone = basic._evidence_ledger(results, "example.com")
        assert support == {"a.example.com": 1}  # 只有 urlscan 算
        assert backbone == set()  # 失败的非骨干源,更不可能提供骨干证据

    def test_counts_are_per_host(self):
        results = [
            _ok("crt.sh", "a.example.com", "b.example.com"),
            _ok("urlscan", "a.example.com"),
        ]

        support, _backbone = basic._evidence_ledger(results, "example.com")
        assert support == {"a.example.com": 2, "b.example.com": 1}

    def test_off_target_hosts_never_enter_the_ledger(self):
        """账本要跟最终清单用同一套归属校验,否则脏主机会被当成"有证据的资产"。"""
        results = [_ok("crt.sh", "a.example.com", "evil.example.com.attacker.net")]

        support, backbone = basic._evidence_ledger(results, "example.com")
        assert support == {"a.example.com": 1}
        assert backbone == {"a.example.com"}  # crt.sh 是骨干源,它的结论算主证据


class TestSingleSourceRule:
    def test_one_successful_source_marks_nothing(self):
        support = {"a.example.com": 1, "b.example.com": 1}

        assert basic._single_source_fqdns(
            ["a.example.com", "b.example.com"], support, set(), 1
        ) == []

    def test_two_sources_expose_the_single_source_ones(self):
        support = {"a.example.com": 2, "b.example.com": 1}

        assert basic._single_source_fqdns(
            ["a.example.com", "b.example.com"], support, set(), 2
        ) == ["b.example.com"]

    def test_unknown_provenance_is_not_weak(self):
        """适配器/兜底带进来的主机不在账本里 —— 没有记录不等于证据薄弱。"""
        assert basic._single_source_fqdns(["a.example.com"], {}, set(), 5) == []

    def test_output_is_sorted_for_stable_reports(self):
        support = {"b.example.com": 1, "a.example.com": 1}

        assert basic._single_source_fqdns(
            ["b.example.com", "a.example.com"], support, set(), 3
        ) == ["a.example.com", "b.example.com"]


class TestDiscoverWiring:
    async def test_host_seen_by_only_one_source_is_flagged(self, monkeypatch):
        _stub_legacy(monkeypatch, crtsh=["crtonly.example.com"], certspotter=["both.example.com"])
        _patch_sources(monkeypatch, [_FakeSource("otx", ["both.example.com", "otxonly.example.com"])])

        subdomains, _assets, _degraded, _sources, single_source = await basic.discover(
            "example.com", make_settings()
        )

        assert subdomains == ["both.example.com", "crtonly.example.com", "otxonly.example.com"]
        # both 被两个源见过 → 强;crtonly 只有 crt.sh 说过,但它是骨干源 → 强;
        # otxonly 只有一个可选源说过,没有任何骨干源佐证 → 弱。
        assert single_source == ["otxonly.example.com"]

    async def test_everything_is_corroborated_means_empty_list(self, monkeypatch):
        _stub_legacy(monkeypatch, crtsh=["a.example.com"], certspotter=["a.example.com"])
        _patch_sources(monkeypatch, [_FakeSource("otx", ["a.example.com"])])

        _subs, _assets, _degraded, _sources, single_source = await basic.discover(
            "example.com", make_settings()
        )

        assert single_source == []

    async def test_only_one_source_alive_means_no_weak_marking(self, monkeypatch):
        """骨干全挂、只有 1 个冗余源活着时:覆盖率问题归 degraded,不叠一层"弱证据"噪音。"""
        _stub_legacy(monkeypatch, crtsh=(), crtsh_ok=False, certspotter=(), certspotter_ok=False)
        _patch_sources(monkeypatch, [_FakeSource("otx", ["a.example.com", "b.example.com"])])

        subdomains, _assets, degraded, _sources, single_source = await basic.discover(
            "example.com", make_settings()
        )

        assert subdomains == ["a.example.com", "b.example.com"]
        assert degraded is True  # 覆盖率已经如实标在 degraded 上
        assert single_source == []  # 只问了一个人,不能说"证据薄弱"

    async def test_failed_extra_source_does_not_downgrade_the_survivors(self, monkeypatch):
        """urlscan 挂了,不该让 crt.sh 的主机变成"单源证据"。"""
        _stub_legacy(monkeypatch, crtsh=["a.example.com"], certspotter=["a.example.com"])
        _patch_sources(
            monkeypatch,
            [_FakeSource("urlscan", ["a.example.com"], ok=False), _FakeSource("otx", ["a.example.com"])],
        )

        _subs, _assets, _degraded, _sources, single_source = await basic.discover(
            "example.com", make_settings()
        )

        assert single_source == []

    async def test_backbone_evidence_is_not_downgraded_by_a_dead_mirror(self, monkeypatch):
        """实测教训:第一版判据在 crt.sh 超时那一轮把 84% 的子域判成弱证据。

        那一轮的真实数据是 148 个子域、125 个被判弱 —— 因为另一半骨干(certspotter)
        独自给出了绝大部分主机。骨干源的结论是**主证据**,不是"可疑的旁证";
        把它标弱等于把所有新增都隔离掉,监控从"太吵"直接变成"哑了"。
        """
        _stub_legacy(
            monkeypatch,
            crtsh=(),
            crtsh_ok=False,
            certspotter=["a.example.com", "b.example.com", "c.example.com"],
        )
        _patch_sources(
            monkeypatch,
            [_FakeSource("hackertarget", []), _FakeSource("rapiddns", ["sole.example.com"])],
        )

        subdomains, _assets, _degraded, _sources, single_source = await basic.discover(
            "example.com", make_settings()
        )

        # 骨干单独给的三条保持强;只有"仅被一个可选源看到"的那一条才是孤证。
        assert subdomains == [
            "a.example.com",
            "b.example.com",
            "c.example.com",
            "sole.example.com",
        ]
        assert single_source == ["sole.example.com"]


class TestStillPresent:
    def test_filters_hosts_that_left_the_final_list(self):
        assert _still_present(["a.example.com", "gone.example.com"], ["a.example.com"]) == [
            "a.example.com"
        ]

    def test_preserves_order_and_handles_none(self):
        assert _still_present(["b.example.com", "a.example.com"], ["a.example.com", "b.example.com"]) == [
            "b.example.com",
            "a.example.com",
        ]
        assert _still_present(None, ["a.example.com"]) == []
        assert _still_present([], []) == []


def test_scan_data_exposes_the_field_with_a_safe_default():
    """1.0 的输出里没有这个字段:默认值必须是空列表,不能让旧结果反序列化失败。"""
    from app.schemas.scan import ScanData

    data = ScanData(total_found=0, subdomains=[], total_assets=0, assets=[])
    assert data.single_source_subdomains == []


def test_diff_reports_weak_buckets_even_when_empty():
    """字段存在性也是契约的一部分:前端/API 消费者不该靠 KeyError 判断版本。"""
    from app.services import diff_service

    diff = diff_service.compute_diff("x.com", None, {"subdomains": ["a.x.com"]})
    assert diff.weak_new_subdomains == []
    assert diff.weak_removed_subdomains == []


@pytest.mark.parametrize("ok_sources", [0, 1])
def test_never_marks_when_fewer_than_two_sources_ok(ok_sources):
    assert (
        basic._single_source_fqdns(["a.example.com"], {"a.example.com": 1}, set(), ok_sources)
        == []
    )
