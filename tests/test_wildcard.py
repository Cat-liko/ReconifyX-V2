"""泛解析(2.0):判定链、状态语义、清单口径与接线。

这里测的是**结论**,不是"DNS 怎么调":所有网络查询都被 `_FakeResolver` 替掉。
随机标签本身不可复现(`secrets.token_hex`),所以除了少数用例把 token_hex 打桩
成固定序列之外,断言一律基于"父域 + 命中方式 + 计数",不基于具体名字。

为什么这个模块值得这么多用例:它是 2.0 唯一一个会**改变既有结论**的功能
(以前"解析到 IP"就是资产,现在可能是通配噪音)。它错了有两个方向:
误杀真名(把资产弄丢)与漏判通配(清单继续虚高),两条都要有测试盯着。
"""

from types import SimpleNamespace as NS

import dns.exception
import dns.resolver
import pytest

import app.main as main
import app.services.basic as basic
from app.core import depth as depth_profile
from app.core.config import get_settings
from app.schemas.scan import (
    AssetRecord,
    HostAsset,
    Inventory,
    IpIntel,
    ScanData,
    WildcardInfo,
    WildcardZone,
)
from app.services import risk_service
from app.services.deep import inventory, wildcard
from app.services.deep import resolve as deep_resolve
from app.services.deep.resolve import (
    STATUS_NXDOMAIN,
    STATUS_RESOLVED,
    STATUS_UNCHECKED,
    STATUS_WILDCARD,
    HostResolution,
)

# ==================== 夹具 ====================

#: 模块被 conftest 打桩之前的真实现,给 _patch 用(理由见 _patch)。
_REAL_DISCOVER = wildcard.discover


def _settings(**kw):
    """Settings 替身:wildcard 只读这几项,其余走 getattr 默认值。"""
    base = dict(
        WILDCARD_ENABLED=True,
        WILDCARD_SAMPLES=5,
        WILDCARD_HIT_RATE=0.8,
        WILDCARD_MAX_PARENTS=20,
        WILDCARD_REFINE_PARENTS=6,
        WILDCARD_BUDGET_SECONDS=8.0,
        WILDCARD_CONCURRENCY=6,
        WILDCARD_KEEP_STRONG=True,
        DNS_TIMEOUT_SECONDS=5.0,
    )
    base.update(kw)
    return NS(**base)


class _RRset:
    def __init__(self, ttl=300, name=""):
        self.ttl = ttl
        self.name = name


class _FakeAnswer:
    def __init__(self, ips=(), ttl=300, cname="", name=""):
        self._ips = list(ips)
        self.rrset = _RRset(ttl, name)
        self.canonical_name = cname

    def __iter__(self):
        return iter(self._ips)


class _FakeResolver:
    """只认识一张表的解析器。

    ``zones`` 模拟通配:``parent`` 下**任意一层**名字都返回同一批 IP(真实权威
    服务器配 `*.parent` 就是这个行为)。``answers`` 里登记的名字优先,用来表达
    "这个是真记录,IP 与通配不同"。
    """

    def __init__(
        self,
        zones=None,
        answers=None,
        soa="",
        soa_error=False,
        fail_all=False,
        fail_first=0,
    ):
        self.zones = dict(zones or {})
        self.answers = dict(answers or {})
        self.soa = soa
        self.soa_error = soa_error
        self.fail_all = fail_all
        self.fail_first = fail_first
        self.a_queries = 0
        self.queries = []

    async def resolve(self, name, rdtype, raise_on_no_answer=True):
        self.queries.append((name, rdtype))
        if rdtype == "SOA":
            if self.soa_error:
                raise dns.exception.Timeout()
            if self.soa:
                return _FakeAnswer(name=self.soa)
            raise dns.resolver.NXDOMAIN()
        if self.fail_all:
            raise dns.exception.Timeout()
        self.a_queries += 1
        if self.a_queries <= self.fail_first:
            # 前 N 个查询"丢包":复现真实环境里的并发丢包(见 wildcard._sample)
            raise dns.exception.Timeout()

        exact = self.answers.get(name)
        if exact is not None:
            state = exact[0]
            if state == "fail":
                raise dns.exception.Timeout()
            if state == "nx":
                raise dns.resolver.NXDOMAIN()
            if state == "noanswer":
                raise dns.resolver.NoAnswer()
            return _FakeAnswer(exact[1], exact[2], exact[3])

        for parent, (ips, ttl, cname) in self.zones.items():
            if name.endswith("." + parent) and name.count(".") == parent.count(".") + 1:
                return _FakeAnswer(ips, ttl, cname)
        raise dns.resolver.NXDOMAIN()


def _patch(monkeypatch, resolver):
    # conftest 为了让别的用例不碰真网,把 wildcard.discover 全局打桩成"没有通配区"。
    # 这个文件要测的正是它本身,所以在这里换回真实现(测试结束由 monkeypatch 还原)。
    monkeypatch.setattr(wildcard, "discover", _REAL_DISCOVER)
    monkeypatch.setattr(wildcard, "_resolver", lambda settings: resolver)
    return resolver


@pytest.fixture
def probe_names(monkeypatch):
    """把随机标签打桩成固定序列:rx-00000000 / rx-00000001 / …(便于脚本化回答)。"""
    counter = iter(range(256))
    monkeypatch.setattr(wildcard.secrets, "token_hex", lambda n: f"{next(counter):08x}")

    def name(index: int, parent: str = "example.com") -> str:
        return f"rx-{index:08x}.{parent}"

    return name


def _resolution(host, status=STATUS_RESOLVED, ips=(), cname=(), ttl=300):
    return HostResolution(host=host, status=status, ips=list(ips), cname=list(cname), ttl=ttl)


def _profile(parent="example.com", ips=("192.0.2.1",), cname="", ttl=300, zone=""):
    ips = frozenset(ips)
    return wildcard.WildcardProfile(
        parent=parent,
        ips=ips,
        nets=frozenset(net for net in (wildcard._net(ip) for ip in ips) if net),
        cname=cname,
        ttl=ttl,
        hit_rate=1.0,
        samples=5,
        zone=zone,
    )


# ==================== 原语 ====================


class TestPrimitives:
    def test_net_normalises_v4_to_24_and_v6_to_48(self):
        assert wildcard._net("203.0.113.77") == "203.0.113.0/24"
        assert wildcard._net("2001:db8::1") == "2001:db8::/48"
        assert wildcard._net("not-an-ip") == ""

    def test_ttl_tolerance_handles_resolver_cache_decay(self):
        assert wildcard._ttl_close(300, 300) is True
        assert wildcard._ttl_close(291, 300) is True  # 缓存里放了 9 秒
        assert wildcard._ttl_close(120, 300) is False
        assert wildcard._ttl_close(0, 300) is False  # 没有这个信息,不能当"接近"
        assert wildcard._ttl_close(None, 300) is False

    def test_evidence_only_ct_is_strong(self):
        assert wildcard._evidence(["crt.sh"]) == "ct"
        assert wildcard._evidence(["rapiddns", "urlscan"]) == "multi"
        assert wildcard._evidence(["rapiddns"]) == "single"
        assert wildcard._evidence([]) == "none"
        assert wildcard._evidence(None) == "none"

    def test_parents_puts_apex_first_and_ignores_singleton_parents(self):
        hosts = [
            "www.example.com",
            "api.example.com",
            "a.dev.example.com",
            "b.dev.example.com",
            "only.cdn.example.com",
        ]
        assert wildcard._parents(hosts, "example.com") == ["example.com", "dev.example.com"]

    def test_parents_ignores_names_outside_the_domain(self):
        assert wildcard._parents(["a.other.com", "b.other.com"], "example.com") == []

    def test_parents_of_the_apex_alone_is_empty(self):
        """只主动那一轮:清单里只有域名自己,没有可采样的父域(不该凭空发查询)。"""
        assert wildcard._parents(["example.com"], "example.com") == []

    def test_profile_for_prefers_the_deepest_zone(self):
        profiles = {
            "example.com": _profile("example.com", ips=("192.0.2.1",)),
            "dev.example.com": _profile("dev.example.com", ips=("198.51.100.1",)),
        }
        found = wildcard.profile_for("a.dev.example.com", profiles)
        assert found is not None and found.parent == "dev.example.com"
        # 浅层名字落回浅层区
        assert wildcard.profile_for("www.example.com", profiles).parent == "example.com"
        # 自己不是自己的通配(apex 不受 *.apex 影响)
        assert wildcard.profile_for("example.com", profiles) is None
        assert wildcard.profile_for("elsewhere.com", profiles) is None


# ==================== 采样与探测 ====================


class TestDiscover:
    async def test_all_probes_hit_creates_a_profile_with_zone(self, monkeypatch):
        resolver = _patch(
            monkeypatch,
            _FakeResolver(
                zones={"example.com": (["192.0.2.1", "192.0.2.2"], 300, "")},
                soa="example.com",
            ),
        )
        report = await wildcard.discover(
            ["a.example.com", "b.example.com"], "example.com", _settings()
        )
        assert list(report.profiles) == ["example.com"]
        profile = report.profiles["example.com"]
        assert profile.ips == frozenset({"192.0.2.1", "192.0.2.2"})
        assert profile.ttl == 300
        assert profile.zone == "example.com"
        assert profile.hit_rate == 1.0
        assert profile.label == "*.example.com"
        assert report.queries >= 5 and report.failures == 0
        assert resolver.queries[0][1] == "A"

    async def test_two_hits_out_of_five_is_not_a_wildcard(self, monkeypatch, probe_names):
        hits = {
            probe_names(i): ("ok", ["192.0.2.1"], 300, "") for i in range(2)
        }
        _patch(monkeypatch, _FakeResolver(answers=hits))
        report = await wildcard.discover(
            ["a.example.com", "b.example.com"], "example.com", _settings()
        )
        assert report.profiles == {}
        assert report.sampled == ["example.com"]
        # 命中率 40% 不够,但也不能当成"解析器坏了"
        assert report.failures == 0

    async def test_four_hits_out_of_five_is_a_wildcard(self, monkeypatch, probe_names):
        hits = {probe_names(i): ("ok", ["192.0.2.1"], 300, "") for i in range(4)}
        _patch(monkeypatch, _FakeResolver(answers=hits))
        report = await wildcard.discover(
            ["a.example.com", "b.example.com"], "example.com", _settings()
        )
        assert "example.com" in report.profiles
        assert report.profiles["example.com"].hit_rate == pytest.approx(0.8)

    async def test_unanswered_probes_never_look_like_hits(self, monkeypatch):
        """解析器抽风时只能"判不出通配",不能凭空造一个通配区出来。"""
        _patch(monkeypatch, _FakeResolver(fail_all=True))
        report = await wildcard.discover(
            ["a.example.com", "b.example.com"], "example.com", _settings()
        )
        assert report.profiles == {}
        assert report.failures == 5  # 5 个样本全部没问成
        assert "unanswered" in wildcard.note(report)

    async def test_dropped_probes_are_retried_once(self, monkeypatch):
        """实测坑:并发丢包会让真实存在的通配区判成"没有通配区"。只重试一次。"""
        _patch(
            monkeypatch,
            _FakeResolver(
                zones={"example.com": (["192.0.2.1"], 300, "")}, fail_first=5
            ),
        )
        report = await wildcard.discover(
            ["a.example.com", "b.example.com"], "example.com", _settings()
        )
        assert "example.com" in report.profiles
        assert report.failures == 0
        # 5 个样本 + 5 次重试 + 1 次 SOA(命中之后才查 zone apex)
        assert report.queries == 11

    async def test_retry_happens_at_most_once(self, monkeypatch):
        resolver = _patch(monkeypatch, _FakeResolver(fail_all=True))
        report = await wildcard.discover(
            ["a.example.com", "b.example.com"], "example.com", _settings()
        )
        assert report.profiles == {}
        # 每个样本最多问两次(原始 + 1 次重试),不做指数式重试
        assert len([q for q in resolver.queries if q[1] == "A"]) == 10

    async def test_soa_failure_keeps_the_zone_unknown_instead_of_guessing(self, monkeypatch):
        _patch(
            monkeypatch,
            _FakeResolver(
                zones={"example.com": (["192.0.2.1"], 300, "")}, soa_error=True
            ),
        )
        report = await wildcard.discover(
            ["a.example.com", "b.example.com"], "example.com", _settings()
        )
        assert report.profiles["example.com"].zone == ""

    async def test_known_zones_are_not_sampled_twice(self, monkeypatch):
        first = wildcard.WildcardReport(
            profiles={"example.com": _profile()}, sampled=["example.com"]
        )
        resolver = _patch(
            monkeypatch, _FakeResolver(zones={"dev.example.com": (["192.0.2.7"], 60, "")})
        )
        report = await wildcard.discover(
            ["a.example.com", "b.dev.example.com", "c.dev.example.com"],
            "example.com",
            _settings(),
            known=first,
        )
        assert set(report.profiles) == {"example.com", "dev.example.com"}
        assert resolver.queries, "第二段仍然应该去采新父域"
        assert [q for q, _t in resolver.queries if q.endswith("example.com") and q.count(".") == 1] == []

    async def test_cap_and_skip_are_recorded(self, monkeypatch):
        _patch(monkeypatch, _FakeResolver(zones={}))
        hosts = [
            "a.dev.example.com",
            "b.dev.example.com",
            "a.uat.example.com",
            "b.uat.example.com",
            "a.qa.example.com",
            "b.qa.example.com",
        ]
        report = await wildcard.discover(hosts, "example.com", _settings(), limit=2)
        assert len(report.sampled) == 2
        assert len(report.skipped) == 2  # apex + 另外两个父域里剩下的
        assert "not sampled" in wildcard.note(report)

    async def test_disabled_switch_does_not_query_at_all(self, monkeypatch):
        resolver = _patch(monkeypatch, _FakeResolver(zones={"example.com": (["1.1.1.1"], 60, "")}))
        report = await wildcard.discover(
            ["a.example.com"], "example.com", _settings(WILDCARD_ENABLED=False)
        )
        assert report.disabled is True
        assert report.profiles == {}
        assert resolver.queries == []
        assert "WILDCARD_ENABLED" in wildcard.note(report)


# ==================== 分类与写回 ====================


class TestApply:
    def test_matching_ips_demote_to_wildcard(self):
        resolutions = {"a.example.com": _resolution("a.example.com", ips=["192.0.2.1"])}
        stats = wildcard.apply(resolutions, {"example.com": _profile()})
        res = resolutions["a.example.com"]
        assert res.status == STATUS_WILDCARD
        assert isinstance(res.wildcard, WildcardInfo)
        assert res.wildcard.matched_by == "ip"
        assert res.wildcard.kept is False
        assert res.wildcard.label == "*.example.com"
        assert "任意名字都解析到同一批地址" in res.wildcard.note
        assert (stats["matched"], stats["demoted"], stats["kept"]) == (1, 1, 0)

    def test_a_distinct_ip_is_left_alone(self):
        """通配区下也可能有真实独立主机 —— IP 不同就是不同,一律保留。"""
        resolutions = {
            "real.example.com": _resolution("real.example.com", ips=["198.51.100.9"])
        }
        stats = wildcard.apply(resolutions, {"example.com": _profile()})
        assert resolutions["real.example.com"].status == STATUS_RESOLVED
        assert resolutions["real.example.com"].wildcard is None
        assert stats == {"matched": 0, "demoted": 0, "kept": 0}

    def test_cname_match_catches_cdn_wildcards(self):
        """CDN 背后的通配每次返回不同边缘 IP,只能靠 CNAME 目标认。"""
        profile = _profile(
            ips=("192.0.2.1",), cname="d111111abcdef8.cloudfront.net", ttl=60
        )
        resolutions = {
            "a.example.com": _resolution(
                "a.example.com",
                ips=["203.0.113.40"],  # 完全不同的边缘 IP
                cname=["d111111abcdef8.cloudfront.net"],
                ttl=60,
            )
        }
        wildcard.apply(resolutions, {"example.com": profile})
        assert resolutions["a.example.com"].status == STATUS_WILDCARD
        assert resolutions["a.example.com"].wildcard.matched_by == "cname"

    def test_subnet_and_ttl_match_catches_rotating_pool(self):
        profile = _profile(ips=("192.0.2.10",), ttl=300)
        resolutions = {
            "a.example.com": _resolution("a.example.com", ips=["192.0.2.77"], ttl=290)
        }
        wildcard.apply(resolutions, {"example.com": profile})
        assert resolutions["a.example.com"].status == STATUS_WILDCARD
        assert resolutions["a.example.com"].wildcard.matched_by == "subnet+ttl"

    def test_same_subnet_but_different_ttl_is_left_alone(self):
        profile = _profile(ips=("192.0.2.10",), ttl=300)
        resolutions = {
            "a.example.com": _resolution("a.example.com", ips=["192.0.2.77"], ttl=30)
        }
        wildcard.apply(resolutions, {"example.com": profile})
        assert resolutions["a.example.com"].status == STATUS_RESOLVED

    def test_certificate_evidence_keeps_the_name(self):
        resolutions = {"a.example.com": _resolution("a.example.com", ips=["192.0.2.1"])}
        stats = wildcard.apply(
            resolutions,
            {"example.com": _profile()},
            sources={"a.example.com": ["crt.sh"]},
        )
        res = resolutions["a.example.com"]
        assert res.status == STATUS_RESOLVED
        assert res.wildcard is not None and res.wildcard.kept is True
        assert res.wildcard.evidence == "ct"
        assert "按真名保留" in res.wildcard.note
        assert (stats["matched"], stats["demoted"], stats["kept"]) == (1, 0, 1)

    def test_several_aggregator_sources_are_not_enough(self):
        """聚合站会互相抄,通配噪音也会被一起抄进去 —— 只有 CT 才算证据。"""
        resolutions = {"a.example.com": _resolution("a.example.com", ips=["192.0.2.1"])}
        wildcard.apply(
            resolutions,
            {"example.com": _profile()},
            sources={"a.example.com": ["rapiddns", "urlscan"]},
        )
        assert resolutions["a.example.com"].status == STATUS_WILDCARD
        assert resolutions["a.example.com"].wildcard.evidence == "multi"

    def test_keep_strong_can_be_turned_off(self):
        resolutions = {"a.example.com": _resolution("a.example.com", ips=["192.0.2.1"])}
        wildcard.apply(
            resolutions,
            {"example.com": _profile()},
            sources={"a.example.com": ["certspotter"]},
            settings=_settings(WILDCARD_KEEP_STRONG=False),
        )
        assert resolutions["a.example.com"].status == STATUS_WILDCARD

    def test_non_resolved_rows_are_never_touched(self):
        resolutions = {
            "a.example.com": _resolution("a.example.com", status=STATUS_UNCHECKED),
            "b.example.com": _resolution("b.example.com", status=STATUS_NXDOMAIN),
            "c.example.com": _resolution("c.example.com", status=STATUS_WILDCARD),
        }
        stats = wildcard.apply(resolutions, {"example.com": _profile()})
        assert stats["matched"] == 0
        assert resolutions["a.example.com"].status == STATUS_UNCHECKED
        assert resolutions["c.example.com"].status == STATUS_WILDCARD

    def test_second_call_is_idempotent(self):
        """第二段解析之后会对**全部**结果重跑一次,不能把计数翻倍。"""
        resolutions = {"a.example.com": _resolution("a.example.com", ips=["192.0.2.1"])}
        profiles = {"example.com": _profile()}
        first = wildcard.apply(resolutions, profiles)
        second = wildcard.apply(resolutions, profiles)
        assert first["demoted"] == 1
        assert second == {"matched": 0, "demoted": 0, "kept": 0}

    def test_no_profile_is_a_no_op(self):
        resolutions = {"a.example.com": _resolution("a.example.com", ips=["192.0.2.1"])}
        assert wildcard.apply(resolutions, {}) == {"matched": 0, "demoted": 0, "kept": 0}
        assert resolutions["a.example.com"].status == STATUS_RESOLVED


# ==================== 报告说明 ====================


class TestNote:
    def test_empty_report_has_no_note(self):
        assert wildcard.note(wildcard.WildcardReport()) == ""

    def test_note_names_the_zone_and_the_counts(self):
        report = wildcard.WildcardReport(
            profiles={"example.com": _profile()},
            sampled=["example.com", "dev.example.com"],
        )
        text = wildcard.note(report, {"matched": 3, "demoted": 2, "kept": 1})
        assert "probed 2 parent zone(s)" in text
        assert "*.example.com" in text
        assert "2 name(s) synthesized" in text
        assert "1 kept by cert evidence" in text

    def test_note_says_none_found_when_nothing_hit(self):
        report = wildcard.WildcardReport(sampled=["example.com"])
        assert "none found" in wildcard.note(report)


# ==================== 解析层:TTL 与状态 ====================


class TestResolveCarriesTtl:
    async def test_ttl_is_captured_for_later_wildcard_judgement(self):
        resolver = _FakeResolver(answers={"a.example.com": ("ok", ["192.0.2.5"], 120, "")})
        res = await deep_resolve._resolve_one(resolver, "a.example.com")
        assert res.status == STATUS_RESOLVED
        assert res.ttl == 120
        assert res.wildcard is None

    async def test_status_semantics_stay_distinct(self):
        """四态(加通配是五态)是一条产品契约:四种失败方式不能混成一种。"""
        nx = await deep_resolve._resolve_one(_FakeResolver(answers={"a.example.com": ("nx",)}),
                                            "a.example.com")
        assert nx.status == STATUS_NXDOMAIN

        fail = await deep_resolve._resolve_one(
            _FakeResolver(answers={"a.example.com": ("fail",)}), "a.example.com"
        )
        # 解析器没答上来 ≠ 名字不存在
        assert fail.status == STATUS_UNCHECKED

        no_a = await deep_resolve._resolve_one(
            _FakeResolver(answers={"a.example.com": ("noanswer",)}), "a.example.com"
        )
        # 名字存在、只是没有 A 记录 —— 也不是"不存在",更不是"没查"
        assert no_a.status == deep_resolve.STATUS_UNRESOLVED
        assert no_a.resolved is False


# ==================== 清单口径 ====================


def _settings_for_inventory(rows=800):
    return NS(INVENTORY_MAX_ROWS=rows)


def _wild_info(parent="example.com", kept=False) -> WildcardInfo:
    return WildcardInfo(
        label=f"*.{parent}",
        parent=parent,
        zone=parent,
        ips=["192.0.2.1"],
        ttl=300,
        samples=5,
        hit_rate=1.0,
        matched_by="ip",
        kept=kept,
        evidence="ct" if kept else "none",
        note="x",
    )


class TestInventoryIntegration:
    def _build(self, res, subdomains=None, rows=800):
        return inventory.build(
            domain="example.com",
            subdomains=list(subdomains or res.keys()),
            assets=[],
            live_assets=[],
            resolutions=res,
            ip_intel={},
            settings=_settings_for_inventory(rows),
        )

    def test_five_buckets_add_up_and_zones_are_summarised(self):
        real = _resolution("www.example.com", ips=["198.51.100.1"])
        kept = _resolution("api.example.com", ips=["192.0.2.1"])
        kept.wildcard = _wild_info(kept=True)
        demoted = _resolution("x1.example.com", ips=["192.0.2.1"])
        demoted.wildcard = _wild_info()
        demoted.status = STATUS_WILDCARD
        dead = _resolution("dead.example.com", status=STATUS_NXDOMAIN)

        inv = self._build(
            {
                "www.example.com": real,
                "api.example.com": kept,
                "x1.example.com": demoted,
                "dead.example.com": dead,
            }
        )
        assert (inv.resolved, inv.unresolved, inv.nxdomain, inv.unchecked, inv.wildcard) == (
            2,
            0,
            1,
            0,
            1,
        )
        assert inv.resolved + inv.unresolved + inv.nxdomain + inv.unchecked + inv.wildcard == inv.total
        # kept 包含在 resolved 里,单独计数只是为了让报告能说"其中 N 个有证书证据"
        assert inv.wildcard_kept == 1
        assert len(inv.wildcard_zones) == 1
        zone = inv.wildcard_zones[0]
        assert isinstance(zone, WildcardZone)
        assert zone.parent == "example.com"
        assert zone.hosts == 2 and zone.demoted == 1 and zone.kept == 1

    def test_zones_are_counted_before_truncation(self):
        """清单被截断到 1 行时,"识别到几个通配区"仍要按全部主机算。"""
        res = {}
        for index in range(4):
            item = _resolution(f"x{index}.example.com", ips=["192.0.2.1"])
            item.wildcard = _wild_info()
            item.status = STATUS_WILDCARD
            res[item.host] = item
        inv = self._build(res, rows=1)
        assert len(inv.rows) == 1
        assert inv.total == 4
        assert inv.wildcard == 4
        assert inv.wildcard_zones[0].hosts == 4

    def test_wildcard_rows_sort_to_the_bottom(self):
        """排序垫底 → 截断先砍它们。否则 3000 行上限会被几千个假名字占满。"""
        real = _resolution("aaa.example.com", ips=["198.51.100.1"])
        noisy = _resolution("zzz.example.com", ips=["192.0.2.1"])
        noisy.wildcard = _wild_info()
        noisy.status = STATUS_WILDCARD
        inv = self._build({"aaa.example.com": real, "zzz.example.com": noisy})
        assert [row.host for row in inv.rows] == ["aaa.example.com", "zzz.example.com"]
        assert inv.rows[0].status == STATUS_RESOLVED

    def test_device_note_explains_wildcard_instead_of_missing_ip(self):
        demoted = _resolution("x1.example.com", ips=["192.0.2.1"])
        demoted.wildcard = _wild_info()
        demoted.status = STATUS_WILDCARD
        kept = _resolution("api.example.com", ips=["192.0.2.1"])
        kept.wildcard = _wild_info(kept=True)
        inv = self._build({"x1.example.com": demoted, "api.example.com": kept})
        by_host = {row.host: row for row in inv.rows}
        assert "通配" in by_host["x1.example.com"].device_note
        assert "证书" in by_host["api.example.com"].device_note

    def test_kept_rows_are_not_penalised_in_ordering(self):
        kept = _resolution("aaa.example.com", ips=["192.0.2.1"])
        kept.wildcard = _wild_info(kept=True)
        plain = _resolution("bbb.example.com", ips=["198.51.100.1"])
        inv = self._build({"aaa.example.com": kept, "bbb.example.com": plain})
        # 两者都是 resolved + 没端口:kept 不扣分,排序回到 host 字典序
        assert [row.host for row in inv.rows] == ["aaa.example.com", "bbb.example.com"]

    def test_wildcard_rows_do_not_inherit_the_shared_ip_ports(self):
        """通配行的 IP 是共享的:继承它的端口等于说几千个名字都开着 3306。"""
        shared = "192.0.2.1"
        real = _resolution("api.example.com", ips=[shared])
        demoted = _resolution("x1.example.com", ips=[shared])
        demoted.wildcard = _wild_info()
        demoted.status = STATUS_WILDCARD

        inv = inventory.build(
            domain="example.com",
            subdomains=["api.example.com", "x1.example.com"],
            assets=[AssetRecord(ip=shared, ports=[3306])],
            live_assets=[],
            resolutions={"api.example.com": real, "x1.example.com": demoted},
            ip_intel={shared: IpIntel(ip=shared, internetdb_ports=[3389], cloud="AWS")},
            settings=_settings_for_inventory(),
        )
        by_host = {row.host: row for row in inv.rows}
        assert by_host["api.example.com"].ports == [3306, 3389]
        assert by_host["x1.example.com"].ports == []
        assert by_host["x1.example.com"].ips == [shared]  # IP 仍然保留:它是证据
        assert by_host["x1.example.com"].risk_flags == []

    def test_unknown_status_still_folds_into_unchecked(self):
        broken = _resolution("a.example.com")
        broken.status = "weird"
        inv = self._build({"a.example.com": broken})
        assert inv.rows[0].status == STATUS_UNCHECKED


# ==================== 深度档与 API 元数据 ====================


class TestConfigurationWiring:
    def test_deep_profile_raises_the_wildcard_budget(self):
        base = get_settings()
        deep = depth_profile.apply(base, depth_profile.DEEP)
        assert deep.WILDCARD_MAX_PARENTS >= base.WILDCARD_MAX_PARENTS
        assert deep.WILDCARD_REFINE_PARENTS >= base.WILDCARD_REFINE_PARENTS
        assert deep.WILDCARD_BUDGET_SECONDS >= base.WILDCARD_BUDGET_SECONDS
        assert base.WILDCARD_MAX_PARENTS == 20  # 普通档就是 1.1.10 的上限,没被改
        changes = " ".join(depth_profile.changes(base, depth_profile.DEEP))
        assert "WILDCARD_MAX_PARENTS" in changes

    def test_normal_profile_is_untouched(self):
        base = get_settings()
        normal = depth_profile.apply(base, depth_profile.NORMAL)
        assert normal is base

    def test_api_meta_publishes_wildcard_limits(self):
        meta = main._api_meta()
        assert meta.version == main.settings.VERSION
        assert meta.limits["wildcard_enabled"] is True
        assert meta.limits["wildcard_max_parents"] >= 1
        assert meta.limits["deep_wildcard_max_parents_effective"] >= meta.limits["wildcard_max_parents"]


# ==================== 端到端接线 ====================


class TestDiscoveryEndToEnd:
    async def test_wildcard_names_are_demoted_and_not_probed(self, monkeypatch):
        """整条链路:探测 → 降级 → 清单计数 → 探活收敛。"""

        async def fake_discover(domain, settings, **kwargs):
            kwargs["host_sources"]["a.example.com"] = ["crt.sh"]
            return ["a.example.com", "b.example.com"], [], False, [], []

        async def fake_wildcard(hosts, domain, settings, *, known=None, limit=None):
            return wildcard.WildcardReport(
                profiles={"example.com": _profile(zone="example.com")},
                sampled=["example.com"],
            )

        monkeypatch.setattr(basic, "discover", fake_discover)
        monkeypatch.setattr(main.deep_wildcard, "discover", fake_wildcard)

        data, _degraded, _sources = await main._run_discovery("example.com")

        inv = data.inventory
        assert inv is not None
        # a 有证书证据 → 保留;b 没有 → 降级
        assert inv.resolved == 1 and inv.wildcard == 1
        assert inv.wildcard_kept == 1
        assert inv.resolved + inv.unresolved + inv.nxdomain + inv.unchecked + inv.wildcard == inv.total
        by_host = {row.host: row for row in inv.rows}
        assert by_host["a.example.com"].status == STATUS_RESOLVED
        assert by_host["b.example.com"].status == STATUS_WILDCARD
        assert "wildcard" in (inv.note or "")

        targets, note = main._probe_targets(list(data.subdomains), inv)
        assert targets == ["a.example.com"]
        assert "synthesized by a wildcard zone" in note

    async def test_when_everything_is_synthetic_nothing_is_probed(self, monkeypatch):
        async def fake_discover(domain, settings, **kwargs):
            return ["a.example.com", "b.example.com"], [], False, [], []

        async def fake_wildcard(hosts, domain, settings, *, known=None, limit=None):
            return wildcard.WildcardReport(
                profiles={"example.com": _profile()}, sampled=["example.com"]
            )

        monkeypatch.setattr(basic, "discover", fake_discover)
        monkeypatch.setattr(main.deep_wildcard, "discover", fake_wildcard)

        data, _d, _s = await main._run_discovery("example.com")
        assert data.inventory.wildcard == 2
        targets, note = main._probe_targets(list(data.subdomains), data.inventory)
        assert targets == []
        assert "synthesized" in note

    async def test_wildcard_off_keeps_every_name_resolved(self, monkeypatch):
        async def fake_discover(domain, settings, **kwargs):
            return ["a.example.com", "b.example.com"], [], False, [], []

        monkeypatch.setattr(basic, "discover", fake_discover)
        monkeypatch.setattr(main.settings, "WILDCARD_ENABLED", False, raising=False)

        data, _d, _s = await main._run_discovery("example.com")
        inv = data.inventory
        assert inv.wildcard == 0 and inv.resolved == 2
        assert inv.wildcard_zones == []

class TestRiskServiceSkipsWildcard:
    def test_shared_dangerous_port_is_reported_once(self):
        """通配行不该凭"共享 IP 开着 3306"给几千个合成名字各记一条 critical。"""
        rows = [
            HostAsset(host="a.example.com", status=STATUS_RESOLVED, ips=["192.0.2.1"], ports=[3306]),
            HostAsset(host="x.example.com", status=STATUS_WILDCARD, ips=["192.0.2.1"], ports=[3306]),
        ]
        data = ScanData(
            total_found=2,
            total_assets=0,
            inventory=Inventory(total=2, rows=rows, resolved=1, wildcard=1),
        )
        summary = risk_service.assess(data)
        assert [item.code for item in summary.items].count("DANGEROUS_PORT_EXPOSED") == 1
        risk_service.attach_flags(data)
        assert rows[0].risk_flags == ["PORT_3306"]
        assert rows[1].risk_flags == []
