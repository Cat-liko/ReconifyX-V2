"""IP 画像:三个来源的并发拼装与失败隔离(零真实网络)。

为什么测试重心全在"失败"而不是"成功":``collect`` 的输入完全是外部答案,它最该被验证的
不是"能不能问到",而是**问到一半时报告长什么样**。所以 DNS 全部打桩到
``dns.asyncresolver.Resolver.resolve``、HTTP 打桩到 ``httpx.AsyncClient.get`` ——
跑测试的机器可能连着外网,"碰巧能通"不算通过,能离线的才叫桩。

``classify_cloud`` 单独测:它是纯函数,也是这一层唯一会**推断**的地方。错一次的代价是
让人把 CDN 缓存节点当成原站,所以每个"认不出"的样例与认得出的样例同等重要。
"""

import asyncio
from types import SimpleNamespace

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx
import pytest

from app.core.config import Settings
from app.services.deep import ip_intel

# conftest.py 会把深度层的四个出口(含 ip_intel.collect)全局打桩,因为其它用例只
# 关心链路是否跑通。这里测的就是真实现,所以下面两个名字在**导入期**就绑定了原始
# 函数对象 —— 打桩之后它们仍指向真函数。
from app.services.deep.ip_intel import classify_cloud
from app.services.deep.ip_intel import collect as collect_intel

ORIGIN_LINE = "13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"
NAME_LINE = "13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"


def _settings(**over):
    """真实 Settings 再覆盖:开关的默认值必须与线上一致,否则测试证明不了什么。"""
    settings = Settings()
    for key, value in over.items():
        setattr(settings, key, value)
    return settings


def _reverse(ip: str) -> str:
    return ".".join(reversed(ip.split(".")))


def _idb_url(ip: str) -> str:
    return f"https://internetdb.shodan.io/{ip}"


class _Txt:
    """dnspython TXT rdata 的最小替身(``_txt_lines`` 只读 strings)。"""

    def __init__(self, text: str) -> None:
        self.strings = [text.encode("utf-8")]


class _Ptr:
    """PTR rdata 的最小替身(``_ptr`` 只读 target)。"""

    def __init__(self, target: str) -> None:
        self.target = target


class _Slow:
    """标记"这条查询永不返回",用来走预算取消那条路径。"""


class _Resp:
    """httpx.Response 的最小替身(只带被测代码读的两个东西)。"""

    def __init__(self, status_code: int, payload=None) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


@pytest.fixture
def dns_stub(monkeypatch):
    """按 (name, rtype) 摆答案;没摆的按"没有记录"返回空 answer。"""
    table: dict = {}
    calls: list = []

    async def fake_resolve(self, name, rtype, *args, **kwargs):
        key = (str(name).rstrip("."), str(rtype))
        calls.append(key)
        value = table.get(key)
        if isinstance(value, _Slow):
            await asyncio.sleep(30)
        if isinstance(value, Exception):
            raise value
        return value if value is not None else []

    monkeypatch.setattr(dns.asyncresolver.Resolver, "resolve", fake_resolve)
    return SimpleNamespace(table=table, calls=calls)


@pytest.fixture
def idb_stub(monkeypatch):
    """按 URL 摆答案;没摆的返回 404(InternetDB 表达"无记录"的方式)。"""
    table: dict = {}
    calls: list = []

    async def fake_get(self, url, **kwargs):
        calls.append(url)
        value = table.get(url)
        if isinstance(value, Exception):
            raise value
        if value is None:
            return _Resp(404)
        if isinstance(value, dict):
            return _Resp(200, value)
        return value

    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)
    return SimpleNamespace(table=table, calls=calls)


def _wire(dns_stub, ip: str, *, origin=None, name=None, ptr=None) -> None:
    """摆好一个 IP 的 origin / AS 名称 / PTR 三个答案;省略的参数表示没有记录。"""
    reverse = _reverse(ip)
    if origin is not None:
        dns_stub.table[(f"{reverse}.origin.asn.cymru.com", "TXT")] = [_Txt(origin)]
        if name is not None:
            asn = origin.split("|")[0].strip()
            dns_stub.table[(f"AS{asn}.asn.cymru.com", "TXT")] = [_Txt(name)]
    if ptr is not None:
        dns_stub.table[(f"{reverse}.in-addr.arpa", "PTR")] = [_Ptr(host) for host in ptr]


# ==================== classify_cloud:纯函数 ====================

#: 文档里的 14 个 ASN。剩下的 Imperva / Sucuri / Bunny 没有给号,走名称与 CPE。
_ASN_CASES = [
    ("AS13335", "Cloudflare"),
    ("AS16509", "AWS"),
    ("AS14618", "AWS"),
    ("AS8075", "Azure"),
    ("AS15169", "Google"),  # 8.8.8.8 是 Google 解析器,不是 GCP 主机;GCP 是 AS396982
    ("AS396982", "Google Cloud"),
    ("AS20940", "Akamai"),
    ("AS16625", "Akamai"),
    ("AS54113", "Fastly"),
    ("AS37963", "阿里云"),
    ("AS45102", "阿里云"),
    ("AS132203", "腾讯云"),
    ("AS136907", "华为云"),
    ("AS14061", "DigitalOcean"),
    ("AS63949", "Linode"),
    ("AS20473", "Vultr"),
    ("AS31898", "Oracle Cloud"),
]


@pytest.mark.parametrize("asn,expected", _ASN_CASES)
def test_classify_cloud_by_asn(asn, expected):
    assert classify_cloud(asn, None, (), ()) == expected


def test_classify_cloud_accepts_bare_and_lowercase_asn():
    """同一份数据在不同来源里写成 13335 / as13335 / AS13335,不能只认一种。"""
    for raw in ("13335", "as13335", " AS13335 "):
        assert classify_cloud(raw, None, (), ()) == "Cloudflare"


def test_every_documented_vendor_is_reachable():
    """文档列的 16 个厂商必须都能给出结论,不能有一条只能靠"看着像"。"""
    found = {classify_cloud(asn, None, (), ()) for asn, _ in _ASN_CASES}
    found |= {
        classify_cloud(None, "IMPERVA-AS, US", (), ()),
        classify_cloud(None, "SUCURI, US", (), ()),
        classify_cloud(None, "BUNNY-AS, SI", (), ()),
    }
    assert {
        "Cloudflare",
        "AWS",
        "Azure",
        "Google Cloud",
        "Akamai",
        "Fastly",
        "阿里云",
        "腾讯云",
        "华为云",
        "DigitalOcean",
        "Linode",
        "Vultr",
        "Oracle Cloud",
        "Imperva",
        "Sucuri",
        "Bunny",
    } <= found


def test_classify_cloud_falls_back_to_as_name_and_cpe_and_tag():
    assert classify_cloud("AS9999", "CLOUDFLARENET, US", (), ()) == "Cloudflare"
    assert classify_cloud(None, None, ["cpe:/a:fastly:fastly"], ()) == "Fastly"
    assert classify_cloud(None, None, (), ["akamai"]) == "Akamai"


def test_classify_cloud_reads_both_cpe_formats():
    """CPE 2.2(cpe:/a:…)与 2.3(cpe:2.3:a:…)的 vendor 字段位置不同。"""
    assert classify_cloud(None, None, ["cpe:/a:cloudflare:waf"], ()) == "Cloudflare"
    assert (
        classify_cloud(None, None, ["cpe:2.3:a:cloudflare:waf:1:*:*:*:*:*:*:*"], ())
        == "Cloudflare"
    )


def test_classify_cloud_numbers_beat_softer_evidence():
    """ASN 号是登记信息;名称 / CPE / 标签可能来自转租的机器。冲突时以号为准。"""
    assert classify_cloud("AS16509", "CLOUDFLARENET", ["cpe:/a:fastly:x"], ["akamai"]) == "AWS"


def test_classify_cloud_refuses_to_guess():
    """认不出必须是 None:generic 的 tag 与 CPE 里的 microsoft 都不足以指名云厂商。"""
    assert (
        classify_cloud(
            "AS64500",
            "SOME-HOSTING-NET, US",
            ["cpe:/o:microsoft:windows", "cpe:/a:nginx:nginx"],
            ["cdn", "cloud", "waf", "database"],
        )
        is None
    )
    assert classify_cloud(None, None, (), ()) is None
    assert classify_cloud("13335 14061", None, (), ()) is None


# ==================== collect:三来源并发 ====================


async def test_collect_merges_all_three_sources(dns_stub, idb_stub):
    _wire(dns_stub, "1.1.1.1", origin=ORIGIN_LINE, name=NAME_LINE, ptr=["one.one.one.one"])
    idb_stub.table[_idb_url("1.1.1.1")] = {
        "ip": "1.1.1.1",
        "ports": [80, 443, 8080],
        "cpes": ["cpe:/a:cloudflare:cloudflare"],
        "tags": ["cdn"],
        "vulns": ["CVE-2024-0001"],
        "hostnames": ["one.one.one.one", "cloudflare-dns.com"],
    }

    out = await collect_intel(["1.1.1.1"], _settings())

    assert set(out) == {"1.1.1.1"}
    intel = out["1.1.1.1"]
    assert intel.ip == "1.1.1.1"
    assert (intel.asn, intel.asn_name) == ("AS13335", "CLOUDFLARENET, US")
    assert (intel.netblock, intel.country, intel.registry) == ("1.1.1.0/24", "AU", "apnic")
    assert intel.ptr == ["one.one.one.one"]
    assert intel.internetdb_ports == [80, 443, 8080]
    assert intel.cpes == ["cpe:/a:cloudflare:cloudflare"]
    assert intel.tags == ["cdn"]
    assert intel.vulns == ["CVE-2024-0001"]
    assert intel.hostnames_seen == 2
    assert intel.cloud == "Cloudflare"
    # sources 是"实际成功的来源",顺序固定,报告模板据此稳定
    assert intel.sources == ["ptr", "asn", "internetdb"]
    assert intel.errors == []


async def test_internetdb_404_is_a_recorded_non_finding(dns_stub, idb_stub):
    """404 是"没有被动观测",不是失败 —— 这个 IP 必须照常返回,措辞要准。"""
    _wire(dns_stub, "1.1.1.1", origin=ORIGIN_LINE, name=NAME_LINE, ptr=["one.one.one.one"])

    intel = (await collect_intel(["1.1.1.1"], _settings()))["1.1.1.1"]

    assert intel.asn == "AS13335"
    assert intel.sources == ["ptr", "asn"]
    assert intel.errors == ["internetdb: no record"]
    assert intel.internetdb_ports == []


async def test_internetdb_failures_are_isolated(dns_stub, idb_stub):
    _wire(dns_stub, "1.1.1.1", origin=ORIGIN_LINE, name=NAME_LINE, ptr=["one.one.one.one"])
    idb_stub.table[_idb_url("1.1.1.1")] = _Resp(503)

    intel = (await collect_intel(["1.1.1.1"], _settings()))["1.1.1.1"]

    assert "internetdb" not in intel.sources
    assert intel.errors == ["internetdb: HTTP 503"]
    assert intel.asn == "AS13335"


async def test_internetdb_timeout_says_how_long_it_waited(dns_stub, idb_stub):
    """超时措辞里必须带秒数:读者要能判断是不是我们给得太短。"""
    _wire(dns_stub, "1.1.1.1", origin=ORIGIN_LINE, name=NAME_LINE, ptr=["one.one.one.one"])
    idb_stub.table[_idb_url("1.1.1.1")] = httpx.TimeoutException("slow")

    intel = (await collect_intel(
        ["1.1.1.1"], _settings(DEEP_INTERNETDB_TIMEOUT_SECONDS=2.0)
    ))["1.1.1.1"]

    assert intel.errors == ["internetdb: timeout after 2s"]


async def test_internetdb_transport_error_keeps_the_ip(dns_stub, idb_stub):
    _wire(dns_stub, "1.1.1.1", origin=ORIGIN_LINE, name=NAME_LINE, ptr=["one.one.one.one"])
    idb_stub.table[_idb_url("1.1.1.1")] = httpx.ConnectError("no route")

    intel = (await collect_intel(["1.1.1.1"], _settings()))["1.1.1.1"]

    assert intel.errors == ["internetdb: ConnectError"]
    assert intel.ptr == ["one.one.one.one"]
    assert intel.sources == ["ptr", "asn"]


async def test_internetdb_invalid_json_is_not_a_crash(dns_stub, idb_stub):
    _wire(dns_stub, "1.1.1.1", origin=ORIGIN_LINE, name=NAME_LINE, ptr=["one.one.one.one"])
    idb_stub.table[_idb_url("1.1.1.1")] = _Resp(200, ValueError("not json"))

    intel = (await collect_intel(["1.1.1.1"], _settings()))["1.1.1.1"]

    assert intel.errors == ["internetdb: invalid JSON"]


async def test_dns_timeout_does_not_drop_the_ip(dns_stub, idb_stub):
    """ASN 卡住时,PTR 与 InternetDB 照样有用;IP 绝不能因此消失。"""
    _wire(dns_stub, "1.1.1.1", ptr=["one.one.one.one"])
    dns_stub.table[("1.1.1.1.origin.asn.cymru.com", "TXT")] = dns.exception.Timeout()
    idb_stub.table[_idb_url("1.1.1.1")] = {"ports": [443], "tags": [], "cpes": [], "vulns": []}

    intel = (await collect_intel(["1.1.1.1"], _settings()))["1.1.1.1"]

    assert intel.asn is None
    assert intel.errors == ["asn: timeout after 2.5s"]
    assert intel.sources == ["ptr", "internetdb"]
    assert intel.internetdb_ports == [443]


async def test_all_three_failing_still_returns_the_ip(dns_stub, idb_stub):
    """三格全空也要返回:读者需要看见"查了,三个来源都没答",而不是少一行。"""
    dns_stub.table[("1.1.1.1.origin.asn.cymru.com", "TXT")] = dns.exception.Timeout()
    dns_stub.table[("1.1.1.1.in-addr.arpa", "PTR")] = dns.exception.Timeout()
    idb_stub.table[_idb_url("1.1.1.1")] = httpx.ConnectError("no route")

    out = await collect_intel(["1.1.1.1"], _settings())

    assert set(out) == {"1.1.1.1"}
    assert out["1.1.1.1"].sources == []
    assert len(out["1.1.1.1"].errors) == 3


async def test_missing_ptr_is_reported_as_no_record(dns_stub, idb_stub):
    _wire(dns_stub, "1.1.1.1", origin=ORIGIN_LINE, name=NAME_LINE)

    intel = (await collect_intel(["1.1.1.1"], _settings()))["1.1.1.1"]

    assert intel.ptr == []
    assert "ptr: no record" in intel.errors


async def test_asn_name_failure_does_not_lose_the_asn(dns_stub, idb_stub):
    """第二步(AS 名称)失败时,第一步的归属必须留着,且要留下这一步的记录。"""
    dns_stub.table[("1.1.1.1.origin.asn.cymru.com", "TXT")] = [_Txt(ORIGIN_LINE)]
    dns_stub.table[("AS13335.asn.cymru.com", "TXT")] = dns.exception.Timeout()
    _wire(dns_stub, "1.1.1.1", ptr=["one.one.one.one"])
    idb_stub.table[_idb_url("1.1.1.1")] = {"ports": [443]}

    intel = (await collect_intel(["1.1.1.1"], _settings()))["1.1.1.1"]

    assert (intel.asn, intel.netblock) == ("AS13335", "1.1.1.0/24")
    assert intel.asn_name is None
    assert "asn" in intel.sources
    assert intel.errors == ["asn_name: timeout after 2.5s"]


async def test_multi_origin_txt_takes_the_first_line(dns_stub, idb_stub):
    """一条 TXT 里可能有多行(同一 IP 落在多个前缀上),只认第一行。"""
    _wire(
        dns_stub,
        "1.1.1.1",
        origin=ORIGIN_LINE + "\n64500 | 9.9.9.0/24 | US | arin | 2020-01-01",
        name=NAME_LINE,
    )

    intel = (await collect_intel(["1.1.1.1"], _settings()))["1.1.1.1"]

    assert (intel.asn, intel.netblock) == ("AS13335", "1.1.1.0/24")


async def test_malformed_origin_record_is_not_parsed_into_a_fake_asn(dns_stub, idb_stub):
    _wire(dns_stub, "1.1.1.1", origin="no pipes at all", ptr=["one.one.one.one"])
    idb_stub.table[_idb_url("1.1.1.1")] = {"ports": []}

    intel = (await collect_intel(["1.1.1.1"], _settings()))["1.1.1.1"]

    assert intel.asn is None
    assert intel.errors == ["asn: malformed record"]


async def test_ipv6_skips_asn_but_keeps_the_other_sources(dns_stub, idb_stub):
    """IPv6 的反写先不做:拼错了查回来的是别人的 ASN,所以宁可空着并写清原因。"""
    idb_stub.table[_idb_url("2606:4700::1111")] = {"ports": [443], "tags": ["cdn"]}

    intel = (await collect_intel(["2606:4700::1111"], _settings()))["2606:4700::1111"]

    assert intel.asn is None
    assert "asn: IPv6 not supported" in intel.errors
    assert intel.internetdb_ports == [443]


async def test_invalid_address_is_reported_not_dropped(dns_stub, idb_stub):
    intel = (await collect_intel(["not-an-ip"], _settings()))["not-an-ip"]

    assert "ptr: invalid address" in intel.errors
    assert "asn: invalid address" in intel.errors


async def test_resolver_failure_only_costs_the_dns_sources(dns_stub, idb_stub, monkeypatch):
    """解析器起不来时 InternetDB 仍要跑:这层画像不能因为 resolv.conf 坏掉就整片消失。"""
    monkeypatch.setattr(ip_intel, "_build_resolver", lambda settings: None)
    idb_stub.table[_idb_url("1.1.1.1")] = {"ports": [80], "tags": []}

    intel = (await collect_intel(["1.1.1.1"], _settings()))["1.1.1.1"]

    assert intel.sources == ["internetdb"]
    assert intel.errors == ["ptr: resolver unavailable", "asn: resolver unavailable"]


# ==================== 开关、上限、预算 ====================


async def test_master_switch_returns_empty_without_any_lookup(dns_stub, idb_stub):
    _wire(dns_stub, "1.1.1.1", origin=ORIGIN_LINE, name=NAME_LINE, ptr=["one.one.one.one"])

    out = await collect_intel(["1.1.1.1"], _settings(DEEP_IP_INTEL_ENABLED=False))

    assert out == {}
    assert dns_stub.calls == []
    assert idb_stub.calls == []


async def test_disabled_sources_are_silent_not_failed(dns_stub, idb_stub):
    """关掉的来源不该在 errors 里留下任何痕迹:那是用户的配置,不是失败。"""
    _wire(dns_stub, "1.1.1.1", origin=ORIGIN_LINE, name=NAME_LINE, ptr=["one.one.one.one"])

    intel = (await collect_intel(
        ["1.1.1.1"],
        _settings(DEEP_ASN_ENABLED=False, DEEP_INTERNETDB_ENABLED=False),
    ))["1.1.1.1"]

    assert intel.sources == ["ptr"]
    assert intel.errors == []
    assert idb_stub.calls == []


async def test_disabled_ptr_makes_no_reverse_lookup(dns_stub, idb_stub):
    _wire(dns_stub, "1.1.1.1", origin=ORIGIN_LINE, name=NAME_LINE, ptr=["one.one.one.one"])

    intel = (await collect_intel(["1.1.1.1"], _settings(DEEP_PTR_ENABLED=False)))["1.1.1.1"]

    assert intel.ptr == []
    assert intel.sources == ["asn"]
    assert not any(rtype == "PTR" for _, rtype in dns_stub.calls)


async def test_enrich_cap_slices_and_keeps_order(dns_stub, idb_stub):
    """超出 DEEP_MAX_IP_ENRICH 的 IP 直接丢弃(不是截断数据),顺序即调用方给的优先级。"""
    out = await collect_intel(
        ["1.1.1.1", "9.9.9.9", "8.8.8.8"], _settings(DEEP_MAX_IP_ENRICH=2)
    )

    assert list(out) == ["1.1.1.1", "9.9.9.9"]
    assert idb_stub.calls == [_idb_url("1.1.1.1"), _idb_url("9.9.9.9")]


async def test_duplicate_and_blank_ips_are_collapsed(dns_stub, idb_stub):
    out = await collect_intel(["", "1.1.1.1", "1.1.1.1"], _settings())

    assert list(out) == ["1.1.1.1"]
    assert idb_stub.calls == [_idb_url("1.1.1.1")]


async def test_ptr_cap_marks_later_ips_as_not_checked(dns_stub, idb_stub):
    """"没查"和"没查到"必须分开:否则预算外的 IP 看起来像"反解都没有名字"。"""
    _wire(dns_stub, "1.1.1.1", ptr=["one.one.one.one"])
    _wire(dns_stub, "9.9.9.9", ptr=["dns9.example.net"])

    out = await collect_intel(["1.1.1.1", "9.9.9.9"], _settings(DEEP_MAX_PTR=1))

    assert out["1.1.1.1"].ptr == ["one.one.one.one"]
    assert out["9.9.9.9"].ptr == []
    assert "ptr: not checked (DEEP_MAX_PTR=1)" in out["9.9.9.9"].errors


async def test_budget_drops_unfinished_ips_only(dns_stub, idb_stub):
    """预算到点时还在跑的 IP 不进返回值:空壳会让人以为"查过了,什么都没有"。"""
    _wire(dns_stub, "9.9.9.9", origin=ORIGIN_LINE, name=NAME_LINE)
    dns_stub.table[("8.8.8.8.origin.asn.cymru.com", "TXT")] = _Slow()
    dns_stub.table[("8.8.8.8.in-addr.arpa", "PTR")] = _Slow()

    out = await collect_intel(["9.9.9.9", "8.8.8.8"], _settings(), budget=0.05)

    assert list(out) == ["9.9.9.9"]
    assert out["9.9.9.9"].asn == "AS13335"


async def test_zero_budget_waits_for_nothing(dns_stub, idb_stub):
    dns_stub.table[("1.1.1.1.origin.asn.cymru.com", "TXT")] = _Slow()
    dns_stub.table[("1.1.1.1.in-addr.arpa", "PTR")] = _Slow()

    assert await collect_intel(["1.1.1.1"], _settings(), budget=0) == {}


async def test_concurrency_setting_is_respected(dns_stub, idb_stub):
    """并发上限只是限流,不能把结果变少;这里用 1 个并发跑 3 个 IP。"""
    out = await collect_intel(
        ["1.1.1.1", "9.9.9.9", "8.8.8.8"], _settings(DEEP_IP_CONCURRENCY=1)
    )

    assert sorted(out) == ["1.1.1.1", "8.8.8.8", "9.9.9.9"]


async def test_empty_input_needs_no_network(dns_stub, idb_stub):
    assert await collect_intel([], _settings()) == {}
    assert dns_stub.calls == []
    assert idb_stub.calls == []
