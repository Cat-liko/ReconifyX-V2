"""DNS 情报的记录渲染与 1.1.9 推断(dns_service)。

为什么要单测:这些字符串会直接进 JSON、CSV、MD 和服务端响应,
"人能读"和"机器能再解析"两个要求同时压在上面,一旦格式走样很难在
集成测试里发现(集成测试只看域名列表)。

1.1.9 的三类推断(邮件服务商 / DNS 托管商 / SaaS 令牌)是纯 CPU 函数,单独测它们
才对得起"推断"这个词:一个错的结论会以"这家组织在用某某 SaaS"的形式写进报告,
而报告读者不会去核对那条 TXT 到底长什么样。**零真实网络**:``_query`` 与
``Resolver.resolve`` 全部打桩,跑测试的机器连着外网也不算例外。
"""

import dns.exception
import dns.resolver
import pytest

from app.core.config import Settings
from app.services import dns_service
from app.services.dns_service import (
    _format,
    _truncate,
    infer_mail_provider,
    infer_ns_provider,
    infer_saas,
)
from app.services.dns_service import (
    # conftest.py 把 dns_service.collect 换成了固定桩(别的用例只需要一份固定 DNS
    # 结果)。这里测的是真实现,所以导入期就绑定原始函数对象。
    collect as collect_dns,
)


class _Rdata:
    """最小化的 dnspython rdata 替身(只带被测字段)。"""

    def __init__(self, **kw):
        self.__dict__.update(kw)


def test_mx_keeps_preference_and_strips_trailing_dot():
    rdata = _Rdata(preference=10, exchange="mail.example.com.")
    assert _format(rdata, "MX") == "10 mail.example.com"


def test_null_mx_is_not_rendered_as_bare_zero():
    """RFC 7505:`MX 0 .` 曾被渲染成 "0",看着像"没有 MX 记录"。"""
    rdata = _Rdata(preference=0, exchange=".")
    assert _format(rdata, "MX") == "0 ."


def test_mx_preference_zero_with_real_host():
    rdata = _Rdata(preference=0, exchange="mx.example.com.")
    assert _format(rdata, "MX") == "0 mx.example.com"


def test_ns_strips_trailing_dot():
    assert _format(_Rdata(target="ns1.example.com."), "NS") == "ns1.example.com"


def test_txt_joins_character_strings():
    """长 TXT 会被拆成多个 255 字节的 character-string,必须拼回一条。"""
    rdata = _Rdata(strings=[b"v=spf1 ", b"include:_spf.example.com ~all"])
    assert _format(rdata, "TXT") == "v=spf1 include:_spf.example.com ~all"


def test_caa_decodes_bytes():
    rdata = _Rdata(flags=0, tag=b"issue", value=b"letsencrypt.org")
    assert _format(rdata, "CAA") == "0 issue letsencrypt.org"


def test_soa_summary_is_parseable():
    rdata = _Rdata(
        mname="ns1.example.com.",
        rname="hostmaster.example.com.",
        serial=2024010101,
        refresh=7200,
        retry=3600,
        expire=1209600,
        minimum=300,
    )
    out = _format(rdata, "SOA")
    assert out.startswith("ns1.example.com hostmaster.example.com ")
    for part in ("serial=2024010101", "refresh=7200", "minimum=300"):
        assert part in out


class _Settings:
    """_truncate 只读 DNS_MAX_RECORD_CHARS 这一个配置项。"""

    DNS_MAX_RECORD_CHARS = 32


def test_truncate_caps_long_values():
    assert len(_truncate("x" * 5000, _Settings())) <= 32
    assert _truncate("short", _Settings()) == "short"


def test_truncate_uses_settings_budget():
    squeezed = _truncate("y" * 500, _Settings())
    assert len(squeezed) <= 32


# ==================== 1.1.9:记录渲染 ====================


def test_srv_is_rendered_like_dig():
    """优先级 权重 端口 目标 —— 顺序与 dig 的输出一致,运维才能拿它去对账。"""
    rdata = _Rdata(priority=10, weight=60, port=5060, target="sip.example.com.")
    assert _format(rdata, "SRV") == "10 60 5060 sip.example.com"


def test_ptr_strips_trailing_dot():
    assert _format(_Rdata(target="mail.example.com."), "PTR") == "mail.example.com"


# ==================== 1.1.9:纯 CPU 推断 ====================


@pytest.mark.parametrize(
    "mx,expected",
    [
        (["10 aspmx.l.google.com"], "Google Workspace"),
        (["5 gmail-smtp-in.l.google.com"], "Google Workspace"),
        (["10 mx1.googlemail.com"], "Google Workspace"),
        (["0 example-com.mail.protection.outlook.com"], "Microsoft 365"),
        (["10 mx.zoho.com", "20 mx2.zoho.com"], "Zoho"),
        (["5 mxbiz1.qq.com"], "腾讯企业邮"),
        (["5 mx.example.com"], None),
        ([], None),
        (["0 ."], None),
    ],
)
def test_infer_mail_provider(mx, expected):
    """MX 指向谁,等于账号体系、日志与双因素在谁手上;认不出必须是 None。"""
    assert infer_mail_provider(mx) == expected


def test_infer_mail_provider_follows_rule_order():
    """迁移期一个域会同时挂着两家的 MX:规则顺序才是"在用哪套"的结论,不是记录顺序。"""
    mixed = ["10 example-com.mail.protection.outlook.com", "20 aspmx.l.google.com"]
    assert infer_mail_provider(mixed) == "Google Workspace"


@pytest.mark.parametrize(
    "ns,expected",
    [
        (["ada.ns.cloudflare.com"], "Cloudflare"),
        (["ns-1234.awsdns-12.org"], "AWS Route 53"),
        (["ns1-01.azure-dns.com"], "Azure DNS"),
        (["dns1.hichina.com"], "阿里云"),
        (["ns1.alidns.com"], "阿里云"),
        (["f1g1ns1.dnspod.net"], "腾讯云 DNSPod"),
        (["ns-cloud-a1.googledomains.com"], "Google Cloud DNS"),
        (["dns1.p01.nsone.net"], "NS1"),
        (["pdns1.ultradns.net"], "UltraDNS"),
        (["ns01.domaincontrol.com"], "GoDaddy"),
        (["ns1.name-services.com"], "DreamHost"),
        (["ns1.example.net"], None),
        ([], None),
    ],
)
def test_infer_ns_provider(ns, expected):
    """NS 回答的是"谁能让这些名字改变指向";认不出同样返回 None。"""
    assert infer_ns_provider(ns) == expected


def test_infer_saas_reads_domain_verification_tokens():
    txt = [
        "v=spf1 include:_spf.google.com ~all",
        "atlassian-domain-verification=abc123",
        "zoom-site-verification=xyz",
        "docusign=7f3c-1",
        "google-site-verification=abc",
    ]
    assert infer_saas(txt) == [
        "Atlassian (TXT)",
        "Docusign (TXT)",
        "Google (TXT)",
        "Zoom (TXT)",
    ]


def test_infer_saas_dedupes_and_ignores_case():
    assert infer_saas(
        ["ATLASSIAN-DOMAIN-VERIFICATION=a", "atlassian-domain-verification=b"]
    ) == ["Atlassian (TXT)"]


def test_infer_saas_requires_token_prefix():
    """``ms=`` 只认**开头**:子串匹配会把一条 "claims=…" 的 TXT 读成 Microsoft 令牌。"""
    assert infer_saas(["claims=abc"]) == []
    assert infer_saas(["MS=ms12345678"]) == ["Microsoft (TXT)"]


def test_infer_saas_covers_every_documented_token():
    tokens = {
        "atlassian-domain-verification": "Atlassian",
        "docusign=": "Docusign",
        "zoom-site-verification": "Zoom",
        "adobe-idp-site-verification": "Adobe",
        "facebook-domain-verification": "Meta",
        "google-site-verification": "Google",
        "ms=": "Microsoft",
        "shopify-verification": "Shopify",
        "salesforce": "Salesforce",
        "pardot": "Salesforce",
        "slack-domain-verification": "Slack",
        "apple-domain-verification": "Apple",
        "stripe-verification": "Stripe",
        "dropbox-domain-verification": "Dropbox",
        "cisco-ci-domain-verification": "Cisco",
        "webexdomainverification": "Webex",
        "miro-verification": "Miro",
        "notion-domain-verification": "Notion",
        "loom-verification": "Loom",
    }
    for token, name in tokens.items():
        assert infer_saas([f"{token}-value"]) == [f"{name} (TXT)"]


def test_infer_saas_does_not_guess_from_unrelated_records():
    """域名验证令牌是"确实在用"的证据;无关的 TXT 一条都不许变成结论。"""
    assert infer_saas(["v=spf1 -all", "hello world", ""]) == []


# ==================== 1.1.9:查询编排 ====================


async def test_srv_records_queries_the_six_service_names(monkeypatch):
    asked = []

    async def fake_query(resolver, name, rtype, settings):
        asked.append((name, rtype))
        return ["10 60 5060 sip.example.com"] if name == "_sip._tcp.example.com" else []

    monkeypatch.setattr(dns_service, "_query", fake_query)
    out = await dns_service._srv_records(object(), "example.com", Settings())

    assert out == ["_sip._tcp → 10 60 5060 sip.example.com"]
    assert len(asked) == 6
    # 服务名必须带域名后缀,否则问的是 "." 下的 _sip._tcp,永远没有答案
    assert ("_ldap._tcp.example.com", "SRV") in asked
    assert ("_xmpp-server._tcp.example.com", "SRV") in asked


async def test_dnssec_signed_when_parent_publishes_ds():
    class _Resolver:
        async def resolve(self, name, rtype):
            assert (name, rtype) == ("example.com", "DS")
            return [object()]

    assert await dns_service._dnssec_status(_Resolver(), "example.com", Settings()) == "signed"


@pytest.mark.parametrize(
    "error,expected",
    [
        (dns.resolver.NXDOMAIN(), "unsigned"),
        (dns.resolver.NoAnswer(), "unsigned"),
        (dns.exception.Timeout(), "unknown"),
        (dns.resolver.NoNameservers(), "unknown"),
    ],
)
async def test_dnssec_separates_unknown_from_unsigned(error, expected):
    """一次解析器抽风不能被写成"这个域没做 DNSSEC" —— 那是替用户编结论。"""

    class _Resolver:
        async def resolve(self, name, rtype):
            raise error

    assert await dns_service._dnssec_status(_Resolver(), "example.com", Settings()) == expected


async def test_ptr_records_query_at_most_four_ipv4(monkeypatch):
    asked = []

    async def fake_query(resolver, name, rtype, settings):
        asked.append(name)
        return ["mail.example.com"]

    monkeypatch.setattr(dns_service, "_query", fake_query)
    a = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "2001:db8::1", "junk"]

    out = await dns_service._ptr_records(object(), a, Settings())

    assert len(asked) == 4
    assert out == [
        "192.0.2.1 → mail.example.com",
        "192.0.2.2 → mail.example.com",
        "192.0.2.3 → mail.example.com",
        "192.0.2.4 → mail.example.com",
    ]


async def test_ptr_records_skip_ipv6_and_junk(monkeypatch):
    async def explode(*args, **kwargs):
        raise AssertionError("没有可用 IPv4 时不该发出任何查询")

    monkeypatch.setattr(dns_service, "_query", explode)
    assert await dns_service._ptr_records(object(), ["2001:db8::1", "junk"], Settings()) == []


async def test_ptr_records_respect_the_disable_switch(monkeypatch):
    async def explode(*args, **kwargs):
        raise AssertionError("DEEP_PTR_ENABLED=false 时不该反解")

    monkeypatch.setattr(dns_service, "_query", explode)
    settings = Settings()
    monkeypatch.setattr(settings, "DEEP_PTR_ENABLED", False)

    assert await dns_service._ptr_records(object(), ["192.0.2.1"], settings) == []


async def test_collect_fills_the_1919_fields(monkeypatch):
    """collect 的接线:新字段必须来自同一次查询,老字段语义一个字都不许变。"""
    answers = {
        ("example.com", "A"): ["192.0.2.1", "192.0.2.2", "2001:db8::1"],
        ("example.com", "NS"): ["ada.ns.cloudflare.com"],
        ("example.com", "MX"): ["10 aspmx.l.google.com"],
        ("example.com", "TXT"): ["v=spf1 -all", "atlassian-domain-verification=abc"],
        ("_sip._tcp.example.com", "SRV"): ["10 60 5060 sip.example.com"],
        ("_imaps._tcp.example.com", "SRV"): ["0 1 993 imaps.example.com"],
        ("1.2.0.192.in-addr.arpa.", "PTR"): ["mail.example.com"],
        ("2.2.0.192.in-addr.arpa.", "PTR"): ["vpn.example.com"],
    }

    async def fake_query(resolver, name, rtype, settings):
        return list(answers.get((name, rtype), []))

    async def fake_resolve(self, name, rtype, *args, **kwargs):
        assert (str(name), str(rtype)) == ("example.com", "DS")
        return [object()]

    monkeypatch.setattr(dns_service, "_query", fake_query)
    monkeypatch.setattr("dns.asyncresolver.Resolver.resolve", fake_resolve)

    intel = await collect_dns("example.com", Settings())

    assert intel.a == ["192.0.2.1", "192.0.2.2", "2001:db8::1"]
    assert intel.srv == [
        "_sip._tcp → 10 60 5060 sip.example.com",
        "_imaps._tcp → 0 1 993 imaps.example.com",
    ]
    assert intel.ptr == ["192.0.2.1 → mail.example.com", "192.0.2.2 → vpn.example.com"]
    assert intel.dnssec == "signed"
    assert intel.mail_provider == "Google Workspace"
    assert intel.ns_provider == "Cloudflare"
    assert intel.saas == ["Atlassian (TXT)"]
    # 1.1.8 的字段语义不变
    assert intel.has_spf is True
    assert intel.resolved is True
    assert intel.error is None


async def test_collect_with_no_records_keeps_defaults(monkeypatch):
    """一个什么都没有的域:新字段必须是空列表 / None,而不是报错或半截数据。"""

    async def fake_query(resolver, name, rtype, settings):
        return []

    async def fake_resolve(self, name, rtype, *args, **kwargs):
        raise dns.resolver.NoAnswer()

    monkeypatch.setattr(dns_service, "_query", fake_query)
    monkeypatch.setattr("dns.asyncresolver.Resolver.resolve", fake_resolve)

    intel = await collect_dns("example.com", Settings())

    assert intel.error is None
    assert (intel.srv, intel.ptr, intel.saas) == ([], [], [])
    assert (intel.mail_provider, intel.ns_provider) == (None, None)
    assert intel.dnssec == "unsigned"


async def test_collect_returns_none_when_dns_intel_disabled(monkeypatch):
    settings = Settings()
    monkeypatch.setattr(settings, "DNS_INTEL_ENABLED", False)

    assert await collect_dns("example.com", settings) is None
