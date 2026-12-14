"""域名注册情报:RDAP / WHOIS 解析与回退(全程不联网)。

夹具来源
--------
下面这些是 2026-12-14 **一次性抓取**的真实公开数据,裁掉了免责声明等无关段落;
测试运行时不会再联网(所有网络入口都被打桩,只剩 127.0.0.1 上的假 WHOIS 服务)。

  - ``RDAP_GITHUB``:
    ``https://rdap.verisign.com/com/v1/domain/github.com`` 的 200 响应,也是
    ``https://rdap.org/domain/github.com`` 302 之后落到的那个注册局端点。
  - ``RDAP_NOT_FOUND``:``https://rdap.iana.org/domain/github.com`` 的 404 响应。
    注意它是 **404 而不是 302**:IANA 自己的 RDAP 只答 TLD 对象(``/domain/com`` 才
    200),所以仓库里 ``DEEP_RDAP_URL`` 的默认值实际上拿不到域名的注册信息,这条
    回退路径在真实环境里一定会走到 —— 也正因为如此,WHOIS 兜底不是装饰品。
  - ``WHOIS_GITHUB``:``whois.verisign-grs.com`` 的 ``github.com`` 输出。
  - ``WHOIS_IO``:``whois.nic.io`` 的 ``example.io`` 输出(带
    ``Registrant Organization`` 与 REDACTED 占位符)。
  - ``WHOIS_IANA_TLD``:``whois.iana.org`` 对 ``github.com`` 的回答 —— 它其实是
    **.com 这个 TLD 的记录** + 一行 ``refer:``,用来测"不是本域名的记录要整段丢掉、
    只跟 refer 跳一跳"。
  - ``WHOIS_NOT_FOUND``:``whois.nic.me`` 的 ``example.me``(真实的空记录)。

``WHOIS_LOWER_KEYS`` / ``RDAP_REGISTRANT`` / ``RDAP_TOP_ABUSE`` 是**等价片段**,
不是抓来的,已各自在注释里说明原因。
"""

import asyncio
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.core.config import Settings
from app.services.deep import whois

S = Settings()

#: ``tests/conftest.py`` 会把 ``app.services.deep.whois.lookup`` 换成离线桩(给跑整条
#: 扫描流水线的用例用),所以这里在导入时把真函数抓住 —— 本文件要测的恰好就是 lookup
#: 自己的回退逻辑。它下面的两个网络入口(httpx 客户端、whois:43)在每个用例里都被
#: 打桩,不存在真实出网。
REAL_LOOKUP = whois.lookup

# ---------------------------------------------------------------------------
# 真实夹具:RDAP(verisign 的 github.com)
# ---------------------------------------------------------------------------

RDAP_GITHUB = {
    "rdapConformance": ["rdap_level_0", "icann_rdap_technical_implementation_guide_1"],
    "objectClassName": "domain",
    "handle": "1264983250_DOMAIN_COM-VRSN",
    "ldhName": "GITHUB.COM",
    "links": [
        {
            "value": "https://rdap.verisign.com/com/v1/domain/github.com",
            "rel": "self",
            "href": "https://rdap.verisign.com/com/v1/domain/github.com",
            "type": "application/rdap+json",
        },
        {
            "value": "https://rdap.verisign.com/com/v1/domain/github.com",
            "rel": "related",
            "href": "https://rdap.markmonitor.com/rdap/domain/GITHUB.COM",
            "type": "application/rdap+json",
        },
    ],
    "status": ["client delete prohibited", "client transfer prohibited", "client update prohibited"],
    "entities": [
        {
            "objectClassName": "entity",
            "handle": "292",
            "roles": ["registrar"],
            "publicIds": [{"type": "IANA Registrar ID", "identifier": "292"}],
            "vcardArray": [
                "vcard",
                [
                    ["version", {}, "text", "4.0"],
                    ["fn", {}, "text", "MarkMonitor Inc."],
                ],
            ],
            "entities": [
                {
                    "objectClassName": "entity",
                    "roles": ["abuse"],
                    "vcardArray": [
                        "vcard",
                        [
                            ["version", {}, "text", "4.0"],
                            ["fn", {}, "text", ""],
                            ["tel", {"type": "voice"}, "uri", "tel:+1.2086851750"],
                            ["email", {}, "text", "abusecomplaints@markmonitor.com"],
                        ],
                    ],
                }
            ],
        }
    ],
    "events": [
        {"eventAction": "registration", "eventDate": "2007-10-09T18:20:50Z"},
        {"eventAction": "expiration", "eventDate": "2028-10-09T18:20:50Z"},
        {"eventAction": "last changed", "eventDate": "2026-09-07T09:22:52Z"},
        {"eventAction": "last update of RDAP database", "eventDate": "2026-12-14T01:27:29Z"},
    ],
    "nameservers": [
        {"objectClassName": "nameserver", "ldhName": "DNS1.P08.NSONE.NET"},
        {"objectClassName": "nameserver", "ldhName": "DNS2.P08.NSONE.NET"},
        {"objectClassName": "nameserver", "ldhName": "DNS3.P08.NSONE.NET"},
        {"objectClassName": "nameserver", "ldhName": "DNS4.P08.NSONE.NET"},
        {"objectClassName": "nameserver", "ldhName": "NS-1283.AWSDNS-32.ORG"},
        {"objectClassName": "nameserver", "ldhName": "NS-1707.AWSDNS-21.CO.UK"},
        {"objectClassName": "nameserver", "ldhName": "NS-421.AWSDNS-52.COM"},
        {"objectClassName": "nameserver", "ldhName": "NS-520.AWSDNS-01.NET"},
    ],
    "secureDNS": {"delegationSigned": False},
}

#: 真实的 404(rdap.iana.org):注意它是 errorCode 对象,没有 events/entities
RDAP_NOT_FOUND = {
    "rdapConformance": ["rdap_level_0"],
    "errorCode": 404,
    "title": "Not Found",
    "description": ["Domain not found :", "github.com"],
    "notices": [
        {"title": "Terms of Service", "description": ["Terms of Service"]},
        {"title": "Privacy Policy", "description": ["Privacy Policy"]},
    ],
}

#: 等价片段:结构抄自上面真实的 registrar entity,只把 roles 换成 registrant ——
#: 真实域名在隐私保护下通常根本不返回 registrant 实体,抓不到这样的样本。
RDAP_REGISTRANT = {
    "objectClassName": "domain",
    "ldhName": "EXAMPLE.COM",
    "entities": [
        {
            "objectClassName": "entity",
            "roles": ["registrant"],
            "vcardArray": [
                "vcard",
                [
                    ["version", {}, "text", "4.0"],
                    ["fn", {}, "text", "Example Org"],
                ],
            ],
        }
    ],
}

#: 等价片段:abuse 实体挂在顶层(而非注册商下面)。真实注册局里两种挂法都有,
#: 但一次抓取只能碰到其中一种,所以这里按 RFC 9083 允许的另一种结构手写。
RDAP_TOP_ABUSE = {
    "objectClassName": "domain",
    "ldhName": "EXAMPLE.COM",
    "entities": [
        {
            "objectClassName": "entity",
            "roles": ["registrar"],
            "vcardArray": ["vcard", [["fn", {}, "text", "Registrar LLC"]]],
        },
        {
            "objectClassName": "entity",
            "roles": ["abuse"],
            "vcardArray": ["vcard", [["email", {}, "text", "abuse@example.net"]]],
        },
    ],
}

# ---------------------------------------------------------------------------
# 真实夹具:WHOIS 文本
# ---------------------------------------------------------------------------

WHOIS_GITHUB = """   Domain Name: GITHUB.COM
   Registry Domain ID: 1264983250_DOMAIN_COM-VRSN
   Registrar WHOIS Server: whois.markmonitor.com
   Registrar URL: http://www.markmonitor.com
   Updated Date: 2026-09-07T09:22:52Z
   Creation Date: 2007-10-09T18:20:50Z
   Registry Expiry Date: 2028-10-09T18:20:50Z
   Registrar: MarkMonitor Inc.
   Registrar IANA ID: 292
   Registrar Abuse Contact Email: abusecomplaints@markmonitor.com
   Registrar Abuse Contact Phone: +1.2086851750
   Domain Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited
   Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
   Domain Status: clientUpdateProhibited https://icann.org/epp#clientUpdateProhibited
   Name Server: DNS1.P08.NSONE.NET
   Name Server: DNS2.P08.NSONE.NET
   Name Server: DNS3.P08.NSONE.NET
   Name Server: DNS4.P08.NSONE.NET
   Name Server: NS-1283.AWSDNS-32.ORG
   Name Server: NS-1707.AWSDNS-21.CO.UK
   Name Server: NS-421.AWSDNS-52.COM
   Name Server: NS-520.AWSDNS-01.NET
   DNSSEC: unsigned
   URL of the ICANN Whois Inaccuracy Complaint Form: https://www.icann.org/wicf/
>>> Last update of whois database: 2026-12-14T01:25:44Z <<<
"""

WHOIS_IO = """Domain Name: example.io
Registry Domain ID: REDACTED
Registrar WHOIS Server: whois.namecheap.com
Registrar URL: https://www.namecheap.com/
Updated Date: 2026-10-28T07:07:20Z
Creation Date: 2011-11-22T01:38:41Z
Registry Expiry Date: 2027-11-22T01:38:41Z
Registrar: NameCheap, Inc.
Registrar IANA ID: 1068
Registrar Abuse Contact Email: abuse@namecheap.com
Registrar Abuse Contact Phone: +1.9854014545
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
Registry Registrant ID: REDACTED
Registrant Name: REDACTED
Registrant Organization: Privacy service provided by WITHHELD FOR PRIVACY LLC
Registrant Street: REDACTED
Registrant City: REDACTED
Registrant Country: US
Registrant Email: REDACTED
Name Server: ns1.digitalocean.com
Name Server: ns2.digitalocean.com
Name Server: ns3.digitalocean.com
DNSSEC: unsigned
"""

WHOIS_IANA_TLD = """% IANA WHOIS server
% for more information on IANA, visit http://www.iana.org
% This query returned 1 object

refer:        whois.verisign-grs.com

domain:       COM

organisation: VeriSign Global Registry Services
address:      12061 Bluemont Way
address:      Reston VA 20190
address:      United States of America (the)

nserver:      A.GTLD-SERVERS.NET 192.5.6.30 2001:503:a83e:0:0:0:2:30
nserver:      B.GTLD-SERVERS.NET 192.33.14.30 2001:503:231d:0:0:0:2:30

created:      1985-01-01
changed:      2026-11-25
status:       ACTIVE
"""

WHOIS_NOT_FOUND = """This premium domain is available for purchase. To register the domain, please contact premium@identity.digital.
Domain not found.
>>> Last update of WHOIS database: 2026-12-14T01:27:43Z <<<
"""

#: 等价片段(不是抓来的):公开 WHOIS 里很难同时拿到"一个真域名记录 + 这套小写键名",
#: 所以这里照 ccTLD 服务器常见的小写写法手写 —— 键名取 ``created:`` / ``changed:`` /
#: ``nserver:`` / ``status:``,正是设计契约要求覆盖的那几种变体,只把域名换成 example.com。
WHOIS_LOWER_KEYS = """Domain: EXAMPLE.COM
created: 1995-08-14
changed: 2024-03-02
expires: 2026-08-13
registrar: RESERVED-Internet Assigned Numbers Authority
nserver: NS.ICANN.ORG
nserver: A.IANA-SERVERS.NET
status: active
"""

WHOIS_REDACTED_ONLY = """Domain Name: redacted.example
Registrant Name: REDACTED
Registry Expiry Date: 2030-01-01
"""


# ---------------------------------------------------------------------------
# 打桩:httpx 客户端与 WHOIS:43
# ---------------------------------------------------------------------------


class FakeResponse:
    def __init__(self, payload=None, status_code=200, url="https://rdap.verisign.com/com/v1/domain/github.com"):
        self.payload = payload
        self.status_code = status_code
        self.url = url

    def json(self):
        if self.payload is None:
            raise ValueError("not JSON")
        return self.payload


class FakeClient:
    """替身 AsyncClient:记录请求过的 URL,按需返回固定响应或直接抛异常。"""

    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.urls = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc_info):
        return False

    async def get(self, url, **kwargs):
        self.urls.append(url)
        if self.error is not None:
            raise self.error
        return self.response


@pytest.fixture(autouse=True)
def _reset_rdap_bootstrap(monkeypatch):
    """每个用例前清掉模块级 RDAP 引导缓存。

    引导数据是进程级缓存(70 KB),但测试之间必须归零:否则"前一个用例碰巧灌了一份
    服务表"会让后面的用例悄悄走另一条分支,而那种失败最后总是指向错误的模块。
    """
    monkeypatch.setitem(whois._rdap_bootstrap, "services", None)


def seed_bootstrap(monkeypatch, mapping=None) -> None:
    """把引导表换成固定值,让测试不依赖 data.iana.org。"""
    services = mapping or [
        [["com", "net"], ["https://rdap.verisign.com/com/v1/"]],
        [["org"], ["https://rdap.publicinterestregistry.org/rdap/"]],
    ]
    monkeypatch.setitem(whois._rdap_bootstrap, "services", services)


def use_http(monkeypatch, *, response=None, error=None) -> FakeClient:
    client = FakeClient(response=response, error=error)
    monkeypatch.setattr(whois.httpx, "AsyncClient", lambda **kwargs: client)
    return client


def use_whois(monkeypatch, answers) -> list:
    """替身 ``_whois_query``:按服务器名给文本/异常,并记录调用顺序。"""
    calls = []

    async def fake_query(server, query, timeout, *, port=43):
        calls.append((server, query))
        answer = answers.get(server)
        if answer is None:
            raise OSError(f"no fake answer for {server}")
        if isinstance(answer, BaseException):
            raise answer
        return answer

    monkeypatch.setattr(whois, "_whois_query", fake_query)
    return calls


def event_payload(days: int, action: str = "expiration") -> dict:
    """相对今天 ±N 天的 RDAP 事件,用来断言天数是"按 UTC 当天算"的。"""
    target = datetime.now(timezone.utc).date() + timedelta(days=days)
    return {
        "objectClassName": "domain",
        "ldhName": "EXAMPLE.COM",
        "events": [{"eventAction": action, "eventDate": target.strftime("%Y-%m-%dT%H:%M:%SZ")}],
    }


# ---------------------------------------------------------------------------
# RDAP 解析
# ---------------------------------------------------------------------------


def test_parse_rdap_real_verisign_payload():
    info = whois.parse_rdap(RDAP_GITHUB, "github.com", "rdap.verisign.com")

    assert info.domain == "github.com"
    assert info.source == "rdap:rdap.verisign.com"
    assert info.registrar == "MarkMonitor Inc."
    assert info.registrant is None  # 真实记录里没有 registrant 实体,不能编一个
    assert info.abuse_email == "abusecomplaints@markmonitor.com"  # 嵌套在注册商下面
    assert info.created == "2007-10-09"
    assert info.updated == "2026-09-07"
    assert info.expires == "2028-10-09"
    assert info.age_days is not None and info.age_days > 6000
    assert info.expires_in_days is not None and info.expires_in_days > 0
    assert info.statuses == [
        "clientDeleteProhibited",
        "clientTransferProhibited",
        "clientUpdateProhibited",
    ]
    assert len(info.nameservers) == 8
    assert "dns1.p08.nsone.net" in info.nameservers
    assert info.error is None


def test_parse_rdap_ignores_database_refresh_event():
    """``last update of RDAP database`` 是库自身刷新时间,不是域名变更时间。"""
    info = whois.parse_rdap(RDAP_GITHUB, "github.com", "rdap.verisign.com")
    assert info.updated == "2026-09-07"


def test_parse_rdap_registrant_entity():
    info = whois.parse_rdap(RDAP_REGISTRANT, "example.com", "rdap.example.net")
    assert info.registrant == "Example Org"


def test_parse_rdap_abuse_entity_at_top_level():
    info = whois.parse_rdap(RDAP_TOP_ABUSE, "example.com", "rdap.example.net")
    assert info.registrar == "Registrar LLC"
    assert info.abuse_email == "abuse@example.net"


def test_parse_rdap_real_404_sets_error_without_fields():
    info = whois.parse_rdap(RDAP_NOT_FOUND, "github.com", "rdap.iana.org")
    assert info.error is not None and "404" in info.error
    assert info.registrar is None and info.expires is None
    assert info.nameservers == []


def test_parse_rdap_three_days_until_expiry():
    info = whois.parse_rdap(event_payload(3), "example.com", "rdap.example.net")
    assert info.expires_in_days == 3


def test_parse_rdap_expired_keeps_negative_days():
    """已过期必须是负数,不能 clamp 到 0 —— "今天到期"和"过期 10 天"完全是两件事。"""
    info = whois.parse_rdap(event_payload(-10), "expired.example", "rdap.example.net")
    assert info.expires_in_days == -10


def test_parse_rdap_registration_age_in_days():
    payload = event_payload(-10, action="registration")
    info = whois.parse_rdap(payload, "example.com", "rdap.example.net")
    assert info.age_days == 10


def test_parse_rdap_empty_payload_is_honest():
    info = whois.parse_rdap({}, "example.com", "rdap.example.net")
    assert info.created is None and info.updated is None and info.expires is None
    assert info.age_days is None and info.expires_in_days is None
    assert info.statuses == [] and info.nameservers == []


def test_parse_rdap_tolerates_odd_shapes():
    payload = {
        "events": [{"eventAction": 5}, "junk", None, {"eventAction": "expiration", "eventDate": ""}],
        "entities": [None, "x", {"roles": "registrar"}],
        "status": "client hold",
        "nameservers": [{"ldhName": 7}, "ns1.example.net", {"ldhName": "NS1.EXAMPLE.NET"}],
    }
    info = whois.parse_rdap(payload, "example.com", "rdap.example.net")
    # 裸字符串的状态也要认;nameserver 去重 + 小写
    assert info.statuses == ["clientHold"]
    assert info.nameservers == ["ns1.example.net"]
    assert info.expires is None  # 空 eventDate 不是日期


def test_parse_rdap_non_object_payload_does_not_raise():
    info = whois.parse_rdap(["not", "a", "dict"], "example.com", "rdap.example.net")
    assert info.error is not None


# ---------------------------------------------------------------------------
# WHOIS 文本解析
# ---------------------------------------------------------------------------


def test_parse_whois_real_verisign_text():
    info = whois.parse_whois_text(WHOIS_GITHUB, "github.com", "whois.verisign-grs.com")

    assert info.source == "whois:whois.verisign-grs.com"
    assert info.registrar == "MarkMonitor Inc."  # 不是 "Registrar URL" 之类
    assert info.abuse_email == "abusecomplaints@markmonitor.com"
    assert info.created == "2007-10-09"
    assert info.updated == "2026-09-07"
    assert info.expires == "2028-10-09"
    assert info.statuses == [
        "clientDeleteProhibited",
        "clientTransferProhibited",
        "clientUpdateProhibited",
    ]
    assert len(info.nameservers) == 8
    assert "dns1.p08.nsone.net" in info.nameservers
    assert info.age_days is not None and info.age_days > 6000
    assert info.expires_in_days is not None and info.expires_in_days > 0


def test_parse_whois_prefers_registrant_org_over_redacted_name():
    """真实 .io 记录里 ``Registrant Name: REDACTED`` 排在代理公司名之前 ——
    先到先得会把注册人填成 REDACTED,所以 organization 优先。"""
    info = whois.parse_whois_text(WHOIS_IO, "example.io", "whois.nic.io")

    assert info.registrar == "NameCheap, Inc."
    assert info.registrant == "Privacy service provided by WITHHELD FOR PRIVACY LLC"
    assert info.abuse_email == "abuse@namecheap.com"
    assert info.statuses == ["clientTransferProhibited"]
    assert info.nameservers == [
        "ns1.digitalocean.com",
        "ns2.digitalocean.com",
        "ns3.digitalocean.com",
    ]


def test_parse_whois_redacted_registrant_is_none_with_note():
    info = whois.parse_whois_text(WHOIS_REDACTED_ONLY, "redacted.example", "whois.example.net")
    assert info.registrant is None
    assert "redacted" in info.note.lower()
    assert info.expires == "2030-01-01"


def test_parse_whois_lowercase_keys_and_repeated_fields():
    info = whois.parse_whois_text(WHOIS_LOWER_KEYS, "example.com", "whois.example.net")

    assert info.created == "1995-08-14"
    assert info.updated == "2024-03-02"
    assert info.expires == "2026-08-13"
    assert info.registrar == "RESERVED-Internet Assigned Numbers Authority"
    assert info.statuses == ["active"]
    assert info.nameservers == ["ns.icann.org", "a.iana-servers.net"]


def test_parse_whois_tld_record_is_dropped_but_refer_survives():
    """IANA 对 github.com 的回答是 .com 的 TLD 记录:它的 nserver 绝不能变成
    github.com 的 NS,但那一行 ``refer:`` 必须能被上层读到。"""
    info = whois.parse_whois_text(WHOIS_IANA_TLD, "github.com", "whois.iana.org")

    assert info.registrar is None
    assert info.nameservers == []
    assert info.created is None
    assert "com" in info.note.lower() and "github.com" in info.note.lower()
    assert whois._refer_server(WHOIS_IANA_TLD) == "whois.verisign-grs.com"


def test_parse_whois_unparseable_date_keeps_raw_string():
    text = (
        "Domain Name: example.com\n"
        "Creation Date: sometime in 2019\n"
        "Registry Expiry Date: 2027-01-01\n"
    )
    info = whois.parse_whois_text(text, "example.com", "whois.example.net")

    assert info.created == "sometime in 2019"  # 保留原串,不猜
    assert info.age_days is None
    assert info.expires == "2027-01-01"
    assert info.expires_in_days is not None


def test_parse_whois_three_days_until_expiry():
    target = (datetime.now(timezone.utc).date() + timedelta(days=3)).isoformat()
    text = f"Domain Name: example.com\nRegistry Expiry Date: {target}\n"
    info = whois.parse_whois_text(text, "example.com", "whois.example.net")
    assert info.expires_in_days == 3


def test_parse_whois_not_found_text_yields_nothing():
    info = whois.parse_whois_text(WHOIS_NOT_FOUND, "example.me", "whois.nic.me")
    assert info.source == "whois:whois.nic.me"
    assert info.registrar is None and info.expires is None


def test_parse_whois_ignores_comment_lines():
    text = "% refer: whois.should-not-be-used.example\n# Status: actually-a-comment\n"
    info = whois.parse_whois_text(text, "example.com", "whois.example.net")
    assert whois._refer_server(text) is None
    assert info.statuses == []


# ---------------------------------------------------------------------------
# lookup:顺序、回退、失败可读性
# ---------------------------------------------------------------------------


async def test_lookup_disabled_returns_none_without_network(monkeypatch):
    client = use_http(monkeypatch, response=FakeResponse(RDAP_GITHUB))
    calls = use_whois(monkeypatch, {})

    result = await REAL_LOOKUP("github.com", Settings(DEEP_WHOIS_ENABLED=False))

    assert result is None
    assert client.urls == [] and calls == []  # 开关关掉就不该有任何出网动作


async def test_lookup_rejects_invalid_domain_without_network(monkeypatch):
    client = use_http(monkeypatch, response=FakeResponse(RDAP_GITHUB))
    calls = use_whois(monkeypatch, {})

    result = await REAL_LOOKUP("http://not a domain", S)

    assert result is not None
    assert result.source == "none"
    assert result.error
    assert client.urls == [] and calls == []


async def test_lookup_prefers_rdap_and_skips_whois(monkeypatch):
    seed_bootstrap(monkeypatch)
    client = use_http(monkeypatch, response=FakeResponse(RDAP_GITHUB))
    calls = use_whois(monkeypatch, {})

    info = await REAL_LOOKUP("github.com", S)

    # source 写的是数据真正来自哪个注册局(302 之后的端点),不是我们问的入口
    assert info.source == "rdap:rdap.verisign.com"
    assert info.registrar == "MarkMonitor Inc."
    assert info.expires == "2028-10-09"
    # 引导表:github.com(.com)归 verisign —— 只问它,不问任何通用网关
    assert client.urls == ["https://rdap.verisign.com/com/v1/domain/github.com"]
    assert calls == []


async def test_lookup_falls_back_to_whois_when_rdap_has_no_record(monkeypatch):
    use_http(monkeypatch, response=FakeResponse(RDAP_NOT_FOUND, status_code=404))
    calls = use_whois(
        monkeypatch,
        {"whois.iana.org": WHOIS_IANA_TLD, "whois.verisign-grs.com": WHOIS_GITHUB},
    )

    info = await REAL_LOOKUP("github.com", S)

    assert info.source == "whois:whois.verisign-grs.com"
    assert info.registrar == "MarkMonitor Inc."
    assert info.expires == "2028-10-09"
    # 起手 IANA 只给 TLD 记录+refer,真正答案来自 refer 之后的一跳
    assert [server for server, _ in calls] == ["whois.iana.org", "whois.verisign-grs.com"]
    assert "referral" in info.note.lower()


async def test_lookup_falls_back_when_rdap_is_too_sparse(monkeypatch):
    sparse = {
        "objectClassName": "domain",
        "ldhName": "GITHUB.COM",
        "nameservers": [{"ldhName": "NS1.EXAMPLE.NET"}],
    }
    use_http(monkeypatch, response=FakeResponse(sparse))
    use_whois(monkeypatch, {"whois.iana.org": WHOIS_GITHUB})

    info = await REAL_LOOKUP("github.com", S)

    assert info.source == "whois:whois.iana.org"
    assert info.expires == "2028-10-09"
    assert "rdap" in info.note.lower()  # 结论不是结构化数据给的,要说清楚


async def test_lookup_follows_refer_only_one_hop(monkeypatch):
    use_http(monkeypatch, response=FakeResponse(RDAP_NOT_FOUND, status_code=404))
    second_hop = "refer: whois.third.example\ndomain: COM\n"
    calls = use_whois(
        monkeypatch, {"whois.iana.org": WHOIS_IANA_TLD, "whois.verisign-grs.com": second_hop}
    )

    info = await REAL_LOOKUP("github.com", S)

    assert info.source == "none"
    assert [server for server, _ in calls] == ["whois.iana.org", "whois.verisign-grs.com"]
    assert all(server != "whois.third.example" for server, _ in calls)


async def test_lookup_both_sides_fail_returns_none_source(monkeypatch):
    use_http(monkeypatch, error=httpx.ConnectError("boom"))
    use_whois(monkeypatch, {"whois.iana.org": OSError("network unreachable")})

    info = await REAL_LOOKUP("github.com", S)

    # 关键语义:"查了但失败"必须是一个对象,而不是 None(那会读成"没查")
    assert info is not None
    assert info.source == "none"
    assert info.error
    assert "rdap" in info.error and "whois" in info.error


async def test_lookup_rdap_timeout_is_reported(monkeypatch):
    use_http(monkeypatch, error=httpx.ConnectTimeout("too slow"))
    use_whois(monkeypatch, {"whois.iana.org": WHOIS_NOT_FOUND})

    info = await REAL_LOOKUP("example.me", S)

    assert info.source == "none"
    assert "timeout" in info.error


async def test_lookup_invalid_json_payload_is_reported(monkeypatch):
    use_http(monkeypatch, response=FakeResponse(None))  # json() 会抛 ValueError
    use_whois(monkeypatch, {"whois.iana.org": WHOIS_NOT_FOUND})

    info = await REAL_LOOKUP("example.me", S)

    assert info.source == "none"
    assert "json" in info.error.lower()


async def test_lookup_survives_unexpected_parser_error(monkeypatch):
    """解析器抛出预期外的异常时,lookup 也不能外抛 —— 一次注册查询失败不该拖垮扫描。"""

    def boom(*args, **kwargs):
        raise RuntimeError("parser exploded")

    use_http(monkeypatch, response=FakeResponse(RDAP_GITHUB))
    monkeypatch.setattr(whois, "parse_rdap", boom)
    use_whois(monkeypatch, {})  # 兜底:万一实现改去问 WHOIS,也绝不落到真 socket

    info = await REAL_LOOKUP("github.com", S)

    assert info is not None
    assert info.source == "none"
    assert "parser exploded" in info.error


async def test_lookup_keeps_partial_whois_record_with_error(monkeypatch):
    """两边都不完整时保留部分字段,但把原因写进 error(部分数据比没有好,必须带解释)。"""
    use_http(monkeypatch, error=httpx.ConnectError("boom"))
    partial = "Domain Name: example.com\nName Server: ns1.example.net\n"
    use_whois(monkeypatch, {"whois.iana.org": partial})

    info = await REAL_LOOKUP("example.com", S)

    assert info.source == "whois:whois.iana.org"
    assert info.nameservers == ["ns1.example.net"]
    assert info.registrar is None
    assert info.error and "rdap" in info.error


# ---------------------------------------------------------------------------
# WHOIS:43 传输层(只在 loopback 上真连一次,不碰公网)
# ---------------------------------------------------------------------------


async def test_whois_query_reads_until_eof_over_loopback():
    reply = b"Domain Name: GITHUB.COM\r\nRegistrar: MarkMonitor Inc.\r\n"
    seen = {}

    async def handler(reader, writer):
        seen["query"] = await reader.readline()
        writer.write(reply)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        text = await whois._whois_query("127.0.0.1", "github.com", 5.0, port=port)
    finally:
        server.close()
        await server.wait_closed()

    assert seen["query"].strip() == b"github.com"  # RFC 3912:一行查询 + CRLF
    assert "Registrar: MarkMonitor Inc." in text


# ---------------------------------------------------------------------------
# lookup:RDAP 端点选择(1.1.9 修正 —— IANA 的 /domain/{d} 只给 TLD 对象)
# ---------------------------------------------------------------------------


async def test_rdap_uses_registry_base_from_bootstrap(monkeypatch):
    """引导表说 .com 归 verisign,就直接问 verisign —— 不再盲打一个通用网关。"""
    seed_bootstrap(monkeypatch)
    client = use_http(monkeypatch, response=FakeResponse(RDAP_GITHUB))
    use_whois(monkeypatch, {})

    info = await REAL_LOOKUP("github.com", S)

    assert client.urls == ["https://rdap.verisign.com/com/v1/domain/github.com"]
    assert info.registrar == "MarkMonitor Inc."


async def test_rdap_explicit_template_wins_and_skips_bootstrap(monkeypatch):
    """显式配置了端点 = 完全按用户说的来(内网自建 RDAP 网关的场景)。"""
    client = use_http(monkeypatch, response=FakeResponse(RDAP_GITHUB))
    use_whois(monkeypatch, {})

    info = await REAL_LOOKUP(
        "github.com", Settings(DEEP_RDAP_URL="https://rdap.intra/{domain}")
    )

    assert client.urls == ["https://rdap.intra/github.com"]
    assert info.registrar == "MarkMonitor Inc."


async def test_rdap_falls_back_to_community_gateway_when_tld_is_unknown(monkeypatch):
    """.io 这类不在引导表里的 TLD 不能被静默跳过,要落到兜底网关。"""
    seed_bootstrap(monkeypatch)
    client = use_http(monkeypatch, response=FakeResponse(RDAP_GITHUB))
    use_whois(monkeypatch, {})

    await REAL_LOOKUP("example.io", S)

    assert client.urls == ["https://www.rdap.net/domain/example.io"]


def test_rdap_base_lookup_is_case_insensitive():
    whois._rdap_bootstrap["services"] = [[["COM"], ["https://rdap.verisign.com/com/v1/"]]]
    try:
        assert whois._rdap_base_for("com") == "https://rdap.verisign.com/com/v1/"
        assert whois._rdap_base_for("COM") == "https://rdap.verisign.com/com/v1/"
        assert whois._rdap_base_for("uk") is None
    finally:
        whois._rdap_bootstrap["services"] = None
