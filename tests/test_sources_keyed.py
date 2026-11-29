"""需要 API key 的 5 个被动源 —— 全离线契约测试。

覆盖三件最容易在 review 里漏掉的事:
  1. 真实响应形状能解析出主机名 / IP(含分页、限流),分页不会无限翻;
  2. 失败被翻成人话并如实上报(401 → invalid api key,429 → rate-limited),
     且 ``fetch`` 永不抛异常;
  3. **API key 绝不进 detail** —— detail 会进报告、进 /metrics、可能进日志,
     而 key 只能活在 header 或 params 里。

全程 ``httpx.MockTransport``,零出网;不引入任何新依赖。
"""

import httpx
import pytest

from app.core.config import Settings
from app.services.sources.binaryedge import BinaryEdgeSource
from app.services.sources.chaos import ChaosSource
from app.services.sources.securitytrails import SecurityTrailsSource
from app.services.sources.shodan import ShodanSource
from app.services.sources.virustotal import VirusTotalSource

#: 故意做成一眼能认出来的字面量:一旦漏进 detail,断言立刻抓到。
KEY = "ZZSECRETKEY9f3a"

#: (源类, 装 key 的 Settings 字段名)
ALL_KEYED = [
    pytest.param(ShodanSource, "SHODAN_API_KEY", id="shodan"),
    pytest.param(SecurityTrailsSource, "SECURITYTRAILS_API_KEY", id="securitytrails"),
    pytest.param(VirusTotalSource, "VIRUSTOTAL_API_KEY", id="virustotal"),
    pytest.param(ChaosSource, "CHAOS_KEY", id="chaos"),
    pytest.param(BinaryEdgeSource, "BINARYEDGE_API_KEY", id="binaryedge"),
]


def _settings(**overrides) -> Settings:
    """测试用配置:显式塞满 5 个 key(显式值优先于环境变量 / .env)。"""
    base = {
        "SHODAN_API_KEY": KEY,
        "SECURITYTRAILS_API_KEY": KEY,
        "VIRUSTOTAL_API_KEY": KEY,
        "CHAOS_KEY": KEY,
        "BINARYEDGE_API_KEY": KEY,
        "SOURCE_TIMEOUT_SECONDS": 3.0,
    }
    base.update(overrides)
    return Settings(**base)


async def _fetch(source, handler, settings=None, domain="example.com"):
    """用 MockTransport 跑一次 fetch —— 本文件里没有任何真实 socket。"""
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        return await source.fetch(client, domain, settings or _settings())


# ---------------------------------------------------------------------------
# 跨源契约:没 key 不跑 / 401 / 429 / 不抛异常 / key 不泄露
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cls,field", ALL_KEYED)
def test_missing_key_is_not_configured(cls, field):
    """没配 key:is_configured() 为 False 且 missing_reason() 点名该字段。"""
    source = cls()
    settings = _settings(**{field: ""})
    assert source.requires_key == field
    assert source.is_configured(settings) is False
    reason = source.missing_reason(settings)
    assert reason, "missing_reason() 不能是空串:用户要知道为什么这个源没跑"
    assert field in reason


@pytest.mark.parametrize("cls,field", ALL_KEYED)
async def test_missing_key_sends_no_request(cls, field):
    """没配 key 时fetch 直接收工,一个请求都不该发出去(不浪费配额)。"""
    calls = []

    def handler(request):
        calls.append(request.url)
        return httpx.Response(200, json={})

    result = await _fetch(cls(), handler, _settings(**{field: ""}))
    assert result.health.ok is False
    assert field in result.health.detail
    assert calls == []


@pytest.mark.parametrize("cls,field", ALL_KEYED)
async def test_401_is_invalid_api_key(cls, field):
    """401 一律翻译成 invalid api key,不把服务端错误原文漏出去。"""

    def handler(request):
        return httpx.Response(401, json={"error": "Invalid API key"})

    result = await _fetch(cls(), handler)
    assert result.health.ok is False
    assert result.health.detail == "invalid api key"
    assert KEY not in result.health.detail


@pytest.mark.parametrize("cls,field", ALL_KEYED)
async def test_429_is_rate_limited(cls, field):
    """429 必须如实上报,不能静默变成"这个域没有子域名"。"""

    def handler(request):
        return httpx.Response(429, json={"error": "quota exceeded"})

    result = await _fetch(cls(), handler)
    assert result.health.ok is False
    assert result.health.detail == "rate-limited (429)"


@pytest.mark.parametrize("cls,field", ALL_KEYED)
async def test_api_key_never_leaks_into_detail(cls, field):
    """key 只能活在 header / params 里:detail 里不许出现 key 或请求细节。

    httpx 的异常文本常带完整 URL(Shodan 的 key 就在 query 里),一旦 detail 直接
    用 str(exc) 或 URL 拼出来,key 就会进报告、进 /metrics、进日志。
    """

    def handler(request):
        return httpx.Response(429, json={"error": "rate limited"})

    result = await _fetch(cls(), handler)
    detail = result.health.detail
    assert KEY not in detail
    for marker in ("api_key", "apikey", "x-apikey", "key=", "?", "http"):
        assert marker not in detail.lower(), f"detail 泄露了请求细节: {detail!r}"


@pytest.mark.parametrize("cls,field", ALL_KEYED)
async def test_transport_error_never_raises(cls, field):
    """连接层炸了也只记异常类型名 —— fetch 的契约是永不抛异常。"""

    def handler(request):
        raise httpx.ConnectTimeout("boom", request=request)

    result = await _fetch(cls(), handler)
    assert result.health.ok is False
    assert result.health.detail == "ConnectTimeout"
    assert KEY not in result.health.detail


@pytest.mark.parametrize("cls,field", ALL_KEYED)
async def test_non_json_body_is_reported_not_raised(cls, field):
    """上游返回 HTML 错误页时,报 bad json 而不是把 JSONDecodeError 抛出去。"""

    def handler(request):
        return httpx.Response(200, text="<html>gateway error</html>")

    result = await _fetch(cls(), handler)
    assert result.health.ok is False
    assert result.health.detail == "bad json"


# ---------------------------------------------------------------------------
# shodan
# ---------------------------------------------------------------------------


async def test_shodan_maps_subdomains_and_only_a_records_to_ip():
    seen = {}

    def handler(request):
        seen["params"] = dict(request.url.params)
        seen["header_key"] = request.headers.get("x-api-key")
        return httpx.Response(
            200,
            json={
                "domain": "example.com",
                "data": [
                    {"subdomain": "www", "type": "A", "value": "1.2.3.4"},
                    {"subdomain": "", "type": "A", "value": "5.6.7.8"},
                    {"subdomain": "v6", "type": "AAAA", "value": "2001:db8::1"},
                    {"subdomain": "cdn", "type": "CNAME", "value": "edge.other-cdn.net"},
                ],
                "more": False,
                "tags": [],
            },
        )

    result = await _fetch(ShodanSource(), handler)

    assert result.health.ok is True
    assert result.health.count == 4
    assert result.fqdns == {
        "example.com",
        "www.example.com",
        "v6.example.com",
        "cdn.example.com",
    }
    # 只有 A 记录的 value 才是 IPv4;apex 的 A 记录挂到域本身
    assert result.ip_by_fqdn == {
        "example.com": {"5.6.7.8"},
        "www.example.com": {"1.2.3.4"},
    }
    # CNAME 的 value 是外部主机名:收进来等于把别人的域算成本域资产
    assert "edge.other-cdn.net" not in result.fqdns
    assert "cdn.example.com" not in result.ip_by_fqdn
    # key 走 query(Shodan 唯一支持的传法),不进 header
    assert seen["params"]["key"] == KEY
    assert seen["params"]["page"] == "1"
    assert seen["header_key"] is None


async def test_shodan_pagination_bounded_even_if_more_always_true():
    """more 永远为真时只能靠累加计数收住:正好 2 页,不无限翻。"""
    pages = []

    def handler(request):
        page = int(request.url.params.get("page", "1"))
        pages.append(page)
        return httpx.Response(
            200,
            json={
                "domain": "example.com",
                "data": [{"subdomain": f"p{page}", "type": "A", "value": f"10.0.0.{page}"}],
                "more": True,
            },
        )

    result = await _fetch(
        ShodanSource(), handler, _settings(PASSIVE_MAX_RESULTS_PER_SOURCE=50)
    )
    assert pages == [1, 2]
    assert result.fqdns == {"p1.example.com", "p2.example.com"}


async def test_shodan_cap_stops_mid_page_and_skips_next_page():
    calls = []

    def handler(request):
        calls.append(request.url)
        rows = [
            {"subdomain": f"h{i}", "type": "A", "value": f"10.1.0.{i}"} for i in range(50)
        ]
        return httpx.Response(200, json={"data": rows, "more": True})

    result = await _fetch(
        ShodanSource(), handler, _settings(PASSIVE_MAX_RESULTS_PER_SOURCE=7)
    )
    assert len(result.fqdns) == 7
    assert len(calls) == 1, "已经满了就不该再花一次额度请求第二页"


# ---------------------------------------------------------------------------
# securitytrails
# ---------------------------------------------------------------------------


async def test_securitytrails_parses_labels_and_page_one():
    seen = {}

    def handler(request):
        seen["headers"] = dict(request.headers)
        seen["params"] = dict(request.url.params)
        return httpx.Response(
            200,
            json={
                "subdomains": ["www", "api", "dev.api"],
                "apex_domain": "example.com",
                "subdomain_count": 3,
            },
        )

    result = await _fetch(SecurityTrailsSource(), handler)

    assert result.health.ok is True
    assert result.fqdns == {"www.example.com", "api.example.com", "dev.api.example.com"}
    # key 走 APIKEY 头,且首屏必须是 children_only=false / page=1
    assert seen["headers"]["apikey"] == KEY
    assert seen["params"] == {"children_only": "false", "page": "1"}


async def test_securitytrails_pages_until_short_page():
    """满页(100 条)才继续翻,末页不满 100 就停。"""
    pages = []

    def handler(request):
        page = int(request.url.params.get("page", "1"))
        pages.append(page)
        subs = [f"h{i}" for i in range(100)] if page == 1 else ["tail"]
        return httpx.Response(200, json={"subdomains": subs, "apex_domain": "example.com"})

    result = await _fetch(
        SecurityTrailsSource(), handler, _settings(PASSIVE_MAX_RESULTS_PER_SOURCE=500)
    )
    assert pages == [1, 2]
    assert len(result.fqdns) == 101
    assert "tail.example.com" in result.fqdns


async def test_securitytrails_max_pages_caps_runaway_pagination():
    """每页都满 100 条时,终点由 SECURITYTRAILS_MAX_PAGES 决定。"""
    pages = []

    def handler(request):
        page = int(request.url.params.get("page", "1"))
        pages.append(page)
        return httpx.Response(200, json={"subdomains": [f"p{page}x{i}" for i in range(100)]})

    result = await _fetch(
        SecurityTrailsSource(),
        handler,
        _settings(
            SECURITYTRAILS_MAX_PAGES=2, PASSIVE_MAX_RESULTS_PER_SOURCE=1000
        ),
    )
    assert pages == [1, 2]
    assert len(result.fqdns) == 200


async def test_securitytrails_cap_limits_results():
    def handler(request):
        return httpx.Response(200, json={"subdomains": [f"s{i}" for i in range(100)]})

    result = await _fetch(
        SecurityTrailsSource(), handler, _settings(PASSIVE_MAX_RESULTS_PER_SOURCE=10)
    )
    assert len(result.fqdns) == 10


# ---------------------------------------------------------------------------
# virustotal
# ---------------------------------------------------------------------------


async def test_virustotal_reads_full_ids_and_follows_next_cursor():
    urls = []
    auth = []

    def handler(request):
        urls.append(str(request.url))
        auth.append(request.headers.get("x-apikey"))
        if "cursor=" in str(request.url):
            return httpx.Response(
                200,
                json={"data": [{"id": "api.example.com", "type": "domain"}], "links": {}},
            )
        return httpx.Response(
            200,
            json={
                "data": [{"id": "www.example.com", "type": "domain"}],
                "links": {
                    "next": "https://www.virustotal.com/api/v3/domains/"
                    "example.com/subdomains?cursor=abc"
                },
            },
        )

    result = await _fetch(VirusTotalSource(), handler)

    assert result.health.ok is True
    # data[].id 已是完整主机名,不能再拼一次域
    assert result.fqdns == {"www.example.com", "api.example.com"}
    assert len(urls) == 2
    assert urls[0].endswith("/subdomains?limit=40")
    assert "cursor=abc" in urls[1]
    # 游标 URL 上不能再追加 limit(会和游标冲突)
    assert "limit=40" not in urls[1]
    # 第二页(完整 next URL)同样必须带 key
    assert auth == [KEY, KEY]


async def test_virustotal_missing_next_stops_pagination():
    calls = []

    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(200, json={"data": [{"id": "a.example.com"}], "links": {}})

    result = await _fetch(VirusTotalSource(), handler)
    assert calls and len(calls) == 1
    assert result.fqdns == {"a.example.com"}


async def test_virustotal_max_pages_bounds_cursor_loop():
    """links.next 永远存在时,靠 VIRUSTOTAL_MAX_PAGES + 累加计数收住。"""
    calls = []

    def handler(request):
        calls.append(str(request.url))
        n = len(calls)
        return httpx.Response(
            200,
            json={
                "data": [{"id": f"p{n}.example.com"}],
                "links": {
                    "next": "https://www.virustotal.com/api/v3/domains/"
                    f"example.com/subdomains?cursor=c{n}"
                },
            },
        )

    result = await _fetch(
        VirusTotalSource(),
        handler,
        _settings(VIRUSTOTAL_MAX_PAGES=2, PASSIVE_MAX_RESULTS_PER_SOURCE=500),
    )
    assert len(calls) == 2
    assert result.fqdns == {"p1.example.com", "p2.example.com"}


async def test_virustotal_cap_limits_results():
    def handler(request):
        rows = [{"id": f"h{i}.example.com"} for i in range(40)]
        return httpx.Response(200, json={"data": rows, "links": {}})

    result = await _fetch(
        VirusTotalSource(), handler, _settings(PASSIVE_MAX_RESULTS_PER_SOURCE=5)
    )
    assert len(result.fqdns) == 5


# ---------------------------------------------------------------------------
# chaos
# ---------------------------------------------------------------------------


async def test_chaos_parses_subdomains_with_bare_authorization_header():
    seen = {}

    def handler(request):
        seen["authorization"] = request.headers.get("authorization")
        return httpx.Response(
            200,
            json={"domain": "example.com", "subdomains": ["www", "api"], "count": 2},
        )

    result = await _fetch(ChaosSource(), handler)

    assert result.health.ok is True
    assert result.fqdns == {"www.example.com", "api.example.com"}
    # Chaos 用裸 key,不带 Bearer 前缀
    assert seen["authorization"] == KEY


async def test_chaos_404_means_domain_not_in_dataset():
    def handler(request):
        return httpx.Response(404, json={"message": "domain not found"})

    result = await _fetch(ChaosSource(), handler)
    assert result.health.ok is False
    assert result.health.detail == "domain not in chaos dataset (404)"


async def test_chaos_cap_limits_results():
    def handler(request):
        return httpx.Response(200, json={"subdomains": [f"h{i}" for i in range(30)]})

    result = await _fetch(
        ChaosSource(), handler, _settings(PASSIVE_MAX_RESULTS_PER_SOURCE=7)
    )
    assert len(result.fqdns) == 7


async def test_chaos_empty_dataset_is_success():
    """成功但 0 条也是成功:空结果不是故障。"""

    def handler(request):
        return httpx.Response(200, json={"domain": "example.com", "subdomains": []})

    result = await _fetch(ChaosSource(), handler)
    assert result.health.ok is True
    assert result.health.count == 0


# ---------------------------------------------------------------------------
# binaryedge
# ---------------------------------------------------------------------------


async def test_binaryedge_maps_domain_ip_pairs():
    seen = {}

    def handler(request):
        seen["key"] = request.headers.get("x-key")
        seen["page"] = request.url.params.get("page")
        return httpx.Response(
            200,
            json={
                "events": [
                    {"domain": "a.example.com", "ip": "1.2.3.4", "port": 443},
                    {"domain": "b.example.com", "ip": "5.6.7.8", "port": 8443},
                ],
                "total": 2,
                "page": 1,
                "pagesize": 50,
            },
        )

    result = await _fetch(BinaryEdgeSource(), handler)

    assert result.health.ok is True
    assert result.fqdns == {"a.example.com", "b.example.com"}
    assert result.ip_by_fqdn == {
        "a.example.com": {"1.2.3.4"},
        "b.example.com": {"5.6.7.8"},
    }
    assert seen["key"] == KEY
    assert seen["page"] == "1"


async def test_binaryedge_pagination_stops_when_total_covered():
    """page * pagesize >= total 即到底:第 2 页后必须停。"""
    pages = []

    def handler(request):
        page = int(request.url.params.get("page", "1"))
        pages.append(page)
        return httpx.Response(
            200,
            json={
                "events": [
                    {"domain": f"h{page}.example.com", "ip": f"10.0.0.{page}", "port": 443}
                ],
                "total": 60,
                "page": page,
                "pagesize": 50,
            },
        )

    result = await _fetch(BinaryEdgeSource(), handler)
    assert pages == [1, 2]
    assert result.fqdns == {"h1.example.com", "h2.example.com"}


async def test_binaryedge_stops_at_two_pages_when_total_never_reached():
    """total 远大于两页总量时,靠 2 页上限收住。"""
    pages = []

    def handler(request):
        page = int(request.url.params.get("page", "1"))
        pages.append(page)
        return httpx.Response(
            200,
            json={
                "events": [
                    {"domain": f"h{page}.example.com", "ip": f"10.0.0.{page}", "port": 443}
                ],
                "total": 10000,
                "page": page,
                "pagesize": 50,
            },
        )

    result = await _fetch(BinaryEdgeSource(), handler)
    assert pages == [1, 2]
    assert len(result.fqdns) == 2


async def test_binaryedge_cap_limits_results():
    def handler(request):
        events = [
            {"domain": f"h{i}.example.com", "ip": f"10.2.0.{i}", "port": 443}
            for i in range(40)
        ]
        return httpx.Response(
            200,
            json={"events": events, "total": 40, "page": 1, "pagesize": 50},
        )

    result = await _fetch(
        BinaryEdgeSource(), handler, _settings(PASSIVE_MAX_RESULTS_PER_SOURCE=5)
    )
    assert len(result.fqdns) == 5
