"""七个免 key 被动源的离线单测。

全部走 `httpx.MockTransport` 打桩:本文件**不发起任何真实请求**
(仓库的测试卫生规则是不让用例依赖外网,CI 上也不该依赖)。

每个源至少覆盖三类:
  1) 正常解析 —— 主机名、`SourceHealth.name/count`,以及 `add_ip` 之后的 `ip_by_fqdn`;
  2) 上游错误(429 / 畸形 JSON / 错误文本)—— `ok=False` 且 **detail 里不含 "http"**。
     这是"别把 URL/query 泄进报告"的回归断言:httpx 的异常文本里带完整 URL,
     一旦有人图省事把 `str(exc)` 写进 detail,报告里就会出现带走查询串的链接;
  3) 成功但 0 条 —— `ok=True`。源这次没返回东西,不等于源坏了。

异步用例直接写 `async def`(`pytest.ini` 里 `asyncio_mode = auto`,与仓库其他用例一致)。
"""

import httpx

from app.core.config import Settings
from app.services.sources.anubis import AnubisSource
from app.services.sources.hackertarget import HackertargetSource
from app.services.sources.otx import OtxSource
from app.services.sources.rapiddns import RapiddnsSource
from app.services.sources.threatminer import ThreatminerSource
from app.services.sources.urlscan import UrlscanSource
from app.services.sources.wayback import WaybackSource

#: 全部指向保留域 `.test`(永不解析);真正保证离线的是 MockTransport。
_BASE_SETTINGS = {
    "SOURCE_TIMEOUT_SECONDS": 1.0,
    # OTX 已关闭匿名访问(固定 429),所以它现在必须有 key 才会跑;
    # 这里给一个假 key —— 真正保证离线的是 MockTransport,不是这个字符串。
    "OTX_API_KEY": "test-otx-key",
    "HACKERTARGET_URL": "https://source.test/hostsearch/?q={domain}",
    "OTX_URL": "https://source.test/otx/{domain}/passive_dns",
    "URLSCAN_SEARCH_URL": "https://source.test/urlscan/search/",
    "WAYBACK_CDX_URL": "https://source.test/cdx/search/cdx",
    "THREATMINER_URL": "https://source.test/threatminer/domain.php",
    "ANUBIS_URL": "https://source.test/anubis/{domain}",
    "RAPIDDNS_URL": "https://source.test/rapiddns/subdomain/{domain}",
}


def settings_for(**overrides) -> Settings:
    """离线 Settings:单源上限钉成 2 条,断言限流时不依赖默认的 3000。"""
    values = {"PASSIVE_MAX_RESULTS_PER_SOURCE": 2, **_BASE_SETTINGS}
    values.update(overrides)
    return Settings(**values)


async def run_source(source_cls, handler, *, domain="example.com", **overrides):
    """在一个只连假服务器的 client 上跑一次 fetch。"""
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        return await source_cls().fetch(client, domain, settings_for(**overrides))


def json_reply(payload, status_code: int = 200) -> httpx.Response:
    return httpx.Response(status_code, json=payload)


def text_reply(body: str, status_code: int = 200, content_type: str = "text/plain") -> httpx.Response:
    return httpx.Response(status_code, text=body, headers={"content-type": content_type})


def assert_ok(result, count=None) -> None:
    assert result.health.ok is True
    if count is not None:
        assert result.health.count == count
        assert len(result.fqdns) == count


def assert_failed(result, reason=None) -> None:
    """失败的硬规矩:ok=False / 没算进主机 / detail 里不许出现 URL 片段。"""
    assert result.health.ok is False
    assert result.health.count == 0
    assert "http" not in result.health.detail.lower()
    assert "://" not in result.health.detail
    if reason is not None:
        assert result.health.detail == reason


# ---------------------------------------------------------------------------
# hackertarget —— 纯文本 "host,ip"
# ---------------------------------------------------------------------------


async def test_hackertarget_parses_host_ip_pairs_and_caps():
    body = "a.example.com, 1.2.3.4\nb.example.com,5.6.7.8\nc.example.com,9.9.9.9\n"
    res = await run_source(HackertargetSource, lambda _req: text_reply(body))
    assert res.health.name == "hackertarget"
    assert_ok(res, 2)  # PASSIVE_MAX_RESULTS_PER_SOURCE = 2,第三个不该被采纳
    assert res.fqdns == {"a.example.com", "b.example.com"}
    assert res.ip_by_fqdn == {
        "a.example.com": {"1.2.3.4"},
        "b.example.com": {"5.6.7.8"},
    }


async def test_hackertarget_quota_text_is_a_failure():
    body = "API count exceeded - Increase Quota with Membership\n"
    res = await run_source(HackertargetSource, lambda _req: text_reply(body))
    assert_failed(res, "quota exceeded")


async def test_hackertarget_bad_parameter_text_is_a_failure():
    res = await run_source(HackertargetSource, lambda _req: text_reply("error check your search parameter"))
    assert_failed(res, "api error")


async def test_hackertarget_empty_body_is_ok_with_zero_hosts():
    res = await run_source(HackertargetSource, lambda _req: text_reply(""))
    assert_ok(res, 0)


async def test_hackertarget_http_failures_are_plain_sentences():
    res = await run_source(HackertargetSource, lambda _req: text_reply("slow down", 429))
    assert_failed(res, "rate-limited (429)")
    res = await run_source(HackertargetSource, lambda _req: text_reply("oops", 500))
    assert_failed(res, "upstream error (500)")


# ---------------------------------------------------------------------------
# otx —— 分页 JSON
# ---------------------------------------------------------------------------


async def test_otx_only_maps_a_records_to_ips():
    payload = {
        "passive_dns": [
            {"hostname": "a.example.com", "address": "1.2.3.4", "record_type": "A"},
            {"hostname": "b.example.com", "address": "64500", "record_type": "ASN"},
        ],
        "has_next": False,
    }
    res = await run_source(OtxSource, lambda _req: json_reply(payload), PASSIVE_MAX_RESULTS_PER_SOURCE=10)
    assert res.health.name == "otx"
    assert_ok(res, 2)
    assert res.fqdns == {"a.example.com", "b.example.com"}
    # ASN 行的 address 是编号,硬塞进 ip_by_fqdn 会污染下游资产归并
    assert res.ip_by_fqdn == {"a.example.com": {"1.2.3.4"}}


async def test_otx_follows_pages_while_has_next():
    pages = []

    def handler(request):
        page = request.url.params.get("page")
        pages.append(page)
        if page == "1":
            row = {"hostname": "a.example.com", "address": "1.2.3.4", "record_type": "A"}
            return json_reply({"passive_dns": [row], "has_next": True})
        row = {"hostname": "b.example.com", "address": "1.2.3.5", "record_type": "A"}
        return json_reply({"passive_dns": [row], "has_next": False})

    res = await run_source(OtxSource, handler, PASSIVE_MAX_RESULTS_PER_SOURCE=10)
    assert_ok(res, 2)
    assert res.ip_by_fqdn["b.example.com"] == {"1.2.3.5"}
    assert pages == ["1", "2"]


async def test_otx_never_spends_a_request_after_reaching_the_cap():
    pages = []

    def handler(request):
        pages.append(request.url.params.get("page"))
        rows = [
            {"hostname": f"h{index}.example.com", "address": "1.2.3.4", "record_type": "A"}
            for index in range(3)
        ]
        return json_reply({"passive_dns": rows, "has_next": True})

    res = await run_source(OtxSource, handler)  # cap = 2
    assert_ok(res, 2)
    assert pages == ["1"]


async def test_otx_429_is_the_anonymous_limit():
    payload = {"detail": "Anonymous access to this endpoint is limited. Please authenticate."}
    res = await run_source(OtxSource, lambda _req: json_reply(payload, 429))
    assert_failed(res, "rate-limited (429)")


async def test_otx_html_body_fails_without_leaking_the_query():
    res = await run_source(
        OtxSource, lambda _req: text_reply("<html>blocked</html>", content_type="text/html")
    )
    assert_failed(res)


async def test_otx_empty_page_is_ok():
    res = await run_source(OtxSource, lambda _req: json_reply({"passive_dns": [], "has_next": False}))
    assert_ok(res, 0)


# ---------------------------------------------------------------------------
# urlscan —— JSON results[]
# ---------------------------------------------------------------------------

_URLSCAN_PAYLOAD = {
    "results": [
        {
            "task": {"url": "https://a.example.com/login"},
            "page": {"domain": "a.example.com", "ip": "1.2.3.4"},
        },
        {"task": {"url": "https://b.example.com/"}, "page": {"domain": "b.example.com", "ip": "5.6.7.8"}},
        {"task": {"url": "https://c.example.com/"}, "page": {"domain": "c.example.com", "ip": "9.9.9.9"}},
    ]
}


async def test_urlscan_collects_domain_ip_and_url():
    res = await run_source(
        UrlscanSource, lambda _req: json_reply(_URLSCAN_PAYLOAD), PASSIVE_MAX_RESULTS_PER_SOURCE=10
    )
    assert res.health.name == "urlscan"
    assert_ok(res, 3)
    assert res.ip_by_fqdn["a.example.com"] == {"1.2.3.4"}
    assert "https://a.example.com/login" in res.urls


async def test_urlscan_sends_the_documented_query_and_optional_api_key():
    seen = {}

    def handler(request):
        seen["q"] = request.url.params.get("q")
        seen["size"] = request.url.params.get("size")
        seen["api-key"] = request.headers.get("api-key")
        return json_reply({"results": []})

    res = await run_source(UrlscanSource, handler, URLSCAN_API_KEY="test-key")
    assert seen == {"q": "page.domain:example.com", "size": "1000", "api-key": "test-key"}
    assert_ok(res, 0)


async def test_urlscan_respects_max_results_before_the_cap():
    res = await run_source(
        UrlscanSource,
        lambda _req: json_reply(_URLSCAN_PAYLOAD),
        URLSCAN_MAX_RESULTS=1,
        PASSIVE_MAX_RESULTS_PER_SOURCE=10,
    )
    assert_ok(res, 1)
    assert res.fqdns == {"a.example.com"}


async def test_urlscan_429_and_bad_json_fail_without_urls():
    res = await run_source(UrlscanSource, lambda _req: json_reply({"message": "slow down"}, 429))
    assert_failed(res, "rate-limited (429)")
    res = await run_source(
        UrlscanSource, lambda _req: text_reply("not json", content_type="text/html")
    )
    assert_failed(res)


async def test_urlscan_invalid_key_is_named_as_such():
    res = await run_source(
        UrlscanSource, lambda _req: text_reply("forbidden", 403), URLSCAN_API_KEY="bad-key"
    )
    assert_failed(res, "invalid api key")


# ---------------------------------------------------------------------------
# wayback —— CDX 二维数组
# ---------------------------------------------------------------------------


async def test_wayback_reads_urls_past_the_header_row():
    rows = [["original"], ["http://a.example.com/x"], ["https://b.example.com:8443/y"]]
    res = await run_source(WaybackSource, lambda _req: json_reply(rows))
    assert res.health.name == "wayback"
    assert_ok(res, 2)
    assert res.fqdns == {"a.example.com", "b.example.com"}


async def test_wayback_html_error_page_is_unexpected_response():
    body = "<html><head><title>Internet Archive: Temporarily Offline</title></head></html>"
    res = await run_source(
        WaybackSource, lambda _req: text_reply(body, content_type="text/html")
    )
    assert_failed(res, "unexpected response")


async def test_wayback_empty_body_is_a_failure():
    res = await run_source(WaybackSource, lambda _req: text_reply("  \n"))
    assert_failed(res, "unexpected response")


async def test_wayback_header_only_is_ok_with_zero_hosts():
    res = await run_source(WaybackSource, lambda _req: json_reply([["original"]]))
    assert_ok(res, 0)


async def test_wayback_503_is_reported_in_plain_words():
    res = await run_source(WaybackSource, lambda _req: text_reply("offline", 503))
    assert_failed(res, "upstream error (503)")


# ---------------------------------------------------------------------------
# threatminer —— status_code + results(字符串或字典)
# ---------------------------------------------------------------------------


async def test_threatminer_reads_string_and_dict_results():
    payload = {
        "status_code": "200",
        "status_message": "Results found.",
        "results": ["a.example.com", {"hostname": "b.example.com"}, {"domain": "c.example.com"}],
    }
    res = await run_source(
        ThreatminerSource, lambda _req: json_reply(payload), PASSIVE_MAX_RESULTS_PER_SOURCE=10
    )
    assert res.health.name == "threatminer"
    assert_ok(res, 3)
    assert res.fqdns == {"a.example.com", "b.example.com", "c.example.com"}


async def test_threatminer_no_results_placeholder_is_ok():
    payload = {"status_code": "200", "status_message": "No results.", "results": ["no results"]}
    res = await run_source(ThreatminerSource, lambda _req: json_reply(payload))
    assert_ok(res, 0)


async def test_threatminer_non_200_status_is_ok_with_zero_hosts():
    res = await run_source(
        ThreatminerSource,
        lambda _req: json_reply({"status_code": "404", "status_message": "No results."}),
    )
    assert_ok(res, 0)


async def test_threatminer_html_522_page_fails_without_url():
    body = "<html><title>threatminer.org | 522: Connection timed out</title></html>"
    res = await run_source(
        ThreatminerSource, lambda _req: text_reply(body, content_type="text/html")
    )
    assert_failed(res)


async def test_threatminer_429_is_rate_limited():
    res = await run_source(ThreatminerSource, lambda _req: text_reply("slow down", 429))
    assert_failed(res, "rate-limited (429)")


# ---------------------------------------------------------------------------
# anubis —— JSON 字符串数组
# ---------------------------------------------------------------------------


async def test_anubis_reads_the_json_array():
    payload = ["a.example.com", "*.b.example.com"]
    res = await run_source(
        AnubisSource, lambda _req: json_reply(payload), PASSIVE_MAX_RESULTS_PER_SOURCE=10
    )
    assert res.health.name == "anubis"
    assert_ok(res, 2)
    assert res.fqdns == {"a.example.com", "b.example.com"}  # 通配符前缀由 clean_host 剥掉


async def test_anubis_cloudflare_403_is_named():
    body = "<html><title>Attention Required! | Cloudflare</title></html>"
    res = await run_source(AnubisSource, lambda _req: text_reply(body, 403, "text/html"))
    assert_failed(res, "blocked by cloudflare (403)")


async def test_anubis_503_is_plain_words():
    res = await run_source(AnubisSource, lambda _req: text_reply("unavailable", 503))
    assert_failed(res, "upstream error (503)")


async def test_anubis_empty_array_is_ok():
    res = await run_source(AnubisSource, lambda _req: json_reply([]))
    assert_ok(res, 0)


async def test_anubis_error_object_is_a_failure_not_zero_hosts():
    res = await run_source(AnubisSource, lambda _req: json_reply({"message": "quota exceeded"}))
    assert_failed(res, "unexpected response")


# ---------------------------------------------------------------------------
# rapiddns —— HTML 表格(最脆的一个)
# ---------------------------------------------------------------------------

#: 结构与真实页面一致:表头用 <th>,数据行第一格是行号 <th>,之后才是四个 <td>。
_RAPIDDNS_HTML = """<!DOCTYPE html>
<html><body>
<table class="table table-striped" id="table">
<thead><tr><th>#</th><th>Domain</th><th>Address</th><th>Type</th><th>Date</th></tr></thead>
<tbody>
<tr>
  <th scope="row">1</th>
  <td>www.example.com</td>
  <td><a href="/sameip/x" title="same ip">104.20.23.154</a></td>
  <td>A</td><td>2026-11-12</td>
</tr>
<tr>
  <th scope="row">2</th>
  <td>api.example.com</td>
  <td>2a06:98c1:3122:8000::5</td>
  <td>AAAA</td><td>2026-10-28</td>
</tr>
<tr>
  <th scope="row">3</th>
  <td>mail.example.com</td>
  <td>elliott.ns.cloudflare.com</td>
  <td>NS</td><td>2026-11-12</td>
</tr>
</tbody></table>
</body></html>
"""


async def test_rapiddns_scrapes_table_rows():
    res = await run_source(
        RapiddnsSource,
        lambda _req: text_reply(_RAPIDDNS_HTML, content_type="text/html"),
        PASSIVE_MAX_RESULTS_PER_SOURCE=10,
    )
    assert res.health.name == "rapiddns"
    assert_ok(res, 3)
    assert res.fqdns == {"www.example.com", "api.example.com", "mail.example.com"}
    # 地址列只有 IPv4 才收成 IP:AAAA 的 IPv6 与 NS 的主机名不该进 ip_by_fqdn
    assert res.ip_by_fqdn == {"www.example.com": {"104.20.23.154"}}


async def test_rapiddns_caps_while_parsing():
    res = await run_source(
        RapiddnsSource, lambda _req: text_reply(_RAPIDDNS_HTML, content_type="text/html")
    )
    assert_ok(res, 2)
    assert res.fqdns == {"www.example.com", "api.example.com"}


async def test_rapiddns_malformed_html_never_raises():
    body = "<table><tr><td>www.example.com</td><td>1.2.3.4</td"  # 被截断,没有闭合标签
    res = await run_source(
        RapiddnsSource, lambda _req: text_reply(body, content_type="text/html")
    )
    assert_failed(res, "unexpected response")


async def test_rapiddns_header_only_table_is_ok_with_zero_hosts():
    body = "<table><tr><td>Domain</td><td>Address</td><td>Type</td><td>Date</td></tr></table>"
    res = await run_source(
        RapiddnsSource, lambda _req: text_reply(body, content_type="text/html")
    )
    assert_ok(res, 0)


async def test_rapiddns_429_is_rate_limited():
    res = await run_source(RapiddnsSource, lambda _req: text_reply("too many", 429))
    assert_failed(res, "rate-limited (429)")


# ---------------------------------------------------------------------------
# 注册表
# ---------------------------------------------------------------------------


def test_all_seven_keyless_sources_are_registered():
    from app.services.sources import registered_names

    names = registered_names()
    expected = ["anubis", "hackertarget", "otx", "rapiddns", "threatminer", "urlscan", "wayback"]
    for name in expected:
        assert name in names
