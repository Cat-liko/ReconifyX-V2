"""Shodan DNS 域情报 —— 需要 SHODAN_API_KEY;免费 key 也能用,限额低。

接口 ``GET /dns/domain/{domain}``:key 走 **query 参数**(Shodan 的鉴权就这一种传法),
返回该域在 Shodan DNS 库里的记录行 + ``more`` 分页标志。

这里只做两件事:
  - 每个记录行的 ``subdomain`` 标签拼回本域,交给 ``add_host`` 统一清洗去重;
  - ``type == "A"`` 时把 ``value`` 当 IPv4 记进 ``add_ip``(下游资产层要 IP)。

两个刻意不做的动作:
  - **CNAME 的 ``value`` 不收**。它是外部主机名(如 ``edge.other-cdn.net``),
    把它当本域资产就是把别人的域算进清单 —— 串域是本项目最忌讳的一类脏数据。
  - **AAAA 的 ``value`` 也不收**:那是 IPv6,而本层的资产模型只承载 IPv4;
    但主机名本身仍然合法,所以只 ``add_host``。

失败一律 ``finalize(ok=False, detail=<人话>)``,``fetch`` 永不抛异常。
"""

import httpx

from app.services.sources.base import PassiveSource, SourceResult, cap_for, rate_limited, source

#: 域名 DNS 接口按页计费,每翻一页都是一次查询额度;超过 2 页性价比极低。
#: Settings 里没有 SHODAN_MAX_PAGES,这里用 getattr 读可选项,而不是新增配置字段。
_DEFAULT_MAX_PAGES = 2


def _http_detail(status: int) -> str:
    """HTTP 状态码 → 人话。**只描述状态,绝不含 URL / query / key**。

    detail 会原样进报告、进 /metrics、可能进日志;而 httpx 的异常文本里常带完整
    请求 URL —— 对 Shodan 来说 key 就在 query 里,所以这里一个字都不从请求里取。
    """
    if status == 429:
        return "rate-limited (429)"
    if status in (401, 403):
        return "invalid api key"
    if status == 404:
        return "not found (404)"
    if status >= 500:
        return f"server error ({status})"
    return f"http error ({status})"


@source
class ShodanSource(PassiveSource):
    name = "shodan"
    requires_key = "SHODAN_API_KEY"      # 没配 key 时 auto 模式直接不跑
    url_field = "SHODAN_DNS_URL"

    async def fetch(self, client: httpx.AsyncClient, domain: str, settings) -> SourceResult:
        r = SourceResult(self.name)
        try:
            # 不依赖 select_sources:被直接调用时也要守住"没 key 就别发请求"。
            if not self.is_configured(settings):
                return r.finalize(False, self.missing_reason(settings))
            key = str(getattr(settings, self.requires_key, "") or "").strip()
            cap = cap_for(settings)
            max_pages = max(
                1, int(getattr(settings, "SHODAN_MAX_PAGES", _DEFAULT_MAX_PAGES))
            )
            url = self.url(settings, domain=domain)
            pages = 0
            while pages < max_pages:
                # key 只出现在 params 里(Shodan 的鉴权就是 query),不进 detail / 日志。
                resp = await client.get(
                    url,
                    params={"key": key, "page": pages + 1},
                    timeout=self.timeout(settings),
                )
                # 先判状态码再读 body:401 的 body 是 {"error": "Invalid API key"},
                # 而 raise_for_status 的异常文本会带上含 key 的完整 URL。
                # 429 单独走统一收尾,这样上游给的 Retry-After 才会被读下来
                if resp.status_code == 429:
                    return rate_limited(r, resp)
                if resp.status_code >= 400:
                    return r.finalize(False, _http_detail(resp.status_code))
                try:
                    payload = resp.json()
                except ValueError:
                    return r.finalize(False, "bad json")
                if not isinstance(payload, dict):
                    return r.finalize(False, "bad json")
                # 真正读回一页才算一次翻页:累加计数兜住 "more" 永远为真的死循环,
                # 不把翻页终点交给服务端的布尔字段。
                pages += 1
                rows = payload.get("data")
                if not isinstance(rows, list):
                    rows = []
                for row in rows:
                    if len(r.fqdns) >= cap:   # 边解析边限流,绝不先收完再截断
                        break
                    if not isinstance(row, dict):
                        continue
                    sub = str(row.get("subdomain") or "").strip().rstrip(".")
                    # subdomain 为空串 = 记录挂在域本身(apex)上
                    host = f"{sub}.{domain}" if sub else domain
                    r.add_host(host)
                    if str(row.get("type") or "").upper() == "A":
                        r.add_ip(host, str(row.get("value") or ""))
                # 已满或服务端说没有下一页:都不必再花一次额度
                if len(r.fqdns) >= cap or not payload.get("more"):
                    break
            # 成功但 0 条同样算成功:空结果也是有效情报,不是故障。
            return r.finalize(True)
        except Exception as exc:  # noqa: BLE001 - 单源失败必须隔离,绝不外抛
            return r.finalize(False, type(exc).__name__)
