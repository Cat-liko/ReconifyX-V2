"""VirusTotal 子域情报 —— 需要 VIRUSTOTAL_API_KEY;免费 key 限额很严,429 是常态。

接口 ``GET /api/v3/domains/{domain}/subdomains``:key 走 **HTTP 头 ``x-apikey``**。
响应里的 ``data[].id`` 已经是**完整主机名**(``www.example.com``),不需要再拼域。

分页与别家不同:游标不体现在参数里,而是服务端返回一个完整的
``links.next`` URL(游标在它的 query 里),直接对那个 URL 再 GET 即可。
``links.next`` 可能不存在(最后一页),也可能被平台改形态,所以:
  - 只跟 ``http(s)`` 开头的绝对 URL —— 外部数据不该决定我们去请求哪种协议;
  - 路由终点仍然由 ``VIRUSTOTAL_MAX_PAGES`` + 页数累加计数兜住,不把终点
    托付给"next 会不会消失"。
"""

import httpx

from app.services.sources.base import PassiveSource, SourceResult, cap_for, rate_limited, source

#: 免费 key 下多翻一页往往换来一次 429,2 页足够覆盖绝大多数域。
_DEFAULT_MAX_PAGES = 2


def _http_detail(status: int) -> str:
    """HTTP 状态码 → 人话。**只描述状态,绝不含 URL / query / key**。

    429 在 VT 上极常见(免费档每分钟 4 次),必须原样报出来,否则用户会以为
    "这个域没有子域",而真相是"这一轮被限流了"。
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
class VirusTotalSource(PassiveSource):
    name = "virustotal"
    requires_key = "VIRUSTOTAL_API_KEY"   # 没配 key 时 auto 模式直接不跑
    url_field = "VIRUSTOTAL_SUBDOMAINS_URL"

    async def fetch(self, client: httpx.AsyncClient, domain: str, settings) -> SourceResult:
        r = SourceResult(self.name)
        try:
            if not self.is_configured(settings):
                return r.finalize(False, self.missing_reason(settings))
            key = str(getattr(settings, self.requires_key, "") or "").strip()
            cap = cap_for(settings)
            max_pages = max(
                1, int(getattr(settings, "VIRUSTOTAL_MAX_PAGES", _DEFAULT_MAX_PAGES))
            )
            url = self.url(settings, domain=domain)
            params = {"limit": 40}
            pages = 0
            while url and pages < max_pages:
                # key 只走 header(绝不拼进 URL / detail / 日志)。
                resp = await client.get(
                    url,
                    headers={"x-apikey": key},
                    params=params,
                    timeout=self.timeout(settings),
                )
                # 先判状态码:401 是 key 错,429 是限额 —— 两者语义完全不同,不能混报。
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
                # 真正读回一页才算一次翻页:累加计数兜住 links.next 永不消失的死循环。
                pages += 1
                rows = payload.get("data")
                if not isinstance(rows, list):
                    rows = []
                for row in rows:
                    if len(r.fqdns) >= cap:   # 边解析边限流,绝不先收完再截断
                        break
                    if isinstance(row, dict):
                        # data[].id 就是完整主机名,原样交给 add_host 清洗
                        r.add_host(str(row.get("id") or ""))
                if len(r.fqdns) >= cap:
                    break
                links = payload.get("links")
                nxt = links.get("next") if isinstance(links, dict) else None
                # links.next 是服务端给的完整 URL,直接跟;只校验 scheme。
                if isinstance(nxt, str) and nxt.strip().lower().startswith(
                    ("http://", "https://")
                ):
                    url = nxt.strip()
                    # 游标已在 next 的 query 里,再追加 limit 会和游标冲突
                    params = None
                else:
                    url = ""   # 没有下一页:正常收尾,不是失败
            return r.finalize(True)
        except Exception as exc:  # noqa: BLE001 - 单源失败必须隔离,绝不外抛
            return r.finalize(False, type(exc).__name__)
