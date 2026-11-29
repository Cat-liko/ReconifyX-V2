"""BinaryEdge 域情报 —— 需要 BINARYEDGE_API_KEY;按主机事件给出 domain + ip。

接口 ``GET /v1/query/domain/{domain}``:key 走 **HTTP 头 ``X-Key``**,
响应是"每行一次主机观测"的 ``events``:``{"domain": "a.example.com", "ip": "1.2.3.4",
"port": 443}``。这里取 ``domain`` + ``ip`` 交给 ``add_ip``(它同时把主机名记成一条
主机),``port`` 刻意不收 —— 本层只负责"主机名 → IP"的映射,端口归资产层,
不在这里自行拼装。

分页判据是服务端的 ``page / pagesize / total``:``page * pagesize >= total`` 即到底。
但这三个字段是对外契约,不能被当成可靠终点,所以同时保留页数累加计数 + 空页即停
两道闸,``BINARYEDGE_MAX_PAGES`` 在这里没有独立配置项,按 2 页封顶。
"""

import httpx

from app.services.sources.base import PassiveSource, SourceResult, cap_for, rate_limited, source

#: 每次查询消耗配额,2 页足够覆盖绝大多数域的前 100 条主机事件。
_DEFAULT_MAX_PAGES = 2


def _http_detail(status: int) -> str:
    """HTTP 状态码 → 人话。**只描述状态,绝不含 URL / query / key**。

    detail 会进报告、进 /metrics、可能进日志;key 只在 ``X-Key`` 头里,
    所以这里一个字都不从请求里取。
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
class BinaryEdgeSource(PassiveSource):
    name = "binaryedge"
    requires_key = "BINARYEDGE_API_KEY"   # 没配 key 时 auto 模式直接不跑
    url_field = "BINARYEDGE_URL"

    async def fetch(self, client: httpx.AsyncClient, domain: str, settings) -> SourceResult:
        r = SourceResult(self.name)
        try:
            if not self.is_configured(settings):
                return r.finalize(False, self.missing_reason(settings))
            key = str(getattr(settings, self.requires_key, "") or "").strip()
            cap = cap_for(settings)
            max_pages = max(
                1, int(getattr(settings, "BINARYEDGE_MAX_PAGES", _DEFAULT_MAX_PAGES))
            )
            url = self.url(settings, domain=domain)
            pages = 0
            while pages < max_pages:
                # key 只走 X-Key 头(绝不拼进 URL / detail / 日志)。
                resp = await client.get(
                    url,
                    headers={"X-Key": key},
                    params={"page": pages + 1},
                    timeout=self.timeout(settings),
                )
                # 先判状态码:401/403 是 key 错,429 是配额用尽。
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
                # 真正读回一页才算一次翻页:累加计数兜住死循环。
                pages += 1
                events = payload.get("events")
                if not isinstance(events, list):
                    events = []
                for event in events:
                    if len(r.fqdns) >= cap:   # 边解析边限流,绝不先收完再截断
                        break
                    if not isinstance(event, dict):
                        continue
                    host = str(event.get("domain") or "").strip()
                    ip = str(event.get("ip") or "").strip()
                    # add_ip 同时把主机名算作一条主机;归属校验交给 basic.discover。
                    if host and ip:
                        r.add_ip(host, ip)
                    elif host:
                        r.add_host(host)
                if not events or len(r.fqdns) >= cap:
                    break
                # 官方判据:page * pagesize >= total 即没有下一页。字段缺失/畸形时
                # 不猜,直接交给上面的 pages 累加计数兜底(绝不无限翻页)。
                try:
                    page_size = int(payload.get("pagesize"))
                    page_no = int(payload.get("page"))
                    total = int(payload.get("total"))
                except (TypeError, ValueError):
                    continue
                if page_size > 0 and page_no * page_size >= total:
                    break
            return r.finalize(True)
        except Exception as exc:  # noqa: BLE001 - 单源失败必须隔离,绝不外抛
            return r.finalize(False, type(exc).__name__)
