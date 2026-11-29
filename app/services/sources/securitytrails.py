"""SecurityTrails 子域枚举 —— 需要 SECURITYTRAILS_API_KEY;老牌被动 DNS,按页计费。

接口 ``GET /v1/domain/{domain}/subdomains``:key 走 **HTTP 头 ``APIKEY``**,
``children_only=false`` 表示返回全部子域(含更深层级,值形如 ``dev.api``),
响应里的 ``subdomains`` 是**标签**数组(不是完整 FQDN),每页固定 100 条。

因此分页判据是"本页是否满页":满 100 条才可能还有下一页,同时受
``SECURITYTRAILS_MAX_PAGES`` 与 ``PASSIVE_MAX_RESULTS_PER_SOURCE`` 双重约束 ——
两页的额度上限由配置兜住,单页内的条数由 cap 兜住,任何一边都不依赖
``subdomain_count`` 这类服务端计数(它可以比实际能翻到的多得多)。
"""

import httpx

from app.services.sources.base import PassiveSource, SourceResult, cap_for, rate_limited, source

#: 官方固定每页 100 条,不随配置变化;用它判断"这一页是不是满页"。
_PAGE_SIZE = 100


def _http_detail(status: int) -> str:
    """HTTP 状态码 → 人话。**只描述状态,绝不含 URL / query / key**。

    detail 会进报告、进 /metrics、可能进日志,而 httpx 的异常文本常带完整 URL 与
    请求头上下文;key 只在 header 里,所以这里一个字都不从请求里取。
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
class SecurityTrailsSource(PassiveSource):
    name = "securitytrails"
    requires_key = "SECURITYTRAILS_API_KEY"   # 没配 key 时 auto 模式直接不跑
    url_field = "SECURITYTRAILS_URL"

    async def fetch(self, client: httpx.AsyncClient, domain: str, settings) -> SourceResult:
        r = SourceResult(self.name)
        try:
            if not self.is_configured(settings):
                return r.finalize(False, self.missing_reason(settings))
            key = str(getattr(settings, self.requires_key, "") or "").strip()
            cap = cap_for(settings)
            max_pages = max(
                1, int(getattr(settings, "SECURITYTRAILS_MAX_PAGES", 1) or 1)
            )
            url = self.url(settings, domain=domain)
            page = 1
            while page <= max_pages:
                # key 只走 header(绝不拼进 URL / detail / 日志)。
                resp = await client.get(
                    url,
                    headers={"APIKEY": key},
                    params={"children_only": "false", "page": page},
                    timeout=self.timeout(settings),
                )
                # 先判状态码:401 就是 key 错,429 是额度用尽,都要如实上报。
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
                subs = payload.get("subdomains")
                if not isinstance(subs, list):
                    subs = []
                for raw in subs:
                    if len(r.fqdns) >= cap:   # 边解析边限流,绝不先收完再截断
                        break
                    sub = str(raw or "").strip().rstrip(".")
                    if not sub:
                        # 空标签拼不出主机名,跳过(硬拼只会得到 "..example.com" 这种噪声)
                        continue
                    # API 给的是标签,拼回本域;通配符 / 大小写统一由 add_host 清洗。
                    r.add_host(f"{sub}.{domain}")
                # 累加计数:只有真正读回一页才前进一格,不靠任何服务端字段定终点。
                page += 1
                if len(r.fqdns) >= cap:
                    break
                # 不满页 = 最后一页;满页才继续翻(受 max_pages 兜底)。
                if len(subs) < _PAGE_SIZE:
                    break
            return r.finalize(True)
        except Exception as exc:  # noqa: BLE001 - 单源失败必须隔离,绝不外抛
            return r.finalize(False, type(exc).__name__)
