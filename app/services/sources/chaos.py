"""ProjectDiscovery Chaos 子域数据集 —— 需要 CHAOS_KEY;免费 key,覆盖其公开资产库。

接口 ``GET /dns/{domain}/subdomains``:key 走 **HTTP 头 ``Authorization``**
(Chaos 用裸 key,不加 ``Bearer``,加了反而鉴权失败)。

响应是一次性给全的 ``{"domain": ..., "subdomains": ["www", ...], "count": N}``,
``subdomains`` 是标签数组,需要拼回本域 —— 这也是唯一一个**没有分页**的源,
所以不存在 ``*_MAX_PAGES`` 约束,单次响应内的条数由 cap 兜住。

404 需要单独说明:在 Chaos 上它不代表我们请求错了,而是"这个域不在他们的公开
数据集里"(绝大多数域都不在)。因此给一句更准确的人话,而不是笼统的 404。
"""

import httpx

from app.services.sources.base import PassiveSource, SourceResult, cap_for, rate_limited, source


def _http_detail(status: int) -> str:
    """HTTP 状态码 → 人话。**只描述状态,绝不含 URL / query / key**。

    detail 会进报告、进 /metrics、可能进日志;key 只在 header 里,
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
class ChaosSource(PassiveSource):
    name = "chaos"
    requires_key = "CHAOS_KEY"      # 没配 key 时 auto 模式直接不跑
    url_field = "CHAOS_DNS_URL"

    async def fetch(self, client: httpx.AsyncClient, domain: str, settings) -> SourceResult:
        r = SourceResult(self.name)
        try:
            if not self.is_configured(settings):
                return r.finalize(False, self.missing_reason(settings))
            key = str(getattr(settings, self.requires_key, "") or "").strip()
            cap = cap_for(settings)
            url = self.url(settings, domain=domain)
            resp = await client.get(
                url,
                # Chaos 的鉴权头就是 Authorization: <key>(裸 key,不带 Bearer 前缀)
                headers={"Authorization": key},
                timeout=self.timeout(settings),
            )
            if resp.status_code == 404:
                # 不是我们的错,也不是 key 错:该域不在 Chaos 的公开数据集里。
                return r.finalize(False, "domain not in chaos dataset (404)")
            # 401 / 403 在 Chaos 上就是 key 无效(或未授权该数据集),如实报出来。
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
                    # 空标签拼不出主机名,跳过
                    continue
                # 标签拼回本域;通配符 / 大小写统一交给 add_host 清洗。
                r.add_host(f"{sub}.{domain}")
            return r.finalize(True)
        except Exception as exc:  # noqa: BLE001 - 单源失败必须隔离,绝不外抛
            return r.finalize(False, type(exc).__name__)
