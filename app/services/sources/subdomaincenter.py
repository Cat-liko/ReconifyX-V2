"""subdomain.center —— 免 key、JSON 数组、单次硬上限 500 条(1.1.8 新增)。

为什么在"12 个源已经够多"之后还加它
------------------------------------
1.1.8 对现有 6 个 keyless 源做了一次实测,结果是**只有 2 个真能返回主机名**
(rapiddns / urlscan),其余 4 个:anubis 被 Cloudflare 403、threatminer 连续读超时、
wayback 撞上 IA 维护(503)、hackertarget 是本机出口 IP 当日额度耗尽。
而 `api.subdomain.center` 单次就给出 500 条(实测 cloudflare.com / github.com
都是 500),比那 6 个源加起来还多。

**但它不能当完整性判据**:500 是服务端的**硬截断值**(`limit` / `page` / `offset`
全部无效,任何域名都返回同一批 500 条)。所以:
  - 它不进 `_BACKBONE_SOURCES`(骨干只认证书透明度);
  - 拿到 500 条时在 detail 里写明 `capped at 500`,否则读报告的人会以为
    "这个域就 500 个子域",而真实的清单可能长得多。

响应形态就是一个扁平 JSON 字符串数组:`["a.example.com", "b.example.com", ...]`。
畸形时(对象 / 字符串 / null)按"这次没有结果"处理,不要抛异常 —— 数据源层的
契约是 `fetch()` 永不抛异常(见 base.py 的三条约定)。
"""

from typing import Any

import httpx

from app.services.sources.base import PassiveSource, SourceResult, cap_for, rate_limited, source


@source
class SubdomainCenterSource(PassiveSource):
    """`GET /?domain=<域>` → `["host1", "host2", ...]`。"""

    name = "subdomaincenter"
    url_field = "SUBDOMAIN_CENTER_URL"
    #: 实测 1~13 秒(GitHub 那次 8.1 秒),比全局 12 秒略宽一点更稳。
    timeout_mult = 1.5

    async def fetch(self, client: httpx.AsyncClient, domain: str, settings: Any) -> SourceResult:
        r = SourceResult(self.name)
        try:
            cap = cap_for(settings)
            resp = await client.get(
                self.url(settings, domain=domain),
                headers={
                    "User-Agent": "ReconifyX/1.1 (+asm-discovery)",
                    "Accept": "application/json",
                },
                timeout=self.timeout(settings),
                follow_redirects=True,
            )
            if resp.status_code == 429:
                return rate_limited(r, resp)
            if resp.status_code in (401, 403):
                return r.finalize(False, f"access denied ({resp.status_code})")
            resp.raise_for_status()
            if len(resp.content) > int(getattr(settings, "SOURCE_MAX_BYTES", 32 * 1024 * 1024)):
                return r.finalize(False, "response too large")

            payload = resp.json()
            if not isinstance(payload, list):
                return r.finalize(False, "unexpected response")

            server_cap = max(1, int(getattr(settings, "SUBDOMAIN_CENTER_CAP", 500) or 500))
            for item in payload:
                if not isinstance(item, str):
                    continue          # 上游偶尔夹对象;跳过而不是整源失败
                r.add_host(item)
                if len(r.fqdns) >= cap:
                    break

            capped = len(payload) >= server_cap
            if not r.fqdns:
                return r.finalize(True)   # 200 + 空数组 = 这个域确实没东西,不是故障
            detail = ""
            if capped:
                # 说清楚这是"截断"而不是"全量"。少这一句,报告里 500 这个数字
                # 会被当成事实。
                detail = f"capped at {server_cap} (upstream hard limit)"
            r.health.detail = detail
            return r.finalize(True, detail)
        except httpx.HTTPStatusError as exc:
            # detail 会进报告,不能回 type(exc).__name__(那个名字里带 "HTTP")
            return r.finalize(False, f"upstream error ({exc.response.status_code})")
        except Exception as exc:  # noqa: BLE001
            return r.finalize(False, type(exc).__name__)
