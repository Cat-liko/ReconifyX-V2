"""Anubis(jldc.me)—— 老牌免费被动子域源,返回 JSON 字符串数组;常被 Cloudflare 挡。

接口短平快:`/subdomains/{domain}` 直接回一个主机名数组。覆盖面在老库里还算不错,
但可用性一般 —— 实测匿名请求直接吃 403 Cloudflare 验证页(HTML,不是 JSON)。
所以这里必须把 403/503 单独翻成人话,而不是让它变成一串连接层异常。

**默认关闭**(`default_enabled=False`)。理由不是它没用,而是它现在**确定性不可用**:
被 CF 拦住时每一次扫描都会留一条红色 health,而用户看到的第一条永远是这条 ——
很快他就学会忽略整个健康列表了,那比少一个源糟得多。要用就显式点名:

    PASSIVE_EXTRA_SOURCES=anubis,urlscan

`default_enabled` 只影响 auto 模式,点名依然能开(见 `select_sources`)。

能拿到数据时它是这些源里最省事的一个:没有分页、没有鉴权、没有字段二义性。
"""

from typing import Any

import httpx

from app.services.sources.base import PassiveSource, SourceResult, cap_for, source


@source
class AnubisSource(PassiveSource):
    """`/subdomains/{domain}`:JSON 字符串数组,无分页无鉴权。"""

    name = "anubis"
    url_field = "ANUBIS_URL"
    #: 默认不参与 auto;Cloudflare 403 现在已经不是偶发,而是常态(见模块 docstring)
    default_enabled = False

    async def fetch(self, client: httpx.AsyncClient, domain: str, settings: Any) -> SourceResult:
        r = SourceResult(self.name)
        try:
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
                return r.finalize(False, "rate-limited (429)")
            if resp.status_code in (401, 403):
                # 实测就是 Cloudflare 的 "Attention Required!" 页面,一句话即可
                return r.finalize(False, f"blocked by cloudflare ({resp.status_code})")
            resp.raise_for_status()
            if len(resp.content) > int(getattr(settings, "SOURCE_MAX_BYTES", 32 * 1024 * 1024)):
                return r.finalize(False, "response too large")

            payload = resp.json()
            if not isinstance(payload, list):
                # 被换成了 {"message": ...} 之类的错误对象:不是"没结果"
                return r.finalize(False, "unexpected response")

            cap = cap_for(settings)
            for item in payload:
                if not isinstance(item, str):
                    continue
                r.add_host(item)
                if len(r.fqdns) >= cap:
                    break
            return r.finalize(True)
        except httpx.HTTPStatusError as exc:
            # 503 也是 Cloudflare 的常客;detail 会进报告,不能带 "HTTP" 字样
            return r.finalize(False, f"upstream error ({exc.response.status_code})")
        except Exception as exc:  # noqa: BLE001
            return r.finalize(False, type(exc).__name__)
