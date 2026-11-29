"""ThreatMiner —— 免 key 的被动 DNS(`rt=5`);服务端 5xx 频繁,挂了只影响它自己。

响应是一个 JSON 对象,真正的载荷在 `results` 里,而它**两种形状都出现过**:
字符串列表(常见)和字典列表(带 `hostname` / `domain` 字段)。两种都读,
否则上游哪天换了形状,这个源就会安静地永远返回 0 条。

`status_code != "200"`(注意是字符串!风控/限流时会是 "404" / "500")或
`results == ["no results"]` 都表示"这次没有结果",按**成功但 0 条**处理 ——
这不是源坏了,不该把它标成失败去吓用户。
"""

from typing import Any

import httpx

from app.services.sources.base import PassiveSource, SourceResult, cap_for, source


@source
class ThreatminerSource(PassiveSource):
    """v2/domain.php?rt=5:JSON `{status_code, status_message, results}`。"""

    name = "threatminer"
    url_field = "THREATMINER_URL"
    #: 默认不参与 auto。实测该服务长期不可达(522 HTML / ReadTimeout),每次扫描
    #: 都得白白等到超时才失败,而且一条产出都没有。要用就点名:
    #: `PASSIVE_EXTRA_SOURCES=threatminer`(见 base.select_sources —— 点名可覆盖本属性)。
    default_enabled = False

    async def fetch(self, client: httpx.AsyncClient, domain: str, settings: Any) -> SourceResult:
        r = SourceResult(self.name)
        try:
            resp = await client.get(
                self.url(settings, domain=domain),
                params={"q": domain, "rt": "5"},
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
                return r.finalize(False, f"access denied ({resp.status_code})")
            resp.raise_for_status()
            if len(resp.content) > int(getattr(settings, "SOURCE_MAX_BYTES", 32 * 1024 * 1024)):
                return r.finalize(False, "response too large")

            payload = resp.json()
            if not isinstance(payload, dict):
                return r.finalize(False, "unexpected response")
            # 上游的 status_code 是字符串("200"),不是数字
            if str(payload.get("status_code", "")).strip() != "200":
                return r.finalize(True)
            results = payload.get("results")
            if not isinstance(results, list):
                return r.finalize(True)

            cap = cap_for(settings)
            for item in results:
                if isinstance(item, dict):
                    host = item.get("hostname") or item.get("domain") or ""
                else:
                    host = item
                text = str(host or "").strip()
                # "no results" 是上游的占位行,不是主机名
                if not text or text.lower() == "no results":
                    continue
                r.add_host(text)
                if len(r.fqdns) >= cap:
                    break
            return r.finalize(True)
        except httpx.HTTPStatusError as exc:
            # detail 会进报告,不能回 type(exc).__name__(那个名字里带 "HTTP")
            return r.finalize(False, f"upstream error ({exc.response.status_code})")
        except Exception as exc:  # noqa: BLE001
            return r.finalize(False, type(exc).__name__)
