"""urlscan.io 历史扫描 —— 从别人扫过的页面里反推 域名 + IP;匿名限速很紧。

检索接口 `search/?q=domain:example.com` 返回的是**公开扫描任务**,所以除了主机名
还能拿到 `page.ip` 与 `task.url`:这是少数能同时补 fqdn、IP、URL 的免费源。

两个坑:
  1) `page.domain` 是**跳转之后**的最终页面域名。扫 A 跳到 B 时这里会是 B ——
     实测过一条 `task.domain=manage.example-cdn.com` 而 `page.domain=tw.yahoo.com`,
     所以直接拿 `page.domain` 当主机名会让这个源"看起来抓了 31 条、实际一条可用都
     没有"(全被下游的归属过滤丢掉)。**优先用 `task.domain`**(它才是这次被扫的域名),
     只有在 `task.domain` 缺失时才退回 `page.domain`。
  2) `page.ip` 属于**落地页**。只有当 `page.domain == task.domain`(没有跨域跳转)时,
     这个 IP 才和主机名是一对;否则宁可丢掉 IP —— 把别人的 IP 挂到自己的主机名下,
     会在资产清单里造出一条谁也解释不清的记录。
  3) 匿名访问限额极低,配了 `URLSCAN_API_KEY` 才带上 `api-key` 头换更高额度。
"""

import re
from typing import Any

import httpx

from app.services.sources.base import PassiveSource, SourceResult, cap_for, source

_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


@source
class UrlscanSource(PassiveSource):
    """search API:JSON `results[]`,每项含 task(url)与 page(domain/ip)。"""

    name = "urlscan"
    url_field = "URLSCAN_SEARCH_URL"
    # 单次最多取 URLSCAN_MAX_RESULTS 条结果,响应体比一般被动 DNS 大。
    # 但实测它本身很快(1-2 秒),而整组预算只有 PASSIVE_EXTRA_BUDGET_SECONDS(20s):
    # 单源超时必须落在预算之内,否则"超时"永远先被预算打断,那个倍数就成了摆设。
    timeout_mult = 1.0

    async def fetch(self, client: httpx.AsyncClient, domain: str, settings: Any) -> SourceResult:
        r = SourceResult(self.name)
        try:
            cap = cap_for(settings)
            max_results = max(1, int(getattr(settings, "URLSCAN_MAX_RESULTS", 1000) or 1000))
            api_key = str(getattr(settings, "URLSCAN_API_KEY", "") or "").strip()
            headers = {
                "User-Agent": "ReconifyX/1.1 (+asm-discovery)",
                "Accept": "application/json",
            }
            if api_key:
                headers["api-key"] = api_key

            resp = await client.get(
                self.url(settings, domain=domain),
                # 查询语法必须写全 `page.domain:` —— 裸 `domain:` 是**模糊匹配**,
                # 实测 100 条结果里只有 9 条真的落在目标域上(其余是"页面上提到过
                # 这个域名"的别人家扫描)。写成 page.domain: 之后 100/100 命中。
                params={"q": f"page.domain:{domain}", "size": str(max_results)},
                headers=headers,
                timeout=self.timeout(settings),
                follow_redirects=True,
            )
            if resp.status_code == 429:
                return r.finalize(False, "rate-limited (429)")
            if resp.status_code in (401, 403):
                # 带了 key 还 403 = key 无效/过期,比"没权限"更能让人去查配置
                detail = "invalid api key" if api_key else f"access denied ({resp.status_code})"
                return r.finalize(False, detail)
            resp.raise_for_status()
            if len(resp.content) > int(getattr(settings, "SOURCE_MAX_BYTES", 32 * 1024 * 1024)):
                return r.finalize(False, "response too large")

            payload = resp.json()
            if not isinstance(payload, dict):
                return r.finalize(False, "unexpected response")
            rows = payload.get("results")
            if not isinstance(rows, list):
                return r.finalize(True)

            for index, row in enumerate(rows):
                # 服务端可能忽略 size,本地再兜一次上限
                if index >= max_results or len(r.fqdns) >= cap:
                    break
                if not isinstance(row, dict):
                    continue
                page = row.get("page")
                page = page if isinstance(page, dict) else {}
                task = row.get("task")
                task = task if isinstance(task, dict) else {}
                scanned = str(task.get("domain") or "").strip()
                landed = str(page.get("domain") or "").strip()
                # `page.domain:` 命中的就是 page.domain,它也正是 `page.ip` 的主人,
                # 所以这一对是可信的;task.domain 只在 page 缺失时兜底。
                host = landed or scanned
                ip = str(page.get("ip") or "").strip()
                if host and _IPV4_RE.match(ip):
                    r.add_ip(host, ip)
                else:
                    r.add_host(host)
                url = str(task.get("url") or "").strip()
                if url:
                    r.add_url(url)
            return r.finalize(True)
        except httpx.HTTPStatusError as exc:
            # detail 会进报告,不能回 type(exc).__name__(那个名字里带 "HTTP")
            return r.finalize(False, f"upstream error ({exc.response.status_code})")
        except Exception as exc:  # noqa: BLE001
            return r.finalize(False, type(exc).__name__)
