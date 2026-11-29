"""Hackertarget —— 免费 hostsearch 接口,一行一条 `host,ip`;额度极小,超限只回一行文字。

这是"最便宜的 host + IP 对"来源:一次请求同时给出子域和它的解析结果。
代价是免费额度很小(按天计),用完之后上游**不返回 JSON,也不返回 4xx/5xx**,
而是 200 + 一行自然语言(如 `API count exceeded - Increase Quota with Membership`)。
所以这里必须单独识别"错误文本":否则会被当成"这个域没有子域名"而静默吞掉,
用户永远不知道自己少了一个源。
"""

import re
from typing import Any

import httpx

from app.services.sources.base import PassiveSource, SourceResult, cap_for, rate_limited, source

#: 上游的错误说明里出现的词。只有命中这些词才判失败 —— 空行/未知行不算故障。
_ERROR_HINTS = ("error", "invalid", "denied", "quota", "exceed", "limit", "membership")
#: 其中属于"额度用完"的词。额度耗尽和参数错误要分开报,一句话就能让用户知道该等还是该改。
_QUOTA_HINTS = ("quota", "exceed", "limit", "membership")

#: 额度耗尽时建议的冷却秒数。免费额度按天计,所以理想值是"到明天";
#: 但冷却有上限(PASSIVE_COOLDOWN_MAX_SECONDS,默认 6 小时),这里给 6 小时,
#: 含义是"别在同一个工作时段里反复空跑",而不是精确的额度重置时间。
_QUOTA_COOLDOWN_SECONDS = 6 * 3600

_HOSTISH_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


@source
class HackertargetSource(PassiveSource):
    """hostsearch:纯文本 `host,ip` 逐行返回;同时带出解析结果。"""

    name = "hackertarget"
    url_field = "HACKERTARGET_URL"

    async def fetch(self, client: httpx.AsyncClient, domain: str, settings: Any) -> SourceResult:
        r = SourceResult(self.name)
        try:
            # 查询串已经包含在模板里(hostsearch/?q={domain}),所以这里不再传 params
            resp = await client.get(
                self.url(settings, domain=domain),
                headers={
                    "User-Agent": "ReconifyX/1.1 (+asm-discovery)",
                    "Accept": "text/plain",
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

            cap = cap_for(settings)
            unparsed = 0
            for line in resp.text.splitlines():
                line = line.strip()
                if not line:
                    continue
                host, _, ip = line.partition(",")
                host = host.strip().lower().rstrip(".")
                if host.startswith("*."):
                    host = host[2:]
                ip = ip.strip()
                if host and "." in host and _HOSTISH_RE.match(host) and not _IPV4_RE.match(host):
                    if _IPV4_RE.match(ip):
                        r.add_ip(host, ip)
                    else:
                        r.add_host(host)
                    if len(r.fqdns) >= cap:
                        break
                    continue
                # 不是数据行:继续看下一行,但记住"这一行没读懂"
                unparsed += 1
                lowered = line.lower()
                if any(hint in lowered for hint in _ERROR_HINTS):
                    if any(hint in lowered for hint in _QUOTA_HINTS):
                        # 免费额度按**天**计:一旦耗尽,当天再问一百次也是这个答案。
                        # 所以不要只报一句"quota exceeded"就完 —— 把冷却时长一并给出
                        # (实测就是这么发现的:同一天里它连续 3 轮扫描全是这一句)。
                        r.retry_after = _QUOTA_COOLDOWN_SECONDS
                        return r.finalize(False, "quota exceeded")
                    return r.finalize(False, "api error")
            # 一行数据都没解析出来,却还有读不懂的行:正文大概是被换成说明页了
            if unparsed and not r.fqdns:
                return r.finalize(False, "unexpected response")
            # 空正文 / 全是空行 = 这个域确实没有记录,不是源坏了
            return r.finalize(True)
        except httpx.HTTPStatusError as exc:
            # 不能回 type(exc).__name__:HTTPStatusError 里带 "HTTP",而 detail 会进报告,
            # 只给状态码这一个人话信息就够定位了。
            return r.finalize(False, f"upstream error ({exc.response.status_code})")
        except Exception as exc:  # noqa: BLE001
            return r.finalize(False, type(exc).__name__)
