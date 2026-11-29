"""OTX(AlienVault)被动 DNS —— 分页 JSON,单页 500 条;匿名访问会被限流(实测 429)。

OTX 的价值在**历史解析**:证书透明度只看证书签发,而这里能看到"解析过、但当前
没有证书"的主机,是 CT 之外最独立的一路旁路证据。代价是分页:一次扫描最多读
`OTX_MAX_PAGES` 页,靠 `has_next` 决定要不要翻下去。

`address` 字段的含义随 `record_type` 变化(ASN 行是编号,MX 行是主机名),
所以只有 `record_type == "A"` 且形如 IPv4 时才敢当 IP 收下;其余行只取主机名,
把 address 硬塞进 ip_by_fqdn 会污染下游的资产归并。
"""

import re
from typing import Any

import httpx

from app.services.sources.base import (
    PassiveSource,
    SourceResult,
    cap_for,
    rate_limited,
    source,
)

_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


@source
class OtxSource(PassiveSource):
    """domain/{domain}/passive_dns:JSON 分页,字段 hostname / address / record_type。

    ⚠️ OTX 已关闭匿名访问:不配 key 时固定 429(实测正文是
    "Anonymous access to this endpoint is limited. Please authenticate.")。
    所以这里把 key 声明进契约 —— 没 key 就**根本不跑**(auto 模式下静默跳过),
    而不是每次扫描都留一条红色 health,把用户训练成忽略健康行。
    """

    name = "otx"
    requires_key = "OTX_API_KEY"
    url_field = "OTX_URL"
    # 分页 → 最多 OTX_MAX_PAGES 次串行请求。超时必须落在整组预算(20s)之内,
    # 否则它永远先被预算切断(见 urlscan 的同一处注释)。
    timeout_mult = 1.0

    async def fetch(self, client: httpx.AsyncClient, domain: str, settings: Any) -> SourceResult:
        r = SourceResult(self.name)
        try:
            if not self.is_configured(settings):
                return r.finalize(False, self.missing_reason(settings))
            key = str(getattr(settings, self.requires_key, "") or "").strip()
            url = self.url(settings, domain=domain)
            max_pages = max(1, int(getattr(settings, "OTX_MAX_PAGES", 2) or 2))
            max_bytes = int(getattr(settings, "SOURCE_MAX_BYTES", 32 * 1024 * 1024))
            cap = cap_for(settings)

            for page in range(1, max_pages + 1):
                resp = await client.get(
                    url,
                    params={"page": page},
                    headers={
                        # key 只走 header,绝不进 URL / detail / 日志
                        "X-OTX-API-KEY": key,
                        "User-Agent": "ReconifyX/1.1 (+asm-discovery)",
                        "Accept": "application/json",
                    },
                    timeout=self.timeout(settings),
                    follow_redirects=True,
                )
                if resp.status_code == 429:
                    # 实测匿名配额就是卡在这一步:正文是要求鉴权的 JSON,不是数据
                    return rate_limited(r, resp)
                if resp.status_code in (401, 403):
                    return r.finalize(False, f"access denied ({resp.status_code})")
                resp.raise_for_status()
                if len(resp.content) > max_bytes:
                    return r.finalize(False, "response too large")

                payload = resp.json()
                if not isinstance(payload, dict):
                    return r.finalize(False, "unexpected response")
                rows = payload.get("passive_dns")
                if not isinstance(rows, list):
                    rows = []
                for row in rows:
                    if not isinstance(row, dict):
                        continue
                    host = row.get("hostname") or ""
                    address = str(row.get("address") or "").strip()
                    record_type = str(row.get("record_type") or "").strip().upper()
                    if record_type == "A" and _IPV4_RE.match(address):
                        r.add_ip(host, address)
                    else:
                        r.add_host(host)
                    if len(r.fqdns) >= cap:
                        break
                if len(r.fqdns) >= cap:
                    break
                if not payload.get("has_next"):
                    break
            return r.finalize(True)
        except httpx.HTTPStatusError as exc:
            # detail 会进报告,不能回 type(exc).__name__(那个名字里带 "HTTP")
            return r.finalize(False, f"upstream error ({exc.response.status_code})")
        except Exception as exc:  # noqa: BLE001
            return r.finalize(False, type(exc).__name__)
