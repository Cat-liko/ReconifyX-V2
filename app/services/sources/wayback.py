"""Wayback Machine(CDX)—— 从"被归档过的 URL"反推主机名;IA 侧经常 503/超时。

这是 CT 之外最独立的旁路证据:只要某个子域被任何人归档过一次(哪怕早就下线),
CDX 里就会留下它的 URL。查询参数 `url=*.{domain}` + `output=json` 返回一个
**二维数组**:第一行是表头 `["original"]`,之后每行一条原始 URL,交给 urlsplit
取 hostname(顺带处理端口、大小写与无协议头的畸形记录)。

失败模式:IA 维护/过载时返回 503,或 200 + 一整页 HTML 错误页("Internet Archive:
Temporarily Offline")。后者若不单独判,`resp.json()` 会抛异常 —— 兜住它并报
`unexpected response`,比泄漏一串 JSONDecodeError 更清楚。
"""

from typing import Any
from urllib.parse import urlsplit

import httpx

from app.services.sources.base import PassiveSource, SourceResult, cap_for, source


def _host_of(value: str) -> str:
    """从一条归档 URL 里取 hostname;缺协议头的畸形记录补一个 `//` 再解析。"""
    text = (value or "").strip()
    if not text:
        return ""
    parsed = urlsplit(text)
    if parsed.hostname:
        return parsed.hostname
    # 少数记录形如 "a.example.com/path" 或 "a.example.com":
    # 直接 urlsplit 会把整段当 path,于是补上协议相对前缀再解析一次。
    return urlsplit("//" + text.lstrip("/")).hostname or ""


@source
class WaybackSource(PassiveSource):
    """CDX 查询:JSON 数组的数组,`fl=original` 时首行是表头 `["original"]`。"""

    name = "wayback"
    url_field = "WAYBACK_CDX_URL"
    # 泛解析大域会返回 MB 级 JSON,实测单次 8-13 秒,给 1.5 倍预算;
    # 但仍要小于整组预算(20s),否则它永远先被预算切断(见 urlscan 的同一处注释)。
    timeout_mult = 1.5

    async def fetch(self, client: httpx.AsyncClient, domain: str, settings: Any) -> SourceResult:
        r = SourceResult(self.name)
        try:
            cap = cap_for(settings)
            limit = max(1, int(getattr(settings, "WAYBACK_MAX_RESULTS", 2000) or 2000))
            resp = await client.get(
                self.url(settings, domain=domain),
                params={
                    "url": f"*.{domain}",
                    "output": "json",
                    "fl": "original",
                    "collapse": "urlkey",
                    "limit": str(limit),
                },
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

            # 空正文(含纯空白)不是"没有归档",而是这次查询被上游吃掉了
            if not resp.content.strip():
                return r.finalize(False, "unexpected response")
            try:
                rows = resp.json()
            except ValueError:
                # 200 + HTML 错误页(实测 "Temporarily Offline")会走到这里
                return r.finalize(False, "unexpected response")
            if not isinstance(rows, list):
                return r.finalize(False, "unexpected response")

            for row in rows:
                if not isinstance(row, list) or not row:
                    continue
                original = str(row[0]).strip()
                if original.lower() == "original":  # 表头
                    continue
                host = _host_of(original)
                if not host:
                    continue
                r.add_host(host)
                if len(r.fqdns) >= cap:
                    break
            return r.finalize(True)
        except httpx.HTTPStatusError as exc:
            # detail 会进报告,不能回 type(exc).__name__(那个名字里带 "HTTP")
            return r.finalize(False, f"upstream error ({exc.response.status_code})")
        except Exception as exc:  # noqa: BLE001
            return r.finalize(False, type(exc).__name__)
