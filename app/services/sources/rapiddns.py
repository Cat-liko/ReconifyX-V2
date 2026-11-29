"""RapidDNS —— HTML 表格抓取,国内域名覆盖好;七个源里最脆的一个,所以放最后。

⚠️ 它是唯一**没有官方 API** 的源:数据只能从 `subdomain/{domain}?full=1` 的
HTML 表格里用正则抠出来。页面结构一变、上游加人机验证、或干脆返回一个验证页,
它就会安静地退化。正因如此,这里的策略是"抓不到就只算自己失败":
  - 任何畸形 HTML(缺闭合标签、被截断)都不许抛异常,交给外层兜底;
  - 一个 `<td>` 都找不到 = 页面被换掉了 → 报 `unexpected response`;
  - 找不到"像主机名"的单元格不算错误,只是这个域没有记录(成功但 0 条)。

已核对的真实行结构(第一格是行号 `<th>`,所以只认 `<td>`):
    <tr><th scope="row">1</th><td>www.example.com</td>
        <td><a href="...">104.20.23.154</a></td><td>A</td><td>2026-11-12</td></tr>
即 `<td>` 的顺序是 域名 / 地址 / 类型 / 日期。地址列只有 A 记录才是 IPv4,
NS/AAAA 行那里是主机名或 IPv6,所以只有形如 IPv4 时才 add_ip。
"""

import html
import re
from typing import Any

import httpx

from app.services.sources.base import PassiveSource, SourceResult, cap_for, source

_ROW_RE = re.compile(r"<tr[^>]*>(.*?)</tr>", re.S | re.I)
_CELL_RE = re.compile(r"<td[^>]*>(.*?)</td>", re.S | re.I)
_TAG_RE = re.compile(r"<[^>]+>")
_HOSTISH_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _cell_text(raw: str) -> str:
    """取单元格纯文本:先剥标签(值常裹在 `<a>` 里且带换行),再还原 `&nbsp;` 等实体。"""
    return html.unescape(_TAG_RE.sub("", raw or "")).strip()


def _looks_like_host(value: str) -> bool:
    """只做"形状"过滤(含点、纯 DNS 字符、不是裸 IP),**不判归属** —— 那归 basic.discover。"""
    text = (value or "").strip().lower().rstrip(".")
    if not text or "." not in text or _IPV4_RE.match(text):
        return False
    return _HOSTISH_RE.match(text) is not None


@source
class RapiddnsSource(PassiveSource):
    """`subdomain/{domain}?full=1`:HTML 表格,`<td>` 顺序为 域名/地址/类型/日期。"""

    name = "rapiddns"
    url_field = "RAPIDDNS_URL"

    async def fetch(self, client: httpx.AsyncClient, domain: str, settings: Any) -> SourceResult:
        r = SourceResult(self.name)
        try:
            resp = await client.get(
                self.url(settings, domain=domain),
                params={"full": "1"},
                headers={
                    "User-Agent": "ReconifyX/1.1 (+asm-discovery)",
                    "Accept": "text/html",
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

            text = resp.text
            if not text.strip():
                return r.finalize(False, "unexpected response")

            cap = cap_for(settings)
            paired_rows = 0
            for row in _ROW_RE.finditer(text):
                cells = [_cell_text(cell) for cell in _CELL_RE.findall(row.group(1))]
                if len(cells) < 2:  # 表头那行只有 <th>,自然落在外面
                    continue
                paired_rows += 1
                host, address = cells[0], cells[1]
                if not _looks_like_host(host):
                    continue
                if _IPV4_RE.match(address):
                    r.add_ip(host, address)
                else:
                    r.add_host(host)
                if len(r.fqdns) >= cap:
                    break
            if not paired_rows:
                # 连一个"域名/地址"对都没有:多半被 WAF/验证页换掉了,不是"这个域没子域"
                return r.finalize(False, "unexpected response")
            return r.finalize(True)
        except httpx.HTTPStatusError as exc:
            # detail 会进报告,不能回 type(exc).__name__(那个名字里带 "HTTP")
            return r.finalize(False, f"upstream error ({exc.response.status_code})")
        except Exception as exc:  # noqa: BLE001
            return r.finalize(False, type(exc).__name__)
