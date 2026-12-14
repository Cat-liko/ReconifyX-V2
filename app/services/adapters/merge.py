"""合并层 —— 把外部工具的观测翻译成 ReconifyX 的 schema。

为什么单独一层，而不是在每个适配器里直接造 AssetRecord
-------------------------------------------------
1. **校验只有一份。** 外部工具的输出是**不可信输入**（目标域名、页面 title、证书
   CN 都可能被攻击者影响）。归属校验、FQDN 语法、层级去噪、限量 —— 这些规则必须
   和内置源（`basic.py`）用同一把尺子，否则"内置源过滤掉的脏名字"会从适配器这条路
   悄悄流进来。
2. **合并是纯函数。** `merge_subdomains` / `merge_assets` 不碰网络、不碰全局状态，
   可以直接单测。适配器只负责"跑工具 + 解析"，"怎么并"全在这里。
3. **限量集中在一个地方。** 一千个子域 × 二十个工具 = 失控的尺度和墙钟。所有
   `ADAPTER_MAX_*` 上限在这里生效，一眼能看清成本。

去噪规则（与 basic.py 的 `_is_fofa_noise` 同一思路）
--------------------------------------------------
- 必须是本域或其子域（`host == domain` 或 `host.endswith("." + domain)`）；
- 必须过 `FQDN_RE`（和内置源同一把尺子）；
- 子域层级超过 `ADAPTER_MAX_SUB_DEPTH` 判为拼接垃圾 —— 第三方数据源拿本域当
  反代/DNS 后缀拼出来的脏记录长这样：`ai.webproxy.jd.com.example.com`。
"""

from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from app.core.domain import is_fqdn
from app.schemas.scan import AssetRecord, EnrichmentSource, IdentityReport, SocialAccount
from app.services.adapters.base import AdapterObservation, AdapterResult
from app.services.adapters.parsers import clean_host

_IPV4_PARTS = 4

#: 一条观测最多能从 `detail` 里并出多少个 IP 资产。
#:
#: 外部工具的输出是**不可信输入**:一个坏掉的聚合器完全可能把几万个 IP 塞进
#: detail,而每个 IP 都会变成一条资产、进报告、进 diff。theHarvester 自己就限 50 条,
#: 这里留一倍余量。
_DETAIL_IPS_MAX = 64

#: `detail` 里可能装 IP 列表的键。
#:
#: 为什么是一张表而不是一个键:同一个概念在不同适配器里叫法不同(`ips` / `ip` /
#: `addresses`),而 theHarvester 用自己的前缀 `theharvester_ips`(避免与通用键混淆)。
#: 合并层必须把这些都覆盖到,否则"host 是本域、IP 装在 detail 里"这类观测会被
#: **静默丢光** —— 而 theHarvester 最核心的增量(邮件服务器 / 回源 IP)正好长这样,
#: 报告里却仍然记着 `count=5`,那是"计数器说谎"。
_DETAIL_IP_KEYS = ("ips", "ip", "theharvester_ips", "addresses", "resolved_ips")


def is_ip(value: str) -> bool:
    """粗略但够用的 IP 判定（不做位运算，只判形状）。"""
    if not value:
        return False
    if ":" in value:
        # IPv6：至少两个冒号且只含十六进制与冒号
        return value.count(":") >= 2 and all(
            ch in "0123456789abcdef:" for ch in value.lower()
        )
    parts = value.split(".")
    if len(parts) != _IPV4_PARTS:
        return False
    return all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


def is_within(host: str, domain: str) -> bool:
    """归属校验：host 是 domain 本身或它的子域。

    **只做后缀判断的"按标签"版本**，绝不做子串：
    `evil-example.com` 的 `endswith("example.com")` 是 True，但 `endswith(".example.com")`
    是 False —— 少写那个点，就是把别人的域名并进自己的资产清单。
    """
    if not host or not domain:
        return False
    return host == domain or host.endswith("." + domain)


def subdomain_depth(host: str, domain: str) -> int:
    """多了一层子域？`a.b.example.com` 相对 `example.com` 的深度是 2。"""
    if host == domain:
        return 0
    if not host.endswith("." + domain):
        return -1
    prefix = host[: -(len(domain) + 1)]
    return len([label for label in prefix.split(".") if label])


def is_acceptable_host(host: str, domain: str, max_depth: int) -> bool:
    """一条观测的 host 是否可以被采纳。"""
    if not host or len(host) > 253:
        return False
    if is_ip(host):
        return False  # IP 走资产那条路，不进子域清单
    if not is_within(host, domain):
        return False
    if not is_fqdn(host):
        # 有些工具的 host 字段会带下划线（`_dmarc.example.com` 这种 DNS 标签），
        # FQDN_RE 不接受 —— 那本来也不是资产，丢掉是对的。
        return False
    depth = subdomain_depth(host, domain)
    return 0 <= depth <= max(1, max_depth)


# ---------------------------------------------------------------------------
# 累加器
# ---------------------------------------------------------------------------


def collapse_versions(values: Iterable[str]) -> List[str]:
    """把"同一个组件的不同精确度"折叠成最具体的一条。

    三个工具会给出三种粒度::

        httpx   -> "WordPress 6.4"
        whatweb -> "WordPress 6.4.2"
        katana  -> "WordPress"

    三条都对,但把它们并列显示纯属噪音 —— 用户只需要知道是 6.4.2。
    规则很简单:如果另一个条目以"我 + 空格"开头,我就是它的简写,丢掉我。

    **只折叠这种前缀关系**,不做任何模糊匹配:`PHP` 与 `PHP-FPM` 是两个组件,
    `Windows Server` 与 `Windows Server 2019` 才是简写关系。
    """
    # 先按小写去重,再做"简称合并"。
    #
    # 实测踩到:`Server: cloudflare`(HTTP 头的值本来就是小写)与我们自己从响应头
    # 认出的 `Cloudflare`(厂商写法)会同时留在列表里,报告上就出现两个同名的技术栈。
    # 保留大写更多的那个:厂商自己的写法几乎总带首字母大写,而 HTTP 头的值经常全小写。
    by_lower: Dict[str, str] = {}
    for raw in values:
        item = str(raw).strip()
        if not item:
            continue
        key = item.lower()
        current = by_lower.get(key)
        if current is None or _casing_score(item) > _casing_score(current):
            by_lower[key] = item
    items = sorted(by_lower.values(), key=lambda s: (-len(s), s))
    kept: List[str] = []
    for item in items:
        low = item.lower()
        if any(_is_shorthand(low, other.lower()) for other in kept):
            continue
        kept.append(item)
    return sorted(kept)


def _casing_score(value: str) -> int:
    """大写字母的个数 —— 只用来在"同一个名字的不同写法"里挑一个。"""
    return sum(1 for char in value if char.isupper())


def _is_shorthand(shorter: str, longer: str) -> bool:
    """`shorter` 是不是 `longer` 的简写?

    两种情况都算简写:
        "wordpress"        → "wordpress 6.4.2"     (空格分隔)
        "wordpress 6.4"    → "wordpress 6.4.2"     (版本号精化,下一个字符是数字)

    第二种刻意**只放行数字**:`"php"` 与 `"php-fpm"` 是两个不同的组件,
    把 PHP 折进 PHP-FPM 会丢掉真实信息。版本号才是"同一个东西的更多位数"。
    """
    if not longer.startswith(shorter) or len(longer) == len(shorter):
        return False
    boundary = longer[len(shorter)]
    return boundary == " " or boundary.isdigit() or boundary == "."


def is_web_endpoint_kind(kind: str) -> bool:
    """这条观测是不是"Web 端点"?

    技术指纹只从 Web 端点观测里取。nmap 的输出里也有 `products`,但那是
    `"443/tcp nginx 1.24.0"` 这种带端口上下文的服务串 —— 它在 `assets[].products`
    里很有价值,混进 `live_assets[].tech`(那是"这个网站用什么搭的")就纯属噪声。
    这个判断就是那道分界线。
    """
    return (kind or "").lower() in ("endpoint", "url", "http")


class EnrichmentAccumulator:
    """把多个 `AdapterResult` 汇成一组"可并进 ScanData"的结构。

    刻意不用 pydantic:它是纯内存中间态,从不出现在响应里。最终产物由
    `build_report()` 转成 `EnrichmentReport`。
    """

    def __init__(self, domain: str, settings: Any) -> None:
        self.domain = domain
        self._settings = settings
        self.max_depth = int(getattr(settings, "ADAPTER_MAX_SUB_DEPTH", 6) or 6)
        self.max_products = int(getattr(settings, "ADAPTER_MAX_PRODUCTS_PER_HOST", 40) or 40)
        self.max_urls = int(getattr(settings, "ADAPTER_MAX_URLS_PER_HOST", 20) or 20)

        self.results: List[AdapterResult] = []
        self.subdomains: Set[str] = set()
        self.products: Dict[str, Set[str]] = {}
        self.urls: Dict[str, List[str]] = {}
        self.endpoints: Dict[str, Dict[str, Any]] = {}
        self.emails: Set[str] = set()
        #: 品牌 / 身份面线索:`(用户名, 平台)` → 一条 SocialAccount 数据。
        #: 用 dict 去重是因为同一个用户名可能被两个适配器都看到(Sherlock 之外,
        #: theHarvester 的未来版本也可能给账号),而报告里同一条重复出现两次
        #: 会被读成"两个来源都证实了"。
        self.accounts: Dict[Tuple[str, str], Dict[str, str]] = {}
        self.usernames: List[str] = []
        self.takeover_hints: Dict[str, List[Dict[str, Any]]] = {}
        self.extra_assets: Dict[str, AssetRecord] = {}
        self.dropped: int = 0

    # -- 输入 -------------------------------------------------------------

    def feed(self, result: AdapterResult) -> None:
        """吃下一个适配器的结果。内部对每条观测做校验、分流、截断。"""
        self.results.append(result)
        for observation in result.results:
            try:
                self._feed_one(observation, result.source_name)
            except Exception:  # noqa: BLE001 - 单条脏数据不能打断整批
                self.dropped += 1

    def _feed_one(self, observation: AdapterObservation, source: str) -> None:
        kind = (observation.kind or "").lower()

        # ---- 品牌 / 身份面:host 是**用户名**,不是主机名 ----
        # 三个"必须放在最前面"的理由:
        #   1. `clean_host` 要求一个能被解析的 FQDN,而用户名("example")只有一个
        #      标签 —— 放在它后面会被判成空主机名,整条观测静默丢掉;
        #   2. 用户名不在目标域下,过不了 `is_acceptable_host` 的归属校验;
        #   3. 它也不是 IP,不该进资产表。
        # 也就是说:这个分支如果晚一步,"Sherlock 永远 0 条"就会成为下一任维护者
        # 要花一晚上找的那种 bug。
        if kind == "account":
            detail = observation.detail or {}
            platform = str(detail.get("platform") or "").strip()
            username = str(detail.get("username") or observation.host or "").strip()
            if not platform or not username:
                self.dropped += 1
                return
            url = ""
            for candidate in [str(detail.get("url") or ""), *(observation.urls or [])]:
                text = str(candidate).strip()
                if text.startswith(("http://", "https://")):
                    url = text[:300]
                    break
            key = (username.lower(), platform.lower())
            if key not in self.accounts:
                self.accounts[key] = {
                    "platform": platform[:60],
                    "username": username[:80],
                    "url": url,
                }
                if username not in self.usernames:
                    self.usernames.append(username[:80])
            return

        host = clean_host(observation.host)
        if not host:
            self.dropped += 1
            return

        # ---- 邮箱：只收合法形状，挂在域上 ----
        for email in observation.emails:
            text = str(email).strip()
            if "@" in text and 3 < len(text) <= 320 and " " not in text:
                self.emails.add(text.lower())

        # ---- IP 资产：可以有端口 / 指纹 ----
        if is_ip(host) or kind == "ip":
            if is_ip(host):
                self._merge_asset(host, hostnames=(), ports=observation.ports,
                                  products=observation.products)
            else:
                # host 不是 IP,但这条观测是按 IP 分类的 —— IP 只可能装在 detail 里
                # (theHarvester 就是这样:host=主域、kind="ip"、IP 在 detail)。
                # 以前这里直接 return,于是"最核心的增量"在报告里没有任何落点。
                self._merge_detail_ips(observation)
            return

        # ---- 主机名：先过归属 + 语法 + 深度 ----
        if not is_acceptable_host(host, self.domain, self.max_depth):
            self.dropped += 1
            return

        self.subdomains.add(host)

        if observation.products:
            if is_web_endpoint_kind(kind):
                # 只有 Web 端点的指纹才是"技术栈"
                bucket = self.products.setdefault(host, set())
                for product in observation.products:
                    if len(bucket) >= self.max_products:
                        break
                    bucket.add(product[:80])

        for url in observation.urls:
            text = str(url).strip()
            if not text.startswith(("http://", "https://")) or len(text) > 2048:
                continue
            bucket = self.urls.setdefault(host, [])
            if text not in bucket and len(bucket) < self.max_urls:
                bucket.append(text)

        if observation.ip or observation.ports:
            self._merge_asset(
                observation.ip or "",
                hostnames=(host,) if observation.ip else (),
                ports=observation.ports,
                products=observation.products,
            )

        if observation.status_code is not None or observation.title or observation.server:
            entry = self.endpoints.setdefault(host, {})
            if observation.status_code is not None:
                entry.setdefault("status_code", observation.status_code)
            if observation.title and "title" not in entry:
                entry["title"] = observation.title[:200]
            if observation.server and "server" not in entry:
                entry["server"] = observation.server[:120]

        # ---- 接管线索：只收"看起来是接管结论"的 tool detail ----
        hint = self._takeover_hint(observation, source)
        if hint is not None:
            self.takeover_hints.setdefault(host, []).append(hint)

    def _merge_detail_ips(self, observation: AdapterObservation) -> None:
        """把 `detail` 里的 IP 列表并成 IP 资产。

        为什么不把 `observation.host`(那个主域)挂成这些 IP 的 hostname:
        theHarvester 的 `ips` 来自证书日志 / OTX / URLScan 等第三方,是"和这个域
        一起出现过"的地址,不等于"这个域解析到它"。共享主机、CDN、历史解析都会让它
        对不上。本层的既有立场是"先到先得,不猜"(见 merge_assets)—— 把不确定写成
        事实比少一条关联危险得多。所以只落 IP,不编造 FQDN↔IP 关系。

        同理,这条观测上的端口 / 指纹也不并到这些 IP 上:一组 IP 配一组端口时,
        谁对谁没有答案,均摊到每个 IP 上是纯粹的捏造。
        """
        candidates: List[str] = []
        if observation.ip:
            candidates.append(str(observation.ip))
        detail = observation.detail or {}
        for key in _DETAIL_IP_KEYS:
            raw = detail.get(key)
            if raw is None:
                continue
            values = raw if isinstance(raw, (list, tuple, set)) else [raw]
            for item in values:
                if isinstance(item, (dict, list, tuple, set)):
                    continue
                text = str(item).strip()
                if text:
                    candidates.append(text)

        for value in candidates:
            ip = value.strip().strip("[]").lower()
            if not is_ip(ip):
                continue
            if ip not in self.extra_assets and len(self.extra_assets) >= _DETAIL_IPS_MAX:
                # 上限只约束"新增",已在表里的 IP 仍然允许合并 —— 否则同一个 IP 的
                # 后续信息会因为一条无关的畸形观测被丢掉。
                break
            self._merge_asset(ip, hostnames=(), ports=(), products=())

    def _takeover_hint(
        self, observation: AdapterObservation, source: str
    ) -> Optional[Dict[str, Any]]:
        detail = observation.detail or {}
        if "takeover_vulnerable" in detail:
            return {
                "source": source,
                "vulnerable": bool(detail.get("takeover_vulnerable")),
                "service": str(detail.get("takeover_service") or "")[:120],
                "evidence": str(
                    observation.title or detail.get("takeover_service") or ""
                )[:200],
            }
        if detail.get("takeover_template"):
            return {
                "source": source,
                "vulnerable": True,
                "service": str(detail.get("takeover_name") or detail["takeover_template"])[:120],
                "evidence": str(detail.get("matched_at") or "")[:200],
            }
        return None

    def _merge_asset(
        self,
        ip: str,
        *,
        hostnames: Iterable[str],
        ports: Iterable[int],
        products: Iterable[str],
    ) -> None:
        if not ip or not is_ip(ip):
            return
        record = self.extra_assets.get(ip)
        if record is None:
            record = self.extra_assets[ip] = AssetRecord(ip=ip)
        hosts = {h for h in list(hostnames) + record.hostnames if h}
        record.hostnames = sorted(hosts)
        if ports:
            record.ports = sorted(set(record.ports) | {int(p) for p in ports if p})
        if products:
            merged = set(record.products) | {str(p)[:80] for p in products if p}
            record.products = collapse_versions(merged)[: self.max_products]

    # -- 输出 -------------------------------------------------------------

    def has_data(self) -> bool:
        return bool(
            self.subdomains
            or self.extra_assets
            or self.urls
            or self.emails
            or self.takeover_hints
            or self.products
            or self.accounts
        )

    def build_identity(
        self, sites_checked: int = 0, usernames: "Optional[List[str]]" = None
    ) -> "Optional[IdentityReport]":
        """品牌 / 身份面结论。**没有证据说明"查过"时返回 None。**

        `None` 与"查了但 0 条"必须分得开:前者是"这个工具没跑",后者是"跑了,
        这些名字目前在配置的平台上一个都没找到"。混成一个的话,报告会把
        "没装 Sherlock" 说成 "品牌名很干净"。

        判据因此不能只看命中列表:一次**查了 16 个平台、一个都没命中**的扫描,
        `self.accounts` 是空的 —— 光看它就得出 `None`,等于把"很干净"说成"没查"。
        所以调用方(管道)会把"本次实际检查的用户名"传进来;只有它和命中记录都为空
        时才是 None。
        """
        names: List[str] = []
        for name in list(usernames or []) + list(self.usernames):
            text = str(name or "").strip()
            if text and text not in names:
                names.append(text)
        if not names and not self.accounts:
            return None
        rows = [
            SocialAccount(platform=item["platform"], username=item["username"], url=item["url"])
            for _, item in sorted(self.accounts.items(), key=lambda kv: (kv[0][0], kv[0][1]))
        ]
        note = (
            "exists on this platform != impersonation: sherlock only reports that the "
            "handle is taken, not who owns it (it also has false positives)"
        )
        return IdentityReport(
            usernames=names,
            accounts=rows,
            sites_checked=max(0, int(sites_checked or 0)),
            note=note,
        )

    def urls_total(self) -> int:
        return sum(len(items) for items in self.urls.values())

    def tech_by_host(self) -> Dict[str, List[str]]:
        return {
            host: collapse_versions(values)
            for host, values in self.products.items()
            if values
        }

    def sources(self) -> List[EnrichmentSource]:
        return build_sources(self.results)


def build_sources(results: Iterable[AdapterResult]) -> List[EnrichmentSource]:
    """`AdapterResult` 列表 → schema 的 `EnrichmentSource` 列表。

    排序刻意用"跑了且有产出 → 跑了没产出 → 跳过":报告里人想先看到"谁贡献了数据",
    最后看到"哪些根本没装"。名字做次级排序,保证同一份输入永远得到同一份输出
    (diff 友好)。
    """
    rows: List[EnrichmentSource] = []

    def sort_key(result: AdapterResult) -> Tuple[int, str]:
        if result.ok:
            return (0, result.source_name)
        if not result.skipped:
            return (1, result.source_name)
        return (2, result.source_name)

    for result in sorted(results, key=sort_key):
        rows.append(
            EnrichmentSource(
                name=result.source_name,
                capability=result.capability,
                route=result.route,
                ok=bool(result.ok),
                skipped=bool(result.skipped),
                degraded=bool(result.degraded),
                reason=result.degraded_reason,
                count=len(result.results),
                duration_ms=result.duration_ms,
                version=result.tool_version,
                notes=list(result.notes),
            )
        )
    return rows


# ---------------------------------------------------------------------------
# 纯合并函数
# ---------------------------------------------------------------------------


def merge_subdomains(
    base: List[str], extra: Iterable[str], *, cap: int = 5000
) -> Tuple[List[str], int, bool]:
    """把外部子域并进内置清单。返回 (升序清单, 新增数, 是否被上限截断)。

    截断策略是"排序后取前 N"而不是"随机截断":随机截断会让"这次比上次多了 3 个"
    这种 diff 变成噪声(每次截掉的都不一样)。
    """
    base_list = list(base or [])
    known = set(base_list)
    candidates = sorted({h for h in extra if h and h not in known})

    truncated = False
    if cap > 0 and len(candidates) > cap:
        candidates = candidates[:cap]
        truncated = True

    merged = sorted(known | set(candidates))
    return merged, len(candidates), truncated


def merge_assets(
    base: List[AssetRecord], extra: List[AssetRecord]
) -> Tuple[List[AssetRecord], int]:
    """按 IP 合并资产清单。返回 (按 IP 升序的清单, 新增 IP 数)。

    `org` / `os` / `country` / `isp` 保留第一个非空值:**先到先得,不猜**。
    两个源给出不同 org 时,随便挑一个都是错的;保留内置源的值,外部工具只用来补齐
    空字段,这是最保守的选择。
    """
    by_ip: Dict[str, AssetRecord] = {}
    for record in base or []:
        if record and record.ip:
            by_ip[record.ip] = record.model_copy(deep=True) if hasattr(record, "model_copy") else record

    added = 0
    for record in extra or []:
        if not record or not record.ip:
            continue
        target = by_ip.get(record.ip)
        if target is None:
            by_ip[record.ip] = record
            added += 1
            continue
        target.hostnames = sorted(set(target.hostnames) | set(record.hostnames))
        target.ports = sorted(set(target.ports) | set(record.ports))
        target.products = sorted(set(target.products) | set(record.products))
        for field in ("org", "os", "country", "isp"):
            if not getattr(target, field, None) and getattr(record, field, None):
                setattr(target, field, getattr(record, field))
        target.domains = sorted(set(target.domains) | set(record.domains))
        target.ssl_subjects = sorted(
            set(target.ssl_subjects) | set(record.ssl_subjects)
        )

    return sorted(by_ip.values(), key=lambda item: item.ip), added


def attach_technologies(live_assets: Any, tech_by_host: Dict[str, List[str]]) -> int:
    """把技术指纹补到 `live_assets[].tech` 上。返回被补上的资产数。

    为什么要按 host 而不是按 URL 匹配:同一个主机可能有 http 和 https 两条记录,
    指纹是主机属性,不是 URL 属性。
    """
    if not tech_by_host or not live_assets:
        return 0
    enriched = 0
    for asset in live_assets or []:
        host = clean_host(getattr(asset, "host", "") or getattr(asset, "url", ""))
        values = tech_by_host.get(host)
        if not values:
            continue
        existing = list(getattr(asset, "tech", []) or [])
        asset.tech = collapse_versions([*existing, *values])
        enriched += 1
    return enriched
