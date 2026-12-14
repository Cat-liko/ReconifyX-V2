"""风险总账 —— 把散落在各章节的发现汇成一个可排序的分值。

为什么需要它
------------
一次 Ultra 扫描可能产出:邮件审计的 3 条 finding、200 个子域的降噪结论、17 条接管
finding、几十个站点的安全头缺失、若干张过期证书。人会淹没在里面,而"先看哪个"
恰恰是 ASM 最要紧的事。

这个模块只做两件纯 CPU 的事:
  1) 用一套**显式、可解释**的加权模型算 0-100 分(越高越危险);
  2) 把同一 code 的多处命中聚合成一条(带 ``count``),避免"300 条 HSTS_MISSING"
     把真正的 Critical 挤出视野。

刻意不做的事
------------
- 不引入 CVSS。CVSS 需要一个具体漏洞和它的可利用条件,而这里全是"配置面"信号,
  硬套一套漏洞评分公式只会让人误以为分值是精确的。
- 不猜"如果攻击者可以..."。每一分的来源都在 ``items`` 里能找到对应 code。
"""

from typing import Any, Dict, List, Tuple

from app.schemas.scan import (
    SEVERITY_ORDER,
    RiskItem,
    RiskSummary,
    SeverityCounts,
)

SEV_CRITICAL = "Critical"
SEV_WARNING = "Warning"
SEV_INFO = "Info"

#: 聚合项最多返回多少条(按严重度 + 命中数排序后的头部)
_MAX_ITEMS = 20

#: 不该出现在公网的服务端口(1.1.9)。命中即 Critical,理由是这些端口的共同特征:
#: **它们默认就没有认证,或者认证是后来才加上的**。Redis 无密码、Docker API 无认证、
#: Elasticsearch 无认证、Kafka/Zookeeper 无认证 —— 它们是 2020 年代最大规模的数据泄露来源。
#: 刻意不收 8080/8443 这类 Web 端口:那里暴露的是"一个网站",是否危险取决于它是什么,
#: 不是端口号能回答的。
_DANGEROUS_PORTS = {
    1433: "MSSQL",
    2375: "Docker API (plaintext)",
    2376: "Docker API",
    3306: "MySQL",
    3389: "RDP",
    445: "SMB",
    5432: "PostgreSQL",
    5900: "VNC",
    5984: "CouchDB",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}

#: 域名到期预警阈值(天)。域名过期比任何服务器漏洞都更致命,而它每天都静默倒计时。
_DOMAIN_EXPIRY_WARN_DAYS = 30


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 65:
        return "D"
    return "F"


class _Acc:
    """聚合器:按 (code, severity) 累计 count,并保留一个示例主体。"""

    __slots__ = ("items", "counts")

    def __init__(self) -> None:
        self.items: Dict[Tuple[str, str], RiskItem] = {}
        self.counts = SeverityCounts()

    def add(self, code: str, severity: str, subject: str, message: str) -> None:
        if severity == SEV_CRITICAL:
            self.counts.critical += 1
        elif severity == SEV_WARNING:
            self.counts.warning += 1
        else:
            self.counts.info += 1
            severity = SEV_INFO

        key = (code, severity)
        existing = self.items.get(key)
        if existing is None:
            self.items[key] = RiskItem(
                code=code,
                severity=severity,
                subject=subject,
                message=message,
                count=1,
            )
        else:
            existing.count += 1
            # 保留第一个主体作为示例;跨主体聚合时 subject 只用于定位
            if not existing.subject:
                existing.subject = subject

    def sorted_items(self) -> List[RiskItem]:
        return sorted(
            self.items.values(),
            key=lambda i: (SEVERITY_ORDER.get(i.severity, 9), -i.count, i.code),
        )[:_MAX_ITEMS]


def assess(data: Any) -> RiskSummary:
    """对一次扫描结果做风险汇总。``data`` 是 ScanData / ProScanData / UltraScanData。"""
    acc = _Acc()

    # ---------- 1) 邮件伪造:主域 ----------
    email = getattr(data, "email_audit", None)
    primary = getattr(email, "primary", None) if email is not None else None
    if primary is not None:
        for finding in getattr(primary, "findings", []) or []:
            if finding.severity == SEV_INFO:
                continue  # 主域的 Info 多是"你做对了"的确认(如 SPF_HARDFAIL),不进风险账
            acc.add(finding.code, finding.severity, primary.domain, finding.message)

    # ---------- 2) 邮件伪造:子域(只收 Critical/Warning)----------
    sub_critical = 0
    sub_warning = 0
    if email is not None:
        for sub in getattr(email, "subdomains", []) or []:
            level = getattr(sub, "risk_level", "")
            if level == "Critical":
                sub_critical += 1
            elif level == "Warning":
                sub_warning += 1
            else:
                continue
            findings = getattr(sub, "findings", []) or []
            code = findings[0].code if findings else "SUBDOMAIN_EMAIL_RISK"
            message = (
                findings[0].message
                if findings
                else "Subdomain mail identity is not protected against spoofing."
            )
            acc.add(code, level, sub.domain, message)

    # ---------- 3) 子域接管 ----------
    takeover = getattr(data, "takeover", None)
    takeover_high = 0
    takeover_low = 0
    if takeover is not None:
        for f in getattr(takeover, "findings", []) or []:
            if getattr(f, "is_vulnerable", False):
                takeover_high += 1
                acc.add(
                    "TAKEOVER_VULNERABLE",
                    SEV_CRITICAL,
                    f.domain,
                    f.evidence,
                )
            elif getattr(f, "confidence", "") == "Low":
                takeover_low += 1
                acc.add(
                    "TAKEOVER_REVIEW",
                    SEV_WARNING,
                    f.domain,
                    f.evidence,
                )

    # ---------- 4) 存活资产的 TLS / 响应头 ----------
    tls_expired = tls_unverified = tls_expiring = 0
    header_warnings = 0
    for asset in getattr(data, "live_assets", []) or []:
        tls = getattr(asset, "tls", None)
        if tls is not None:
            if getattr(tls, "expired", False):
                tls_expired += 1
                acc.add(
                    "TLS_EXPIRED",
                    SEV_CRITICAL,
                    asset.url,
                    f"Certificate is expired ({tls.not_after or 'unknown'}). Browsers "
                    "hard-fail on this endpoint.",
                )
            elif getattr(tls, "verification_error", None):
                tls_unverified += 1
                acc.add(
                    "TLS_UNVERIFIED",
                    SEV_WARNING,
                    asset.url,
                    f"Certificate cannot be validated: {tls.verification_error}.",
                )
            elif getattr(tls, "expiring_soon", False):
                tls_expiring += 1
                acc.add(
                    "TLS_EXPIRING",
                    SEV_WARNING,
                    asset.url,
                    f"Certificate expires in {tls.days_left} day(s) "
                    f"({tls.not_after or 'unknown'}).",
                )
            if getattr(tls, "self_signed", False):
                acc.add(
                    "TLS_SELF_SIGNED",
                    SEV_INFO,
                    asset.url,
                    "Certificate is self-signed.",
                )

        security = getattr(asset, "security", None)
        if security is not None:
            for finding in getattr(security, "findings", []) or []:
                if finding.severity == SEV_INFO:
                    continue
                header_warnings += 1
                acc.add(finding.code, finding.severity, asset.url, finding.message)

    # ---------- 5) 深度情报:暴露端口 / CVE 候选 / 域名到期(1.1.9)----------
    #
    # 三者的证据强度完全不同,所以分级也不同,这一点必须写清楚:
    #   - 暴露端口是**观测**:有人在那个端口上回了话(我们或 Shodan)。Critical。
    #   - CVE 候选是**别人的结论**:Shodan 按版本号匹配了 CVE 库,没有验证可利用性。
    #     所以只给 Info 且**不进分值** —— 把它算进风险分,等于让一个未经验证的
    #     第三方匹配结果拉高整份报告的等级。
    #   - 域名到期是**我们自己的计算**:RDAP 给了日期,我们数了天数。
    inventory = getattr(data, "inventory", None)
    dangerous_hits = 0
    cve_hosts = 0
    cve_total = 0
    if inventory is not None:
        for row in getattr(inventory, "rows", []) or []:
            # 通配行不是一台机器(2.0):它的 IP 是通配区共享的,凭"这个 IP 开着 3306"
            # 给每个合成名字各记一条 finding,会把风险清单淹掉几千条。
            # inventory 已经不给通配行继承 IP 级端口;这里再兜一道,防别的调用方。
            if str(getattr(row, "status", "") or "") == "wildcard":
                continue
            for port in getattr(row, "ports", []) or []:
                try:
                    number = int(port)
                except (TypeError, ValueError):
                    continue
                label = _DANGEROUS_PORTS.get(number)
                if not label:
                    continue
                dangerous_hits += 1
                acc.add(
                    "DANGEROUS_PORT_EXPOSED",
                    SEV_CRITICAL,
                    row.host,
                    f"{label} service exposed on port {number}; "
                    "this class of service usually ships without authentication.",
                )
        for ip, intel in (getattr(inventory, "ip_intel", {}) or {}).items():
            vulns = getattr(intel, "vulns", []) or []
            if not vulns:
                continue
            cve_hosts += 1
            cve_total += len(vulns)
            acc.add(
                "CVE_CANDIDATE",
                SEV_INFO,
                ip,
                f"Shodan lists {len(vulns)} candidate CVE(s) for this IP "
                "(version-match only, not verified).",
            )

    whois = getattr(data, "whois", None)
    domain_expired = False
    domain_expiring = 0
    if whois is not None:
        days = getattr(whois, "expires_in_days", None)
        domain = getattr(whois, "domain", "") or "domain"
        if days is not None:
            if days < 0:
                domain_expired = True
                acc.add(
                    "DOMAIN_EXPIRED",
                    SEV_CRITICAL,
                    domain,
                    f"Domain registration expired {-int(days)} day(s) ago; "
                    "anyone can register it and take over every host under it.",
                )
            elif days <= _DOMAIN_EXPIRY_WARN_DAYS:
                domain_expiring = 1
                acc.add(
                    "DOMAIN_EXPIRING",
                    SEV_WARNING,
                    domain,
                    f"Domain registration expires in {int(days)} day(s).",
                )

    # ---------- 评分 ----------
    score = 0
    if primary is not None:
        if getattr(primary, "risk_level", "") == "Critical":
            score += 30
        elif getattr(primary, "risk_level", "") == "Warning":
            score += 10
    score += min(20, 5 * sub_critical)
    score += min(6, sub_warning)
    score += min(30, 30 * takeover_high)
    score += min(9, 3 * takeover_low)
    score += min(16, 8 * tls_expired)
    score += min(9, 3 * tls_unverified)
    score += min(6, 2 * tls_expiring)
    score += min(15, header_warnings)
    # 暴露的危险端口:3 分一个、封顶 15 分。不给更高的权重,是因为这条信号的
    # 证据强度依赖"端口真的在监听",而我们见过太多次测绘引擎的过期记录。
    score += min(15, 3 * dangerous_hits)
    if domain_expired:
        score += 30
    elif domain_expiring:
        score += 8
    # CVE 候选**不进分值**(理由见上面那段注释),只出现在 items 里供人核对。
    score = max(0, min(100, score))

    return RiskSummary(
        risk_score=score,
        grade=_grade(score),
        counts=acc.counts,
        items=acc.sorted_items(),
    )


def attach_flags(data: Any) -> None:
    """把风险代码写回资产清单的每一行(1.1.9)。

    为什么要单独一步:`RiskSummary.items` 是**跨主机聚合**的(同一 code 只留一条,
    带命中数),它回答"这次扫描整体有什么问题";而看清单的人问的是另一个问题 ——
    "**这一台**主机有什么问题"。两个问题都需要答案,共用一份数据但视图不同。

    只写确定的东西:端口 / 证书 / 响应头等级。不写"可能有 CVE"、不写"看起来像摄像头"
    —— 标记列一旦开始装猜测,就没人再看它了。
    """
    inventory = getattr(data, "inventory", None)
    if inventory is None:
        return
    for row in getattr(inventory, "rows", []) or []:
        flags: List[str] = []
        # 通配行不打风险标记(2.0):它不代表一台独立主机,给它标 TLS / 端口风险
        # 只会让人以为"这几千个名字都有问题"。
        if str(getattr(row, "status", "") or "") == "wildcard":
            row.risk_flags = flags
            continue
        for port in getattr(row, "ports", []) or []:
            try:
                number = int(port)
            except (TypeError, ValueError):
                continue
            if number in _DANGEROUS_PORTS:
                flags.append(f"PORT_{number}")
        tls = getattr(row, "tls", None)
        if tls is not None:
            if getattr(tls, "expired", False):
                flags.append("TLS_EXPIRED")
            elif getattr(tls, "verification_error", None):
                flags.append("TLS_UNVERIFIED")
            elif getattr(tls, "expiring_soon", False):
                flags.append("TLS_EXPIRING")
            if getattr(tls, "self_signed", False):
                flags.append("TLS_SELF_SIGNED")
        grade = getattr(getattr(row, "http", None), "grade", None)
        if grade in ("D", "F"):
            flags.append(f"HEADERS_{grade}")
        row.risk_flags = flags
