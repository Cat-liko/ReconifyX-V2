"""DNS 情报 —— 主域的结构化记录(A/AAAA/NS/MX/TXT/CAA/SOA)。

为什么值得单独一层
------------------
子域名列表只回答"有哪些名字";DNS 记录回答的是**结构性问题**:

  - NS 指向谁 → 域名托管在哪个服务商手里(Cloudflare / Route53 / 某虚拟主机),
    换供应商时最容易漏掉的迁移残留就在这里;
  - CAA 缺失 → 任何公共 CA 都能给这个域签证书,配合子域接管就是现成的攻击链;
  - MX + SPF/DMARC 存在性 → 邮件身份是否成立(邮件审计拿它做交叉验证);
  - SOA → 序列号与主 NS,判断区域变更频率的第一手线索。

设计要点(与 audit_service 同构):
  - 全程 ``dns.asyncresolver`` 异步解析,绝不阻塞事件循环;
  - 单类记录失败(NXDOMAIN / NoAnswer / 超时)一律当"该类型无记录",不抛异常;
  - 所有类型并发查询,主域情报的墙钟 ≈ 一次 DNS 往返,而不是 7 次;
  - 每条记录都截断,防畸形域返回上千条 TXT 把响应体撑大。

1.1.9 加的四类推断:SRV / DNSSEC / PTR / 服务商与 SaaS
------------------------------------------------------
它们回答的是同一个问题 —— "这家组织的 IT 栈长什么样":邮件往 Google 还是 Outlook 投、
域名托管在 Cloudflare 还是阿里云、有没有自建 SIP/LDAP、TXT 里有没有 Atlassian 或
Docusign 的域校验令牌。SRV 与 DNSSEC 是这次查询里顺带问的,PTR 是对 A 记录的反解,
服务商与 SaaS 是纯 CPU 从已有记录里读出来的,所以这一层几乎没有额外成本。

三条刻意保留的边界:
  - DNSSEC 的 ``unknown`` 与 ``unsigned`` **必须**分开:前者是没查到(超时 / SERVFAIL),
    后者是权威侧明确说"这个域没签名"。把一次解析器抽风写成 unsigned,等于替用户
    下一个假结论,而这个结论会直接进报告;
  - 服务商推断只认有把握的表,认不出就是 None —— 不给"可能是云"这种无处核对的结论;
  - 新字段全部有默认值:任何一项失败都只影响它自己那一格,已有字段的语义一个字都不改
    (1.1.8 的消费者还在读它们)。
"""

import asyncio
import ipaddress
from typing import List, Optional, Sequence, Tuple

import dns.asyncresolver
import dns.exception
import dns.resolver
import dns.reversename

from app.core.config import Settings
from app.schemas.scan import DnsIntel

# 单类记录查询失败时统一吞掉的异常集合(镜像 audit_service 的做法)
_DNS_ERRORS = (
    dns.resolver.NXDOMAIN,
    dns.resolver.NoAnswer,
    dns.resolver.NoNameservers,
    dns.exception.Timeout,
    dns.exception.DNSException,
)


def _build_resolver(s: Settings) -> "dns.asyncresolver.Resolver":
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = s.DNS_TIMEOUT_SECONDS
    resolver.lifetime = s.DNS_TIMEOUT_SECONDS
    return resolver


def _truncate(value: str, s: Settings) -> str:
    limit = s.DNS_MAX_RECORD_CHARS
    return value if len(value) <= limit else value[: limit - 1] + "…"


async def _query(resolver, name: str, rtype: str, s: Settings) -> List[str]:
    """查一类记录并格式化成字符串列表;任何异常都返回空列表。"""
    try:
        answer = await resolver.resolve(name, rtype)
    except _DNS_ERRORS:
        return []
    except Exception:  # noqa: BLE001 - 兜底:解析器自身异常也不能污染整次扫描
        return []

    out: List[str] = []
    for rdata in answer:
        try:
            out.append(_truncate(_format(rdata, rtype), s))
        except Exception:  # noqa: BLE001 - 单条 rdata 畸形不影响其它条
            continue
        if len(out) >= s.DNS_MAX_RECORDS:
            break
    return out


def _format(rdata, rtype: str) -> str:
    """把 dnspython 的 rdata 变成人能读、也能机器再解析的一行字符串。"""
    if rtype == "NS":
        return str(getattr(rdata, "target", rdata)).rstrip(".")
    if rtype == "PTR":
        # 反解的目标名和 NS 一样带尾点;留着它会让 "1.2.3.4 → host.example.net."
        # 与 NS 列的写法不一致,读的人会以为这是两个不同的名字。
        return str(getattr(rdata, "target", rdata)).rstrip(".")
    if rtype == "SRV":
        # SRV 的 target 同样带尾点;优先级 / 权重 / 端口按 RFC 2782 的原始顺序给出,
        # 因为 "10 60 5060 sip.example.com" 这种串运维能直接和 dig 的输出对上。
        target = str(getattr(rdata, "target", "")).rstrip(".")
        return (
            f"{getattr(rdata, 'priority', 0)} {getattr(rdata, 'weight', 0)} "
            f"{getattr(rdata, 'port', 0)} {target}"
        ).strip()
    if rtype == "MX":
        pref = getattr(rdata, "preference", 0)
        exch = str(getattr(rdata, "exchange", "")).rstrip(".")
        # RFC 7505 的 null MX 就是 `MX 0 .` —— exchange 是根域 ".",
        # rstrip 之后成了空串,渲染出来只剩一个 "0",看着像"没有 MX 记录",
        # 而实际含义正好相反:该域**明确声明**不接收邮件。保留那个点。
        if not exch:
            exch = "."
        return f"{pref} {exch}"
    if rtype == "TXT":
        parts = getattr(rdata, "strings", None)
        if parts:
            return b"".join(parts).decode("utf-8", errors="replace")
        return str(rdata).strip('"')
    if rtype == "CAA":
        flags = getattr(rdata, "flags", 0)
        tag = getattr(rdata, "tag", b"")
        if isinstance(tag, bytes):
            tag = tag.decode("ascii", errors="replace")
        value = getattr(rdata, "value", b"")
        if isinstance(value, bytes):
            value = value.decode("ascii", errors="replace")
        return f"{flags} {tag} {value}".strip()
    if rtype == "SOA":
        return (
            f"{str(getattr(rdata, 'mname', '')).rstrip('.')} "
            f"{str(getattr(rdata, 'rname', '')).rstrip('.')} "
            f"serial={getattr(rdata, 'serial', '')} "
            f"refresh={getattr(rdata, 'refresh', '')} "
            f"retry={getattr(rdata, 'retry', '')} "
            f"expire={getattr(rdata, 'expire', '')} "
            f"minimum={getattr(rdata, 'minimum', '')}"
        ).strip()
    return str(rdata)


def has_null_mx(mx: Sequence[str]) -> bool:
    """是否存在 RFC 7505 的 null MX(`0 .`)。

    有它意味着该域**声明自己不接收邮件**,这跟"没配 MX"是两个不同的结论:
    前者是刻意的防御姿态,后者通常是配置遗漏。
    """
    return any(entry.split(" ", 1)[-1] == "." for entry in mx)


# ==================== 1.1.9 深度项 ====================

# 问哪几个服务名的 SRV。挑这 6 个的理由:它们都是"自建"才会发布 SRV 的东西 ——
# SIP 语音(往往连着一台没人看管的 PBX)、LDAP 目录、IMAP 与邮件提交通道、XMPP。
# 云托管邮箱不会给这些名字建 SRV,所以有记录本身就是一个结论:这家组织自己跑着服务。
_SRV_SERVICES: Tuple[str, ...] = (
    "_sip._tcp",
    "_sip._udp",
    "_ldap._tcp",
    "_imaps._tcp",
    "_submission._tcp",
    "_xmpp-server._tcp",
)

# 主域 A 记录里最多反解几个 IPv4。主域的 A 常常有十几个(CDN / 负载均衡),
# 而它们的反解结果往往指向同一组名字 —— 每个都是一次额外往返,答同一个问题。
_PTR_MAX_IPS = 4

# MX 主机名关键字 → 邮件服务商。顺序即优先级:同一个域可能同时挂着主备两个服务商
# (迁移期尤其常见),而"这家组织在用的那套"才是读者要的结论,所以按规则顺序取第一个。
_MAIL_RULES: Tuple[Tuple[Tuple[str, ...], str], ...] = (
    (("google.com", "googlemail"), "Google Workspace"),
    (("protection.outlook.com", "outlook.com"), "Microsoft 365"),
    (("zoho",), "Zoho"),
    (("qq.com", "exmail"), "腾讯企业邮"),
    (("163.com", "qiye"), "网易企业邮"),
    (("messagingengine.com",), "Fastmail"),
    (("protonmail",), "Proton"),
    (("yandex",), "Yandex"),
)

# NS 主机名关键字 → DNS 托管商。它回答的是"这个域的控制权在谁手里":
# 换托管商时漏掉的迁移残留、以及"NS 指向陌生人"这种最该被看见的接管前兆,都从这里读出来。
_NS_RULES: Tuple[Tuple[Tuple[str, ...], str], ...] = (
    (("cloudflare",), "Cloudflare"),
    (("awsdns",), "AWS Route 53"),
    (("azure-dns",), "Azure DNS"),
    (("hichina", "alidns", "aliyun"), "阿里云"),
    (("dnspod", "qcloud"), "腾讯云 DNSPod"),
    (("googledomains", "google"), "Google Cloud DNS"),
    (("nsone",), "NS1"),
    (("ultradns",), "UltraDNS"),
    (("domaincontrol.com",), "GoDaddy"),
    (("name-services.com",), "DreamHost"),
)

# TXT 域校验令牌 → 第三方服务。这些令牌是"这家组织确实在用这个 SaaS"的直接证据:
# 要拿到它必须能改这个域的 DNS,所以它比端口猜测硬,而且零网络成本。
#
# 匹配用**前缀**而不是子串:`ms=` 是 Microsoft 的令牌格式,但子串匹配会把一条
# "v=spf1 ... claims=..." 之类的记录也读成 Microsoft。令牌是我们主动写进报告的
# "在用某 SaaS"的结论,一次误判就是一条假资产 —— 所以宁可漏,不许猜。
_SAAS_TOKENS: Tuple[Tuple[str, str], ...] = (
    ("atlassian-domain-verification", "Atlassian"),
    ("docusign=", "Docusign"),
    ("zoom-site-verification", "Zoom"),
    ("adobe-idp-site-verification", "Adobe"),
    ("facebook-domain-verification", "Meta"),
    ("google-site-verification", "Google"),
    ("ms=", "Microsoft"),
    ("shopify-verification", "Shopify"),
    ("salesforce", "Salesforce"),
    ("pardot", "Salesforce"),
    ("slack-domain-verification", "Slack"),
    ("apple-domain-verification", "Apple"),
    ("stripe-verification", "Stripe"),
    ("dropbox-domain-verification", "Dropbox"),
    ("cisco-ci-domain-verification", "Cisco"),
    ("webexdomainverification", "Webex"),
    ("miro-verification", "Miro"),
    ("notion-domain-verification", "Notion"),
    ("loom-verification", "Loom"),
)


def _mail_host(entry: str) -> str:
    """MX 记录 ``"10 mail.example.com"`` → ``"mail.example.com"``。

    null MX(``0 .``)在这里得到空串 —— 它表示"该域不接收邮件",不是任何服务商。
    """
    text = (entry or "").strip().lower()
    if not text:
        return ""
    return text.rsplit(" ", 1)[-1].rstrip(".")


def infer_mail_provider(mx_records: Sequence[str]) -> Optional[str]:
    """从 MX 主机名推断邮件服务商(Google Workspace / Microsoft 365 / …)。

    为什么值得写死一张表:MX 指向 ``aspmx.l.google.com`` 与指向 ``google.com``
    是同一个结论,而这个结论直接告诉读者"这里的账号体系、日志、双因素在谁手上"。
    认不出就返回 None —— 自建邮局(``mail.example.com``)本身就是一种正常答案,
    不该被硬塞进某个服务商。
    """
    hosts = [_mail_host(entry) for entry in mx_records or ()]
    for needles, provider in _MAIL_RULES:
        if any(needle in host for needle in needles for host in hosts if host):
            return provider
    return None


def infer_ns_provider(ns_records: Sequence[str]) -> Optional[str]:
    """从 NS 主机名推断 DNS 托管商(Cloudflare / 阿里云 / Route 53 / …)。

    它和"域名注册商"是两件事:注册商管合同,NS 管解析。ASM 关心的是后者 ——
    谁能让这些名字变指向,谁就能接管这个域。
    """
    hosts = [(entry or "").strip().lower().rstrip(".") for entry in ns_records or ()]
    for needles, provider in _NS_RULES:
        if any(needle in host for needle in needles for host in hosts if host):
            return provider
    return None


def infer_saas(txt_records: Sequence[str]) -> List[str]:
    """从 TXT 域校验令牌推断第三方服务,输出 ``["Atlassian (TXT)", …]``(去重升序)。

    为什么要把 "(TXT)" 写进值里:同一个服务也可能从别处被发现(横幅 / CPE),
    标注证据来源,读者才知道这一条是"有人把这个域的控制权证明给了它"。
    """
    found = set()
    for record in txt_records or ():
        text = (record or "").strip().lower()
        if not text:
            continue
        for token, name in _SAAS_TOKENS:
            if text.startswith(token):
                found.add(f"{name} (TXT)")
    return sorted(found)


async def _srv_records(resolver, domain: str, s: Settings) -> List[str]:
    """对固定的几个服务名各查一次 SRV,拼成 ``"服务名 → 优先级 权重 端口 目标"``。"""
    looked = await asyncio.gather(
        *(_query(resolver, f"{service}.{domain}", "SRV", s) for service in _SRV_SERVICES)
    )
    out: List[str] = []
    for service, lines in zip(_SRV_SERVICES, looked):
        for line in lines:
            out.append(f"{service} → {line}")
    return out


async def _dnssec_status(resolver, domain: str, s: Settings) -> Optional[str]:
    """按父区 DS 记录给出 ``signed`` / ``unsigned`` / ``unknown``。

    为什么不能复用 ``_query``:它把"没有记录"和"查询失败"都吞成空列表,而这里
    两者必须分开 —— NXDOMAIN / NoAnswer 是权威侧明确答复"没有这条",可以写成
    unsigned;超时与 NoNameservers 只是我们没问出来,只能写 unknown。
    把它们混为一谈,读者会以为这个域没做 DNSSEC,而真实原因可能只是解析器抽了一下。
    """
    try:
        answer = await resolver.resolve(domain, "DS")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return "unsigned"
    except _DNS_ERRORS:  # 超时 / NoNameservers / 其它 DNS 异常:只是没查出来
        return "unknown"
    except Exception:  # noqa: BLE001 - 解析器自身异常同样只能算 unknown
        return "unknown"
    for _rdata in answer:
        return "signed"
    return "unsigned"


async def _ptr_records(resolver, a_records: Sequence[str], s: Settings) -> List[str]:
    """对主域 A 记录里最多 4 个 IPv4 做反解,拼成 ``"1.2.3.4 → host"``。

    反解常能直接读出主机角色(``mail.`` / ``vpn.`` / ``db.``),而它只值一次往返。
    ``DEEP_PTR_ENABLED=False`` 时整段跳过:这是用户的明确选择,不该记成失败。
    """
    if not s.DEEP_PTR_ENABLED:
        return []
    targets: List[str] = []
    for value in a_records or ():
        try:
            if ipaddress.ip_address(value).version != 4:
                continue
        except ValueError:
            continue  # A 记录里出现非 IP 串(畸形 rdata)时跳过,不要让整段失败
        targets.append(value)
        if len(targets) >= _PTR_MAX_IPS:
            break
    if not targets:
        return []

    looked = await asyncio.gather(
        *(
            _query(resolver, str(dns.reversename.from_address(ip)), "PTR", s)
            for ip in targets
        )
    )
    out: List[str] = []
    for ip, hosts in zip(targets, looked):
        for host in hosts:
            if host:
                out.append(f"{ip} → {host}")
    return out


async def collect(domain: str, s: Settings) -> Optional[DnsIntel]:
    """并发拉取主域的全部记录,组装成 DnsIntel。

    任何单类记录失败都不算整体失败;只有"连解析器都起不来"才返回 error。
    返回 None 表示该功能被配置关闭。
    """
    if not s.DNS_INTEL_ENABLED:
        return None

    try:
        resolver = _build_resolver(s)
    except Exception as exc:  # noqa: BLE001 - 一个坏的 resolv.conf 不该让扫描 500
        return DnsIntel(domain=domain, error=f"resolver init failed: {type(exc).__name__}")

    # 10 类查询一次并发:总墙钟 ≈ 一次 DNS 往返(而不是 10 次)。
    a, aaaa, ns, mx, txt, caa, soa, dmarc_txt, srv, dnssec = await asyncio.gather(
        _query(resolver, domain, "A", s),
        _query(resolver, domain, "AAAA", s),
        _query(resolver, domain, "NS", s),
        _query(resolver, domain, "MX", s),
        _query(resolver, domain, "TXT", s),
        _query(resolver, domain, "CAA", s),
        _query(resolver, domain, "SOA", s),
        _query(resolver, f"_dmarc.{domain}", "TXT", s),
        _srv_records(resolver, domain, s),
        _dnssec_status(resolver, domain, s),
    )
    # PTR 的输入就是 A 的结果,所以它只能排在上面那批之后 —— 这也意味着有 A 记录的域
    # 会多一次往返。这笔开销只在有 A 时付,而且换来的是"这台机器有没有像样的名字"。
    ptr = await _ptr_records(resolver, a, s)

    has_spf = any(r.lower().startswith("v=spf1") for r in txt)
    has_dmarc = any(r.lower().startswith("v=dmarc1") for r in dmarc_txt)

    # SOA 只会有一条;取第一条即可
    return DnsIntel(
        domain=domain,
        a=a,
        aaaa=aaaa,
        ns=ns,
        mx=mx,
        txt=txt,
        caa=caa,
        soa=soa[0] if soa else None,
        has_spf=has_spf,
        has_dmarc=has_dmarc,
        null_mx=has_null_mx(mx),
        resolved=bool(a or aaaa),
        srv=srv,
        ptr=ptr,
        dnssec=dnssec,
        mail_provider=infer_mail_provider(mx),
        ns_provider=infer_ns_provider(ns),
        saas=infer_saas(txt),
    )
