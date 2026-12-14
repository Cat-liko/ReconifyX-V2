"""对外响应模型 —— 全部 pydantic v2,既做序列化也做校验。

分层约定(不要打乱,``ScanJobStatus.result`` 的 Union 依赖它):
    ScanData       发现层:子域名 + 资产 + DNS 情报
    ProScanData    在 ScanData 之上叠加:探活 + 邮件审计 + TLS/响应头情报
    UltraScanData  在 ProScanData 之上叠加:接管检测

所有模型都开 ``extra="forbid"``:Union 校验时,类型不匹配必须**报错**而不是静默丢掉
多出来的字段 —— 一个 Pro 结果被误判成 ScanData 时,丢掉的正是 live_assets / email_audit
这类核心字段,那是最难查的一类数据丢失。
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core import depth as depth_profile
from app.core.domain import normalize_domain

# 所有"结果类"模型的公共配置:禁止额外字段
_STRICT = ConfigDict(extra="forbid")


# ==================== 计划常量 ====================

PLAN_BASIC_NAME = "Basic"
PLAN_PRO_NAME = "Pro"
PLAN_ULTRA_NAME = "Ultra"

#: 三个计划由弱到强的顺序,用于「至少覆盖到某计划」的判断
PLAN_ORDER = (PLAN_BASIC_NAME, PLAN_PRO_NAME, PLAN_ULTRA_NAME)

#: 风险等级与 finding 严重度的固定排序(报告/评分都用它排序)
SEVERITY_ORDER = {"Critical": 0, "Warning": 1, "Info": 2}


# ==================== 扫描深度(1.1.10) ====================


def normalize_scan_depth(value: Any) -> str:
    """把 ``depth`` 入参归一成档位名;非法值让 pydantic 报 422。

    校验放在这里而不是在路由里:CLI、WebUI、直接调 API 的三条路都经过 schema,
    一处校验就够。非法值必须报错而不是静默降级 —— 详见 core/depth.py 的说明。
    """
    try:
        return depth_profile.normalize(value)
    except ValueError as exc:
        raise ValueError(str(exc)) from exc


# ==================== 探测方式(1.1.7) ====================


class ScanModes(BaseModel):
    """这一次扫描允许用哪些探测方式。

    为什么它必须和"计划"分开
    ------------------------
    计划(plan)回答的是**多深**,这里回答的是**允不允许出网**,两个维度互相独立:

      - 被动(passive):只向第三方数据源与 DNS 要数据,crt.sh / CertSpotter / FOFA /
        被动档外部工具都算。**不向目标主机发 HTTP/TCP**;
      - 主动(active):直接向目标主机发 HTTP/TCP —— 探活、TLS 握手、接管正文抓取、
        主动档外部工具(httpx / naabu / nuclei…)。

    1.1.6 及之前这两件事被绑死在计划里(Basic 只有被动、Pro/Ultra 一定带主动),
    于是"我只想要被动那一份,别碰目标"和"我只想探一下这一个域名,别去第三方翻家底"
    这两种真实需求都表达不出来 —— 后者尤其重要:被动阶段会把域名送到十几个第三方
    API,而"我完全不想让第三方知道我在查这个域名"是一种合理的诉求。

    默认两个都为 true,与 1.1.6 的行为完全一致(老客户端不传 modes 时不受影响)。
    """

    model_config = ConfigDict(extra="forbid")

    passive: bool = Field(True, description="被动探测:第三方数据源 + DNS,不向目标发包")
    active: bool = Field(True, description="主动探测:HTTP/TCP 直连目标,需要目标归属授权")

    @model_validator(mode="after")
    def _at_least_one_mode(self) -> "ScanModes":
        """两个都不选 = 无事可做。

        必须报错而不是"那就当两个都选":后者是**替用户扩大了出网范围**,
        而这一步恰恰是他明确要收窄的地方。
        """
        if not (self.passive or self.active):
            raise ValueError("至少选择一种探测方式(被动 / 主动),不能两个都不选")
        return self

    def tag(self) -> str:
        """缓存键 / 历史快照 / 任务去重用的模式后缀。两个都选时为空串。

        空串是刻意的:1.1.6 之前的缓存键与历史记录里没有这一维,
        让"两个都选"(默认)继续沿用旧键,升级后既不会丢缓存,也不会把
        历史基线判成"换了计划"。
        """
        if self.passive and self.active:
            return ""
        return "passive" if self.passive else "active"

    def describe(self) -> str:
        """人读一句话,给报告与前端用。"""
        if self.passive and self.active:
            return "被动 + 主动"
        return "仅被动" if self.passive else "仅主动"


#: "跟随计划" = 不传 modes。CLI 的 `--mode` 与 /debug/scan 的 `mode` 都想表达它,
#: 所以给一个共用的小解析器,而不是两处各写一遍 if/elif(迟早会漂)。
MODE_PLAN = "plan"
MODE_CHOICES = (MODE_PLAN, "passive", "active", "both")


def modes_from_choice(value: Any) -> Optional[ScanModes]:
    """`plan` / `passive` / `active` / `both` → ScanModes;``plan`` → None。

    为什么 None 不等于 "both":None 的意思是"别改我的默认行为"(Basic 只被动,
    Pro/Ultra 两个都跑)。写成 both 会让 `reconifyx scan x` 这个最常用的命令
    开始往目标发 HTTP —— 升级不该改变默认出网行为。
    """
    raw = str(value or MODE_PLAN).strip().lower()
    if raw in ("", MODE_PLAN, "auto", "default"):
        return None
    if raw in ("passive", "p"):
        return ScanModes(passive=True, active=False)
    if raw in ("active", "a"):
        return ScanModes(passive=False, active=True)
    if raw in ("both", "all", "b"):
        return ScanModes(passive=True, active=True)
    raise ValueError(
        f"unknown scan mode {value!r}; use one of {', '.join(MODE_CHOICES)}"
    )


# ==================== 基础资产模型 ====================


class AssetRecord(BaseModel):
    """单个测绘资产:一个真实暴露在公网、被网络测绘引擎(Shodan/FOFA 等)扫描过的主机。"""

    ip: str = Field(..., description="资产 IP 地址")
    hostnames: List[str] = Field(default_factory=list, description="该 IP 关联的主机名(FQDN)")
    ports: List[int] = Field(default_factory=list, description="开放端口")
    domains: List[str] = Field(default_factory=list, description="测绘引擎归类的域名")
    org: Optional[str] = Field(None, description="所属组织 / ISP")
    os: Optional[str] = Field(None, description="操作系统指纹")
    country: Optional[str] = Field(None, description="国家")
    isp: Optional[str] = Field(None, description="ISP")
    products: List[str] = Field(default_factory=list, description="识别到的组件 / 产品指纹")
    ssl_subjects: List[str] = Field(default_factory=list, description="TLS 证书 CN / SAN 中出现的域名")


class SourceHealth(BaseModel):
    """单个数据源本次调用的健康状态,用于向调用方透明化数据完整性。"""

    name: str = Field(..., description="数据源名称")
    ok: bool = Field(..., description="是否成功返回数据")
    count: int = Field(0, description="该源贡献的原始主机名条数")
    detail: str = Field("", description="失败原因 / 备注(如 timeout、rate-limited)")
    skipped: bool = Field(
        False,
        description=(
            "True=这一轮根本没发请求(未配 key,或正处于 429 冷却期)。"
            "它与 ok=False 是两件事:前者是没轮到它,后者是它跑了但坏了。"
            "所有人类可读的输出(报告 / CLI / UI)必须把两者画得不一样 ——"
            "把正常休息的源显示成失败,是冗余源上线后最容易发生的误判:"
            "运维会去关掉一个其实好好的源。"
        ),
    )
    cooldown_seconds: float = Field(
        0.0, description="距冷却结束还有多少秒;0 表示不在冷却中"
    )


class ScanInfo(BaseModel):
    domain: str
    plan: str
    timestamp: str
    cached: bool = False
    source: str = "passive-dns+ct"
    # 数据完整性信号:骨干源全挂即为 True,提示结果可能不完整
    degraded: bool = False
    # 新鲜度信号:True 表示返回的是已过 fresh 窗口的旧快照(后台正在刷新或上游现拉失败兜底)
    stale: bool = False
    sources: List[SourceHealth] = Field(
        default_factory=list, description="各数据源本次调用的健康明细"
    )
    version: str = Field("", description="生成该结果的 ReconifyX 版本")
    depth: str = Field(
        "normal",
        description=(
            "本次扫描的深度档(1.1.10)。**普通档也照实写 normal**,不省略 —— "
            "一份报告必须自证它是按什么力度跑出来的"
        ),
    )
    depth_note: str = Field(
        "",
        description=(
            "深度档把哪些预算放大到了多少(由 core/depth.py 现算,与真实生效值"
            "同源)。普通档为空串:默认行为不需要每份报告都解释一遍"
        ),
    )
    elapsed_ms: Optional[int] = Field(
        None, description="本次请求的实际耗时(毫秒);缓存命中会非常小"
    )


# ==================== DNS 情报 ====================


class DnsIntel(BaseModel):
    """主域的结构化 DNS 情报(A/AAAA/NS/MX/TXT/CAA/SOA)。

    为什么它和子域名列表一起给:子域名回答"有哪些名字",DNS 记录回答"这些名字归谁管、
    邮件往哪投、谁能签发证书"。CAA 缺失 + NS 指向陌生服务商,往往比多一条子域更值得
    跟进。

    1.1.9 起多了四类"不需要再发一个包"的推断(SRV / DNSSEC / PTR / 服务商与 SaaS):
    它们全都是**同一次 DNS 查询里顺带问的**,或者纯 CPU 从已有记录里读出来的。
    之所以值得加:NS 和 MX 指向谁,直接回答"这家组织的 IT 栈长什么样" ——
    用 Google Workspace 还是 Exchange Online、把域名托管在 Cloudflare 还是阿里云、
    TXT 里有没有 Atlassian / Docusign / Zoom 的域校验令牌。这些是 ASM 里
    "先建立资产画像"那一半,而它们的成本是零。
    """

    domain: str
    a: List[str] = Field(default_factory=list, description="A 记录(IPv4)")
    aaaa: List[str] = Field(default_factory=list, description="AAAA 记录(IPv6)")
    ns: List[str] = Field(default_factory=list, description="权威 NS")
    mx: List[str] = Field(default_factory=list, description='MX 记录,格式 "优先级 主机"')
    txt: List[str] = Field(default_factory=list, description="TXT 记录(截断后)")
    caa: List[str] = Field(default_factory=list, description='CAA 记录,格式 "flags tag value"')
    soa: Optional[str] = Field(None, description="SOA 记录摘要")
    has_spf: bool = Field(False, description="TXT 中是否存在 SPF 记录")
    has_dmarc: bool = Field(False, description="_dmarc 是否存在 DMARC 记录")
    null_mx: bool = Field(
        False, description="是否存在 RFC 7505 null MX(`0 .`):该域声明不接收邮件"
    )
    resolved: bool = Field(False, description="A/AAAA 是否有任一解析结果")
    error: Optional[str] = Field(None, description="整体查询失败原因(单类记录失败不算)")
    # ---- 1.1.9 深度项 ----
    srv: List[str] = Field(
        default_factory=list,
        description=(
            'SRV 记录(问的是几个固定服务名:_sip._tcp / _sip._udp / _ldap._tcp / '
            '_imaps._tcp / _submission._tcp / _xmpp-server._tcp),'
            '格式 "服务名 → 优先级 权重 端口 目标"。有记录即有服务:'
            "SIP 记录说明这家组织自己跑语音,往往连着一个没人看管的 PBX 管理端"
        ),
    )
    ptr: List[str] = Field(
        default_factory=list, description="主域 A 记录的反向解析(PTR),形如 \"1.2.3.4 → host.example.net\""
    )
    dnssec: Optional[str] = Field(
        None,
        description=(
            "signed / unsigned / unknown。signed = 父区有 DS 记录(该域已启用 DNSSEC)。"
            "unknown 不是\"没启用\",而是\"没查到/被挡住\" —— 两者必须分开,"
            "否则一次解析器抽风就会被读成\"这个域没做 DNSSEC\""
        ),
    )
    mail_provider: Optional[str] = Field(
        None, description="从 MX 推断的邮件服务商(Google Workspace / Microsoft 365 / …)"
    )
    ns_provider: Optional[str] = Field(
        None, description="从 NS 推断的 DNS 托管商(Cloudflare / 阿里云 / Route53 …)"
    )
    saas: List[str] = Field(
        default_factory=list,
        description=(
            "从 TXT 域校验令牌推断出的第三方服务(Atlassian / Docusign / Zoom / "
            "Adobe / Shopify / Facebook …)。令牌是\"这家组织确实在用这个 SaaS\"的直接证据,"
            "比端口猜测硬,而且零网络成本"
        ),
    )


# ==================== TLS 证书情报 ====================


class TlsInfo(BaseModel):
    """一个 https 端点的证书与握手情报。

    判定口径:``verified`` 表示**系统信任库验证通过**(域名匹配 + 未过期 + 链路可信)。
    验证失败时我们并不放弃:``verification_error`` 会带出具体原因(过期 / 自签 /
    域名不匹配 / 中间证书缺失),这些恰恰是 ASM 最该暴露的问题。
    """

    host: str
    port: int = 443
    verified: bool = False
    subject: Optional[str] = Field(None, description="证书主体 CN")
    issuer: Optional[str] = Field(None, description="签发者(CA)名称")
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    days_left: Optional[int] = Field(None, description="距到期天数(负数=已过期)")
    expired: bool = False
    expiring_soon: bool = Field(False, description="剩余天数低于 TLS_EXPIRY_WARN_DAYS")
    self_signed: bool = Field(False, description="主体与签发者相同(自签启发式)")
    san_count: int = Field(0, description="SAN 中的 DNS 名数量")
    tls_version: Optional[str] = None
    cipher: Optional[str] = None
    error: Optional[str] = Field(None, description="握手失败原因(连不上/超时/非 TLS)")
    verification_error: Optional[str] = Field(None, description="证书验证失败的具体原因")


# ==================== HTTP 安全响应头 ====================


class HeaderFinding(BaseModel):
    code: str = Field(..., description="机器可读代码,如 HSTS_MISSING")
    severity: str = Field(..., description="Critical / Warning / Info")
    message: str = Field(..., description="Human-readable explanation in English")


class SecurityHeaders(BaseModel):
    """一个站点缺失/配置错误的安全响应头评估。纯 CPU,零额外网络成本。"""

    score: int = Field(100, description="0-100,越高越好")
    grade: str = Field("A", description="A / B / C / D / F")
    findings: List[HeaderFinding] = Field(default_factory=list)
    present: Dict[str, str] = Field(
        default_factory=dict, description="本次实际看到的安全相关响应头(截断值)"
    )


# ==================== 风险评分 ====================


class SeverityCounts(BaseModel):
    critical: int = 0
    warning: int = 0
    info: int = 0


class RiskItem(BaseModel):
    """聚合后的一条风险项:同一 code 的多个主体合并成一条,``count`` 记录命中数。"""

    code: str
    severity: str
    subject: str = Field("", description="命中的主体(域名 / URL / IP);跨主体聚合时给示例")
    message: str
    count: int = Field(1, description="该 code 命中的主体数量")


class RiskSummary(BaseModel):
    """整次扫描的风险总账。

    ``risk_score`` 是 0-100 的**加权累计分**,越高越危险(与安全响应头的 score 方向相反,
    后者越高越好)。它只用于横向排序与一眼定级,不能替代具体 finding —— 每条 finding
    都带 code 与英文说明,才是可执行的部分。
    """

    risk_score: int = Field(0, description="0-100,越高越危险")
    grade: str = Field("A", description="A / B / C / D / F")
    counts: SeverityCounts = Field(default_factory=SeverityCounts)
    items: List[RiskItem] = Field(
        default_factory=list, description="按严重度排序的聚合风险项(最多 20 条)"
    )


# ==================== 深度情报(1.1.9) ====================
#
# 这一层的共同问题:"扫描完了,但我到底发现了什么?"
#
# 1.1.8 及之前的输出是三张互不相干的表:subdomains(名字)、assets(IP+端口)、
# live_assets(HTTP 存活)。三张表之间只能靠人脑 join,而 join 的结果正是用户要的
# 那份东西 —— "这台机器是什么、它归谁、上面跑着什么"。
#
# 所以 1.1.9 加一个 HostAsset(一行 = 一台主机),把三张表并成一张,
# 再往上叠三类新证据:IP 画像(ASN / PTR / 云厂商)、域名注册(WHOIS/RDAP)、
# 服务横幅与设备型号(SSH/SNMP/CPE)。
#
# 三条刻意的边界,后面每个模型都据此设计:
#   1) **"没查到"和"没有"必须能分开**。所以状态字段用字符串枚举而不是 bool:
#      status="unchecked" 表示这一轮压根没查它,不等于"查了,不存在"。
#   2) **结论必须带证据**。设备型号是这个仓库里第一个"推断"而非"观测"出来的字段,
#      所以 DeviceInfo 强制带 evidence 列表 —— 没有证据的结论不写进报告。
#   3) **不确定的结论要能降级**。confidence 三档(high/medium/low)不是装饰:
#      low 只用于"有信号但不该当结论"的场合,前端按颜色区分。


class ServiceBanner(BaseModel):
    """一个端口上的服务横幅 / 版本证据。

    为什么值得单独存:横幅是判断"这台机器是什么"最便宜的证据 ——
    `SSH-2.0-ROS` 一句话就说明对面是 MikroTik,`220 Microsoft FTP Service` 说明是
    Windows 主机,`+OK Dovecot ready` 说明是自建邮局。它们都不需要登录、不需要漏洞,
    只需要连上去读第一行。
    """

    port: int = Field(..., description="端口号")
    protocol: str = Field("tcp", description="tcp / udp")
    service: Optional[str] = Field(None, description="服务名:ssh / ftp / smtp / mysql / redis …")
    product: Optional[str] = Field(None, description="产品名:OpenSSH / Microsoft FTP / RouterOS")
    version: Optional[str] = Field(None, description="版本号(横幅里能读出来才有)")
    banner: str = Field("", description="横幅原文(单行、截断、控制字符已转义)")
    source: str = Field("banner", description="证据来源:banner / snmp / internetdb / nmap / fofa")


class DeviceInfo(BaseModel):
    """一台主机的"型号"结论 —— 厂商 + 型号 + 设备类别 + 置信度 + 证据。

    这是整个工具里唯一一个**推断**出来的字段,所以规则比别处严:

      - ``evidence`` 至少一条,内容是"哪条信号说了什么"(如
        ``snmp sysDescr: Cisco IOS Software, C2960S Software ...``)。
        没有证据时整个对象为 None,而不是给一个"unknown"的空壳 ——
        前端看到 None 会写"未识别",看到空壳会以为识别过。
      - ``confidence`` 只取 high / medium / low:
          high   硬件级证据(SNMP sysDescr、硬件 CPE `cpe:/h:`、厂商专属 SSH 横幅)
          medium 厂商级证据(Server 头、证书 CN/O、页面标题里的品牌)
          low    只有弱信号(端口组合、通用 HTTP 指纹)—— **不足以当结论**
      - ``model`` 允许为 None:很多设备只能认出厂商(Cisco)认不出型号(C2960)。
        "Cisco,型号未知"是有价值的结论,"Cisco C2960"是猜的就要写 None。
    """

    vendor: Optional[str] = Field(None, description="厂商:Cisco / H3C / 华为 / Synology / …")
    model: Optional[str] = Field(None, description="型号:C2960S / RouterOS RB750Gr3 / DS920+")
    category: Optional[str] = Field(
        None,
        description=(
            "设备类别:router / switch / firewall / nas / camera / printer / "
            "ipmi / ups / pbx / iot / server / cdn / appliance"
        ),
    )
    os: Optional[str] = Field(None, description="操作系统:IOS 15.2 / RouterOS 7 / DSM 7.1")
    confidence: str = Field("low", description="high / medium / low")
    evidence: List[str] = Field(
        default_factory=list, description="证据行(如 'snmp sysDescr: …'),至少一条"
    )


class IpIntel(BaseModel):
    """一个 IP 的画像:归属(ASN/网段/国家)、反解、云厂商,以及 Shodan 的被动观测。

    数据来源分三类,刻意都记在 ``sources`` 里,因为它们的新鲜度完全不同:

      - **Team Cymru DNS**(ASN / 网段 / 国家):权威、实时、零成本,一个 TXT 查询;
      - **反解 PTR**:经常能直接读出主机角色(``mail.`` / ``vpn.`` / ``db.``);
      - **Shodan InternetDB**:别人已经扫过的结果(开放端口 / CPE / CVE 候选)。
        它**不是我们扫的**,也不是我们验证过的 —— 所以端口放在 ``internetdb_ports``
        而不是和"我们自己扫到的端口"混在一起,``vulns`` 的措辞一律是"候选"。
    """

    ip: str
    ptr: List[str] = Field(default_factory=list, description="反向解析得到的主机名(可多条)")
    asn: Optional[str] = Field(None, description="AS 号,形如 AS13335")
    asn_name: Optional[str] = Field(None, description="AS 名称,形如 CLOUDFLARENET, US")
    netblock: Optional[str] = Field(None, description="所属网段,形如 1.1.1.0/24")
    country: Optional[str] = Field(None, description="注册国家/地区代码")
    registry: Optional[str] = Field(None, description="注册局:arin / ripencc / apnic / lacnic / afrinic")
    cloud: Optional[str] = Field(
        None,
        description=(
            "云厂商 / CDN 判定(Cloudflare / AWS / Azure / 阿里云 / 腾讯云 / "
            "Akamai …)。它不是「这台机器是云主机」的同义词:CDN 边缘上的 IP "
            "说明你看到的不是原站 —— 这一条直接影响「存活 1 个」该怎么读"
        ),
    )
    internetdb_ports: List[int] = Field(
        default_factory=list, description="Shodan 看到过的开放端口(**第三方观测,非本次扫描结果**)"
    )
    cpes: List[str] = Field(default_factory=list, description="CPE 指纹(cpe:/h:… 是硬件,直接对应型号)")
    tags: List[str] = Field(default_factory=list, description="Shodan 打的标签:cdn / cloud / database / vpn …")
    vulns: List[str] = Field(
        default_factory=list, description="Shodan 标注的 **候选** CVE(未验证,不能当漏洞结论)"
    )
    hostnames_seen: int = Field(0, description="Shodan 认为解析到该 IP 的主机名数量")
    sources: List[str] = Field(default_factory=list, description="本 IP 用到了哪些来源")
    errors: List[str] = Field(default_factory=list, description="各来源的失败原因(逐个隔离)")


class WhoisInfo(BaseModel):
    """域名注册信息(RDAP 优先,WHOIS:43 兜底)。

    它回答的是 ASM 最基础的两个问题:**这个域名是谁的、还能用多久**。
    到期时间是这里最容易被低估的一项 —— 域名过期比任何服务器漏洞都更致命,
    而它每天都在静默倒计时。

    ``source`` 必须写明数据来自 RDAP 还是 WHOIS:两者的字段完整度差别很大
    (RDAP 有结构化事件与状态,WHOIS 是自由文本),读者要知道自己在看哪一种。
    """

    domain: str
    registrar: Optional[str] = Field(None, description="注册商")
    registrant: Optional[str] = Field(None, description="注册人/组织(隐私保护时可能为空)")
    created: Optional[str] = Field(None, description="注册时间(ISO 日期)")
    updated: Optional[str] = Field(None, description="最后变更时间")
    expires: Optional[str] = Field(None, description="到期时间")
    age_days: Optional[int] = Field(None, description="域名年龄(天);很小的数字意味着新上线,值得关注")
    expires_in_days: Optional[int] = Field(None, description="距到期天数;负数=已过期")
    statuses: List[str] = Field(default_factory=list, description="注册状态(clientTransferProhibited 等)")
    nameservers: List[str] = Field(default_factory=list, description="注册信息里登记的 NS")
    abuse_email: Optional[str] = Field(None, description="注册商/注册人滥用举报邮箱")
    source: str = Field("", description="rdap:<server> / whois:<server> / none")
    note: str = Field("", description="人读补充说明(如隐私保护导致注册人为空)")
    error: Optional[str] = Field(None, description="整体失败原因")


class HostHttp(BaseModel):
    """一台主机上的一次 HTTP 观测(资产清单里的紧凑视图)。

    刻意不复用 ``LiveAsset``:后者挂着证书、安全头、评分等一大坨,
    清单里 1000 行各带一份会让响应体膨胀到几十 MB。这里只留"一眼要看的"。
    """

    url: str
    status_code: int = Field(..., description="HTTP 状态码")
    title: Optional[str] = Field(None, description="页面标题(截断)")
    server: Optional[str] = Field(None, description="Server 响应头")
    powered_by: Optional[str] = Field(None, description="X-Powered-By")
    content_type: Optional[str] = Field(None, description="Content-Type")
    content_length: Optional[int] = Field(None, description="响应体字节数")
    redirect_to: Optional[str] = Field(None, description="3xx 的 Location")
    grade: Optional[str] = Field(None, description="安全响应头等级 A-F")


class WildcardInfo(BaseModel):
    """**这一行为什么是通配角** —— 通配区、命中方式与保留理由(2.0)。

    为什么它挂在一行上而不是只放在清单顶部:读者是在**具体某一台主机**旁边产生
    疑问的("这个名字凭什么说是合成的")。汇总表回答"这次有几个通配区",这一份
    回答"这一行属于哪个区、哪条证据把它认出来的"。

    ``kept=True`` 的含义是"命中通配,但按真名保留"(名字在证书透明度日志里出现过)。
    这种行的 ``HostAsset.status`` 仍然是 ``resolved`` —— 它不是噪音,只是一台
    "恰好落在通配 IP 上的真机器"。
    """

    label: str = Field("", description="通配记录,如 `*.example.com`")
    parent: str = Field("", description="通配基域(如 `dev.example.com`)")
    zone: str = Field("", description="SOA 反查得到的 zone apex;取不到为空")
    ips: List[str] = Field(default_factory=list, description="探测样本里出现过的 IP(最多 8 个)")
    ttl: int = Field(0, description="样本里最常见的 TTL")
    samples: int = Field(0, description="探测用了几个随机标签")
    hit_rate: float = Field(0.0, description="随机标签命中率(0~1)")
    matched_by: str = Field("", description="命中方式: ip / cname / subnet+ttl")
    kept: bool = Field(False, description="命中通配但按真名保留(有证书透明度证据)")
    evidence: str = Field("", description="名字的来源证据强度: ct / multi / single / none")
    note: str = Field("", description="中文一句话:凭什么说它是通配(或为什么保留)")


class WildcardZone(BaseModel):
    """一个通配区在本次扫描里的汇总(2.0):报告与面板用它回答"这次发现几个通配"。"""

    label: str = Field("", description="通配记录,如 `*.example.com`")
    parent: str = Field("", description="通配基域")
    zone: str = Field("", description="zone apex(SOA)")
    ips: List[str] = Field(default_factory=list, description="样本 IP")
    ttl: int = Field(0, description="样本 TTL")
    samples: int = Field(0, description="随机标签数")
    hit_rate: float = Field(0.0, description="命中率")
    hosts: int = Field(0, description="本次命中这个通配区的主机数")
    demoted: int = Field(0, description="其中被降级为 wildcard 的主机数")
    kept: int = Field(0, description="其中有证书证据、按真名保留的主机数")


class HostAsset(BaseModel):
    """**资产清单的一行** —— 一台主机的全部已知信息。

    这是 1.1.9 的主产出。它把以前散在四处的信息按"主机"这个唯一键并到一起:
    名字(来自 subdomains)、IP 与 CNAME(来自本轮 DNS 解析)、端口(来自 FOFA /
    InternetDB / nmap / naabu)、HTTP 观测(来自探活)、服务横幅(来自横幅抓取)、
    型号(来自 device 指纹融合)。

    为什么 ``status`` 是字符串而不是 bool:
      resolved(解析到 IP)/ unresolved(解析了但没记录)/ nxdomain(不存在)/
      unchecked(这一轮没查它,比如配额用完)/ wildcard(名字由通配区合成,2.0)。
    把 unchecked 混进 unresolved 会让"配额不够"看起来像"资产消失";
    把 wildcard 混进 nxdomain 更糟 —— 一个是"这个名字不存在",一个是"每个名字都存在"
    (通配),处置方式完全相反:前者无话可说,后者说明**这个区里没有独立资产**。
    这正是这份清单最容易撒的两个谎。
    """

    host: str = Field(..., description="主机名(FQDN)")
    status: str = Field(
        "unchecked",
        description="resolved / unresolved / nxdomain / unchecked / wildcard",
    )
    ips: List[str] = Field(default_factory=list, description="解析到的 IP(本轮 DNS)")
    cname: List[str] = Field(default_factory=list, description="CNAME 链(有则记录,是接管与 CDN 判定的依据)")
    sources: List[str] = Field(
        default_factory=list, description="哪些被动源/工具见过这台主机(来源可追溯)"
    )
    ports: List[int] = Field(default_factory=list, description="已知开放端口(合并所有来源)")
    http: Optional[HostHttp] = Field(None, description="HTTP 观测(仅主动探测有)")
    tech: List[str] = Field(default_factory=list, description="技术指纹(自研识别 + 外部工具合并)")
    tls: Optional[TlsInfo] = Field(None, description="证书情报")
    services: List[ServiceBanner] = Field(
        default_factory=list, description="端口横幅 / SNMP 等主动服务证据"
    )
    wildcard: Optional[WildcardInfo] = Field(
        None,
        description=(
            "泛解析结论(2.0):这个名字命中哪个通配区、凭什么、是否按真名保留。"
            "None = 没有命中任何通配区(不是…没有结论…,是…测过,不属于通配…)"
        ),
    )

    device: Optional[DeviceInfo] = Field(
        None, description="主机型号结论;None = 没有足够证据,**不是**…unknown 设备…"
    )
    device_note: str = Field(
        "", description="为什么没能识别型号(中文):CDN 边缘 / 无端口证据 / 仅弱信号 …"
    )
    roles: List[str] = Field(
        default_factory=list,
        description=(
            "角色标签:mail / vpn / admin / api / dev / db / cdn / git / ci / nas / "
            "camera / printer / iot。由主机名 + 端口 + 横幅推断,**是标签不是结论**"
        ),
    )
    risk_flags: List[str] = Field(
        default_factory=list, description="这条资产上的风险标记代码(与 risk.items 的 code 对齐)"
    )


class Inventory(BaseModel):
    """一次扫描的资产总账(资产清单)。

    ``total`` 是**本次发现的主机总数**,``rows`` 是其中的一部分(受
    INVENTORY_MAX_ROWS 限制,排序规则见 inventory.py)。两个数字必须同时出现:
    只给 ``len(rows)`` 会让人以为扫到的就这么多。

    ``resolved``/``unresolved``/``nxdomain``/``unchecked``/``wildcard`` 五个计数
    之和**等于** ``total`` —— 这是内部一致性约束,由 inventory.py 保证并测试。
    它们回答"这份清单的证据密度有多高":5500 个子域里只有 3 个解析到 IP,
    和 5500 个里 4000 个解析到 IP,是完全不同的两份资产。

    ``wildcard`` 是 2.0 新增的第五桶:名字**能解析**,但每个名字都解析到同一批地址
    (通配 DNS 合成),所以它不是独立资产。它既不能进 ``resolved``(会让资产虚高),
    也不能进 ``nxdomain``(名字明明存在,而且每个都存在)。``wildcard_kept`` 是
    "命中通配但有证书证据、仍按真名保留"的数量,它**包含在** ``resolved`` 里 ——
    所以两个数字加起来**不等于** total,别拿它去做校验。
    """

    total: int = Field(0, description="本次发现的主机总数")
    rows: List[HostAsset] = Field(default_factory=list, description="资产清单(按情报丰富度排序,可能被截断)")
    ip_intel: Dict[str, IpIntel] = Field(
        default_factory=dict,
        description=(
            "本次做过画像的 IP → 画像详情(键是 IP)。**单独放一份而不是只挂在行上**:"
            "一个 IP 可能被几十台主机共用(CDN 边缘、共享虚拟主机),在每一行里复制一遍"
            "会让 JSON 膨胀好几倍;而且一个 IP 的归属信息与它挂了几台主机无关。"
            "行里的 ``ips`` 就是这里的键,读者按需 join"
        ),
    )
    truncated: bool = Field(False, description="rows 是否因 INVENTORY_MAX_ROWS 被截断")
    resolved: int = Field(0, description="解析到 IP 的主机数(含 wildcard_kept)")
    unresolved: int = Field(0, description="解析了但没有 A/AAAA 的主机数")
    nxdomain: int = Field(0, description="DNS 明确不存在(NXDOMAIN)的主机数")
    unchecked: int = Field(0, description="本轮没来得及查的主机数(配额/预算用尽)")
    wildcard: int = Field(
        0, description="名字由通配区(*.example.com)合成、已从资产里剔除的主机数(2.0)"
    )
    wildcard_kept: int = Field(
        0,
        description="命中通配但有证书透明度证据、仍按真名保留的主机数(2.0,已计入 resolved)",
    )
    wildcard_zones: List[WildcardZone] = Field(
        default_factory=list, description="本次识别到的通配区汇总(2.0)"
    )
    ips_total: int = Field(0, description="清单里出现的不同 IP 数")
    devices_identified: int = Field(0, description="识别出型号/厂商的主机数")
    cdn_hosts: int = Field(0, description="落在 CDN/云厂商 IP 上的主机数(原站被隐藏)")
    note: str = Field("", description="覆盖度人读说明(英文):截断、预算、跳过原因")

    ips_total: int = Field(0, description="清单里出现的不同 IP 数")
    devices_identified: int = Field(0, description="识别出型号/厂商的主机数")
    cdn_hosts: int = Field(0, description="落在 CDN/云厂商 IP 上的主机数(原站被隐藏)")
    note: str = Field("", description="覆盖度人读说明(英文):截断、预算、跳过原因")


# ==================== 外部工具适配层(1.1.0) ====================

# 这一块是**纯增量**:所有字段都有默认值,旧客户端忽略它即可。
# 为什么不把外部工具的产出直接混进 subdomains / assets:
#   用户必须能一眼分清"这个数字是 ReconifyX 自己算的"还是"某个外部工具给的",
#   否则工具挂了、工具给出脏数据时,没人能判断清单为什么变短了。
#   所以外部贡献单独成表,同时在合并时**真的**把新子域并进 subdomains
#   (否则适配层就只是个装饰品),两边都如实记录。


class EnrichmentSource(BaseModel):
    """单个外部工具本次调用的健康状态。字段与 adapters.AdapterResult 对齐。"""

    name: str = Field(..., description="适配器名,如 subfinder")
    capability: str = Field(..., description="能力:subdomain / dns / http / tech / takeover …")
    route: str = Field(..., description="曝光面:passive / dns / active")
    ok: bool = Field(False, description="是否真的产出了可解析数据")
    skipped: bool = Field(False, description="根本没跑(未启用 / 没装 / 需要 root)")
    degraded: bool = Field(False, description="跑了但结果不可信")
    reason: Optional[str] = Field(None, description="跳过或降级的原因(英文)")
    count: int = Field(0, description="贡献的观测条数")
    duration_ms: int = Field(0, description="本次调用耗时(毫秒)")
    version: Optional[str] = Field(None, description="工具版本")
    notes: List[str] = Field(default_factory=list, description="人读补充说明")


class SocialAccount(BaseModel):
    """一个"用户名在某平台已存在"的线索。

    措辞是刻意的:`exists` 只能说明这个用户名在该站**有主页**,不能说明归谁所有。
    Sherlock 实测对 `NoSuchUserXyz123` 也在 Reddit 上给出命中,所以这里出现一条
    记录不代表"有人在冒用你的品牌",只代表"这个名字有人在用,值得看一眼"。
    """

    platform: str = Field(..., description="平台名(与 Sherlock data.json 一致,如 GitHub)")
    username: str = Field(..., description="被检查的用户名")
    url: str = Field("", description="该用户名在该平台的公开主页 URL")


class IdentityReport(BaseModel):
    """品牌 / 身份面(Sherlock,1.1.8)。

    为什么不是"风险"而是"线索":整份报告里唯一没被证实的章节就是它。所以它有自己的
    说明字段 `note`,并且 `usernames` 必须列出"到底查了哪几个名字" —— 用户输入的
    域名未必等于公司品牌名,不写清楚的话,读报告的人会把这份清单当成权威结论。
    """

    usernames: List[str] = Field(default_factory=list, description="本次实际检查的用户名")
    accounts: List[SocialAccount] = Field(
        default_factory=list, description="命中的平台账号(按用户名、平台排序)"
    )
    sites_checked: int = Field(0, description="本次配置下要查的平台数")
    note: str = Field("", description="人读说明(英文):输入从哪来、为什么会误报")


class DnsMemorySummary(BaseModel):
    """被动 DNS 记忆库的本轮增量。

    它是"风险变化监控"最便宜的实现:不依赖两次扫描的 diff,记忆库自己有时间轴。
    `new_hosts` 就是"本次首次出现"—— 在 ASM 里这几乎总意味着"有人刚上线了东西"。
    """

    total_known: int = Field(0, description="记忆库里该域已知的主机总数")
    recalled: int = Field(0, description="本轮从记忆库补回的主机数(在线源没给出的)")
    new_hosts: int = Field(0, description="本轮首次出现的主机数(first_seen = 今天)")


class ActiveScopeSummary(BaseModel):
    """本次扫描真正的主动授权状态。

    为什么它必须出现在报告里而不是只写在配置里:报告会被转发、会被存档、
    会被三个月后的自己当成"当时的证据"。看到一份标着 `authorized: true` 的报告,
    就必须能同时看到**凭什么**授权(哪条 allowlist 命中的),否则这个字段
    等于一句无人能核对的自我声明。
    """

    mode: str = Field("allowlist", description="allowlist / any / off")
    authorized: bool = Field(False, description="本次目标是否在授权范围内")
    target: str = Field("", description="被判定(归一化后)的目标域")
    allowlist: List[str] = Field(default_factory=list, description="生效中的授权清单")
    allowlist_detail: List[str] = Field(
        default_factory=list,
        description=(
            "带有效期的授权清单,如 test.corp.com:2026-12-31。"
            "allowlist 回答「哪些目标被放行」,这里回答「放到什么时候」——"
            "存证时后者才是能自证的那一半。"
        ),
    )
    expired: List[str] = Field(
        default_factory=list,
        description=(
            "已过期、因此本次不放行的条目。刻意保留在报告里:"
            "否则用户看到配置里有这一条却被拒,只会得出「工具坏了」。"
        ),
    )
    rejected: List[str] = Field(
        default_factory=list,
        description=(
            "写错而被丢弃的条目(*、https://、10.0.0.0/99 等)。"
            "静默丢弃会造成「我以为授权了,其实一次都没跑」这种沉默失败。"
        ),
    )
    networks: List[str] = Field(
        default_factory=list, description="按网段授权的条目(如 10.0.0.0/24)"
    )
    checked_on: str = Field(
        "", description="有效期是按哪一天判定的(本机时钟)。存证时时钟也是证据。"
    )
    note: str = Field("", description="人读说明;需要提醒时非空(英文)")


class EnrichmentReport(BaseModel):
    """一次扫描里外部工具适配层的总账。

    `enabled=False` 表示适配层整体关闭 —— 此时其余字段全为默认值,且整份报告与
    1.0 的输出**完全一致**(这是"只加一层、不动原逻辑"的可验证证据)。
    """

    enabled: bool = Field(False, description="适配层是否启用")
    route: str = Field("passive", description="本次生效的路线模式:passive / both / active / none")
    sources: List[EnrichmentSource] = Field(
        default_factory=list, description="每个被调用(或本应调用)的工具的健康状态"
    )
    active_scope: Optional[ActiveScopeSummary] = Field(
        None,
        description=(
            "主动扫描的授权范围结论。**每次扫描都会记录**,哪怕这次一个主动工具"
            "都没跑 —— 看报告的人要先知道'允不允许主动打',再去看'打了什么'。"
        ),
    )
    subdomains_added: int = Field(0, description="外部工具带来的新增子域名数")
    assets_added: int = Field(0, description="外部工具带来的新增 IP 资产数")
    endpoints_added: int = Field(0, description="外部工具带来的新增存活端点(URL/状态码)")
    urls_found: int = Field(0, description="收集到的历史 / 爬取 URL 总数")
    emails_found: int = Field(0, description="OSINT 源收集到的邮箱数")
    tech_hosts: int = Field(0, description="被补上技术指纹的主机数")
    truncated: bool = Field(False, description="是否因上限截断了新增项")
    degraded: bool = Field(False, description="是否有工具跑了但结果不可信")
    note: str = Field("", description="覆盖度 / 截断的人读说明(英文)")
    identity: Optional[IdentityReport] = Field(
        None,
        description=(
            "品牌 / 身份面线索(Sherlock,1.1.8)。None = 本次没查(没有该工具、"
            "只在 Ultra/Pro、或工具被跳过),**不是**“查了没有问题”。"
        ),
    )
    dns_memory: Optional[DnsMemorySummary] = Field(
        None, description="被动 DNS 记忆库增量(关闭时为 None)"
    )


# ==================== 发现层(Basic) ====================


class ScanData(BaseModel):
    model_config = _STRICT

    total_found: int = Field(..., description="去重后子域名(FQDN)总数")
    subdomains: List[str] = Field(default_factory=list, description="字母升序、严格去重的 FQDN 列表")
    single_source_subdomains: List[str] = Field(
        default_factory=list,
        description=(
            "只有一个被动源看到、没有第二个源佐证的子域。"
            "这类子域在变化监控里是弱证据:换个源、或者那个源抖一下,它就会"
            "“出现”又“消失”,而资产本身没变。"
            "仅在本次有 ≥2 个源成功返回时才计算 —— 只问了一个人的时候,"
            "“只有一个源看到”没有信息量。"
        ),
    )
    total_assets: int = Field(..., description="测绘到的真实暴露资产数量")
    assets: List[AssetRecord] = Field(default_factory=list, description="IP+端口+指纹的富资产清单")
    dns: Optional[DnsIntel] = Field(None, description="主域 DNS 情报(A/NS/MX/TXT/CAA/SOA)")
    risk: Optional[RiskSummary] = Field(None, description="整次扫描的风险总账")
    enrichment: Optional[EnrichmentReport] = Field(
        None, description="外部工具适配层的总账(未启用时为 None,与 1.0 输出完全一致)"
    )
    whois: Optional[WhoisInfo] = Field(
        None,
        description=(
            "域名注册信息(RDAP / WHOIS,1.1.9)。None = 本轮没查(DEEP_WHOIS_ENABLED=false "
            "或没抢到预算),**不是**“查了没有信息”"
        ),
    )
    inventory: Optional[Inventory] = Field(
        None,
        description=(
            "**资产清单**(1.1.9):一行一台主机,把名字 / IP / 端口 / HTTP / 型号 / "
            "IP 画像并到一起。None = 深度层被关掉(DEEP_SCAN_ENABLED=false)或本轮只跑了"
            "主动那一段,此时用 subdomains + assets 两张老表"
        ),
    )


class ScanResponse(BaseModel):
    status: str = "success"
    info: ScanInfo
    data: ScanData


class PlanNotAvailableResponse(BaseModel):
    status: str = "unavailable"
    # 默认说明必须与"当前版本支持哪些计划"一致,否则会给调用方错误的指引。
    message: str = "Unsupported plan. Available plans: Basic / Pro / Ultra."
    requested_plan: str


# ==================== Pro 计划 ====================


class LiveAsset(BaseModel):
    """一个探活命中的存活资产。区别于 Basic 的 AssetRecord(测绘元数据),
    这里是 Pro 真实发起 HTTP 请求确认"活着"的结果,带指纹、跳转链路与证书/响应头情报。"""

    url: str = Field(..., description="探活的完整 URL(含协议)")
    host: str = Field("", description="主机名(与 url 对应,便于和其它章节 join)")
    status_code: int = Field(..., description="HTTP 状态码")
    title: Optional[str] = Field(None, description="页面 <title>(截断)")
    server: Optional[str] = Field(None, description="Server 响应头指纹")
    content_length: Optional[int] = Field(None, description="响应体字节数")
    content_type: Optional[str] = Field(None, description="Content-Type 响应头")
    # follow_redirects=False,手动记录 301/302 的 Location,暴露跳转链路
    redirect_to: Optional[str] = Field(None, description="3xx 时的 Location 跳转目标")
    tech: List[str] = Field(
        default_factory=list,
        description=(
            "技术 / 产品指纹。1.1.0 起由外部工具(httpx -tech-detect / whatweb)补齐;"
            "1.1.9 起自研探活也会从 Server / X-Powered-By / Set-Cookie / meta generator "
            "里读出基础指纹 —— 不装任何外部工具时这一栏也不再全空。"
            "空列表 = 没跑或未识别,不代表没有技术栈。"
        ),
    )
    powered_by: Optional[str] = Field(
        None, description="X-Powered-By(1.1.9);常直接暴露框架与版本"
    )
    cookies: List[str] = Field(
        default_factory=list,
        description=(
            "Set-Cookie 里出现的 cookie 名(1.1.9,只留名字不留值)。"
            "名字本身就是指纹:PHPSESSID / JSESSIONID / ASP.NET_SessionId / "
            "laravel_session / csrftoken 各自对应一套技术栈"
        ),
    )
    device: Optional[DeviceInfo] = Field(
        None, description="该主机的型号结论(1.1.9,主动证据融合后才有)"
    )
    tls: Optional[TlsInfo] = Field(None, description="该端点的 TLS 证书情报(仅 https)")
    security: Optional[SecurityHeaders] = Field(
        None, description="安全响应头评估(缺什么 / 配错了什么)"
    )


class AuditFinding(BaseModel):
    """单条结构化审计发现。机器可读的 code + 分级 severity + 英文人读说明。

    结构化(而非裸字符串)让用户能按 code 编程处理;message 保持英文以面向全球用户;
    severity 独立于整体 risk_level,标识该条发现自身的严重度。"""

    code: str = Field(..., description="Machine-readable finding code, e.g. SPF_MISSING")
    severity: str = Field(..., description="Finding severity: Critical / Warning / Info")
    message: str = Field(..., description="Human-readable explanation in English")


class EmailAuditResult(BaseModel):
    """邮件伪造风险审计结论(SPF + DMARC 红队视角)。

    is_spoofable=True 表示存在可被伪造发信的现实风险;risk_level 为
    Critical / Warning / Secure 三档。findings 列出具体命中的风险点。"""

    domain: str = Field(..., description="被审计的主域名")
    is_spoofable: bool = Field(
        ...,
        description=(
            "Whether an improvable forgery surface exists (includes cases mitigated by a "
            "strong DMARC policy). This flags room for hardening, NOT necessarily a "
            "practically exploitable hole. For real-world severity, read risk_level: e.g. "
            "a domain with no SPF but DMARC p=reject is is_spoofable=true yet risk_level=Warning."
        ),
    )
    risk_level: str = Field(..., description="风险等级:Critical / Warning / Secure")
    spf_record: Optional[str] = Field(None, description="解析到的 SPF 记录原文(无则 None)")
    dmarc_record: Optional[str] = Field(None, description="解析到的 DMARC 记录原文(无则 None)")
    dmarc_policy: Optional[str] = Field(None, description="DMARC p= 策略:none/quarantine/reject")
    findings: List[AuditFinding] = Field(
        default_factory=list, description="Structured findings (code + severity + English message)"
    )


class SubdomainEmailAudit(BaseModel):
    """单个子域的邮件伪造风险审计(降噪分级版)。

    区别于主域的 EmailAuditResult:子域缺 SPF 极常见(api./cdn./static. 本就不发信),
    直接判高危会误报洪水。这里结合"子域是否有自己的 MX/SPF(真实邮件身份)"+ 父域
    DMARC sp= 子域策略做智能分级。risk_level 含 Info 档:如实提示"低风险、不计伪造"。

    专业性说明:MX 是"收信"标识,伪造针对 From(发信)域。MX 只是"是否值得告警"的降噪
    启发式,不是"能否被伪造"的严格判据 —— 故无 MX 子域在父域无 sp 兜底时不判"安全",
    降级为 Info 如实提示,且不计入 spoofable 计数。"""

    domain: str = Field(..., description="被审计的子域名")
    has_own_spf: bool = Field(..., description="该子域是否有自己独立的 SPF 记录")
    has_own_mx: bool = Field(..., description="该子域是否有自己的 MX 记录(真实邮件身份)")
    is_spoofable: bool = Field(
        ...,
        description=(
            "Whether an improvable forgery surface exists on this subdomain (includes cases "
            "mitigated by the parent domain's DMARC sub-policy). Flags room for hardening, "
            "NOT necessarily practically exploitable. For real-world severity read risk_level; "
            "Info-level findings are low-risk and are NOT counted in spoofable_subdomains."
        ),
    )
    risk_level: str = Field(..., description="风险等级:Critical / Warning / Secure / Info")
    spf_record: Optional[str] = Field(None, description="子域自己的 SPF 记录原文(无则 None)")
    findings: List[AuditFinding] = Field(
        default_factory=list, description="Structured findings (code + severity + English message)"
    )


class EmailSecurityReport(BaseModel):
    """全域邮件安全报告:主域完整审计 + 全子域降噪分级审计。

    primary 为主域按红队视角的完整结论;subdomains 是发现的每个子域的降噪分级结果。
    spoofable_subdomains 只计 Critical/Warning,Info 级(低风险如实提示)不计入,
    避免夸大风险数。"""

    primary: EmailAuditResult = Field(..., description="主域完整邮件伪造审计结论")
    subdomain_policy: Optional[str] = Field(
        None, description="主域生效的子域策略(DMARC sp=,缺省回退 p=):none/quarantine/reject"
    )
    total_discovered: int = Field(
        0, description="发现的子域总数(去主域后),可能大于实际审计数(截断/超时时)"
    )
    total_subdomains_audited: int = Field(..., description="实际审计的子域数量")
    spoofable_subdomains: int = Field(
        ...,
        description=(
            "Count of subdomains with a Critical or Warning risk_level. Info-level (low-risk, "
            "e.g. non-mail subdomains with no SPF and no parent sub-policy) are excluded, so "
            "this may be lower than the number of subdomains whose is_spoofable is true."
        ),
    )
    audit_complete: bool = Field(
        True,
        description="审计是否完整覆盖所有发现的子域。False=子域数超过 PRO_MAX_AUDIT_TARGETS 上限被截断,只覆盖了前 N 个",
    )
    audit_note: Optional[str] = Field(
        None,
        description="覆盖情况人读说明(英文,含审计上限 cap 与实际覆盖数);完整/截断均给出",
    )
    subdomains: List[SubdomainEmailAudit] = Field(
        default_factory=list, description="每个子域的降噪分级审计结果(按 domain 升序)"
    )


class ProScanData(ScanData):
    """Pro 计划完整产出:发现层 + 探活存活清单 + 全域邮件安全审计。"""

    total_live: int = Field(..., description="探活命中的存活资产数量")
    live_assets: List[LiveAsset] = Field(default_factory=list, description="HTTP 探活确认存活的资产")
    probe_complete: bool = Field(
        True,
        description="探活是否完整覆盖所有目标。False=目标数超过 PRO_MAX_PROBE_TARGETS 上限被截断,只覆盖了前 N 个",
    )
    probe_note: Optional[str] = Field(
        None,
        description="覆盖情况人读说明(英文,含探活上限 cap 与实际覆盖数);完整/截断均给出",
    )
    active_scope: Optional["ActiveScopeSummary"] = Field(
        None,
        description=(
            "本次扫描的主动授权结论(模式 / 是否授权 / 依据 / 有效期)。"
            "**它必须挂在扫描结果上,而不是只挂在适配层账本里**(1.1.4):"
            "适配层关闭时(enrichment 为 None)报告就没有任何授权记录了 —— "
            "而那恰恰是最需要说清「这一轮有没有被允许向目标发包」的场合。"
        ),
    )
    email_audit: Optional[EmailSecurityReport] = Field(
        None,
        description=(
            "全域邮件伪造风险审计报告。**可能为 None**(1.1.7):邮件审计走 DNS TXT,"
            "属于被动探测 —— 只勾了主动探测的那一轮不会跑它。None 与「跑了但没问题」"
            "是两件完全不同的事,所以这里宁可空着,也不塞一份 is_spoofable=False 的假报告"
        ),
    )


class ProScanResponse(BaseModel):
    status: str = "success"
    info: ScanInfo
    data: ProScanData


# ==================== Ultra 计划:子域名接管检测 ====================


class TakeoverFinding(BaseModel):
    """单个子域的接管风险检测结论。

    两条信号并行判定:
      - CNAME 链:子域 CNAME 是否指向已知第三方托管服务(S3/GitHub Pages/Heroku/Fastly…)。
      - HTTP 正文指纹:已探活抓取的正文里是否命中"未认领/悬空"页面指纹。
    confidence 分级(降噪核心):
      - High = CNAME 命中托管商 且 正文命中该商悬空指纹 —— 双信号交叉,可判可接管。
      - Low  = 仅单信号命中 —— 不下可接管结论,标记人工复核,不计入 vulnerable_count。
    只有 is_vulnerable=True(High)才计入报告的 vulnerable_count,严控误报。"""

    domain: str = Field(..., description="被检测的子域名")
    cname_chain: List[str] = Field(
        default_factory=list, description="解析到的 CNAME 跳转链(空=无 CNAME / 解析失败)"
    )
    matched_provider: Optional[str] = Field(
        None, description="命中的第三方托管服务名(如 AWS S3 / GitHub Pages),无则 None"
    )
    matched_fingerprint: Optional[str] = Field(
        None, description="命中的悬空正文指纹标签(无则 None)"
    )
    is_vulnerable: bool = Field(
        ...,
        description=(
            "True only for High-confidence takeover (CNAME points to a known provider AND the "
            "page body matches that provider's dangling fingerprint). Low-confidence single-signal "
            "hits are is_vulnerable=false and flagged for manual review."
        ),
    )
    confidence: str = Field(..., description="Detection confidence: High / Low")
    status_code: Optional[int] = Field(
        None, description="探活拿到的 HTTP 状态码(无正文信号时为 None)"
    )
    evidence: str = Field(
        ..., description="Human-readable evidence (English) explaining the verdict"
    )


class TakeoverReport(BaseModel):
    """全子域接管检测报告。vulnerable_count 只计 High-confidence 命中。"""

    total_discovered: int = Field(
        0, description="发现的子域总数(去主域后),可能大于实际检测数(截断/超时时)"
    )
    total_checked: int = Field(..., description="实际做接管检测的子域数量")
    vulnerable_count: int = Field(
        ...,
        description=(
            "Count of High-confidence takeover findings (is_vulnerable=true). Low-confidence "
            "single-signal findings are excluded from this count."
        ),
    )
    takeover_complete: bool = Field(
        True,
        description="接管检测是否完整覆盖所有发现的子域。False=子域数超过 ULTRA_MAX_TAKEOVER_TARGETS 上限被截断,只覆盖了前 N 个",
    )
    takeover_note: Optional[str] = Field(
        None,
        description="覆盖情况人读说明(英文,含检测上限 cap 与实际覆盖数);完整/截断均给出",
    )
    findings: List[TakeoverFinding] = Field(
        default_factory=list,
        description="每个被检测子域的接管结论(按 domain 升序)。含 Low 级供人工复核",
    )


class UltraScanData(ProScanData):
    """Ultra 计划完整产出:Pro 全量能力 + 子域名接管检测报告。"""

    takeover: Optional[TakeoverReport] = Field(
        None,
        description=(
            "全子域接管风险检测报告。**可能为 None**(1.1.7):接管判定需要 CNAME 链"
            "(被动),只勾了主动探测时没有目标清单可判 —— 与其给一份「0 个可接管」的空"
            "报告(读起来像「查过了,没问题」),不如明确说这一轮没查"
        ),
    )


class UltraScanResponse(BaseModel):
    status: str = "success"
    info: ScanInfo
    data: UltraScanData


# ==================== 扫描差异对比 ====================


class ScanDiff(BaseModel):
    """本次扫描与同域名上一次扫描的差异。

    baseline=True 表示没有可比的历史(该域名第一次扫,或历史被关闭/清空),此时所有
    ``new_*`` 为空 —— 不会把"第一次看到的全部"伪装成"新增",那是最容易误导人的一种
    展示方式。
    """

    domain: str
    baseline: bool = Field(True, description="True=无历史基线,new_* 字段不可视为新增")
    compared_to_job_id: Optional[str] = None
    compared_at: Optional[str] = None
    baseline_skipped_degraded: bool = Field(
        False,
        description=(
            "True=紧邻的上一次扫描是降级跑,已被跳过,基线取自更早的一次健康扫描。"
            "读者必须知道这一点:否则「新增 4」会被理解成「自上一条记录以来新增 4」,"
            "而实际上中间那一次根本没被当作参照。"
        ),
    )
    new_subdomains: List[str] = Field(
        default_factory=list, description="本次新增的子域名(已被至少两个源佐证)"
    )
    removed_subdomains: List[str] = Field(
        default_factory=list, description="本次消失的子域名(上次曾被至少两个源佐证)"
    )
    weak_new_subdomains: List[str] = Field(
        default_factory=list,
        description=(
            "本次新增、但只有一个源看到的子域。"
            "它不是“资产变化”,是“某个源今天多报了一条”;"
            "与 weak_removed_subdomains 成对出现时,基本可以判定是源侧抖动。"
        ),
    )
    weak_removed_subdomains: List[str] = Field(
        default_factory=list,
        description=(
            "本次消失、但上次也只有一个源看到的子域(弱证据消失,不值得报警)。"
            "`weakness_known=false` 时这一栏必然是空的 —— 不是没有弱消失,"
            "而是上次的快照没记证据强度,分不出来。"
        ),
    )
    weakness_known: bool = Field(
        True,
        description=(
            "上次的快照里有没有证据强度信息(1.1.2 起才记录 single_source_subdomains)。"
            "false 表示这次比的是升级前的旧快照:消失的主机全部落进 removed_subdomains,"
            "无法区分真消失与源侧抖动。读者必须知道这一点 —— "
            "否则升级后第一次对比会被当成一次资产暴跌。"
        ),
    )
    new_live_urls: List[str] = Field(default_factory=list, description="本次新上线的 URL")
    removed_live_urls: List[str] = Field(default_factory=list, description="本次不再存活的 URL")
    new_takeover_domains: List[str] = Field(
        default_factory=list, description="本次新出现接管信号的子域名"
    )
    new_ip_assets: List[str] = Field(default_factory=list, description="本次新增的 IP 资产")


class HistoryEntry(BaseModel):
    job_id: str
    plan: str
    finished_at: str
    risk_score: int = 0
    degraded: bool = False
    total_found: int = 0
    total_live: int = 0


# ==================== 异步任务(job) ====================


def utcnow_iso() -> str:
    """UTC 时间戳(带 Z 后缀)。

    用 now(timezone.utc) 而不是 utcnow():后者在 3.12+ 已废弃,且返回 naive datetime。
    去掉 tzinfo 后再 isoformat,是为了保持与旧接口完全一致的字符串格式
    (naive + "Z"),不破坏已对接的调用方。
    """
    return datetime.now(timezone.utc).replace(tzinfo=None).isoformat() + "Z"


class ScanJobCreate(BaseModel):
    """POST /scan 请求体:提交一次异步扫描。

    domain 在进入业务逻辑前就被归一化 + 校验(至少两个标签的合法 FQDN):
    它随后会进入缓存键和结果文件名,未校验的值会造成缓存键串用与路径穿越。
    """

    model_config = ConfigDict(extra="forbid")

    domain: str = Field(..., min_length=3, description="待测绘的主域名,如 example.com")
    plan: str = Field("Basic", description="订阅计划:Basic / Pro / Ultra")
    modes: Optional[ScanModes] = Field(
        None,
        description=(
            "探测方式:被动 / 主动,可只选一个。**不传 = 跟随计划**"
            "(Basic 只被动,Pro/Ultra 两个都跑),也就是 1.1.6 的默认行为"
        ),
    )
    depth: str = Field(
        "normal",
        description=(
            "扫描深度(1.1.10):normal = 默认力度,与 1.1.9 逐字节一致;"
            "deep = 把解析 / IP 画像 / 横幅 / SNMP 的预算按 DEPTH_DEEP_* 放大。"
            "深度是**这一次扫描的参数**,不是全局配置,也不改变默认出网行为"
        ),
    )

    @field_validator("domain")
    @classmethod
    def _validate_domain(cls, value: str) -> str:
        try:
            return normalize_domain(value)
        except ValueError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("depth")
    @classmethod
    def _validate_depth(cls, value: str) -> str:
        return normalize_scan_depth(value)


class BatchScanCreate(BaseModel):
    """POST /scan/batch 请求体:一次提交多个域名(同一个计划)。"""

    model_config = ConfigDict(extra="forbid")

    domains: List[str] = Field(..., min_length=1, description="待测绘域名列表")
    plan: str = Field("Basic", description="订阅计划:Basic / Pro / Ultra")
    modes: Optional[ScanModes] = Field(
        None,
        description="整批统一的探测方式(同一个计划 + 同一组开关);不传 = 跟随计划",
    )
    depth: str = Field(
        "normal",
        description="整批统一的扫描深度:normal / deep(见 POST /scan 的 depth)",
    )

    @field_validator("depth")
    @classmethod
    def _validate_depth(cls, value: str) -> str:
        return normalize_scan_depth(value)

    @field_validator("domains")
    @classmethod
    def _validate_domains(cls, values: List[str]) -> List[str]:
        # 归一化 + 去重(保持输入顺序),单个非法值直接让整批 422 —— 静默跳过会让
        # 调用方以为自己提交的域名都在扫,实际少了一部分。
        out: List[str] = []
        seen: set[str] = set()
        for raw in values:
            norm = normalize_domain(raw)
            if norm not in seen:
                seen.add(norm)
                out.append(norm)
        return out


class BatchScanAccepted(BaseModel):
    status: str = "accepted"
    plan: str
    jobs: List["ScanJobAccepted"] = Field(
        default_factory=list, description="每个域名对应的 job(顺序与请求一致)"
    )


class ScanJobAccepted(BaseModel):
    """POST /scan 响应:立即返回 job_id(毫秒级),客户端据 status 决定是否轮询。

    status="queued" 表示后台任务已启动,需轮询 GET /scan/{job_id};
    status="completed" 表示缓存 FRESH 命中秒回,可直接 GET 一次拿结果。"""

    job_id: str
    status: str          # queued / completed
    domain: str = ""
    plan: str = ""
    modes: Optional[ScanModes] = Field(
        None, description="本次实际执行的探测方式(勾了主动但计划没有主动档时会升级计划)"
    )
    plan_requested: Optional[str] = Field(
        None, description="请求里写的计划;与 plan 不同时说明被自动升级过(见 Pro)"
    )
    depth: str = Field(
        "normal",
        description=(
            "本次实际执行的扫描深度(1.1.10)。前端据此打「深度扫描」角标;"
            "深度档的预算变更明细见 /api/meta 的 depths"
        ),
    )


class ScanJobStatus(BaseModel):
    """GET /scan/{job_id} 响应:任务当前状态 + (完成时)结果。

    result 用 Union[ScanData, ProScanData, UltraScanData]:对象在运行时已有具体类型,
    序列化按实例类型选 schema,无歧义。status 状态机:queued → running → completed | failed。"""

    job_id: str
    domain: str
    plan: str
    status: str          # queued / running / completed / failed
    modes: Optional[ScanModes] = Field(
        None, description="本次实际执行的探测方式;前端的「仅主动 / 仅被动」角标读它"
    )
    plan_requested: Optional[str] = Field(
        None, description="请求的计划;与 plan 不同时说明被自动升级过"
    )
    depth: str = Field(
        "normal",
        description="本次实际执行的扫描深度(1.1.10):normal / deep",
    )
    created_at: str
    finished_at: Optional[str] = None
    from_cache: bool = Field(False, description="结果是否来自缓存 FRESH 命中(非本次新算)")
    degraded: Optional[bool] = Field(None, description="骨干源是否全挂(数据可能残缺)")
    sources: List[SourceHealth] = Field(default_factory=list, description="各数据源本次调用健康明细")
    error: Optional[str] = Field(None, description="失败原因(status=failed 时)")
    saved_path: Optional[str] = Field(None, description="结果已落盘的文件路径(实际扫描完成后)")
    elapsed_ms: Optional[int] = Field(None, description="任务实际执行耗时(毫秒)")
    result: Optional[Union[ScanData, ProScanData, UltraScanData]] = Field(
        None, description="扫描结果(status=completed 时)"
    )


# ==================== 元信息(给 WebUI / CLI 用) ====================


class PlanCapability(BaseModel):
    name: str
    title: str
    description: str
    features: List[str] = Field(default_factory=list)
    has_active: bool = Field(
        True,
        description=(
            "该计划是否含主动探测阶段(1.1.7)。前端据此在勾了主动却选了 Basic 时"
            "就地提示「将按 Pro 执行」,而不是等结果出来才发现计划被换了"
        ),
    )


class DepthCapability(BaseModel):
    """一个扫描深度档的说明(1.1.10)。给 WebUI 渲染"普通 / 深度"两个选项。"""

    name: str = Field(..., description="档位名:normal / deep")
    title: str = Field(..., description="展示名:普通扫描 / 深度扫描")
    description: str = Field("", description="一句话说明这个档做什么")
    features: List[str] = Field(
        default_factory=list,
        description="逐项变更(deep 档才有):`INVENTORY_MAX_RESOLVE 1200 → 5000`",
    )
    requires_active: bool = Field(
        False,
        description=(
            "该档的关键采集是否需要主动探测。为 True 时前端要在『只被动』组合上"
            "提示『这些项会跳过』,而不是让它们静默失效"
        ),
    )


class ApiMeta(BaseModel):
    name: str
    version: str
    plans: List[PlanCapability] = Field(default_factory=list)
    depths: List[DepthCapability] = Field(
        default_factory=list,
        description="可选扫描深度档(1.1.10)。前端弹窗据此渲染,避免把档位名写死在前端",
    )
    auth_required: bool = False
    rate_limit_per_minute: int = 0
    history_enabled: bool = False
    tls_enabled: bool = False
    limits: Dict[str, Any] = Field(default_factory=dict)


# 前向引用收尾(BatchScanAccepted 里的 "ScanJobAccepted")
BatchScanAccepted.model_rebuild()
