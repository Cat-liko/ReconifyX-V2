import sys
from functools import lru_cache
from pathlib import Path
from typing import List, Tuple

from pydantic import ValidationError, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def base_dir() -> Path:
    """数据与配置的基准目录 —— 一切相对路径都挂在它下面。

    为什么不直接用当前工作目录(CWD)
    --------------------------------
    这是 1.1.3 修的一类"静默换环境"的坑。打包成单文件 exe 之后,同一台机器上:

        双击 exe            → CWD = exe 所在目录      → 读 exe 旁边的 .env
        从"任务计划"启动     → CWD = %SystemRoot%\\System32 → 读不到 .env,data/ 写到 System32
        从快捷方式启动       → CWD = 快捷方式的"起始位置"

    三条路会得到三份不同的配置和三个不同的历史库,而且**没有任何地方报错** ——
    用户只会得出"我改了配置没生效"和"历史记录丢了"这两个结论,然后开始怀疑工具。

    基准目录固定成"exe 所在目录"(源码运行时是仓库根),上面三种启动方式就一致了。
    需要挪数据位置的人仍然可以用绝对路径覆盖 `HISTORY_DB_PATH` / `RESULT_DIR`。
    """
    if getattr(sys, "frozen", False):
        # PyInstaller 单文件:sys.executable 是 exe 自身(不是 _MEIPASS 临时目录)
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[2]


BASE_DIR = base_dir()


def default_tool_dir() -> Path:
    """便携包里的工具根目录:`<基准目录>/tools`。

    约定的目录布局(装工具的那套东西按它来放,程序按它来找)::

        D:\\Rx\\
          ReconifyX-1.1.5.exe
          tools\\bin\\subfinder.exe          ← 单文件工具,一个 exe 一个
          tools\\nmap\\nmap.exe              ← 自带数据文件的工具,整个目录留着
          tools\\spiderfoot\\sf.py
          tools\\py310\\Scripts\\python.exe
          data\\

    约定本身不是目的:**零配置**才是。把整个 ``D:\\Rx`` 拷到另一台机器上,启动
    预检照样能找齐工具;而把这些绝对路径写进 ``.env`` 的写法则一挪就全坏 ——
    "换台机器就认不出工具了,可它明明就在旁边"是最难自己排的一类问题。
    """
    return BASE_DIR / "tools"


def default_bin_dir() -> str:
    """单文件工具都放这里(自动作为 ``ADAPTER_BIN_DIR`` 的默认值)。"""
    return str(default_tool_dir() / "bin")


#: 必须 >= 1 的整数项。为什么要有这张表(1.1.4):
#:
#: 这些值一旦是 0,代码不会报错,而是走进一个**看起来在正常工作**的分支 —— 这是最坏的
#: 一种配置错误。三个具体例子:
#:
#:   - ``PROBE_CONCURRENCY_CAP=0`` → ``asyncio.Semaphore(0)`` → 每个探活任务的
#:     ``async with sem`` 永远等不到令牌 → 整次扫描**永久卡在 running**,超时机制
#:     也救不了(它管的是网络,不管信号量),用户只能看着进度条不动;
#:   - ``PROBE_TIMEOUT_SECONDS=0`` → 每个目标"立刻超时" → ``total_live=0``,
#:     报告读起来像"这个域没有活的服务器";
#:   - ``JOB_TTL_SECONDS=0`` → job 刚写完就过期 → 每次轮询都 404,界面提示
#:     "任务不存在或已过期",但后台其实扫完了。
#:
#: 三者都不抛异常、都有"业务正常"的假象。所以宁可启动时**拒绝启动**并把哪一项写错
#: 直接说出来 —— 静默夹到 1 也不行:那会把一次 5 分钟的扫描变成 8 小时,用户同样
#: 不知道为什么。
_POSITIVE_INTS: Tuple[str, ...] = (
    "PORT",
    "RATE_LIMIT_PER_MINUTE",
    "RATE_LIMIT_BURST",
    "BATCH_MAX_DOMAINS",
    "CACHE_MAXSIZE",
    "SOURCE_MAX_BYTES",
    "PROBE_CONCURRENCY_CAP",
    "PROBE_TLS_MAX_TARGETS",
    "AUDIT_CONCURRENCY_CAP",
    "TAKEOVER_CONCURRENCY_CAP",
    "JOB_STORE_MAXSIZE",
    "HISTORY_MAX_SCANS_PER_DOMAIN",
    "ADAPTER_MAX_CONCURRENCY",
    "ADAPTER_MAX_TARGETS",
    "ADAPTER_DNS_MEMORY_RETAIN_DAYS",
    "NAABU_TOP_PORTS",
    "NMAP_MAX_TARGETS",
    "WHATWEB_MAX_TARGETS",
    "WAFW00F_MAX_TARGETS",
    "GOWITNESS_MAX_TARGETS",
    "GAU_MAX_URLS",
    "KATANA_DEPTH",
    # 1.1.9 深度情报:0 会让"解析/画像/横幅"整层静默失效(表现为清单里全是 unchecked)
    "INVENTORY_MAX_RESOLVE",
    "INVENTORY_RESOLVE_CONCURRENCY",
    "INVENTORY_MAX_ROWS",
    "DEEP_MAX_IP_ENRICH",
    "DEEP_IP_CONCURRENCY",
    "DEEP_MAX_BANNER_HOSTS",
    "DEEP_MAX_BANNER_PORTS",
    "DEEP_MAX_SNMP_HOSTS",
    "DEEP_MAX_PTR",
    # 1.1.10 深度档(普通档的上限在 DEPTH_DEEP_* 里放大;0 会让"深度扫描"变浅)
    "DEPTH_DEEP_MAX_RESOLVE",
    "DEPTH_DEEP_RESOLVE_CONCURRENCY",
    "DEPTH_DEEP_MAX_ROWS",
    "DEPTH_DEEP_MAX_IP_ENRICH",
    "DEPTH_DEEP_IP_CONCURRENCY",
    "DEPTH_DEEP_MAX_BANNER_HOSTS",
    "DEPTH_DEEP_MAX_BANNER_PORTS",
    "DEPTH_DEEP_MAX_SNMP_HOSTS",
    "DEPTH_DEEP_MAX_PTR",
    "DEPTH_DEEP_MAX_PROBE_TARGETS",
    # 2.0 泛解析(0 会让"探测几个父域"变成"一个都不探",通配识别静默失效)
    "WILDCARD_SAMPLES",
    "WILDCARD_MAX_PARENTS",
    "DEPTH_DEEP_MAX_PARENTS",
    "DEPTH_DEEP_REFINE_PARENTS",
)

#: 必须 > 0 的浮点项(0 会让每一次探测/查询立刻超时,表现为"目标全灭")
_POSITIVE_FLOATS: Tuple[str, ...] = (
    "SOURCE_TIMEOUT_SECONDS",
    "PROBE_TIMEOUT_SECONDS",
    "PROBE_OVERALL_TIMEOUT_SECONDS",
    "DNS_TIMEOUT_SECONDS",
    "SUBDOMAIN_DNS_TIMEOUT_SECONDS",
    "TAKEOVER_DNS_TIMEOUT_SECONDS",
    "TLS_TIMEOUT_SECONDS",
    "ADAPTER_TIMEOUT_SECONDS",
    # 1.1.9
    "INVENTORY_RESOLVE_BUDGET_SECONDS",
    "DEEP_IP_BUDGET_SECONDS",
    "DEEP_INTERNETDB_TIMEOUT_SECONDS",
    "DEEP_WHOIS_TIMEOUT_SECONDS",
    "DEEP_BANNER_TIMEOUT_SECONDS",
    "DEEP_SNMP_TIMEOUT_SECONDS",
    # 1.1.10
    "DEPTH_DEEP_RESOLVE_BUDGET_SECONDS",
    "DEPTH_DEEP_IP_BUDGET_SECONDS",
    "DEPTH_DEEP_BANNER_TIMEOUT_SECONDS",
    "DEPTH_DEEP_SNMP_TIMEOUT_SECONDS",
    # 2.0 泛解析
    "WILDCARD_HIT_RATE",
    "WILDCARD_BUDGET_SECONDS",
    "DEPTH_DEEP_WILDCARD_BUDGET_SECONDS",
)

#: 这几项允许 0,但 0 有明确含义,不能当错误处理:
#:   - ``RESULT_MAX_FILES=0``  = 不清理结果目录(见 export_service.prune_results)
#:   - ``CACHE_TTL_SECONDS=0`` = 不用新鲜缓存,每次都现拉
#:   - ``ADAPTER_PROBE_TTL_SECONDS=0`` = 每次都重新探测工具可用性
_ZERO_MEANS_SOMETHING = frozenset(
    {"RESULT_MAX_FILES", "CACHE_TTL_SECONDS", "ADAPTER_PROBE_TTL_SECONDS"}
)


class Settings(BaseSettings):
    """全局配置。所有敏感项从环境变量 / .env 读取,严禁硬编码在业务逻辑中。"""

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        # 空值等于"没填"(1.1.4)。
        #
        # ``PORT=`` / ``HISTORY_ENABLED=`` 这种"把值清空,想回到默认"的写法在运维
        # 里太常见了。但 pydantic 会把空串当成"给了个空值"去做类型转换,于是
        # ``int("")`` 直接抛 ValidationError —— 而且这个异常发生在 import 期,
        # 连 ``reconifyx --help`` 都跑不出来,用户看到的是一段 pydantic 堆栈。
        # 打开这个开关后,空值退回字段默认值,行为符合直觉。
        env_ignore_empty=True,
    )

    # 项目元信息
    PROJECT_NAME: str = "ReconifyX"
    VERSION: str = "2.2.0"
    PLAN_BASIC: str = "Basic"

    # ==================== 服务运行(CLI / 容器 / 本地) ====================
    # 默认只监听回环:本工具会主动向目标发起探测,绝不应该在用户不知情时暴露到
    # 局域网/公网。要对外提供服务,必须显式改 HOST(此时强烈建议同时设 API_KEY)。
    HOST: str = "127.0.0.1"
    PORT: int = 8000
    LOG_LEVEL: str = "info"

    # 可选 API Key:非空时,所有"会对外发起探测"的端点都要求 X-API-Key 头。
    # 留空 = 不鉴权(适合本机单人使用)。绑定非回环地址时务必设置。
    API_KEY: str = ""
    # 每 IP 每分钟允许的 API 请求数(令牌桶)。仅约束 API,不约束静态页。
    # 目的是防止误把服务暴露出去后被当作免费代理刷爆,不是安全边界(真正的边界是 API_KEY)。
    RATE_LIMIT_PER_MINUTE: int = 240
    # 桶容量 = 允许的瞬时突发量(冷启动时一次最多放这么多请求进来)
    RATE_LIMIT_BURST: int = 60
    # 批量扫描接口单次最多接受的域名数
    BATCH_MAX_DOMAINS: int = 20

    # 缓存:fresh 窗口 12 小时 = 43200 秒(命中直接返回)
    CACHE_TTL_SECONDS: int = 12 * 60 * 60
    # stale 窗口:fresh 过期后仍可"先返回旧的+后台刷新"的最长存活期 = 7 天。
    # 超过此期才视同未命中、强制同步现拉。上游抖动 → 退化成"数据略旧"而非"接口失败"。
    CACHE_STALE_MAX_SECONDS: int = 7 * 24 * 60 * 60
    CACHE_MAXSIZE: int = 1024

    # ---- 免费被动子域名数据源(Basic 发现引擎)----
    # 单个源的 HTTP 超时(秒);任一源失败不影响其他源
    SOURCE_TIMEOUT_SECONDS: float = 12.0
    # 单源响应体上限:超过即判该源失败并如实上报 degraded,而不是把几十上百 MB
    # 的全量证书日志读进内存后再解析(证书透明度源对大域名会返回超大 JSON)。
    SOURCE_MAX_BYTES: int = 32 * 1024 * 1024
    # 本地自部署无网关限制:所有源并发跑完、各自受 SOURCE_TIMEOUT_SECONDS 单条超时约束,
    # 不再设整体墙钟截止,慢的增强源也自然跑完以收全结果。
    # crt.sh 证书透明度日志(无需 key,但后端偶发 502/超时,配重试)
    # certspotter 是热备,crt.sh 不必过度重试,以免拖慢骨干阶段
    CRTSH_URL: str = "https://crt.sh/"
    # 1.1.8 实测:对 crt.sh 连发 20 次请求,**13 次失败**(502 / 404 / 读超时交替)。
    # 失败率 2/3 意味着"重试 1 次"整体成功率只有 ~89%,而它是最重要的骨干源 ——
    # 一次 502 就会让整份子域清单缺一大块。加到 2 次(共 3 次尝试),成功率 ~96%,
    # 代价是最坏情况多等 1+2=3 秒,而且只在这两次都失败时才付。
    CRTSH_RETRIES: int = 2  # 首发失败后额外重试次数
    CRTSH_RETRY_BACKOFF: float = 1.0  # 重试间隔基数(秒),指数退避
    # CertSpotter 证书透明度日志(与 crt.sh 同类,做热备;匿名可用,配 key 限额更高)
    CERTSPOTTER_URL: str = (
        "https://api.certspotter.com/v1/issuances"
        "?domain={domain}&include_subdomains=true&expand=dns_names"
    )
    CERTSPOTTER_TOKEN: str = ""  # 可选:https://sslmate.com/certspotter/ 免费注册

    # ---- FOFA 第三方中转站(增强源:唯一能带出 IP+端口+指纹,补齐 assets)----
    # 这是借用的私人中转,非官方 API:稳定性/合规性不受我们控制,故设为"增强源"——
    # 它挂了不影响 degraded 判定(骨干仍是证书透明度),只是 assets 会退化为空。
    # 鉴权:密码 POST 到解锁页换取 mk_encrypt cookie(Max-Age=1h),故每次查询前重新登录。
    # 密码为敏感项,经环境变量 FOFA_PASSWORD 注入;留空则整个 FOFA 源自动禁用。
    FOFA_PASSWORD: str = ""
    FOFA_UNLOCK_URL: str = "https://fofx.hacktwohub.us/fofa-vip"       # 密码解锁页
    FOFA_QUERY_URL: str = "https://fofx.hacktwohub.us/function.php"    # 查询后端
    FOFA_PWD_FIELD: str = "pagepwd"   # 解锁表单的密码字段名
    FOFA_RESULT_SIZE: int = 100       # 单次查询取回条数(fofa_ts)
    # FOFA 瞬时抖动重试:中转站是三方 VPS,密集访问偶发 TCP 连不上(ConnectError)。
    # 只对"连接层"瞬时错误退避重试,不对 error=true / bad json 重试(那是稳定故障,重试无用)。
    FOFA_RETRIES: int = 1             # 连接层失败后额外重试次数
    FOFA_RETRY_BACKOFF: float = 0.8   # 重试间隔基数(秒),指数退避
    # FOFA 去噪:domain= 是模糊命中,常混入别人拿本域当反代/DNS 后缀拼出的脏数据
    # (如 aaa.bbb.chinaoct.com.example.com)。子域层级超过此值视为拼接噪声,丢弃。
    FOFA_MAX_SUB_DEPTH: int = 5

    # ==========================================================================
    # 被动数据源冗余(1.1.1)
    #
    # 为什么要把源从 3 个加到 15 个:ASM 的漏报几乎全部来自"单一数据源覆盖不全"。
    # 每个源都有自己看不见的资产 —— crt.sh 只看公开 CT 日志、Hackertarget 只看
    # 它自己的历史解析、Shodan 只看被它扫到过的 IP、Wayback 只看被爬过的页面。
    # 所以"多源并集"是唯一可靠的覆盖策略,冗余本身就是功能。
    #
    # 代价被三项设计压住:
    #   1) 全部并发,且整组只共享一份墙钟预算(PASSIVE_EXTRA_BUDGET_SECONDS),
    #      不会因为某一个源在滴数据就把一次 Basic 拖到几十秒;
    #   2) 单源失败只影响它自己 —— 而且新源**一个都不在骨干名单里**(骨干仍是
    #      crt.sh / CertSpotter),所以它们挂了不会把整次扫描判成 degraded;
    #   3) 需要 key 的源没配 key 就直接跳过(记 skipped,不算失败)。
    #
    # auto = 默认集启用:免 key 且当前可用的源全跑;需要 key 的源没 key 就静默跳过;
    #        少数"确定性不可用"的源(anubis / threatminer)默认关,点名可开;
    # none = 只保留 1.0 的那三个源;逗号清单 = 只跑点名的几个。
    PASSIVE_EXTRA_SOURCES: str = "auto"
    # 单源最多采纳多少条主机名。某些源对"泛解析"域名会返回几万条,
    # 不设这道闸会把一次 Basic 扫描撑成 MB 级 JSON。
    PASSIVE_MAX_RESULTS_PER_SOURCE: int = 3000
    # 冗余源的**共享**墙钟预算(秒)。单看每个源都有自己的 SOURCE_TIMEOUT_SECONDS,
    # 但十几个源里只要有一个在滴数据,一次 Basic 就会被它拖到几十秒 —— 而
    # "多几个源"绝不该让扫描变慢一个数量级。超预算的源按"超时"记账并取消,
    # 已经回结果的照常合并(它们本来就是可选的增强)。
    PASSIVE_EXTRA_BUDGET_SECONDS: float = 20.0
    # ---- 429 冷却(1.1.2)----
    # 上游回 429 时通常带 `Retry-After: 600`,意思是"十分钟内别来"。以前我们只记一句
    # "rate-limited" 就结束,下一次扫描照样敲门 —— 日更监控跑一周就被封死。
    # 打开后:被限流的源进入冷却期,期间直接跳过并在报告里写明"还要等多久"。
    PASSIVE_COOLDOWN_ENABLED: bool = True
    # 上游没给 Retry-After 时的默认冷却(秒)。
    PASSIVE_COOLDOWN_SECONDS: float = 900.0
    # 冷却上限(秒)。Retry-After 理论上可以很大,一个源被锁 24 小时只会让用户
    # 觉得"这源坏了"然后把整层冗余关掉。上限是为了给出"最多等多久"这个可预期的承诺。
    PASSIVE_COOLDOWN_MAX_SECONDS: float = 21600.0
    # 冷却状态文件。留空 = 与 HISTORY_DB_PATH 同目录的 source_state.json。
    # 它必须跨进程活着(所以不能放临时目录),但也随时可以删 —— 删掉只是"忘了谁在冷却"。
    PASSIVE_STATE_PATH: str = ""

    # ---- 免 key 冗余源(默认全开)----
    # Hackertarget:免费额度小(约 50 次/天)但会同时给出 host,ip,性价比高
    HACKERTARGET_URL: str = "https://api.hackertarget.com/hostsearch/?q={domain}"
    # AlienVault OTX 被动 DNS(开源情报库里最全的免费被动 DNS 之一,分页 500/页)
    # ⚠️ 匿名访问已被 OTX 关闭(实测固定返回 429 "Anonymous access ... limited"),
    # 所以这个源**必须有 key 才会跑**。key 免费:https://otx.alienvault.com/ → Settings。
    OTX_URL: str = "https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
    OTX_API_KEY: str = ""
    OTX_MAX_PAGES: int = 2
    # urlscan.io 历史扫描结果(能看到别人扫过的页面 → 域名 + IP)
    URLSCAN_SEARCH_URL: str = "https://urlscan.io/api/v1/search/"
    # 1.1.8 实测:匿名检索的 size 被服务端**硬截断到 100**(传 1000 也只回 100 条,
    # 且 has_more=false、只覆盖最近 30 天)。写 1000 只是白拉 100 KB 流量。
    URLSCAN_MAX_RESULTS: int = 100
    # Wayback CDX:从"被归档过的 URL"里反推主机名,是 CT 之外最独立的旁路证据
    WAYBACK_CDX_URL: str = "https://web.archive.org/cdx/search/cdx"
    WAYBACK_MAX_RESULTS: int = 2000
    # 1.1.8:IA 侧在大规模维护(实测 `Internet Archive: Temporarily Offline`,连
    # limit=20 的最小请求也 503),而这个源的 timeout_mult 原本是 1.5 —— 12s×1.5=18s,
    # 每次扫描都为一条"超时"红色 health 白等 18 秒。它的超时单独压到 8 秒:
    # 真能出数据的时候,CDX 响应从来不是慢的。
    WAYBACK_TIMEOUT_SECONDS: float = 8.0
    # ThreatMiner(免费、无需 key;服务端偶发 5xx,失败只影响它自己)
    # 1.1.8 实测:连续两次 15 秒读超时(api.threatminer.org 不可达),零产出。
    # 它已经是 default_enabled=False;超时也从 12s 压到 6s —— 上游真回来时再来一次就行。
    THREATMINER_TIMEOUT_SECONDS: float = 6.0
    THREATMINER_URL: str = "https://api.threatminer.org/v2/domain.php"
    # Anubis(jldc.me):老牌免费源,覆盖面不错但可用性一般
    ANUBIS_URL: str = "https://jldc.me/anubis/subdomains/{domain}"
    # RapidDNS:对国内域名覆盖尤其好;没有官方 API,走 HTML 表格解析
    RAPIDDNS_URL: str = "https://rapiddns.io/subdomain/{domain}"
    # subdomain.center(1.1.8 新增):keyless、JSON 数组、单次硬上限 500 条、1~13 秒。
    # 实测产出比现有 6 个 keyless 源之和还多(cloudflare.com 一次 500 条),但**500 是
    # 截断值**,不能当完整性判据 —— 所以它不进 `_BACKBONE_SOURCES`。
    SUBDOMAIN_CENTER_URL: str = "https://api.subdomain.center/?domain={domain}"
    SUBDOMAIN_CENTER_CAP: int = 500

    # ---- 需要 API key 的冗余源(没配 key 自动跳过)----
    SHODAN_DNS_URL: str = "https://api.shodan.io/dns/domain/{domain}"
    # Shodan 的 /dns/domain 一页约 100 条,`more` 为真才值得翻;免费 key 额度很紧。
    SHODAN_MAX_PAGES: int = 2
    SECURITYTRAILS_URL: str = "https://api.securitytrails.com/v1/domain/{domain}/subdomains"
    SECURITYTRAILS_MAX_PAGES: int = 2
    VIRUSTOTAL_SUBDOMAINS_URL: str = "https://www.virustotal.com/api/v3/domains/{domain}/subdomains"
    VIRUSTOTAL_MAX_PAGES: int = 2
    # ProjectDiscovery Chaos 数据集 API(免费 key,覆盖他们的公开 bug bounty 资产库)
    CHAOS_DNS_URL: str = "https://dns.projectdiscovery.io/dns/{domain}/subdomains"
    BINARYEDGE_URL: str = "https://api.binaryedge.io/v1/query/domain/{domain}"

    # 深度测绘(host/search)翻页控制 —— 预留给 Pro / Ultra,Basic 不使用
    SEARCH_MAX_PAGES: int = 1
    SEARCH_PAGE_SIZE: int = 100

    # ==================== Pro 计划:高并发探活 + 邮件安全审计 ====================
    PLAN_PRO: str = "Pro"
    # 探活并发上限。注意:全程 asyncio 协程,不是线程。实际并发 = min(目标数, 此上限),
    # 即"按发现的子域名数量动态收敛,但绝不超 120",避免小域名也开满 120 个空信号量。
    PROBE_CONCURRENCY_CAP: int = 120
    PROBE_TIMEOUT_SECONDS: float = 8.0
    # 单目标探活的整体墙钟上限(秒)。httpx 的 timeout 是"每次读"的超时,
    # 一个持续滴水的服务端可以让单个目标占住并发槽位远超该值;这里再加一道总闸。
    PROBE_OVERALL_TIMEOUT_SECONDS: float = 12.0
    # 单目标最多读取的响应体字节数。旧实现用 client.get() 把整个响应体收进内存
    # 再切片(实测一个 20 MiB 的畸形页面会被完整下载,1000 目标即 GB 级流量)。
    # 改为流式读:读满此上限立即断开,只保留够做 title/指纹匹配的头部。
    PROBE_READ_MAX_BYTES: int = 64 * 1024
    # 单次 Pro 请求最多探活的目标数,兜底防止超大域名(上万子域)把单请求拖垮。
    # 超出部分由 probe_complete=False 如实告知"只覆盖了前 N 个",不假装全覆盖。
    PRO_MAX_PROBE_TARGETS: int = 1000
    # 进入 live_assets 的状态码白名单。刻意比规格的"200/301/302"更宽:
    # 401/403 在 ASM/红队里是高价值命中(有服务但需授权 = 最佳打点),不该被当死资产丢弃。
    PROBE_LIVE_STATUS_CODES: set[int] = {200, 301, 302, 401, 403}

    # ---- 邮件伪造风险审计(SPF / DMARC)----
    # 全部使用 dns.asyncresolver 异步解析,DNS 查询与 HTTP 探活并行不互相阻塞
    DNS_TIMEOUT_SECONDS: float = 5.0
    # SPF 触发 DNS 查询的机制数超过此值 → RFC 7208 permerror,SPF 整体静默失效(可伪造)
    SPF_MAX_DNS_LOOKUPS: int = 10
    # SPF 中被视为"过大"的 ip4 CIDR 前缀:前缀 <= 此值(如 /8 /16)即授权范围过宽
    SPF_LARGE_CIDR_PREFIX: int = 16

    # ---- 全子域邮件审计(Pro 核心卖点:发现后对所有子域并发查 SPF)----
    # 审计扇出并发上限。比探活的 120 保守:DNS 扇出打的是目标域权威 NS,过猛易触发限速。
    # 实际并发 = min(子域数, 此上限),按发现的子域数量动态收敛,绝不空转开满。
    AUDIT_CONCURRENCY_CAP: int = 50
    # 单次 Pro 请求最多审计的子域数,兜底防止超大域(上万子域)把 DNS 扇出拖垮。
    # 与探活目标数对齐(两条并行支线覆盖同一批子域);超出部分由
    # audit_complete=False 如实告知,不假装全覆盖。
    PRO_MAX_AUDIT_TARGETS: int = 1000
    # 单目标域速率收敛:每个探活/审计请求发出前 random.uniform(0, 此值) 抖动,
    # 打散整批扇出的突发特征,降低 WAF / 权威 NS 因瞬时爆量限速或封禁本机 IP 的概率。
    PER_TARGET_JITTER_SECONDS: float = 0.15
    # 子域扇出的单条 DNS 超时:比主域审计的 DNS_TIMEOUT_SECONDS 更短。扇出量大,
    # 单条不能等太久,否则少数慢查询会把整体预算吃光,拖垮已能完成的大多数。
    SUBDOMAIN_DNS_TIMEOUT_SECONDS: float = 3.0

    # ==================== Ultra 计划:子域名接管(Subdomain Takeover)风险检测 ====================
    # Ultra = Pro 全量能力(发现 + 探活 + 全域邮件审计)+ 子域名接管风险检测(差异化卖点)。
    # 接管检测两条信号并行:
    #   1) CNAME 链解析:子域是否 CNAME 指向第三方托管服务(S3/GitHub Pages/Azure/Heroku…)。
    #   2) HTTP 正文指纹:对已探活抓取的正文做"未认领/悬空"指纹匹配(如 NoSuchBucket、
    #      "There isn't a GitHub Pages site here"、"Fastly error: unknown domain")。
    # 关键:正文指纹的最强信号恰恰在 404/500 等非存活状态码上,故 Ultra 探活必须保留这些
    # 正文用于指纹匹配(collect_body),而非像 Pro 那样直接丢弃。
    PLAN_ULTRA: str = "Ultra"
    # CNAME 扇出并发上限。与审计一样对权威 NS 保守,避免扇出爆量触发限速。
    # 实际并发 = min(子域数, 此上限)。
    TAKEOVER_CONCURRENCY_CAP: int = 50
    # 单次 Ultra 请求最多做接管检测的子域数,与探活/审计目标数对齐(护栏超大域)。
    ULTRA_MAX_TAKEOVER_TARGETS: int = 1000
    # 接管检测单条 CNAME 查询超时:扇出量大,单条不能等太久(镜像 SUBDOMAIN_DNS_TIMEOUT_SECONDS)。
    TAKEOVER_DNS_TIMEOUT_SECONDS: float = 3.0
    # CNAME 链最多跟随的跳数,防御 CNAME 环 / 超长链把单目标预算吃光。
    TAKEOVER_MAX_CNAME_HOPS: int = 10
    # 探活正文用于指纹匹配时,最多保留的字符数。接管指纹都在页面头部,截断足够且限制内存
    # (1000 目标 × 此值 ≈ 数 MB 上限),避免畸形大页面塞爆响应体内存。
    TAKEOVER_BODY_MAX_CHARS: int = 8192

    # ==================== 异步任务(job)生命周期 ====================
    # 异步扫描(轮询)把长扫描拆成快 POST + 快 GET。job 完成后在 store 里保留此窗口供轮询,
    # 过期 GET 返 404(客户端据此判失败/重试)。太短客户端来不及轮询,太长内存堆积。
    JOB_TTL_SECONDS: int = 600
    # job 存储上限。1000 目标 Ultra 结果 ~4-12MB,256 条封顶约 1-3GB;超限按 created_at 淘汰最老。
    JOB_STORE_MAXSIZE: int = 256
    # 结果落盘目录:每次扫描完成自动把结果 JSON 保存到本地此目录(相对项目根)。
    RESULT_DIR: str = str(BASE_DIR / "res")
    # job 结果 JSON 单文件上限:超出则不落盘(只在内存/JOB_STORE 里留一份),
    # 避免超大域一次扫描就写出几十 MB 文件。落盘失败不影响扫描结果本身。
    RESULT_MAX_BYTES: int = 8 * 1024 * 1024
    # 结果目录最多保留多少个文件(0 = 不清理)。超出后按修改时间删最旧的。
    #
    # 为什么需要:原先是"只写不删"。日更 100 个域跑一年 ≈ 3.6 万个文件、几个 GB,
    # 而 JOB_TTL 只有 10 分钟 —— 也就是说**磁盘一直在长,但网页上早就打不开了**。
    # 真正的价值只有最近那几次(历史对比靠 SQLite 快照,不靠这些 JSON)。
    # 只删严格符合本工具命名规则的文件,res/ 里用户自己放的东西不动。
    RESULT_MAX_FILES: int = 200

    # ==================== DNS 情报(所有计划共享) ====================
    # 主域的 A/AAAA/NS/MX/TXT/CAA/SOA 记录。与 discover 完全并发,墙钟几乎不增加。
    # 这些记录是资产归属、邮件路由、云厂商识别的第一手证据,比子域名列表更"结构性"。
    DNS_INTEL_ENABLED: bool = True
    # 单类记录最多保留多少条(防畸形域返回上千条 TXT 把响应撑大)
    DNS_MAX_RECORDS: int = 40
    # 单条记录字符串最大长度(TXT 可能是超长拼串 / DKIM 公钥)
    DNS_MAX_RECORD_CHARS: int = 512

    # ==================== TLS 证书情报(Pro / Ultra) ====================
    # 对存活资产的 https 端点额外做一次 TLS 握手,取证书主体/签发者/有效期/
    # 是否通过系统信任库验证。过期证书、自签证书、域名不匹配都是 ASM 的高价值信号。
    PROBE_TLS_ENABLED: bool = True
    # 单次扫描最多做多少个 TLS 握手:一次握手 = 一次额外的 TCP+TLS,成本约等于
    # 一次 HTTP 请求。上限把"证书情报"的成本钉死,不随超大域线性增长。
    PROBE_TLS_MAX_TARGETS: int = 200
    TLS_TIMEOUT_SECONDS: float = 6.0
    # 自定义 CA 包(企业代理 / 自建 PKI 场景)。留空时优先用 certifi,再退回系统信任库。
    # certifi 是 httpx 的传递依赖,几乎总在;系统信任库在部分 Linux 容器里可能是空的。
    TLS_CA_BUNDLE: str = ""
    # 证书剩余天数低于此值 → 打"即将过期"告警
    TLS_EXPIRY_WARN_DAYS: int = 30

    # ==================== 安全响应头审计(Pro / Ultra) ====================
    # 纯 CPU:对探活已经拿到的响应头做 HSTS/CSP/X-Frame-Options/... 判定,零额外网络成本。
    SECURITY_HEADERS_ENABLED: bool = True
    # 浏览器侧低等级缺失项(Referrer-Policy / Permissions-Policy)只记 Info,
    # 在报告里降噪;设为 False 则连这些 Info 也一起省略。
    SECURITY_HEADERS_INCLUDE_INFO: bool = True

    # ==================== 扫描历史与差异对比 ====================
    # 每完成一次真实扫描就把"指纹摘要 + 子域名清单"记进本地 SQLite。
    # 有了历史才能回答 ASM 最关心的那个问题:这一次比上一次多了/少了什么。
    HISTORY_ENABLED: bool = True
    HISTORY_DB_PATH: str = str(BASE_DIR / "data" / "reconifyx.db")
    # 每个 (domain, plan) 组合最多保留多少次历史扫描(超出按时间淘汰最老)
    HISTORY_MAX_SCANS_PER_DOMAIN: int = 50

    # ==========================================================================
    # 外部工具适配层(1.1.0)
    #
    # 定位:在 Basic / Pro / Ultra 外面加一层"翻译官",把成熟开源 ASM 工具
    # (subfinder / amass / dnsx / tlsx / httpx / naabu / nmap / whatweb / nuclei …)
    # 的产出翻译成 ReconifyX 已有的 schema。
    #
    # 设计文档:docs/ADAPTERS.md(为什么这么设计、每个工具的坑、测试策略)
    # 管线里只增加"调用适配器并合并结果"的接线,评分与编排一行不改。
    #
    # 所有开关默认值的取舍原则:**装了就能用,没装零成本,主动扫描必须显式打开**。
    # ==========================================================================

    # 适配层总开关。设为 false 时,扫描输出与 1.0 **完全一致**(enrichment 为 null),
    # 这也是回归测试的不变量。
    ADAPTERS_ENABLED: bool = True

    # 路线模式:
    #   passive = 被动(第三方数据源) + DNS 解析档。
    #   both    = 再加上主动(TCP/UDP 直连目标)。默认 —— 但主动还要过下面
    #             "授权范围"那道闸,装了工具也不会对没授权的域名发包。
    #   active  = 只跑主动(一般不用;调参时有用)
    #   none    = 全部关闭(等价 ADAPTERS_ENABLED=false,但保留 enrichment 结构)
    ADAPTER_ROUTE: str = "both"

    # 工具白名单。`auto` 或留空 = "装了就跑,没装就当没配"。
    # 写成逗号清单(如 `subfinder,amass`)则只跑这几个 —— 此时"点名了却没装"会在
    # notes 里明确告知,因为那是配置错误而不是"没装就跳过"。
    ADAPTER_PASSIVE_TOOLS: str = "auto"
    # DNS 档白名单(dnsx 只有一个成员)。1.1.4 之前它**没有任何代码读取** ——
    # 文档给出的"零 DNS 静默"配方(route=passive + 这里留空)照做之后 dnsx 照跑。
    # 现在它与另外两条同语义,只有一个例外:空值在这里表示**全禁用**。
    # 理由是 DNS 档属于 passive 路线、没有别的关法,而文档承诺的核心用法正是
    # "把它留空就彻底静默"(见 docs/ADAPTERS.md 与 .env.example)。
    ADAPTER_DNS_TOOLS: str = "auto"
    ADAPTER_ACTIVE_TOOLS: str = "auto"
    # 黑名单(优先级高于白名单)。临时关掉某个爱出问题的工具时用。
    ADAPTER_DISABLED_TOOLS: str = ""

    # ---- 成本上限(每一条都对应一个会随目标数量增长的动作) ----
    # 单个适配器的墙钟上限(秒)。1.1.8 起每个适配器都声明自己的 timeout(见各 *_adapter.py),这里的值只是兜底。
    ADAPTER_TIMEOUT_SECONDS: float = 120.0
    # stdout 上限。超了立即 kill 并把 truncated=true(不是"先收完再判大小")。
    ADAPTER_MAX_OUTPUT_BYTES: int = 32 * 1024 * 1024
    # 同时跑几个适配器。每个是一个独立进程:开太多会在低配机器上把 CPU 与句柄
    # 打满,而且那一瞬间的出站特征非常"扫描器"。4 是"够快又不显眼"的折中。
    ADAPTER_MAX_CONCURRENCY: int = 4
    # 喂给批量工具(httpx / naabu / nuclei)的目标数上限
    ADAPTER_MAX_TARGETS: int = 2000
    # 外部工具能带来的新增子域名上限。超出按字母序取前 N(随机截断会毁掉 diff)
    ADAPTER_MAX_NEW_SUBDOMAINS: int = 5000
    # 子域层级上限:超过判为第三方数据源拼出来的垃圾(如 a.b.c.d.example.com)
    ADAPTER_MAX_SUB_DEPTH: int = 6
    # 单个主机最多保留多少个技术指纹 / URL
    ADAPTER_MAX_PRODUCTS_PER_HOST: int = 40
    ADAPTER_MAX_URLS_PER_HOST: int = 20
    # 工具定位 + 版本指纹的缓存秒数。太短会让每次扫描都 exec 十几次 -version。
    ADAPTER_PROBE_TTL_SECONDS: int = 300

    # ---- 主动扫描总闸与速率 ----
    # 默认开。但"开"不等于"随便打":真正的闸是下面那个授权范围(ADAPTER_ACTIVE_SCOPE)。
    # 1.1.7 起这里只剩一层含义明确的开关:**这台机器上允不允许发主动包**。
    # "这个域归不归他管"不再由清单回答,改由每一次扫描的显式勾选回答(见下)。
    #
    # 1.1.3 起它管的是**全部主动发包**,不只是外部工具:置 false 之后,Pro/Ultra
    # 的探活(HTTP)、TLS 握手、接管正文抓取也会停 —— 之前它们绕过了这个开关,
    # 导致"主动扫描关了却仍在发 HTTP"。DNS 查询不受它约束(见 scope.py)。
    ADAPTER_ACTIVE_ENABLED: bool = True
    # 主动扫描的目标范围。四档:
    #   consent   = **逐次确认**(1.1.7 起的默认):不校验域名清单,是否允许向目标发包
    #               完全由这一次扫描的 `modes.active` 决定 —— 网页上就是那个
    #               「主动探测」勾选框,命令行是 `--mode active|both`。
    #               为什么换掉 allowlist:那份清单是"授权"的代理指标,而真正的授权
    #               本来就发生在**人对某一次扫描点头**的那一刻。把代理指标做成配置项,
    #               代价是每加一个自家域名都要改配置、重启、再祈祷没写错后缀 ——
    #               于是所有人最后都把它改成 `any`,授权判断形同虚设。
    #               换成逐次确认之后,"要不要打这个域"这个问题每一次都会被真的问一遍。
    #   allowlist = 只打 ADAPTER_ACTIVE_ALLOWLIST 里的域(1.1.6 及之前的默认)
    #   off       = 一律不发 HTTP/TCP(即使 ADAPTER_ACTIVE_ENABLED=true)。DNS 查询照旧
    #   any       = 同上但不校验目标 —— 与 consent 的区别是它连"每次确认"都不要,
    #               适合无人值守的批量任务。**只有在你已获得书面授权时才用**
    ADAPTER_ACTIVE_SCOPE: str = "consent"
    # **只在 ADAPTER_ACTIVE_SCOPE=allowlist 时生效**(1.1.7 起默认走 consent,不再查它)。
    # 授权的目标域(逗号分隔)。匹配规则是"按标签的后缀匹配":
    # 写了 example.com 就同时覆盖 a.example.com,但绝不覆盖 badexample.com。
    # 另外 *_TEST_TLDS 里的保留域(.test / .example / .invalid / .localhost)
    # 永远放行 —— 它们按 RFC 2606/6761 保留,不属于任何人,扫它们无害。
    # 想让"授权"回到静态清单(例如给无人值守的批量任务固定边界),把它写成
    # ADAPTER_ACTIVE_SCOPE=allowlist 再把域名加进来,或用 CLI:
    #   reconifyx scan <域名> --authorize <域名>   (--authorize 会自动切到 allowlist)
    ADAPTER_ACTIVE_ALLOWLIST: str = (
        "scanme.nmap.org,scanme.sh,example.com,example.net,example.org"
    )
    # 传给 naabu / httpx / katana / nuclei 的每秒请求数上限
    ADAPTER_ACTIVE_RATE_LIMIT: int = 50
    # 安全模式:拒绝 root-only 与高噪声用法(SYN 扫描 / ICMP 反查)。
    # 关掉它之前请先读 docs/ADAPTERS.md §12 —— 那是"把自家出口 IP 打黑"的那条路。
    ADAPTER_SAFE_MODE: bool = True
    # 允许需要 root / 管理员权限的主动工具(SYN 扫描、Sn1per)
    ADAPTER_ALLOW_ROOT_ACTIVE: bool = False

    # ---- 重合功能替换 ----
    # true 时:若某个 passive 子域名适配器**已就绪**(二进制存在 + 版本指纹通过),
    # 则跳过内置的 crt.sh / CertSpotter / FOFA,子域清单完全由适配器提供。
    # 收益是暴露面收敛(三个第三方请求 → 一个聚合器进程);风险是"适配器全挂则清单为空",
    # 所以只在就绪探测通过时才跳过,且跳过会把 degraded 置回 true(绝不假装扫完)。
    ADAPTER_REPLACE_BUILTIN_SUBDOMAINS: bool = False

    # ---- 启动预检(1.1.5)----
    # 每次进主系统之前先探测一遍外部工具(能不能跑、什么版本、缺什么),
    # 结果打印在启动横幅上方。默认开:一个"装了但跑不起来"的工具不会自己报错,
    # 它只是永远不产出,报告里看起来和目标本身就没有这些东西一模一样。
    # 关掉它只是为了极端省时的场合(批量任务在同一秒里反复起进程);关掉之后
    # 扫描仍然能用,只是"能不能用"要等到第一次真正调用才暴露。
    PREFLIGHT_ENABLED: bool = True
    # 单工具的版本探测超时(秒)。探测失败一律当"没装",绝不拖住启动。
    PREFLIGHT_PROBE_TIMEOUT_SECONDS: float = 10.0
    # 预检结果缓存多久(秒)。
    #
    # 为什么要缓存:探测要真的执行每个工具一次,其中 SpiderFoot 要 2.7 秒
    # (Python 框架 import)。整段预检因此约 3 秒 —— 每次双击都付这个钱太贵。
    # 缓存条目按"二进制路径 + 大小 + 修改时间"校验:换了/升级了某个工具,那一行
    # 自动失效重新探测;**没装上的工具不进缓存**(它们本来就便宜,一个 which 就完了)。
    # 0 = 不缓存(每次都重新探测,相当于每次都预热)。
    PREFLIGHT_CACHE_TTL_SECONDS: int = 21600

    # ---- 工具路径 ----
    # 额外工具目录,会被**前置**到子进程的 PATH(便携版工具解到某目录时用)。
    # 留空时自动使用 `<基准目录>/tools/bin` —— 便携包里工具就装在 exe 旁边,
    # 用户什么都不用配(见 `default_bin_dir()`)。
    ADAPTER_BIN_DIR: str = ""
    # Python 解释器,给"入口是 .py 而不是 .exe"的工具用(目前只有 SpiderFoot 的 sf.py)。
    #
    # 为什么必须能配:打包成单文件 exe 之后 `sys.executable` 是 **exe 自己**,
    # 拿它去跑 `sf.py` 等于 `ReconifyX.exe C:\...\sf.py`,必然失败。1.1.4 之前
    # spiderfoot 适配器就是这么写的,所以它在打包版里**从来没有真正跑起来过**
    # ——诊断信息只会说"工具没有产出"。留空时按下面的顺序自动找:
    # `<基准目录>/tools/py310/Scripts/python.exe` → `<基准目录>/tools/py310/python.exe`
    # → 源码运行时的 sys.executable → PATH 上的 python。前两种分别覆盖 venv 与完整
    # Python 运行时；2.2.0 的全量便携包用后者，因此换盘符/目录后仍能启动 SpiderFoot。
    PYTHON_BIN: str = ""
    # 单项二进制覆盖,专治同名冲突。`httpx` 是最典型的:Python 的 httpx 包也会在
    # PATH 上装一个 httpx.exe,而 ProjectDiscovery 的 httpx 才是我们要的。
    SUBFINDER_BIN: str = ""
    AMASS_BIN: str = ""
    ASSETFINDER_BIN: str = ""
    FINDOMAIN_BIN: str = ""
    DNSX_BIN: str = ""
    TLSX_BIN: str = ""
    HTTPX_BIN: str = ""
    NAABU_BIN: str = ""
    NMAP_BIN: str = ""
    WHATWEB_BIN: str = ""
    WAFW00F_BIN: str = ""
    KATANA_BIN: str = ""
    NUCLEI_BIN: str = ""
    SUBJACK_BIN: str = ""
    GAU_BIN: str = ""
    THEHARVESTER_BIN: str = ""
    SPIDERFOOT_BIN: str = ""
    GOWITNESS_BIN: str = ""
    SN1PER_BIN: str = ""

    # ---- 各工具自己的细项 ----
    # naabu:true = 只用 Shodan InternetDB(一个包都不打目标),false = 真端口扫描。
    # 这是本层唯一一个"同一个工具、两种曝光面"的开关,所以单独给一项。
    NAABU_PASSIVE_ONLY: bool = True
    NAABU_TOP_PORTS: int = 100
    NAABU_EXCLUDE_CDN: bool = True
    # nmap:每次扫描最多对多少个目标做服务版本探测(-sV 很慢,每个开放端口要多次探测)
    NMAP_MAX_TARGETS: int = 10
    # whatweb:每个目标要发十几次探测请求,是最贵的一个
    WHATWEB_MAX_TARGETS: int = 12
    # wafw00f:对每个目标会发若干次"带恶意 payload"的探测,而且严格串行
    WAFW00F_MAX_TARGETS: int = 15
    # katana 爬取深度
    KATANA_DEPTH: int = 2
    # gau 单次最多收多少条历史 URL
    GAU_MAX_URLS: int = 2000
    # theHarvester 的数据源(必须显式给,它没有默认源列表)
    THEHARVESTER_SOURCES: str = "crtsh,certspotter,otx,urlscan,hackertarget"
    # SpiderFoot 要跑哪几个模块。**必须是逗号分隔的模块名**,不要留空。
    #
    # 为什么不用 `-u passive`(1.1.6 实测):那个参数在 SpiderFoot 里的意思是
    # "这个用例",不是"一个包都不打目标"。实测它启用了 **172 个模块**,其中
    # sfp_spider(爬站)、sfp_portscan_tcp(端口扫描)、sfp_tool_nmap(真跑 nmap)、
    # sfp_dnsbrute(子域爆破)全在里面 —— 一个对外声明"被动"的适配器在主动扫目标,
    # 而且 4 分钟都跑不完,最后以超时结束、什么都没有。
    #
    # 默认两个的实测耗时:15~16 秒(主要是 SpiderFoot 自己的退出等待,不是网络)。
    #
    # **不要默认加 sfp_crt**。它是免费模块里唯一真正能出子域的,但它会给 crt.sh 上的
    # **每一张证书**单独抓详情(`/…?d=<id>`),实测单张 15 秒;一个证书多一点点的
    # 域名就是几分钟,最后撞上 180 秒超时、一条产出都没有 —— 用户看到的就是
    # "spiderfoot 接不上"。要它的话显式加上,并同时调大 ADAPTER_TIMEOUT_SECONDS。
    #
    # 一旦配了这三个之外的模块,适配器的路线会**自动变成主动**,从而走 §18 的授权闸
    # —— 曝光面必须如实声明,不然闸门就是错的。
    SPIDERFOOT_MODULES: str = "sfp_dnsresolve,sfp_hackertarget"
    # ---- Sherlock(用户名 → 社交平台账号)----
    # 1.1.8 新增。它回答的问题和其它工具不同:别的工具找"这台机器在哪",
    # 它找"这个**名字**在哪些平台已经被人占了"。
    #
    # 为什么一个域名扫描器需要它
    # --------------------------
    # ASM 的资产清单只覆盖技术面。品牌面同样是暴露面:如果 `example` 这个用户名
    # 在 GitHub / Telegram / YouTube 上已经被别人注册,那可以拿它做钓鱼、做假客服、
    # 做冒名仓库 —— 而这些都不会出现在任何一台服务器上。1.1.8 之前这一整块是空的。
    #
    # 它**不是**"确认这些账号是攻击者的":Sherlock 只能回答"这个用户名在这个平台
    # 存在",不能回答"归谁所有"。所以报告里的措辞是"已存在",不是"冒用"。
    #
    # 用户名从哪来:留空 = 从域名自动推导(取注册域的第一个标签,
    # `www.example.co.uk` → `example`)。也可以写死:`SHERLOCK_USERNAMES=example,exmpl`。
    # 支持 `{domain}` 占位符。
    SHERLOCK_USERNAMES: str = ""
    # 查哪些平台。**必须是 Sherlock data.json 里的站名**(大小写敏感),写错任何一个,
    # Sherlock 会整体报 "Desired sites not found" 然后一个都不查 —— 所以默认这组
    # 是逐条核对过的,不要随手改。留空 = 全量 480 个站(几分钟,且大量 429)。
    #
    # 挑这 16 个的理由:品牌冒用的常见落点是社交/代码托管,而不是小众论坛。
    SHERLOCK_SITES: str = (
        "GitHub,Twitter,Instagram,Reddit,YouTube,TikTok,Telegram,"
        "Pinterest,Medium,Twitch,Keybase,GitLab,BitBucket,Bluesky,VK,About.me"
    )
    # Sherlock 每个站点的单次请求超时(秒)。它自己会并发跑各站,所以这是"每站"。
    SHERLOCK_SITE_TIMEOUT: int = 8
    # 一次最多查几个用户名。每多一个,墙钟大致翻一倍(站点是并发的,用户名是串行的)。
    SHERLOCK_MAX_USERNAMES: int = 3
    # 截图:gowitness 第一次运行会下载一个 Chrome(几百 MB),必须明确同意才开
    ADAPTER_SCREENSHOTS_ENABLED: bool = False
    GOWITNESS_MAX_TARGETS: int = 50
    # Sn1per:社区版是自定义 EULA(非 OSI 开源)、仅 Linux、需要 root
    ADAPTER_SN1PER_ENABLED: bool = False
    SN1PER_INSTALL_DIR: str = "/usr/share/sniper"

    # ---- 被动 DNS 记忆(纯本地,零网络) ----
    # 记下"这个域下我们曾经见过哪些主机名",本轮所有源都没给出时从记忆里补回来。
    # 它解决的是 ASM 最严重的误报类型:"上游抖了"被误读成"资产少了 900 个"。
    ADAPTER_DNS_MEMORY_ENABLED: bool = True
    ADAPTER_DATA_DIR: str = str(BASE_DIR / "data" / "adapters")
    # 超过这么多天没再出现就真的遗忘(否则清单只增不减,两年后就没意义了)
    ADAPTER_DNS_MEMORY_RETAIN_DAYS: int = 180

    # ==================== 深度情报(1.1.9) ====================
    #
    # 这一组开关回答的是"扫描完以后,我能看到多少东西"。
    # 三个层次刻意分开,因为它们付出的代价完全不同:
    #
    #   DEEP_SCAN_ENABLED        总闸。关掉 = 与 1.1.8 输出完全一致(只有老的四张表)。
    #   DEEP_IP_INTEL_ENABLED    **零风险层**:只问 DNS 和第三方(Team Cymru / Shodan
    #                            InternetDB / RDAP),一个包都不发给目标。IP 归属、
    #                            云厂商、反解、域名注册、开放端口(别人扫的)全在这一层。
    #   DEEP_BANNER_ENABLED      **会碰目标**:连 TCP 端口读横幅、发一个 SNMP 查询。
    #                            它只在前面的主动探测闸(ADAPTER_ACTIVE_*)放行后才跑。
    #
    # 为什么默认全开:它们是这一版的功能本体,默认关掉等于装了个空壳。所有"碰目标"
    # 的项都受既有的主动探测授权闸约束,而且各有独立上限 —— 不会因为开了开关就把
    # 一次扫描变成对全网段的暴力探测。
    DEEP_SCAN_ENABLED: bool = True
    DEEP_IP_INTEL_ENABLED: bool = True
    DEEP_BANNER_ENABLED: bool = True

    # ---- 主机名解析(资产清单的地基)----
    # 5500 个子域挨个解析,慢的不是 DNS 而是"没有它整份清单就只能列名字"。
    # 所以给一道墙钟预算 + 一个硬上限:预算内跑完多少算多少,没轮到的标 unchecked
    # (不是"没有解析结果")。这两个数字会原样写进报告的 resolve_note。
    INVENTORY_MAX_RESOLVE: int = 1200
    INVENTORY_RESOLVE_BUDGET_SECONDS: float = 8.0
    INVENTORY_RESOLVE_CONCURRENCY: int = 100
    # 资产清单里最多列多少行。5500 个子域全带详情会让 JSON 到几十 MB,
    # 而人看表格也看不到第 800 行以后 —— 排序规则保证"情报最丰富的排最前"。
    INVENTORY_MAX_ROWS: int = 800

    # ---- IP 画像 ----
    # 一次扫描最多给多少个 IP 做第三方画像(每 IP 一次 HTTPS 请求到 InternetDB)。
    # 优先给"挂着存活主机 / 挂着最多主机名 / 已识别为设备"的 IP。
    DEEP_MAX_IP_ENRICH: int = 120
    DEEP_IP_CONCURRENCY: int = 12
    DEEP_IP_BUDGET_SECONDS: float = 6.0
    # Shodan InternetDB:免 key、按 IP 查,返回别人扫到的端口 / CPE / CVE 候选。
    # 它是**第三方观测**,所以 schema 里叫 internetdb_ports,和我们自己扫的端口分开。
    DEEP_INTERNETDB_ENABLED: bool = True
    DEEP_INTERNETDB_URL: str = "https://internetdb.shodan.io/{ip}"
    DEEP_INTERNETDB_TIMEOUT_SECONDS: float = 6.0
    # Team Cymru 的 DNS whois 服务(origin.asn.cymru.com / AS<n>.asn.cymru.com):
    # 纯 DNS 查 ASN、网段、国家、AS 名称。零 key、零 HTTP、比任何 IP 库都快。
    DEEP_ASN_ENABLED: bool = True

    # ---- 域名注册(WHOIS / RDAP)----
    DEEP_WHOIS_ENABLED: bool = True
    # RDAP 端点模板。**留空 = 用 IANA 的官方引导**
    # (https://data.iana.org/rdap/dns.json,TLD → 各注册局的 RDAP 基址),
    # 这是推荐值:一次引导、之后每个 TLD 都问对地方,而且是注册局自己的结构化数据。
    #
    # 不要写 `https://rdap.iana.org/domain/{domain}`:那个端点只提供 TLD 对象
    # (`/domain/com` 才 200),对真实域名一律 404 —— 1.1.9 开发期实测确认过。
    # 需要内网自建 RDAP 网关时再填,支持 {domain} 与 {tld} 两个占位符。
    DEEP_RDAP_URL: str = ""
    DEEP_WHOIS_SERVER: str = "whois.iana.org"
    DEEP_WHOIS_TIMEOUT_SECONDS: float = 8.0

    # ---- 服务横幅 / 设备型号 ----
    # 横幅抓取只对**已经知道开着**的端口做(端口从 InternetDB / nmap / naabu / FOFA
    # 来)。不做全端口探测:那是 naabu / nmap 的活,重复做一遍只会变慢并拉高告警。
    DEEP_MAX_BANNER_HOSTS: int = 40
    DEEP_MAX_BANNER_PORTS: int = 6
    DEEP_BANNER_TIMEOUT_SECONDS: float = 4.0
    DEEP_BANNER_MAX_BYTES: int = 2048
    # 允许抓横幅的端口白名单(逗号分隔)。刻意不含 80/443 —— HTTP 由探活那一步
    # 全量做过,再来一遍纯属重复。
    DEEP_BANNER_PORTS: str = (
        "21,22,23,25,110,143,465,587,993,995,3306,5432,6379,9200,11211,27017,"
        "445,3389,5900,5060,2375,2376,10000,8080,8443,9090"
    )
    # SNMP sysDescr 是"型号"最硬的证据(Cisco IOS / 华为 VRP 的描述串里直接带型号),
    # 所以单独一项、单独上限。它只对"有存活主机或已识别为设备"的 IP 发一次 UDP。
    DEEP_SNMP_ENABLED: bool = True
    DEEP_SNMP_COMMUNITIES: str = "public"
    DEEP_MAX_SNMP_HOSTS: int = 25
    DEEP_SNMP_TIMEOUT_SECONDS: float = 3.0

    # ---- 反解 PTR ----
    DEEP_PTR_ENABLED: bool = True
    DEEP_MAX_PTR: int = 120

    # ---- 泛解析识别与剔除(2.0) ----
    #
    # 这一组解决的是一个**结论级**问题,不是加一列:example.com 的 5004 个名字里
    # 真正有 A 记录的只有个位数,其余全是 `*.example.com` 合成的 —— 不识别,清单、
    # 探活队列、diff 基线、告警会一起把 5000 个假名当资产。判定链与证据分级见
    # app/services/deep/wildcard.py 的模块注释。
    #
    # 全部零 key、零新依赖、纯 DNS 查询(打本地递归解析器),不发包给目标。
    WILDCARD_ENABLED: bool = True
    #: 每个候选父域采几个随机标签。5 个样本的 80% 阈值 = 至少 4 个命中。
    #: 加样本会更稳,但每个父域都是 1 倍查询量 —— 5 是精度与代价的折中。
    WILDCARD_SAMPLES: int = 5
    #: 命中率阈值。**宁漏不误杀**:低于它就判"不是通配",宁可让几个假名留下,
    #: 也不要把真主机判成噪音(判错的代价见 wildcard.py 的"只降级不删除")。
    WILDCARD_HIT_RATE: float = 0.8
    #: 最多采多少个父域。普通档 20 个 × 5 次 = 100 次查询。
    WILDCARD_MAX_PARENTS: int = 20
    #: 第二段(适配器补进来的几千个名字)最多补采多少个**新**父域。
    #: 这一段很容易被忽略:1.1.9 实测的 5504 个名字里绝大多数是 dns-memory 在
    #: 适配器阶段才补进清单的,第一段探测根本没见过它们。
    WILDCARD_REFINE_PARENTS: int = 6
    #: 同时最多几个探测查询在飞。**这是实测出来的数**别随手调大:2026-12-14 用
    #: localtest.me(真实通配)测过,与 100 个并发解析同时跑时,在飞 20 个查询会
    #: 让 29/30 个样本超时(于是"没有通配"这个错误结论),压到 4~6 个则 1.6 秒
    #: 全部返回。丢包是"同时在飞多少个查询"造成的,与"采几个父域"无关。
    WILDCARD_CONCURRENCY: int = 6
    #: 探测总预算。它不是"用户等待时间":探测与适配器、解析并行跑,通常被它们
    #: 盖住;只有关掉适配层时才会直接体现在墙钟上。
    WILDCARD_BUDGET_SECONDS: float = 8.0
    #: 命中通配但名字在 CT 骨干源(crt.sh / certspotter)里出现过 → 按真名保留。
    #: 关掉它会让所有落在通配 IP 上的名字都降级,包括那些真的签过证书的。
    WILDCARD_KEEP_STRONG: bool = True

    # ==================== 扫描深度档位(1.1.10) ====================
    #
    # 这一组只回答一个问题:同一个域名,**这次愿意为它花多少时间**。
    #
    #     normal(普通)  → 下面 DEPTH_DEEP_* 一项都不生效,用上面那组默认值
    #     deep(深度)    → 每一项都取 max(默认值, DEPTH_DEEP_*)
    #
    # 档位是**一次扫描的参数**(POST /scan 的 depth 字段、WebUI 弹窗、CLI --depth),
    # 不是全局开关。实现上由 app/core/depth.py 生成一份"本次扫描专用的配置副本",
    # 不改进程级 settings —— 否则两个并发扫描会互相污染(详见 depth.py 的模块注释)。
    #
    # 为什么取 max 而不是直接覆盖:用户如果在 .env 里已经把 INVENTORY_MAX_RESOLVE
    # 调到 8000,切到深度档不该把它按回 5000。深度档只负责"放大",不负责"定值"。
    #
    # ⚠️ SCAN_DEPTH 是**运行期字段**:depth.apply() 会把它写进配置副本,用来让缓存键、
    # 报告、日志知道"这一轮是什么档"。**不要写进 .env** —— 写了就是给所有扫描定了个
    # 默认档位,而默认档本来就该是 normal。
    SCAN_DEPTH: str = "normal"

    # ---- 主机名解析(资产清单的地基)----
    # 1200 → 5000:example.com 那种"CT 日志里 5000 个名字、能解析的只有 2 个"的域名,
    # 普通档会把 3800 个名字标成 unchecked(没查),深度档才真的挨个查一遍。
    DEPTH_DEEP_MAX_RESOLVE: int = 5000
    # 8s → 25s:墙钟预算。它和上限的关系是"谁先到算谁",所以两个都得放大,
    # 否则上限放大了预算先到,多出来的名字还是 unchecked。
    DEPTH_DEEP_RESOLVE_BUDGET_SECONDS: float = 25.0
    # 100 → 160:并发。再高会被一些公共 DNS 判成滥用(实测 200 时开始丢包)。
    DEPTH_DEEP_RESOLVE_CONCURRENCY: int = 160
    # 800 → 3000:清单行数。深度档解析出来的主机多,行数跟不上等于白解析。
    DEPTH_DEEP_MAX_ROWS: int = 3000

    # ---- IP 画像 ----
    DEPTH_DEEP_MAX_IP_ENRICH: int = 400
    DEPTH_DEEP_IP_BUDGET_SECONDS: float = 20.0
    # 12 → 24:InternetDB 是 Shodan 的免费端点,别打太狠(它会给 429)。
    DEPTH_DEEP_IP_CONCURRENCY: int = 24

    # ---- 服务横幅 / SNMP ----
    # 40 → 200 台。深度档的意义就在这里:普通档只够看头部那几十台,深度档能把
    # 一个中等域名的全部存活主机翻一遍。
    DEPTH_DEEP_MAX_BANNER_HOSTS: int = 200
    # 6 → 10 个端口/台。不是全端口 —— 那该交给 naabu/nmap。
    DEPTH_DEEP_MAX_BANNER_PORTS: int = 10
    # 4s → 6s:慢横幅多半是设备忙,不是死。深度档多等两秒,换一台交换机认出来。
    DEPTH_DEEP_BANNER_TIMEOUT_SECONDS: float = 6.0
    DEPTH_DEEP_MAX_SNMP_HOSTS: int = 100
    # 3s → 5s:SNMP 是 UDP,丢一个包就得等满超时。深度档给它一次重试的时间。
    DEPTH_DEEP_SNMP_TIMEOUT_SECONDS: float = 5.0

    # ---- 反解 ----
    DEPTH_DEEP_MAX_PTR: int = 400

    # ---- 泛解析(2.0)----
    # 20 → 50 个父域(250 次查询)。深度档的清单本来就更大,父域也更多;
    # 普通档的 20 个名额在 5000 个名字的域名上会漏掉中层的 `*.dev.example.com`。
    DEPTH_DEEP_MAX_PARENTS: int = 50
    # 6 → 15:第二段补采。深度档适配器补进来的名字更多,新父域也更多。
    DEPTH_DEEP_REFINE_PARENTS: int = 15
    DEPTH_DEEP_WILDCARD_BUDGET_SECONDS: float = 15.0

    # ---- HTTP 探活 ----
    # 1000 → 2000 个目标。1.1.9 起探活只打"本轮真的解析出 IP"的名字,所以这个上限
    # 只在超级大域名上才会咬到;深度档放大它,让"解析出来的都探一遍"成立。
    DEPTH_DEEP_MAX_PROBE_TARGETS: int = 2000

    # ---- 第三方数据源的 API key ----
    # 全部可选:没有 key 时各工具会自己跳过需要 key 的源继续跑免费的(那是它们比
    # 自研发现层强的地方之一)。key 以**环境变量**形式注入子进程,**绝不进 argv**
    # —— argv 会进日志、进报告、进 /metrics。
    SHODAN_API_KEY: str = ""
    CENSYS_API_ID: str = ""
    CENSYS_API_SECRET: str = ""
    VIRUSTOTAL_API_KEY: str = ""
    SECURITYTRAILS_API_KEY: str = ""
    BINARYEDGE_API_KEY: str = ""
    GITHUB_TOKEN: str = ""
    URLSCAN_API_KEY: str = ""
    CHAOS_KEY: str = ""
    HUNTER_API_KEY: str = ""

    # ==================== 配置自检 ====================

    @model_validator(mode="after")
    def _check_settings(self) -> "Settings":
        """把"配置写错了但程序看起来在正常工作"的情况挡在启动前。

        这个校验器只拒绝**明确坏掉**的值:0 或负数的并发数/超时/上限。它们全部
        有同一个特征 —— 不会抛异常,只会让结果变空或让进程卡住,而现象与"目标
        就是没有资产"无法区分。与其让运维对着一个空报告查两小时,不如启动时就
        说清楚是哪一项、应该是什么范围。
        """
        problems: List[str] = []
        for name in _POSITIVE_INTS:
            value = getattr(self, name)
            if value < 1:
                problems.append(f"{name}={value}(要求 >= 1 的整数)")
        for name in _POSITIVE_FLOATS:
            value = getattr(self, name)
            if not value > 0:  # 同时挡住 0、负数与 NaN
                problems.append(f"{name}={value}(要求 > 0 的秒数)")
        if not 1 <= self.PORT <= 65535:
            problems.append(f"PORT={self.PORT}(合法范围 1-65535)")
        if self.JOB_TTL_SECONDS < _MIN_JOB_TTL_SECONDS:
            problems.append(
                f"JOB_TTL_SECONDS={self.JOB_TTL_SECONDS}"
                f"(要求 >= {_MIN_JOB_TTL_SECONDS};再小的话客户端还没轮询到 job 就被回收了)"
            )
        if self.API_KEY:
            # 为什么必须 ASCII:HTTP 头在服务端是按 latin-1 解码的,一个 UTF-8 的
            # 中文 key 经过客户端编码、服务端解码之后**永远**与原值对不上。
            # 更糟的是旧代码用 hmac.compare_digest 比两个 str,碰到非 ASCII 直接抛
            # TypeError → 每一个受保护端点都 500(健康检查不走鉴权,所以服务看着是活的)。
            # 与其让用户对着"服务活着但 API 全 500"排查,不如启动时直说。
            try:
                self.API_KEY.encode("ascii")
            except UnicodeEncodeError:
                problems.append(
                    "API_KEY(必须只含 ASCII:HTTP 头按 latin-1 解码,"
                    "非 ASCII 的 key 客户端与服务端永远对不上;请改用随机十六进制)"
                )
        if problems:
            raise ValueError(
                "invalid settings:\n  - " + "\n  - ".join(problems)
            )

        # HOST 只写空白 = 想用默认值。这里必须显式兜回回环地址:
        # socket.bind(("", port)) 等价于 INADDR_ANY,一个"清空配置"的动作会把
        # 一个会主动探测别人域名的服务开到整个局域网,而横幅上只显示 http://:8000/。
        self.HOST = (self.HOST or "").strip() or "127.0.0.1"
        return self


#: job 最短保留时间。客户端 1.2s 轮询一次,低于这个数量级等于"永远查不到结果"。
_MIN_JOB_TTL_SECONDS = 10


def _safe_stderr(text: str) -> None:
    """往 stderr 写一句中文,写不进去也不许抛异常。

    配置文件是在 **import 期**被读的,那一刻 `ensure_safe_streams()` 可能还没跑过
    (模块导入发生在 CLI 入口之前)。英文 Windows 的 cp437 stderr 编不出中文,
    直接 write 会抛 UnicodeEncodeError —— 一个"提醒你配置写错了"的提示把进程打死,
    比原本的错误还糟。编不出来就退化成 ASCII 转义,意思仍然读得懂。
    """
    stream = sys.stderr
    if stream is None:  # pythonw / 已分离的控制台
        return
    try:
        stream.write(text)
    except UnicodeEncodeError:
        stream.write(text.encode("ascii", "backslashreplace").decode("ascii"))
    except (ValueError, OSError):
        pass


def _env_file_keys() -> List[str]:
    """读出 .env 里出现的键名(只取键,不需要值)。

    .env 可能不存在 —— 那是完全正常的部署形态(全用环境变量),返回空表。
    """
    path = BASE_DIR / ".env"
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return []
    keys: List[str] = []
    for line in raw.splitlines():
        text = line.strip()
        if not text or text.startswith("#") or "=" not in text:
            continue
        key = text.split("=", 1)[0].strip()
        if key.startswith("export "):
            key = key[len("export ") :].strip()
        if key:
            keys.append(key)
    return keys


def _warn_unknown_env_keys() -> List[str]:
    """指出 .env 里那些"写了但没有任何代码读"的键,返回它们的名字。

    为什么值得单独做一件事:``extra="ignore"`` 让拼错的键**静默失效**。而这里的
    键名都长得很像,``APIKEY`` / ``API_KEY_`` / ``PROBE_CONCURENCY_CAP`` 少一个
    字母就整项不生效。安全相关的几个尤其危险:运维以为鉴权开着(写了
    ``APIKEY=xxx``),实际 ``API_KEY`` 为空 —— 服务对局域网完全敞开,而且从任何
    界面都看不出来。
    """
    known = set(Settings.model_fields)
    unknown = [key for key in _env_file_keys() if key.isupper() and key not in known]
    if not unknown:
        return []
    _safe_stderr(
        "warning: .env 里有未被识别的配置项(拼错了?这些键不会生效): "
        + ", ".join(sorted(set(unknown)))
        + "\n"
    )
    return unknown


def _explain_invalid_settings(exc: Exception) -> None:
    """把 pydantic 的 ValidationError 翻译成一段能直接照做的中文说明。

    默认的 pydantic 输出有 30 多行,包含 model 名、字段定位、``input_value=...``
    和文档链接 —— 对一个双击 exe 的用户来说那只是一片红色堆栈。这里只留下
    "哪一项、应该是什么"那句,其余装饰全部去掉。
    """
    problems: List[str] = []
    others: List[str] = []
    for raw in str(exc).splitlines():
        line = raw.strip()
        if not line or "For further information visit" in line:
            continue
        # pydantic 会在 message 后面追加 " [type=value_error, input_value={...}]"
        line = line.split(" [type=", 1)[0].rstrip()
        if "validation error for" in line:
            continue
        if line.startswith("- "):
            problems.append("  " + line)
        else:
            others.append("  " + line)

    # 本模块的校验器给出的问题列表最有用(带"要求是什么");没有它才退回 pydantic
    # 的逐字段说明(比如 PORT=abc 这种类型错误,我们的校验器根本没机会跑)。
    detail = "\n".join(problems or others) or str(exc)

    _safe_stderr("配置有误,已停止启动:\n" + detail + "\n")
    _safe_stderr(f"请检查 {BASE_DIR / '.env'} 或对应的环境变量。\n")


@lru_cache
def get_settings() -> Settings:
    """读配置。配置非法时**不带着坏值继续跑**,而是说清楚哪里错、退出。

    退出码用 2(用法/配置错误),和 CLI 的约定一致:0=正常,1=出错,2=用法错误。
    这里刻意让进程直接退出而不是抛异常穿透到 FastAPI —— 一个并发数为 0 的进程
    即使起来了也只会卡住,晚失败不如早失败。
    """
    try:
        settings = Settings()
    except ValidationError as exc:
        _explain_invalid_settings(exc)
        raise SystemExit(2) from None
    _warn_unknown_env_keys()
    return settings
