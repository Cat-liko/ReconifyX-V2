# ReconifyX

[English](README.en.md) | **简体中文**

**本地自部署的攻击面管理（ASM）工具**：输入一个域名，一次扫描给出子域名、存活资产、TLS 证书与安全响应头、SPF/DMARC 邮件伪造风险、子域名接管风险、风险总账，以及与上一次扫描的差异。1.1.9 起还给出**资产清单**：一行一台主机，把名字、IP、端口、HTTP、设备型号、IP 归属与域名注册并到一起。1.1.10 起可以先选**普通 / 深度**两档力度再开扫：深度档把解析、IP 画像、横幅与 SNMP 的预算放大 3~5 倍（实测 example.com 上"未查"从 4,287 行降到 902 行）。**2.0 起先识别泛解析（Wildcard DNS）**：一个域名下"每个名字都能解析"时，那些名字不算资产 —— 实测 localtest.me 的 295 个名字里 222 个是通配合成，真正的机器只有 1 台。**2.1 起 WebUI 中英文一键切换**：右上角点一下，界面与从页面导出的 Markdown 立刻跟随当前语言，不刷新、不丢结果。

> **Local, self-hosted attack surface management.** One domain in, one report out:
> subdomains, live assets, TLS & security-header intel, SPF/DMARC spoofing risk,
> subdomain takeover, a weighted risk score, and a diff against the previous scan.
> Since 1.1.9 also an **inventory**: one row per host, joining its names, IPs, ports,
> HTTP evidence, device model, IP ownership and domain registration.

```bash
pip install -r requirements.txt
python -m reconifyx scan example.com -p ultra --md report.md
```

![WebUI 概览](docs/screenshots/overview.png)

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-async-009688?logo=fastapi&logoColor=white">
  <img alt="License" src="https://img.shields.io/badge/license-AGPL--3.0-blue">
  <img alt="Tests" src="https://img.shields.io/badge/tests-1678%20passed-brightgreen">
  <img alt="No API keys" src="https://img.shields.io/badge/API%20keys-not%20required-success">
</p>

---

## ⚠️ 仅限授权测试

本工具只能用于**你拥有所有权、或已获得明确书面授权**的目标。扫描、探测、以及任何
验证性请求在未授权目标上都可能违法（中国：《网络安全法》《数据安全法》《刑法》第 285 条；
其他司法辖区同样有对应条款）。责任完全由使用者承担。

程序默认只监听 `127.0.0.1`。如果你要把它暴露给其他人用，请先设置 `API_KEY`，
否则任何能访问该端口的人都能拿它去探测任意域名。

---

## 它解决什么问题

做完一次资产测绘之后，真正难的是四个问题：

1. **哪些资产现在真的活着？** —— 证书透明度日志只说明"曾经存在过"。
2. **哪些配置正在制造风险？** —— 过期证书、缺失的 HSTS/CSP、可被伪造的发信域、
   指向第三方却已悬空的 CNAME。
3. **先看哪一个？** —— 200 个子域 + 几十条 finding，人要的是排序，不是清单。
4. **和上周比变了什么？** —— ASM 的价值几乎全在"变化"上。

ReconifyX 用三条逐层加深的管线回答这四个问题，并把"数据可能不完整"（上游挂了、
被截断了）如实写在结果里，而不是假装扫完了。

## 三个计划

| 计划 | 做什么 | 增量产出 |
|---|---|---|
| **Basic** | 被动子域名发现（证书透明度 + 13 个冗余源 + 可选 FOFA）+ DNS 情报 | 子域名、IP 资产、A/AAAA/NS/MX/TXT/CAA/SOA；**资产清单（名字/IP/端口/来源）、IP 画像（ASN/国家/PTR/云）、域名注册（RDAP/WHOIS）、DNS 深度（SRV/DNSSEC/邮件与 DNS 服务商/SaaS 令牌）**（1.1.9） |
| **Pro** | Basic + 高并发 HTTP 探活 + TLS 证书 + 安全响应头 + 全域 SPF/DMARC 审计 | 存活资产、证书有效期/信任链、缺失的安全头、可伪造的邮件域；**探活只打本轮解析出 IP 的名字、服务横幅与主机型号（推断，带置信度与证据）、自研技术指纹**（1.1.9） |
| **Ultra** | Pro + 子域名接管检测（CNAME × 悬空页面指纹双信号） | High/Low 置信度的接管结论（与 Pro 同一套深度情报） |

**型号只在 Pro/Ultra 出现**，而且必须过主动探测那道闸（见下）：Basic 是纯被动，没有横幅
与 SNMP 证据，清单里每一行会写明"为什么没有型号"（没解析到 IP / 落在 CDN 后面 / 没有开放
端口证据）。这不是缺陷，是这一层刻意的边界 —— 型号是推断出来的，没有证据就不该有结论。

所有计划都会额外产出**风险总账**（0-100 加权分 + A-F 等级 + 按严重度排序的聚合项），
Ultra 与 Pro 的结果还能和该域名的上一次扫描做**差异对比**。

## 探测方式：被动 / 主动（1.1.7）

计划回答"扫多深"，探测方式回答**允不允许出网**。点"开始扫描"会先让你勾选，
两个都能选，也可以只选一个：

| 选择 | 意思 |
|---|---|
| **被动探测** | 只向第三方数据源与 DNS 要数据（证书透明度、被动源、A/MX/TXT、邮件审计、CNAME 扇出）。**不向目标主机发 HTTP/TCP** |
| **主动探测** | 直接向目标主机发 HTTP/TCP：探活、TLS、端口指纹、接管正文抓取，以及主动档外部工具 |

什么时候只选被动：被动阶段会把域名送进十几个第三方 API。**"我不想让任何第三方
知道我在查这个域名"是一种合理诉求**，而 1.1.6 及之前表达不出来 —— 那两种开关被
绑死在计划里（Basic 只有被动、Pro/Ultra 一定带主动）。

只选主动时不做被动发现，探测目标就是**你输入的那一个域名**；这时报告里
`email_audit` / `takeover` 为 `null` —— 这表示"这一轮没查"，不是"查了没事"。
计划是 Basic 却勾了主动，会自动按 Pro 执行并在报告里写明"计划由 Basic 升为 Pro"。

```bash
reconifyx scan corp.example.com -p pro --mode passive   # 只被动:一个 HTTP 包都不发
reconifyx scan corp.example.com -p pro --mode active    # 只主动:目标只有这一个域名
reconifyx scan corp.example.com -p pro                  # 默认 = 跟随计划
```

"只被动"和"两个都跑"各有一条历史线（`plan_key` 里带 `-passive` / `-active` 后缀），
所以拿被动那一轮去和全量的上一轮比，不会报出"几百个存活主机消失了"。

## 外部工具适配层（1.1.0）

自建的发现层有三个短板：证书透明度看不到没签过证书的名字、技术指纹只有 FOFA 一家、
探活是轻量的自研实现。1.1 的做法不是重写，而是在管线**外面**加一层"翻译官"：

**20 个开源 ASM 工具的适配器**，每个工具一个文件，对外只暴露
`run(target, options) -> AdapterResult`。评分逻辑与管线编排一行不改。

| 路线 | 说明 | 工具 |
|---|---|---|
| **被动** `passive` | 一个包都不打目标，只查第三方数据源 | subfinder、amass、assetfinder、findomain、gau、theHarvester、SpiderFoot、Sherlock（1.1.8） |
| **解析** `dns` | 只发 DNS 查询（查询目标的权威 NS），无 wordlist | dnsx |
| **主动** `active` | TCP/UDP 直连目标主机 | httpx、naabu、nmap、whatweb、wafw00f、katana、nuclei（仅 takeover 模板）、subjack、gowitness、Sn1per、tlsx（443 握手取证书 SAN） |

> `tlsx` 在 1.1.3 从"解析"挪到了"主动"：它拿 SAN 的方式是**对 443 做 TCP + TLS 握手**，
> 不是 DNS 查询。归错档的后果是它把授权闸整个绕过去了。代价是默认
> `ADAPTER_ROUTE=passive` 时它不跑；要 TLS SAN 扩张请用 `--route both`
> 且目标在授权清单内（Pro/Ultra 的内置 TLS 情报不受影响，那个走同一道闸）。

```bash
reconifyx preflight                        # 启动预检:18 个工具哪些真的能跑(默认每次开机都跑)
reconifyx tools                            # 完整能力矩阵:哪些工具就绪、哪些没装、怎么装
reconifyx scan example.com                 # 默认:被动 + DNS,零暴露
reconifyx scan example.com --authorize corp.example.com   # 授权后才会主动扫描
reconifyx scan example.com --tools subfinder,dnsx --route both
reconifyx scan example.com --no-adapters   # 完全关闭适配层,输出与 1.0 一致
reconifyx scan example.com --no-sources    # 只跑 1.0 的三个被动源
```

**每次进主系统之前先体检（1.1.5）**。这 18 个工具是"装好就没人再管"的东西，而它们
的三种失败——跑不起来、版本对不上、压根没装——**都不会报错**，只会变成"这次扫描没
找到东西"。所以启动时先探测一遍，把结论打在最前面：

```
  ── 启动预检 · 外部工具 18/18 就绪
  工具目录 D:\Rx\tools\bin
  状态  工具          能力       版本       耗时     说明
  就绪  subfinder     subdomain  2.17.0     128ms
  就绪  nuclei        takeover   3.11.1     164ms
  ...
```

探测本身就是**预热**：Go 工具的进程启动、Python 入口的 `.pyc` 编译都发生在这里，而不是
发生在你真正在等的那次扫描里。缺工具**不挡启动**（内置数据源不依赖它们）；要让缺工具
变成失败，用 `reconifyx preflight --strict`（缺一个即退出码 1）。

工具按约定摆放就**零配置**——整个目录拷到别的机器上照样能用：

```
D:\Rx\
  ReconifyX-1.1.5.exe
  tools\bin\subfinder.exe      ← 单文件工具,一个 exe 一个
  tools\nmap\nmap.exe          ← 自带数据文件的工具,整个目录留着
  tools\spiderfoot\sf.py
  tools\py310\Scripts\python.exe
  data\                        ← 历史库、缓存、报告
```

设计要点（详见 [`docs/ADAPTERS.md`](docs/ADAPTERS.md)）：

- **默认零成本**：装了就跑，没装什么都不做（不报错、不降级）；
- **主动扫描默认开，但每次扫描自己决定打不打**：1.1.7 起默认策略是
  `ADAPTER_ACTIVE_SCOPE=consent` —— 不校验域名清单，授权发生在**你勾选"主动探测"**
  的那一刻（网页弹窗 / `--mode active` / API `modes.active=true`）。要扫自己的服务器
  不用改任何配置；不勾就一个 HTTP 包都不发。想回到"只打清单里的域"就写
  `ADAPTER_ACTIVE_SCOPE=allowlist`（`--authorize` 会自动切过去）；
- **这道闸管的是"向目标发出的 HTTP/TCP"**，不只是外部工具：1.1.3 起 Pro/Ultra 的
  自研探活、TLS 握手、接管正文抓取一起受它约束。DNS 查询（CT、`dnsx`、SPF/DMARC）
  不在闸内 —— 它与"在浏览器里访问一下这个域名"同级，拦不住也不该由本工具拦；
- **三态降级**：把"没装"(skipped) / "跑了但不可信"(degraded) / "正常" 分开，不让
  "没装工具"污染 `degraded` 这个信号；未授权的主动工具同样是 skipped；
- **同名不同程序**：PATH 上的 `httpx` 可能是 Python 的 httpx 包，适配层用版本指纹
  识别出来并明确告诉你（`HTTPX_BIN` 可指定真实路径）；
- **被动 DNS 记忆**：本地 SQLite 记住曾见过的主机名，上游抖动时从记忆里补回，
  避免把"上游挂了"误读成"资产少了 900 个"；
- **可验证的不变量**：`ADAPTERS_ENABLED=false` + `PASSIVE_EXTRA_SOURCES=none` 时输出
  与 1.0 完全一致（有测试断言）；
- **启动预检只盯 18 个**：20 个适配器里，`gowitness`（要额外下几百 MB 的 Chrome，
  默认关）和 `sn1per`（仅 Linux + root）在默认配置下不会跑。把它们算进"应该有 N 个
  工具"，会让每次启动都提示两个永远消不掉的"缺失"—— 那样的表很快就会被无视。
  清单从注册表推导，以后新增适配器会自动进来（1.1.8 加 Sherlock 时没有改任何计数代码）。

## 被动数据源冗余（1.1.1）

漏报几乎全部来自"单一数据源看不见"。1.1.1 把内置被动源从 3 个扩到 **15 个**，1.1.8
又加了一个（`subdomaincenter`，免 key、单次 500 条），现在是 **16 个** ——
一个源一个文件（`app/services/sources/`），并发跑、互不影响：

| 类型 | 源 |
|---|---|
| 骨干（CT） | crt.sh、CertSpotter |
| 第三方（带 IP+端口+指纹） | FOFA（需密码） |
| 免 key 冗余（默认在跑） | Hackertarget、urlscan、Wayback CDX、RapidDNS、subdomain.center（1.1.8） |
| 免 key 但上游当前不可用（默认关，点名可开） | Anubis（Cloudflare 403）、ThreatMiner（522/超时） |
| 需 key 冗余（没 key 静默跳过） | Shodan、SecurityTrails、VirusTotal、Chaos、BinaryEdge、OTX |

- **`subdomaincenter` 不是骨干**：它单次就给 500 条，但那是服务端的**硬截断值**
  （`limit`/`page`/`offset` 全都无效）。骨干仍然只认证书透明度 —— 一条被截断的清单
  不能用来判断"清单是否完整"；
- **冗余不稀释 `degraded`**：新源一个都不算骨干，`degraded` 仍然只在 CT 全挂时为真；
- **每个源的独有贡献会写在报告里**（`N host(s) no other source had`）——
  半年后想知道"这个源到底有没有用"，看这个数就能决定删不删；
- **可按源关闭**：`PASSIVE_EXTRA_SOURCES=none` 全关，或 `PASSIVE_EXTRA_SOURCES=otx,urlscan`
  只留点名的（点名却没配 key 的会以 `skipped` 出现在报告里，不会静默消失）。

## 2.2：Windows 全量便携包 —— 18 个工具一起下载

从 [Releases](https://github.com/Cat-liko/ReconifyX-V2/releases) 下载
**`ReconifyX-2.2.0-windows-x64-full.zip`**（约 430 MB，Windows x64），完整解压后运行
`ReconifyX.exe`：启动预检应显示 **18/18 就绪**，不需要先装 Python、Go、Ruby，也不需要
再逐个下载工具。

包里是默认清单的**全部 18 个工具**，不是只有程序：

- 12 个 Go 单文件工具：subfinder、amass、assetfinder、dnsx、findomain、gau、httpx、
  katana、naabu、nuclei、subjack、tlsx；
- nmap 7.92（连同 NSE 脚本与数据文件）、nuclei 3.11.1（连同 takeover 模板）；
- Python 工具 wafw00f、sherlock、theHarvester、spiderfoot，连同各自的 CPython 3.10 /
  3.14 运行环境；
- WhatWeb 及其所需的 Ruby 运行时（仅对其启动加载做一处 Windows 非 ASCII 路径修复；
  扫描逻辑未改，见 `tools\whatweb\WHATWEB-WINDOWS-PATH-PATCH.md`）。

**为什么放在 Release 而不是 git 源码包里**：这些是第三方二进制，仅 `nuclei.exe` 就
145 MB，超过 GitHub 对仓库单个文件的 100 MB 硬限制，全量解压也超过 1.2 GB。把它们塞进
git 会拖垮每次克隆，GPL/BSD 等第三方许可以及后续升级也更难管。Release 资产本来就是
GitHub 的分发通道，下载的是同一个 GitHub 项目，只是不再要求用户自己拼工具链。
仓库里的源码 zip、单文件 `ReconifyX-2.2.0.exe` 仍保持轻量（需要自己已有工具或自行安装）。

这一版把“便携”真正做完整了：

- 工具入口改为相对路径（`tools\bin\*.cmd`），Python 使用随包的 CPython 运行时；
  `PYTHON_BIN` 自动查找新增 `tools\py310\python.exe` 布局。整个目录换盘符、带中文/空格
  的路径仍能找到工具（发布前在带空格的中文目录实测 18/18；WhatWeb 还实跑了一次
  `example.com` 扫描，产出 Title/Server/HTML5 等预期插件）；
- Nuclei 调用会显式传 `-t <包内 templates>`，不再依赖用户机器上
  `nuclei\.templates-config.json` 指向的旧目录或联网更新；
- 版本探测先屏蔽工具自身路径以及错误信息/堆栈里的所有绝对路径，避免解压目录带版本号
  时（例如 `ReconifyX-2.2.0-...`）被 `Usage of D:\...\2.2.0...` 或 Ruby `LoadError`
  抢先匹配。实测 gau 仍报 2.2.4，而一个加载失败的 WhatWeb 也不会再凭错误路径里的
  2.2.0 被误判为“就绪”；
- `tools\BUNDLED-TOOLS.json` 记录 18 个工具版本、入口、SHA-256、许可证与上游地址；
  `THIRD-PARTY-NOTICES.md` / `tools\LICENSES` 随包提供，`tools\go-build-info.txt` 记录
  Go 二进制内嵌的模块依赖清单。

仍不随包的两个工具：`gowitness`（默认关闭，要另下数百 MB 的浏览器）和 `sn1per`（仅
Linux + root）。全量包只适用于 Windows x64；Linux 继续用源码或 Docker。内置数据源、
扫描逻辑与单文件 exe 的运行方式都不变。

## 2.1：一键切换中英文

WebUI 右上角有一个 `English` / `中文` 按钮。点一下，**整个界面**——计划与深度说明、
扫描结果、状态与提示、行详情与 tooltip——当场换成另一种语言，**不整页刷新，也不
丢当前结果或批量表格**；刷新后仍记得选择。第一次打开时跟随浏览器语言，也可以用
`/?lang=en` 或 `/?lang=zh` 指定。

覆盖范围和边界说清楚：

- **所有 WebUI 文案都有英文**：`app/static/i18n.js` 是词表，中文原文作 message id。
  `tests/test_i18n.py` 会检查 `app.js` 的每个 `T("…")` 与 `index.html` 的每个
  `data-i18n` 都有译文；漏翻一条就红，不靠人肉巡检。
- **计划和深度的说明由后端下发**（它们必须与真实配置一起生成），所以 `/api/meta?lang=en`
  返回英文；**不传 `lang` 仍是原来的中文**，原有客户端与数据契约一字不变。
- **从 WebUI 导出的 Markdown 跟随当前界面语言**：
  `GET /scan/{id}/export?format=md&lang=en`。JSON / CSV 是机器数据，不翻译。
- **界面语言不改扫描行为**：缓存键、计划、探测范围、判定结果、JSON 字段和风险分
  都不因语言变化。扫描结果本身保持语言无关。
- **CLI 的终端输出仍是中文**（命令行没有“一键”可点；它不属于这次切换范围）。

安全相关的措辞没有被压短：例如 `Basic` 选了主动探测时，中文会明说“本次将按 Pro 执行”，
英文同样逐条说明计划升级与如何保持 Basic —— 翻译不是只翻按钮。

## 2.0：泛解析剔除 —— 清单里不再有假资产

一句话：**以前"能解析出 IP"就算一台机器，现在还要再问一句"每个名字是不是都能解析"**。

真实世界里的样子（`localtest.me`，一个刻意配了 `*` 记录的域名，同一次 Basic 扫描）：

| | 名字数 | 通配区 | 剔除 | 真正的资产 |
|---|---|---|---|---|
| 1.1.10 | 295 | 没这个概念 | — | 295 台（**假的**） |
| **2.0** | 295 | 6 个 | **222** | **1 台**（域名自己） |

剩下的是 70 个"没来得及查"、2 个"无记录/不存在"。同一份数据，一个说你暴露了 295 台
机器，另一个说"这里除了域名自己，什么都没有" —— 后者才是真的。

### 为什么这件事必须做

example.com 的 CT 日志给出 5004 个名字，其中真正有 A 记录的只有个位数：权威区里配了
`*.example.com`，所以**任何**随机名字都能解析到同一批 IP。不识别它，代价不是"多几行
噪音"，而是整份清单系统性说谎：

- 清单虚高一个数量级；
- 解析预算（普通 1200 / 深度 5000）全花在假名字上，真名字排在后面轮不到；
- 探活对 5000 个指向同一台机器的名字各发一次 TCP 握手；
- diff 与告警把"通配池换了个 IP"报成"发现 500 个新资产"。

### 怎么判出来的（五步，纯 DNS，零 key，零新依赖）

| 步骤 | 做法 | 为什么必须这样 |
|---|---|---|
| 1 随机标签采样 | 每个候选父域发 5 个 `rx-<8hex>` 随机名，命中率 ≥ 80% 才认定 | 问一个名字分不清"通配"与"恰好有这条记录"；80% 是"宁漏不误杀" |
| 2 多级父域 | 候选 = 已发现主机的父域里出现 ≥ 2 次的那些（外加 apex），普通档 20 个 / 深度档 50 个 | `*.dev.example.com` 与 `*.example.com` 可以同时存在且 IP 不同 |
| 3 SOA 反查 | 命中后问一次 SOA，取 authority 里的 owner = zone apex | 报告里要能写"通配位于 zone example.com"，而不是含糊的父域名 |
| 4 命中比对 | `ip` → `cname` → `subnet+ttl` 三条证据，从硬到软 | CDN 背后的通配每次换边缘 IP，只能靠 CNAME 目标认；TTL 不能比相等（递归解析器给的是剩余 TTL） |
| 5 证据分级 | 只有 CT 骨干源（crt.sh / certspotter）见过才按真名保留 | 聚合站之间会互相抄，通配噪音也会被一起抄进去 |

### 为什么是"第 5 个状态"，而不是并进别的

四态语义（`resolved` / `unresolved` / `nxdomain` / `unchecked`）是 1.1.9 立下的产品
契约："没查"和"查了没有"不能合并。通配是同一类错误的第三个面：**名字存在，而且每个
名字都存在**。

- 塞进 `nxdomain` → 把"每个名字都存在"说成"这个名字不存在"；
- 塞进 `resolved` → 就是 1.1.10 的老问题（5000 个假名字 = 5000 台机器）。

所以它单独一桶，而且这条约束有测试钉着：

```
resolved + unresolved + nxdomain + unchecked + wildcard == total
```

清单里它的样子：

| 状态 | 含义 | 会被探活吗 |
|---|---|---|
| 已解析 | 本轮解析到 A/AAAA | 会 |
| 未解析 | 解析过了，但没有记录 | 不会 |
| 不存在 | DNS 明确 NXDOMAIN | 不会 |
| 未查 | 这一轮没轮到它（预算 / 配额） | 不会 |
| **通配** | **命中了通配区：每个名字都解析到同一批地址** | 不会 |

### 只降级，不删除

通配是一个**概率结论**，有两种真名会被误判：组织给 `*.example.com` 签过证书（名字真的
出现在 CT 里），以及只在内部 DNS 存在、从没签过证书的名字。所以：

- 命中的名字**仍然留在清单里**（状态 `通配`、排序垫底、不进探活队列、不计风险）；
- 证书透明度日志见过的名字按**真名保留**（`status` 仍是 `已解析`，详情里写
  `wildcard.kept=true`，单独计入 `wildcard_kept`）；
- 提供 `WILDCARD_KEEP_STRONG=false` 给"我连证书证据也不想认"的人；
- `WILDCARD_ENABLED=false` 一次探测都不发，清单回到 1.1.10 的样子（报告里会写明）。

### 报告里能看到什么

- 概览多一行 `通配剔除`（MD 报告与 WebUI 都是）；
- 一张「泛解析（Wildcard DNS）」表：通配基域、zone、随机标签命中率、样本 IP、TTL、
  命中主机数、其中按真名保留几个 —— **判定依据全部摆出来，读者可以自己复核**；
- 清单里通配行标 `(通配)` / `通配` 角标，详情里有「泛解析」小节（命中方式、证据强度、
  处置）；
- 探活收敛的说明按原因分桶：`synthesized by a wildcard zone` / `with no A record` /
  `not checked this round`。以前一律写 "no A record"，而通配名**有** A 记录 —— 那句话
  是假的。

### 八个旋钮（都能在 `.env` 里改）

| 设置 | 默认 | 作用 |
|---|---|---|
| `WILDCARD_ENABLED` | `true` | 总闸。关掉 = 清单回到 1.1.10 |
| `WILDCARD_SAMPLES` | `5` | 每个父域采几个随机标签 |
| `WILDCARD_HIT_RATE` | `0.8` | 命中率门槛（调低更容易误杀真名） |
| `WILDCARD_MAX_PARENTS` | `20`（深度 **50**） | 采多少个父域 |
| `WILDCARD_REFINE_PARENTS` | `6`（深度 **15**） | 第二段补采多少个新父域 |
| `WILDCARD_CONCURRENCY` | `6` | 同时几个查询在飞（**别随手调大**，见下） |
| `WILDCARD_BUDGET_SECONDS` | `8`（深度 **15**） | 探测总预算 |
| `WILDCARD_KEEP_STRONG` | `true` | 有证书证据时按真名保留 |

`WILDCARD_CONCURRENCY` 那个 6 是实测出来的：开发期第一版设 20，与 100 个并发解析同时
跑时 **29/30 个随机样本超时** —— 一个真实存在的通配区被判成"没有通配"，2.0 想修的洞
原样回来。压到 4~6 个在飞查询，同样 30 个查询 1.6 秒全回来。所以它是**查询级**闸，
并且没问成的样本会重试一次；命中率的分母始终是样本数，失败按"没命中"算 —— 解析器抽风
只会让结论变成"判不出"，绝不会凭空造出一个通配区。

### 代价与边界

- 普通档多 100~130 次 A 查询，并发 6；它与解析、适配器并行跑，通常被盖住（实测
  `localtest.me` 整轮 Basic 19.2 秒，其中探测不到 2 秒）；
- CDN 背后的通配靠 CNAME 认。如果解析器不给 CNAME（部分公共解析器直接返回 A），只能
  退回 IP 比对，可能漏判；
- 通配只解释"每个名字都同样存在"，不解释"这个域有几个 CNAME 到不同 CDN" —— 那属于
  C 段扩扫 / 证书 SAN 关联那一层的事；
- 判定不会去问权威服务器（只打本地递归解析器），所以被投毒的本地解析器会污染结论。
  这是刻意的：零特权、零 raw socket、Windows 上能跑。

## 1.1.10：扫描深度 —— 同一个域名，两档力度

点「开始扫描」时弹出的那个框，现在多了一组二选一：**普通扫描** / **深度扫描**。

它回答的问题和"计划""探测方式"都不一样，三者是三个正交的轴：

| 轴 | 决定什么 | 取值 |
|---|---|---|
| 计划 | 跑**哪几段** | Basic 发现 / Pro +探活审计 / Ultra +接管检测 |
| 探测方式 | **允不允许碰目标** | 被动（只问第三方 DNS，一个包不发）/ 主动（HTTP/TCP 直连） |
| **深度** | **每段给多大预算** | **普通**（与 1.1.9 一致）/ **深度**（放大 3~5 倍） |

所以"Ultra + 只被动 + 深度"是一个有意义的组合：深度放大的是解析与 IP 画像的额度，
一个包都不会发出去。

### 为什么需要它

1.1.9 之后，"这次能挖多深"完全由 `.env` 决定——想深一点就得改配置、重启服务。对把这
东西装在自己机器上的人，这是很别扭的一件事：上午想快速看一眼某个域名有没有上线，
下午想把同一个域名翻个底朝天。这是两次不同的意图，不该用同一份全局配置表达。

### 深度到底改了什么

只改 14 个预算数字，不加也不减任何功能。最直观的差别是**清单里"未查（unchecked）"的
数量**：example.com 那种"CT 日志里 5000 个名字、真正能解析的只有两个"的域名，普通档会
把大半名字停在 `unchecked`（预算用尽），深度档才真的挨个查一遍。

实测（example.com，同一台机器）：

| | 主机总数 | 未查（unchecked） | 清单行数上限 | 耗时 |
|---|---|---|---|---|
| 普通档（= 1.1.9） | 5,004 | **4,287**（86%） | 800 | ~110 s |
| **深度档** | 5,508 | **902**（16%） | 3,000 | 57.7 s |

一句话：**"未查"从 86% 降到 16%**。这是这一档真正买到的东西——"这个域只有 2 个名字能
解析"这个结论，只有真的查过 5,500 个才成立。

| 设置 | 普通 | 深度 | 影响 |
|---|---|---|---|
| `INVENTORY_MAX_RESOLVE` | 1200 | **5000** | 一次扫描最多查多少个主机名 |
| `INVENTORY_RESOLVE_BUDGET_SECONDS` | 8 s | **25 s** | 解析的墙钟预算（与上限"谁先到算谁"） |
| `INVENTORY_MAX_ROWS` | 800 | **3000** | 清单最多列多少行 |
| `DEEP_MAX_IP_ENRICH` / `DEEP_IP_BUDGET_SECONDS` | 120 / 6 s | **400 / 20 s** | 多少个 IP 做第三方画像 |
| `DEEP_MAX_BANNER_HOSTS` / `DEEP_MAX_BANNER_PORTS` | 40 / 6 | **200 / 10** | 抓多少台机器的横幅、每台几个端口 |
| `DEEP_MAX_SNMP_HOSTS` | 25 | **100** | 对多少台发 SNMP（型号最硬的证据） |
| `DEEP_MAX_PTR` | 120 | **400** | 反解多少条 |
| `PRO_MAX_PROBE_TARGETS` | 1000 | **2000** | HTTP 探活上限 |

每一条都可以在 `.env` 里用 `DEPTH_DEEP_*` 单独调。取值规则是 **`max(当前值, DEPTH_DEEP_*)`**
——深度档只"放大"，不定值。你如果已经把 `INVENTORY_MAX_RESOLVE` 调到 9000，切深度档
不会被按回 5000；反过来把普通档调小省资源之后，深度档依然放大到绝对值。

### 两个容易踩的点，已经处理掉了

- **缓存与历史按深度分开。** 深度档的缓存键是 `deep:pro::example.com`，历史键是
  `pro-deep`。不分开的表现是"点了深度扫描、秒出结果、清单里还有 3800 个未查"——那正是
  深度档要解决的问题。普通档的键**一个字符都没变**，旧缓存与老基线继续有效。
- **不改全局配置。** 深度档算出一份**本次扫描专用的 settings 副本**沿管线传下去。
  改全局会让另一个正在跑的普通档扫描跟着变深，而且污染是静默的（报告里写着 normal，
  预算却是深度的）。`DEEP_SCAN_ENABLED` 总闸仍然优先：关掉它再选深度档，只有预算被放大，
  横幅 / SNMP / IP 画像 一项都不会跑，报告里会明写这件事。

### 报告里怎么看出来

- WebUI 结果标题与角标多一个「深度」；
- 落盘 JSON 多 `depth` / `depth_note`（例如 `Deep scan: INVENTORY_MAX_RESOLVE 1200→5000, …`）；
- Markdown 报告多一行 `- **扫描深度**: 深度(预算放大)`；
- 导出文件名多一个 `-deep` 后缀（`example.com_Basic-deep_20261214_103000.json`）。

```bash
python -m reconifyx scan example.com -p ultra --depth deep --md report.md
python -m reconifyx diff example.com -p ultra --depth deep   # 基线也按深度分开存
```

## 1.1.9：资产清单 —— 一行一台主机

1.1.8 及之前的输出来自三条互不相干的通道：子域名清单说"有哪些名字"，IP 资产说"有哪些
机器"，存活资产说"哪些 HTTP 回了话"。三张表之间的 join 只能由人脑完成，而 join 出来的
那份东西才是用户真正要的："这台机器是什么、它归谁、上面跑着什么"。

1.1.9 把三张表按"主机"并成一行，再往上叠三类新证据。每一类刻意标出它**会不会碰目标**：

| 产出 | 回答什么 | 数据来自 | 碰目标？ |
|---|---|---|---|
| **资产清单** `inventory` | 一行一台主机：名字 / IP / 端口 / HTTP / 型号 / 角色 / 来源 | 前几段的 join（纯 CPU） | 否 |
| **主机型号** `device` | 厂商 / 型号 / 类别 / **置信度** / **证据** | SNMP sysDescr、硬件 CPE、SSH 横幅、Server 头、TLS、端口组合 | **是**（横幅 + SNMP） |
| **IP 画像** `ip_intel` | 这个 IP 归谁：ASN / 网段 / 国家 / 反解 / 云或 CDN | Team Cymru DNS、PTR、Shodan InternetDB | 否 |
| **域名注册** `whois` | 这个域是谁的、**还能用多久** | IANA RDAP 引导 → 注册局 RDAP，兜底 whois:43 | 否 |
| **DNS 深度** `dns.*` | 这家组织的 IT 栈：自建服务 / DNSSEC / 邮件与 DNS 托管商 / 在用的 SaaS | 同一次 DNS 查询（10 类并发） | 否 |

### 清单里最重要的不是表格，是第一行

`total` 与 `rows` 同时给：`rows` 受 `INVENTORY_MAX_ROWS`（默认 800）限制，截断时 `truncated`
与说明一起写出来。四种状态分开计数，且四者之和等于 `total`：`resolved`（解析到 IP）/
`unresolved`（查了，没有地址）/ `nxdomain`（明确不存在）/ `unchecked`（这一轮没查，预算或
配额用尽）。**`unchecked` 不能被读成 `unresolved`** —— 一个是"我们没查"，一个是"资产没了"，
处置方式相反，而混在一起时"配额不够"看起来就和"资产消失"一模一样。

实测这一条有多要紧：example.com 的 5503 个子域里只有 3 个能解析出 IP。按名字列清单会让人
高估自己的暴露面，按主机列不会。清单也按情报丰富度排序（有型号 > 有 HTTP > 有 IP > 有端口 >
有角色），不按字母序 —— 人只看得到第一屏，字母序会把几千个只剩名字的历史残留混进来。

### 型号是推断，所以带置信度、带证据，也允许不给结论

`confidence` 三档，只由**最强的那条证据**决定，不让多条弱证据投票升级：

- `high`：SNMP sysDescr、硬件 CPE（`cpe:/h:`）、厂商专属 SSH 横幅（`SSH-2.0-ROS` → MikroTik）；
- `medium`：Server 头、页面标题、证书 CN/O、ASN；
- `low`：只有端口组合 —— **只够给类别，不够给厂商**。

没有证据时整个 `device` 是 `null`，不是一个 `vendor=unknown` 的空壳；没识别出型号的每一行
都带一句 `device_note` 说明原因（"落在 CDN/云厂商 IP 上，型号不可见" / "没有开放端口证据" /
"本轮没来得及解析"）。这比一列"未知"有用：一列"未知"只会让人关掉这一列。

**CDN 边缘 ≠ 云主机。** 前者（Cloudflare / Akamai / Fastly …）说明原站被藏在后面，看不到
型号本身就是结论；后者（AWS / Linode / 阿里云 ECS …）是客户自己的机器，看不到型号只是没
打探到。混为一谈的后果很具体：实测里 `scanme.nmap.org` 落在 Linode 上，早先的实现把它写成
"型号 Linode"。现在云厂商只作为 IP 归属与一行证据保留，**不给型号结论**。

### 探活目标收敛：5503 → 3

1.1.8 的实测：example.com 的 5503 个子域里只有 3 个能解析出 IP，而探活仍对着 1000 个目标
（`PRO_MAX_PROBE_TARGETS` 的默认上限）挨个发连接 —— 79.8 秒换回 0 条结果。那 79.8 秒不是
"网络慢"，是在给不存在的主机做 TCP 握手。
1.1.9 起自研探活只打本轮解析出 IP 的那批名字（1.1.8 已经把这条规则给了外部工具，自研探活
当时还没跟上）。清单里一个 resolved 都没有时退回全量 —— 解析整体失败时按解析结果过滤，等于
把主动扫描变成空转，而读者只会看到"存活 0"。报告里会把"N 个名字因为没有 A 记录没有探"与
cap 截断分开写。

### 开关与授权闸

```bash
DEEP_SCAN_ENABLED=true        # 总闸。false = 输出与 1.1.8 一致（只有子域/IP/存活/风险四张表）
DEEP_IP_INTEL_ENABLED=true    # 不碰目标：Team Cymru / Shodan InternetDB
DEEP_WHOIS_ENABLED=true       # 不碰目标：RDAP / WHOIS:43
DEEP_BANNER_ENABLED=true      # 会碰目标：TCP 读横幅 + 一个 SNMP 查询，仍受主动探测授权闸约束
```

**会碰目标的那一半走的是同一道闸**：横幅与 SNMP 只在这一轮允许主动探测时才跑（
`ADAPTER_ACTIVE_ENABLED=true` 且你在扫描时选了主动 —— `consent` 档下就是那一下勾选，
`allowlist` 档下还要域名在清单里）。没被授权时一个包都不发，清单的 `note` 会写明
`active depth skipped: ...`，而不是假装跑过。它还只碰**已经知道开着**的端口（端口来自
InternetDB / nmap / naabu / FOFA），白名单里刻意没有 80/443（HTTP 由探活全量做过），
每端口只连一次、先被动读 0.8 秒。

`DEEP_RDAP_URL` 的默认值是**空**：空 = 用 IANA 官方引导（`data.iana.org/rdap/dns.json`，
TLD → 各注册局的 RDAP 基址）。不要填 `https://rdap.iana.org/domain/{domain}` —— IANA 的
RDAP 服务只提供 TLD 对象，对真实域名一律 404，那是开发期踩过的坑。要接内网自建 RDAP 网关
时再填，支持 `{domain}` 与 `{tld}`。

## 1.1.8：品牌面线索，与一次"先解析、再探活"的提速

### 品牌面：这个名字在哪些平台已经被人占了

第 18 个适配器是 **Sherlock**（`pip install sherlock-project`）：给它用户名，它去问 16 个
社交 / 代码平台"这个名字被占了吗"。默认用户名从域名推导（`www.example.co.uk` → `example`，
用公共后缀表，不是取 `[0]` —— 否则会推出 `www`，而每个平台都有人叫 `www`）；也可以写死
`SHERLOCK_USERNAMES=acme,acmehq`（支持 `{domain}` 占位符）。

结果落在 `enrichment.identity`：`{usernames, accounts, sites_checked, note}`。

**"这个用户名在该平台存在" ≠ "被冒用"。** 它只能回答存在，不能回答归谁所有；实测它对
`NoSuchUserXyz123` 也在 Reddit 上给出命中（Reddit 对任意用户名都回 200）。所以这是**线索**，
不是结论 —— 条数多不代表问题大。`SHERLOCK_SITES` 必须写 Sherlock `data.json` 里的站名，
错一个它就整体拒绝执行（`Desired sites not found`，退出码仍是 0），适配器把这种"安静的空"
变成一条可执行的 degraded 说明。它是被动路线（一个包都不打目标），但那 16 个平台看得见我们
—— 不想惊动第三方就用 `ADAPTER_DISABLED_TOOLS=sherlock`。

### 扫描提速：先解析、再探活

HTTP 档工具现在只拿到**真的能解析**的名字（来自被动阶段已经落成 IP 资产的主机名）。理由
是实测：httpx 拿着 2000 个根本不解析的名字跑了 79.8 秒、0 条结果，占整次 Pro 扫描的六成。
一个都没有时退回全量清单 —— "解析不出来"和"没装 dnsx"长得一样，不能拿它当理由把目标砍到 0。
报告里会写明 `HTTP probes limited to N resolving host(s) out of M`，否则"存活资产 0"会被
读成"这个域没有活的东西"。

同一版把每个适配器的单次超时从"共用 120 秒"改成各自声明（amass 45、gau 45、subfinder 110、
nuclei 150、sherlock 90 …），目标上限同时收：`NMAP_MAX_TARGETS` 25→10、
`WHATWEB_MAX_TARGETS` 50→12、`WAFW00F_MAX_TARGETS` 30→15。另外，"跑了但 0 条"不再显示成
红色 `fail`，而是"空 / 无产出" —— nuclei 在没有接管问题的域上就是 0 条，那是正常结果。
细节见 [`docs/ADAPTERS.md`](docs/ADAPTERS.md) §24。

## 变化监控不再被源抖动骗（1.1.2）

加源解决漏报，却会放大误报：16 个源里必然有几个时好时坏，而"上次没有、这次有"在纯集合差下
就是"新增资产"。于是同一个主机今天出现、明天消失、后天又出现 —— 报警响三次，资产一天没变。

1.1.2 给每条子域记**有几个源佐证**，并把差异分成两组：

| 字段 | 含义 | 是否算资产变化 |
|---|---|---|
| `new_subdomains` / `removed_subdomains` | 有骨干源（CT）或 ≥2 个源佐证的变化 | 是 |
| `weak_new_subdomains` / `weak_removed_subdomains` | 只有一个源见过（这次 / 上次） | 否，但仍可见 |

WebUI 把它们放在虚线框的「单源证据（不计入资产变化）」里。判据是「没有任何骨干源见过、
且只有一个源见过」—— **骨干源的结论是主证据，不判弱**（第一版判据没这么做，实测在一轮
crt.sh 超时里把 84% 的子域判成弱证据，监控会直接变哑）。四个边界详见
[`docs/ADAPTERS.md`](docs/ADAPTERS.md) §20。

## 授权清单的时间维度与网段（1.1.2）

```bash
# 限时授权：到期日当天仍有效，次日起自动失效（写错日期按拒绝处理，不会变成永久有效）
reconifyx scan test.corp.com --authorize test.corp.com:2026-12-31

# 网段授权：有实验室网段时不必把 scope 改成 any
reconifyx scan 10.0.0.9 --authorize 10.0.0.0/24

# 本次运行内撤销（连带有效期的同一条一起撤）
reconifyx scan corp.example.com --revoke legacy.corp.com
```

写错的条目（`*`、`https://`、`10.0.0.0/99`）不再静默丢弃，而是进报告的
`active_scope.rejected` 并在 CLI 告警 —— 静默丢弃会造成"我以为授权了，其实一次都没跑"。

## 429 冷却：让日更监控活得过一周（1.1.2）

上游回 429 时通常带 `Retry-After`（"X 秒内别来"）。以前只记一行日志，下次扫描照样敲门；
现在被限流的源进入冷却期，期间**不发请求**，报告里写 `skipped: cooling down for 8m`，
`tools` 与 `GET /api/adapters` 里每个源带 `cooldown_seconds`。上限默认 6 小时
（上游可以给任意大的数，而"这个源被锁一天"只会让人关掉整层冗余）。


## 让监控自己跑起来（1.1.3）

1.1.2 把"变化"判对了，但它只在网页里看得到：`reconifyx scan` 不写历史、没有 diff 子命令、
退出码恒为 0。而运维现场的"监控"就是**一条计划任务命令**。

```bash
# 扫一次。第一次是基线，之后每次都会打印「变化」并且自动写进历史库。
reconifyx scan corp.example.com --fail-on-new

# 有新增（子域 / 存活 / 接管信号 / IP）就退出 3；什么都没有是 0；出错是 1。
#   Windows 任务计划 / cron / CI 都能直接用它：
#     schtasks /create /tn ReconifyX /tr "reconifyx scan corp.example.com --fail-on-new" ...
#   退出码 3 表示"跑完了，多了东西，去看看" —— 不是失败。

# 只看变化，不重新扫描（读本地 SQLite，~1 秒，零网络请求）
reconifyx diff corp.example.com
reconifyx diff corp.example.com --json - | jq '.diff.new_subdomains'
```

| 退出码 | 含义 |
|---|---|
| 0 | 正常（含"没有变化"） |
| 1 | 出错 / 数据源降级 / 默认落盘失败 |
| 2 | 用法错误（含"`--fail-on-new` 但没有可用历史库"） |
| 3 | 有新增（仅 `--fail-on-new`） |

为什么单开一个 3：用 1 表示"有变化"最省事，也最坏 —— 调度器会把它标成任务失败，
几天之后真正的失败和正常的变化看起来一模一样。

反过来也有一个坑（1.1.4 修）：**"判不了"不能复用 0**。历史库没开、
`--fail-on-new` 用在没有基线的域名上、或者紧邻的上次是降级跑 —— 这些情况下
"有没有新增"这个问题的答案不是"没有"，而是"不知道"。所以：

- `scan --fail-on-new` 在历史库不可用时返回 **2**（用法/环境错了）；
- `diff --fail-on-new` 在没有任何可用基线时返回 **1**；
- 紧邻的上次是降级跑时，基线自动往前找最近一次**健康**的扫描，
  并在输出里明说"跳过了降级那次"（`ScanDiff.baseline_skipped_degraded`）。

不这么做的话，一次上游抖动就能让第二天的"新增 12 个子域"变成一个假警报，
而一个敲错的域名能让计划任务永远绿着。

`res/` 下每次扫描的 JSON 现在有保留期（`RESULT_MAX_FILES`，默认 200，0 = 不清理）。
此前只写不删，而 job 只活 10 分钟：磁盘一直在长，网页上早就打不开了。
原子写残留的 `*.json.tmp` 也一并收拾（1.1.4）。

## 配置写错了会有人说

从 1.1.4 起，配置在**启动时**先过一遍账（`config._check_settings`），拒绝的只有
"明确坏掉"的值 —— 它们共同的特征是**不报错、只是给出错误结论**：

| 写法 | 不校验时的表现 |
|---|---|
| `PROBE_CONCURRENCY_CAP=0` | `asyncio.Semaphore(0)` 永远等不到令牌 → 扫描**永久卡在 running** |
| `PROBE_TIMEOUT_SECONDS=0` | 每个目标立刻超时 → `total_live=0`，像"这个域没有活的服务器" |
| `JOB_TTL_SECONDS=1` | job 还没被轮询到就过期 → 每次 GET 都 404 |
| `HOST=`（空） | `bind((""))` = 监听所有网卡，把一个会主动探测别人域名的服务开到局域网 |
| `APIKEY=xxx`（拼错） | 静默失效，`API_KEY` 为空 → 不鉴权，而你以为开着 |

前四种现在直接拒绝启动并指出是哪一项（退出码 2）；第五种会在启动时列出
"这些键不会生效"。留空一律等于"没填"、退回默认值。

## 不只是网页

```bash
# 1) 命令行:直接跑一条管线,不需要起服务
reconifyx scan example.com                 # Basic,最快
reconifyx scan example.com -p ultra        # 全家桶
reconifyx scan example.com --json out.json --csv out.csv --md report.md -q

# 2) 变化监控(不重扫,读历史)
reconifyx diff example.com

# 3) 只看 DNS(不跑子域名发现,几百毫秒)
reconifyx dns example.com

# 4) WebUI + HTTP API
reconifyx serve --port 8000
```

CLI 与 API 共享同一条管线函数,所以缓存、并发上限、降级语义完全一致 —— CLI 刚扫过的
域名,接着用 API 查会直接命中缓存。

`.env`、`data/`、`res/` 都锚定在 **exe 所在目录**（源码运行时是仓库根），不跟随当前
工作目录。此前用任务计划启动（CWD = `C:\Windows\System32`）会读不到 `.env`、
把数据库写到系统目录，而且不报错。`serve` 启动时会把这四个路径打出来。

`--json -` 可以把结果写到 stdout,直接接进 `jq` / CI 管道。退化为"骨干源全挂"时
CLI 默认返回非零退出码（`--allow-degraded` 可放行），方便 CI 感知数据不可信。

## 安装

五种方式，按场景选：

```bash
# A. 源码运行（推荐开发）
git clone https://github.com/Cat-liko/ReconifyX-V2.git && cd ReconifyX-V2
python -m pip install -r requirements.txt
python -m reconifyx serve

# B. 作为包安装（得到 reconifyx 命令）
python -m pip install .

# C. Docker
docker build -t reconifyx:local .
docker run --rm -p 8000:8000 -v "$PWD/res:/data" reconifyx:local
# 或：docker compose up

# D. Windows 全量便携包（推荐第一次使用：18 个外部工具和运行环境全部在包内）
#    Release 下载 ReconifyX-<version>-windows-x64-full.zip，完整解压后双击 ReconifyX.exe
#    验证：ReconifyX.exe preflight --strict   →   18/18 就绪

# E. Windows 单文件 exe（只有程序本身；已经自行装好工具时用）
#    直接下载：https://github.com/Cat-liko/ReconifyX-V2/releases
build_exe.bat          # 自行构建：产物 dist\ReconifyX.exe
```

Windows 用户也可以直接双击 `start.bat`（首次运行会自动装依赖）。

要求 **Python 3.10+**。运行时依赖只有 5 个：`fastapi` / `uvicorn` / `pydantic-settings`
/ `httpx` / `dnspython`。TLS、指标、历史、导出全部用标准库实现。

## 使用

### WebUI

浏览器打开 `http://127.0.0.1:8000`。选计划 → 输入域名 → **点"开始扫描"先选探测方式**
（被动 / 主动，可只选一个）→ 结果按标签页分组
（概览 / 子域名 / 存活资产 / 资产清单（1.1.9）/ DNS / 邮件审计 / 接管 / 证书与响应头 /
数据源 / 对比 / 原始 JSON），每个表格都带过滤框，右上角可以导出 JSON / CSV / Markdown。

「资产清单」页是本工具第一次"一行就是一台机器"：5 个计数块（主机总数 / 解析到 IP / 识别到
型号 / CDN 隐藏 / 未查）+ 9 列主表（主机 / 状态 / IP / 端口 / 设备型号 / 类别 / 标题·Server /
角色 / 来源），点任意一行展开这一台主机的详情（IP 归属、证书、服务横幅、技术指纹、为什么
没识别出型号）。详情行是懒构建的 —— 几百行一开始就全铺成 DOM 会把首屏拖住。

支持批量模式（每行一个域名，上限由 `BATCH_MAX_DOMAINS` 控制），以及明暗主题切换。

![接管检测结果](docs/screenshots/takeover.png)

### HTTP API

| 方法 | 路径 | 说明 |
|---|---|---|
| `POST` | `/scan` | 提交扫描 `{"domain":"example.com","plan":"Ultra"}` → 立即返回 `job_id`；可加 `"modes":{"passive":true,"active":false}` 只跑一种探测 |
| `POST` | `/scan/batch` | 批量提交 `{"domains":[...],"plan":"Basic"}`（≤ `BATCH_MAX_DOMAINS`） |
| `GET` | `/scan/{job_id}` | 轮询状态（queued/running/completed/failed）与结果 |
| `GET` | `/scan/{job_id}/export?format=json\|csv\|md` | 导出（带 `Content-Disposition`） |
| `GET` | `/scan/{job_id}/diff` | 与同域名上一次扫描的差异 |
| `GET` | `/history?domain=` | 历史扫描列表（风险分随时间变化） |
| `GET` | `/dns?domain=` | 只查 DNS 情报 |
| `GET` | `/debug/scan?domain=&plan=&mode=` | 同步扫描（阻塞至完成），调试用；`mode=plan\|passive\|active\|both` |
| `GET` | `/api/meta` | 能力、限额、是否启用鉴权 |
| `GET` | `/healthz` `/readyz` `/metrics` | 存活 / 就绪 / Prometheus 指标 |

错误一律返回 `{"status":"error","message":"..."}`，非法域名 `422`，未知计划 `400`，
job 过期 `404`，未完成就导出 `409`。

```bash
curl -s -X POST localhost:8000/scan -H 'Content-Type: application/json' \
     -d '{"domain":"example.com","plan":"Ultra"}'
curl -s localhost:8000/scan/<job_id> | jq '.result.risk'
```

### Python 库

```python
import asyncio
from app.main import scan_domain

domain, plan, data, degraded, sources = asyncio.run(scan_domain("example.com", "Pro"))
print(data.total_found, data.total_live, data.risk.risk_score)
```

## 配置

全部走环境变量或 `.env`（复制 `.env.example`）。常用项：

| 变量 | 默认 | 说明 |
|---|---|---|
| `HOST` / `PORT` | `127.0.0.1` / `8000` | 监听地址。改非回环前请先设 `API_KEY` |
| `API_KEY` | 空 | 非空则所有扫描类端点要求 `X-API-Key` 头 |
| `RATE_LIMIT_PER_MINUTE` / `RATE_LIMIT_BURST` | `240` / `60` | 每 IP 令牌桶（防误用，不是安全边界） |
| `CERTSPOTTER_TOKEN` | 空 | 可选，提升 CertSpotter 限额。**留空即可**；填假值会 401 并让整次扫描降级 |
| `FOFA_PASSWORD` | 空 | 可选。留空则 FOFA 源禁用，`assets` 退化为空 |
| `CACHE_TTL_SECONDS` / `CACHE_STALE_MAX_SECONDS` | `12h` / `7d` | fresh / stale 两段窗口 |
| `PROBE_CONCURRENCY_CAP` | `120` | 探活并发上限（实际取 `min(目标数, 上限)`） |
| `PRO_MAX_PROBE_TARGETS` / `PRO_MAX_AUDIT_TARGETS` / `ULTRA_MAX_TAKEOVER_TARGETS` | `1000` | 单次扫描各阶段的目标上限，超出会显式标 `*_complete=false` |
| `PROBE_READ_MAX_BYTES` | `64 KiB` | 单目标最多读取的响应体（超出立即断开） |
| `PROBE_TLS_ENABLED` / `PROBE_TLS_MAX_TARGETS` | `true` / `200` | 证书情报开关与成本上限 |
| `HISTORY_ENABLED` / `HISTORY_DB_PATH` | `true` / `data/reconifyx.db` | 扫描历史（SQLite），用于 diff |
| `RESULT_DIR` | `res` | 结果 JSON 落盘目录 |
| `ADAPTERS_ENABLED` | `true` | 外部工具适配层总开关。关掉时输出与 1.0 完全一致 |
| `ADAPTER_ROUTE` | `both` | `both` / `passive` / `active` / `none` |
| `ADAPTER_ACTIVE_ENABLED` | `true` | 主动扫描总闸（端口/爬取/接管探测），只表示"运营者愿意" |
| `ADAPTER_ACTIVE_SCOPE` | `consent` | 目标授权策略：`consent`（逐次勾选，不查清单）/ `allowlist` / `off` / `any` |
| `ADAPTER_ACTIVE_ALLOWLIST` | 官方测试靶 + RFC 保留域 | **仅 `allowlist` 档生效**。允许主动扫描的域（按标签后缀匹配）；支持 `host:2026-12-31` 限时与 `10.0.0.0/24` 网段 |
| `PASSIVE_COOLDOWN_ENABLED` / `_SECONDS` / `_MAX_SECONDS` | `true` / `900` / `21600` | 被 429 限流的源进入冷却期，期间不发请求 |
| `PASSIVE_STATE_PATH` | 空（跟随 `HISTORY_DB_PATH` 同目录） | 冷却状态文件；是缓存不是资产，可随时删 |
| `ADAPTER_REPLACE_BUILTIN_SUBDOMAINS` | `false` | 用就绪的子域名工具**替换**内置 crt.sh/CertSpotter/FOFA |
| `ADAPTER_BIN_DIR` | 空 | 额外工具目录，前置到子进程 `PATH` |
| `ADAPTER_TIMEOUT_SECONDS` / `ADAPTER_MAX_OUTPUT_BYTES` / `ADAPTER_MAX_CONCURRENCY` | `120` / `32 MiB` / `4` | 单个外部工具的成本上限。1.1.8 起超时按适配器分别声明，这个值只在适配器没声明时兜底 |
| `SHERLOCK_USERNAMES` / `SHERLOCK_SITES` | 空 / 16 个平台 | 品牌面线索：用户名留空 = 从域名推导（支持 `{domain}`）；站名必须与 Sherlock `data.json` 完全一致 |
| `ADAPTER_DNS_MEMORY_ENABLED` / `ADAPTER_DATA_DIR` | `true` / `data/adapters` | 被动 DNS 记忆（本地 SQLite，零网络） |
| `DEEP_SCAN_ENABLED` | `true` | 深度情报总闸（1.1.9）。`false` = 输出与 1.1.8 一致，只有子域 / IP / 存活 / 风险四张表 |
| `DEEP_IP_INTEL_ENABLED` / `DEEP_WHOIS_ENABLED` | `true` / `true` | **不碰目标**的那一半：IP 画像（Team Cymru / InternetDB）与域名注册（RDAP / WHOIS） |
| `DEEP_BANNER_ENABLED` | `true` | **会碰目标**的那一半：TCP 读服务横幅 + 一个 SNMP 查询。仍受 `ADAPTER_ACTIVE_*` 那道闸约束（未授权时一个包都不发） |
| `INVENTORY_MAX_RESOLVE` / `INVENTORY_RESOLVE_BUDGET_SECONDS` / `INVENTORY_MAX_ROWS` | `1200` / `8` / `800` | 清单的三道成本闸：最多解析多少个名字、最多等多久（没轮到的标 `unchecked`，不是"不存在"）、最多列多少行 |
| `DEEP_MAX_BANNER_HOSTS` / `DEEP_MAX_BANNER_PORTS` / `DEEP_MAX_SNMP_HOSTS` | `40` / `6` / `25` | 主动深度的目标上限。SNMP 只发一次 `public`，不重试、不扫字典 |
| `DEEP_RDAP_URL` | 空 | 空 = 用 IANA 官方 RDAP 引导。**别填** `rdap.iana.org/domain/{domain}`（只提供 TLD 对象，对真实域名一律 404） |
| `SHODAN_API_KEY` 等 | 空 | 第三方数据源的 key，全部可选；以环境变量注入子进程，不进命令行 |

完整清单见 [`app/core/config.py`](app/core/config.py) —— 每一项都带中文注释说明为什么存在。

## 设计要点

想快速判断这个项目是不是"认真写的"，看这几处就够（详见 [`docs/DESIGN.md`](docs/DESIGN.md)）：

- **延迟**：Pro/Ultra 的三条支线（HTTP 探活 / DNS 邮件审计 / DNS CNAME 扇出）用
  `asyncio.gather` 并发，墙钟取 **max** 而不是求和；发现层的 DNS 情报与子域名发现同样并发。
- **上游抖动**：`stale-while-revalidate` 缓存（12h 新鲜 / 7d 可服务）+ **single-flight**
  合并同键并发请求。降级快照以 `fresh_ttl=0` 入缓存 —— 立刻能返回，但永远判 STALE，
  下次请求就会重试。
- **诚实降级**：`degraded`（骨干源全挂）、`probe_complete` / `audit_complete` /
  `takeover_complete`（是否被上限截断）都是对外字段，而不是日志里的一句话。
- **成本钉死**：单目标探活最多读 64 KiB（流式读取，读满即断）；证书采集有目标数上限；
  所有扇出并发都有 cap 且按实际目标数收敛。
- **判定从严**：接管只有"CNAME 指向托管商 **且** 正文命中该商悬空指纹"才判 High；
  单信号的进 Low 供人工复核，不计入 `vulnerable_count`。裸 `all` 按 RFC 7208 等价
  `+all` 判 Critical。
- **推断与观测分开**：主机型号是这套输出里唯一一个**推断**出来的字段，所以它强制带
  `evidence`（"哪条信号说了什么"）与 `confidence`（三档，只由最强那条证据决定），没有证据
  就返回 `null` 而不是空壳。第三方看到的东西（Shodan 的端口与 CVE）字段名里就带
  `internetdb_` / 措辞一律"候选"，绝不与本次扫描的观测混在一起。
- **可信输入边界**：域名先过 `normalize_domain`（它会进缓存键与文件名）；落盘前再做一次
  字符消毒 + 目录包含性校验；`extra="forbid"` 让 Union 校验报错而不是静默丢字段。
- **不拼 HTML**：前端全程 `createElement` + `textContent`。把目标页面标题塞进安全工具的
  界面上执行脚本，会是本项目最讽刺的一个漏洞。

## 开发

```bash
python -m pip install -r requirements-dev.txt

python -m pytest -q                  # 1559 个测试，全部离线
python -m ruff check .               # 规则集见 ruff.toml（刻意选窄：E/W/F/I）
python -m pyflakes app launcher.py reconifyx tests
python -m compileall -q app reconifyx tests launcher.py
```

测试**不访问外网**：API 用 `httpx.ASGITransport`，HTTP 探活用本地
`asyncio.start_server`，DNS 用桩。1.1.9 起深度层的四个出口（主机名解析 / IP 画像 /
域名注册 / 横幅与 SNMP）在 `tests/conftest.py` 里默认打桩 —— 没有这道桩，任何跑 `scan`
的测试都会去问公网解析器、去连 `192.0.2.1`（不可路由，每次都要等超时）。所以 CI 里不需要
网络，也不会因为上游抖动而红。

```bash
make test        # 见 Makefile：install / test / lint / run / build-exe / docker-*
```

目录结构：

```
app/
  core/      config domain cache jobs history singleflight metrics guards publicsuffix
  schemas/   全部对外 pydantic 模型
  services/  basic dns probe tls headers audit takeover risk diff export fingerprint(1.1.9)
  services/deep/     1.1.9 深度情报层 —— resolve ip_intel whois banner device active inventory
  static/    index.html app.js style.css favicon.svg
  main.py    FastAPI 应用 + 三条管线编排
reconifyx/   命令行入口（scan / dns / serve / version）
launcher.py  统一入口：双击=起服务，带参数=CLI
tests/       离线测试
docs/        设计与截图
```

## 打包

```bash
python -m pip install pyinstaller
python -m PyInstaller --noconfirm --clean ReconifyX.spec
# → dist/ReconifyX.exe
```

产物是单文件、只监听回环、自动选端口并打开浏览器。首次运行的 Windows Defender
提示取决于本机信誉设置；对外分发前应使用组织证书签名。

Windows 全量包（程序 + `tools\`）由 `scripts\assemble_windows_full_bundle.ps1` 组装：

```powershell
pwsh -File scripts\assemble_windows_full_bundle.ps1 `
  -ExePath dist\ReconifyX.exe -ToolsRoot D:\path\to\tools -OutputDir dist\portable
```

脚本会先在成品目录里跑 `ReconifyX.exe preflight --strict` 验证 18/18，再移除临时
`data\`/`res\` 并压缩。Release 工作流使用固定、带 SHA-256 校验的
`ReconifyX-windows-x64-toolchain-v2.zip`（工具链资产，放在 tag
`windows-toolchain-v2` 的预发布里），不会每次重新从上游漂移版本。许可证与来源见
[`docs/THIRD-PARTY-NOTICES.md`](docs/THIRD-PARTY-NOTICES.md)。

## 已知限制

诚实列出来，比假装没有好：

1. **FOFA 源依赖非官方中转站**，稳定性与合规性不受本项目控制，因此只当"增强源"：
   它挂了不影响骨干判定，只是 `assets` 为空。
2. **接管检测的 Azure 盲区**：Azure 悬空的信号本质是 CNAME 目标 NXDOMAIN，而本工具用
   "正文指纹"作第二信号，覆盖不到 NXDOMAIN 型变体。
3. **单进程内存态**：缓存与 job 存储在进程内，多 worker 部署需要换后端（`cache.py` /
   `jobs.py` 已留好抽象层与注释）。历史库是 SQLite，支持多进程读但仍是单机文件。
4. **job 保留 10 分钟**：过期后 `GET /scan/{id}` 返 404；结果 JSON 已落盘在 `res/`。
5. **不做端口扫描、不做爆破、不发包试探漏洞**。这是被动测绘 + 安全配置审计工具，
   不是漏洞扫描器。1.1.9 的横幅抓取与 SNMP 查询确实会连目标，但它只连**已经知道开着**
   的端口（端口来自 InternetDB / nmap / naabu / FOFA），每端口只连一次，并发与目标数各有
   上限，并且和探活、接管正文抓取走同一道主动探测授权闸；不做全端口探测 —— 那是 naabu /
   nmap 的活，再做一遍只会变慢并拉高告警。

## 贡献

见 [`CONTRIBUTING.md`](CONTRIBUTING.md)。安全问题请走 [`SECURITY.md`](SECURITY.md) 的
私下渠道，不要开公开 issue。

## 贡献者

| 贡献者 | 参与内容 |
|---|---|
| [Cat-liko](https://github.com/Cat-liko) | 项目设计、开发与维护 |

## 许可证

[AGPL-3.0](LICENSE)。如果你把它作为网络服务提供给他人使用，也需要开源你的修改。
