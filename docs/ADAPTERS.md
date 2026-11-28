# 外部工具适配层（Adapter Layer）设计

> 状态：**阶段 1 已交付，阶段 2/3 已实现**
> 版本：ReconifyX 1.1.0
> 读者：维护者、二次开发者、把 ReconifyX 接进自家 CI 的安全团队

这份文档解释"为什么适配层长成这样"。接口细节在 `app/services/adapters/base.py`，
工具矩阵与命令在 `app/services/adapters/registry.py`，每个工具的解析逻辑在
`app/services/adapters/{tool}_adapter.py`。

---

## 0. 一句话

**在现有 Basic / Pro / Ultra 管线外面加一层薄适配器，把成熟开源工具的产出翻译成
ReconifyX 已有的 schema；管线只增加"调用 + 合并"的接线，评分与编排一行不改。**

---

## 1. 为什么需要这一层

ReconifyX 1.0 的发现层是自建的：crt.sh + CertSpotter + FOFA。它有三个真实短板：

| 短板 | 具体表现 |
|---|---|
| 子域名覆盖有上限 | 证书透明度只记录"签过证书的名字"。内部用的 `dev-api`、`jenkins`、`staging` 这类没证书的名字永远看不到 |
| 技术指纹只有 FOFA 一家 | FOFA 中转站挂了（或没配密码），`AssetRecord.products` 就全空 |
| 探活是自研 httpx | 只取 status / title / Server。看不出框架、CDN、WAF、favicon hash 这些"能立刻缩小攻击面"的信号 |

而社区里这些能力早就被做透了：subfinder 聚合 30+ 数据源，amass 有被动 DNS 图谱，
dnsx/tlsx 能把证书 SAN 反推成子域，httpx 的 tech-detect 有 400+ 指纹，nuclei 的
takeover 模板比自研指纹表新得多。

**自己重写这些没有意义**；正确的做法是当"翻译官"。

---

## 2. 不做什么（边界，比做什么更重要）

这些是硬约束，写在这里是为了防止后续 PR 无意识越界：

1. **不改 `app/services/risk_service.py`**。适配器产出的新信号只通过已有字段
   （`AssetRecord.products`、`live_assets[].tech`、`enrichment`）进入评分视野，
   评分权重的调整是**独立的一次决策**，不在本层做。
2. **不改管线编排**。`_run_discovery` / `_run_pro_discovery` / `_run_ultra_discovery`
   各只多一行"调用并合并"，`asyncio.gather` 的结构、墙钟取 max 的设计不动。
3. **不做主动漏洞利用**。nuclei 只允许 takeover / misconfig 类模板标签，
   明确禁用 fuzz / brute / rce 类；masscan 之类"打满带宽"的工具不接。
4. **不引入重型 Python SDK**。只用 `asyncio.create_subprocess_exec` + 解析 stdout。
   新增运行时依赖：**零**。
5. **不把外部工具的原始输出直接透给用户**。全部先归一化、校验归属、去重、限量。

---

## 3. 目录布局

```
app/services/adapters/
├── __init__.py              对外只导出 enrich 入口 + 契约类型
├── base.py                  AdapterResult / AdapterObservation / Capability / BaseAdapter
├── runner.py                子进程执行器：超时、输出上限、进程树回收、环境净化
├── locate.py                工具定位 + 版本指纹（专治 httpx 同名冲突）
├── registry.py              @register 注册表、能力矩阵、优先级、配置解析
├── merge.py                 观测 → ReconifyX schema 的合并与限量
├── dns_memory.py            被动 DNS 记忆（SQLite，first_seen / last_seen）
├── pipeline.py              三条管线各自一个 augment_* 函数（唯一被 main.py 调用的入口）
├── subfinder_adapter.py     ┐
├── amass_adapter.py         │
├── assetfinder_adapter.py   │ 被动路线
├── findomain_adapter.py     │ route=passive
├── gau_adapter.py           │
├── theharvester_adapter.py  │
├── spiderfoot_adapter.py    ┘
├── dnsx_adapter.py          ┐ 解析路线
├── tlsx_adapter.py          ┘ route=dns
├── httpx_adapter.py         ┐
├── naabu_adapter.py         │
├── nmap_adapter.py          │ 主动路线
├── whatweb_adapter.py       │ route=active
├── wafw00f_adapter.py       │
├── katana_adapter.py        │
├── gowitness_adapter.py     │
├── nuclei_adapter.py        │
├── subjack_adapter.py       │
└── sn1per_adapter.py        ┘
```

一个工具一个文件，文件内自包含：`build_argv`（怎么调）+ `parse`（怎么读）。

---

## 4. 统一契约

### 4.1 `AdapterObservation` —— 标准化后的"一条资产"

这是所有工具输出的共同归宿。刻意做得**扁平且可选字段多**，因为不同工具能给出的
信息量差异巨大：subfinder 只知道一个域名，httpx 能给出 URL + 状态码 + 指纹 + CDN。

```python
class AdapterObservation(BaseModel):
    host: str                     # FQDN 或裸 IP（已小写、去尾点、剥通配符）
    kind: str = "subdomain"       # subdomain | ip | endpoint | url | email
    ip: Optional[str] = None
    ports: List[int] = []
    products: List[str] = []      # 技术/产品指纹（httpx tech、whatweb、FOFA 同义）
    urls: List[str] = []
    cnames: List[str] = []
    title: Optional[str] = None
    server: Optional[str] = None
    status_code: Optional[int] = None
    emails: List[str] = []
    detail: Dict[str, Any] = {}   # 工具特有但不进 schema 的上下文（如 naabu 的 tls 标记）
```

**为什么 `host` 必填、其余全可选**：合并层用 `host` 做 join 键。一个工具就算只贡献
"这个域名存在"也是有价值的一比特，不该因为"字段不全"被丢掉。

### 4.2 `AdapterResult` —— 一次调用的完整结果

规范要求的最小子集是 `results` / `degraded` / `degraded_reason` / `source_name`。
实际字段比它多，因为**可观测性是这个工具的核心卖点**（见 DESIGN.md §5 的降级语义）：

```python
class AdapterResult(BaseModel):
    source_name: str
    capability: str
    route: str
    ok: bool = True               # 本次是否真的产出了可解析数据
    skipped: bool = False         # 根本没跑（未启用 / 未安装 / 需要 root）
    degraded: bool = False        # 跑了但结果不可信（超时 / 崩溃 / 解析失败 / 截断）
    degraded_reason: Optional[str] = None
    results: List[AdapterObservation] = []
    records: int = 0              # 解析出的原始记录数（≠ results，因为可能被过滤）
    duration_ms: int = 0
    tool_version: Optional[str] = None
    source_path: Optional[str] = None   # 实际调用的二进制绝对路径（可审计）
    argv: List[str] = []                # 实际命令行（可审计，不含 key）
    stderr_tail: str = ""               # 末 2 KiB，给"为什么失败"提供线索
    truncated: bool = False             # 输出触发大小上限被截断
    notes: List[str] = []
```

### 4.3 三态语义（关键设计）

把 "失败" 拆成三种，因为它们对用户的意义完全不同。这是全层最容易写错的地方：

| 状态 | `ok` | `skipped` | `degraded` | 何时 | 用户该做什么 |
|---|---|---|---|---|---|
| 正常 | ✅ | ❌ | ❌ | 跑通并解析出数据 | 无 |
| 降级 | ❌ | ❌ | ✅ | 超时 / 崩溃 / 输出超标 / JSON 解析失败 | 看 `degraded_reason`，可能需要调超时或装依赖 |
| 未参与 | ❌ | ✅ | ❌ | 未启用 / 二进制没装 / 不满足 root 条件 | **什么都不用做**，这是正常配置状态 |

**为什么"没装工具"不算 degraded**：默认配置下用户没装 subfinder 是常态。
如果这算 degraded，那每次 Basic 扫描都会 `degraded=true`，而 `degraded` 在
ReconifyX 里意味着"骨干数据源全挂、结果可能严重缺失"——把这两个混在一起，
`degraded` 就废了，用户会开始忽略它。**宁可少一个信号，不能弄脏已有的信号。**

**为什么"用户显式启用但没装"也算未参与（而不是降级）**：`ADAPTER_PASSIVE_TOOLS=auto`
的含义是"装了就跑"，没装就是没装。只有当用户写了显式白名单
（`ADAPTER_PASSIVE_TOOLS=subfinder,amass`）而某个工具缺失时，才在 `notes` 里
明确写出"你点名要 amass，但它不在 PATH 上"——这是配置错误，不是数据降级。

### 4.4 `BaseAdapter` —— 模板方法

子类只实现两个方法，`run()` 由基类固定：

```python
class BaseAdapter:
    name: str                                  # "subfinder"
    capability: Capability                     # Capability.SUBDOMAIN
    route: Route                               # Route.PASSIVE
    binary: str = ""                           # 可执行文件名
    version_argv: tuple[str, ...] = ("-version",)
    version_regex: str = r"v?(\d+\.\d+[^\s]*)"
    fingerprint: str = ""                      # 版本输出里必须出现的特征
    plans: tuple[str, ...] = ("basic", "pro", "ultra")
    priority: int = 50                         # 重合能力时谁说了算
    needs_root: bool = False
    requires_api_key: str = ""                 # Settings 字段名，空则不需要

    def _build_argv(self, target, options, binary, workdir) -> list[str]: ...
    def _parse(self, output, target, options) -> list[AdapterObservation]: ...

    async def run(self, target: str, options: AdapterOptions) -> AdapterResult:
        # 固定流程，永不抛异常：
        #   1) 启用判定  2) root/active 闸  3) 定位+指纹  4) 建 argv
        #   5) 执行(超时/限额)  6) 解析(异常→degraded)  7) 组装 AdapterResult
```

`run()` 是 `async` 但**内部子进程是 await 的**，不占线程池；解析是纯 CPU 且体量受
`ADAPTER_MAX_OUTPUT_BYTES` 约束，直接在事件循环上跑（和 `takeover_service` 的
`assemble_takeover` 同样的判断）。

**`run()` 绝不抛异常**是硬约定。适配器是"增强"，它挂掉不能让一次扫描 500。
基类统一 `try/except Exception` 兜底，子类不需要重复写。

---

## 5. 执行器（`runner.py`）

四道闸，缺一道线上就会出事故：

### 5.1 超时

- 默认 `ADAPTER_TIMEOUT_SECONDS=120`，单适配器可用 `timeout` 类属性覆盖。
- `asyncio.wait_for` 包住整个读取过程，**不是**只包 `proc.wait()`——只包 wait 的话，
  一个持续输出的进程能靠 pipe 反压把读取协程永久挂住。
- 超时后 kill 进程**树**：POSIX 用 `start_new_session=True` + `os.killpg`；
  Windows 用 `proc.kill()` 再 best-effort `taskkill /PID <pid> /T /F`
  （`CREATE_NO_WINDOW` 防止弹黑窗——本项目会以 exe 形态双击运行，弹窗不可接受）。

### 5.2 输出上限

- `ADAPTER_MAX_OUTPUT_BYTES=32 MiB`（stdout），stderr 单独 64 KiB。
- **边读边计数**，超过立即停止读取并 kill。不能"先收集完再判大小"——一个吐 2 GB 的
  坏二进制会先把内存吃光。
- 触发上限 → `truncated=True` + `degraded=True` + `degraded_reason="output exceeded …"`。
  截断的行一律丢弃（半行 JSON 解析出垃圾比丢掉更糟）。

### 5.3 环境净化

子进程只拿到白名单环境变量：`PATH` / `SYSTEMROOT` / `TEMP` / `HOME` / `USERPROFILE`
/ `APPDATA` / 代理相关（大小写两种）/ `LANG`。再叠加：

- `NO_COLOR=1`、`TERM=dumb`、`CLICOLOR=0` —— 否则一堆 ANSI 转义混进 JSON 行；
- `PYTHONIOENCODING=utf-8`、`PYTHONUNBUFFERED=1` —— sn1per / theHarvester / SpiderFoot
  是 Python 写的，中文 Windows 上默认 cp936 编码会直接把 UTF-8 输出搞乱；
- 各工具的 API key（从 Settings 读，见 §9 表格）—— 以环境变量注入，**绝不写进 argv**
  （argv 会进日志、进 `AdapterResult.argv`、进 `/metrics`）。

**为什么要白名单而不是全量继承**：外部工具是第三方代码。全量继承意味着本进程里
任何 `AWS_SECRET_ACCESS_KEY`、`GITHUB_TOKEN`、`DATABASE_URL` 都会漏给它。默认最小权限。

### 5.4 原子性

需要写文件才能取结果的工具（whatweb、spiderfoot、gowitness）一律用
`tempfile.mkdtemp()` 的一次性工作目录，结束后整目录删除。理由：

- 它们的默认写法会往 cwd 或 `$HOME` 丢文件，污染项目目录 / 用户的 home；
- 固定路径在并发扫描时会互相覆盖（同一域名被 Basic + Pro 同时扫是常态）。

---

## 6. 工具定位与"同名不同程序"（`locate.py`）

**这是这个层最容易踩的坑，值得单独一节。**

`httpx` 这个名字有两个程序：

| | ProjectDiscovery httpx | Python httpx |
|---|---|---|
| 用途 | 批量 HTTP 探活 + 指纹，几十个 flag | `httpx` 包的 CLI，一个极简请求工具 |
| `-version` | `httpx v1.6.0` | 直接 argparse 报错 |
| 输出 | JSON lines | 单行响应体 |

本机装了 `httpx` Python 包，`PATH` 上**就有** `httpx.exe`。如果适配器盲信
`shutil.which("httpx")`，就会用一个完全不相干的程序去跑
`-l targets.txt -json -tech-detect`，结果是一堆 argparse 错误，而且会被误判成
"工具坏了"。

三道防线：

1. **版本指纹**：`fingerprint = r"^httpx v\d"`，版本输出必须匹配。不匹配 →
   `skipped`，`degraded_reason` 明说"found a different program named httpx"，并给出
   官方安装命令。这条信息比"失败"有用一百倍。
2. **显式路径**：`ADAPTER_BIN_DIR` 会被前置到子进程的 `PATH`；每个工具还有
   `<TOOL>_BIN` 单项覆盖（如 `HTTPX_BIN=/opt/pd/httpx`）。用户想用哪个就是哪个。
3. **结果缓存**：定位 + 指纹探测结果缓存 5 分钟（二进制 mtime 变化即失效）。
   否则一次 Ultra 扫描里 10 个适配器各自 exec 一次 `-version`，白花 1 秒。

---

## 7. 两条路线（passive / active）

用户要的是"总体走两个路线，被动扫描和主动扫描"。实现上分成三档，因为
"被动"这个词在安全圈被滥用得厉害，**说清楚比说好听重要**：

| Route | 打不打目标 | 谁看得见我们 | 工具 |
|---|---|---|---|
| `passive` | **一个包都不打**。只查第三方数据库/证书日志/搜索引擎 | 只有第三方 API 运营方 | subfinder, amass(-passive), assetfinder, findomain, gau, theHarvester, SpiderFoot |
| `dns` | 只打 DNS：查询目标**权威 NS** | 目标域的 DNS 运营方能看到我们的递归解析器出口 IP | dnsx, tlsx |
| `active` | TCP/UDP 直连目标主机 | 目标的 WAF / IDS / 运维看得一清二楚 | httpx, naabu, nmap, whatweb, wafw00f, katana, gowitness, nuclei, subjack, sn1per |

对外只有两个开关（对应用户的两条路线）：

```bash
ADAPTER_ROUTE=passive   # 默认：零暴露，Basic 用
ADAPTER_ROUTE=both      # 被动 + 解析 + 主动（主动需额外打开 ADAPTER_ACTIVE_ENABLED）
```

`dns` 档归到"主动路线"里，但**默认随 passive 一起跑**——因为它的噪声是"一次 DNS 查询"，
而收益是"证书 SAN 反推出的隐藏子域"，性价比极高。想彻底静默就设
`ADAPTER_ROUTE=passive` 并 `ADAPTER_DNS_TOOLS=`（空）。

---

## 8. 重合功能的替换策略

用户明确要求"替换重合的功能，把重复的换成功能强的"。这里有一个矛盾：
**适配器是增强，怎么让它"替换"而不是"叠加"？**

答案是引入 **priority + 就绪探测**，只在"更强的东西确实可用"时才关掉弱的那条：

```
能力 = subdomain 的候选（按 priority 降序）
  subfinder(90) > amass(85) > findomain(70) > assetfinder(60) > spiderfoot(50)
内置 = crt.sh / CertSpotter（相当于 priority 40）
```

规则：

1. **`ADAPTER_REPLACE_BUILTIN_SUBDOMAINS=false`（默认）**：叠加。内置跑，适配器也跑，
   结果并集去重。**最安全**，但会同时打第三方（内置 3 个源）和外部工具（各自的数据源）。
2. **`=true`**：若至少一个 `passive` 的子域名适配器**已就绪**（`locate()` 确认二进制
   存在且指纹匹配），则 `basic.discover()` 跳过 crt.sh / CertSpotter / FOFA，
   子域清单完全由适配器提供。

第 2 条是真正的"替换"，收益是**暴露面收敛**：crt.sh + CertSpotter + FOFA 是三个
第三方请求，换成 subfinder 是对外一个进程但内部聚合 30+ 源——从"ReconifyX 自己
挨个打一圈第三方"变成"交给一个成熟的聚合器"，请求特征更少也更像正常工具。

**风险与兜底**：跳过内置后如果适配器全挂，结果会是空的。所以：

- 只在**就绪探测通过**时才跳过（`shutil.which` + 版本指纹，不是"配置里写了"）；
- 跳过时 `SourceHealth` 里明确登记一条 `{name: "builtin-subdomains", ok: false,
  detail: "replaced by adapter: subfinder"}`，让用户知道清单来自谁；
- 若适配器实际产出为 0 而内置源没跑，`augment_basic` 会把 `degraded` 置回 `true`
  并写明原因——**绝不假装扫完了**（DESIGN.md §5 的同一原则）。

---

## 9. 工具矩阵

下面的 flag 都是**实测/官方文档确认过**的那几个，不是凭印象写的。每个适配器文件顶部的
docstring 记录了该工具的全部坑（那些坑比这张表长得多，也重要得多）。

| 工具 | 能力 | Route | 优先级 | 实际命令行要点 | 结果读取 | Key |
|---|---|---|---|---|---|---|
| subfinder | subdomain | passive | 90 | `-d -silent -nc -json -duc -rl`（**没有 `-j`**） | stdout JSONL | 可选 |
| amass | subdomain | passive | 85 | v5: `enum -d -silent -dir`；v4: 加 `-passive -nocolor`；**v5 没有 `-json`** | stdout 的 `FQDN:` 段 + workdir 文件 | 可选 |
| findomain | subdomain | passive | 70 | `-t -q --sqlite <workdir>/f.db`（`-v` 是 verbose，版本是 `-V`） | stdout 纯文本 | 可选 |
| assetfinder | subdomain | passive | 60 | `--subs-only <domain>`；**没有 `-version`**（`requires_version=False`） | stdout 纯文本 | 可选 |
| gau | url | passive | 85 | `--subs --threads --timeout <domain>`；**不用 `-o`**（那是 O_APPEND） | stdout 纯文本 URL | 可选 |
| theHarvester | osint | passive | 85 | `-d -b crtsh,certspotter,otx,urlscan,hackertarget -f <workdir>/harvest -l -q` | `<prefix>.json` 文件 | 可选 |
| spiderfoot | osint | passive | 50 | `[python] sf.py -s -t DOMAIN_NAME -u passive -o json -q`；`SPIDERFOOT_DATA` 隔离 | stdout（逗号单独成行的数组） | 可选 |
| dnsx | dns | dns | 90 | `-l -json -or -a -aaaa -cname -resp -silent`（**`-or` 必须**） | stdout JSONL | 不 |
| tlsx | tls | dns | 80 | `-l -json -san -cn -c -timeout`（**不加 `-cert`**） | stdout JSONL（`port` 是字符串） | 不 |
| httpx | http | active | 90 | `-l -json -td -title -status-code -web-server -cdn -rl`（**不开 `-tls-grab`/`-ss`**） | stdout JSONL | 不 |
| naabu | port | passive→active | 90 | 默认 `-passive`（Shodan InternetDB，零包）；主动模式 `-top-ports -rate -exclude-cdn` | stdout JSONL | 不 |
| nmap | port | active | 70 | `-sV --version-light -T2 -Pn --open --max-rate --host-timeout -oX`；Windows 加 `-sT` | XML 文件 | 不 |
| whatweb | tech | active | 80 | `-i --log-json=<file> --output-sync --colour=never -q` | JSON 数组文件 | 不 |
| wafw00f | waf | active | 80 | `-i -o <file> -f json --no-colors -T 7` | JSON 数组文件 | 不 |
| katana | url | active | 70 | `-list -jsonl -ob -or -fs rdn -d -rl`（**不开 `-headless`/`-aff`**） | stdout JSONL | 不 |
| gowitness | screenshot | active | 80 | `scan file -f --write-jsonl --skip-html --skip-network-logs`（需 `ADAPTER_SCREENSHOTS_ENABLED`） | `gowitness.jsonl` | 不 |
| nuclei | takeover | active | 85 | `-l -jsonl -tags takeover -severity -etags dos,brute -ni -duc`（**永不 `-dast`**） | stdout JSONL | 不 |
| subjack | takeover | active | 75 | `-w -o <file>.json -ssl -a`（**文件名必须 `.json`**） | JSON 数组文件 | 不 |
| sn1per | orchestrate | active | 40 | `sniper -t -m recon -w <workspace> -n`；仅 Linux、需要 root | `loot/` 目录里的 nmap XML + domains | 不 |

**API key 一律从环境变量注入**（适配器只读 Settings 字段，不读 argv）：

`SHODAN_API_KEY` `CENSYS_API_ID` `CENSYS_API_SECRET` `VIRUSTOTAL_API_KEY`
`SECURITYTRAILS_API_KEY` `BINARYEDGE_API_KEY` `GITHUB_TOKEN` `URLSCAN_API_KEY`
`CHAOS_KEY` `HUNTER_API_KEY`

没有 key 也能跑：subfinder 会自己跳过需要 key 的源并继续用免费的。这是它比自研
发现层强的地方——**降级是工具内建的行为，不是我们要处理的分支**。

一个特别的例子：**naabu 默认走被动模式**。`-passive` 查 Shodan InternetDB，一个包都不打
目标，所以这个适配器在 `ADAPTER_PASSIVE_ONLY` 为真时会把**自己的 route 改写成
`passive`** —— 曝光面必须如实声明，否则路由闸门就是错的。要真正的端口测绘就设
`NAABU_PASSIVE_ONLY=false` 并打开主动扫描。

---

## 10. 合并层（`merge.py`）

外部工具的输出是**不可信输入**（目标域名、页面 title、证书 CN 全都可能被攻击者影响），
所以进 schema 之前必须过一遍和内置源同样严格的清洗：

1. **清洗**：小写、去尾点、剥 `*.`、剥端口、剥协议、丢弃含 `/` `:` `空格` `*` 的值。
2. **归属校验**：`host == domain` 或 `host.endswith("." + domain)`。第三方数据源会
   混入别人的域名（FOFA 的模糊命中就是这个问题的教科书案例），一律丢弃。
3. **FQDN 语法校验**：复用 `app/core/domain.FQDN_RE`，和内置源同一把尺子。
4. **去噪**：子域层级超过 `ADAPTER_MAX_SUB_DEPTH`（默认 6）判为拼接垃圾——和
   `basic._is_fofa_noise` 同一思路。
5. **去重 + 限量**：`ADAPTER_MAX_NEW_SUBDOMAINS`（默认 5000）。超限时**排序后取前 N**
   并置 `truncated`，而不是随机截断——随机截断会让"这次比上次多了 3 个子域"这种
   diff 变成噪声。
6. **IP / 端口 / 指纹合并**：按 IP 聚合 `AssetRecord`，`hostnames`/`ports`/`products`
   做并集，`org`/`os`/`country`/`isp` 保留第一个非空值（先到先得，不猜）。

**合并是纯函数**：`merge_subdomains(base, extra)` / `merge_assets(base, extra)` 不碰
网络、不碰全局状态，可以直接单测。这也是为什么 `pipeline.py` 只负责"跑工具"，
而"怎么并"全在 `merge.py`。

---

## 11. 被动 DNS 记忆（`dns_memory.py`）

这是"风险变化监控"定位里最便宜、最被低估的能力。

**问题**：证书透明度有保留期，第三方 API 会限流，工具会临时挂掉。今天的扫描拿到
1200 个子域，明天上游抖动只拿到 300。用户看到的不是"上游不稳定"，而是
"**我的资产少了 900 个**"——这是 ASM 工具最严重的误报类型。

**做法**：每次扫描把观测到的 `host` 记进本地 SQLite（`data/adapters/dns_memory.db`）：

```sql
CREATE TABLE hosts (
    domain     TEXT NOT NULL,
    host       TEXT NOT NULL,
    first_seen REAL NOT NULL,
    last_seen  REAL NOT NULL,
    sources    TEXT NOT NULL,   -- "crt.sh,subfinder" 逗号分隔
    PRIMARY KEY (domain, host)
);
```

三个用途：

1. **召回**：本轮所有源都没给出某个曾经存在的 host 时，从记忆里补回来，并标注
   `recalled=true`。这直接强化了 `basic.py` 里"绝不返回空"的承诺。
2. **绝对不重复报取消**：`last_seen` 超过 `ADAPTER_DNS_MEMORY_RETAIN_DAYS`（默认 180）
   才真的遗忘。中间那段时间即使上游挂了，清单也不会缩水。
3. **first_seen 即变更信号**：`enrichment.dns_memory.new_hosts` 给出"本次首次出现"的
   数量。这正是"风险变化监控"要的东西——不需要 diff 历史快照，记忆库自己就有时间轴。

**成本**：一次扫描一条 `INSERT OR REPLACE`（批量 executemany），走
`asyncio.to_thread`（和 `HistoryStore` 同样的理由：SQLite 同步写不能上事件循环）。

**默认开启**（`ADAPTER_DNS_MEMORY_ENABLED=true`），因为它是纯本地、零网络、秒级。
不想留痕就关掉，或把 `ADAPTER_DATA_DIR` 指到 tmpfs。

---

## 12. 主动扫描的暴露面收敛

"深度要非常深，同时减少暴露的风险"——这两件事本来就冲突。解法不是"少扫"，而是
**把噪声花在最有信息量的地方**：

| 机制 | 默认 | 说明 |
|---|---|---|
| `ADAPTER_ACTIVE_ENABLED` | `false` | 主动扫描总闸。默认关：装完就能用被动，主动要显式打开 |
| `ADAPTER_ACTIVE_RATE_LIMIT` | `50` | 传给 naabu/httpx/katana 的每秒请求数（`-rate-limit` / `-rl`） |
| `ADAPTER_MAX_TARGETS` | `2000` | 喂给外部工具的目标数上限。超出按"有证书的主机优先"排序后截断 |
| `ADAPTER_MAX_CONCURRENCY` | `4` | 同时跑几个适配器。开太多会把本机 CPU/句柄打满，也让整批请求更像扫描 |
| `ADAPTER_SAFE_MODE` | `true` | 拒绝 root-only 与"高噪声"工具（见下） |
| `ADAPTER_ALLOW_ROOT_ACTIVE` | `false` | 允许 nmap SYN 扫描 / masscan 类需要 raw socket 的用法 |
| `-duc` / `-disable-update-check` | 强制 | 关掉各工具的自动更新检查（那是每轮一次的额外外联） |
| 每目标随机抖动 | 复用 `PER_TARGET_JITTER_SECONDS` | 和自研探活同一套 |

另外两条设计：

1. **`nmap` 只跑 `--version-light -T2`**，永不跑 `-sS -T4 -p-`。理由不是性能，
   是 `-T4` 的 SYN 洪峰会直接触发目标 WAF 的封禁规则，把人家的出口 IP 打黑——
   对一个"检查自家服务器安全性"的工具，这是不可接受的副作用。
2. **nuclei 的模板白名单**：只允许 `takeover` / `misconfig` / `exposure` 标签，
   `-no-interactsh` 关掉 OOB 回调（OOB 需要一个外部 interactsh 服务器，等于把
   "我们在测这个域"广播给第三方）。fuzz/brute/rce 类标签一律不接。

---

## 13. 接线（改动量）

`app/main.py` 每处只加一个 `await`，并把元组重新绑定：

```python
async def _run_discovery(domain_key):
    (subdomains, assets, degraded, sources), dns_intel = await asyncio.gather(...)
    # ↓ 新增：适配器增强（被动路线）。只合并，不改发现逻辑。
    enrichment, subdomains, assets, sources, degraded = await enrich.augment_basic(
        domain_key, subdomains, assets, sources, degraded, settings
    )
    data = ScanData(..., enrichment=enrichment)
```

Pro / Ultra 同理各加一处。`augment_*` 内部**永不抛异常**（任何异常 → 返回原值 +
一条 `skipped` 记录），所以对接线代码是零风险的。

`app/services/basic.py` 只加一个可选参数 `skip_backbone_sources: bool = False`
（默认 `False`，行为与 1.0 完全一致），用于 §8 的替换策略。

---

## 14. 开关清单

全部在 `app/core/config.py`，全部有中文注释解释"为什么存在"。摘要：

```bash
# 总开关
ADAPTERS_ENABLED=true
ADAPTER_ROUTE=passive                # passive | both | none
ADAPTER_PASSIVE_TOOLS=auto           # auto | 逗号白名单
ADAPTER_DNS_TOOLS=auto
ADAPTER_ACTIVE_ENABLED=false         # 主动扫描总闸
ADAPTER_ACTIVE_TOOLS=auto

# 成本与安全
ADAPTER_TIMEOUT_SECONDS=120
ADAPTER_MAX_OUTPUT_BYTES=33554432
ADAPTER_MAX_CONCURRENCY=4
ADAPTER_MAX_TARGETS=2000
ADAPTER_MAX_NEW_SUBDOMAINS=5000
ADAPTER_MAX_SUB_DEPTH=6
ADAPTER_ACTIVE_RATE_LIMIT=50
ADAPTER_SAFE_MODE=true
ADAPTER_ALLOW_ROOT_ACTIVE=false
ADAPTER_BIN_DIR=                     # 额外工具目录（前置到 PATH）
ADAPTER_REPLACE_BUILTIN_SUBDOMAINS=false

# 被动 DNS 记忆
ADAPTER_DNS_MEMORY_ENABLED=true
ADAPTER_DATA_DIR=data/adapters
ADAPTER_DNS_MEMORY_RETAIN_DAYS=180

# 单项二进制覆盖（httpx 同名冲突时的逃生口）
SUBFINDER_BIN=  AMASS_BIN=  HTTPX_BIN=  NUCLEI_BIN=  ...
```

---

## 15. 测试策略（离线硬约束）

规范要求：**不访问外网、不要求外部二进制已安装**。落地成三条规则：

1. **每个适配器一个 fixture 目录**：`tests/fixtures/adapters/<tool>/`，
   放该工具真实格式的固定输出（`basic.jsonl` / `empty.jsonl` / `malformed.txt` /
   `huge.txt`）。fixture 从工具官方 README 的样例输出抄写并手工补全，
   **不依赖任何在线服务**。
2. **唯一的注入点**：`app.services.adapters.runner.execute`。测试
   `monkeypatch.setattr(runner, "execute", fake)` 即可让任意适配器"跑起来"，
   不需要真二进制、也不需要 `shutil.which`。
3. **`conftest.py` 强制 `ADAPTERS_ENABLED=false`**：否则装了 subfinder 的开发机上
   跑 `pytest` 会真的去扫域名。这是整个仓库最重要的一条测试卫生规则——
   和现有的"DNS 一律走桩"同级。

覆盖的失败路径（每个适配器至少这些）：正常 / 空输出 / 畸形输出 / 超时 /
缺失二进制 / 输出超限。另加：

- `test_adapter_core.py`：runner 的超时、输出上限、环境白名单、进程树回收；
- `test_adapter_locate.py`：httpx 同名冲突必须判 `skipped` 而不是"失败"；
- `test_adapter_registry.py`：能力矩阵、优先级排序、白名单/黑名单解析；
- `test_adapter_merge.py`：归属校验、去噪、限量、资产并集；
- `test_adapter_dns_memory.py`：first_seen 不被覆盖、召回、超期遗忘（tmp_path）；
- `test_adapter_pipeline.py`：Basic 管线端到端（全部打桩），断言子域多了、
  `enrichment.sources` 有记录、适配器抛异常时结果与 1.0 完全一致。

---

## 16. 分期与验收

| 阶段 | 内容 | 状态 |
|---|---|---|
| 1 | 契约 + runner + locate + registry 骨架 + 本文档 | ✅ 已交付 |
| 2 | subfinder / dnsx / httpx 三个最高优先适配器接 Basic | ✅ 已交付（实际接了 19 个） |
| 3 | 其余适配器接 Pro / Ultra；`.env.example` / DESIGN.md / README / CHANGELOG 更新 | ✅ 已交付 |

**回归不变量**（每次提交都要满足）：把 `ADAPTERS_ENABLED` 设为 `false` 时，所有扫描输出与
1.0 **完全一致**（字段、数量、排序都不变，只有多出的 `enrichment=null`）。这条由
`tests/test_adapter_pipeline.py::TestDisabledIsIdentity` 断言 —— 它是"只加一层、不动原逻辑"
最硬的证据。

当前测试规模：**500 个测试**（1.0 是 284 个，新增 216 个）。

## 17. 配套脚本

| 脚本 | 用途 |
|---|---|
| `scripts/install_tools.ps1` | Windows 一键安装工具链。默认只装被动路线；`-Active` 才装主动路线；`-DryRun` 只看命令 |
| `scripts/fake_tools.py` | **离线联调工具链**：一条命令在本机装出 18 个假工具，各自输出 fixture 内容 |
| `scripts/make_adapter_fixtures.py` | fixture 生成器（一次性脚手架；生成后 fixture 就是受版本管理的普通文件） |

`fake_tools.py` 值得单独说：单测把 `runner.execute` 打桩了，证明的是"解析 + 合并"对不对，
但**没有覆盖"真的起一个子进程、真的读它的 stdout"** 这一段 —— 而那恰恰是最容易在别人
机器上翻车的地方（编码、换行、路径、退出码）。所以它在本机装一批只有几十字节的
"工具"，各自输出真实的 fixture 内容，行为与真工具的参数形态一致（有的写文件、有的打
stdout）。于是整条真实管线可以在**零网络、零真实二进制**下跑通：

```bash
python scripts/fake_tools.py --install ./tools
ADAPTER_BIN_DIR=./tools reconifyx tools
ADAPTER_BIN_DIR=./tools reconifyx scan example.com --active -p ultra
```

Windows 上装的是 `.cmd` 垫片（实测 `CreateProcess` 能直接执行 `.cmd`），POSIX 上是
`#!/bin/sh` 脚本。SpiderFoot 的 `sf.py` 例外地装成真的 `.py` 文件 —— 适配器用
`[sys.executable, sf.py]` 调它，`.cmd` 垫片会被 Python 当脚本解析而失败。
