# 外部工具适配层（Adapter Layer）设计

> 状态：**阶段 1 已交付，阶段 2/3 已实现**
> 版本：ReconifyX 1.1.8（适配层自 1.1.0 引入；§18 / §19 为 1.1.1 新增，§24 为 1.1.8 新增）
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
├── sherlock_adapter.py      │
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
    kind: str = "subdomain"       # subdomain | ip | endpoint | url | email | account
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
    truncated: bool = False             # **stdout** 触发大小上限（失控输出 → 已 kill）
    stderr_truncated: bool = False      # **stderr** 用满 64 KiB 诊断预算（没 kill，见 §5.2）
    notes: List[str] = []
```

### 4.3 三态语义（关键设计）

把 "失败" 拆成三种，因为它们对用户的意义完全不同。这是全层最容易写错的地方：

| 状态 | `ok` | `skipped` | `degraded` | 何时 | 用户该做什么 |
|---|---|---|---|---|---|
| 正常 | ✅ | ❌ | ❌ | 跑通并解析出数据 | 无 |
| 降级 | ❌ | ❌ | ✅ | 超时 / 崩溃 / stdout 超标 / JSON 解析失败 | 看 `degraded_reason`，可能需要调超时或装依赖 |
| 未参与 | ❌ | ✅ | ❌ | 未启用 / 二进制没装 / 不满足 root 条件 / **冷却中** | **什么都不用做**，这是正常配置状态 |

**超时抢救回来的记录仍然算"降级"**：`ok=False` + `results` 非空（见 §5.1）。
数据可以用，但它没跑完，所以不能当作"覆盖已经接住"的证据 —— §8 里清 `degraded`
的条件只接受 `ok=True` 的适配器。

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

**每个适配器自己声明单次超时（1.1.8）。** 它写在类属性 `timeout` 上，只有写 `0` 时才回落到
全局 `ADAPTER_TIMEOUT_SECONDS=120`。以前所有适配器共用一个 120 秒：一个常态 11 秒结束的
工具（amass）多等的那 109 秒没有任何收益，而一个永远跑不完的工具能把整次扫描拖成"没反应"。
取值如下（逐条在 `app/services/adapters/*_adapter.py` 的类属性上可查，括号里是实测依据）：

| 适配器 | 超时 | 依据 |
|---|---|---|
| amass | 45s | 能出结果时 11 秒结束，出不来就一直挂到超时 |
| assetfinder | 40s | 实测 5 秒 |
| dnsx | 60s | 实测 0.2 秒（慢机器也够） |
| findomain | 70s | 实测 15 秒（示例域），大域更久 |
| gau | 45s | 实测 60 秒都没跑完（要拉整份 wayback / commoncrawl 索引） |
| gowitness | 150s | 等浏览器渲染；300 秒能把整次 Ultra 拖成"没反应" |
| httpx | 120s | 批量探活，单目标 0.5 秒起 |
| katana | 60s | 实测 11 秒 |
| naabu | 120s | 端口扫描，目标多时慢 |
| nmap | 120s | 墙钟 ≈ `--host-timeout` × 目标数；150 秒仍未结束时继续等只是把"慢"变成"卡住" |
| nuclei | 150s | 模板多、目标多，比其它工具宽 |
| sherlock | 90s | 16 站 × 2 用户 = 10 秒；90 秒够跑 3 个用户名 |
| sn1per | 1800s | 它会串行调几十个工具，是最慢的一个 |
| spiderfoot | 60s | 默认模块集 15~16 秒；以前给 180 秒只是把"失败"推迟三分钟 |
| subfinder | 110s | 实测 53 秒（一个 2.5 万条结果的病态域），正常域名 5~15 秒 |
| subjack | 40s | 实测 0.2 秒 |
| theHarvester | 90s | 实测 27 秒（5 个源） |
| tlsx | 90s | 每目标一次 TLS 握手，目标多时慢 |
| wafw00f | 90s | 单目标 1.8 秒；串行 + 每目标 7s 超时 |
| whatweb | 90s | 每目标十几次探测；目标上限同时收到 12（见 §24.3） |

两个刻意的取舍写在 §24.3：**不要拿全局值去救单个工具**（放松的会是另外十九个），
**超时和目标上限必须一起收**（只收超时，结果是每天都有几个目标被砍在半路）。

其余三条硬规则没有变：

- `asyncio.wait_for` 包住整个读取过程，**不是**只包 `proc.wait()`——只包 wait 的话，
  一个持续输出的进程能靠 pipe 反压把读取协程永久挂住。
- 超时后 kill 进程**树**：POSIX 用 `start_new_session=True` + `os.killpg`；
  Windows 用 `proc.kill()` 再 best-effort `taskkill /PID <pid> /T /F`
  （`CREATE_NO_WINDOW` 防止弹黑窗——本项目会以 exe 形态双击运行，弹窗不可接受）。
- **超时不等于零产出**（1.1.4）：`run()` 会先把已经收集到的输出交给 `_parse`，
  抢救回来的记录带在 `AdapterResult.results` 里，并附一条
  `timed out after Xs; kept N record(s) already produced` 的 note。
  `ok` 仍然是 `False`（工具确实没跑完），所以它不能用来清 `degraded`（见 §8）。
  在此之前，nmap（`--host-timeout 5m` × 25 个目标、`-T2` 礼貌模式，几乎必然超时）
  和 whatweb 会报告"0 个资产"，而 `parsers` 里专门为这个时刻写的截断抢救是死代码。

### 5.2 输出上限

- `ADAPTER_MAX_OUTPUT_BYTES=32 MiB`（stdout），stderr 单独 64 KiB —— 但两者的
  **处置方式不同**（1.1.4 修正）：
  - **stdout 超标** = 工具失控，立即停止读取并 kill（保留原行为），
    `truncated=True` + `degraded=True` + `degraded_reason="stdout exceeded …"`；
  - **stderr 超标** = 只是诊断信息用完了预算，**继续读并丢弃**，不 kill。
    必须继续读：停读会让管道写满、子进程阻塞，最后变成"超时"，反而更糟。
    此时 `stderr_truncated=True`，而 `truncated` 保持 `False`。

  为什么要分开：很多工具会往 stderr 打大量警告（Ruby/Python 运行时的告警、
  amass 每个数据源的错误、whatweb 的弃用提示，几十个目标就够 64 KiB）。
  旧实现用同一段"读满就杀"的逻辑处理两者，于是工具跑到一半被自己人打死、
  后半段结果全丢，而报告写着"output exceeded 33554432 bytes"——
  真实原因是 64 KiB stderr，两个数字差了三个数量级，读到的人根本查不下去。
- **边读边计数**，不能"先收集完再判大小"——一个吐 2 GB 的坏二进制会先把内存吃光。
- 截断的行一律丢弃（半行 JSON 解析出垃圾比丢掉更糟）。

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
| `passive` | **一个包都不打**。只查第三方数据库/证书日志/搜索引擎 | 只有第三方 API 运营方 | subfinder, amass(-passive), assetfinder, findomain, gau, theHarvester, SpiderFoot, Sherlock |
| `dns` | 只打 DNS：查询目标**权威 NS** | 目标域的 DNS 运营方能看到我们的递归解析器出口 IP | dnsx |
| `active` | TCP/UDP 直连目标主机 | 目标的 WAF / IDS / 运维看得一清二楚 | httpx, naabu, nmap, whatweb, wafw00f, katana, gowitness, nuclei, subjack, sn1per, **tlsx** |

`tlsx` 在 1.1.3 从 `dns` 挪到了 `active`：它对 443 做 TCP + TLS 握手，不是一次 DNS
查询。分类写错的那一版里，它在 `ADAPTER_ROUTE=passive` 下也会向目标发起连接 ——
一个"零暴露"配置实际会打目标，这比缺一个功能严重得多。

对外是三个开关：路线、主动总闸、授权范围。

```bash
ADAPTER_ROUTE=both              # 默认（1.1.1 起）：被动 + DNS + 主动
ADAPTER_ROUTE=passive           # 零暴露：只被动 + DNS，一个 TCP 包都不打目标
ADAPTER_ACTIVE_ENABLED=true     # 默认（1.1.1 起）：运营者愿不愿意做主动扫描
ADAPTER_ACTIVE_SCOPE=consent    # 默认（1.1.7 起）：逐次确认，不校验域名清单（见 §18.0）
```

`both` + `true` 不等于"随便打"：主动路线能不能真的发包，由 §18 的授权策略决定。
1.1.7 起默认策略是 `consent` —— 是否真的向目标发 HTTP/TCP，由**这一次扫描自己声明**
（网页勾"主动探测" / CLI `--mode active|both` / API `modes.active=true`），不声明就不发；
想回到"只打清单里的域"仍然可以切 `allowlist`（见 18.2），`--authorize` 会自动切过去。

`dns` 档归到"主动路线"里，但**默认随 passive 一起跑**——因为它的噪声是"一次 DNS 查询"，
而收益是"证书 SAN 反推出的隐藏子域"，性价比极高。想彻底静默就设
`ADAPTER_ROUTE=passive` 并 `ADAPTER_DNS_TOOLS=`（空）。

> 1.1.4 之前这句话是假的：`ADAPTER_DNS_TOOLS` 定义了、CLI 会写、文档写了，但
> **没有任何代码读它** —— 照这个配方做完，`dnsx` 每次扫描照样把已发现的名字拿去查
> 对方的权威 NS，而且没有提示。现在它真的过滤 DNS 档（`registry._dns_allowlist()`），
> 并且空值在这里是"全禁用"（与另外两条白名单不同：DNS 档属于 passive 路线，
> 没有别的关法，而"留空 = 静默"正是这个开关存在的理由）。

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
- 若适配器实际产出为 0 而内置源没跑，`augment_passive` 会把 `degraded` 置回 `true`
  并写明原因——**绝不假装扫完了**（DESIGN.md §5 的同一原则）。

**`degraded` 的两个方向都曾经判错（1.1.4）**，现在各有一条规则与一组测试：

1. **清掉它**需要"适配器真的带回了新主机"，判据是"适配器候选 ∩ 相对入参的新增"非空，
   **不是**"合并后的清单非空"。后者包含入参里既有的子域，于是 `dnsx` 这种只会回显
   喂进去名字的 DNS 档适配器，能把"骨干源全挂"洗成"已被接住"，还多一条 `ok=True`
   的假贡献行 —— 覆盖没有任何改善，报告却说没事了。
2. **置上它**需要覆盖度真的不可知：内置源被替换、没有任何适配器贡献主机、最终清单为空。
   这时返回 `degraded=true` + 一条写明"空清单不等于没有子域"的 note。
   判据优先看 `SourceHealth` 里那条 `builtin-subdomains … replaced by adapter`
   记录，而不是只看配置开关 —— 开关打开但适配器没就绪时内置源照跑，按配置判断会反向撒谎。

---

## 9. 工具矩阵

下面的 flag 都是**实测/官方文档确认过**的那几个，不是凭印象写的。每个适配器文件顶部的
docstring 记录了该工具的全部坑（那些坑比这张表长得多，也重要得多）。

| 工具 | 能力 | Route | 优先级 | 实际命令行要点 | 结果读取 | Key |
|---|---|---|---|---|---|---|
| subfinder | subdomain | passive | 90 | `-d -silent -nc -json -duc -rl`（**没有 `-j`**） | stdout JSONL | 可选 |
| amass | subdomain | passive | 85 | v5: `enum -d -dir -timeout`（**不加 `-silent`**，它会把唯一的 `FQDN:` 清单一起吞掉）；v4: 再加 `-passive -nocolor`；**v5 没有 `-json`** | stdout 的 `FQDN:` 段 + workdir 文件 | 可选 |
| findomain | subdomain | passive | 70 | `-t -q --sqlite <workdir>/f.db`（`-v` 是 verbose，版本是 `-V`） | stdout 纯文本 | 可选 |
| assetfinder | subdomain | passive | 60 | `--subs-only <domain>`；**没有 `-version`**（`requires_version=False`） | stdout 纯文本 | 可选 |
| gau | url | passive | 85 | `--subs --threads --timeout <domain>`；**不用 `-o`**（那是 O_APPEND） | stdout 纯文本 URL | 可选 |
| theHarvester | osint | passive | 85 | `-d -b crtsh,certspotter,otx,urlscan,hackertarget -f <workdir>/harvest -l -q` | `<prefix>.json` 文件 | 可选 |
| spiderfoot | osint | passive | 50 | `[python] sf.py -s -t DOMAIN_NAME -m <模块清单> -o json`；**不用 `-u passive`**（会跑 172 个模块，含爬站/端口扫描），**不传 `-q`**（会连错误一起藏掉） | stdout（逗号单独成行的数组） | 可选 |
| sherlock | osint | passive | 40 | `<用户名…> --no-color --print-found --timeout 8 --folderoutput <workdir> --site <站名>`（`--site` 可重复，站名拼错则整体拒绝执行） | stdout 的 `[+] 站名: url` 行 | 不 |
| dnsx | dns | dns | 90 | `-l -json -or -a -aaaa -cname -resp -silent`（**`-or` 必须**） | stdout JSONL | 不 |
| tlsx | tls | active | 80 | `-l -json -san -cn -c -timeout`（**不加 `-cert`**） | stdout JSONL（`port` 是字符串） | 不 |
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
目标，所以这个适配器在 `NAABU_PASSIVE_ONLY` 为真时会把**自己的 route 改写成
`passive`** —— 曝光面必须如实声明，否则路由闸门就是错的。要真正的端口测绘就设
`NAABU_PASSIVE_ONLY=false`：那时它才走 §18 的授权范围闸门（主动总闸自 1.1.1 起默认已开）。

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
| `ADAPTER_ACTIVE_ENABLED` | `true` | 主动扫描总闸。1.1.1 起默认开；但"开"只表示运营者愿意，真正能否发包由下一行的授权范围决定 |
| `ADAPTER_ACTIVE_SCOPE` | `consent` | 目标授权策略。1.1.7 起默认 `consent`：不校验域名清单，出不出网由本次扫描自己声明（见 18.0）。`allowlist` 档仍然保留静态清单（出厂只放行官方测试靶与 RFC 保留域） |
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
    enrichment, subdomains, assets, sources, degraded = await enrich.augment_passive(
        domain_key, subdomains, assets, sources, degraded, settings
    )
    data = ScanData(..., enrichment=enrichment)
```

Pro / Ultra 同理各加一处。`augment_*` 内部**永不抛异常**（任何异常 → 返回原值 +
一条 `skipped` 记录），所以对接线代码是零风险的。

`app/services/basic.py` 在 1.1.0 加了一个可选参数 `skip_backbone_sources: bool = False`
（默认 `False`，行为与 1.0 完全一致），用于 §8 的替换策略；1.1.1 又加了冗余被动源的
接线（`PASSIVE_EXTRA_SOURCES`，见 §19）—— 两处都是"不改变既有返回值"的加法。

---

## 14. 开关清单

全部在 `app/core/config.py`，全部有中文注释解释"为什么存在"。摘要：

```bash
# 总开关
ADAPTERS_ENABLED=true
ADAPTER_ROUTE=both                   # passive | active | both | none（1.1.1 起默认 both）
ADAPTER_PASSIVE_TOOLS=auto           # auto | 逗号白名单
ADAPTER_DNS_TOOLS=auto
ADAPTER_ACTIVE_ENABLED=true          # 主动扫描总闸（1.1.1 起默认开；1.1.3 起也管自研探活）
ADAPTER_ACTIVE_SCOPE=consent         # consent | allowlist | off | any（1.1.7 起默认 consent：逐次确认，不查清单，见 §18.0）
ADAPTER_ACTIVE_ALLOWLIST=scanme.nmap.org,scanme.sh,example.com,example.net,example.org   # 只在 scope=allowlist 时生效
ADAPTER_ACTIVE_TOOLS=auto

# 成本与安全
ADAPTER_TIMEOUT_SECONDS=120           # 只是兜底：1.1.8 起每个适配器自带 timeout（见 §5.1）
ADAPTER_MAX_OUTPUT_BYTES=33554432
ADAPTER_MAX_CONCURRENCY=4
ADAPTER_MAX_TARGETS=2000
ADAPTER_MAX_NEW_SUBDOMAINS=5000
ADAPTER_MAX_SUB_DEPTH=6
ADAPTER_ACTIVE_RATE_LIMIT=50
ADAPTER_SAFE_MODE=true
ADAPTER_ALLOW_ROOT_ACTIVE=false
ADAPTER_BIN_DIR=                     # 额外工具目录（前置到 PATH）
ADAPTER_REPLACE_BUILTIN_SUBDOMAINS=false   # 1.1.1 的决定：不替换，内置三源保留

# Sherlock（1.1.8，用户名 → 社交 / 代码平台账号，见 §24.1）
SHERLOCK_USERNAMES=                  # 留空 = 从域名推导品牌名；支持 {domain}
SHERLOCK_SITES=GitHub,Twitter,...    # 必须与 data.json 的站名完全一致；留空 = 全量 480 站
SHERLOCK_SITE_TIMEOUT=8              # 每站单次请求超时
SHERLOCK_MAX_USERNAMES=3             # 用户名是串行的，每多一个墙钟大致翻一倍

# 被动冗余源（1.1.1）
PASSIVE_EXTRA_SOURCES=auto           # auto | none | 逗号清单
PASSIVE_COOLDOWN_ENABLED=true        # 被 429 的源进入冷却期,期间不发请求
PASSIVE_COOLDOWN_SECONDS=900         # 上游没给 Retry-After 时的默认冷却
PASSIVE_COOLDOWN_MAX_SECONDS=21600   # 冷却上限(6h)
PASSIVE_STATE_PATH=                  # 冷却状态文件;留空=跟随 HISTORY_DB_PATH 同目录
PASSIVE_MAX_RESULTS_PER_SOURCE=3000
PASSIVE_EXTRA_BUDGET_SECONDS=20      # 冗余源整组共享的墙钟预算

# 被动 DNS 记忆
ADAPTER_DNS_MEMORY_ENABLED=true
ADAPTER_DATA_DIR=data/adapters
ADAPTER_DNS_MEMORY_RETAIN_DAYS=180

# 结果文件保留期（1.1.3）：res/ 只保留最近 N 个，0 = 不清理
RESULT_MAX_FILES=200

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
| 2 | subfinder / dnsx / httpx 三个最高优先适配器接 Basic | ✅ 已交付（实际接了 20 个） |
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

---

## 18. 主动扫描的授权范围（1.1.1，1.1.7 修订默认策略）

§12 讲的是"怎么把噪声花在最有信息量的地方"。这一节讲更前面的一件事：**这一下到底允不允许打出去。**
1.1.7 起，这个问题改成每次扫描都被真的问一遍（18.0），而不再由一份静态清单预先回答。

### 18.0 1.1.7 起默认策略是 consent

`ADAPTER_ACTIVE_SCOPE` 的出厂值在 1.1.7 从 `allowlist` 换成了 `consent`。四档现在是：

| 档 | 要不要域名清单 | 谁决定这一次能不能发包 | 用在哪 |
|---|---|---|---|
| `consent`（默认） | 不要 | **这一次扫描自己声明**：网页勾"主动探测" / CLI `--mode active\|both` / API `modes.active=true` | 日常手动扫描 —— 你能当场回答"这个域我有授权" |
| `allowlist` | 要 | 静态清单 `ADAPTER_ACTIVE_ALLOWLIST`（1.1.6 及之前的默认档，匹配规则见 18.2） | 给无人值守的批量任务固定边界；`--authorize` 会自动切到这一档 |
| `off` | 不要 | 谁都不许：一律不发 HTTP/TCP（DNS 查询照旧，见 18.7） | 想把主动扫描长期封死 |
| `any` | 不要 | 什么都不检查，连"声明"也不要（风险见 18.4） | 只给已有书面授权、无人值守的批量任务 |

`consent` 的判定分两层，缺一层都会出事：

- **目标层面没有限制**：`is_authorized()` 一律返回 True —— 它回答的是"策略上这个目标
  是否被排除"，而不是"这一次有没有人点头"。把这两个问题合成一个布尔值，正是 18.1
  那套论证要拆开的。
- **发包层面看本次声明**：阶段入口用 `contextvars` 打一个标记（`scope.consent_scope(active)`），
  `active_scope_reason()` 读这个标记。所以**绕过扫描管线直接调 `adapter.run()` 依然会被拒**
  —— 第二层闸没有变成摆设。

`ADAPTER_ACTIVE_ENABLED=false` 仍然凌驾于它之上：运营者偏好 ≥ 本次确认，一个"这台机器
不做主动扫描"的部署不该被一次勾选打开。

**为什么换**：那份静态清单把"授权"这个动作固化成了**配置**。每加一个自家域名就要改
`.env`、重启、再祈祷后缀没写错，真实结局是所有人最后都写成 `any` —— 一份没人维护的清单
比没有清单更危险，因为它让人以为自己有控制。改成逐次确认之后，"要不要打这个域"这个
问题每一次都会被真的问一遍。清单模式并没有删掉：给无人值守任务固定边界是合理需求，
只是它现在是**一个选项**，而不是出厂姿态 —— 一行就切回去：

```bash
ADAPTER_ACTIVE_SCOPE=allowlist   # 想要静态清单时；--authorize 也会自动切过来
```

报告里这一项因此也变了：`active_scope.mode` 是 `consent`、`authorized=true`，而 `reason`
恒为 `null` —— 否则 `authorized=true` 与"did not ask for it"同时出现，会让人以为工具坏了。
这一轮实际发了什么包，由 `probe_note` 与 `modes` 字段回答（见 18.8）。

### 18.1 两层闸，回答两个不同的问题

| 旋钮 | 回答的问题 | 性质 | 出厂值 |
|---|---|---|---|
| `ADAPTER_ACTIVE_ENABLED` | 这台机器上的运营者想不想做主动扫描？ | 偏好 | `true` |
| `ADAPTER_ACTIVE_SCOPE` | 这一次凭什么判定"可以打"？ | 策略 | `consent` |

`ADAPTER_ACTIVE_ALLOWLIST` 不在上面这两行里：1.1.7 起它只是 `allowlist` 档的**输入**
（具体哪些域被授权，属于"事实"这一维），默认的 `consent` 档根本不用它做判定
（只把它原样记进报告）。

把偏好和策略合成一个布尔值，最常见的失败形态是这样：为了在 CI 里跑通 httpx，临时
`export ADAPTER_ACTIVE_ENABLED=true`；这份环境变量被复制进另一个项目；那个项目扫的
是客户给的第三方域名。"我打开了主动扫描"于是被自动解释成"任何域名都可以打" —— 而
没有任何人能回答"谁批准了打这个域"。

反方向同样成立：如果把"清单非空"当成总闸（清单里有东西就开打），一条为临时测试加
进去的条目会永久留在清单里，半年后没人敢删，也没人说得清它当初是干什么的。

**偏好是当下的、会变的、可以随手打开的；边界是长期的、要留痕的、不能被顺手打开的。**
它们必须能在不同时间、由不同的人、以不同的力气改动，所以偏好与策略是两个旋钮，不是一个。
1.1.7 换了"边界"的来源：它不再是一份静态清单，而是**这一次扫描的显式声明**（18.0）；
清单因此退回成 `allowlist` 档的一个选项，不再是独立的第三层。

实现只有一处：`app/services/adapters/scope.py` 负责判定，`base.py::_gate_reason` 的
主动分支负责调用。所有主动工具的闸门都从这里过，测试才可能覆盖全。1.1.7 起阶段入口
先算一次 `active_verdict()`，`_gate_reason` 是第二层防绕过（见 18.7）。

### 18.2 allowlist 的匹配规则

下面这些规则只在 `ADAPTER_ACTIVE_SCOPE=allowlist` 时决定"放不放行"；默认的 `consent`
档不用它做判定，那份清单在报告里只剩"当时配了什么"的信息量，不再拦任何东西。

- **按标签后缀匹配，不是子串**（`merge.is_within`）：写 `example.com` 覆盖
  `a.example.com` 与 `example.com` 本身，但**绝不**覆盖 `badexample.com`，也绝不覆盖
  `corp.example.com.evil.net`。少写那个点就是把别人的域名当成自己的资产 —— 这类 bug
  在安全工具里不可接受，所以宁可要求"必须带点"。
- **输入先归一化**：`https://A.Example.com:8443/login` 会被理解成 `a.example.com`；
  尾部根点去掉、`*.` 前缀剥掉、大小写统一。命令行里粘贴 URL 是常态，要么正确理解，
  要么明确拒绝，绝不能拿 `https://...` 去比后缀（那样永远不匹配，而用户会以为
  "我明明授权了"）。
- **裸 IP 只做精确匹配**：清单里的 `10.0.0.5` 不会放行 `10.0.0.50`，也不会因为
  `10.0.0.5` 以 `0.0.5` 结尾就放行别人 —— 后缀匹配对 IP 毫无意义。
- **支持网段（1.1.2）**：`10.0.0.0/24`、`2001:db8::/32` 按 `ipaddress` 判定归属，
  主机位会被归一化（`10.0.0.5/24` → `10.0.0.0/24`）。网段条目**只**匹配 IP，
  永远不会放行一个域名。
- **支持有效期（1.1.2）**：`test.corp.com:2026-12-31` 在这一天结束时仍然有效，
  次日起自动失效。写错日期（`2026-13-45`）**按拒绝处理**，不会退化成"永久有效" ——
  一个写错的到期日悄悄变成永不到期，正好是这个功能最坏的失效方式。
  `test.corp.com:8443` 里的 `8443` 仍然被当作端口（正则要求完整的 `YYYY-MM-DD`），
  不会被误读成"到期年份 8443"。
- **写错的条目会出现在报告里**：`*`、`https://`、`10.0.0.0/99` 这类既不放行、
  也不静默消失，而是进 `active_scope.rejected`（CLI `tools` 也会打印）。
  静默丢弃的后果是"我以为授权了，其实一次都没跑" —— 这种沉默失败比明确报错危险得多。
  `https://a.example.com/x` 这类粘 URL 的输入仍按老习惯被正确理解（只有"斜杠前是 IP"
  的才判成坏网段）。
- **RFC 保留域永远放行**：`.test` / `.example` / `.invalid` / `.localhost`
  （RFC 2606 / 6761）不受清单影响。它们不属于任何人，拿来冒烟测试最安全。
- **清单为空 = 谁都不许**（保留域除外）。漏配的方向必须是"打不出去"，不能是"全都放行"。
- **同名条目按"最晚到期"合并（1.1.4）**：``test.corp.com:2026-01-01,test.corp.com``
  以前按"先到先得"去重 —— 判**未授权**。而现场排障最自然的动作正是
  ``--authorize test.corp.com``（追加到清单末尾），于是"我明明刚授权了却一个工具都不跑"，
  只能从 reasons 里的 ``expired:`` 自己看出来。现在同 target 取更晚的那条
  （无到期日 = 永久 = 最晚），结果与书写顺序无关；两条**都**写了日期时只取较晚的，
  绝不会把"过期"洗成"永久" —— 只有真的写了一条无止期的，才算永久授权。
  网段条目按规范化后的网段同样合并。
- **策略值写错会回落到最安全档**：`ADAPTER_ACTIVE_SCOPE=allow-list` 这种拼写不会被
  当成 `any`，而是回落成 `allowlist`。宽松永远不能是打字错误的结果。
- 被拒绝时的理由串会指路（原样出现在 `enrichment.sources[].reason` 里）：

  ```
  target example.org is not in the active-scan scope; add it to ADAPTER_ACTIVE_ALLOWLIST (currently: …). passive results are unaffected
  ```

### 18.3 `allowlist` 档的清单为什么只放行官方测试靶与保留域

这一节讲的只是 `allowlist` 档的出厂清单。1.1.7 起默认档是 `consent`，它不用这份清单做判定 ——
下面那句"什么都不配就打不到真实业务"只在把策略切到 `allowlist` 之后成立。

出厂清单是 `scanme.nmap.org, scanme.sh, example.com, example.net, example.org`：

- `scanme.nmap.org` 是 Nmap 的官方测试机，其页面明确写明欢迎扫描；
- `scanme.sh` 是 ProjectDiscovery 提供的公开测试目标；
- `example.com / .net / .org` 按 RFC 2606 保留给文档使用，没有真实业务承载。

也就是说：**在这一档里什么都不配的情况下，主动扫描打不到任何一个真实业务系统。** 这不是
"默认值保守一点比较好"，而是"静态清单被当成边界"时唯一负责任的姿态。1.1.7 把同一个动作
搬到了每一次扫描上：`consent` 档里的"我知道我在打谁"由勾选 / `--mode` 完成，清单只在
你想给无人值守任务固定边界时才需要（18.0）。要扫自己的服务器，就把域名写进
`ADAPTER_ACTIVE_ALLOWLIST`，或用 CLI 的 `--authorize`（见 18.6，它会自动切到这一档）。

### 18.4 `any` 的风险

`ADAPTER_ACTIVE_SCOPE=any` 关掉的是"目标归属"这个维度：任何域都会真的收到包。
它的正确用法只有一种：**你手上有对这批目标的书面授权，且是单次任务**。不适合写进
`.env` 长期驻留，更不适合写进 CI 的默认模板 —— 因为那时它已经没人盯着了。

`any` 与默认的 `consent` 都不校验清单，区别只有一处：`consent` 要求**这一次扫描自己
声明**（不勾主动就一个包都不发），`any` 连这一步都不要。所以事后审查时，`any` 连一份
"当时有人确认过"的痕迹都留不下来 —— 这不是细节，这是这两档唯一的区别。

两个必须知道的后果：

1. 报告里的 `enrichment.active_scope.note` 会明写
   `active scope = any: target authorization is NOT checked`，CLI 会用红色打印这一行。
   这不是装饰：它让"我们当时没检查授权"成为报告的一部分，而不是事后才想起来的细节。
2. `authorized: true` 在 `any` 模式下没有含义（它只是"策略不拦"）。三个月后看到这份
   报告的人，无法从中知道到底有没有人批准过 —— 该被追问的就是这个。

真要长期封死主动扫描，用 `ADAPTER_ACTIVE_SCOPE=off`，不要只把
`ADAPTER_ACTIVE_ENABLED` 设成 false：后者会被一次 `--authorize` 顺手打开，前者不会。

### 18.5 未授权为什么是 `skipped` 而不是 `degraded`

三态语义见 §4.3。未授权属于"根本没跑"，不是"跑了但结果不可信"：

- `degraded` 在本项目里是"结果可能严重缺失"的信号（§4.3、DESIGN.md §5）。一旦它也被
  用来表示"配置不满足"，用户会开始忽略它 —— 这和 1.1.0 把"外部工具没装"从 degraded
  里摘出去是同一条判断。
- 未授权恰恰是配置**正常**的状态：1.1.7 起默认 `consent`，一次只被动的扫描本来就没有
  声明主动 —— 那不是配置错误，是这次不打算打。如果这算 degraded，每一次只被动的巡检
  都会产出成片的 degraded，这个字段立刻失去信息量。
- `skipped` 会带着 `reason` 出现在 `enrichment.sources[]` 里，用户能直接照做；
  `degraded` 会把 `enrichment.degraded` 一起弄脏，进而让"完整性"这类信号失真。

同一个结论在报告里有三处可见：`enrichment.sources[]`（每个主动工具各一条 reason）、
`enrichment.active_scope`（结论 + 当时生效的清单）、`GET /api/adapters` 的
`active_scope`（前端用它回答"我现在点一下会不会有包打到别人家"）。

![授权状态在报告里的一行](screenshots/active-scope.png)

### 18.6 `--authorize` / `--revoke` 的用法

```bash
# 单次授权。会顺手打开主动扫描、把 route 切到 both（除非显式给了 --route），
# 并把 scope 切到 allowlist（1.1.7 起；否则默认的 consent 不用清单判定，授权等于没做）
reconifyx scan corp.example.com --authorize corp.example.com

# 多个域：可重复，也可逗号分隔
reconifyx scan corp.example.com --authorize corp.example.com,example.org \
    --authorize api.example.net

# 限时授权：一次演练加了这条，忘了删也不会永久开口子（到期日当天仍有效）
reconifyx scan test.corp.com --authorize test.corp.com:2026-12-31

# 网段授权：有实验室网段的人不必把 scope 改成 any
reconifyx scan 10.0.0.9 --authorize 10.0.0.0/24

# 本次运行内撤销（即使它已经在清单里）：今天就是不想碰这台机器
reconifyx scan corp.example.com --revoke legacy.corp.com

# 反过来：CI 里统一关掉主动（这比把 enabled 设 false 更难被意外覆盖）
reconifyx scan example.com --scope off
```

`--authorize` 往 `ADAPTER_ACTIVE_ALLOWLIST` **追加**（不是替换），同时把
`ADAPTER_ACTIVE_ENABLED` 置 true —— 授权了却不打开主动，等于白授权。1.1.7 起它还会把
`ADAPTER_ACTIVE_SCOPE` 切到 `allowlist`（显式给了 `--scope` 时以 `--scope` 为准）：
默认档 `consent` 不用清单做判定，不切这一下，`--authorize` 就等于什么都没做，而用户会以为
"我授权了，所以只会打这个域"。它**不**持久化到 `.env`：下次不带这个参数就没有这条授权。
要长期授权，写进配置文件，并且在代码评审里能看见那一行。

顺带把两件事分清楚：`--authorize` 回答"允不允许打这个域"，`--mode` 回答"这一次跑不跑
主动"（18.8）。默认的 `consent` 档里，真正让包发出去的是 `--mode active|both`。

`--revoke` 与它对称：只在本次运行生效，且会连**带有效期的同一条**一起撤掉
（`--revoke test.corp.com` 会吃掉 `test.corp.com:2026-12-31`）—— "撤销了却还在打"
是最坏的一种意外。永久撤销请从配置里删掉那一行。

**撤到空也是真的撤掉（1.1.4）**：``--revoke`` 掉最后一条时，代码会显式写
``ADAPTER_ACTIVE_ALLOWLIST=none``。以前草稿为空就**不写**环境变量，于是 `.env` 里的旧
清单原样保留 —— 用户撤了唯一的授权，下一次扫描照样打那个域，而报告还写着"在授权范围内"。
也不能写空串：空值会被 ``env_ignore_empty`` 当成"没填"，退回**出厂清单**（测试靶），
用户看到的允许列表不是他以为的那份。``none`` 与另外两条工具白名单是同一套约定。

两个参数在同一批里给时，操作的是**同一份草稿**（授权 → 撤销），而不是"先写环境变量
再回读"：环境变量在最后才写入，回读只会读到旧值，那样 `--authorize X --revoke X`
会互相看不见。

**这三个开关不受 `--no-adapters` 影响（1.1.4 修）**：`--authorize` / `--revoke` /
`--scope` 管的是"允不允许向这个目标发主动包"，而 1.1.3 起这道闸覆盖**全部**出网通道
（外部工具 + 自研探活 + TLS 握手 + 接管正文抓取）。旧代码把它们写在适配层的 `else`
分支里，于是

```bash
reconifyx scan corp.example.com --no-adapters --scope off
```

会把 `--scope off` **静默丢掉**：外部工具确实不跑了，但自研探活照样往目标打，
报告还写着"允许主动扫描"。一个安全开关被同一条命令里另一个无关的开关默默关掉，
是最坏的一类失败 —— 现在 `--no-adapters` 只关外部工具，授权策略照常生效。

它们只解决"目标落在范围内"。除此之外仍需：路线允许主动、工具真的装好、不触发 root /
API key 闸（闸门顺序见 18.7）。

### 18.7 这道闸管不到的地方（1.1.3 修订：以前这里是四个洞）

**先说结论**：1.1.2 及以前，这道闸只装在外部工具适配器这一层，`_gate_reason` 也只认
`Route.ACTIVE`。而 Pro/Ultra 的自研探活（`probe_service` 直接发 HTTP GET）、TLS 握手
（`tls_service`）、接管正文抓取**根本不走适配器**，所以 `ADAPTER_ACTIVE_SCOPE=off`
只挡住了装了的外部工具，挡不住探活 —— 报告里同时印着 `authorized=false` 和
"active scanning disabled by policy"，而每个子域都收到了 HTTP 请求。
本文档在本节写下过的"默认配置打不到任何真实业务系统"，在那一刻只对适配器成立。

现在：

1. **闸在阶段入口算一次**（`scope.active_verdict()`，由 `_run_pro_discovery` /
   `_run_ultra_discovery` 调用）。不通过则自研探活、TLS 握手、正文抓取一起停，
   `probe_note` 写明原因（`Active probing skipped: …`）。适配器层的 `_gate_reason`
   保留为第二道，防绕过管线直接调 `adapter.run()`。
2. **边界是"HTTP/TCP 打到目标"**，不含 DNS。CT 源、`dnsx`（只解析已知名字，无 wordlist）、
   SPF/DMARC 的 TXT 查询都不在闸内 —— 它们与"在浏览器里访问一下这个域名"同级。
   把 DNS 也算进来只会造出"Basic 能解析、Pro 不能"的半截闸，而人一旦发现闸有缝，
   就会去把 `scope` 改成 `any`。`ADAPTER_ACTIVE_SCOPE=off` 的含义因此精确为
   **"不发 HTTP/TCP"**。
3. **`tlsx` 已从 `DNS` 档改为 `ACTIVE` 档**。它虽然是"只吐元数据"，但拿数据的方式是
   对目标的 443 做一次完整 TCP + TLS 握手。归在 DNS 档的后果是
   `ADAPTER_ACTIVE_ENABLED` 与授权策略两道闸全跳过 —— 也就是"该拦的都开着仍能
   对任意目标发 TCP"。代价是它现在需要 `ADAPTER_ROUTE=active/both` + 本次声明了主动
   （`allowlist` 档下则是清单命中）。
4. **naabu 默认仍不经这道闸**：`NAABU_PASSIVE_ONLY=true`（默认）时它把自己的 route
   改写成 `passive`（查 Shodan InternetDB，零包直达目标）；只有 `=false` 的真端口扫描
   才进闸。
5. **闸在定位之前**：未授权时连"装没装"都不探测（不 exec 任何二进制）。所以
   "装了 httpx 但没授权"的表现是 `skipped` + 一句授权原因，而不是"没装 httpx"。
6. **闸门顺序是有意的**：适配器自身开关 → 主动总闸 → 授权策略 → root → API key。
   最便宜、最该先回答的问题排在最前面；把授权放在 root 之后会让用户收到
   "缺少权限"的错误提示，而真实原因是"这个域不归你"。
7. **`ADAPTER_ACTIVE_ENABLED=false` 现在也停自研探活**。它叫"主动扫描总闸"，
   而探活就是本工具自己发的主动包；以前它只管外部工具，名不副实。
8. **解析后按 IP 复核没有做**（刻意的）：边界是"这一次声明要打这个域"（`allowlist`
   档下是"名字属我"），不是"字节只落在我的 IP 上"。
   自家子域大量挂在 CDN / 托管上，逐 IP 拦会误伤；接管检测的全部价值恰恰在于
   探悬空 CNAME 指向的第三方端点。要可见性，看报告里的 IP 资产清单，不要靠闸。

### 18.8 探测方式（仅被动 / 仅主动 / 两个都跑）

前面几节讲的都是"允不允许打出去"。1.1.7 把这个问题又往下拆了一层：一次扫描现在有两个
**正交**的维度，因为它们回答的不是同一个问题：

- **计划（plan）**回答"多深"：Basic / Pro / Ultra；
- **探测方式（modes）**回答"允不允许出网"，是两个布尔值 `{passive, active}`，可以只选一个。

两个值各自管什么：

- **被动（passive）** = 只向第三方数据源与 DNS 要数据：crt.sh / CertSpotter / FOFA、
  13 个被动冗余源、A/AAAA/NS/MX/TXT/CAA/SOA、邮件审计（DNS TXT）、CNAME 扇出（DNS）。
  **不向目标主机发 HTTP/TCP**。
- **主动（active）** = 直接向目标主机发 HTTP/TCP：自研探活（HTTP）、TLS 握手、接管正文
  抓取、主动档外部工具（httpx / naabu / nuclei / tlsx / whatweb / katana / gau …）。

各组合的语义：

| 选择 | Basic | Pro | Ultra |
|---|---|---|---|
| 仅被动 | 发现层（与旧 Basic 完全相同） | 发现 + 邮件审计，探活跳过 | 发现 + 邮件审计 + CNAME 扇出；接管判定只有 DNS 信号（Low 置信度），没有正文指纹确认 |
| 仅主动 | **自动升到 Pro**（Basic 没有主动阶段） | 不做被动发现，目标 = 你输入的那一个域名；探活 + 主动档工具；邮件审计不跑 | 同 Pro，但探活用带正文的版本；接管报告为 `null`（没有 CNAME 链就判不了，不给"0 个可接管"的假报告） |
| 两个都选 | 自动升到 Pro | 与 1.1.6 的 Pro 完全相同 | 与 1.1.6 的 Ultra 完全相同 |

**`null` 不等于没问题。** 只主动时 `email_audit` 是 `null`，只主动的 Ultra 里 `takeover`
也是 `null`。它们表示"这一轮没查"，不是"查了没事"。一个读起来像"邮件配置没问题"或
"没有可接管的子域"的空结果，比明说"没查"危险得多 —— 所以宁愿给 `null`。

**没跑的东西要有人说出来。** 只主动时 `sources` 里会多一条
`name=passive-discovery, skipped=true`，写明被动层被跳过、目标退化成单个域名；只被动时
`probe_note` 会写 `Active probing skipped: this scan selected passive probing only …`。
两个字段回答的是同一件事：这一轮到底跑了哪几段。

**`plan_key` 为什么必须分开。** 它是这一轮的**身份键**：`basic` / `pro` / `ultra`，
只选一种探测方式时变成 `pro-passive` / `ultra-active` 这样。缓存键、历史快照、任务去重、
落盘文件名都用它。理由不是洁癖：「只被动」和「两个都跑」各是一条历史线 —— 被动那一轮的
子域清单可能与全量那一轮一样长，但存活主机差几百个；混在一起，下一次日常巡检的 diff 会
报出"几百个主机消失了"，一个纯粹由你自己的操作方式造成的假警报，掉进最不该有噪声的
地方。"两个都选"继续沿用 1.1.6 的键：升级既不会丢缓存，也不会把旧历史基线判成"换了计划"。

**计划升级会被如实记录。** 勾了主动而计划是 Basic 时按 Pro 执行：API 响应与落盘 JSON 里
`plan_requested` 是原来点的那个、`plan` 是生效的那个，前端与 CLI 都会显示"计划由 Basic
升为 Pro"。不静默忽略（用户看着勾选了主动，结果一个包都没发），也不报错退回（他得回去
重选计划）—— 升级，并且说出来。

**三个入口怎么传。**

```bash
# CLI：scan 与 diff 都有 --mode，默认 plan（跟随计划 = 1.1.6 的出网行为）
reconifyx scan example.com -p pro --mode passive        # 只被动：不发一个 HTTP 包
reconifyx scan example.com --mode active --no-adapters  # 只主动，且只走自研探活
reconifyx diff example.com -p pro --mode passive        # 用同一条历史线看变化

# API：POST /scan 传 modes；/debug/scan 用同名的 mode 参数，默认 plan
curl -X POST http://127.0.0.1:8000/scan -H 'Content-Type: application/json' \
  -d '{"domain":"example.com","plan":"Pro","modes":{"passive":true,"active":false}}'
```

WebUI 里点"开始扫描"会先弹「选择探测方式」（两个勾选框）：取消 = 什么都不发生；两个都不勾
时确认按钮禁用；勾了主动而计划还是 Basic 时，弹窗内部当场提示"将按 Pro 执行"。

不传 modes = **跟随计划**（Basic 只被动，Pro / Ultra 两个都跑），也就是 1.1.6 的行为。
这点是刻意的：老客户端与 `reconifyx scan x` 的默认出网行为，不该因为一次升级而改变。

**什么时候该只被动。** 不是为了省时间。被动阶段要把域名送进十几个第三方 API
（crt.sh / CertSpotter / FOFA 与 13 个冗余源）—— "我不想让任何第三方知道我在查这个
域名"是一个完全合理的诉求；只被动跑一轮，拿到的是 CT 与情报库能看到的那部分，代价是
漏掉没进过任何数据库的主机。只主动则相反：第三方源一个都不问（`passive-discovery` 那条
`skipped` 就是证据），目标清单退化成你输入的那一个域名 —— 代价是没有旁路来的子域清单，
只能看这一个域名的响应。两种都只是**选择**，不是"更安全"或"更彻底"；把选择写进报告，
才轮得到人判断。

---

## 19. 被动数据源冗余（1.1.1）

被动源从 3 个扩到 16 个：保留 1.0 的 crt.sh / CertSpotter / FOFA，新增 13 个冗余源
（1.1.1 的 12 个 + 1.1.8 的 `subdomaincenter`）。
代码在 `app/services/sources/`，一个源一个文件，`base.py` 定义 `PassiveSource` 契约。

**为什么是显式 import，而不是 pkgutil 自动扫目录**：自动发现（加一个文件就生效）写得
很诱人，但它有一个只在打包之后才暴露的坑 —— PyInstaller 把模块放进 PYZ 归档，
`pkgutil.iter_modules` 在冻结的包里扫不到那些名字，于是**源码运行时 13 个源都在，
打出来的 exe 里一个源都没有**。这个坑是打包后跑 `reconifyx tools` 才发现的（它诚实地
显示"被动冗余源 0/0 在用"），不是写代码时能看出来的。现在改成显式 import，并用一条
测试守住"目录里有 `foo.py` 就必须被 import"，所以它不会退化成"某个源永远不跑"那种
不报错、只让覆盖率悄悄变差的故障。

### 19.1 三个源为什么不够

不是因为它们"质量差"，而是因为**每个源都有自己看不见的资产**：

- crt.sh 与 CertSpotter 读的是同一份公开证书透明度日志。它们共享同一个盲区：
  **没签过证书的名字**（内网别名、只走 HTTP 的 `dev-api`、`jenkins`、`staging`）
  永远不出现。两个源在这里不是冗余，是同一只眼睛看两遍。
- FOFA 只覆盖它能查到的部分，而且是借用的私人中转，稳定性不由我们控制。

于是漏报长成这样：

1. 一个只在被动 DNS 历史里出现过的旧名字（`old-vpn.example.com`，证书早过期、
   解析已指向别处）—— 只有 SecurityTrails / VirusTotal / OTX 这类被动 DNS 库有。
2. 一个只在归档里出现过的后台地址（`https://admin.example.com/login`）—— 只有
   Wayback CDX 能从"被归档的 URL"反推出主机名。
3. 一个只在某次全网扫描的 IP 上做过反解的名字 —— 查 DNS 库查不到，查"谁扫过这个 IP"
   才查得到（Shodan / BinaryEdge）。

这些例子的共同点：**它们不是解析 bug，是数据源覆盖面的差异。** 任何单源策略都一定漏，
所以并集不是"多买一份保险"，而是唯一可靠的策略。冗余本身就是功能。

### 19.2 13 个源各自覆盖什么

| 源 | key | 出厂 | 它看得见什么别人看不见的 | 主要配置 |
|---|---|---|---|---|
| hackertarget | 免 | **跑** | 同时给 host + ip，额度小（约 50 次/天）但便宜 | `HACKERTARGET_URL` |
| urlscan | 免（可选 key 提额） | **跑** | 别人扫过的页面 → 域名 + IP；查询必须写 `page.domain:` | `URLSCAN_SEARCH_URL` / `URLSCAN_MAX_RESULTS=100` |
| wayback | 免 | **跑** | 归档 URL 反推主机名，是 CT 之外最独立的旁路证据；单次 8–13s | `WAYBACK_CDX_URL` / `WAYBACK_MAX_RESULTS=2000` / `WAYBACK_TIMEOUT_SECONDS=8` |
| rapiddns | 免 | **跑** | 对国内域名覆盖尤其好；没有 API，走 HTML 表格解析（最脆的一个） | `RAPIDDNS_URL` |
| subdomaincenter | 免 | **跑** | 1.1.8 新增。单次就给 500 条（实测比其余免 key 源之和还多）；**500 是上游硬截断** | `SUBDOMAIN_CENTER_URL` / `SUBDOMAIN_CENTER_CAP=500` |
| otx | **要** `OTX_API_KEY` | 有 key 才跑 | AlienVault 被动 DNS 库，分页 500 条/页 | `OTX_URL` / `OTX_MAX_PAGES=2` |
| anubis | 免 | 默认关 | 老牌免费源，但实测 403 Cloudflare 拦截 | `ANUBIS_URL` |
| threatminer | 免 | 默认关 | 免费被动 DNS，但实测 522 / ReadTimeout | `THREATMINER_URL` / `THREATMINER_TIMEOUT_SECONDS=6` |
| shodan | `SHODAN_API_KEY` | 有 key 才跑 | 被它扫到过的 IP → 反查域名 | `SHODAN_DNS_URL` / `SHODAN_MAX_PAGES=2` |
| securitytrails | `SECURITYTRAILS_API_KEY` | 有 key 才跑 | 商业被动 DNS，历史解析记录（现需付费 plan） | `SECURITYTRAILS_URL` / `..._MAX_PAGES=2` |
| virustotal | `VIRUSTOTAL_API_KEY` | 有 key 才跑 | 子域分页 | `VIRUSTOTAL_SUBDOMAINS_URL` / `..._MAX_PAGES=2` |
| chaos | `CHAOS_KEY`（免费） | 有 key 才跑 | ProjectDiscovery 的公开 bug bounty 资产库 | `CHAOS_DNS_URL` |
| binaryedge | `BINARYEDGE_API_KEY` | 有 key 才跑 | 商业扫描数据 | `BINARYEDGE_URL` |

合计 3 + 13 = 16。**出厂实际在跑的是 5 个**（hackertarget / urlscan / wayback / rapiddns /
subdomaincenter）；5 个需要 key（没配就静默跳过 —— `auto` 模式下"没配就别跑"不是错误）；
另外 3 个**默认关**。

默认关掉的那 3 个不是"能力差"，而是**确定性不可用或不可能匿名可用**，理由各不同：

- **otx**：匿名访问已被关闭，实测固定返回 `429 Anonymous access to this endpoint is limited`。
  所以它被声明成"需要 key"的源 —— 没 key 就根本不跑，而不是每次扫描都留一条红行。
- **anubis**：实测 403（Cloudflare "Attention Required!"）。
- **threatminer**：实测 522 HTML 与 ReadTimeout 交替出现。

一个每次扫描都失败、每次都留一条红色 health 的源，长期效果是**训练用户忽略整个健康列表** ——
那比少一个源糟得多。它们没有被删掉：`PASSIVE_EXTRA_SOURCES=anubis,urlscan` 点名即可启用
（`default_enabled` 只影响 auto 模式）。

每个源的 URL 都有覆盖项，只为自建镜像 / 内网代理准备 —— 默认值就是官方地址。

另外记录一个实测踩到的语义坑（urlscan）：裸 `domain:example.com` 是**模糊匹配**，
100 条结果里只有 9 条真的落在目标域上（其余是"页面上提到过这个域名"的别人家扫描，
例如 `task.domain=manage.some-cdn.com` 而 `page.domain=tw.yahoo.com`）。改成
`page.domain:example.com` 之后 100/100 命中，且 `page.domain` 与 `page.ip` 这一对
是可信的（`page.ip` 正是这个落地页的 IP）。规格文档里没写这一条，只有真跑一次才知道。

### 19.3 为什么它们一个都不算骨干

`degraded` 在本项目里只有一个含义：**证书透明度骨干源（crt.sh + CertSpotter）全挂，
子域清单可能严重缺失**（`basic._BACKBONE_SOURCES`）。新加的 13 个源要么覆盖偏窄、要么
（就 `subdomaincenter` 一个）够宽但被上游硬截断，把任何一个算进骨干判定都有两个后果：

- 向上：`degraded` 会退化成"总有几源是好的"，于是几乎永远是 false —— 真正"清单可能
  缺一半"的那一次，没人再注意。
- 向下：一次 Shodan 限流就会把一次完整的扫描标成"结果不可信"，用户开始追一个并不
  存在的故障。

宁可让它稀少而可信。**信号稀释不是理论问题**：一个总在报警的字段，等于没有这个字段。

**`subdomaincenter` 最容易让人以为该算骨干（1.1.8）**：它一条就能给 500 条，比其余几个
免 key 源加起来还多。但那个 500 是服务端的**硬截断值**（`limit` / `page` / `offset` 全都
无效，换什么域名都回同一批 500 条）—— 一个被截断的清单不能用来判断"清单是否完整"，
否则 `degraded=false` 会变成"上游还在回我东西"的同义词。骨干仍然只认证书透明度。

代价要如实付：骨干挂了而冗余源还在出货时，清单不是空的，于是"空清单"这个最直观的
提示消失了。所以 `pipeline.augment_passive` 会额外补一句 note：

```
certificate-transparency sources failed, but N secondary source(s) still reported M host(s); coverage is likely incomplete
```

—— 既承认"不是空的"，也明说"覆盖仍不完整"。只说前半句会让人以为没事，只说后半句
又解释不了清单为什么不是空的。

还有一个必须知道的交互：`ADAPTER_REPLACE_BUILTIN_SUBDOMAINS=true` 且某个被动子域名
适配器确认就绪时，内置三源整层跳过，**13 个冗余源也一起跳过**（`basic.discover` 里的
`if not skip_backbone_sources`）。因为那种配置的诉求是"少发请求、少暴露"，不该再补
13 个第三方。

### 19.4 "N host(s) no other source had" 怎么用

每个源的 `detail` 里会追加一句 `N host(s) no other source had`：只有它找到的主机数
（算法：先给每条主机数"被几个源见过"，只被一个源见过的才算独有贡献 —— 一次遍历，
零网络、零存储成本）。两个刻意的口径：

- **只统计被采纳的主机**（通过归属与 FQDN 校验的）。否则一个返回了 30 条别人家域名的源
  会显示"30 个独有主机"，而那 30 条一条都没进清单 —— 那种数字比没有数字更糟。
- 它只在**本次并集**里有意义：少了某个源，别的源的 N 会跟着变。别拿两轮不同源组合的 N
  直接比大小，那是在比较两个不同的坐标系。

- 连续多轮 `N=0`，而且这个源经常限流或失败 → 删掉。它占着墙钟、占着一个失败计数，
  什么也没带来。
- `N` 很大，但带进来的总是归属校验要丢掉的东西 → 先按 19.5 定位是解析问题还是数据源
  本身脏，再决定修解析还是删源。
- `N` 只在你关心的那类目标上才大（比如国内域名之于 rapiddns）→ 保留，但别指望它对
  海外域名有用。

注意这个数字只在**本次并集**里有意义：少了某个源，别的源的 N 会跟着变。别拿两轮不同
源组合的 N 直接比大小，那是在比较两个不同的坐标系。

### 19.5 排查某个源带进脏数据

被动源是外部输入，一定有人（或某个源的泛解析）带进不属于你的域名。归属校验在
`basic.discover` 里统一做（不是每个源自己判 —— 一处规则胜过多处），所以先核对数据源，
再怀疑校验。

1. **先拿基线**：`reconifyx scan example.com --no-sources`（等价于
   `PASSIVE_EXTRA_SOURCES=none`），只跑 1.0 的三个源。
2. **再逐个点名**：`PASSIVE_EXTRA_SOURCES=rapiddns reconifyx scan example.com`
   （Windows PowerShell：`$env:PASSIVE_EXTRA_SOURCES='rapiddns'; reconifyx scan example.com`）。
   点名却没配 key 的源会以 `skipped: requires XXX_API_KEY (not configured)` 出现在
   `sources` 里 —— 那是配置错误，必须让用户看见，而不是静默忽略（这条和适配层的
   三态语义同源：别让"可选的没装"淹没"该有的出了问题"）。
3. **对比** `sources[].count` 与清单里的可疑主机；定位到源之后看它的 `detail`：
   解析失败会写清是谁的错，而不是抛异常（`fetch()` 永不抛异常是硬约定）。

### 19.6 限流、key 与截断

| 机制 | 默认 | 说明 |
|---|---|---|
| 单源超时 | `SOURCE_TIMEOUT_SECONDS=12` | 慢源用 `timeout_mult` 放宽（subdomaincenter 1.5，其余 1.0）；`<名字>_TIMEOUT_SECONDS` 的**绝对秒数**覆盖优先于它（wayback 8、threatminer 6 —— wayback 名义上的 1.5 因此不生效，见 §24.6）。**必须小于整组预算**，否则单独那一路永远先被预算切断，倍数成了摆设 |
| 整组预算 | `PASSIVE_EXTRA_BUDGET_SECONDS=20` | 选中的冗余源共享的墙钟上限（auto 下最多 13 个）。超预算的按超时记账并取消（`timed out after 20s (shared budget for N sources)`），已经回来的照常合并 |
| 单源上限 | `PASSIVE_MAX_RESULTS_PER_SOURCE=3000` | 边解析边判，不是先收完再截；泛解析域名能把一次扫描撑成 MB 级 JSON |
| 缺 key | — | `auto` 下静默跳过；点名了才报 `skipped: requires …` |
| 401 / 429 / 5xx | — | 只影响该源自己，不会让 Basic 扫描 500 |
| key 泄露 | — | `detail` 里绝不写 URL / query / API key（httpx 的异常信息常带完整 URL） |

并行度：13 个冗余源与骨干源同时开跑（`create_task` 立即调度），所以墙钟不是 13 次
超时相加。但"同时跑"仍有一个隐性代价：只要有**一个**源在滴数据，整次 Basic 就会被它拖住。
所以冗余源另有一道整组共享预算（`PASSIVE_EXTRA_BUDGET_SECONDS`，默认 20 秒）——
到点没回来的按超时记账并取消，已经回来的照常合并。这是"多几个源"与"别让扫描慢一个
数量级"之间的显式取舍，不是靠运气。

真实的代价在出站请求数：一次 Basic 扫描的最大外联从 3 个第三方变成 16 个。这是这一版
明确接受的成本；不接受就用 `--no-sources` 或 `PASSIVE_EXTRA_SOURCES=none` 退回 1.0 的
行为 —— 有退路，才敢默认打开。

---

## 20. 证据强度：冗余源带来的新噪声（1.1.2）

§19 把被动源从 3 个扩到 16 个。那一节解决的是"漏报"，这一节解决它自己引入的**新问题**：
**误报**。

### 20.1 问题：集合差会把"源抖了"当成"资产变了"

变化监控（`app/services/diff_service.py`）原本是纯集合运算：这次有、上次没有 = 新增。
源只有 3 个时这没问题 —— 三个源都很稳。但 16 个源里必然有几个是"时好时坏"的
（Wayback 偶尔超时、RapidDNS 会挡爬虫、urlscan 的索引有延迟）。于是：

    第 1 天 flaky.example.com 出现（只有 RapidDNS 看到）→ "新增子域"
    第 2 天 flaky.example.com 消失（RapidDNS 这次没给）→ "子域消失"
    第 3 天 又出现                                → "新增子域"

资产一天都没变，报警响了三次。**第一天用户会紧张，第三天他就会开始忽略整个变化列表** ——
而那正是这个工具存在的理由。加源本来是为了看得更全，结果先毁掉了"变化"这个信号。

### 20.2 做法：给每条子域记"有几个源佐证"

`basic.discover` 本来就为 §19.4 的"独有贡献"算过一份 `host → 见过它的源数`，但算完就压
成一句话扔掉了。1.1.2 把它留下来，并落成两个可见字段：

- `ScanData.single_source_subdomains`：**没有任何骨干源见过、且只有一个源见过**的子域。
- 快照里存同一份集合，于是下一次扫描可以回答"上次这条有多强"。

`ScanDiff` 因此分成两组：

| 字段 | 含义 | 该不该报警 |
|---|---|---|
| `new_subdomains` / `removed_subdomains` | 有骨干源或 ≥2 个源佐证的变化 | 该 |
| `weak_new_subdomains` / `weak_removed_subdomains` | 只有一个源见过（这次 / 上次） | 不该，但它**必须可见** |

WebUI 把它们放在一个虚线边框的「单源证据（不计入资产变化）」块里，颜色压暗。

![单源证据块：消失子域名为 0，单源消失 2 条](screenshots/evidence-strength.png)

注意截图里「消失子域名 = 0」而「单源消失 = 2」—— 同一个事实，两种后果。
左边那一格是报警，右边那块只是记录。

### 20.2.1 判据的第一版是错的（实测教训）

第一版写的是"`support == 1` 就算弱"。用一个真实域名跑了一次，结果 148 个子域里有
**125 个（84%）** 被判成弱证据 —— 因为那一次 crt.sh 超时，剩下的主机几乎全都只由
certspotter 一家给出。

而 certspotter 是**骨干源**：它说的就是"这个名字真的签发过证书"，那是这个工具的
主证据，不是可疑的旁证。把主证据标成弱证据，结果是几乎所有新增都被隔离 ——
监控从"太吵"直接变成"哑了"，比原来的误报更糟。

所以判据收紧成：**没有任何骨干源见过，且只有一个源见过**。CT 见过的名字意味着存在过
真实证书；只有 RapidDNS / Wayback / urlscan 这类可选源见过的名字，才是真正的"单源孤证"。

同一次修正之后，同一个域名的弱证据比例降到 **41/148（28%）**，而它正好等于
"CT 之外多拿到的主机数"（§19.1）—— 两个数字互相印证，说明判据回到了定义上。

这也是一条方法论：**判据必须拿真实数据跑一遍再看比例。** 一个"理论上说得通"的比例
（"单源 = 弱"）和一个"实际可用"的比例（84% 弱证据 = 监控失效）之间差着一整轮实测。

### 20.3 四个刻意的边界（每一个都对应一种会毁掉信号的做法）

1. **失败/超时的源不算"它没见过"**。账本只统计 `ok=True` 的源。否则骨干源一挂，
   所有主机都会被打成"单源证据"，一次扫描的每个资产都失去体重 —— 用降级状态去污染
   证据强度，等于让 degraded 的坏天气传染给整个报告。
2. **成功源少于 2 个时，什么都不标**。只跑了一个源的时候，每个主机都只被一个源看到 ——
   那不是"证据薄弱"，那是"我们只问了一个人"。把它们全标弱证据，等于把正常结果污名化。
3. **来源不明（`support == 0`）不判弱**。适配器补进来的、FOFA 兜底顶上来的主机不在这个
   账本里；"没有记录"不等于"证据薄弱"。宁可放过，也不要把两条通道的产物混为一谈。
4. **骨干源见过的判强**（§20.2.1 那 84% 的教训）。CT 的证据意味着真的签发过证书。

另外一个方向也刻意选过：**旧快照没有这个字段时，一律按"有佐证"处理**。升级后突然发现
监控变哑，比偶尔多一条噪音危险得多。

### 20.4 什么时候该看这个数字

- `single_source_subdomains` 突然变大 → 某个源开始报别人不报的东西（可能是它多看见了，
  也可能是它开始泛解析）。这时先看该源的 `detail` 里"独有贡献"有多少。
- 长期稳定的子域出现在弱证据里 → 说明其他源普遍看不到它（常见于内网域名、只走 HTTP
  的服务）；它本来就该被区别对待。
- 想删源时：`N host(s) no other source had`（§19.4）说的是"它能补漏"，弱证据集合说的是
  "只有它一个人说过"。前者是价值，后者是可疑。两个数一起看才判断得准。

---

## 21. 429 冷却：让监控活得过一周（1.1.2）

### 21.1 问题：我们以前只是在报告里"记录"了限流

上游回 `429` 时通常还带一句 `Retry-After: 600`，意思是"十分钟内别来"。旧行为是把它翻成
一行 `rate-limited (429)` 写进健康报告，然后结束 —— 下次扫描（十分钟后的人工重试，或
第二天的定时任务）**照样敲门**。

对上游这是持续骚扰，对我们是被封。而"日更监控跑一周就被封死"会让这个工具在最需要它的
时候先把自己关掉。

### 21.2 做法

1. **读 `Retry-After`**：`base.rate_limited()` 收口了全部 13 个源的 429 分支，
   `parse_retry_after()` 同时支持秒数与 HTTP 日期两种格式（只认秒数的话，用日期格式的
   服务等于没读到）。所有源的 429 现在都走这一个函数，不再各写各的。
1.5 **限额不总走 429**：hackertarget 额度用完时回的是 **200 + 一行自然语言**
   （`API count exceeded`）。实测同一天连续三轮扫描都是同一句 —— 它不会自己好。
   所以冷却的触发条件不只是 `detail.startswith("rate-limited")`，还包括"源自己给出了
   `retry_after`"。hackertarget 的额度按天计，于是它给 6 小时（被上限截住的那个值），
   含义是"别在同一个工作时段里反复空跑"。

2. **跨运行记住**：`app/services/sources/state.py` 把"哪个源被限流、到什么时候"写进
   `data/source_state.json`（可用 `PASSIVE_STATE_PATH` 改）。下一次扫描开始时，
   还在冷却期的源**直接不发请求**，并在报告里写清原因：

   ```
   skipped: cooling down for 8m (upstream rate-limited on a previous run)
   ```

3. **可见**：`reconifyx tools` 与 `GET /api/adapters` 的每个源带 `cooldown_seconds`。
   不显示出来的话，用户会以为"配了却从来没数据"，然后去关掉一个其实只是刚被限流过的源。

### 21.3 四个边界

| 边界 | 为什么 |
|---|---|
| 状态文件坏了就当没有 | 它是缓存不是资产。读不出来只记 debug 日志，绝不能让一次扫描因为冷却文件损坏而失败 |
| 写入是原子的（temp + `os.replace`） | 进程写到一半被杀会留下半个 JSON，下一次读就是"损坏"，那会把所有源的冷却一起丢掉 |
| 冷却有上限（默认 6 小时） | `Retry-After` 可以被误配成任意大的数。一个源被锁 24 小时，用户只会觉得"这源坏了"，然后把整层冗余关掉 |
| 不做文件锁 | 两次并发扫描最坏互相覆盖一条记录 —— 代价是少跳过一次请求，可以接受；为此引入文件锁换来的是"扫描卡住"这种更难查的故障 |

冷却**不是** `degraded`：骨干源还在，覆盖没有严重缺失，只是少了一个冗余源。这条边界和
§19.3 是同一条。

### 21.4 为什么没做"单源结果缓存"

原计划里还有一项"给每个源加 TTL 结果缓存，避免日更时重复全量下载"。做完调研后**没有做**，
理由是它解决的问题已经被另一层解决了：`app/core/cache.py` 在**整次扫描结果**这一级
缓存（`CACHE_FRESH_SECONDS`），同域名重复扫描在窗口内根本不会打到上游。

单源缓存能多省下的只有两种情况：不同域名但上游返回同一批数据（罕见），以及扫描结果缓存
过期之后（那时数据本来就该重拉）。为这点收益引入"这条结果是什么时候的"这一层陈旧度，
对安全工具是负收益 —— **对安全工具来说，结果新不新鲜比结果省不省流量重要。**

真正让日更监控活下来的，是上面那套"被限流就别再来"的机制，不是缓存。

---

## 22. 让监控自己跑起来（1.1.3）

### 22.1 问题：三个断点，全在命令行这一侧

1.1.2 把"变化"判对了（§20），但这条路只能在常驻 WebUI 里走完：

    POST /scan  ──→ job 完成回调写历史 ──→ GET /scan/{id}/diff

CLI 没有 job。于是 `reconifyx scan` **不写历史快照** —— 跑一百次也永远没有基线；
没有 `diff` 子命令 —— 想知道变化必须起一个网页服务；退出码只有 0/1/2 ——
计划任务无法区分"什么都没变"和"多了 12 个子域"。

**而运维现场的"监控"就是一条计划任务命令。** 这三条断点合起来的意思是：
这个工具自称做"风险变化监控"，但那段只能人坐在浏览器前面完成。

### 22.2 一条命令闭环

    reconifyx scan corp.example.com --fail-on-new   # 扫一次 + 写基线 + 报告变化
    reconifyx diff corp.example.com                 # 只看变化，零网络请求

实现放在 `app/services/monitor_service.py`（`scan_with_baseline` / `diff_latest`），
而不是塞进 `app/main.py`：后者承担 HTTP 层与 job 编排，而这里全是"进程内编排 + 落库"，
与请求生命周期无关。CLI 直接复用，测试也不必起 FastAPI。

### 22.3 为什么 `diff` 不重新扫描

看变化这件事应当是**免费的**。如果每次 `diff` 都要打一轮上游，人就会因为"只是想看一下"
而烧掉配额，等到真正该跑的那次反而没额度。`diff` 只读本地 SQLite 的最近两次快照，
实测约 1 秒。

三种"没有差异"分开说，因为下一步动作完全不同：

| 情况 | 提示 |
|---|---|
| 0 次记录 | 还没有扫描记录 → 先跑一次 |
| 1 次记录 | 只有基线 → 再跑一次才能对比 |
| ≥2 次 | 正常输出差异 |

只回一句"没有变化"会让用户以为跑过了，其实一次都没跑。

### 22.4 为什么退出码是 3，而不是 1

用 1 表示"有变化"最省事，也是最坏的一种：调度器会把那次运行标成 **任务失败**，
于是"正常的变化"和"真的出错了"在监控面板上长得一模一样。几天之后没人再看那个红点，
而变化监控的全部价值就是"有人会看"。

    0 = 正常（含"没有变化"）   1 = 出错/降级   2 = 用法错   3 = 有新增（--fail-on-new）

两条刻意的边界：

- **只看新增，不看消失**。"资产消失"有一半是对方下线/迁移，属于正常运维；"多了一个
  子域/一条接管信号"必须当天看一眼。混成一个退出码，该处理的那次会淹没在噪声里。
- **数据源降级时不报 3**，仍然返回 1：不完整的数据不该用来判断变化。宁可这一次不报警，
  也不要在"CT 全挂"的那一轮说"一切正常"。

### 22.5 与 WebUI 的关系

同一份 SQLite（`HISTORY_DB_PATH`），同一套 `diff_service`。CLI 写进去的快照带 `cli-`
前缀的 job_id，网页上也能看到、也能对比 —— 两种入口不是两套数据。

`--fail-on-new` 不看弱证据（§20）：单源抖出来的主机不算变化，否则计划任务会在第一周
被人关掉。

### 22.6 三件宿主环境的小事（同一版顺手修的）

1. **相对路径不再跟随 CWD**。`.env` / `data/` / `res/` 锚定 `config.base_dir()`
   （exe 所在目录；源码运行时是仓库根）。任务计划的 CWD 是 `%SystemRoot%\System32`，
   以前会读不到 `.env`、把库写到系统目录，**而且不报错** —— 用户只会得出"配置没生效"
   和"历史丢了"两个结论。`serve` 启动时会把基准目录 / 配置文件 / 数据目录 / 结果目录
   四行打出来。
2. **`res/` 有保留期了**（`RESULT_MAX_FILES`，默认 200）。此前只写不删，而 job 只活
   `JOB_TTL_SECONDS=600` —— 磁盘一直在长，网页上早就打不开了。只删严格匹配本工具命名
   规则的文件；用户自己放进 `res/` 的东西不动。
3. **`weakness_known`**。上次快照是 1.1.2 之前写的（没有证据强度）时，"消失"那一栏
   分不出真消失与源侧抖动。行为上只能全算强消失（宁吵不哑），但必须给出这个标记，
   否则升级后的第一次对比会被读成"一夜掉了 34 个资产"。

---

## 23. 启动预检（1.1.5）

### 23.1 为什么"装好了"必须被说出来

1.1.0 起这一层就写着 20 个适配器（1.1.8 加 Sherlock 之前是 19 个）。但交付机上
`reconifyx tools` 一直是**"共 19 个适配器，本次配置启用 17 个，其中 0 个就绪"** ——
从来没人装过它们，而这件事在界面上没有任何提示。

这正是本项目反复出现的那类失败：**工具没装，报告里只是"这类工具没有产出"**，
和目标本身就没有这些资产长得一模一样。`locate.py` 早就能回答"PATH 上有没有、
是不是它"，但它只在**真正要用的那一刻**被调用，结论也只出现在那一次扫描的
notes 里。对一个"装好就没人再管"的东西，这等于永远发现不了。

所以启动路径上多了一段体检：`app/services/adapters/preflight.py`。

### 23.2 它做什么、不做什么

做三件事：

1. **探测**：18 个工具并发跑一次版本探测（就是 `locate.resolve`，判据与扫描时
   完全一致 —— 这里说就绪，扫描时就不会突然找不到工具）。
2. **深度检查**：能执行 ≠ 能干活。见 23.4。
3. **打印**：一行摘要 + 一张表 + 缺的那些该怎么装。

明确不做三件事：

- **不安装、不修复**。缺就报缺。自动下载 pentest 二进制需要人点头。
- **不挡启动**。缺工具不是致命错误，内置数据源不依赖它们。要挡的人用
  `reconifyx preflight --strict`（缺一个 → 退出码 1）。
- **不改配置**。工具路径靠目录约定自动发现，不往 `.env` 里写绝对路径。

### 23.3 18 这个数字是怎么来的

注册表里有 20 个，默认配置下**只会用到 18 个**：

| 排除 | 原因 |
|---|---|
| `gowitness` | 截图要额外下几百 MB 的 Chrome，默认关（`ADAPTER_SCREENSHOTS_ENABLED`） |
| `sn1per` | 只有 Linux 版，且需要 root |

把这两个算进"应该有 N 个工具"，会让每次启动都提示两个**永远消不掉**的缺失。
一张每隔一次就要解释一遍的表，很快就会被无视 —— 那比没有这张表更糟。

清单从 `registry.all_adapters()` 推导（减去 `SKIPPED_BY_DEFAULT`），所以以后新增
适配器会自动进入清单，不需要记得回来改一个数字。`18` 是结果，不是常量 —— 1.1.8 加
Sherlock 时没有改任何一处计数代码，它自己就进了清单（`20 - 2 = 18`）。

### 23.4 能执行 ≠ 能干活

两个工具的失败在"命令成功、退出码 0"这一层完全看不出来：

- **nuclei 的模板库**。它带着 `-tags takeover` 和"禁用自动更新"运行。模板库为空
  时**不报错，直接返回 0 条** —— 报告里看起来就是"没有发现接管风险"。预检会找
  模板库（`$NUCLEI_TEMPLATES` → `<工具目录>/../nuclei-templates` →
  `~/nuclei-templates`），目录不存在或子目录为空都会点名，并给出
  `nuclei -update-templates`。
- **nmap 的数据文件**。`nmap.exe` 单独拷出来能跑，但 `-sV` 依赖同目录下的
  `nmap-services` / `nmap-service-probes`；少了它们服务识别会**静默失效**。
  预检直接看这两个文件在不在。

### 23.5 "预热"是真的预热

这 18 个都是一次性命令行工具：给目标、跑完、退出。它们没有常驻进程，所以
"先把它们启动起来"只能是"先把它们各跑一次"。这一次跑不白跑：

- Go/Rust 工具的进程启动 + 版本打印是真实的冷启动成本；
- Python 入口（SpiderFoot / theHarvester / wafw00f）第一次运行要编译 `.pyc`；
- 版本探测**同时**完成了身份校验 —— 这正是要证明的东西。

实测（本机，当时的 17 个并发）：`spiderfoot` 首次 2.7s，其余多在 100~500ms；
整段预检约 3 秒。报告里逐行给出耗时，把"第一次扫描为什么慢"提前变成可见的事实。

### 23.6 零配置：约定优于配置

`ADAPTER_BIN_DIR` 留空时按下面的顺序找：

```
<基准目录>\tools\bin\<binary>[.exe|.cmd|.bat]       单文件工具
<基准目录>\tools\<适配器名>\<binary>[.exe|.bat]     自带数据文件的工具
<基准目录>\tools\<适配器名>\bin\<binary>            多套了一层 bin 的发布包
```

`<基准目录>` 是 exe 所在目录（源码运行时是仓库根，见 §22.6）。整个 `D:\Rx` 拷到
另一台机器上，工具照样被认出来 —— 而把这些绝对路径写进 `.env` 的部署一挪就全坏，
症状是"工具明明就在旁边，程序说没装"。

一个刻意的细节：**"文件存在"不等于"可执行"**。WhatWeb 仓库里有一个没有后缀的
`whatweb` 文件（必须由 ruby 执行），SpiderFoot 的入口 `sf.py` 同样没有可执行后缀
但确实能跑。所以目录约定只认 `.exe/.cmd/.bat/.com`，外加按约定真的能执行的
`.py` —— 把那个无后缀的 `whatweb` 当成入口，下一次调用就会以
`WinError 193（不是有效的 Win32 应用程序）`结束，而那通常发生在扫描中途。
在 POSIX 源码运行时，无后缀候选还必须有执行位；没有 `+x` 的 `whatweb` 源脚本
仍然不会被当成入口。

### 23.7 没有版本旗标的工具：补一次真跑

`assetfinder` 和 `subjack` 没有版本号，`sf.py -V` 只打横幅。它们本来就只能验
"文件存在"，但"文件存在"离"能用"很远：SpiderFoot 缺一个模块、Python 版本不对，
都表现为一跑就炸；从互联网下载的 exe 可能被 Mark-of-the-Web 策略挡住。

所以这类工具在预检里会**真跑一次 `-h`**，要求它真的吐出自己的帮助，且输出里没有
`Traceback` / `ModuleNotFoundError` / `WinError 193` 这类硬失败痕迹。判据不完美，
但比"文件在就算成功"强得多 —— 而且这一次运行同时完成了预热。

### 23.8 三个"装了也永远不工作"的缺陷（同一版修的）

1. **SpiderFoot 在打包版里从来没跑起来过**。入口是 `sf.py`，适配器用
   `sys.executable` 去执行 —— 源码运行时那正好是 python；打包成单文件 exe 之后
   它是 **ReconifyX.exe 自己**，命令行变成 `ReconifyX.exe sf.py -s ...`，exe 立刻
   退出，适配器只看到"没有输出"。现在按 `PYTHON_BIN` → 便携包 venv →
   非打包时的解释器 解析（`runner.python_bin`），没有解释器时明确跳过。
2. **`subjack` 没有版本旗标**。`-version` 会被 Go 的 flag 包直接拒绝
   （`flag provided but not defined`），`-h` 的 usage 里也没有版本号。要求"必须抠出
   版本号"会把一个装好的 subjack 永远判成缺失，而原因写作
   `could not read a version from it` —— 用户会以为装的不是它。
3. **`.bat` 转发壳的回显行被当成了版本号**。`cmd` 执行 `.bat` 时把自己的命令行连同
   **当前目录**一起回显：

   ```
   D:\网络扫描\ReconifyX-V2-1.0.0>"C:\ruby.exe" "...\whatweb" --version
   ```

   版本正则先匹配到目录名里的 `1.0.0`，于是 wafw00f / whatweb / theHarvester 三个
   工具全都"版本 1.0.0"。方向才要命：**如果转发壳自己失败了，回显行里的数字仍然
   能让一个跑不起来的工具显示"就绪"**。两处都修：壳加 `@echo off`；`locate`
   在匹配版本前先剥掉 `cmd` 回显行（`_strip_shell_echo`，有回归测试）。

### 23.9 怎么看

```bash
reconifyx preflight                 # 表格(默认每次都重测,顺便预热)
reconifyx preflight --quiet         # 只留一行摘要,给脚本用
reconifyx preflight --json          # 机器可读
reconifyx preflight --strict        # 缺一个就退出码 1(装机验收 / CI)
reconifyx preflight --cached        # 复用 5 分钟内的探测结果
```

服务起来之后同一份结论在 `GET /api/preflight`。`reconifyx tools` 仍然是完整能力
矩阵（20 个 + 被动源 + 主动授权范围），两个命令的分工是"每天开机看一眼"与
"坐下来逐项排查"。

### 23.10 探一次就够：磁盘缓存（1.1.6）

1.1.5 的启动预检每次都要真的执行 17 个工具（1.1.8 起是 18 个），其中 `spiderfoot`
光 `import` 就要 2.7 秒 —— 整段预检约 3 秒，**每次双击都付这个钱**。1.1.6 加了一层磁盘缓存
（`data/preflight-cache.json`，`PREFLIGHT_CACHE_TTL_SECONDS` 默认 6 小时）：

| | 1.1.5 | 1.1.6（命中缓存） |
|---|---|---|
| 预检本身 | 1.9 s | ~0.05 s |
| 整个进程 | 2.4 s | 0.48 s |

三条规则：

1. **只缓存"已就绪"的行**。它们的代价是一次真实 exec；"没装"的探测只是一次
   `which()`，便宜到不值得缓存 —— 也就避免"刚装好的工具还要等 6 小时才显示"。
2. **按 `路径 + 大小 + 修改时间` 校验**。升级或替换某个二进制，那一行立刻失效。
   只比路径的话，表里会一直显示**旧版本号**，而版本号恰恰是最容易被信以为真的字段。
3. **缓存里的时间戳不刷新**。命中缓存时沿用上次**真跑**的时间，否则每次启动都把它
   推后一遍，缓存就永远不会过期。

`reconifyx preflight --refresh` 强制重测（换机器、怀疑结果时用）。

### 23.11 SpiderFoot：三层"就绪但永远跑不完"（1.1.6）

1.1.5 里 `spiderfoot` 在预检里显示就绪（`sf.py -h` 能跑），但真实调用**每次都撞
180 秒超时、零产出**。三层原因，每层都不报错：

1. **`-u passive` 不表示被动。** 那是 SpiderFoot 的"用例"参数，不是"不碰目标"。
   实测它启用了 **172 个模块**，其中 `sfp_spider`（爬站）、`sfp_portscan_tcp`、
   `sfp_tool_nmap`（真跑 nmap）、`sfp_dnsbrute` 全在里面。后果有两个：跑不完，
   以及**一个对外声明 passive 的适配器在主动扫目标** —— 它因此绕过了整道授权闸。
   现在改成显式 `-m` 模块清单（`SPIDERFOOT_MODULES`）。
2. **`sfp_crt` 慢到毁掉整次调用。** 它是免费模块里唯一真能出子域的，但会给 crt.sh
   上**每一张证书**单独抓详情（`/…?d=<id>`），实测单张 15 秒。证书多一点的域名
   就是几分钟，最后超时、零产出。所以它**不在默认集里**。默认集 1.1.8 起是
   `sfp_dnsresolve` + `sfp_hackertarget`（都免 key，实测 15~16 秒）；1.1.6 那对
   `sfp_dnsresolve` + `sfp_certspotter` 里的后者没配 key 时什么都不做，等于只做了
   DNS 解析 —— 见 §24.8。要 crt.sh 请显式加上，预检会提醒"会慢，同时调大
   `ADAPTER_TIMEOUT_SECONDS`"。
3. **`-q` 会把错误也一起藏掉。** 官方说明是 `Disable logging. This will also hide
   errors!` —— 偏偏这个工具最容易静默失败。实测日志走 **stderr**、JSON 走
   **stdout**，所以现在不传 `-q`：解析不受影响，"为什么一个事件都没有"留在
   `stderr_tail` 里。

配套的两条不变量：

- 一旦配了 `PASSIVE_MODULES` 之外的模块，适配器的 `route` **自动变成主动**
  （和 naabu 的 `-passive` 同一个模式，见 `base.__init__`），从而走 §18 的授权闸。
  曝光面必须如实声明，否则闸门就是错的。
- 超时从 180 秒降到 60 秒。默认集只要 16 秒；以前那 180 秒只是把"失败"推迟三分钟。

> 默认集的取舍值得说明白：**没有 API key 时 SpiderFoot 的免费模块很薄**。
> 默认两个模块换来的是"16 秒、不挂、不越权"，而不是"大量新增资产"。它的价值
> 主要出现在配了 key 之后（`sfp_certspotter` / `sfp_virustotal` / `sfp_shodan` …），
> 那时把模块加进 `SPIDERFOOT_MODULES` 即可。

---

## 24. 1.1.8：18 个工具、13 个源，以及"跑得完"

1.1.7 及之前这一层的问题是"装了没有"；1.1.8 的问题是"**装了、显示就绪、但从来不给东西**"。
这一版逐项实测了 20 个适配器（默认跑 18 个）与 13 个被动源，然后把能修的修掉、
修不掉的说清楚。两个数字的来历：

| | 1.1.7 | 1.1.8 |
|---|---|---|
| 注册的适配器 | 19 | 20（+ sherlock） |
| 默认配置下会跑（启动预检清单） | 17 | 18 |
| 注册的被动冗余源 | 12 | 13（+ subdomaincenter） |

排除项没变：`gowitness` 要额外下几百 MB 的 Chrome，`sn1per` 只有 Linux 版且要 root
（§23.3）。被动源总数因此是 3 + 13 = 16，骨干仍然只认 crt.sh / CertSpotter。

### 24.1 Sherlock：用户名 → 社交 / 代码平台账号（第 18 个适配器）

它和别的适配器不是一个物种：其它工具回答"这台机器在哪"，Sherlock 回答"这个**名字**
在哪些平台已经被人占了"。一次 ASM 评估里两者的价值不同但同样真实 —— 服务器上的一个
8080 端口要打进去才知道有没有用，而一个已经被别人注册的 `@你的品牌` 账号、一个冒名的
GitHub 组织，今天就能用来做假客服、钓鱼仓库和假下载站；**这些东西不挂在任何一台服务器上**。

| 项 | 值 |
|---|---|
| 能力 / 路线 | `osint` / `passive`（一个包都不打目标） |
| 计划 | Pro / Ultra（不在 Basic 的清单里） |
| 优先级 | 40（低于 theHarvester 85、spiderfoot 50：它不产子域或 IP） |
| 二进制 / 版本旗标 | `sherlock` / `--version`（`Sherlock v0.16.x`） |
| 安装 | `pip install sherlock-project`（入口是 `sherlock`，要一个 Python 解释器） |
| 单次超时 | 90 秒（§5.1） |
| 默认站点 | 16 个（`SHERLOCK_SITES`） |

**输入从哪来（这是它唯一需要人做决定的地方）。** Sherlock 要的是用户名，不是域名。
默认取注册域的第一个标签：`example.com` → `example`，`www.example.co.uk` → `example`。
这一步用公共后缀表（`publicsuffix.embedded_registrable_domain`），**不是**
`split(".")[0]` —— 后者在 `www.` / `mail.` 前缀上会推出 `www` / `mail`，而每个平台
都有人叫 `www`，那是天生的假阳性制造机。要写死就：

```bash
SHERLOCK_USERNAMES=example,examplehq     # 逗号分隔
SHERLOCK_USERNAMES={domain}              # 占位符会替换成目标域名
```

留空 = 自动推导。`SHERLOCK_MAX_USERNAMES`（默认 3）封顶：站点是并发的，用户名是串行的，
每多一个墙钟大致翻一倍。既然默认值是**推导**出来的，报告就必须列出"到底查了哪几个名字"
（`identity.usernames`）—— 用户输入的域名未必等于公司的品牌名，不写清楚，读报告的人会
把这份清单当成权威结论。

**站名必须与 `data.json` 完全一致。** `--site` 可重复，但写错任何一个，Sherlock 会打一行
`Error: Desired sites not found` 然后**一个站都不查**，退出码仍然是 0。报告里看起来就是
"ok · 0 条"，而读者会得出"品牌名没被占"。默认那 16 个（GitHub / Twitter / Instagram /
Reddit / YouTube / TikTok / Telegram / Pinterest / Medium / Twitch / Keybase / GitLab /
BitBucket / Bluesky / VK / About.me）是逐条核对过的；写错时适配器的 `_post_check` 钩子把
这种"安静的空"改成一条可执行的 degraded 说明，而不是静默的 0。

两个命令行细节也是实测踩出来的：`--print-found`（不带它，480 行 "Not Found" 会盖住那几行
命中）；`--folderoutput <workdir>`（不带它，`<username>.txt` 会写进**当前目录**，
而这个程序的当前目录可能是用户的桌面）。

**输出。** `enrichment.identity`：

```python
{
  "usernames": ["example", "examplehq"],          # 本次实际查了哪几个名字
  "accounts": [                                   # 每个命中一条
      {"platform": "GitHub", "username": "example",
       "url": "https://www.github.com/example"},
  ],
  "sites_checked": 16,                            # 0 = 全量模式（SHERLOCK_SITES 留空）
  "note": "exists on this platform != impersonation: sherlock only reports that the "
          "handle is taken, not who owns it (it also has false positives)",
}
```

**三条必须写下来的边界**：

1. **"这个用户名在该平台存在" ≠ "被冒用"。** Sherlock 只能回答存在，不能回答归谁所有。
   措辞是"已存在"，不是"发现冒用账号"。把它渲染成后者，是本层最容易撒的谎。
2. **它会误报。** 实测 `NoSuchUserXyz123` 在 Reddit 上被判为存在（Reddit 对任意用户名
   都回 200）。所以这是**线索**，不是结论；条数多不代表问题大，条数少也不代表干净。
3. **"被动"在这里的含义是"不打目标"，不是"零暴露"。** 它一个包都不发给目标，但会去问
   那 16 个第三方平台"这个用户名在你这儿存在吗" —— 曝光面与 crt.sh / urlscan 同一类，
   所以不需要主动扫描授权，**也不会被 `--mode passive` 拦下**。如果你连第三方都不想
   惊动，用 `ADAPTER_DISABLED_TOOLS=sherlock`。

**`identity: null` 不等于"没查"。** 语义是：`null` = 这一轮没查（没装、被跳过、
计划是 Basic、或整个调用被降级），而**不是**"查了，这些名字都没被占"；
`accounts: []` 才是"查了、一个都没命中"。这也是它必须和"没装 Sherlock"分开的理由 ——
把后者说成"品牌名很干净"，是本层最容易撒的另一个谎。

落地方式是两条一起用：`usernames` 从命中里收集（`merge.EnrichmentAccumulator._feed_one`
的 `kind == "account"` 分支），而管道在汇总时把**本次实际检查的名字**也传进去
（`pipeline._sherlock_usernames`，取自 `SherlockAdapter.usernames_for()`）。
只有"工具跑了且没降级"时才会传 —— 一次"16 个平台全查、一个都没命中"的扫描因此得到
`{usernames: ["example"], accounts: [], sites_checked: 16}`，而不是 `null`。
`tests/test_sherlock_adapter.py::TestMerge` 里三条用例分别钉住"查了 0 命中""没装"
"站名写错"这三种状态。

### 24.2 subdomaincenter：第 13 个被动源

`GET https://api.subdomain.center/?domain=<域>`：免 key，一个扁平 JSON 字符串数组
（`["a.example.com", ...]`），实测 1~13 秒（GitHub 那次 8.1 秒），所以 `timeout_mult=1.5`。

**为什么在"12 个源已经够多"之后还加它。** 1.1.8 对现有 6 个免 key 源做过一次实测，
只有 2 个真能返回主机名（rapiddns / urlscan），其余 4 个：anubis 被 Cloudflare 403、
threatminer 连续读超时、wayback 撞上 IA 维护（503）、hackertarget 是本机出口 IP 当日
额度耗尽。而 `api.subdomain.center` 单次就给出 500 条（cloudflare.com / github.com 都是
500），比那 6 个源加起来还多。

**但它不能当完整性判据。** 500 是服务端的**硬截断值**：`limit` / `page` / `offset` 全
无效，换什么域名都回同一批 500 条。所以它不进 `_BACKBONE_SOURCES`（骨干只认证书透明度，
§19.3），并且拿到 500 条时在 detail 里写明 `capped at 500 (upstream hard limit)` ——
少这一句，报告里 500 这个数字会被读成"这个域就 500 个子域"，而真实清单可能长得多。

### 24.3 每个适配器自己的单次超时（目标上限一起收）

以前所有适配器共用 `ADAPTER_TIMEOUT_SECONDS=120`。这一版的判断是：**一个跑不完的工具
不该拖住整次扫描**，而且它并不会因为多等 90 秒就交出结果。取值表在 §5.1，这里只讲两个
刻意的取舍：

- **不拿全局值去救单个工具。** 只调 `ADAPTER_TIMEOUT_SECONDS` 会把另外 19 个一起放松；
  反过来，一个常态 11 秒结束的工具（amass）拿到 120 秒，白等的那 109 秒没有任何收益。
  `timeout` 是类属性，改一个工具不影响别人。
- **超时和目标上限必须一起看。** nmap 的墙钟 ≈ `--host-timeout` × 目标数；whatweb 每目标
  十几次探测且串行。所以同时把 `NMAP_MAX_TARGETS` 25→10、`WHATWEB_MAX_TARGETS` 50→12、
  `WAFW00F_MAX_TARGETS` 30→15。只收超时不收目标数，结果是"每天都有几个目标被砍在半路"，
  而那比慢更糟 —— 它看起来像"这个目标没有端口"。

顺便说清一件事：**全局 `ADAPTER_TIMEOUT_SECONDS` 现在对任何适配器都不生效**（20 个都
声明了自己的 `timeout`）。它留着只是因为基类的回落分支还在，改它不会让哪个工具多等或早停
—— 要调某个工具，改那个工具类属性上的数字，评审时也看得见。

### 24.4 主动阶段只喂"能解析"的名字

这是 1.1.8 最大的一笔提速，理由是一个很具体的数字：**httpx 拿着 2000 个根本不解析的名字
跑了 79.8 秒、0 条结果**，占整次 Pro 扫描的六成。纯等待，零信息 —— 证书日志里
`alexpigs774.example.com` 这种名字要多少有多少。

做法：`pipeline._resolved_hosts(assets, subdomains)` 从 `AssetRecord.hostnames` 里取出
"已经拿到过解析结果"的主机名。这是**唯一一处**"主机名 ↔ IP"的既成事实 —— 只有真解析出
地址的观测才会落成一条资产，所以不需要为了这件事再跑一次 DNS。另外两道边界：

- **只认清单里的名字**：资产表里可能有第三方反查带进来的域外主机名，给它们发 HTTP 等于
  顺手把探测打到别人家的服务器上。
- **一个都没有时退回全量清单**：没装 dnsx、或这个域真的一个都没解析出来。
  "解析不出来"和"DNS 那一步没跑"在数据上长得一样，不能拿它当理由把目标砍到 0 个，
  更不能顺手把"探不到"说成"没有存活资产"。

只在真的截短了才写报告 note（`HTTP probes limited to N resolving host(s) out of M`）：
否则"存活资产 0"会被读成"这个域没有活的东西"，而真相是"4800 个名字里只有 2 个能解析，
我们只探了那 2 个"。

**一个必须说清的实现细节。** 代码换掉的是这一阶段的 `options.targets`，所以拿到它的是
**整个主动档**（httpx / katana / tlsx / whatweb / nmap / naabu / nuclei …），不只是 HTTP
档：一个不解析的名字对 nmap 的一次 `-sV` 同样只是等一个超时。`CHANGELOG.md` 1.1.8 把这条
写成"HTTP 档工具"，比代码的实际范围窄。

为什么不是别的做法：给 httpx 加 `-timeout 1` 或降 `-rl` 只是把 79.8 秒压缩成"快一点的
0 条"，无效连接一个没少；先额外跑一遍 DNS 解析则是在被动阶段已经付过的钱上再付一次。

### 24.5 启动预检的缓存现在流进扫描路径（`locate.seed()`）

预检与扫描用的是两套缓存（磁盘 / 进程内），而只有预检认识那份磁盘缓存。后果是
**"启动刚验完 18 个工具，第一次扫描又全部重验一遍"** —— 白等 4~5 秒，其中 SpiderFoot
的 `sf.py -h` 占一半，而且没有任何地方会告诉用户这 5 秒花在什么上。

`locate.seed()` 把预检已校验过的条目塞进进程内缓存：只有"文件还在、大小与 mtime 都没变"
的条目才塞（调用方校验过一次，这里再校验一次是廉价的保险）。缓存里出现一个已经换过版本的
路径，下一轮会把版本号显示错，而版本号恰恰是最容易被信以为真的字段（同一条理由见
§23.10 的三条规则）。

### 24.6 更短的超时、更多的重试、更小的上限（被动源侧）

| 项 | 1.1.7 | 1.1.8 | 为什么 |
|---|---|---|---|
| `CRTSH_RETRIES` | 1 | 2 | 实测连发 20 次、**13 次失败**（502 / 404 / 读超时交替）。骨干源失败率 2/3，只重试一次整体成功率约 89% |
| `URLSCAN_MAX_RESULTS` | 1000 | 100 | 匿名检索的 size 被服务端**硬截断到 100**（传 1000 也只回 100 条，`has_more=false`，且只覆盖最近 30 天）。写 1000 只是白拉流量 |
| `WAYBACK_TIMEOUT_SECONDS` | —（无此项） | 8 | IA 侧维护期，连 `limit=20` 的最小请求也 503；`timeout_mult=1.5` 反而把它放宽到 18 秒 |
| `THREATMINER_TIMEOUT_SECONDS` | —（无此项） | 6 | 连续两次 15 秒读超时，零产出；它本来就是 `default_enabled=False` |

两个 `*_TIMEOUT_SECONDS` 是新加的一类参数：**绝对秒数**覆盖，优先级高于 `timeout_mult`
与全局 `SOURCE_TIMEOUT_SECONDS`（`base.PassiveSource.timeout()`）。为什么必须新增一类：
`timeout_mult` 的下限是 1.0，它只能表达"放宽"，表达不了"比全局更短"。而这两个源需要的
恰恰是更短的窗口 —— 它们当前都在上游故障期，每次扫描只贡献一条超时红色 health，
而一条永远红的 health 的长期效果是训练用户忽略整个健康列表（§19.2 同一条判断）。

### 24.7 "跑了但 0 条"不再是红色 `fail`

nuclei 在一个没有接管问题的域上就是 0 条，那是正常结果，不是故障。CLI 现在打 `空`
（dim），WebUI 打 `无产出`（muted），与"降级（工具自己出错）"分开。

以前的代价是具体的：把正常结果染成红 `fail`，用户会去重装一套完全正常的工具链，
而装上之后它仍然 0 条。三态的边界没有变（§4.3）：`skipped` 是没跑，`degraded` 是跑了但
结果不可信，`空` 是跑了、退出码正常、这一轮没东西。第三种以前落在"既不是 ok、也不是
skipped、也不是 degraded"的暗角里，现在有了名字。

### 24.8 两个"静默失效"的工具：amass 的 `-silent` 与 SpiderFoot 的默认模块集

**amass v5 的 `-silent` 会吞掉唯一产出。** 实测：退出码 0、耗时 10 秒、stdout 为空 ——
因为它连结尾那段 `Session Scope / FQDN:` 清单一起吞了。适配器把它读成"跑了但 0 条"，
用户看到的是"amass 明明就绪却从来不给东西"。现在 v5 不再传 `-silent`：多出来的是进度条
一行（不含 FQDN，解析器会忽略），换来的是真正的名单。

**SpiderFoot 的默认模块集里有一个要 key 的。** `sfp_certspotter` 在没配 key 时只打一行
`You enabled sfp_certspotter but did not set an API key!` 然后什么都不做 —— 它和
`sfp_dnsresolve` 组成的"默认集"因此等于只做了 DNS 解析，而 DNS 解析 pipeline 自己就做了。
默认集改成 `sfp_dnsresolve,sfp_hackertarget`（都免 key）。其它候选也被实测否掉：
`sfp_threatminer` 读超时、`sfp_whois` 一直被上游限流、`sfp_robtex` 把整次调用推到 154 秒。
§23.11 里"默认两个模块换十几秒"的结论没变，变的是那两个模块的名字。
