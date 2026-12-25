# Changelog

本文件记录有意义的变更。格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

## [2.2.0] - 2026-12-25

**Windows 从 GitHub 下载后不再缺那 18 个工具。** Release 新增
`ReconifyX-2.2.0-windows-x64-full.zip`（约 430 MB）：解压后 `ReconifyX.exe` 旁边就是
完整的 `tools\` —— 默认清单的 18 个外部工具、CPython 3.10 / 3.14 运行时、WhatWeb 所需
的 Ruby、Nmap 数据与 Nuclei takeover 模板。不需要另装 Python/Go/Ruby，也不需要逐个
下载工具；启动预检应直接显示 **18/18 就绪**。

这一版的具体改动：

1. **全量包由 `scripts/assemble_windows_full_bundle.ps1` 组装并验收。** 脚本在成品
   目录里实际运行 `ReconifyX.exe preflight --strict`，只有 18/18 通过才压缩；会清理
   临时 `data\`/`res\`，写出带 exe SHA-256 的 `BUILD-INFO.txt`、中文
   `README-FIRST.txt` 和单独的 `.zip.sha256`。全量包在 2026-12-25 实测过带中文、
   带空格的解压路径，18/18 仍就绪。
2. **Release 工作流自动产出全量包。** `build-full-bundle` job 下载固定在预发布 tag
   `windows-toolchain-v2` 的 `ReconifyX-windows-x64-toolchain-v2.zip`，硬校验 SHA-256
   后才使用；同一份工具链不会随每次构建从上游漂移。资产内含约 6 万个文件的完整工具
   目录，不塞进 git（`nuclei.exe` 单独就 145 MB，超过 GitHub 的仓库单文件 100 MB 限制）。
3. **修复便携包的移植性坑。** Python 解释器查找新增
   `tools\py310\python.exe` 根布局（完整 CPython 而不是 venv），四颗 Python/Ruby 工具
   的 `tools\bin\*.cmd` 改为相对路径转发；Nuclei 调用显式传 `-t <包内模板目录>`，
   不再受 `%APPDATA%\nuclei\.templates-config.json` 仍指旧机器的 D:\ 路径影响。
   RubyInstaller 在中文路径下无法通过绝对 Unicode `$LOAD_PATH` 加载 WhatWeb；现改为
   在 `whatweb.cmd` 中先进入其目录、使用相对 load path 与 `require './lib/...'`，
   扫描/匹配/输出逻辑未动。WhatWeb 源码、GPL-2.0 许可证与改动说明
   （`tools\whatweb\WHATWEB-WINDOWS-PATH-PATCH.md`）均随包。
4. **修复版本探测被解压目录名污染。** `gau -version` 不接受单横线参数并打印
   `Usage of D:\...\gau.exe`；当目录名带 `2.2.0` 时，旧正则会先把目录名当版本（实测
   gau 2.2.4 被报成 2.2.0）。现在匹配前会屏蔽工具路径以及错误输出/堆栈中的绝对
   路径：既不会因目录名误报版本，也堵住了“实际加载失败、却靠 LoadError 里的路径
   版本号显示 18/18”的假阳性（首轮验证中真实抓到过一次）。
5. **许可证与可核查性随包。** `tools\BUNDLED-TOOLS.json` 记录 18 个工具的版本、入口、
   SHA-256、许可证和上游 URL；`docs/THIRD-PARTY-NOTICES.md` 汇总说明并随 ZIP 放到
   根目录；`tools\LICENSES\` 有各工具上游 LICENSE 原文，`tools\go-build-info.txt` 保留
   Go 二进制的完整模块依赖清单。Python 包的 license 仍在各自 `.dist-info` 中。

**范围**：只提供 Windows x64 全量包；Linux 仍用源码或 Docker。默认清单之外的
`gowitness`（默认关闭，要另下数百 MB 的 Chrome）与 `sn1per`（仅 Linux + root）不随包。
轻量单文件 `ReconifyX-2.2.0.exe` 仍单独发布（不含工具，供已自备工具的人）。

**验证**：`pytest -q` → **1678 passed**；`ruff check .` 干净；`node --check` 两个前端
脚本；全量目录在带中文/空格路径下 `preflight --strict` 18/18；Nuclei 模板以显式 `-t`
加载，WhatWeb 在该路径下实际扫描 example.com 成功；`.github/workflows/ci.yml` 的
Linux/Windows × Python 3.10–3.13 矩阵照常覆盖。

## [2.1.0] - 2026-12-24

**界面语言不再只有中文。** WebUI 右上角多了一个 `English` / `中文` 按钮：点一下，
计划与深度的说明、扫描结果、状态与错误、表格、行详情、tooltip 全部当场切换，
**不刷新页面、不丢当前扫描结果**；选择记在浏览器里，刷新后保持。第一次打开
跟随浏览器语言，也可用 `?lang=en` / `?lang=zh` 指定。

这一版是 **feature 版本**，没有 URL、JSON 字段或判定语义的破坏性变化：

1. **前端词表 + 自动校验。** `app/static/i18n.js` 保存中文原文 → 英文的映射；
   `app.js` 里的 `T("…")` 在渲染时取词，因此切换语言后重新绘制的每一块都是新语言。
   模块加载时就创建的常量（状态 pill、设备类别）存原文、用到时再翻，避免语言被冻住。
   `tests/test_i18n.py` 用 Python 读 `app.js` / `index.html`，断言每个文案都有译文，
   漏翻会在 CI 报错而不是让中文混进英文界面。
2. **后端下发文案的语言协商。** `/api/meta?lang=en` 返回英文计划卡与深度说明；
   不传 `lang` 仍是原来的中文。新增 `app/core/i18n.py`，纯数据、纯函数，零依赖。
   设置项、计划名、限额数字在两种语言下完全相同。
3. **Markdown 导出跟随界面语言。** `GET /scan/{id}/export?format=md&lang=en` 输出
   全英文报告（标题、表头、正文、截断说明、页脚与设备原因），默认仍是中文且逐字节不变。
   JSON / CSV 是机器数据，不翻译；CSV 列名本来就是英文。
4. **不丢状态。** 切换语言时保留所选计划、当前扫描结果与批量表格；`/api/meta` 重新
   拉取以拿到后端翻译。批量表格为此把行状态与重绘逻辑提出来，语言切换只重画，
   不会重新提交扫描。
5. **安全提示逐条翻译。** Basic + 主动探测的"本次将按 Pro 执行 / 如何保持 Basic"、
   深度档在只被动时的限制、授权范围的警告都有英文原文，不是只翻按钮。
6. **README 顶部语言开关 + 对应中英文 README。** 两份 README 都新增 2.1 一节并互相
   链接；贡献者署名只保留 Cat-liko。

**明确不在这次范围内**：CLI 的终端输出仍是中文；API 的 OpenAPI 字段描述（`/docs`）
仍是中文；扫描结果本身保持语言无关，不因语言改变字段或值。

**验证**：`pytest -q` → **1674 passed**（连跑两次）；`ruff check .` 干净；
`node --check` 两个前端脚本通过；`ReconifyX-2.1.0.exe` 实跑 `version` 与 `serve`，
`/api/meta?lang=en` 返回 `Discovery` 计划卡。`ReconifyX.spec` 显式排除 Pillow
（pygments 的可选图片后端，本程序不用）—— 否则装了 Pillow 的开发机会让 exe 平白胖 7 MB。

**发布后 CI 修复（同日）**：打包冒烟的默认断言仍停在 1.1.8 之前的 `4/12`，而当前产品
事实是 `5/13`（新增 `subdomaincenter`），导致 CI 的打包 job 和 Release 的构建 job
都以“期望 4/12，实际 5/13”失败；现已把脚本默认值与文档对齐。同时修了三个跨平台/计时
问题：POSIX 无后缀入口必须带执行位；冷却的 `until` 写回改为向下取整，不再因四舍五入
比额定 `span` 多不到 1ms；sn1per 的空输出用例先检查完整运行闸门（Linux 非 root 下
预期 skipped）。CI 矩阵与 Release 重跑均为绿色，exe 重新打包后的 SHA-256 见 Release。

## [2.0.0] - 2026-12-14

**清单开始说真话。** 1.1.9 引入资产清单时留了一笔 P0 欠账，1.1.10 只做了预算治理，
没有还它：**泛解析（Wildcard DNS）**。实测 example.com —— CT 日志给出 5004 个名字，
其中真正有 A 记录的只有个位数，其余全是 `*.example.com` 合成出来的。1.1.10 的清单
会老老实实给每一个假名字建一行、给每一个假名字排队解析、把它们写进 diff 基线；
下一版再加告警，就会每天报"发现 4000 个新资产"。

这一版把"这个名字到底算不算一台机器"变成有结论的事。它是一个 **breaking change**
（清单多了一种状态、计数从四个变五个、JSON 里 `status` 多了一个取值），所以是 2.0
而不是 1.1.11 —— 语义变了，版本号要跟着变，否则读 1.x 文档的人会以为 `wildcard`
是笔误。

1. **第 5 个状态 `wildcard`，不并进 `nxdomain`，也不并进 `resolved`。** 四态语义
   （resolved / unresolved / nxdomain / unchecked）是 1.1.9 立下的产品契约：
   "没查"和"查了没有"不能合并。通配是同一类错误的第三个面 —— 名字**存在，而且每个
   名字都存在**。塞进 `nxdomain` 是把"每个名字都存在"说成"这个名字不存在"；塞进
   `resolved` 是 1.1.10 的老问题（5000 个假名字 = 5000 台机器）。所以它单独一桶：

   ```
   resolved + unresolved + nxdomain + unchecked + wildcard == total
   ```

   五个计数之和恒等于 total 这条约束，测试直接钉住（`tests/test_wildcard.py`）。

2. **判定链五步，全部纯 DNS、零 key、零新依赖。** `*.example.com` 不会自己报名，
   只能问出来：

   | 步骤 | 做法 | 为什么必须这样 |
   |---|---|---|
   | 1 随机标签采样 | 每个候选父域发 `WILDCARD_SAMPLES=5` 个 `rx-<8hex>` 随机名，命中率 ≥ 80% 才认定 | 只问一个名字分不清"通配"和"恰好有这个记录"；80% 是"宁漏不误杀"的门槛 |
   | 2 多级父域 | 候选父域 = 已发现主机的父域里出现 ≥ 2 次的那些，apex 优先，普通档 20 个 / 深度档 50 个 | `*.dev.example.com` 与 `*.example.com` 可以同时存在且 IP 不同；只采 apex 会漏掉中层的那些 |
   | 3 SOA 反查 | 命中后问一次 SOA，取 authority 里的 owner = zone apex | 报告里要能写"通配位于 zone example.com"，而不是含糊的父域名 |
   | 4 命中比对 | `ip`（IP 全部落在样本集合）→ `cname`（CDN 通配每次换边缘 IP，只能靠别名认）→ `subnet+ttl`（/24 归一 + TTL 相近，不能用相等：递归解析器给的是剩余 TTL） | 三条从硬到软，每条都要能在报告里说出"凭什么" |
   | 5 证据分级 | 只有 CT 骨干源（crt.sh / certspotter）见过才按真名保留 | 聚合站（rapiddns / urlscan …）会互相抄，通配噪音也会被一起抄进去 |

3. **只降级、不删除。** 命中通配的名字仍然在清单里（标 `通配`，排序垫底，不进探活
   队列、不计风险），因为"通配"是一个**概率结论**，有两种真名会被误判：组织给
   `*.example.com` 签过证书（名字真的出现在 CT 里），以及只在内部 DNS 里存在、从未
   签过证书的名字。前者由第 5 步兜住，后者兜不住 —— 所以这一档宁可留着名字让用户
   自己判断，也不删。证书证据保留的名字 `status` 仍是 `resolved`，`wildcard.kept=true`，
   单独计入 `wildcard_kept`（它**包含在** `resolved` 里，别拿它去做总数校验）。

4. **实测（2026-12-14，真实网络，不是构造数据）：**

   | 域 | 探测结论 | 名字数 | 通配区 | 剔除 | 剩下的真主机 |
   |---|---|---|---|---|---|
   | `localtest.me`（真实通配，`*` → 127.0.0.1） | 命中 | 295 | 6 个 | **222** | 1（域名自己） |
   | `github.io`（真实通配，`*` → 185.199.108.153 等） | 命中 100%，zone 正确 | 未扫 | 1 个 | - | - |
   | `example.com`（无通配） | **未命中**（5 次查询，0 失败） | - | 0 | 0 | - |

   `localtest.me` 那一轮是 19.2 秒的 Basic 扫描：295 个名字里 222 个是通配合成、
   70 个没来得及查、2 个无记录/不存在，**真正的资产只有域名自己一台**。1.1.10 会说
   "295 台机器"。

5. **真实测试里抓到一个会毁掉结论的坑：并发丢包。** 第一版把"同时在飞几个查询"
   设成 20，与 100 个并发解析同时跑时，**29/30 个样本超时** —— 于是一个真实存在的
   通配区被判成"没有通配"，2.0 想修的洞原样回来。压到 4~6 个在飞查询，同样 30 个
   查询 1.6 秒全回来。所以：① `WILDCARD_CONCURRENCY` 是**查询级**闸（不是父域级），
   默认 6，注释里写了这个实测数字；② 没问成的样本**重试一次**（只重试失败的那几个）；
   ③ 命中率的分母始终是 `samples`，失败按"没命中"算 —— 解析器抽风只会让结论变成
   "判不出"，绝不会凭空造出一个通配区。

6. **两段探测，因为名字是分两批来的。** 第一段在 Basic 发现之后与解析并行（apex
   已经在候选里）；第二段在适配器之后补采**新**父域（`WILDCARD_REFINE_PARENTS=6`）。
   这一段不是锦上添花：1.1.9 实测的 5504 个名字里绝大多数是 dns-memory 在适配器
   阶段才补进清单的，第一段根本没见过它们。

7. **探活收敛的说明也改对了。** 以前挡住的名字一律写 "N name(s) with no A record were
   not probed"，而通配名**有** A 记录 —— 那句话是假的，读者会照着它去查解析器。
   现在按原因分桶：`synthesized by a wildcard zone` / `with no A record` /
   `not checked this round`；"调大 INVENTORY_MAX_RESOLVE"这句提示只在真有 unchecked
   时才出现。另一个边界：如果一个 resolved 都没有但有一堆通配，**不**退回"全量探活"
   （那等于对同一个 IP 发几千次握手），而是什么都不探并说明原因。

8. **清单口径与三处输出同步。** 每条通配行带 `wildcard` 对象（基域 / zone / 命中方式 /
   样本命中率 / 样本 IP / TTL / 证据 / 处置 / 一句中文解释）；`Inventory.wildcard_zones`
   是**按全部主机**汇总的通配区（不受 `INVENTORY_MAX_ROWS` 截断影响）；排序给通配行
   扣 12 分（任何真主机都在它前面，截断先砍它）。MD 报告多一张「泛解析(Wildcard DNS)」
   表与概览里的 `通配剔除`；CLI 多一段 `泛解析:` 与状态列的 `(通配)`；WebUI 多一格
   `通配剔除` 指标、一行通配区说明、`通配` 状态 pill、以及详情里的「泛解析」小节。

9. **深度档多了 3 项，因为新预算必须一起放大。** 1.1.10 的教训：深度档只放大旧项目，
   新项目原地不动，就变成"半成品"。所以 `WILDCARD_MAX_PARENTS` 20→50、
   `WILDCARD_REFINE_PARENTS` 6→15、`WILDCARD_BUDGET_SECONDS` 8→15 全部进
   `app/core/depth.py` 的 `_LIMITS`，报告里的 `depth_note` 会自动念出真实生效值。

10. **关掉它 = 回到 1.1.10 的清单。** `WILDCARD_ENABLED=false` 时一次探测都不发，
    `Inventory.note` 会写明 `wildcard probe disabled`，其余一切不变 —— 这是"只加一层"
    的可验证证据，也是给"我就要看全部名字"的人留的出口（`WILDCARD_KEEP_STRONG=false`
    则是另一个方向：连证书证据也不保留）。

**已知代价与边界**：普通档多 100~130 次 A 查询（并发 6，通常被适配器的 20~60 秒盖住，
实测 `localtest.me` 整轮 19.2 秒）；CDN 背后的通配靠 CNAME 认，如果样本查询拿不到
CNAME（部分解析器会直接给 A），就只能退回 IP 比对，可能漏判；`*.example.com` 这类
一层通配无法解释"为什么这个域名有 5 个 CNAME 到不同 CDN"的情况，这属于下一层
（C 段扩扫 / 证书 SAN 关联）的事。

11. **顺带修的**：`_probe_targets` 的说明文案（见第 7 条）；`device_note` 在通配行上
    说的是"由通配 DNS 合成"而不是"未解析到 IP"（它有 IP，只是那些 IP 是通配给的）；
    `Inventory` 的五个计数在主动深度阶段重算证据时不会被重置（`enrich_inventory`
    只换行，不动计数）。

## [1.1.10] - 2026-12-14

**同一个域名，两档力度。** 1.1.9 之后"这次能挖多深"完全由 `.env` 决定——想深一点就得
改配置、重启服务。对把这东西装在自己机器上的人，这是很别扭的一件事：上午想快速看一眼
某个域名有没有上线，下午想把同一个域名翻个底朝天。这是**两次不同的意图**，不该用同一份
全局配置表达。这一版把"深度"做成一次扫描的**参数**，和"计划""探测方式"并列：

    计划      跑哪几段     发现 / 探活审计 / 接管检测
    探测方式   允不允许碰目标  被动只问第三方 DNS；主动直连目标
    深度      每段给多大预算  解析多少名字、画像多少 IP、抓多少横幅

三者正交。可以"Ultra + 只被动 + 深度"（深度放大的是解析与画像的额度，一个包都不发），
也可以"Basic + 主动 + 普通"。点「开始扫描」时弹出的那个选择框里多了一组二选一，
选完就按那一档跑，其余一切不变。

1. **`normal` 与 1.1.9 逐字节一致，`deep` 只放大预算、不改功能集。** 这是刻意的：升级
   不该改变默认出网行为，也不该改变默认耗时——否则老用户会发现"我只是顺手扫一下，
   怎么从 1 分钟变 6 分钟了"。深度档改的是 14 个数字，不是"多跑了几个模块"：

   | 设置 | 普通 | 深度 |
   |---|---|---|
   | `INVENTORY_MAX_RESOLVE` | 1200 | **5000** |
   | `INVENTORY_RESOLVE_BUDGET_SECONDS` | 8 s | **25 s** |
   | `INVENTORY_RESOLVE_CONCURRENCY` | 100 | **160** |
   | `INVENTORY_MAX_ROWS` | 800 | **3000** |
   | `DEEP_MAX_IP_ENRICH` | 120 | **400** |
   | `DEEP_IP_BUDGET_SECONDS` | 6 s | **20 s** |
   | `DEEP_IP_CONCURRENCY` | 12 | **24** |
   | `DEEP_MAX_BANNER_HOSTS` | 40 | **200** |
   | `DEEP_MAX_BANNER_PORTS` | 6 | **10** |
   | `DEEP_BANNER_TIMEOUT_SECONDS` | 4 s | **6 s** |
   | `DEEP_MAX_SNMP_HOSTS` | 25 | **100** |
   | `DEEP_SNMP_TIMEOUT_SECONDS` | 3 s | **5 s** |
   | `DEEP_MAX_PTR` | 120 | **400** |
   | `PRO_MAX_PROBE_TARGETS` | 1000 | **2000** |

   最直观的差别是**清单里"未查(unchecked)"的数量**：example.com 那种"CT 日志里 5000
   个名字、真正能解析的只有两个"的域名，普通档会把 3800 个名字停在 unchecked（预算
   用尽），深度档才真的挨个查一遍——而那 3800 个名额正是这一版要买的东西。

   **实测**（example.com，同一台机器，被动 + 主动）：

   | | 主机总数 | 未查 | 清单行数上限 | 耗时 |
   |---|---|---|---|---|
   | 普通档（= 1.1.9） | 5,004 | **4,287** | 800 | ~110 s |
   | 深度档 | 5,508 | **902** | 3,000 | 57.7 s |

   深度档那一栏的耗时并没有更长，因为 1.1.9 里真正慢的是**探活打在大量不存在的主机上**
   （1.1.9 已经收窄），而深度档多出来的工作是解析——它 25 秒预算内跑完，且不再需要
   1.1.9 那个"第二轮只给 1/3 预算"的妥协（见下）。

   顺带说清一处**深度档才有的行为**：1.1.9 里适配器后加进来的主机只配一轮
   `INVENTORY_RESOLVE_BUDGET_SECONDS / 3` 的补解析，理由是"通常只有几十个"。实测
   example.com 深度档时这条不成立——第一轮只看到 508 个名字（它先跑，适配器还在出
   数据），第二轮面对剩下 5000 个：用 8.3 秒的零头去查 5000 个名字，清单里就还挂着
   3532 个"未查"。所以深度档把**全额**预算再给第二轮（普通档保持 1/3 不变）。这一条
   就是把上面那个 3,532 变成 902 的原因。

2. **深度只是"只放大、不定值"：一律取 `max(当前值, DEPTH_DEEP_*)`。** 运维如果已经把
   `INVENTORY_MAX_RESOLVE` 调到 9000（他的机器扛得住），切深度档**不该**把它按回 5000
   ——那会让"我已经调过了"这个事实消失，而且扫描反而变浅。反过来，把普通档调小以省
   资源之后，深度档依然会放大到 `DEPTH_DEEP_*` 的绝对值。

3. **实现是"配置副本"，不是改全局 `settings`。** `settings` 是进程级单例，被所有协程
   共享。扫描 A 用深度档、扫描 B 用普通档，如果 A 去改 `settings.INVENTORY_MAX_RESOLVE`，
   B 读到的就是被 A 改过的值——而且污染是**静默**的：B 的报告里写着"普通扫描"，预算
   却是深度档的。这类 bug 不会报错，只会在某天被人问"为什么这次扫得特别久"。所以
   `app/core/depth.py` 的 `apply()` 用 `model_copy(update=...)` 生成一份**本次扫描专用的
   副本**，沿三条管线显式传下去。代价是"凡是读全局 settings 的代码都不感知档位"，所以
   `_run_plan` 以下所有环节都必须用传进来的那份 `cfg`——这一点在 `main.py` 里靠函数
   参数的默认值保证（`_run_discovery(domain_key, cfg=None)` 等九个函数），并有测试盯住
   "采集层实际收到的是哪一份配置"。

4. **缓存键 / 任务键 / 历史基线都按深度分开。** 这一条比看上去重要：

   - `_plan_cache_key`：深度档多一个 `deep:` 前缀（`deep:pro::example.com`）。不分开的
     表现是"点了深度扫描，秒出结果，清单里还有 3800 个未查"——而那正是深度档要解决的
     问题（1.1.7 给"只被动"加模式段是同一个理由）；
   - `_discovery_key`：被动发现层单独一个键（`example.com::deep`）。深度档那份多解析了
     几千个名字，与普通档合流等于把普通档的答案交给深度档；
   - `_plan_key`：`pro-deep` / `pro-passive-deep`。深度档单独一条历史线，否则下一次
     日常巡检的 diff 会把"这次多查了 3000 个名字"报成"突然多了 3000 个资产"；
   - **普通档的键一个字符都没变**（`pro::example.com` / `pro`），旧缓存与历史基线继续
     有效——升级不该让它们失效。

5. **报告与导出都会自证"按什么力度跑的"。** `info.depth` 恒有值（普通档也照实写
   `normal`，不省略：一份报告必须能回答自己是怎么来的）；`info.depth_note` 只在深度档
   出现，内容是放大了哪几个数字——**由 `depth.changes()` 现算，不手写**，手写的清单一定
   会和代码漂移。落盘 JSON 多 `depth` / `depth_note` 两个字段，Markdown 报告多一行
   `- **扫描深度**: 深度(预算放大)`，文件名多一个 `-deep` 后缀，CSV 多一列。

6. **WebUI：在已有的"探测方式"弹窗里加一组二选一，不另开一个弹窗。** 点「开始扫描」
   时那个框本来就在问"哪两种探测"，深度是同一层决策（"这次跑多狠"），拆成两个弹窗
   等于让人连点两次。逐项变更用胶囊展示（`INVENTORY_MAX_RESOLVE 1200 → 5000`），
   数字全部来自后端 `/api/meta` 的 `depths`——前端写死一份就一定会和 `depth.py` 漂移。
   选了"深度 + 只被动"时，弹窗会当场说清楚"横幅与 SNMP 需要主动探测，这次会跳过"，
   而不是让它静默失效。上次选的档位记在 `localStorage`，默认 `normal`（深度档明显更慢，
   一个记错的偏好会让用户觉得"这工具怎么这么慢"）。

7. **CLI：`scan --depth normal|deep`、`diff --depth ...`。** `diff` 也要能指定深度，
   因为基线是按深度分开存的——不给这个参数，深度档扫出来的历史就永远读不到。

8. **`DEEP_SCAN_ENABLED` 总闸仍然优先。** 关掉它再选深度档，只有预算被放大，横幅 / SNMP /
   IP 画像 / WHOIS 一项都不会跑，`depth_note` 里会明写这件事（否则读报告的人会以为
   "深度扫描都跑了还是没有型号"，而真相是这些采集被总闸关着）。

9. **顺带修掉的几处：**

   - `_plan_display` 遇到多后缀键（`pro-passive-deep`）会把 tag 读成 `passive-deep` 然后
     显示成"Pro（仅主动）"——正好说反。改成按 `-` 逐段识别，现在显示"Pro（深度 · 仅被动）"。
   - `pyproject.toml` 的 `packages` 漏了 `app.services.deep` 与 `app.services.sources`：
     `pip install .` 装出来的包一 import 就 `ModuleNotFoundError`。exe 走 PyInstaller 的
     依赖分析（跟着 import 走），所以这个洞一直没在打包测试里暴露。

10. **测试：** 新增 `tests/test_depth_profile.py` 32 条（档位归一、配置副本、`max` 语义、
    键的分隔、展示名、请求体校验、以及两条端到端用例断言"采集层实际收到的是哪一份
    配置"与"深度档不命中普通档缓存"）。总计 **1592** 条通过，`ruff check .` 干净。

## [1.1.9] - 2026-12-14

**把三张表并成一台主机。** 1.1.8 及之前的输出来自三条互不相干的通道：子域名清单说"有哪些
名字"，IP 资产说"有哪些机器"，存活资产说"哪些 HTTP 回了话"。它们之间的 join 只能由人脑
完成，而 join 出来的那份东西才是用户真正要的答案 —— "这台机器是什么、它归谁、上面跑着
什么"。这一版加了一层深度情报：按主机 join 成一行，再往上叠 IP 画像、域名注册、服务横幅
与设备型号。顺带修掉 1.1.8 遗留的那个坑：探活对着 5503 个子域挨个发连接，而其中真的解析
出 IP 的只有 3 个 —— 1000 个目标、79.8 秒、0 条结果。

1. **资产清单：一行一台主机，`status` 用字符串而不是 bool。** `Inventory` / `HostAsset`
   把以前散在四处的信息按"主机"这个唯一键并到一起：名字（来自 subdomains）、IP 与 CNAME
   （来自本轮 DNS 解析）、端口（FOFA / InternetDB / nmap / naabu）、HTTP 观测（探活）、
   服务横幅（横幅抓取）、型号（证据融合）。

   四种状态 `resolved` / `unresolved` / `nxdomain` / `unchecked` 是字符串不是布尔，
   而四者之和等于 `total`（内部一致性由 `inventory.py` 保证并有测试）。**不能把
   `unchecked` 并进 `unresolved`**：前者是"这一轮没查"（预算或配额用尽），后者是"查了，
   没有地址"，处置方式完全相反。合成一个 bool，配额不够看起来就和资产消失一模一样 ——
   那正是这份清单最容易撒的谎。

   `total` 与 `rows` 必须同时出现：`rows` 受 `INVENTORY_MAX_ROWS`（默认 800）限制，只给
   行数会让人以为扫到的就这么多，只给总数会让人以为明细是全的。截断时 `truncated=true`
   并且 `note` 里写明。排序按情报丰富度（有型号 4 / 有 HTTP 3 / 有 IP 2 / 有端口 1 / 有角色 1）
   而不是字母序：人只看得到第一屏，字母序会把几千个只剩名字的历史残留混进来，而第一屏
   决定了这份清单一共值不值钱。

   IP 画像单独按 IP 存一份（`inventory.ip_intel`），不挂在每一行：一个 IP 可能被几十台
   主机共用（CDN 边缘、共享虚拟主机），在每一行里复制一遍会让 JSON 膨胀几倍，而归属信息
   与"它挂了几台主机"无关。

2. **主机型号是推断，所以必须带证据、带置信度，并且允许不给结论。** `DeviceInfo` 是这个
   仓库里第一个**推断**出来的字段（其它都是观测）。三条硬规则：

   - `evidence` 至少一条，内容是"哪条信号说了什么"（`snmp sysDescr: Cisco IOS Software,
     C2960S Software ...` / `cpe: cpe:/h:cisco:rv130w` / `ssh banner: SSH-2.0-ROS`）。
     没有证据时整个对象是 `None`，而不是给一个 `vendor=None` 的空壳 —— 前端看到 `None`
     会写"未识别"，看到空壳会以为识别过了。
   - `confidence` 三档，**只由最强的那条证据决定**，不让多条弱证据"投票"升级：`high` =
     SNMP sysDescr / 硬件 CPE（`cpe:/h:`）/ 厂商专属 SSH 横幅；`medium` = Server 头 /
     页面标题 / 证书 CN·O / ASN；`low` = 只有端口组合（只能给类别，给不了厂商）。
     五条弱信号加起来不等于一条 sysDescr，反之一条描述串就够定厂商。
   - 证据排序把"自己看到的"放在"第三方观测"之前：sysDescr 与 SSH 横幅是我们真的连上去
     读到的，CPE 来自 InternetDB。两者打架时保留更强的那条，并把另一条写成一行
     `conflict: ...` —— 不硬合并、也不悄悄丢掉，因为"这台机器同时像 Cisco 和华为"本身
     就是值得人看一眼的信息。

   型号宁可不给："Cisco，型号未知"是有用的结论，"Cisco C2960"是猜的就没用 —— 而且有害，
   用户会拿型号去对固件公告。所以只有命中**厂商自己的型号命名模式**才写 `model`。同理，
   应用类 / 系统类 CPE 不当型号：`cpe:/a:apache:http_server` 说的是"这台机器上跑着
   Apache"，对任何 Web 服务器都成立，拿它认设备会把一台戴尔服务器读成"Apache 设备"。

   **CDN 边缘 ≠ 云主机。** 实测踩到过：`scanme.nmap.org` 落在 Linode 的 IP 上，早先的实现
   把"IP 属于某个云厂商"直接写成 `category="cdn"` + `vendor="Linode"`，报告上就出现
   "型号 Linode"。这两件事含义完全不同 —— CDN 边缘（Cloudflare / Akamai / Fastly …）说明
   **原站被藏在后面**，"看不到型号"本身就是结论（你测的不是真身）；云主机（AWS / Linode /
   阿里云 ECS …）是客户自己的机器，看不到型号只是因为没打探到。1.1.9 把两者分开：云厂商
   只作为 `IpIntel.cloud` 与一行证据保留，**不给型号结论**，清单里用不同的 `device_note`
   说明（"落在 CDN/云厂商 IP 上，型号不可见" vs "落在云厂商 IP 上（云主机），看不到硬件型号"）。
   另外**被动阶段也会做一次型号推断**：InternetDB 的 `cpe:/h:` 是别人扫到的硬件指纹，
   不需要我们向目标发一个包，所以 Basic 的清单里也能看到"Cloudflare（CDN 边缘）"这类结论，
   不必等 Pro。被动调用时 `enrich_inventory(active=False)` 不会写"banners on 0 host(s)"
   —— 那会被读成"跑了但一条都没有"，而真相是这一步不在这一轮里。

3. **IP 画像与域名注册：一个包都不发给目标。** 这一半的每个数据源都是"问别人"：DNS 与
   第三方。所以它零风险，也就可以默认开。

   - ASN / 网段 / 国家 / AS 名称走 Team Cymru 的 DNS whois（`origin.asn.cymru.com`）：
     两次 TXT 查询，没有 API key、没有配额、不需要每周更新的几十 MB 离线库，而 DNS 本来
     就要走。PTR 反解经常能直接读出主机角色（`mail.` / `vpn.` / `db.`）。云厂商判定只认
     专属号段，认不出返回 `None`，绝不写"可能是云"—— 一个错的云厂商标签比没有标签更误导人。
   - Shodan InternetDB：免 key、按 IP 返回**别人已经扫到**的端口 / CPE / CVE 候选。它是
     第三方观测，所以字段叫 `internetdb_ports` 而不是混进我们自己的端口表，`vulns` 的措辞
     一律是"候选"（Shodan 按版本号匹配 CVE 库，没有验证可利用性），报告里也写明"非本次
     扫描结果"。
   - 逐个来源记失败，而不是整体降级：Team Cymru 极少挂，InternetDB 会限速甚至整段不可用，
     反解则经常本来就没有记录。任何一处失败只影响它自己那一格，写进 `errors`，这个 IP 照样
     返回。部分数据比没有数据有用 —— **前提是读者能看见哪一格是空的**。
   - 域名注册（RDAP 优先，WHOIS:43 兜底）：`WhoisInfo` 回答 ASM 最基础的两个问题"这个域
     是谁的、还能用多久"。到期日是这份报告里唯一一个**每天都在静默倒计时**的数字：证书能
     续、端口能关，而一个忘记续费的域名会在到期后被任何人在几秒内注册走，连同上面所有的
     子域、邮箱与证书历史。
   - **修正了 RDAP 端点。** 开发期一开始把默认值写成 `https://rdap.iana.org/domain/{domain}`，
     而 IANA 的 RDAP 服务**只提供 TLD 对象**（`/domain/com` 才 200），对真实域名一律 404 ——
     于是 RDAP 这一层从来没成功过，每次白花一次请求再退回 WHOIS。改用 IANA 官方引导
     `https://data.iana.org/rdap/dns.json`（TLD → 各注册局的 RDAP 基址，一次 70 KB，进程内
     缓存一次），之后每个 TLD 都问对地方，而且拿到的是注册局自己的结构化数据；引导拿不到、
     或该 TLD 不在表里时退一个社区兜底，再失败才走 `whois:43` 的文本。
   - `source` 必须写明 `rdap:<server>` / `whois:<server>` / `none`：两者的字段完整度差别很大
     （RDAP 有结构化事件与状态，WHOIS 是自由文本），读者要知道自己在看哪一种。**查不到也
     返回对象**（`source="none"` + `error`），只有 `DEEP_WHOIS_ENABLED=false` 才是 `None` ——
     否则一次注册局抽风会被读成"这个域没有注册信息"。

4. **探活目标收敛：只打这一轮真的解析出 IP 的名字。** 1.1.8 的实测数据是：example.com 的
   5503 个子域里只有 3 个能解析出 IP，而探活仍对着 1000 个目标（`PRO_MAX_PROBE_TARGETS`
   的默认上限）挨个发连接 —— 79.8 秒换回 0 条结果。那 79.8 秒不是"网络慢"，是**在给不存在
   的主机做 TCP 握手**。

   现在自研探活只打清单里 `status=resolved` 的那批（顺序已按情报丰富度排好）。1.1.8 做过
   同一件事，但只给了外部工具（httpx / nuclei 那一批）；自研探活当时还在全量清单上跑。
   三条边界：清单里一个 resolved 都没有时**退回全量**（解析整体失败时按解析结果过滤，等于
   把整次主动扫描变成空转，而读者只会看到"存活 0"）；清单为空（只主动那一轮 / 深度层关掉）
   时原样返回，行为与 1.1.8 一致；`probe_note` 里把"N 个名字因为没有 A 记录没有探"与 cap
   截断**分开说** —— cap 是我们自己设的上限，filter 是这些名字根本指不到一台机器，混成
   一句读者只会去调 cap。

### Added

- **深度情报层 `app/services/deep/`**（新包）：`resolve.py`（主机名 → IP / CNAME）、
  `ip_intel.py`（IP → ASN / 云 / PTR / InternetDB）、`whois.py`（域名 → 注册信息）、
  `device.py`（证据 → 厂商 / 型号 / 类别，纯 CPU）、`banner.py`（端口 → 服务横幅 / SNMP）、
  `active.py`（主动深度阶段）、`inventory.py`（上面全部 → 资产清单）。它不塞进
  `app/services/` 是因为那一层每个模块对应**一次独立的网络动作**，而这一层是"把已有结果
  并成一份可读的清单"。`__init__.py` 不 import 子模块，`import app.services.deep` 零副作用。
- **服务横幅 `ServiceBanner` + 手写 SNMPv2c。** 横幅是"这台机器是什么"最便宜的证据 ——
  `SSH-2.0-ROS` 一句话说明对面是 MikroTik，`220 Microsoft FTP Service` 说明是 Windows，
  `+OK Dovecot ready` 说明是自建邮局，全程不需要登录。抓取只对**已经知道开着**的端口做
  （端口来自 InternetDB / nmap / naabu / FOFA），白名单 26 个端口刻意不含 80/443（HTTP 由
  探活那一步全量做过）；每端口只连一次，先被动读 0.8 秒，只有 Redis / Memcached /
  Elasticsearch 这三个"等客户端先开口"的协议才发一个探针。连不上**静默跳过**，不产生条目：
  端口清单本身可能就是三个月前别人扫到的结果，给它写一条 "connection refused" 等于让过期
  数据看起来像刚验证过的资产。SNMP 只手写 `sysDescr` / `sysName` 两个 OID 的 BER 编解码
  （一百来行，没有新依赖）—— pysnmp 为这件事要拖进 pyasn1 与整套传输层抽象，而 PyInstaller
  对它的动态 import 一直打不平，发布包平白多几 MB，换来的能力这里一样用不上。编码/解码由
  `tests/test_banner_service.py` 用手算的十六进制与逐字节手写的 GetResponse 钉住。
- **自研技术指纹 `app/services/fingerprint.py`（零额外请求）。** 以前 `LiveAsset.tech` 只能
  由外部工具（httpx -tech-detect / whatweb）填，没装工具的那台机器上这一栏永远是空的 ——
  而这些信息其实已经在手里了：探活那一步已经把响应头与前 64 KiB 正文读进内存，以前只从中
  抠了 `<title>`。现在从 Server / X-Powered-By / Set-Cookie **名字** / meta generator /
  正文特征里认技术栈。三条边界：cookie 只留名字、绝不留值（值里可能是会话令牌，不该进报告
  也不该落盘）；版本号能留就留（`nginx/1.18.0` 是 CVE 比对的唯一输入）；只做"证据 → 名字"
  的映射，不因为"用了 nginx"就写一行 PHP。`LiveAsset` 同时新增 `powered_by` / `cookies` /
  `device` 三个字段。
- **DNS 深度 6 项**（`DnsIntel`）：`srv`（问 `_sip._tcp` / `_sip._udp` / `_ldap._tcp` /
  `_imaps._tcp` / `_submission._tcp` / `_xmpp-server._tcp` 六个固定服务名，有记录即说明这家
  组织自建了服务，而自建 SIP 往往连着一台没人看管的 PBX）、`dnssec`（`signed` / `unsigned` /
  `unknown`）、`ptr`（主域 A 记录里最多 4 个 IPv4 的反解）、`mail_provider`（MX → Google
  Workspace / Microsoft 365 / 腾讯企业邮 …）、`ns_provider`（NS → Cloudflare / 阿里云 /
  Route 53 …）、`saas`（TXT 域校验令牌 → Atlassian / Docusign / Zoom …）。10 类查询仍然
  一次并发，墙钟 ≈ 一次 DNS 往返；`dnssec` 的 `unknown` 与 `unsigned` 必须分开 —— 前者是
  没查到（超时 / SERVFAIL），后者是权威侧明确说"这个域没签名"，把解析器抽风写成 `unsigned`
  等于替用户下一个假结论。
- **风险项 4 个新 code**（`risk_service`）：`DANGEROUS_PORT_EXPOSED`（不该出现在公网的服务
  端口：1433 / 2375 / 2376 / 3306 / 3389 / 445 / 5432 / 5900 / 5984 / 6379 / 9200 / 11211 /
  27017，Critical，3 分一个封顶 15 分 —— 权重不高是因为这条依赖"端口真的在监听"，而测绘引擎
  的过期记录见过太多次）、`DOMAIN_EXPIRED`（Critical，+30）、`DOMAIN_EXPIRING`（距到期 ≤30 天，
  Warning，+8）、`CVE_CANDIDATE`（Info，**不进分值** —— Shodan 按版本号匹配的候选结果没有
  验证可利用性，让它拉高整份报告的等级是拿一个未经验证的猜测当结论）。另有
  `risk_service.attach_flags()`：把端口 / 证书 / 响应头等级写成 `PORT_<n>`、`TLS_EXPIRED`、
  `TLS_UNVERIFIED`、`TLS_EXPIRING`、`TLS_SELF_SIGNED`、`HEADERS_D|F` 落到每一行的
  `risk_flags` 上，回答"**这一台**主机有什么问题"（`RiskSummary.items` 回答的是另一件事：
  这次扫描整体有什么问题）。
- **四个输出面都跟上了**：CSV **+17 列**（`status` / `cname` / `ips` / `device_vendor` /
  `device_model` / `device_category` / `device_confidence` / `device_note` / `asn` / `asn_name` /
  `country` / `cloud` / `ptr` / `tech` / `roles` / `sources` / `services`，**只追加在末尾** ——
  这张表已经有人用 `cut -d, -f1-5`、`usecols=[0,1,2]` 这类按列位置解析的方式消费了）；
  Markdown **5 个新段**（域名注册 / DNS 深度 / 资产清单 / 主机型号 / IP 画像）+ 概览 2 行
  （资产清单、识别到型号，只在真的算了清单时出现）；CLI 三段（`_print_inventory` /
  `_print_whois` / `_print_dns_depth`）；WebUI 新增「资产清单」标签页（5 个计数块 + 9 列主表 +
  点开看单台主机详情，懒构建 —— 几百行一开始就全铺成 DOM 会把首屏拖住）。
- **29 个新开关**（`config.py` 的"深度情报（1.1.9）"一段 + `.env.example` 同段）：
  `DEEP_SCAN_ENABLED` 总闸、`DEEP_IP_INTEL_ENABLED` / `DEEP_WHOIS_ENABLED`（不碰目标）、
  `DEEP_BANNER_ENABLED`（会碰目标）、`INVENTORY_*`（解析预算与清单行数）、`DEEP_*`（IP 画像 /
  域名注册 / 横幅 / SNMP / PTR 各自的开关、上限与超时）。0 值校验也补齐了：
  `INVENTORY_MAX_RESOLVE=0`、`DEEP_MAX_BANNER_HOSTS=0` 这类值会让整层静默失效（表现为清单里
  全是 unchecked），所以进 `_POSITIVE_INTS` / `_POSITIVE_FLOATS`，启动时直接拒绝。
- 测试 **1116 → 1559**。`tests/conftest.py` 把深度层的四个出口（`resolve_hosts` /
  `ip_intel.collect` / `whois.lookup` / `collect_services`+`collect_snmp`）默认离线打桩 ——
  没有这道桩，任何跑 `scan` 的测试都会去问公网解析器、连 192.0.2.1（不可路由，每次都要等
  超时）：在 CI 上挂，在有网的开发机上"碰巧能过"，而那种测试等于没有。

### Changed

- **探活目标收敛（见上面第 4 条）**：自研探活的目标数从"全部发现的子域"降到"本轮解析出 IP
  的那批"，`probe_note` 多一句说明跳过了多少名字。Basic 阶段的主机名解析放在**适配器跑的
  同时**（解析与"名字有多少个"无关，串在适配器后面等于把两次等待叠起来），IP 画像随后
  一次做完；适配器补进来的那几十个名字再补一轮解析，预算取总量的三分之一。
- `LiveAsset.tech` 的语义扩了：1.1.0 起它由外部工具填，1.1.9 起自研探活也从响应里认基础
  指纹。空列表的含义不变 —— 仍然是"没跑或未识别"，不是"没有技术栈"。
- 报告的概览表只在**这一轮真的算了清单**时多出"资产清单""识别到型号"两行。1.1.8 的老结果
  没有 `inventory` 键，凭空多出两行 `0` 会被读成"扫了但没有资产"，而真相是"这个版本还没有
  清单这一层" —— 老报告的字节级回归靠这个判断保住。
- `DEEP_RDAP_URL` 的默认值是**空**（= 用 IANA 官方引导），不是某个写死的注册局端点。需要
  内网自建 RDAP 网关时再填，支持 `{domain}` 与 `{tld}` 两个占位符。

### Fixed

- **CLI `--csv` 落盘时换行被二次转换，每一行后面多一个空行。** `csv` 模块自己产出 `\r\n`
  行尾，而文本写盘默认会把 `\n` 再翻译成 `\r\n`，于是 5005 行的 CSV 落盘成 10010 行；
  `csv.reader` 与 pandas 都会把它读成"隔一行是空记录"。写盘改用 `newline=""`（三个格式
  一起改，导出文件应当与 `render()` 产出的内容逐字节一致）。

**`risk_flags` 为什么必须真的被填上**：`attach_flags()` 一开始只写了函数、没接进三条管线，
于是 `HostAsset.risk_flags` 恒为空、WebUI 详情里的「风险标记」是一格空白。这种"函数写了但没人
调"的缺陷不会让任何测试变红 —— 所以补了一组回归：跑完 Basic 管线后直接断言那一列**有内容**
（`PORT_6379` 落在行上、`DANGEROUS_PORT_EXPOSED` 出现在 `risk.items` 里）。**
一个空列比没有这一列更糟：它会被读成"这台主机没有问题"。

## [1.1.8] - 2026-12-03

**让"装好了"变成"真的在干活"，再加一个工具。** 17 个工具的健康表一直显示"就绪"，
但其中至少两个是静默失效的：amass 跑 10 秒后一如既往地交出 0 条，SpiderFoot 的默认
模块集里有一个**必须配 API key** 才工作的模块 —— 它们都"就绪"，也都不产出任何东西。
这一版逐项实测了 18 个工具、13 个被动源，然后把能修的修掉、修不掉的说清楚。

1. **amass 的 `-silent` 吞掉了全部产出。** v5 的 `-silent` 会连结尾那段
   `Session Scope / FQDN:` 清单一起吞掉：退出码 0、耗时 10 秒、stdout 为空。
   适配器把它读成"跑了但 0 条"，用户看到的是"amass 明明就绪却从来不给东西"。
   去掉 `-silent` 之后它正常交名单（进度条那一行不含 FQDN，解析器会忽略）。

2. **SpiderFoot 的默认模块集里有一个要 key 的。** `sfp_certspotter` 在没配 API key 时
   打一行 `You enabled sfp_certspotter but did not set an API key!` 然后什么都不做 ——
   它和 `sfp_dnsresolve` 组成的"默认集"因此等于只做了 DNS 解析，而 DNS 解析本来
   pipeline 自己就做了。默认集改成 `sfp_dnsresolve,sfp_hackertarget`（都免 key），
   并实测其它候选模块：`sfp_threatminer` 读超时、`sfp_whois` 一直被上游限流、
   `sfp_robtex` 让整次调用涨到 154 秒 —— 都不放进默认集。

3. **进了 5 个"跑了但 0 条"显示成红色 `fail`。** nuclei 在一个没有接管问题的域上就是
   0 条，那是正常结果，不是故障。CLI 与 WebUI 现在显示 **"空 / 无产出"**，
   与"降级（工具自己出错）"分开 —— 把正常结果染成红色，代价是用户去重装一套
   完全正常的工具链。

### Added

- **Sherlock（用户名 → 社交 / 代码平台账号）**。第 18 个适配器，被动路线，
  Pro/Ultra 生效。输入默认从域名推导品牌名（`www.example.co.uk` → `example`，
  用公共后缀表而不是取 `[0]`，否则会推出 `www` 这种天生的假阳性），
  也可写死 `SHERLOCK_USERNAMES=acme,acmehq`。
  结果落在 `enrichment.identity`：**"这个用户名在该平台存在" ≠ "被冒用"** ——
  实测 Sherlock 对 `NoSuchUserXyz123` 也在 Reddit 上给出命中，所以措辞是线索。
  站名配错时它会整体拒绝执行（`Desired sites not found`）并返回 0 条、退出码 0：
  新增的 `_post_check` 钩子把这种"安静的空"变成一条可执行的 degraded 说明。
- **被动源 `subdomaincenter`**（`api.subdomain.center`）：免 key、JSON 数组、
  单次硬上限 500 条。实测产出比现有全部免 key 源之和还多。拿到 500 条时
  detail 写明 `capped at 500` —— 它是截断值，不是"这个域只有 500 个子域"。
- `locate.seed()`：启动预检命中的磁盘缓存会同步进扫描用的进程内缓存。
  以前"启动刚验完 18 个工具，第一次扫描又全部重验一遍"，白等 4~5 秒。

### Changed

- **扫描提速：先解析、再探活**。主动阶段的所有适配器现在只拿到**真的能解析**的名字。
  实测一次 Pro 扫描里 httpx 拿着 2000 个根本不解析的名字跑了 79.8 秒、0 条结果，
  占整次扫描的六成。两波之后同样的扫描 154 秒 → 见下方实测。
  dnsx 没装或没产出时退回全量清单（"解析不出来"和"dnsx 坏了"长得一样，不能拿它当理由）。
- 每个适配器有了自己的单次超时（以前共用全局 120 秒）：amass 45、gau 45、
  nmap 300→120、whatweb 240→90、wafw00f 300→90、gowitness 300→150、……
  同时把目标上限收到与超时匹配的量级（`NMAP_MAX_TARGETS` 25→10、
  `WHATWEB_MAX_TARGETS` 50→12、`WAFW00F_MAX_TARGETS` 30→15）。
  一个跑不完的工具不该拖住整次扫描。
- `CRTSH_RETRIES` 1→2：实测对 crt.sh 连发 20 次请求有 13 次失败（502/404/超时），
  失败率 2/3 的骨干源只重试一次是不够的。
- `URLSCAN_MAX_RESULTS` 1000→100：服务端本来就硬截断到 100，多写只是白拉流量。
- `WAYBACK_TIMEOUT_SECONDS=8` / `THREATMINER_TIMEOUT_SECONDS=6`：新加"绝对秒数"
  覆盖项，用于比全局 12 秒**更短**的窗口（倍数参数表达不了"更短"）。
  这两个源当前都在上游故障期，每次扫描只贡献一条超时红色 health。
- 启动预检仍是 18 个工具（gowitness / sn1per 默认不在清单里，理由不变）。

### Fixed

- `runner` 的 `.bat` 入口（Sherlock / wafw00f / whatweb / theHarvester）在探测
  阶段会被 `_smoke` 误判，现在按各自的版本旗标走。
- 报告里"外部工具"表的 `fail` 判定把"跑了没找到"和"工具坏了"混为一谈（见上）。

## [1.1.7] - 2026-11-29

**加两个开关，去掉一道限制：**点"开始扫描"先问"主动 / 被动"，两个都能选也能只选一个；
主动扫描不再需要把域名加进清单。

1. **探测方式与计划解耦**。计划回答"扫多深"，探测方式回答"允不允许出网"：

   | 选择 | Basic | Pro | Ultra |
   |---|---|---|---|
   | 仅被动 | 发现层（与旧 Basic 相同） | 发现 + 邮件审计，探活跳过 | + CNAME 扇出；接管只有 DNS 信号（Low） |
   | 仅主动 | **升到 Pro** | 不做被动发现，目标 = 输入的那个域名 | + 带正文的探活；接管为 `null` |
   | 两个都选 | 升到 Pro | 与 1.1.6 相同 | 与 1.1.6 相同 |

   为什么值得单独做一维：被动阶段会把域名送进十几个第三方 API，
   **"我不想让任何第三方知道我在查这个域名"** 是合理诉求，而旧结构表达不出来 ——
   两个开关被绑死在计划里（Basic 只有被动、Pro/Ultra 一定带主动）。

2. **主动扫描的域名限制去掉了**。`ADAPTER_ACTIVE_SCOPE` 默认从 `allowlist` 改成
   `consent`：不校验域名清单，授权发生在**你勾选"主动探测"的那一刻**。
   清单模式仍然保留（给无人值守任务固定边界用），`--authorize` 会自动切回去。

   换掉它的理由：那份清单把"授权"这个动作固化成了**配置** —— 每加一个自家域名就要
   改 .env、重启、再祈祷后缀没写错。真实结局是所有人最后都写成 `any`，
   而一份没人维护的清单比没有清单更危险，因为它让人以为自己有控制。

   安全边界没有因此变薄：`ADAPTER_ACTIVE_ENABLED=false` 仍然凌驾于一切之上；
   第二层闸（适配器基类的 `_gate_reason`）照旧生效 —— 绕过扫描管线直接调
   `adapter.run()` 依然被拒，因为"本次已确认"是 contextvar 标记，不是一句 `return True`。

### Added

- WebUI：点"开始扫描"弹出探测方式选择（两个勾选框，记忆上次选择）；取消 = 什么都不
  发生；两个都不勾时确认按钮禁用；勾了主动而计划是 Basic 时，弹窗内当场提示
  "将按 Pro 执行"。
- CLI/API：`--mode plan|passive|active|both`（`scan` 与 `diff`，默认 `plan` = 跟随计划）、
  `POST /scan` 与 `/scan/batch` 的 `modes` 字段、`/debug/scan?mode=`。
- 结果自述：落盘 JSON 与 API 响应里新增 `modes`、`plan_key`、`plan_requested`；
  `ProScanData.email_audit` / `UltraScanData.takeover` 允许为 `null`——
  **null = 这一轮没查，不是"查了没事"**。
- `/api/meta` 每个计划带 `has_active`；`limits.active_scope_mode` 暴露当前授权策略。
- `tests/test_scan_modes.py`（43 条）+ `test_adapter_scope.py::TestConsentMode`。

### Changed

- 缓存键 / 历史快照 / 任务去重 / 落盘文件名改为按 `(计划, 探测方式)` 分线：
  `pro` ↔ `pro-passive` ↔ `pro-active`。否则拿"只被动"和"两个都跑"互相比，
  每次巡检都会报出几百个"消失的存活主机"——一个纯粹由自己的操作方式造成的假警报。
- 不传 `modes` 时行为与 1.1.6 **完全一致**（Basic 只被动、Pro/Ultra 两个都跑）：
  一个升级包不该悄悄改变默认出网行为。
- 只选主动时 `sources` 里会多一条 `passive-discovery, skipped=true`，说明被动层被跳过、
  目标退化成单个域名（否则"共 1 个主机"会被读成"这个域名只有一个子域"）。
- `--authorize` 现在会顺带把策略切到 `allowlist`，否则在 consent 默认下它等于没作用。

## [1.1.6] - 2026-11-29

**修 1.1.5 的两个反馈：启动有点慢；SpiderFoot 接不上。**

1. **启动慢**：1.1.5 的预检每次都要真的执行 17 个工具，其中 SpiderFoot 光 `import`
   就要 2.7 秒，整段约 3 秒 —— 每次双击都付这个钱。改成磁盘缓存后：

   | | 1.1.5 | 1.1.6 |
   |---|---|---|
   | 预检本身 | 1.9 s | ~0.05 s |
   | 整个进程 | 2.4 s | 0.48 s |

   缓存只在"二进制没变过"时生效（比 路径 + 大小 + 修改时间），升级工具后那一行立刻
   重测；`preflight --refresh` 强制全部重测。**只缓存"已就绪"的行** —— "没装"的探测
   本来就便宜，也就不会出现"刚装好还要等 6 小时"。

2. **SpiderFoot 接不上**：它在预检里显示就绪（`sf.py -h` 能跑），但真实调用每次都撞
   180 秒超时、零产出。三层原因，每层都不报错：

   - **`-u passive` 不表示被动**。实测启用 **172 个模块**，含 `sfp_spider`（爬站）、
     `sfp_portscan_tcp`、`sfp_tool_nmap`（真跑 nmap）、`sfp_dnsbrute`。后果有两个：
     跑不完，以及**一个对外声明 passive 的适配器在主动扫目标** —— 它因此绕过了
     整道授权闸。改成显式 `-m` 模块清单。
   - **`sfp_crt` 慢到毁掉整次调用**。它给 crt.sh 上每张证书单独抓详情，实测单张
     15 秒；证书多一点的域名就是几分钟，最后超时、零产出。默认集里去掉它。
   - **`-q` 把错误一起藏掉**（官方说明：`This will also hide errors!`）。实测日志走
     stderr、JSON 走 stdout，所以不再传 `-q`：解析不受影响，失败原因留在 `stderr_tail`。

### Added

- `SPIDERFOOT_MODULES`（默认 `sfp_dnsresolve,sfp_certspotter`，实测 16 秒）。
- `PREFLIGHT_CACHE_TTL_SECONDS`（默认 6 小时，0 = 不缓存）。
- `reconifyx preflight --refresh`：忽略缓存强制重测（替掉 1.1.5 的 `--cached`，
  语义反转成"默认就用缓存"）。
- 预检的 `spiderfoot` 行会点名三件事：模块列表为空、配了会主动接触目标的模块、
  配了已知慢模块（附"同时调大超时"的提示）。

### Changed

- SpiderFoot 超时 180 s → 60 s。默认集只要 16 秒；以前的 180 秒只是把"失败"推迟
  三分钟。要 `sfp_crt` 的话请同时调大 `ADAPTER_TIMEOUT_SECONDS`。
- 配了 `PASSIVE_MODULES` 之外的模块时，SpiderFoot 的 `route` **自动变成主动**
  （与 naabu 的 `-passive` 同一模式），从而走 §18 的授权闸。曝光面必须如实声明。

### 未做

- 没给 `sfp_crt` 加"只取前 N 张证书"的上限 —— 那是 SpiderFoot 模块内部行为，改它
  等于 fork 上游。默认不放它、并在预检里说明，比偷偷改别人模块诚实。

## [1.1.5] - 2026-11-29

**先把工具装上，再让程序自己说清楚装上了没有**。1.1.0 起适配层就写着"19 个工具"，但
在交付机上 `reconifyx tools` 一直显示 **0/17 就绪** —— 没人装过它们。这一版把 17 个
工具装进 `D:\Rx`，并把"到底能不能用"变成每次启动都会出现在你眼前的一段话。

顺手挖出三个"装了也永远不工作"的缺陷，共同点还是**失败不出声**：

1. **SpiderFoot 在打包版里从来没有跑起来过**。它的入口是 `sf.py`，适配器用
   `sys.executable` 去执行 —— 源码运行时那正好是 python，一切正常；打包成单文件
   exe 之后它是 **ReconifyX.exe 自己**，于是命令行变成
   `ReconifyX.exe sf.py -s ...`，exe 立刻退出，适配器只看到"没有输出"。本地测试
   全过、交付版里这个工具一次都没成功过。现在按 `PYTHON_BIN` → 便携包 venv →
   非打包时的解释器 的顺序解析，并在没有解释器时明确跳过而不是空跑。
2. **`subjack` 没有版本旗标**（`-version` 被 Go 的 flag 包直接拒绝，`-h` 的 usage
   里也没有版本号）。要求"必须抠出版本号"会让一个装好的 subjack 永远显示缺失，
   而原因写作 "could not read a version from it" —— 用户会以为装的不是它。
3. **`.bat` 转发壳的回显行会被当成版本号**。`cmd` 执行 `.bat` 时把自己的命令行连同
   **当前目录**一起回显，于是目录名 `ReconifyX-V2-1.0.0` 里的 `1.0.0` 成了
   wafw00f / whatweb / theHarvester 的"版本"。方向才要命：**壳自己失败时，回显行里
   的数字仍然能让一个跑不起来的工具显示"就绪"**。

### Added

- **启动预检**（`app/services/adapters/preflight.py`）：双击 exe、`reconifyx serve`、
  `reconifyx preflight` 都会先打印一张 17 行的表 —— 每个工具的就绪状态、版本、本次
  探测耗时、以及缺的那个该跑什么命令。**缺工具不挡启动**（内置数据源不依赖它们），
  要挡的人用 `reconifyx preflight --strict`（缺一个就退出码 1）。
- **零配置工具目录**：`ADAPTER_BIN_DIR` 留空时自动使用 `<exe 目录>\tools\bin`，并额外
  识别 `<exe 目录>\tools\<工具名>\` 这种"整个目录一起用"的布局（nmap 的数据文件、
  SpiderFoot 的 `sf.py`、WhatWeb 的 ruby 脚本）。整个目录拷到别的机器上照样能用。
- **深度检查**：能执行 ≠ 能干活。nuclei 的模板库为空（或不存在）时会被单独指出来 ——
  它带着 `-tags takeover` 和"禁用自动更新"运行，模板库空时**不报错、返回 0 条**，
  报告里看起来就是"没有发现接管风险"。nmap 只拷了 exe 没拷
  `nmap-services` / `nmap-service-probes` 时同样点名（`-sV` 会静默失效）。
- **`GET /api/preflight`**：同一份结论的 JSON 形式。
- `PREFLIGHT_ENABLED` / `PREFLIGHT_PROBE_TIMEOUT_SECONDS` / `PYTHON_BIN` 三个配置项。

### Changed

- **"预热"是真的预热**：预检本身要执行每个工具一次，Go 工具的进程启动、Python 入口的
  `.pyc` 编译都发生在这里，而不是发生在你真正在等的那次扫描里。报告会带上每个工具的
  耗时（实测 spiderfoot 首次 2.7s，其余多在 100~500ms）。
- `runner.python_ok()` 与 `spiderfoot` 适配器改用同一套解释器解析；打包模式下不再
  可能返回 exe 自己。
- 17 这个数字不写死：注册表 19 个减去 `gowitness`（要另外下 Chrome）与 `sn1per`
  （仅 Linux + root），以后新增适配器会自动进入清单。

### Fixed

- `locate.resolve` 增加 `timeout` 参数（预检用配置里的超时，其余路径仍用 10 秒）。
- 版本提取前先剥掉 `cmd` 回显行（`locate._strip_shell_echo`），并配了回归测试：
  一个"目录名里带版本号"的路径不能再影响任何工具的版本判定。

### 未做

- **不自动安装、不自动修复**。缺工具就报缺，附一条能直接照做的命令。自动下载
  pentest 二进制是一件需要人点头的事。
- **不把工具路径写进 `.env`**。写绝对路径的部署一挪目录就坏，而症状是"工具明明在
  旁边，程序说没装"。约定优于配置，只有装在别处时才用覆盖项。

## [1.1.4] - 2026-11-29

**把"看起来在工作"和"真的在工作"分开**。这一版没有新功能，是对四条链路做了一次
系统性审计后的修补：配置、监控闭环、授权开关、适配层。共同点是**失败时不报错** ——
不崩、不卡、不抛异常，只是安静地给出错误结论。对一台要交给计划任务长期跑的安全
工具来说，这一类比崩溃危险得多，因为没有人会去看一个退出码为 0 的进程。

最要紧的六条：

1. **降级跑被当成基线**：一次上游全挂的扫描把空清单写成快照，下一次健康扫描拿它
   当基线，于是"什么都没变"的一天被报出"新增 12 个子域"，`--fail-on-new` 返回 **3**。
   项目自己的规则是"不完整的数据不该用来判断变化"，这条规则对「当前结果」生效了，
   对「基线」没有。
2. **配置写错不会报错**：`PROBE_CONCURRENCY_CAP=0` 让 `asyncio.Semaphore(0)` 永远
   等不到令牌，整次扫描**永久卡在 running**；`PROBE_TIMEOUT_SECONDS=0` 让每个目标
   立刻超时，报告读起来像"这个域没有活的服务器"；`JOB_TTL_SECONDS=0` 让每次轮询都
   404。三者都有"业务正常"的假象。
3. **限流把只读轮询也算成扫描配额**：WebUI 批量模式并发轮询 N 个 job，
   `BATCH_MAX_DOMAINS=20` 就是约 1000 次/分钟，是默认 240/分钟的四倍，于是十几个
   明明在后台跑成功的扫描,表格里显示"失败：rate limit exceeded"。
4. **`--revoke` 撤到空时静默失效**：不写环境变量 → `.env` 里的旧清单原样保留 →
   "我把唯一的目标撤权了"变成"还在打它"，而报告里还写着"在授权范围内"。
5. **超时或 stderr 超限会丢掉已经拿到的结果**：工具往 stderr 打超过 64 KiB（Ruby 告警、
   amass 每个源的报错、whatweb 弃用提示，几十个目标就够）会被自己的 `drain()` 杀掉，
   后半段结果全丢，报告还写着"output exceeded 33554432 bytes"；而工具超时后
   `parsers` 里专门写的截断抢救逻辑成了死代码，一次跑了一半的 nmap/whatweb 报告 0 个资产。
6. **`ADAPTER_DNS_TOOLS` 没有任何代码读取**：文档给出的"零 DNS 静默"配方
   （`ADAPTER_ROUTE=passive` + `ADAPTER_DNS_TOOLS=` 空）照做之后 `dnsx` 照跑，
   一个要求"不留任何触碰"的评估会静默不成立。

### Added

- **配置启动自检**（`config._check_settings`）：并发数 / 超时 / 上限 / `PORT` / `JOB_TTL`
  都有下界；坏值直接拒绝启动并指明是哪一项、该是什么范围，退出码 2。
  静默夹到 1 也不行 —— 那会把一次 5 分钟的扫描变成 8 小时，用户同样不知道为什么。
- **`.env` 拼错键告警**：`extra="ignore"` 会让 `APIKEY=xxx` 这类拼写静默失效。
  安全项尤其危险：运维以为鉴权开着，实际 `API_KEY` 为空。启动时逐条指出"这些键不会生效"。
- **`DiffOutcome`**（`monitor_service.diff_latest` 的返回值）：把"0 条可用 / 1 条可用 /
  跳过 N 条降级"三种状态和"历史库开没开 / 打开成功没"一起交给调用方。
- **`ScanDiff.baseline_skipped_degraded`**：紧邻的上次是降级跑、已被跳过时置位。
  CLI 与 WebUI 都会提示 —— 否则「新增 4」会被理解成"自上一条记录以来新增 4"。
- **`HistoryStore.previous(healthy_only=)` / `snapshots(healthy_only=)`**：选基线时跳过降级快照。
- **`NET.address_family()`**：按系统解析结果选 `AF_INET` / `AF_INET6`。

### Changed

- **限流只管"真会干活"的调用**：`requires_guard`（鉴权）与 `requires_rate_limit`（扣令牌）
  拆成两个判断。只读轮询 / 导出 / 历史列表不再扣令牌，`POST /scan`、`/dns`、`/debug/scan` 照扣。
  鉴权一点没放宽 —— 能读到资产清单和能让你去扫一个域名，是两件不同的坏事。
- **`/metrics` 的 `path` 标签改成路由模板**：原始 URL path 由客户端完全控制，
  随机路径能无限新建时间序列（而 `/metrics` 既不免鉴权也不限流）。另加每指标
  500 条序列的兜底上限。
- **缓存计数改成绝对赋值**：`cache.stats()` 本身就是累计值，用 `inc()` 叠加等于
  每抓一次 `/metrics` 再把历史总量加一遍 —— 计数器变成"抓取次数 × 真实事件数"。
- **后台刷新加最小间隔（120s）**：降级快照以 `fresh_ttl=0` 存、永远判 STALE，
  只有并发去重时**每一次**读请求都会再拉起一次全量刷新 —— 轮询一个降级域名等于不停重扫上游。
- **Basic 与 Pro 合流到同一个 single-flight**：Basic 走 `_pipeline_sf["basic"]`、
  Pro 走 `_discovery_sf`，同时来一个 Basic 和一个 Pro 会让发现层跑两遍
  （crt.sh + CertSpotter + 15 个源全部翻倍，其中几个有每日配额）。
- **降级结果不再覆盖"略旧但完整"的 STALE 快照**：12 小时~7 天窗口里的旧快照仍然是完整的，
  "优先返回旧的完整数据"正是 stale 机制存在的理由。
- **`previous(healthy_only=True)` 也用在 `/scan/{id}/diff`**：WebUI 与 CLI 语义一致。
- **桌面模式（双击 exe）遵守 `.env` 的 `PORT` 与 `HOST`**：以前写死 `8000-8003` + `127.0.0.1`，
  而 `reconifyx serve` 子命令认配置 —— 同一个程序两条启动路径给出两个不同的地址。
- **报告（markdown）补上"主动扫描授权"与"主动探活"两行**：JSON 里有、CLI 打印了、
  WebUI 显示了，导出的报告漏了。一份"授权闸拦掉了探活"的报告，"存活主机 0" 会被读成
  "这个域没有活的服务器"。
- **WebUI 轮询上限 18 分钟 → 30 分钟**，超时提示改为交出 job_id：Ultra + 外部工具
  跑半小时是正常的，以前一场没结束的正常扫描会被判成"超时"，用户除了重扫别无办法。

### Fixed

- **`--revoke` 撤到空**：显式写 `none`（与 `ADAPTER_PASSIVE_TOOLS` 同一套约定）。
  写空串不行 —— 空值会被 `env_ignore_empty` 当成"没填"，退回出厂测试靶清单。
- **`--no-adapters` 不再吞掉 `--no-sources`**：后者管的是 12 个被动冗余源，
  与适配层无关，被写在 `else` 分支里导致一起给时静默失效。
- **`--no-adapters` 也不再吞掉 `--scope` / `--authorize` / `--revoke`**：这三个管的是
  "允不允许向目标发主动包"，而 1.1.3 起这道闸覆盖**全部**出网通道（外部工具 + 自研探活
  + TLS + 接管正文抓取）。旧行为下 `scan corp.com --no-adapters --scope off` 会把
  `--scope off` 静默丢掉：外部工具不跑了，自研探活照样打目标，报告还写着"允许主动扫描"。
- **授权结论挂到扫描结果上（`ProScanData.active_scope`）**：以前只在适配层账本
  （`EnrichmentReport.active_scope`）里，而适配层关闭时它是 `None` —— 于是
  `--no-adapters` 跑出来的报告**一条授权记录都没有**，而"存活主机 0"既可以读成
  "没有活主机"，也可以读成"本来就不许探"。报告里同时补上"未授权原因"。
- **`--json -` 旁边再导文件时 stdout 保持纯净**："已写出 + 路径"改走 stderr，
  否则 `scan x --json - --md r.md | jq .` 会因尾部多了几行而失败。
- **默认落盘失败 = 失败**：以前只 warn 再退出 0，计划任务拿到"报告写好了、没有变化"，
  而磁盘上什么都没有（`-o` 指向已有文件 / `NUL` / exe 放在只读目录都会触发）。
- **同一秒完成的两次扫描不再互相覆盖**：文件名时间戳只精确到秒，后一次会静默覆盖
  前一次的报告且两次都退出 0。现在冲突时插入 8 位十六进制后缀（仍符合保留期正则）。
- **`--fail-on-new` 在历史库不可用时返回使用错误（2）**：没有基线时这个判断永远不可能发生，
  而退出码是 0 —— 调度器视角"判不了"和"没有变化"完全同码。
- **`diff --fail-on-new` 无基线时返回 1**：不再把"判不了"当成"没有变化"。
- **`diff_latest()` 的默认 plan 归一化成小写**：写库存 `basic`、默认参数是 `Basic`，
  走默认参数调用一条也查不到，`diff` 永远说"还没有扫描记录"。
- **`ADAPTER_DNS_TOOLS` 真正生效**：与另外两个白名单同一语义（未设置 = 不限，`none`/空 = 全禁）。
- **授权清单同名条目按"最晚到期"合并**：`test.corp.com:2026-01-01,test.corp.com` 以前
  判未授权（先到先得），而现场 `--authorize` 是追加到末尾 —— "我明明刚授权了却一个工具都不跑"。
  结果与书写顺序无关，且不会把"过期"变成"永久"（只有真的写了无到期那一条才永久）。
- **删除型 `Set-Cookie` 不再被算成不安全**：每个登出接口都会有 `session=; Max-Age=0`，
  浏览器拿到只会删掉它，Secure/HttpOnly/SameSite 没有意义 —— 纯误报，还会把真正的会话
  cookie 问题埋掉。
- **`*.json.tmp` 纳入保留期清理**：原子写残留（进程在 write 与 rename 之间被杀、
  Windows 上目标被占用）以前既不删也不计数，`res/` 只增不减。
- **`HistoryStore.close()` 与 `record()` 的竞态**：判空在锁外、`_ready` 从不清除，
  关停瞬间完成的那行历史被静默丢掉（`record()` 不抛也不打日志），下一次 `diff` 说"首次记录"。
- **`parse_retry_after` 的时区错误**：naive 的 HTTP-date（RFC 语义是 UTC）被拿去和
  **本地** now 相减，UTC+13 的主机上"未来 3600 秒"算成 0 → 冷却退化成 60 秒；西侧时区会被放大到 6h。
- **内置骨干源（crt.sh / CertSpotter / FOFA）的 429 冷却只写不读**：`_split_cooling` 只过滤
  12 个冗余源，三个内置源永远不在名单里。最容易被匿名限流的三个源，冷却状态机是空转的。
- **冷却读取侧加上限与有限性检查**：写入侧有 `min(..., max_cooldown)`，读取侧没有 ——
  时钟前跳或手改出远期 `until` 会让源被静默跳过数月；`until` 是 `Infinity` 时
  `_human_seconds` 抛 `OverflowError`，**每次 Basic 扫描都直接失败**（而 `state.py` 的契约
  是"状态文件坏了就当没有"）。
- **`discover()` 被取消时泄露冗余源任务**：它们不属于任何 gather，在 `httpx` 客户端
  关闭后继续发请求（`Cannot send a request, as the client has been closed`）。
- **冷却状态读写挪出事件循环**：Windows 上单次 `note_rate_limit` 约 15-25ms，
  6 个源同时 429 会把 loop 阻塞 200ms 以上，期间轮询 / `/metrics` / `/healthz` 全部停摆。
- **`ADAPTER_DNS_TOOLS` / theHarvester 的 IP 证据 / `merge_subdomains` 被调用两次** 见上。
- **适配层 `degraded` 两个方向都判错**：`dnsx` 只回显喂进去的名字却能"抢救"掉冷启动失败
  （一条新证据都没有），而"替换内置源 + 适配器 0 产出"这种真该降级的情况反而不降级。
- **`HEAD` 请求不再返回 405**：`curl -I` 与大量 uptime 监控用 HEAD 探活，
  `/healthz` 返回 405 会让一个健康的进程被判成不可用。
- **`serve --host ::1` 能起来了**：`try_bind` 写死 `AF_INET`，bind IPv6 地址必然失败，
  还被报成"端口已被占用"。
- **`HOST=`（空白）不再绑到 `0.0.0.0`**：`socket.bind(("", port))` 等于 INADDR_ANY，
  一个"清空配置"的动作会把会主动探测别人域名的服务开到整个局域网。
- **`PORT=` / `HISTORY_ENABLED=` 等空值不再让 `--help` 崩掉**：`env_ignore_empty=True`。
- **`API_KEY` 含非 ASCII 时启动即拒绝**：HTTP 头按 latin-1 解码，UTF-8 的中文 key
  客户端与服务端永远对不上；旧代码还会让 `hmac.compare_digest` 抛 TypeError，
  于是**每一个**受保护端点返回 500，而 `/healthz` 正常（服务看着活着但 API 全坏）。

### 升级注意

- `API_KEY` 现在必须是 ASCII。已配了中文 key 的部署会在启动时被拒绝并给出提示
  （这类部署此前本来就无法通过 HTTP 鉴权）。
- `ADAPTER_DNS_TOOLS` 从"装饰性配置"变成真开关。若你在 `.env` 里把它设成空值或 `none`
  而实际依赖 `dnsx` 的结果，请改回不设置。
- 授权清单里同名的多条现在按最晚到期生效：以前"过期条目 + 无到期条目"会判未授权，现在判授权。
- `reconifyx diff --fail-on-new` 在没有基线时返回 1（以前返回 0）。

## [1.1.3] - 2026-11-29

**让"说过的话"变成真的**：这一版没有加新功能，修的是三处"文档说了、行为没做到"的
不一致，外加把"变化监控"这条路补完 —— 1.1.2 之前它只能在一个常驻 WebUI 里走完。

1. **授权闸装错了层**：`base._gate_reason` 只认 `Route.ACTIVE`，而 Pro/Ultra 的
   自研探活（HTTP GET + TLS 握手）根本不走适配器。于是 `ADAPTER_ACTIVE_SCOPE=off`
   只挡住了装了的外部工具，挡不住探活 —— 报告里同时印着 `authorized=false` 和
   "active scanning disabled by policy"，而每个子域都收到了 HTTP 请求。
   README「只打授权域」与 `ADAPTERS.md`「默认配置打不到任何真实业务系统」
   在此之前**都不成立**。
2. **冷却中的源被画成"失败"**：三处渲染（报告 / CLI / WebUI）只读 `ok`，
   于是一个正常的 429 冷却在报告里是"失败"。冷却本来就是为了消除这种假故障。
3. **监控只能靠网页**：`reconifyx scan` 不写历史、没有 `diff` 子命令、退出码恒为 0，
   所以 cron / 任务计划这条最自然的监控路径走不通。

### Added

- **`reconifyx diff <domain>`**：读本地历史库，对比最近两次扫描，**不发起任何网络请求**。
  没有记录 / 只有一次记录 / 有两次记录，三种情况给三种不同的下一步提示。
- **`--fail-on-new`**（`scan` 与 `diff` 都有）：有**新增**资产时退出码 **3**。
  单源证据不算新增（见 1.1.2 的强弱分流）。数据源降级时仍然返回 1 ——
  不完整的数据不该用来判断变化。
- **CLI 扫描自动写历史快照**：`reconifyx scan` 现在会留下基线，job_id 前缀 `cli-`，
  数据库里一眼能看出这条是命令行跑的。此前只有 WebUI 的 job 会写。
- **`RESULT_MAX_FILES`**（默认 200，0 = 不清理）：`res/` 按修改时间保留最近 N 个文件。
  它原先只写不删，而 job 只活 10 分钟 —— 磁盘一直在长，网页上早就打不开了。
  只删严格符合本工具命名规则的文件，`res/` 里用户自己的东西不动。
- **`ScanDiff.weakness_known`**：上次快照是 1.1.2 之前的版本时（没有证据强度），
  明确的"判不了"标记。CLI 与 WebUI 都会提示，不再把一次升级后的首次对比
  显示成资产暴跌。
- **`SourceHealth.skipped` / `cooldown_seconds`**：把"没轮到它"与"它跑了但坏了"
  在数据层分开，供所有渲染点使用。
- **`serve` 启动时打印基准目录 / 配置文件 / 数据目录 / 结果目录**；CLI `diff` 与
  `scan --fail-on-new` 的退出码写进 `--help` 的 epilog。

### Changed

- **授权判定提到阶段入口**：新增 `scope.active_verdict()`，Pro/Ultra 开头判一次，
  不通过就连自研探活一起停（CNAME 扇出与邮件审计是纯 DNS，照旧跑，报告里写明原因）。
  `base._gate_reason` 保留为第二道，防绕过管线直接调 `adapter.run()`。
- **`tlsx` 从 `Route.DNS` 改为 `Route.ACTIVE`**：它获取 SAN 的方式是对 443 做
  **TCP + TLS 握手**，不是 DNS 查询。归到 DNS 档的后果是两道闸全绕过。
  代价：默认 `ADAPTER_ROUTE=passive` 时它不再自动跑；要 TLS SAN 扩张请设
  `ADAPTER_ROUTE=both` 且目标在授权清单内。
- **报告里的 `active_scope` 当场重算**：Pro/Ultra 的 enrichment 是从 Basic 缓存深拷贝的，
  `checked_on` 可能已经是 12 小时前的日期，而清单条目可能在这期间过期。
- **相对路径改为锚定基准目录**：`.env` / `data/` / `res/` 现在挂在
  `app.core.config.base_dir()`（exe 所在目录；源码运行时是仓库根），不再跟随 CWD。
  此前双击、快捷方式、任务计划（CWD=System32）会得到三份不同的配置与历史。
- **`HistoryStore`**：`previous()` 新增 `before` 参数（只取更早的快照 —— 否则对历史里的
  旧任务做对比会拿到"未来"的基线，新增/消失方向整体倒置）；`close()` 现在会拿锁并
  `wal_checkpoint(TRUNCATE)`（WAL 模式下已提交的数据可能还留在 `-wal` 里，直接拷
  `reconifyx.db` 会静默丢历史）；`PRAGMA journal_mode=WAL` 失败不再让整个历史库自我停用。
- **CLI 数据源摘要**：`ok / skip / fail` 三态；`tools` 的「在用 N 个」不再把冷却中的源
  算进去，并单独列出冷却中的源与剩余时间。

### Fixed

- 冷却状态里一条手改坏的 `until` 值会让 `float()` 抛异常 → 整次写入失败 → 被
  `debug` 吞掉 → **冷却对所有源永久失效且零信号**。现在逐条处理，坏一条只丢一条。
- 快照是合法 JSON 但不是对象（`[]`）时，`previous.get(...)` 会让该域的 diff
  持续 500。现在跳过坏行，按"这一轮没有基线"处理。
- `previous()` 的 `ORDER BY finished_at DESC` 在对比旧任务时取到最新一次快照（见上）。

## [1.1.2] - 2026-11-29

**让"变化"重新可信**：1.1.1 把被动源从 3 个扩到 15 个解决漏报，却顺手放大了误报 ——
源侧抖动会被变化对比当成"资产新增/消失"。这一版给每条子域记"有几个源佐证"，
并把差异分流成"有佐证的变化"与"单源证据"。同时补上授权清单的时间维度、网段支持，
以及让日更监控活得过一周的 429 冷却。

设计文档：[`docs/ADAPTERS.md`](docs/ADAPTERS.md) §20（证据强度）/ §21（429 冷却），
[`docs/DESIGN.md`](docs/DESIGN.md) §14。

### Added

- **子域证据强度**：`basic.discover` 保留 `host → 见过它的源数` + `被骨干源见过的集合`
  （以前算完就扔），产出 `ScanData.single_source_subdomains`（= 没有任何骨干源见过、
  且只有一个源见过）。四个刻意的边界：失败/超时的源不算"它没见过"、成功源少于 2 个
  时什么都不标、来源不明（support=0）不判弱、**骨干源（CT）见过的判强** —— 最后一条
  是实测教训：第一版判据在 crt.sh 超时那一轮把 84% 的子域判成弱证据。
- **差异分流**：`ScanDiff` 新增 `weak_new_subdomains` / `weak_removed_subdomains`；
  `new_subdomains` / `removed_subdomains` 现在只装"有骨干源或 ≥2 个源佐证"的变化。
  旧快照没有该字段时一律按"有佐证"处理（升级不该让监控突然变哑）。
- **WebUI**：差异面板新增虚线边框的「单源证据（不计入资产变化）」块；CLI 概览新增
  「其中单源证据 N」。
- **授权清单支持有效期**：`host:YYYY-MM-DD`，到期日当天仍有效。写错日期按**拒绝**处理，
  不会退化成永久有效。`host:8443` 仍按端口处理。
- **授权清单支持网段**：`10.0.0.0/24` / `2001:db8::/32`，用 `ipaddress` 判定，
  主机位归一化；网段永远不会放行域名。
- **CLI `--revoke`**：本次运行内撤销授权（连**带有效期的同一条**一起撤，
  否则会出现"撤销了却还在打"）。与 `--authorize` 操作同一份草稿，互不遮蔽。
- **429 冷却** `app/services/sources/state.py`：读 `Retry-After`（秒数与 HTTP 日期两种格式）；
  额度耗尽但状态码是 200 的源（hackertarget）也能通过 `retry_after` 触发冷却，
  写进 `data/source_state.json`（`PASSIVE_STATE_PATH` 可改）；冷却期内**不再发请求**，
  报告里写清 `skipped: cooling down for 8m`。`tools` 与 `GET /api/adapters` 的每个源
  新增 `cooldown_seconds`。上限默认 6 小时。
- **`requirements.lock`**：33 个包的精确版本（含 PyInstaller 6.22.3），
  与 `requirements.txt`（兼容范围）分工不同。
- **打包冒烟** `scripts/smoke_exe.ps1` + CI job `build-exe-smoke`：真打一次 exe，
  断言版本号、`被动冗余源 4/12 在用`（0 = 模块没进 PYZ）、`--help` 退出码。
  `release.yml` 也改用 lock 并跑冒烟 —— 发布路径与 CI 验过的路径必须是同一条。
- **`scripts/build_exe.ps1`**：按 lock 装依赖 → 打包 → 写 `dist/BUILD-INFO.txt`
  （时间 / VERSION / Python / PyInstaller / lock SHA256 / exe SHA256 与字节数）。
- **`active_scope` 扩展**：新增 `allowlist_detail`（带有效期）、`expired`、`rejected`、
  `networks`、`checked_on` —— 报告要能自证"凭什么放行、放到什么时候"。

### Changed

- 授权清单里写错的条目不再静默丢弃，而是进 `active_scope.rejected` 并在 CLI 告警。
- 12 个源的 429 分支收口到 `base.rate_limited()`；`detail` 在没有 `Retry-After` 时
  保持原文案不变。
- `tests/adapter_helpers.make_settings()` 默认关掉冷却，单元测试不写 `data/`。

### Not done（有意为之）

- **没有做单源结果缓存**。它解决的问题已被 `app/core/cache.py` 的整次扫描级缓存覆盖；
  为这点收益引入"结果陈旧度"对安全工具是负收益。理由写在 ADAPTERS.md §21.4。

### Tests

新增 81 个（总计 743）：证据强度与差异分流 21、限时/网段/被丢弃条目 25、
CLI 授权参数 10、429 与冷却 28。

---

## [1.1.1] - 2026-11-29

**主动扫描默认开启，但只打授权的域；被动源 3 → 15 做冗余**。设计文档见
[`docs/ADAPTERS.md`](docs/ADAPTERS.md) §18 / §19。

### Added

- **授权范围三层闸**：`ADAPTER_ACTIVE_ENABLED`（偏好）/ `ADAPTER_ACTIVE_SCOPE`（策略）/
  `ADAPTER_ACTIVE_ALLOWLIST`（事实）。出厂值只含官方测试靶与 RFC 2606/6761 保留域 ——
  什么都不配时，主动扫描打不到任何一个真实业务系统。判定集中在
  `app/services/adapters/scope.py`。
- **12 个被动冗余源**（`app/services/sources/`，一个源一个文件）：hackertarget、urlscan、
  wayback、rapiddns 出厂启用；otx / shodan / securitytrails / virustotal / chaos /
  binaryedge 需要 key；anubis / threatminer 默认关（实测 403 / 522）。
- **CLI** `--authorize` / `--scope` / `--no-sources`；`tools` 打印授权清单与被动源用量。
- **`enrichment.active_scope`**：报告里记录本次的授权结论与当时生效的清单。
- **`GET /api/adapters`** 增 `active_scope` 与 `passive_sources`。

### Changed

- `ADAPTER_ROUTE` 默认 `passive` → `both`；`ADAPTER_ACTIVE_ENABLED` 默认 `false` → `true`
  （两者合起来仍受授权范围约束）。
- 未授权是 `skipped`，**不是** `degraded`：degraded 必须继续只表示"骨干 CT 全挂"。

### Fixed

- **PyInstaller 打包后 12 个源全部丢失**：`pkgutil.iter_modules` 在冻结的 PYZ 里扫不到
  模块名，源码运行正常、exe 里显示"被动冗余源 0/0 在用"，而当时 662 条测试全绿。
  改成显式 import，并用 `test_every_source_file_is_imported` 守住。
- **urlscan 查询语义**：裸 `domain:` 是模糊匹配（100 条里只有 9 条在目标域上），
  改成 `page.domain:` 后 100/100 命中。
- 单源超时必须小于整组预算（urlscan 原 2×12s > 20s 预算，永远先被切断）。

---

## [1.1.0] - 2026-11-29

**外部工具适配层**：在 Basic / Pro / Ultra 管线外面加一层"翻译官"，把 19 个成熟开源
ASM 工具的产出翻译成 ReconifyX 已有的 schema。评分逻辑与管线编排**一行未改**。

设计文档：[`docs/ADAPTERS.md`](docs/ADAPTERS.md)。装好没有：`reconifyx tools`。

### Added

- **适配层内核** `app/services/adapters/`
  - `base.py`：`AdapterResult` / `AdapterObservation` / `Capability` / `Route` /
    `BaseAdapter`（模板方法，`run()` 永不抛异常）
  - `runner.py`：子进程执行器 —— 整体超时（默认 120s）、**边读边计数**的输出上限
    （默认 32 MiB，超了立即 kill）、进程树回收（POSIX 进程组 / Windows `taskkill /T`）、
    环境变量白名单（外部工具拿不到本进程的无关密钥，但 API key 会显式注入）
  - `locate.py`：工具定位 + **版本指纹**。专治同名冲突：`PATH` 上的 `httpx` 很可能是
    Python 的 httpx 包，会被识别并明确告知"同名但是别的程序"
  - `registry.py`：能力矩阵、优先级、白名单/黑名单、按路线与计划选择
  - `merge.py`：观测 → schema 的合并与限量（归属校验、FQDN 语法、层级去噪、
    版本号折叠 `WordPress` + `WordPress 6.4.2` → 后者）
  - `dns_memory.py`：被动 DNS 记忆（本地 SQLite，零网络）
- **19 个工具适配器**：subfinder、amass、assetfinder、findomain、gau、theHarvester、
  SpiderFoot、dnsx、tlsx、httpx、naabu、nmap、whatweb、wafw00f、katana、gowitness、
  nuclei（**仅** takeover 模板）、subjack、Sn1per。每一条都可以独立开关。
- **schema 增量**（纯加法，旧客户端忽略即可）：`ScanData.enrichment`
  （`EnrichmentReport`：每个工具的健康状态 + 新增子域/IP/URL/邮箱/指纹计数 +
  DNS 记忆增量）、`LiveAsset.tech`（技术指纹）。
- **CLI**：`reconifyx tools [--json] [--refresh]`；`scan` 新增
  `--active` / `--route` / `--tools` / `--no-adapters` / `--no-memory`。
- **HTTP**：`GET /api/adapters` —— 能力矩阵 + 实际可用性 + 一句可直接照做的安装提示。
- **WebUI**：新增「外部工具」面板（三种状态分色：ok / 未参与 / 降级）与扫描卡片上的
  就绪进度条；存活资产表新增「技术栈」列。
- **离线联调工具链** `scripts/fake_tools.py`：一条命令装出 18 个"假工具"，在无外网、
  无任何真实二进制的机器上跑完整条真实管线（真的起子进程、真的读 stdout）。
- **测试**：216 个新测试（总计 500 个）。每个适配器一份固定 fixture，唯一注入点是
  `runner.execute`，不访问外网、不要求任何外部二进制已安装。

### Changed

- `basic.discover()` 新增可选参数 `skip_backbone_sources`（默认 `False`，行为与 1.0 一致）。
  仅在"用户显式要求替换 + 适配器**确认就绪**"时传 `True`，跳过 crt.sh / CertSpotter / FOFA。
- `AppSettings` 新增 40+ 个 `ADAPTER_*` 开关，每一个都在 `app/core/config.py` 里带中文注释
  解释"为什么存在"。

### Design decisions worth calling out

- **"没装工具"不算 degraded。** 三态（正常 / 降级 / 未参与）分开记录。否则默认环境下
  每次 Basic 扫描都会 `degraded=true`，而这个信号本来是"骨干数据源全挂、结果可能严重缺失"
  的意思 —— 混在一起会让用户开始忽略它。
- **主动扫描默认关闭。** 装完就能用被动路线（零暴露）；端口扫描、爬取、接管探测必须
  `ADAPTER_ACTIVE_ENABLED=true` 显式打开。
- **nmap 固定 `-T2 --version-light`**，nuclei 只允许 `takeover` 标签并 `-ni`（不向第三方
  OOB 服务器登记资产）。目标是把噪声花在最有信息量的地方，而不是"扫得越多越好"。
- **`ADAPTERS_ENABLED=false` 时输出与 1.0 完全一致**（`enrichment=null`）。这条由
  `tests/test_adapter_pipeline.py::TestDisabledIsIdentity` 断言。

## [1.0.0] - 2026-11-22

第一个公开版本。相比内部的 0.1.0 PoC，这是一次完整的重写与加固：
补齐了输入边界、判定逻辑、性能瓶颈与可观测性，并加上命令行、导出、历史对比与打包。

### Added

- **命令行入口** `reconifyx`：`scan` / `dns` / `serve` / `version`，支持
  `--json` / `--csv` / `--md` 导出（`-` 表示 stdout），退化为非零退出码便于 CI 使用。
  `python -m reconifyx` 等价可用，`ReconifyX.exe scan ...` 同样可用。
- **DNS 情报**：主域 `A/AAAA/NS/MX/TXT/CAA/SOA` 与 SPF/DMARC 存在性，独立端点 `GET /dns`。
- **TLS 证书情报**：主体 / 签发者 / 有效期 / 剩余天数 / SAN 数 / 是否通过系统信任库验证 /
  协商的 TLS 版本与套件。验证失败时会再取一次证书原文，因此"过期证书"仍能给出到期时间。
- **安全响应头审计**：HSTS / CSP / X-Content-Type-Options / 点击劫持防护 / Cookie 属性 /
  CORS / 版本号泄露，输出 0-100 分与 A-F 等级。零额外网络成本（复用探活的响应头）。
- **风险总账**：0-100 加权分 + A-F 等级 + Critical/Warning/Info 计数 + 按严重度排序的
  聚合风险项（同 `code` 合并并带 `count`）。
- **扫描历史与差异对比**：SQLite 记录每次扫描的快照，`GET /scan/{id}/diff` 给出新增/消失的
  子域名、新上线/不再存活的 URL、新出现的接管信号、新增 IP。无历史时显式返回
  `baseline=true`，不会把"第一次看到的全部"伪装成新增。
- **导出**：`GET /scan/{id}/export?format=json|csv|md`。CSV 一行一个主机（带 UTF-8 BOM，
  Excel 直接打开不乱码），Markdown 为可直接粘贴进工单/PR 的报告。
- **批量扫描** `POST /scan/batch`，上限 `BATCH_MAX_DOMAINS`。
- **观测**：`/healthz`、`/readyz`、`/metrics`（Prometheus 文本格式，零第三方依赖）。
- **可选鉴权与限流**：`API_KEY`（常量时间比较）+ 每 IP 令牌桶，只作用于会对外发起探测的路径。
- **WebUI 重做**：多标签页、可过滤表格、明暗主题、导出按钮、批量模式、原始 JSON。
  前端拆成 `index.html` + `app.js` + `style.css`，配合严格 CSP。
- **工程配套**：`pyproject.toml`、`ruff.toml`、`Makefile`、`Dockerfile`、`docker-compose.yml`、
  GitHub Actions（lint / 4×2 测试矩阵 / 前端语法 / tag 自动出 exe）、Issue/PR 模板。

### Changed

- Pro / Ultra 复用 Basic 的发现结果（`_ensure_discovery`），先用 Basic 再上 Pro 不会白打一遍上游。
- 降级的残缺快照现在也会入缓存，但以 `fresh_ttl=0` 标记为"永远 STALE"：立刻可返回，
  同时立刻可重试。之前完全不缓存，导致故障期间同一域名的每次请求都要重打上游。
- `/debug/scan` 对未知计划返回 `400`（此前返回 `200` + `unavailable` 载荷，脚本会当成成功）。
- 任务状态改为"先落盘/写历史，最后才置 completed"，避免客户端看到 completed 却读不到 `saved_path`。
- TLS 面板区分"未取到证书（握手超时/连接失败）"与"证书验证失败"：前者不是安全发现，
  不应读起来像一张不合格的证书。

### Fixed

- **SPF 裸 `all` 被判为 Secure**：按 RFC 7208 §5.1，裸 `all` 等价 `+all`（任何 IP 可代发），
  旧实现因正则强制要求限定符而漏报最严重的一类配置。
- **不含 `all` 机制的 SPF 被判为 Secure**：隐式 `?all` 与显式 `?all` 同等无效，现统一按
  Neutral 处理（有强 DMARC 兜底时仍判 Secure）。
- **CNAME 子串匹配导致接管误报**：`evil.s3.amazonaws.com.attacker.net` 曾命中 AWS S3，
  叠加正文 `NoSuchBucket` 后产出"高置信可接管"。现只做后缀/整名/锚定正则匹配。
- **缓存键可被域名污染**：`Basic + domain="pro::example.com"` 与 `Pro + domain="example.com"`
  生成同一个缓存键，两种结构互相覆盖。现由 `normalize_domain` 在入口拦截。
- **路径穿越**：`domain_key` 直接拼进结果文件名，`"..\\..\\pwned"` 可写出到 `res/` 之外。
  现为白名单字符消毒 + 目录包含性校验 + 原子写。
- **探活无界下载**：旧实现把整个响应体收进内存再截断，实测一个 20 MiB 页面会被完整下载
  （86 ms / 20.06 MiB）；改为流式读取后为 9 ms / 0.31 MiB。
- **慢速滴水可占住并发槽**：新增单目标整体墙钟上限 `PROBE_OVERALL_TIMEOUT_SECONDS`。
- **FOFA 噪声过滤误杀合法子域**：`cn.example.com` / `io.example.com` 曾被当作"嵌了别人域名"
  丢弃；现按公共后缀（含 `com.cn` / `co.uk` 这类两标签后缀）判定。
- **SPF DNS 查询数漏计**：`v=spf1 a mx -all` 里的裸 `a` / `mx` 曾不被计数，低估 permerror 风险。
- **容量淘汰会踢掉正在跑的任务**：job 存储按 `created_at` 淘汰最老一条时不看状态，
  导致轮询中的任务突然 404。现只淘汰已终结任务；全部在跑时宁可暂时超限。
- **后台任务可能被 GC**：`asyncio.create_task` 的返回值未被持有，事件循环只持弱引用。
- **启动器端口竞态**：旧的 `connect_ex` 探测 + 让 uvicorn 再 bind 之间存在窗口；
  现改为自己 bind 成功后把 socket 交给 uvicorn。
- **`ScanData` 允许额外字段**：Pro 结果被 Union 误判成 ScanData 时会静默丢字段，现为 `extra="forbid"`。
- **`datetime.utcnow()` / `utcfromtimestamp()` 已废弃**。
- `.env.example` 里的占位 token 会让 CertSpotter 返回 401 并把整次扫描标成降级。
- **中文输出在非 CJK 环境的终端里直接崩溃**：stdout 是管道/文件时 Python 用 locale 编码，
  英文 Windows 上 `reconifyx --help | more` 会抛 `UnicodeEncodeError` 带 traceback 退出。
  现在非终端流强制 UTF-8 + `errors="replace"`（重定向出来的文件也终于是 UTF-8 了），
  并顺手把重定向流的全缓冲改成行缓冲 —— 否则 `serve > log.txt` 里的地址会一直卡在缓冲区。
- **`--json -` / `--csv -` 的输出不是纯文档**：人类可读摘要会一起打到 stdout，管道给 `jq`
  必然解析失败（注释写着"写 stdout 时不打印摘要"，但摘要在判断导出之前就打了）。
  现在只要有一个格式走 stdout，摘要就让路；两个格式同时走 stdout 直接按用法错误拒绝。
- **`httpx` 每条请求刷一行 INFO**：一次 Ultra 扫描能有上千行 `HTTP Request: GET ...`，
  淹没 CLI 的 stderr 与服务端日志。现默认压到 WARNING，`LOG_LEVEL=debug` 时再放开。
- **RFC 7505 的 null MX 被渲染成裸 `0`**：`MX 0 .` 的 exchange 是根域 `.`，被 `rstrip(".")`
  吃成空串后只剩一个 `0`，看着像"没有 MX 记录"，语义正好相反。现保留 `0 .` 并新增
  `dns.null_mx` 字段，CLI 与 WebUI 都会明确标注"该域声明不接收邮件"。
- **"可伪造邮件域"漏掉主域**：只统计 `spoofable_subdomains`，于是 `badssl.com` 这类
  "主域可伪造、子域干净"的目标显示 0，与同一份数据里的 `primary.is_spoofable=true` 自相矛盾。
- **401 没有 `WWW-Authenticate`**：RFC 7235 要求 401 告知认证方案，现返回
  `ApiKey realm="reconifyx", header="X-API-Key"`。
- **CLI `serve` 仍是 check-then-bind**：桌面模式早已改成"先 bind 再交给 uvicorn"，
  命令行这条路却还是让 uvicorn 自己 bind，且默认端口被占时直接退出。现两条路共用
  `app/core/net.py`：`--port` 显式给出时撞车就明确报错，未给出时依次退让到空闲端口。
- **浅色主题里原生控件还是深色**：缺 `color-scheme`，于是浅色背景下出现深色滚动条和
  "看着像已勾选"的深色复选框。现明暗主题各自声明 `color-scheme`。

### Security

- 域名输入白名单校验（也覆盖同步调试端点）。
- 结果落盘的文件名消毒 + 目录包含性校验 + 原子写。
- 可选 API Key（`hmac.compare_digest`）与每 IP 限流。
- 全站安全响应头 + 严格 CSP；前端不使用 `innerHTML`。
- 默认只监听回环地址。

## [0.1.0] - 内部 PoC

Basic / Pro / Ultra 三条管线的初版：证书透明度发现、FOFA 增强、HTTP 探活、SPF/DMARC 审计、
子域名接管检测、stale-while-revalidate 缓存、异步 job 轮询。未公开。
