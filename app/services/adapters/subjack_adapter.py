"""subjack 适配器 —— 第二个接管检测来源（Go，haccer/subjack）。

为什么 Ultra 要跑三个接管检测器
-------------------------------
自研 `takeover_service`：CNAME × 正文指纹双信号，严控误报，但指纹表是手写的。
nuclei：~100 个模板，覆盖新。
subjack：**指纹库编译进二进制**（`//go:embed fingerprints.json`），覆盖另一个集合。

三者的命中会交叉。我们的策略（见 DESIGN.md §6）不变：
    **只有自研判 High 才进 `takeover.vulnerable_count`。**
subjack / nuclei 的命中进 `enrichment`，作为人工复核的第二、第三意见 ——
它们是"值得看一眼"，不是"确认可接管"。

坑
--
1. **JSON 只有文件名以 `.json` 结尾时才输出**（`-o out.json`）。`-o out.txt` 就是
   纯文本。所以路径里的后缀不能省。
2. **每次发现都"读全文件 → 改 → 写回"**（O(n²)，0600 权限）。几千个子域会很慢，
   被杀时可能留下半截文件 → 靠 `iter_json_objects` 的容错解析兜底。
3. stdout 上的 `[service] host` **无条件带 ANSI 颜色** → 必须 strip。
4. 指纹文件不需要准备（编译进二进制）。老版本有 `-c` 参数，新版本没有。
5. `-ar`（ARIN 反查）需要 root（ICMP），`-srv` 每条域名会多发 ~28 次 DNS 查询 ——
   两个都不开。
"""

import os

from app.services.adapters import parsers
from app.services.adapters.base import (
    AdapterObservation,
    AdapterOptions,
    BaseAdapter,
    Capability,
    Route,
)
from app.services.adapters.registry import register


@register
class SubjackAdapter(BaseAdapter):
    name = "subjack"
    capability = Capability.TAKEOVER
    route = Route.ACTIVE
    binary = "subjack"
    priority = 75
    #: 单次调用上限(1.1.8)。实测 0.2 秒。
    timeout = 40.0
    plans = ("ultra",)
    #: subjack 没有任何版本旗标:`-version` 会被 Go 的 flag 包直接拒绝
    #: (`flag provided but not defined: -version`),`-h` 打出来的 usage 里也
    #: 不含版本号。要求"必须抠出版本号"会把一个装好的 subjack 永远判成不可用,
    #: 而原因写作 "could not read a version from it" —— 用户会以为装的不是它。
    #: 所以只校验二进制存在(和 assetfinder 同一处理)。
    requires_version = False
    version_argvs = ()
    install_hint = "install: go install github.com/haccer/subjack@latest"

    def _build_argv(self, target, options: AdapterOptions, binary: str, workdir: str):
        cap = int(getattr(self._settings, "ULTRA_MAX_TAKEOVER_TARGETS", 1000) or 1000)
        targets = options.seed_targets()[: max(1, cap)]
        # subjack 的 `-w` 是"域名清单文件"（不是字典），正好喂子域名列表
        list_path = parsers.write_lines(f"{workdir}/targets.txt", targets)
        out_path = os.path.join(workdir, "subjack.json")   # ← .json 后缀触发 JSON 模式
        self._out_path = out_path
        return [
            binary,
            "-w",
            list_path,
            "-o",
            out_path,
            "-ssl",             # 同时尝试 https
            "-a",               # 每个 URL 都请求（官方推荐，提准确率）
            "-t",
            "10",
            "-timeout",
            "10",
        ]

    def _collect_output(self, stdout: str, workdir: str) -> str:
        path = getattr(self, "_out_path", "") or os.path.join(workdir, "subjack.json")
        if os.path.isfile(path):
            content = parsers.read_file_capped(path)
            if content.strip():
                return content
        # 文件空/不存在时退回 stdout（那里有人读格式，至少能用来诊断）
        return parsers.strip_ansi(stdout or "")

    def _parse(self, output, target, options: AdapterOptions):
        out: list[AdapterObservation] = []
        seen: set[str] = set()
        for record in parsers.iter_json_objects(parsers.strip_ansi(output)):
            host = parsers.clean_host(record.get("subdomain") or record.get("host"))
            if not host or host in seen:
                continue
            seen.add(host)
            vulnerable = bool(record.get("vulnerable"))
            service = str(record.get("service") or "").strip()
            nonexist = str(record.get("nonexist_domain") or "").strip()
            detail = {
                "takeover_source": "subjack",
                "takeover_vulnerable": vulnerable,
            }
            if service:
                detail["takeover_service"] = service[:120]
            if nonexist:
                detail["takeover_nonexist_domain"] = nonexist[:120]
            out.append(AdapterObservation(host=host, kind="subdomain", detail=detail))
        return out
