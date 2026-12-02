"""whatweb 适配器 —— 主动技术指纹（Ruby，1800+ 插件）。

和 httpx 的 `-td` 有什么区别，为什么要两个
----------------------------------------
httpx 的指纹来自 wappalyzer 规则库：看 header / cookie / DOM 特征，速度快、覆盖
主流框架。whatweb 的插件是**逐个探测**的：它会主动请求 `/wp-login.php`、
`/readme.html`、`/CHANGELOG.md` 这类"版本泄露点"，能拿到 **具体版本号**。

    httpx:     WordPress
    whatweb:   WordPress[6.4.2], PHP[8.1.27], Apache[2.4.57]

版本号的价值是决定性的：`WordPress` 只能告诉你"去查一下"，`WordPress 6.4.2`
直接对应到已知 CVE 列表。ASM 报告里这两句话的价值差一个数量级。

代价：它比 httpx 重得多（每个目标多次请求），所以：
  - 只在 Ultra 里跑；
  - 目标数受 `WHATWEB_MAX_TARGETS`（默认 50）限制 —— 这是本层最贵的适配器；
  - `--max-threads 10`、超时收紧。

坑
--
1. **JSON 只在文件里**（`--log-json=FILE`），stdout 仍是人读单行摘要。
2. **JSON 文件是"先写 `[`、逐条追加、退出时才写 `]`"。** 进程被超时杀掉 → 文件是
   没有结尾的数组 → 严格 `json.loads` 全盘失败。`parsers._loads_tolerant_array`
   会从尾部向前找最后一个完整对象再补 `]`，把已拿到的几十条救回来。
3. **默认多线程时文件写入是带缓冲的**，读的时候可能还没有内容。加上
   `--output-sync` 强制同步刷新。
4. `plugins` 是"对象套对象"：`{"WordPress": {"version": ["6.4"], "certainty": 80}}`。
   `certainty` 等于 100 时会被省略（不是 0）。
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

#: 结果里"不是技术指纹"的键：whatweb 会把 HTTP 状态、IP、国家也塞进 plugins
_NON_TECH = {
    "ip",
    "country",
    "httpserver",
    "title",
    "html5",
    "script",
    "x-powered-by",
    "redirectlocation",
    "httpstatus",
}


@register
class WhatwebAdapter(BaseAdapter):
    name = "whatweb"
    capability = Capability.TECH
    route = Route.ACTIVE
    binary = "whatweb"
    priority = 80
    plans = ("ultra",)
    version_argvs = (("--version",), ("-h",))
    install_hint = (
        "install: https://github.com/urbanadventurer/WhatWeb (Ruby) "
        "or `apt install whatweb` / `gem install whatweb`"
    )
    #: 每目标要发十几个探测请求，给足时间但别无限。
    #: 1.1.8 实测:2 个目标 41 秒(约 20 秒/个)。240 秒的超时配上 50 个目标上限
    #: 意味着"最坏情况 4 分钟",而它只是个技术指纹补充 —— 所以超时收到 90,
    #: 目标上限同时收到 12(见 WHATWEB_MAX_TARGETS)。
    timeout = 90.0

    def _build_argv(self, target, options: AdapterOptions, binary: str, workdir: str):
        cap = int(getattr(self._settings, "WHATWEB_MAX_TARGETS", 50) or 50)
        targets = options.seed_targets()[: max(1, cap)]
        list_path = parsers.write_lines(f"{workdir}/targets.txt", targets)
        log_path = os.path.join(workdir, "whatweb.json")
        self._log_path = log_path
        return [
            binary,
            "-i",
            list_path,
            f"--log-json={log_path}",
            "--output-sync",        # 强制刷新，否则超时的时候文件是空的
            "--colour=never",
            "-q",                   # 压掉 stdout 的人读摘要
            "--max-threads",
            "10",
            "--open-timeout",
            "10",
            "--read-timeout",
            "15",
        ]

    def _collect_output(self, stdout: str, workdir: str) -> str:
        path = getattr(self, "_log_path", "") or os.path.join(workdir, "whatweb.json")
        if os.path.isfile(path):
            return parsers.read_file_capped(path)
        found = parsers.find_output_file(workdir, (".json",))
        return parsers.read_file_capped(found) if found else stdout

    def _parse(self, output, target, options: AdapterOptions):
        out: list[AdapterObservation] = []
        for entry in parsers.iter_json_objects(output):
            url = str(entry.get("target") or "")
            host = parsers.clean_host(url)
            if not host:
                continue
            plugins = entry.get("plugins") if isinstance(entry.get("plugins"), dict) else {}

            products: list[str] = []
            for name in sorted(plugins.keys()):
                lowered = str(name).lower()
                if lowered in _NON_TECH:
                    continue
                info = plugins.get(name)
                version = ""
                if isinstance(info, dict):
                    versions = parsers.to_str_list(info.get("version"))
                    if versions:
                        version = versions[0]
                products.append(f"{name} {version}".strip() if version else str(name))

            detail = {"discovered_by": "whatweb"}
            for key in ("HTTPServer", "RedirectLocation", "Title"):
                info = plugins.get(key)
                if isinstance(info, dict):
                    strings = parsers.to_str_list(info.get("string"))
                    if strings:
                        detail[key.lower()] = strings[0][:160]

            out.append(
                AdapterObservation(
                    host=host,
                    kind="endpoint",
                    products=products[:24],
                    urls=[url] if url else [],
                    status_code=parsers.to_int(entry.get("http_status")),
                    title=detail.get("title"),
                    server=detail.get("httpserver"),
                    detail=detail,
                )
            )
        return out
