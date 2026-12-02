"""wafw00f 适配器 —— WAF 识别。一个"识别"动作，但对 ASM 决定很大。

为什么"目标前面有没有 WAF"是资产情报
-----------------------------------
1. **扫描策略**：有 Cloudflare / Akamai 在前面的资产，端口扫描和爬取基本没有意义
   （看到的是厂商的节点），却会 100% 触发告警。先把它们标出来，能省掉一大半无效噪声。
2. **真实的防御缺口**：主站有 WAF、`staging.` 没有 —— 这是 ASM 报告里最典型、
   最好用的一条发现，而它只能靠"逐个主机判断 WAF"得到。
3. **绕过线索**：识别出具体厂商（Imperva / F5 / 长亭）才有针对性加固的讨论基础。

坑
--
1. **它是"故意吵"的**：对每个目标先发一次正常请求，再发若干次**带恶意 payload**
   的请求（`?x=<script>`、`/etc/passwd` 之类）来判断 WAF。这是它的工作原理，
   不是可关闭的选项。

   所以：只在 Ultra 跑、目标数受 `WAFW00F_MAX_TARGETS`（默认 30）限制、
   并且**永远排在最后**（优先级不影响顺序，由 pipeline 的并发控制兜住）。
2. **严格串行**，一个目标一个目标来，`-T` 默认 7s。30 个目标最坏 210s —— 所以
   进程超时要单独给宽（300s）。
3. JSON 是 `-o FILE -f json` 写出来的**数组**；`-o -` 可以打到 stdout，但我们统一
   走文件，避免和 ANSI 横幅混在一起。
4. 检测不到时会写 `"firewall": "None", "manufacturer": "None"` —— 那不是"没结果"，
   是"明确没有 WAF"。这条信息同样有价值，所以照样收。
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
class Wafw00fAdapter(BaseAdapter):
    name = "wafw00f"
    capability = Capability.WAF
    route = Route.ACTIVE
    binary = "wafw00f"
    priority = 80
    plans = ("ultra",)
    version_argvs = (("--version",), ("-V",), ("-h",))
    install_hint = "install: python3 -m pip install wafw00f"
    #: 串行 + 每目标 7s 超时,给足窗口。1.1.8 从 300 收到 90:实测单目标 1.8 秒,
    #: 300 秒只会在异常目标上变成"卡住三分钟"。
    timeout = 90.0

    def _build_argv(self, target, options: AdapterOptions, binary: str, workdir: str):
        cap = int(getattr(self._settings, "WAFW00F_MAX_TARGETS", 30) or 30)
        targets = options.seed_targets()[: max(1, cap)]
        urls = [t if "://" in t else f"https://{t}" for t in targets]
        list_path = parsers.write_lines(f"{workdir}/targets.txt", urls)
        out_path = os.path.join(workdir, "wafw00f.json")
        self._out_path = out_path
        return [
            binary,
            "-i",
            list_path,
            "-o",
            out_path,
            "-f",
            "json",
            "--no-colors",
            "-T",
            "7",
        ]

    def _collect_output(self, stdout: str, workdir: str) -> str:
        path = getattr(self, "_out_path", "") or os.path.join(workdir, "wafw00f.json")
        if os.path.isfile(path):
            return parsers.read_file_capped(path)
        found = parsers.find_output_file(workdir, (".json",))
        return parsers.read_file_capped(found) if found else stdout

    def _parse(self, output, target, options: AdapterOptions):
        out: list[AdapterObservation] = []
        for record in parsers.iter_json_objects(output):
            url = str(record.get("url") or "")
            host = parsers.clean_host(url)
            if not host:
                continue
            firewall = str(record.get("firewall") or "").strip()
            manufacturer = str(record.get("manufacturer") or "").strip()
            detected = bool(record.get("detected"))
            if not detected or firewall.lower() in ("", "none"):
                # 明确"没有 WAF"也是一条结果：写进 detail 供上层判断，
                # 但不产生 products 指纹（否则 30 个目标全是 "None" 噪音）
                out.append(
                    AdapterObservation(
                        host=host,
                        kind="endpoint",
                        urls=[url] if url else [],
                        detail={"waf": None, "waf_detected": False},
                    )
                )
                continue
            label = firewall
            if manufacturer and manufacturer.lower() not in ("", "none", "unknown"):
                label = f"{firewall} ({manufacturer})"
            out.append(
                AdapterObservation(
                    host=host,
                    kind="endpoint",
                    products=[f"WAF: {label}"],
                    urls=[url] if url else [],
                    detail={
                        "waf": firewall,
                        "waf_manufacturer": manufacturer,
                        "waf_detected": True,
                    },
                )
            )
        return out
