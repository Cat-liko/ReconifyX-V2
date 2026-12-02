"""gowitness 适配器 —— 截图存证（默认关闭，理由见下）。

它解决什么问题
--------------
"这个子域到底是什么"是 ASM 里最高频的问题。`jenkins.example.com` 可能是真 Jenkins，
也可能是一个 503 的老域名、一个默认页、一个"建设中"的占位。看一行 header 判断不了，
**看一眼截图就判断了**。截图也是唯一能贴进报告、让非技术决策者一眼看懂的证据。

为什么默认关闭（`ADAPTER_SCREENSHOTS_ENABLED=false`）
--------------------------------------------------
1. **它第一次运行会下载一个 Chrome**。gowitness 官方 README：
   "downloads a platform-appropriate binary by default"。也就是说，第一次跑会给
   用户的机器下载几百 MB，而且是**我们主动发起的**。这必须由用户显式同意。
2. 一个 Chrome 实例常驻几百 MB 内存。Ultra 扫描本来就跑着一堆并发，再加无头浏览器
   在低配机器上会直接把系统拖垮。
3. 截图是磁盘大户：一个目标一张 JPEG，几百个目标就是几十 MB。

所以它需要两道闸：`ADAPTER_ACTIVE_ENABLED`（主动路线）+ `ADAPTER_SCREENSHOTS_ENABLED`
（明确同意下载浏览器）。

坑
--
- **默认什么都不写**。必须显式 `--write-jsonl`（默认文件 `gowitness.jsonl`，写在
  **cwd**）或 `--write-db`（默认 `sqlite://gowitness.sqlite3`）。我们只用 jsonl，
  并把 cwd 设为一次性 workdir。
- `--write-jsonl` 是 `O_APPEND` 打开的，反复跑会累积 —— workdir 每次都是新的，
  所以这个问题被隔离掉了。
- `technologies` 是 `[{"value": "..."}]` 数组，不是字符串数组。
- `url` 与 `final_url` 可能不同（JS 跳转），失败也照样产生记录（`failed: true`）。
- `--skip-html` / `--skip-network-logs` 必须加：不加的话每条记录里都塞着整页 HTML
  和全部网络请求，输出能到几百 MB。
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
class GowitnessAdapter(BaseAdapter):
    name = "gowitness"
    capability = Capability.SCREENSHOT
    route = Route.ACTIVE
    binary = "gowitness"
    priority = 80
    plans = ("ultra",)
    install_hint = "install: go install github.com/sensepost/gowitness@latest"
    #: 截图要等浏览器渲染,给得松一点;但 300 秒够把整次 Ultra 拖成"没反应",
    #: 1.1.8 收到 150。
    timeout = 150.0

    def is_available(self, options=None) -> bool:
        # 第二道闸：下载浏览器必须是用户明确同意的
        return bool(getattr(self._settings, "ADAPTER_SCREENSHOTS_ENABLED", False))

    def _build_argv(self, target, options: AdapterOptions, binary: str, workdir: str):
        cap = int(getattr(self._settings, "GOWITNESS_MAX_TARGETS", 50) or 50)
        targets = options.seed_targets()[: max(1, cap)]
        urls = [t if "://" in t else f"https://{t}" for t in targets]
        list_path = parsers.write_lines(f"{workdir}/targets.txt", urls)
        self._jsonl_path = os.path.join(workdir, "gowitness.jsonl")
        return [
            binary,
            "scan",
            "file",
            "-f",
            list_path,
            "--write-jsonl",
            "--skip-html",              # 不存整页 HTML（几百 MB 级差异）
            "--skip-network-logs",      # 不存网络请求明细
            "--screenshot-path",
            os.path.join(workdir, "shots"),
            "--threads",
            "4",
            "--timeout",
            "20",
            "--no-http",                # 只走 https：少一半请求
        ]

    def _collect_output(self, stdout: str, workdir: str) -> str:
        path = getattr(self, "_jsonl_path", "") or os.path.join(workdir, "gowitness.jsonl")
        if os.path.isfile(path):
            return parsers.read_file_capped(path)
        found = parsers.find_output_file(workdir, (".jsonl",))
        return parsers.read_file_capped(found) if found else stdout

    def _parse(self, output, target, options: AdapterOptions):
        out: list[AdapterObservation] = []
        for record in parsers.iter_json_objects(output):
            url = str(record.get("url") or record.get("final_url") or "")
            host = parsers.clean_host(url)
            if not host:
                continue
            tech = []
            raw_tech = record.get("technologies")
            if isinstance(raw_tech, list):
                for item in raw_tech:
                    if isinstance(item, dict):
                        value = item.get("value")
                        if value:
                            tech.append(str(value))
                    elif item:
                        tech.append(str(item))
            tech = parsers.to_str_list(tech)

            detail = {"discovered_by": "gowitness"}
            if record.get("failed"):
                detail["screenshot_failed"] = str(record.get("failed_reason") or "")[:160]
            if record.get("perception_hash"):
                detail["perception_hash"] = str(record["perception_hash"])[:64]
            if record.get("final_url") and str(record["final_url"]) != url:
                detail["final_url"] = str(record["final_url"])[:300]

            out.append(
                AdapterObservation(
                    host=host,
                    kind="endpoint",
                    products=tech[:16],
                    urls=[url] if url else [],
                    title=(str(record["title"])[:200] if record.get("title") else None),
                    status_code=parsers.to_int(record.get("response_code")),
                    detail=detail,
                )
            )
        return out
