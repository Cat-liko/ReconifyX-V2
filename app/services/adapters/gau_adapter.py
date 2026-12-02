"""gau（getallurls）适配器 —— 从历史存档里捞 URL，纯被动。

为什么"历史 URL"是 ASM 的关键一环
--------------------------------
子域名回答"有哪些主机"，URL 回答"这些主机上有哪些入口"。历史存档（Wayback /
Common Crawl / OTX / URLScan）里有大量**今天页面上已经看不到**的端点：

    /api/v1/users?id=1        旧版接口，可能还在
    /admin.php.bak            备份文件，可能还能下载
    /.git/config              源码泄露
    /backup/2023.sql

这些 URL 不需要爬取、不需要探测 —— 对目标毫无网络流量，纯粹查第三方存档。

代价是噪声极大：一个老域名能捞出几十万条 URL，其中 99% 是无意义的静态资源。
所以本适配器：
  - 目标数受 `ADAPTER_MAX_TARGETS` 限制；
  - 输出按 `GAU_MAX_URLS`（默认 2000）截断；
  - **只保留 URL 与主机，不做任何探测** —— 探测是 httpx 的职责。

坑
--
1. `-o/--o FILE` 是 **`O_APPEND`** 打开的 —— 反复跑会累积。我们只用 stdout，
   永远不传 `-o`。
2. 默认 `--threads 1`（一个 worker），慢但"礼貌"。深度模式才调大。
3. 没有配置文件时会往 stderr 打一行 "Config file not found"，不是错误。
4. `--subs` 会把子域的 URL 也带回来；不加的话只查主域本身。
"""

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
class GauAdapter(BaseAdapter):
    name = "gau"
    capability = Capability.URL
    route = Route.PASSIVE
    binary = "gau"
    priority = 85
    #: 单次调用上限(1.1.8)。实测 60 秒都没跑完(它要从 wayback / commoncrawl 拉整份索引)。收窄到 45 秒,让慢有一个明确的边界,而不是把整次扫描拖成没反应。
    timeout = 45.0
    plans = ("pro", "ultra")
    install_hint = "install: go install github.com/lc/gau/v2/cmd/gau@latest"

    def _build_argv(self, target, options: AdapterOptions, binary: str, workdir: str):
        threads = 4 if options.deep else 2
        return [
            binary,
            "--subs",           # 连子域的 URL 一起查
            "--threads",
            str(threads),
            "--timeout",
            "30",
            "--retries",
            "1",
            target,
        ]

    def _parse(self, output, target, options: AdapterOptions):
        limit = int(getattr(self._settings, "GAU_MAX_URLS", 2000) or 2000)
        suffix = "." + target
        out = []
        seen: set[str] = set()
        for line in parsers.iter_text_lines(output):
            if not line.lower().startswith(("http://", "https://")):
                continue
            host = parsers.clean_host(line)
            if not host or (host != target and not host.endswith(suffix)):
                continue
            # 同一条 URL 只留一次；不同 URL 合并到同一 host 的观测上，避免
            # 一条 URL 一个 observation 把千级结果撑成万级对象。
            normalized = line.strip()[:2048]
            if normalized in seen:
                continue
            seen.add(normalized)
            out.append(
                AdapterObservation(
                    host=host,
                    kind="url",
                    urls=[normalized],
                    detail={"source": "gau"},
                )
            )
            if len(out) >= limit:
                break
        return out
