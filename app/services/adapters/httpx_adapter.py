"""httpx 适配器 —— 主动路线的探活 + 技术指纹主力。

注意:这个 `httpx` 不是 Python 的 httpx 包
-----------------------------------------
两个程序同名:

    ProjectDiscovery httpx  批量 HTTP 探活 + 指纹,几十个 flag,JSONL 输出
    Python httpx            `httpx` 包的 CLI,一个极简请求工具,argparse 输出

本机装了 `pip install httpx` 的机器上,`PATH` 里**就有** `httpx.exe`(实测
Python 3.10 + httpx 0.28 的 `httpx -version` 只会打印
"The httpx command line client could not run because the required dependencies
were not installed",rc=1,连版本号都没有)。

防线(见 app/services/adapters/locate.py):
  1. `-version` 必须能抠出版本号 —— Python httpx 抠不出来,直接判 skipped;
  2. `fingerprint` 再确认一眼版本输出长得像 PD 的东西;
  3. 想用指定二进制就设 `HTTPX_BIN=/opt/pd/httpx`。

它比自研 probe_service 强在哪
-----------------------------
自研探活只取 status / title / Server(为了把成本钉死在 64 KiB/目标)。httpx 额外
给出 **tech**(400+ wappalyzer 指纹)、**cdn_name**、**cname**、**favicon hash**、
**jarm** —— 这些是"一眼缩小攻击面"的信号:看到 `WordPress 6.2` 就知道去哪查,
看到 `Cloudflare` 就知道端口扫描没有意义。

代价是它比自研探活重得多,所以:
  - 只在 Pro / Ultra 里跑(plans = pro, ultra);
  - 目标数受 `ADAPTER_MAX_TARGETS` 限制;
  - 速率受 `ADAPTER_ACTIVE_RATE_LIMIT` 限制,默认 50 req/s。

不取的东西
----------
`-tls-grab`(证书)/ `-ss`(headless 截图)/ `-favicon` 全部不默认开:证书由自研
tls_service 取(已经算过成本),headless 会拉一个 Chrome 起来(几百 MB 内存),
favicon 需要额外一次请求。想开就改本文件的 argv,别偷偷加。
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
class HttpxAdapter(BaseAdapter):
    name = "httpx"
    capability = Capability.HTTP
    route = Route.ACTIVE
    binary = "httpx"
    priority = 90
    #: 单次调用上限(1.1.8)。批量探活,实测单个目标 0.5 秒起。
    timeout = 120.0
    plans = ("pro", "ultra")
    fingerprint = r"(?i)(projectdiscovery|httpx\s*v?\d|current version)"
    install_hint = (
        "install: go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest "
        "(NOTE: this is NOT the Python `httpx` package)"
    )

    def _build_argv(self, target, options: AdapterOptions, binary: str, workdir: str):
        targets = options.seed_targets()
        list_path = parsers.write_lines(f"{workdir}/targets.txt", targets)
        rate = int(getattr(self._settings, "ADAPTER_ACTIVE_RATE_LIMIT", 50) or 50)
        threads = max(1, min(50, rate))
        timeout = str(int(getattr(self._settings, "PROBE_TIMEOUT_SECONDS", 8.0) or 8))
        argv = [
            binary,
            "-l",
            list_path,
            "-json",
            "-silent",
            "-nc",
            "-duc",
            "-td",              # tech-detect：wappalyzer 指纹，本次整合的头号目标
            "-title",
            "-status-code",
            "-web-server",
            "-cdn",
            "-threads",
            str(threads),
            "-timeout",
            timeout,
            "-retries",
            "1",
            "-max-host-error",
            "10",
        ]
        if rate > 0:
            argv += ["-rl", str(rate)]
        return argv

    def _parse(self, output, target, options: AdapterOptions):
        seen: set[str] = set()
        out = []
        for obj in parsers.iter_json_objects(output):
            url = str(obj.get("url") or obj.get("final_url") or "").strip()
            host = parsers.clean_host(obj.get("host") or url)
            if not host:
                continue
            key = f"{host}|{url}"
            if key in seen:
                continue
            seen.add(key)

            tech = parsers.to_str_list(obj.get("tech"))
            detail = {}
            if obj.get("cdn_name"):
                detail["cdn"] = str(obj["cdn_name"])
            if obj.get("webserver"):
                detail["webserver"] = str(obj["webserver"])
            if obj.get("content_type"):
                detail["content_type"] = str(obj["content_type"])
            if obj.get("final_url") and url and str(obj["final_url"]) != url:
                detail["final_url"] = str(obj["final_url"])
            if obj.get("failed") is True:
                detail["failed"] = True

            out.append(
                AdapterObservation(
                    host=host,
                    kind="endpoint",
                    ip=(parsers.to_str_list(obj.get("a")) or [None])[0],
                    ports=[p for p in [parsers.to_int(obj.get("port"))] if p],
                    products=tech,
                    urls=[url] if url else [],
                    cnames=parsers.to_str_list(obj.get("cname"))[:8],
                    title=(str(obj["title"])[:200] if obj.get("title") else None),
                    server=(str(obj["webserver"])[:120] if obj.get("webserver") else None),
                    status_code=parsers.to_int(obj.get("status_code")),
                    detail=detail,
                )
            )
        return out
