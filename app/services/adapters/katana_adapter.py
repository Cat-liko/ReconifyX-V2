"""katana 适配器 —— 主动爬取，把"存活主机"变成"具体端点"。

为什么需要它
------------
ASM 报告里最没用的东西是"你有 400 个子域"，最有用的是"`/admin/debug.php` 在
staging 上直接可以访问"。子域粒度是资产粒度，URL 粒度才是攻击面粒度。

katana 用真实浏览器语义解析页面,把 JS 里的 fetch / href / form action 都挖出来,
并且给每条 URL 打 `source` / `tag` / `attribute`(从哪来的、是 form 还是 script)。

代价与收敛
----------
它是**纯主动**的爬虫:每个 URL 都真的请求目标。所以:
  - 只在 Ultra 里跑(plans = ultra);
  - `-d 2` 而不是默认 3,`-rl` 用 ADAPTER_ACTIVE_RATE_LIMIT;
  - 必须 `-ob -or`(omit body / omit raw) —— 不加的话每个响应体都进输出,
    一个页面就能几十 KB,几百个 URL 直接爆 `ADAPTER_MAX_OUTPUT_BYTES`。
  - 永远不开 `-headless`(会拉 Chrome)、`-aff`(会自动**提交表单**)、
    `-al`(自动登录会真的发凭证)。这三个在被动/审计工具里都是事故源。

坑
--
1. JSON 旗标是 **`-jsonl`**(README 的帮助块里同时印了 `-json`,是文档不一致;
   以 `-jsonl` 为准)。
2. 输出对象是嵌套的:`request.endpoint` 才是 URL,`response.status_code` /
   `response.technologies` 在下一层。
3. 默认 `-fs rdn`(同注册域内),`-ns` 会爬"整个互联网" —— 永远不传 `-ns`。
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
class KatanaAdapter(BaseAdapter):
    name = "katana"
    capability = Capability.URL
    route = Route.ACTIVE
    binary = "katana"
    priority = 70
    #: 单次调用上限(1.1.8)。实测 11 秒。
    timeout = 60.0
    plans = ("ultra",)
    install_hint = "install: go install github.com/projectdiscovery/katana/cmd/katana@latest"

    def _build_argv(self, target, options: AdapterOptions, binary: str, workdir: str):
        targets = options.seed_targets()
        # katana 需要 URL 而不是主机名
        urls = [t if "://" in t else f"https://{t}" for t in targets]
        list_path = parsers.write_lines(f"{workdir}/targets.txt", urls)
        rate = int(getattr(self._settings, "ADAPTER_ACTIVE_RATE_LIMIT", 50) or 50)
        depth = int(getattr(self._settings, "KATANA_DEPTH", 2) or 2)
        argv = [
            binary,
            "-list",
            list_path,
            "-jsonl",           # ← 不是 -json
            "-silent",
            "-nc",
            "-duc",
            "-ob",              # omit body：不 omit 的话输出会爆
            "-or",              # omit raw request/response
            "-fs",
            "rdn",              # 限制在同注册域内
            "-d",
            str(max(1, min(3, depth))),
            "-timeout",
            "10",
            "-retry",
            "1",
        ]
        if rate > 0:
            argv += ["-rl", str(rate)]
        return argv

    def _parse(self, output, target, options: AdapterOptions):
        out = []
        seen: set[str] = set()
        for obj in parsers.iter_json_objects(output):
            request = obj.get("request") if isinstance(obj.get("request"), dict) else {}
            response = obj.get("response") if isinstance(obj.get("response"), dict) else {}
            url = str(request.get("endpoint") or obj.get("endpoint") or obj.get("url") or "")
            host = parsers.clean_host(url or obj.get("host"))
            if not host or not url:
                continue
            if url in seen:
                continue
            seen.add(url)

            detail = {"discovered_by": "katana"}
            for key in ("source", "tag", "attribute"):
                if obj.get(key):
                    detail[key] = str(obj[key])[:80]
            tech = parsers.to_str_list(response.get("technologies"))
            if tech:
                detail["katana_technologies"] = tech[:16]

            out.append(
                AdapterObservation(
                    host=host,
                    kind="url",
                    products=tech,
                    urls=[url],
                    status_code=parsers.to_int(response.get("status_code")),
                    detail=detail,
                )
            )
        return out
