"""subfinder 适配器 —— 被动子域名发现的主力。

为什么它排第一优先级（priority=90）
-----------------------------------
subfinder 的价值不在算法，在**数据源数量**：它内建 30+ 免费被动源（crt.sh、
certspotter、hackertarget、otx、urlscan、virustotal、threatcrowd…），并且会自己
跳过拿不到 key 的源继续跑剩下的。

对比内置发现层（crt.sh + CertSpotter + FOFA 三个源各发一次请求），subfinder
是**一次进程调用、内部聚合三十多个源**：从"ReconifyX 自己挨个打一圈第三方"变成
"交给一个成熟聚合器"，请求特征更少、也更像正常工具。这就是
`ADAPTER_REPLACE_BUILTIN_SUBDOMAINS` 想表达的"替换重合功能"。

坑（都来自实测 / 官方 README）
------------------------------
1. **JSON 旗标是 `-json` 或 `-oJ`，没有 `-j`**。写 `-j` 会被当成未知参数，
   工具直接退出 —— 那是最容易被误判成"工具坏了"的一类失败。
2. 输出是 **JSON Lines**，一行一个对象：
       {"host":"api.example.com","input":"example.com","source":"crtsh"}
   加 `-cs` 后变成 `"sources": [...]`（复数,数组);加 `-oI` 后多 `ip` 字段。
   三种形态都要能吃下来。
3. **无需 key 即可用**，但 `provider-config.yaml` 里的 key 越多覆盖越广。
   key 通过 subfinder 自己的配置文件 / 环境变量提供，不进我们的 argv。
4. 默认就是被动的（官方 README："The passive model guarantees speed and stealthiness"）。
   只有加 `-active` 才会去解析域名 —— 那不是我们要的，永远不加。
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
class SubfinderAdapter(BaseAdapter):
    name = "subfinder"
    capability = Capability.SUBDOMAIN
    route = Route.PASSIVE
    binary = "subfinder"
    #: 被动子域名里覆盖最广的一档，所以排在最高优先级
    priority = 90
    #: 单次调用上限(1.1.8)。实测 53 秒(一个 2.5 万条结果的病态域),正常域名 5~15 秒。
    timeout = 110.0
    plans = ("basic", "pro", "ultra")
    install_hint = (
        "install: go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    )

    def is_available(self, options=None) -> bool:
        return True

    def _build_argv(self, target, options: AdapterOptions, binary: str, workdir: str):
        argv = [
            binary,
            "-d",
            target,
            "-silent",      # 压制 banner：JSON 行里混进 [INF] 会让解析器痛苦
            "-nc",          # 无颜色：ANSI 转义会污染 host 字段
            "-json",        # ← 注意不是 -j
            "-duc",         # 关掉自动更新检查：那是每轮一次的额外外联
            "-timeout",
            "10",
        ]
        rate = int(getattr(self._settings, "ADAPTER_ACTIVE_RATE_LIMIT", 50) or 50)
        if rate > 0:
            # 被动源也是有限的免费额度：限速既礼貌也降低被封的概率
            argv += ["-rl", str(max(1, rate))]
        if options.deep:
            # -all 会移除"只返回该域名的子域"的过滤，覆盖更广但更慢；
            # 只在深度模式（Ultra / --deep）打开，别拖慢 Basic。
            argv.append("-all")
        return argv

    def _parse(self, output, target, options: AdapterOptions):
        seen: set[str] = set()
        out = []
        for obj in parsers.iter_json_objects(output):
            host = parsers.clean_host(obj.get("host") or obj.get("name") or obj.get("input"))
            if not host or host in seen:
                continue
            seen.add(host)
            detail = {}
            source = obj.get("source")
            if isinstance(source, str) and source:
                detail["source"] = source
            sources = obj.get("sources")
            if isinstance(sources, list) and sources:
                detail["sources"] = [str(s) for s in sources][:8]
            if obj.get("ip"):
                detail["ip"] = str(obj["ip"])
            if obj.get("wildcard_certificate"):
                detail["wildcard_certificate"] = True
            out.append(
                AdapterObservation(host=host, kind="subdomain", detail=detail)
            )
        return out
