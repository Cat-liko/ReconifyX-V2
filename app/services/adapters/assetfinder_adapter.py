"""assetfinder 适配器 —— 最小依赖的被动子域名源（tomnomnom）。

为什么还留着它（priority 只有 60）
---------------------------------
它只有 9 个硬编码数据源（certspotter / hackertarget / threatcrowd / crt.sh /
facebook / virustotal / findsubdomains / urlscan / bufferoverrun），覆盖远不如
subfinder。但它有一个别处没有的优点：**零配置、零 key、零 flag**，一个静态
二进制就能跑。在"用户只装得起一个工具"的场景下，它就是最低门槛的那个。

它的诚实度也是所有工具里最低的
------------------------------
官方源码里每个数据源的错误打印**是被注释掉的**：

    // log.Println("Error:", err)

也就是说，"0 条结果"和"9 个源全部 403 / 限流"在 stdout 上是**完全一样的**。
所以：

  - 我们只能把它的 ok=True 当成"它跑完了"，不能当成"这些就是全部"；
  - 因此 priority 给 60 —— 它的结果合并进去，但永远不拿它当骨干信号；
  - `AdapterResult.notes` 里会写明这一点。

坑
--
1. **没有 `-json`，没有 `-o`，没有 `-version`，没有 `-silent`。** 整个 flag 面只有
   `--subs-only`。硬要 `-version` 会让 `flag.Parse` 直接退出 2 —— 那会被误判成
   "工具坏了"。所以本适配器 `requires_version = False`。
2. **内部 HTTP 请求没有超时**（`http.Get` 裸调用），实测可以永久挂住。所以进程级
   超时是这里唯一的保护 —— 还好那一层是强制的。
3. 输出是纯文本，一行一个域名，自己已经去过重。我们仍然要再洗一遍（带端口/通配的
   情况真实存在）。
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
class AssetfinderAdapter(BaseAdapter):
    name = "assetfinder"
    capability = Capability.SUBDOMAIN
    route = Route.PASSIVE
    binary = "assetfinder"
    priority = 60
    #: 单次调用上限(1.1.8)。实测 5 秒,给足余量。
    timeout = 40.0
    plans = ("basic", "pro", "ultra")
    #: 没有版本旗标；只校验二进制存在（见 docs/ADAPTERS.md §6）
    requires_version = False
    version_argvs = ()
    install_hint = "install: go install github.com/tomnomnom/assetfinder@latest"

    def _build_argv(self, target, options: AdapterOptions, binary: str, workdir: str):
        # 位置参数形式（`assetfinder [--subs-only] <domain>`）。也支持 stdin，
        # 但 runner 统一 stdin=DEVNULL，位置参数更明确。
        return [binary, "--subs-only", target]

    def _parse(self, output, target, options: AdapterOptions):
        suffix = "." + target
        out = []
        seen: set[str] = set()
        for line in parsers.iter_text_lines(parsers.strip_ansi(output)):
            host = parsers.clean_host(line)
            if not host or host in seen:
                continue
            if host != target and not host.endswith(suffix):
                continue
            seen.add(host)
            out.append(
                AdapterObservation(
                    host=host, kind="subdomain", detail={"source": "assetfinder"}
                )
            )
        return out
