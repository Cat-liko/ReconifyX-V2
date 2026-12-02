"""findomain 适配器 —— Rust 写的被动子域名发现（约 55 个数据源 + 证书日志）。

它和 subfinder 高度重合，为什么要两个都有
----------------------------------------
1. **实现栈不同**。subfinder 是 Go，findomain 是 Rust。两者对同一个第三方 API
   的"被限流时怎么办"处理不一样，所以覆盖集合不同 —— 子域名发现这个领域里
   "并集"永远比"最好的单一工具"更大。
2. **它有内置的 SQLite 缓存**（`findomain.db`），重复跑同一目标会快很多。
   我们把它指到一次性目录里（见 `-c`/`--sqlite`），换取可复现性。

坑（每一条都会让适配器"看起来失败"）
----------------------------------
1. **没有 JSON 输出。** 只有纯文本，一行一个子域名。
2. **`-v` 是 `--verbose`，不是 version。** 版本旗标是 `-V/--version`（clap 的
   约定）。我们的版本探测顺序是 `-version` → `--version` → `-v` → `-h`，
   `--version` 会先命中，所以不会误用 `-v`。
3. **不带任何参数时 clap 只打印帮助并非零退出**（`arg_required_else_help = true`）。
   必须给 `-t`。
4. **`-q` 只压掉"信息性消息"，"未发现子域名"这类消息仍会打印。** 所以解析器
   必须靠"是不是合法 FQDN 且属于本域"来过滤，不能靠"这一行是不是结果"。
5. 会读 `findomain` / `findomain.toml` 配置和 `findomain.db`。我们用 `--sqlite`
   把它指进临时目录，避免污染用户 home。
6. 启用暴力破解/截图/漏洞扫描的 flag（`-w` / `-s` / `--nuclei` / `--ffuf`）**一律
   不传** —— 那是另一个产品形态，会把"被动发现"变成"主动爆破"。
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
class FindomainAdapter(BaseAdapter):
    name = "findomain"
    capability = Capability.SUBDOMAIN
    route = Route.PASSIVE
    binary = "findomain"
    priority = 70
    #: 单次调用上限(1.1.8)。实测 15 秒(示例域),大域更久;70 秒是上限。
    timeout = 70.0
    plans = ("basic", "pro", "ultra")
    install_hint = "install: https://github.com/findomain/findomain/releases (Rust prebuilt)"

    def _build_argv(self, target, options: AdapterOptions, binary: str, workdir: str):
        argv = [
            binary,
            "-t",
            target,
            "-q",                 # 压掉进度消息（但"未发现"的通知仍在，靠解析过滤）
            "--sqlite",
            f"{workdir}/findomain.db",   # 把本地缓存钉进一次性目录
            "--source-timeout",
            "15",
        ]
        if options.deep:
            # `--resolved` 会顺带过滤掉没有解析记录的名字：更干净但多一轮 DNS。
            # 只在深度模式打开 —— Basic 要快。
            argv.append("--resolved")
        return argv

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
                    host=host, kind="subdomain", detail={"source": "findomain"}
                )
            )
        return out
