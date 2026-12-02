"""dnsx 适配器 —— 解析层：把"名字存在"变成"名字解析到哪"。

它在管线里解决什么问题
----------------------
被动源只会说"这个域名在证书日志里出现过"。**出现 ≠ 现在活着**，也 ≠ 知道它指向
哪个 IP。ASM 的第一道过滤恰恰是"哪些名字还有 DNS 记录"：

    - 有 A 记录      → 真实资产，进探活队列
    - 只有 CNAME     → 可能是 CDN 托管，也可能是接管风险（CNAME 指向了注销的服务）
    - 完全无解析     → 大概率是历史遗留，优先降权

没这一步，一千个被动子域会全部灌进 HTTP 探活，墙钟和带宽都花在查不到的死名字上。

坑
--
1. **`-json` 默认会把完整原始 DNS 应答塞进 `raw` 字段** —— 一条记录轻松几十 KB，
   一千个目标就是几十 MB。必须加 **`-or`（omit raw）**。这是本项目最容易踩的
   输出膨胀点，比 RESP 大小上限更隐蔽，因为它"合法"。
2. JSON 字段里有**三个带连字符的键**：`cdn-name` / `cdn-type` / `query-time`。
   `obj["cdn_name"]` 永远取不到值 —— 必须用方括号写法。
3. 多值记录（`a` / `aaaa` / `cname`）在不同版本里可能是数组也可能是逗号拼接的
   字符串，统一走 `to_str_list`。
4. dnsx 没有"被动模式"，它一定会做 DNS 查询 —— 但它只打 DNS、不打目标的 Web/端口，
   所以归类为 `Route.DNS` 而不是 `Route.ACTIVE`。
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
class DnsxAdapter(BaseAdapter):
    name = "dnsx"
    capability = Capability.DNS
    route = Route.DNS
    binary = "dnsx"
    #: 解析层唯一实现，所以优先级就是它自己的
    priority = 90
    #: 单次调用上限(1.1.8)。实测 0.2 秒;解析慢的机器也够用。
    timeout = 60.0
    plans = ("basic", "pro", "ultra")
    install_hint = "install: go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest"

    def _build_argv(self, target, options: AdapterOptions, binary: str, workdir: str):
        targets = options.seed_targets()
        list_path = parsers.write_lines(f"{workdir}/targets.txt", targets)
        threads = int(getattr(self._settings, "ADAPTER_MAX_CONCURRENCY", 4) or 4) * 25
        return [
            binary,
            "-l",
            list_path,
            "-json",
            "-or",              # ← 关键：不要 raw 应答，否则输出膨胀几十倍
            "-a",
            "-aaaa",
            "-cname",
            "-resp",            # 带上状态码（NOERROR / NXDOMAIN）
            "-silent",
            "-nc",
            "-duc",
            "-t",
            str(min(200, max(10, threads))),
            "-timeout",
            "3",
            "-retry",
            "1",
        ]

    def _parse(self, output, target, options: AdapterOptions):
        seen: set[str] = set()
        out = []
        for obj in parsers.iter_json_objects(output):
            host = parsers.clean_host(obj.get("host") or obj.get("input"))
            if not host or host in seen:
                continue
            a = _values(obj.get("a"))
            aaaa = _values(obj.get("aaaa"))
            cnames = _values(obj.get("cname"))
            # 一条 A/AAAA/CNAME 都没有 = 无解析，不进资产（降权由上层判断）
            if not (a or aaaa or cnames):
                continue
            seen.add(host)
            detail = {}
            status = obj.get("status_code") or obj.get("status-code")
            if status:
                detail["dns_status"] = str(status)
            if aaaa:
                detail["aaaa"] = aaaa[:8]
            out.append(
                AdapterObservation(
                    host=host,
                    kind="subdomain" if host != target else "ip",
                    ip=(a[0] if a else None),
                    cnames=cnames[:8],
                    detail=detail,
                )
            )
        return out


def _values(raw) -> list[str]:
    """把 dnsx 的记录字段统一成列表。

    dnsx 的同一个字段在不同场景下是三种形态之一:
        - JSONL 输出里是数组           `"a": ["192.0.2.10"]`
        - 模板输出(-ot)里是逗号拼接   `"192.0.2.10,192.0.2.11"`
        - 单个值直接是字符串           `"cname": "x.fastly.net"`

    不统一的话,`ip` 字段会变成 `"192.0.2.10,192.0.2.11"` 这种既不是 IP 也不是
    域名的东西,下游 `is_ip()` 判不过,资产就丢了。
    """
    out: list[str] = []
    for item in parsers.to_str_list(raw):
        for piece in item.split(","):
            value = piece.strip()
            if value:
                out.append(value)
    return out
