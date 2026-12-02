"""tlsx 适配器 —— 用证书的 SAN 反向扩张子域名。

为什么它比"再装一个数据源"更值钱
--------------------------------
证书的 **SAN（Subject Alternative Name）** 里列着一个证书覆盖的全部域名。一张给
`api.example.com` 签的证书，SAN 里常常还写着 `staging.example.com`、
`internal-api.example.com`、`*.example.com` —— 这些名字往往从未出现在任何被动
子域名库里（因为它们没走公开的证书日志查询，或者域名不在 CT 的检索索引里）。

所以 tlsx 在这里同时做两件事：

1. **TLS 情报**：版本、加密套件、证书 CN / 签发者 / 有效期；
2. **子域扩张**：把 SAN 里属于本域的每个名字当作一条 `subdomain` 观测喂回去。

这是本项目"深度要非常深"最便宜的一档 —— 一次握手换回一批隐藏子域。

坑
--
1. **`route` 必须是 `ACTIVE`，不是 `DNS`**（1.1.3 修正）。它虽然只吐 TLS 元数据，
   但拿元数据的方式是**对目标的 443 端口做一次完整 TCP + TLS 握手**。归到 DNS 档
   的后果是：`ADAPTER_ACTIVE_ENABLED` 与 allowlist 两道闸都不检查，默认配置下
   对任何域名都会握手 —— 也就是"三保险全开仍能对任意目标发 TCP"。
   归 ACTIVE 之后它需要 `ADAPTER_ROUTE=active/both` + 授权清单命中才跑；这是对的，
   因为"发一次握手"就是主动行为，不该因为"结果只是元数据"而豁免。
2. **`port` 是字符串 `"443"`**（naabu 的同名字段是数字）。用统一转换函数，别直接
   塞进 int 字段。
3. `subject_an` 是数组，`subject_org` 也是数组，`fingerprint_hash` 是嵌套对象。
4. **不加 `-u/-l` 时会进入 Certificate Transparency 火 hose 模式**，永远刷日志
   不返回（官方 README 明说 `-ctl` 是无输入时的默认）。我们总是先写 `-l` 文件，
   这条坑因此不会触发 —— 但值得记下来，是"wrapper 必须约束输入"的教科书案例。
5. `-cert` / `-tc` 会把 PEM 整张证书塞进输出，输出膨胀几十倍。除非要原始证书，
   永远不加。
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
class TlsxAdapter(BaseAdapter):
    name = "tlsx"
    capability = Capability.TLS
    #: 443 端口的 TCP + TLS 握手 —— 属主动路线，见模块文档第 1 条坑。
    route = Route.ACTIVE
    binary = "tlsx"
    priority = 80
    #: 单次调用上限(1.1.8)。每个目标一次 TLS 握手,目标多时慢。
    timeout = 90.0
    plans = ("pro", "ultra")
    install_hint = "install: go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest"

    def _build_argv(self, target, options: AdapterOptions, binary: str, workdir: str):
        targets = options.seed_targets()
        list_path = parsers.write_lines(f"{workdir}/targets.txt", targets)
        concurrency = int(getattr(self._settings, "ADAPTER_MAX_CONCURRENCY", 4) or 4) * 25
        return [
            binary,
            "-l",
            list_path,
            "-json",
            "-silent",
            "-nc",
            "-duc",
            "-san",             # 要 SAN —— 子域扩张的全部价值都在这里
            "-cn",
            "-c",
            str(min(150, max(10, concurrency))),
            "-timeout",
            "5",
            "-retry",
            "1",
        ]

    def _parse(self, output, target, options: AdapterOptions):
        seen: set[str] = set()
        out = []
        for obj in parsers.iter_json_objects(output):
            host = parsers.clean_host(obj.get("host") or obj.get("input"))
            if not host:
                continue
            sans = [parsers.clean_host(s) for s in parsers.to_str_list(obj.get("subject_an"))]
            sans = [s for s in sans if s and s != host]

            if host not in seen:
                seen.add(host)
                detail = {}
                for key in ("subject_cn", "issuer_cn", "tls_version", "cipher", "probe_status"):
                    value = obj.get(key)
                    if value not in (None, "", False):
                        detail[key] = value
                port = parsers.to_int(obj.get("port"))
                if port:
                    detail["tls_port"] = port
                if obj.get("not_after"):
                    detail["not_after"] = str(obj["not_after"])
                # 证书本身也是资产情报：过期的、自签的、域名不匹配的都是 ASM 信号
                out.append(
                    AdapterObservation(
                        host=host,
                        kind="endpoint",
                        ip=(parsers.to_str_list(obj.get("ip")) or [None])[0],
                        detail=detail,
                    )
                )

            # SAN 里属于本域的名字：一条 subdomain 观测（归属校验交给合并层）
            for san in sans[:48]:
                if san in seen:
                    continue
                seen.add(san)
                out.append(
                    AdapterObservation(
                        host=san,
                        kind="subdomain",
                        detail={"discovered_by": "tlsx:san", "cert_host": host},
                    )
                )
        return out
