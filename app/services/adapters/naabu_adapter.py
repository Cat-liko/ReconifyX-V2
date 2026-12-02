"""naabu 适配器 —— 端口与暴露面。两种曝光面完全不同的模式。

两种模式（这是本适配器唯一需要读懂的地方）
------------------------------------------
**主动模式**（默认）：向目标发 SYN/CONNECT 包，找出开放端口。
    - 噪声：高。目标的防火墙 / IDS 一定会记录。
    - 需要：非特权用户走 CONNECT 扫描；SYN 扫描要 root + libpcap/Npcap。
    - 只能在 `ADAPTER_ACTIVE_ENABLED=true` 时跑。

**被动模式**（`-passive`，读 Shodan InternetDB）：**一个包都不打目标**。
    - 噪声：零。就是查一次公共 API。
    - 代价：只覆盖 Shodan 已经观测到的主机（冷门资产查不到），且没有 banner。
    - 可以在纯被动路线下跑 —— 所以这个适配器在 `__init__` 里会按配置
      **把自己的 route 改写成 passive**，让闸门逻辑按真实曝光面判断。

对比自研的能力：ReconifyX 1.0 的端口数据只来自 FOFA 中转站（还经常没配密码）。
naabu 的 `-passive` 把这条路补成了"无凭证也能查"，`-top-ports` 则补上了真正的
主动端口测绘。

坑
--
1. **JSON 里的 `port` 是数字**（tlsx 的同名字段是字符串）。别混。
2. 每次运行都会在 `localhost:63636` 起一个 metrics HTTP 服务。并行跑多个 naabu
   会撞端口；本适配器靠"一次一个进程"避免，但如果你手工并发跑要注意。
3. 需要 libpcap：Linux `apt install libpcap-dev`，macOS `brew install libpcap`，
   **Windows 必须装 Npcap**。缺它时 naabu 会在启动阶段报错 —— 那是 degraded
   （用户启用过、但环境不全），不是 skipped。
4. `-nmap-cli` 会执行任意二进制，永远不传。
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
class NaabuAdapter(BaseAdapter):
    name = "naabu"
    capability = Capability.PORT
    # 类级默认是 ACTIVE；__init__ 会按 NAABU_PASSIVE_ONLY 改成 PASSIVE
    route = Route.ACTIVE
    binary = "naabu"
    priority = 90
    #: 单次调用上限(1.1.8)。端口扫描,目标多时慢。
    timeout = 120.0
    plans = ("pro", "ultra")
    install_hint = (
        "install: go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest "
        "(needs libpcap / Npcap)"
    )

    def __init__(self, settings):
        super().__init__(settings)
        self.passive_only = bool(getattr(settings, "NAABU_PASSIVE_ONLY", False))
        if self.passive_only:
            # 曝光面按真实行为声明：查 Shodan InternetDB，零包打到目标。
            # 这样即使 ADAPTER_ACTIVE_ENABLED=false，被动端口情报依然可用。
            self.route = Route.PASSIVE

    def _build_argv(self, target, options: AdapterOptions, binary: str, workdir: str):
        targets = options.seed_targets()
        list_path = parsers.write_lines(f"{workdir}/targets.txt", targets)
        base = [binary, "-list", list_path, "-json", "-silent", "-nc", "-duc"]

        if self.passive_only:
            # 纯被动：一个包都不打目标
            return base + ["-passive"]

        top_ports = int(getattr(self._settings, "NAABU_TOP_PORTS", 100) or 100)
        rate = int(getattr(self._settings, "ADAPTER_ACTIVE_RATE_LIMIT", 50) or 50)
        argv = base + [
            "-top-ports",
            str(max(10, min(1000, top_ports))),
            "-c",
            "25",
            "-timeout",
            "3",
            "-retries",
            "1",
            "-warm-up-time",
            "1",
        ]
        if rate > 0:
            # 主动扫描的速率闸门：naabu 的 `-rate` 是包/秒，默认 1000 —— 对
            # "检查自家服务器"来说太吵，会把目标 WAF 的封禁规则直接打亮。
            argv += ["-rate", str(max(10, rate * 20))]
        if getattr(self._settings, "NAABU_EXCLUDE_CDN", True):
            # CDN 后面的端口全是厂商的，扫了没有意义还惹人
            argv.append("-exclude-cdn")
        return argv

    def _parse(self, output, target, options: AdapterOptions):
        # 按 (host, ip) 聚合端口。用 dict 而不是"每来一行就扫一遍已有列表":
        # 一个 IP 有几十个端口时那种写法是 O(n²),而这一步在事件循环上是纯 CPU。
        by_key: dict[str, AdapterObservation] = {}
        order: list[str] = []
        for obj in parsers.iter_json_objects(output):
            ip = parsers.clean_host(obj.get("ip"))
            host = parsers.clean_host(obj.get("host"))
            port = parsers.to_int(obj.get("port"))
            if not port or not (host or ip):
                continue
            key = f"{host or ''}|{ip or ''}"
            observation = by_key.get(key)
            if observation is None:
                observation = AdapterObservation(
                    host=host or ip,
                    kind="subdomain" if host else "ip",
                    ip=ip or None,
                    detail={"discovered_by": "naabu"},
                )
                by_key[key] = observation
                order.append(key)
            if port not in observation.ports:
                observation.ports.append(port)
        return [by_key[key] for key in order]
