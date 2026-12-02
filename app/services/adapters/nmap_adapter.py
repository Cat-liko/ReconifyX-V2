"""nmap 适配器 —— 服务与版本识别（比 naabu 更深一层）。

和 naabu 的分工
--------------
    naabu   快、宽：top-100 端口，几十毫秒一个主机，给"有哪些端口"
    nmap    慢、深：对已确认开放的端口做 banner + 版本探测，给"上面跑的是什么"

ASM 报告里后者才是可执行的：`22/tcp open ssh` 说明不了什么，
`22/tcp OpenSSH 8.2p1 Ubuntu` 立刻能对应到 CVE。

为什么默认是 `-T2`，而不是更快
----------------------------
nmap 官方手册对 `-T2`（polite）的评价是负面的："ten times longer than a default
scan"。我们用它的原因**不是性能，是噪声**：

- `-T4/-T5` 的并发洪峰会直接把目标 WAF / IDS 的封禁规则打亮；
- 目标是"检查自家服务器安全性"，把自己的出口 IP 打黑是纯粹的事故；
- `--max-rate` 做硬限速，`--host-timeout` 防止慢主机吃光预算。

默认 `-sV --version-light`（等价 `--version-intensity 2`）。不开 `-A`：那等于
加 OS 探测 + NSE 脚本，噪声和信息量都上一个量级，超出 ASM 的定位。

Windows 特例
------------
没有 Npcap 时 nmap **不能做 raw socket 扫描**（官方手册：只能用 `-sT -Pn`）。
所以 Windows 上强制加 `-sT`；Linux/macOS 让 nmap 自己按权限选 SYN 或 CONNECT。

坑
--
- XML 走 `-oX <file>`（也可以 `-oX -` 到 stdout，但我们统一走文件，
  因为 stderr 会混进 "Starting Nmap ..." 这类进度行）。
- XML 是**退出时才完整**的：被超时杀掉会缺 `</nmaprun>`。
  `parsers.parse_nmap_xml` 会退一步只解析到最后一个完整的 `</host>`。
- `--resume` / `.nmap` 中间文件默认写 cwd —— 我们用一次性 workdir 兜住。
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
class NmapAdapter(BaseAdapter):
    name = "nmap"
    capability = Capability.PORT
    route = Route.ACTIVE
    binary = "nmap"
    priority = 70
    plans = ("ultra",)
    version_argvs = (("--version",), ("-V",))
    install_hint = "install: https://nmap.org/download (Windows: the installer bundles Npcap)"
    #: -sV 对每个开放端口要发多次探测，本来就慢。
    #: 1.1.8 从 300 收到 120:超过两分钟的 nmap 实际上已经**跑不完**了(实测
    #: 150 秒仍未结束),继续等只是把"这次扫描很慢"变成"这次扫描卡住"。
    #: 想要更深的版本探测,调 NMAP_MAX_TARGETS,而不是把超时调回去。
    timeout = 120.0

    def _build_argv(self, target, options: AdapterOptions, binary: str, workdir: str):
        cap = int(getattr(self._settings, "NMAP_MAX_TARGETS", 25) or 25)
        targets = options.seed_targets()[: max(1, cap)]
        rate = int(getattr(self._settings, "ADAPTER_ACTIVE_RATE_LIMIT", 50) or 50)
        out_path = os.path.join(workdir, "nmap.xml")
        self._out_path = out_path

        argv = [
            binary,
            "-sV",                  # 服务/版本探测
            "--version-light",      # = --version-intensity 2
            "-T2",                  # 温和：不把目标的 IDS 打醒
            "-Pn",                  # 跳过主机发现（ICMP 常被拦，跳过更可靠）
            "--open",               # 只报告 open，输出小一个数量级
            "--host-timeout",
            "5m",
            "--max-retries",
            "1",
            "-oX",
            out_path,
        ]
        if os.name == "nt":
            # 没有 Npcap 时 raw socket 扫描不可用，强制 CONNECT 扫描
            argv.append("-sT")
        if rate > 0:
            argv += ["--max-rate", str(max(10, rate * 20))]
        argv.extend(targets)
        return argv

    def _collect_output(self, stdout: str, workdir: str) -> str:
        path = getattr(self, "_out_path", "") or os.path.join(workdir, "nmap.xml")
        if os.path.isfile(path):
            return parsers.read_file_capped(path)
        found = parsers.find_output_file(workdir, (".xml",))
        return parsers.read_file_capped(found) if found else stdout

    def _parse(self, output, target, options: AdapterOptions):
        out: list[AdapterObservation] = []
        for host in parsers.parse_nmap_xml(output):
            addr = host.get("addr") or ""
            names = [n for n in (host.get("hostnames") or []) if n]
            ports = host.get("ports") or []
            open_ports = [p["port"] for p in ports if p.get("state") == "open"]
            products = []
            services = []
            for port in ports:
                if port.get("state") != "open":
                    continue
                service = port.get("service") or ""
                product = port.get("product") or ""
                version = port.get("version") or ""
                label = " ".join(x for x in (product or service, version) if x).strip()
                if label:
                    products.append(f"{port['port']}/{port.get('proto', 'tcp')} {label}"[:120])
                services.append(
                    {
                        "port": port["port"],
                        "proto": port.get("proto", "tcp"),
                        "service": service,
                        "product": product,
                        "version": version,
                        "cpe": port.get("cpe") or [],
                    }
                )

            primary = names[0] if names else addr
            if not primary:
                continue
            out.append(
                AdapterObservation(
                    host=parsers.clean_host(primary) or addr,
                    kind="subdomain" if names else "ip",
                    ip=addr or None,
                    ports=open_ports[:512],
                    products=products[:24],
                    detail={
                        "discovered_by": "nmap",
                        "hostnames": names[:8],
                        "services": services[:24],
                    },
                )
            )
        return out
