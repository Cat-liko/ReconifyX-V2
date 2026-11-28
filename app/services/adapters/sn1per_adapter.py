"""Sn1per 适配器 —— 编排型（它会再去调几十个外部工具）。默认关闭，且只在 Linux。

先说清楚它是什么
---------------
Sn1per（社区版）不是一个检测器，是一个 **bash 编排器**：`sniper -t target -m recon`
会依次调用 subfinder / amass / nmap / whatweb / nuclei / nikto … 把结果丢进
`/usr/share/sniper/loot/<target>/`。

所以本适配器的定位是**最后一层的兜底编排**：当用户想让 Sn1per 一次性跑完整套
（而不是让 ReconifyX 逐个调）时用它。优先级最低（40），因为它和上面十几个适配器
功能完全重合，只是打包方式不同。

四个必须知道的约束
----------------
1. **只有 Linux**。它安装到 `/usr/share/sniper`，`install.sh` 里重度依赖 apt。
   Windows / macOS 上 `is_available()` 直接返回 False。
2. **需要 root**（安装时就要，运行时也建议）。所以 `needs_root = True` —— 会被
   `ADAPTER_SAFE_MODE` + `ADAPTER_ALLOW_ROOT_ACTIVE` 两道闸挡住，默认不跑。
3. **`-o` 不是 output，是 osint**。README 里的 `sniper -t <TARGET> -o -re` 意思是
   "osint + recon 模式"，不是"输出到文件"。这是最容易写错的一个 flag。
4. **结果只在 `loot/` 目录里**，stdout 是带 ANSI 装饰的进度。我们解析两类文件：
   `domains/*.txt`（子域清单）和 `nmap/*.xml`（服务版本）。
   `sniper-report.html` 是给人看的，不解析。

许可证提醒
---------
Sn1per 社区版是**自定义 EULA**（GitHub 标为 NOASSERTION）：源码可见、可自用，
但**不是 OSI 开源**——不得改名/重新分发、不得用它构建产品、必须署名并链接
sn1persecurity.com。把它接进来只影响"用户自己装了自己用"这个场景；如果要把
ReconifyX 分发出去，不要捆绑 Sn1per，只在文档里给安装指引。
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
class Sn1perAdapter(BaseAdapter):
    name = "sn1per"
    capability = Capability.ORCHESTRATE
    route = Route.ACTIVE
    binary = "sniper"
    priority = 40
    plans = ("ultra",)
    needs_root = True
    requires_version = False
    version_argvs = ()
    install_hint = (
        "install: git clone https://github.com/1N3/Sn1per && "
        "sudo bash install.sh force   (Linux only, community EULA - not OSI open source)"
    )
    #: 它会串行调几十个工具，是最慢的一个
    timeout = 1800.0

    def is_available(self, options=None) -> bool:
        if os.name == "nt":
            return False          # 只有 Linux 安装脚本
        return bool(getattr(self._settings, "ADAPTER_SN1PER_ENABLED", False))

    def _loot_root(self) -> str:
        base = str(
            getattr(self._settings, "SN1PER_INSTALL_DIR", "") or "/usr/share/sniper"
        ).strip()
        return os.path.join(base, "loot")

    def _workspace(self, target: str) -> str:
        safe = "".join(ch for ch in target if ch.isalnum() or ch in ".-") or "target"
        return f"reconifyx-{safe}"

    def _build_argv(self, target, options: AdapterOptions, binary: str, workdir: str):
        workspace = self._workspace(target)
        # `-w` 指定 workspace，结果落 loot/workspace/<name>/
        # `-n` 跳过 HTML 报告（它要 aha / msfconsole，缺了会报错）
        # `-m recon` 是最轻的一档模式（不含暴力破解 / 漏洞利用）
        self._loot_dir = os.path.join(self._loot_root(), "workspace", workspace)
        return [
            binary,
            "-t",
            target,
            "-m",
            "recon",
            "-w",
            workspace,
            "-n",
        ]

    def _collect_output(self, stdout: str, workdir: str) -> str:
        """从 loot 目录里收集可解析的文件。

        这里返回的是**多文件拼接**的伪输出:每段前面加一行 `# file: <name>` 分隔,
        让解析器能区分来源。目录不存在就返回空 —— 上层会判"没有可解析输出"。
        """
        loot = getattr(self, "_loot_dir", "") or ""
        if not loot or not os.path.isdir(loot):
            return ""
        chunks: list[str] = []
        for sub in sorted(os.listdir(loot)):
            sub_path = os.path.join(loot, sub)
            if not os.path.isdir(sub_path):
                continue
            for name in sorted(os.listdir(sub_path)):
                full = os.path.join(sub_path, name)
                if not os.path.isfile(full):
                    continue
                lowered = name.lower()
                if not (lowered.endswith(".txt") or lowered.endswith(".xml")):
                    continue
                content = parsers.read_file_capped(full, max_bytes=4 * 1024 * 1024)
                if content.strip():
                    chunks.append(f"# file: {sub}/{name}\n{content}")
        return "\n".join(chunks)

    def _parse(self, output, target, options: AdapterOptions):
        suffix = "." + target
        out: list[AdapterObservation] = []
        seen: set[str] = set()

        # 1) nmap XML 段
        for segment in (output or "").split("# file: "):
            if "<nmaprun" not in segment:
                continue
            xml = segment[segment.find("<") :] if "<" in segment else segment
            for host in parsers.parse_nmap_xml(xml):
                addr = host.get("addr") or ""
                names = [n for n in (host.get("hostnames") or []) if n]
                primary = names[0] if names else addr
                if not primary:
                    continue
                key = f"{primary}|{addr}"
                if key in seen:
                    continue
                seen.add(key)
                open_ports = [
                    p["port"] for p in (host.get("ports") or []) if p.get("state") == "open"
                ]
                out.append(
                    AdapterObservation(
                        host=parsers.clean_host(primary) or addr,
                        kind="subdomain" if names else "ip",
                        ip=addr or None,
                        ports=open_ports[:256],
                        detail={"discovered_by": "sn1per"},
                    )
                )

        # 2) 纯文本域名段
        for segment in (output or "").split("# file: "):
            if "<nmaprun" in segment:
                continue
            for line in parsers.iter_text_lines(parsers.strip_ansi(segment)):
                if line.startswith("-") or ":" in line and " " in line:
                    continue
                host = parsers.clean_host(line)
                if not host or host in seen:
                    continue
                if host != target and not host.endswith(suffix):
                    continue
                seen.add(host)
                out.append(
                    AdapterObservation(
                        host=host,
                        kind="subdomain",
                        detail={"source": "sn1per"},
                    )
                )
        return out
