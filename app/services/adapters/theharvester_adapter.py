"""theHarvester 适配器 —— OSINT：主机、邮箱、虚拟主机、ASN。

为什么 ASM 需要邮箱
------------------
资产清单是"技术面"，邮箱是"社会面"。一次 ASM 评估里最有价值的常常不是
`old.example.com` 开着 8080，而是"这家公司在用 `john.doe@example.com`，而你们的
DMARC 是 p=none"。前者要打进去才知道有没有用，后者直接可钓鱼。

theHarvester 从证书日志 / OTX / URLScan / Hackertarget / 搜索引擎里同时抽主机名
和邮箱，是这件事最省事的开源实现。

关键工程约束（都是实测出来的）
----------------------------
1. **结构化结果只在文件里，不在 stdout。** stdout 全是 `[*] Target: ...` 这类进度。
   `-f NAME` 会在 **cwd** 写 `NAME.xml` 和 `NAME.json`（名字里的扩展名会被替换，
   `-f report.json` 仍然产出 `report.xml` + `report.json`）。所以必须 cwd=workdir。
2. **不加 `-b` 就一个引擎都不跑**（没有默认源列表）。必须显式给源。
3. **退出码恒为 0**，哪怕全部引擎失败。不能靠 `$?` 判健康，只能看解析结果。
4. v4 要求 Python ≥ 3.12；当前 master 改成 `-b subdomains|emails|...` 能力选择器
   并额外写 `.jsonl`。两个版本我们都能吃 —— 只读 `NAME.json`，它的键名跨版本稳定。
5. 每轮会往 `~/.local/share/theHarvester/stash.sqlite` 写缓存。这是工具自身行为，
   无法关闭，用 `HOME`/`XDG_DATA_HOME` 隔离会连带影响其它工具，所以不隔离，
   只在文档里写明。
"""

import json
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

#: 不需要 key 的源。挑这五个是因为：可靠、免费、且覆盖不同类型（证书 / 情报 /
#: 存档 / 扫描 / 反查）。`all` 会跑几十个源，其中大半没 key 直接失败，纯浪费墙钟。
_DEFAULT_SOURCES = "crtsh,certspotter,otx,urlscan,hackertarget"


@register
class TheHarvesterAdapter(BaseAdapter):
    name = "theharvester"
    capability = Capability.OSINT
    route = Route.PASSIVE
    binary = "theHarvester"
    priority = 85
    #: 单次调用上限(1.1.8)。实测 27 秒(5 个源)。
    timeout = 90.0
    plans = ("pro", "ultra")
    #: 版本探测用 `-h`（它的 argparse 会把版本打进帮助头），失败也不致命
    version_argvs = (("--version",), ("-h",))
    install_hint = "install: pipx install theHarvester   (requires Python >= 3.12)"

    def _build_argv(self, target, options: AdapterOptions, binary: str, workdir: str):
        sources = str(
            getattr(self._settings, "THEHARVESTER_SOURCES", "") or _DEFAULT_SOURCES
        ).strip()
        limit = "500" if not options.deep else "1000"
        return [
            binary,
            "-d",
            target,
            "-b",
            sources,
            "-f",
            os.path.join(workdir, "harvest"),   # 结果落 harvest.json / harvest.xml
            "-l",
            limit,
            "-q",
        ]

    def _collect_output(self, stdout: str, workdir: str) -> str:
        """结果只在文件里；stdout 是进度信息，丢掉。"""
        path = os.path.join(workdir, "harvest.json")
        if not os.path.isfile(path):
            path = parsers.find_output_file(workdir, (".json",)) or ""
        if not path:
            return stdout  # 让上层把 stdout 当"没结果"处理，并保留 stderr 线索
        return parsers.read_file_capped(path)

    def _parse(self, output, target, options: AdapterOptions):
        suffix = "." + target
        out: list[AdapterObservation] = []
        seen_hosts: set[str] = set()
        seen_emails: set[str] = set()

        try:
            payload = json.loads(output) if output.strip().startswith("{") else {}
        except (json.JSONDecodeError, ValueError):
            payload = {}
        if not isinstance(payload, dict):
            payload = {}

        for raw in payload.get("hosts") or []:
            host = parsers.clean_host(raw)
            if not host or host in seen_hosts:
                continue
            if host != target and not host.endswith(suffix):
                continue
            seen_hosts.add(host)
            out.append(
                AdapterObservation(
                    host=host, kind="subdomain", detail={"source": "theharvester"}
                )
            )

        for raw in payload.get("vhosts") or []:
            host = parsers.clean_host(raw)
            if not host or host in seen_hosts:
                continue
            seen_hosts.add(host)
            out.append(
                AdapterObservation(
                    host=host,
                    kind="subdomain",
                    detail={"source": "theharvester:vhost"},
                )
            )

        emails = []
        for raw in payload.get("emails") or []:
            email = str(raw).strip()
            if "@" not in email or len(email) > 320:
                continue
            key = email.lower()
            if key in seen_emails:
                continue
            seen_emails.add(key)
            emails.append(email)
            if len(emails) >= 100:
                break

        # 邮箱挂在主域这条观测上（它们不属于任何具体主机）
        if emails:
            out.append(
                AdapterObservation(
                    host=target,
                    kind="email",
                    emails=emails,
                    detail={"source": "theharvester"},
                )
            )

        ips = [str(ip).strip() for ip in (payload.get("ips") or []) if str(ip).strip()]
        if ips:
            out.append(
                AdapterObservation(
                    host=target, kind="ip", detail={"theharvester_ips": ips[:50]}
                )
            )
        return out
