"""SpiderFoot 适配器 —— 通用 OSINT 编排器（200+ 模块）。

它和别的适配器不是一个物种
--------------------------
subfinder / dnsx / httpx 都只做一件事。SpiderFoot 是一个**模块框架**：200 多个
module（`sfp_*`）各自采集一类信息（DNS、证书、泄露库、社媒、Whois…），由它自己
按目标类型调度、去重、交叉关联。

我们只用其中一个子集：`-u passive`（官方定义的"被动用例"，不主动接触目标）。

它的产出是"事件流"而不是"资产列表"
----------------------------------
每条记录长这样：

    {"generated": 1750000000, "type": "IP Address",
     "data": "192.0.2.10", "module": "sfp_dnsresolve", "source": "www.example.com"}

两个坑：

1. **`type` 已被覆写成人读名称**（"IP Address" / "Domain Name" / "Email Address"），
   不是事件码（`IP_ADDRESS`）。源码里 `asDict()` 之后又被 `_eventtypes[]` 覆盖了。
   两种写法都兼容 —— 不同版本行为不同。
2. **JSON 不是逐行格式**：数组元素之间的逗号是**单独一行**打印的：

       [
       {"generated": ...}
       ,
       {"generated": ...}
       ]

   整体仍然是合法 JSON（`parsers.iter_json_objects` 的"整体解析数组"分支能吃下），
   但任何"逐行 json.loads"的写法都会全盘失败。

其他必须知道的
--------------
- **入口不是 `spiderfoot` 而是 `sf.py`**（Python 脚本）。所以 argv 是
  `[python, sf.py, ...]`。直接 exec `sf.py` 在 Windows 上根本跑不起来。
  覆盖项因此是 `SPIDERFOOT_BIN`（按适配器名推导，而不是按文件名）。
- **退出码永远是 0**，哪怕扫描是 `ERROR-FAILED` 或 `ABORTED`。不能靠 `$?` 判健康。
- **每轮都会写 `~/.spiderfoot/spiderfoot.db`**，并发跑会争同一个 SQLite 库。
  我们用 `SPIDERFOOT_DATA` 把它指进 `ADAPTER_DATA_DIR` 下的独立子目录。
- 它自己 poll DB、等最多 60s 做后处理才退出 —— 所以慢，超时给到 180s。
- **`-u passive` 不等于"被动"**（1.1.6 实测）。那个参数在 SpiderFoot 里的意思是
  "这个用例"，不是"一个包都不打目标"：实测启用了 **172 个模块**，其中
  `sfp_spider`（爬站）、`sfp_portscan_tcp`（端口扫描）、`sfp_tool_nmap`（真跑 nmap）、
  `sfp_dnsbrute`（子域爆破）全在里面。后果有两个：一是 4 分钟都跑不完，最后以超时
  结束、什么都没有（用户看到的正是"接不上"）；二是一个对外声明"被动"的适配器在
  **主动扫目标**，把授权闸整个绕过去了。现在改成显式 `-m` 模块清单
  （`SPIDERFOOT_MODULES`），只放不向目标发包的模块；配了别的模块时适配器路线自动
  变成主动，从而走 §18 的授权闸。
- **`sfp_crt` 慢到会毁掉整次调用**（1.1.6 实测）。它是免费模块里唯一真能出子域的，
  但会给 crt.sh 上**每一张证书**单独抓详情（`/…?d=<id>`），单张 15 秒；证书多一点的
  域名就是几分钟，最后撞上 180 秒超时、一条产出都没有。所以它**不在默认集里**：
  默认只有 `sfp_dnsresolve` + `sfp_certspotter`（约 15 秒），要 crt.sh 请显式加上，
  并同时调大 `ADAPTER_TIMEOUT_SECONDS`。
- **`-q` 会把错误也一起藏掉**（官方说明：`Disable logging. This will also hide
  errors!`）。实测日志走 **stderr**、JSON 走 **stdout**，所以现在不传 `-q`：
  解析不受影响，而"为什么一个事件都没有"留在 `stderr_tail` 里。
"""

import os
from typing import Any, Dict, List, Tuple

from app.services.adapters import parsers
from app.services.adapters.base import (
    AdapterObservation,
    AdapterOptions,
    AdapterSkip,
    BaseAdapter,
    Capability,
    Route,
)
from app.services.adapters.registry import register

#: 事件类型 → "主机"。大小写与下划线/空格两种写法都收，因为不同版本不一致。
_HOST_TYPES = {
    "domain name",
    "domain_name",
    "fqdn",
    "hostname",
    "ip address",
    "ip_address",
    "ipv4 address",
    "ipv6 address",
}
_EMAIL_TYPES = {"email address", "email_address", "email"}


@register
class SpiderfootAdapter(BaseAdapter):
    name = "spiderfoot"
    capability = Capability.OSINT
    route = Route.PASSIVE
    binary = "sf.py"
    priority = 50
    plans = ("pro", "ultra")
    #: `sf.py -V` 打的是横幅，抠不出稳定版本号；只校验文件存在
    requires_version = False
    version_argvs = ()
    install_hint = (
        "install: git clone https://github.com/smicallef/spiderfoot && "
        "pip install -r requirements.txt   (entry point is sf.py, not `spiderfoot`)"
    )
    #: 超时上限。默认模块集实测约 16 秒(其中一半是 SpiderFoot 自己的退出等待,
    #: 不是网络),60 秒足够;以前给 180 秒是因为 `-u passive` 那个坑 —— 它永远
    #: 跑不完,180 秒只是把"失败"推迟三分钟。
    timeout = 60.0

    #: 允许在"被动"路线上跑的模块。**只放不向目标发包的**:
    #:   sfp_certspotter / sfp_crt —— 查证书透明度日志(第三方)
    #:   sfp_dnsresolve          —— 只发 DNS 查询(按 §18.7,不在授权闸内)
    PASSIVE_MODULES: Tuple[str, ...] = (
        "sfp_certspotter",
        "sfp_crt",
        "sfp_dnsresolve",
        "sfp_hackertarget",
        "sfp_robtex",
    )

    #: 慢到会改变"这次扫描能不能跑完"的模块。**不放在默认集里**,但用户点名时要提醒。
    #: 实测:sfp_crt 会给 crt.sh 上每张证书单独抓详情,单张 15 秒 —— 证书多的域名
    #: 直接撞 180 秒超时,一条产出都没有。
    SLOW_MODULES: Dict[str, str] = {
        "sfp_crt": "crt.sh 会给每张证书抓详情(单张约 15 秒),证书多的域名要几分钟",
    }

    def __init__(self, settings: Any) -> None:
        super().__init__(settings)
        self._modules = self._resolve_modules(settings)
        # 曝光面必须如实声明:一旦配上会接触目标的模块,这个适配器就不是被动的了
        # (与 naabu 的 `-passive` 是同一个模式,见 base.__init__ 的注释)。
        if any(module not in self.PASSIVE_MODULES for module in self._modules):
            self.route = Route.ACTIVE

    @staticmethod
    def _resolve_modules(settings: Any) -> Tuple[str, ...]:
        """把 `SPIDERFOOT_MODULES` 解析成模块名元组(去重、保序)。"""
        raw = str(getattr(settings, "SPIDERFOOT_MODULES", "") or "")
        out: List[str] = []
        for item in raw.replace(";", ",").split(","):
            name = item.strip()
            if name and name not in out:
                out.append(name)
        return tuple(out)

    def _preflight(self, options: AdapterOptions) -> None:
        """没有可用的 Python 解释器时明确跳过,而不是让 exe 去吃参数。

        1.1.4 之前这里用的是 `sys.executable`。源码运行时对,打包成单文件 exe
        之后它就是 ReconifyX.exe 自己 —— 命令行变成
        `[ReconifyX.exe, sf.py, -s ...]`,exe 立刻退出,适配器只看到空输出。
        那种"失败"没有任何报错,所以必须在这里说清楚。
        """
        from app.services.adapters import runner

        if not runner.python_ok(self._settings):
            raise AdapterSkip(
                "SpiderFoot 是 Python 脚本(sf.py),但没有找到可用的解释器;"
                "请设置 PYTHON_BIN 或安装 Python"
            )
        if not self._modules:
            raise AdapterSkip(
                "SPIDERFOOT_MODULES 为空:没有模块要跑(填模块名,"
                "例如 sfp_crt,sfp_certspotter,sfp_dnsresolve)"
            )

    def _build_argv(self, target, options: AdapterOptions, binary: str, workdir: str):
        from app.services.adapters import runner

        # 绝不退回 sys.executable:打包后那是 exe 本身(见 _preflight)
        python = runner.python_bin(self._settings) or "python"
        self._sf_data = self._data_dir(target)
        return [
            python,
            binary,
            "-s",
            target,
            "-t",
            "DOMAIN_NAME",
            # **不用 `-u passive`**。实测它启用了 172 个模块(含爬站、端口扫描、
            # 真跑 nmap、DNS 爆破),既慢(4 分钟以上)又不是被动。见文件头第 6 条。
            "-m",
            ",".join(self._modules),
            "-o",
            "json",
            # 不传 `-q`:`-q` 的官方说明是 "Disable logging. This will also hide
            # errors!" —— 那个工具偏偏是最容易静默失败的一个。实测日志走 **stderr**、
            # JSON 走 stdout,所以放开它不会污染解析,只会把"为什么失败"留在
            # stderr_tail 里。
            "-max-threads",
            "4",
        ]

    def _data_dir(self, target: str) -> str:
        """每轮一个独立的 SPIDERFOOT_DATA，避免并发争同一个 SQLite 库。"""
        base = str(getattr(self._settings, "ADAPTER_DATA_DIR", "data/adapters") or "data/adapters")
        safe = "".join(ch for ch in target if ch.isalnum() or ch in ".-") or "target"
        path = os.path.join(base, "spiderfoot", safe)
        try:
            os.makedirs(path, exist_ok=True)
        except OSError:
            return ""
        return path

    def _env_extra(self):
        data = getattr(self, "_sf_data", "") or ""
        return {"SPIDERFOOT_DATA": data} if data else {}

    def _parse(self, output, target, options: AdapterOptions):
        suffix = "." + target
        out: list[AdapterObservation] = []
        seen_hosts: set[str] = set()
        seen_emails: set[str] = set()
        emails: list[str] = []

        for event in parsers.iter_json_objects(parsers.strip_ansi(output)):
            event_type = str(event.get("type") or "").strip().lower()
            data = str(event.get("data") or "").strip()
            if not data:
                continue

            if event_type in _EMAIL_TYPES:
                if "@" in data and len(data) <= 320 and data.lower() not in seen_emails:
                    seen_emails.add(data.lower())
                    emails.append(data)
                continue

            if event_type and event_type not in _HOST_TYPES:
                continue  # URL / ASN / 社媒 … 不归"资产"这一类

            host = parsers.clean_host(data)
            if not host or host in seen_hosts:
                continue
            if host != target and not host.endswith(suffix):
                continue
            seen_hosts.add(host)
            module = str(event.get("module") or "").strip()
            detail = {"source": "spiderfoot"}
            if module:
                detail["module"] = module[:64]
            out.append(AdapterObservation(host=host, kind="subdomain", detail=detail))

        if emails:
            out.append(
                AdapterObservation(
                    host=target,
                    kind="email",
                    emails=emails[:100],
                    detail={"source": "spiderfoot"},
                )
            )
        return out
