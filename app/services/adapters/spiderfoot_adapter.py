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
"""

import os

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
    #: SpiderFoot 自己等 60s 后处理，默认 120s 太紧
    timeout = 180.0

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
            "-u",
            "passive",          # 官方"被动用例"：不主动接触目标
            "-o",
            "json",
            "-q",               # 日志走 stderr，压掉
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
