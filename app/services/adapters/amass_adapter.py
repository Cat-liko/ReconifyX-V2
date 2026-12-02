"""OWASP Amass 适配器 —— 被动枚举,但 v4 与 v5 是两套完全不同的 CLI 契约。

这一点必须先读,否则适配器会在某个版本上永远失败
----------------------------------------------
                 v4 (branch: master)              v5 (branch: main, 现行默认)
  被动模式        `-passive`                       没有(被动是默认,`-passive` 已废弃)
  主动模式        `-active`                        `-active`(加 zone transfer + cert 抓取)
  JSON 输出       `-json out.json`(文档不一致,不可靠)    **没有 `-json`**
  文件输出        `-o file` / `-oA prefix`         只有 `-oA prefix`
  速率           `-dns-qps -rqps -trqps`          全部移除,只剩 `-timeout`
  子命令         intel / enum / db                assoc / engine / enum / subs / track / viz

所以本适配器**不依赖任何 JSON**,而是统一从 stdout 里捞 FQDN 行:

    - v5 结束时打印 "Session Scope" 然后按类型分块:`FQDN:` 后面每行一个名字。
      分块头(`FQDN:` / `IP:` / `ASN:`)和空行会被 `clean_host` + 归属校验过滤掉。
    - v4 用 `-o` 写纯文本,一行一个名字。

这条路线的好处:两个版本、两种格式,一套解析。

必须知道的副作用
----------------
1. **v5 会在后台起一个 engine 进程**(默认 `127.0.0.1:4000`),`amass enum` 只是
   health-check 后 re-exec 自己。我们靠 `runner` 的进程树回收(POSIX 进程组 /
   Windows `taskkill /T`)保证不留下孤儿;但如果同时跑多个 amass,会撞 4000 端口,
   第二个报 "The Amass engine is already running."
2. **它会创建 `$HOME/.config/amass/` 下的配置文件**(即使只是 `-h`)。这是工具自身
   行为,不可关闭。我们用 `-dir <workdir>` 把**图数据库**隔离到一次性目录,
   避免上一次的结果污染下一次(否则"同样的目标跑两次结果不同"—— 那是最难解释的
   一类不可复现)。
3. `-version` 输出在 **stderr**(PD 系工具习惯 stdout,v4/v5 都是 stderr)。我们的
   locate 把两条流合并后再抠版本号,所以不受影响。

优先级为什么比 subfinder 低(85 vs 90)
------------------------------------
Amass 的强项是有状态的图数据库(反复跑会越挖越多),但那需要持久化 `-dir`;
对一个每次扫描都想要一致结果的 ASM 服务,持久状态反而是负担。所以它作为
subfinder 的补充(补漏),而不是主力。
"""

import re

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
class AmassAdapter(BaseAdapter):
    name = "amass"
    capability = Capability.SUBDOMAIN
    route = Route.PASSIVE
    binary = "amass"
    priority = 85
    #: 单次调用上限(1.1.8)。实测:能出结果时 11 秒结束,出不来时一直挂到超时。45 秒是给它一次机会的上限 —— 以前用全局 120 秒,等于每次 Basic 扫描都可能白等两分钟。
    timeout = 45.0
    plans = ("basic", "pro", "ultra")
    install_hint = (
        "install: go install -v github.com/owasp-amass/amass/v4/...@master  (v4) "
        "or v5 from github.com/owasp-amass/amass/v5"
    )

    def _major_version(self) -> int:
        """从 locate 拿到的版本号里取主版本。1 个数字决定用哪套参数。"""
        raw = (self._tool_version or "").strip()
        match = re.match(r"v?(\d+)", raw)
        if match:
            return int(match.group(1))
        # 版本号抠不出来时按 v5 处理(现行 main 分支),并把 `-passive` 附上 ——
        # v5 接受它(只是打个废弃提示),v4 需要它。这样两边都不会错得太离谱。
        return 5

    def _build_argv(self, target, options: AdapterOptions, binary: str, workdir: str):
        major = self._major_version()
        # 单位是分钟:amass 的 `-timeout` 是 "minutes to run without progress before
        # terminating",不是秒。给 2 分钟,足够完成被动枚举;进程级超时另有硬闸。
        minutes = "2"
        if major >= 5:
            argv = [
                binary,
                "enum",
                "-d",
                target,
                # **不要加 `-silent`**(1.1.8 实测)。v5 的 `-silent` 会把唯一的产出
                # ——结尾那段 `Session Scope / FQDN:` 清单—— 也一起吞掉,于是工具
                # 退出码 0、耗时 10 秒、stdout 为空。适配器把它读成"跑了但 0 条",
                # 表现就是"amass 明明就绪却从来不给东西"。不加 `-silent` 时它打
                # 进度条(一行,不含 FQDN,解析器会忽略),最后给出真正的清单。
                "-dir",
                workdir,         # 图数据库隔离:不让上次结果污染本次
                "-timeout",
                minutes,
            ]
        else:
            argv = [
                binary,
                "enum",
                "-passive",      # v4 必须显式声明,否则会做 DNS 校验(打目标 NS)
                "-d",
                target,
                "-nocolor",
                "-dir",
                workdir,
                "-timeout",
                minutes,
            ]
        if options.deep:
            # 递归深度:被动枚举在深度模式下多走两层关联
            argv += ["-max-depth", "4"]
        return argv

    def _collect_output(self, stdout: str, workdir: str) -> str:
        """优先用 stdout;v4 用 `-o` / v5 用 `-oA` 写出的文件作为补充。

        两个版本、两种落盘命名,枚举目录比猜文件名稳。
        """
        chunks = [stdout or ""]
        for suffix in (".txt", ".json"):
            path = parsers.find_output_file(workdir, (suffix,))
            if path and not path.endswith("targets.txt"):
                chunks.append(parsers.read_file_capped(path))
        return "\n".join(chunk for chunk in chunks if chunk)

    def _parse(self, output, target, options: AdapterOptions):
        # amass 的输出里混着分块标题("FQDN:"、"IP:"、"Session Scope")、
        # 进度提示、以及各种资产类型。不做"认格式",只做"认形状":
        # 一行里如果有一个以 .<domain> 结尾的合法 FQDN,它就是一个名字。
        suffix = "." + target
        out = []
        seen: set[str] = set()
        for line in parsers.iter_text_lines(output):
            candidate = parsers.clean_host(line)
            if not candidate:
                # 有的版本把名字和类型写在一起:"api.example.com <- foo"
                for token in line.replace(",", " ").split():
                    host = parsers.clean_host(token)
                    if host and (host == target or host.endswith(suffix)):
                        candidate = host
                        break
            if not candidate or candidate in seen:
                continue
            if candidate != target and not candidate.endswith(suffix):
                continue
            seen.add(candidate)
            out.append(
                AdapterObservation(
                    host=candidate,
                    kind="subdomain",
                    detail={"source": "amass"},
                )
            )
        return out
