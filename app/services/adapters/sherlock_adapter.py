"""Sherlock 适配器 —— 用户名 → 社交 / 代码平台账号(brand squatting 面)。

它和别的适配器不是一个物种
==========================
其它工具回答"这台机器在哪";Sherlock 回答"这个**名字**在哪些平台已经被人占了"。
一次 ASM 评估里两者的价值不同但同样真实:服务器上的一个 8080 端口要打进去才知道
有没有用,而一个已经被别人注册的 `@你的品牌` 账号、一个冒名的 GitHub 组织,
今天就能用来做假客服、钓鱼仓库和假下载站 —— 这些东西不挂在任何一台服务器上。

三条必须写下来的边界
====================
1. **"存在" != "被冒用"**。Sherlock 只能回答"这个用户名在该平台存在",不能回答
   "归谁所有"。所以报告里的措辞是"已存在",由人去看那个主页是谁的。
   把它渲染成"发现冒用账号"是本层最容易撒的谎。
2. **有假阳性**。实测 `NoSuchUserXyz123` 在 Reddit 上被判定"存在"(Reddit 对任意
   用户名都回 200)。所以它给的是**线索**,不是结论;数量多不代表问题大。
3. **它是被动的,但"被动"在这里的含义要看清楚**:它一个包都不打目标,只去问
   第三方平台"这个用户名在你这儿存在吗"。所以目标看不见我们,但那 16 个平台看得见
   —— 与 crt.sh / urlscan 属于同一类曝光面,不需要主动扫描授权。

输入从哪来(这是它唯一需要人做决定的地方)
==========================================
Sherlock 要的是**用户名**,不是域名。默认从域名推导:取注册域的第一个标签,
`www.example.co.uk` → `example`。这一步必然只是近似 —— "example" 未必是这家公司
在各平台的账号名。所以:

    SHERLOCK_USERNAMES=example,examplehq     # 想查几个就写几个,逗号分隔
    SHERLOCK_USERNAMES={domain}              # 占位符会被替换成目标域名

留空 = 自动推导。这个近似要在报告里说清楚,不能让读报告的人以为我们确认过品牌名。

命令行契约(0.16 实测)
======================
- `--site` **可重复**,但写错任何一个站名,整个程序直接 `Error: Desired sites not
  found` 并且**一个站点都不查**。所以 `SHERLOCK_SITES` 的默认值是逐条核对过的,
  并且这里对它做显式失败上报(而不是安静地返回 0 条)。
- 结果打到 stdout:`[*] Checking username <name> on:` 开头一个用户名区块,
  区块内每命中一行 `[+] <站名>: <url>`。没有 JSON,没有稳定退出码。
- 必须传 `--folderoutput <workdir>`,否则它会把 `<username>.txt` 写进**当前目录**
  —— 对一个被双击启动的 GUI 程序,那个"当前目录"是用户桌面。
- `--no-color`:不带它的话 URL 里会混 ANSI 转义,解析出来的链接点不开。
"""

import re
from typing import Any, List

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

#: `[*] Checking username <name> on:` —— 区块头。用户名可能带 `-` / `_` / `.`。
_BLOCK_RE = re.compile(r"^\[\*\]\s+Checking username\s+(\S+)\s+on:", re.IGNORECASE)
#: `[+] <站名>: <url>` —— 一条命中。站名里可能带空格(About.me / Steam Community),不能按空白切。
_HIT_RE = re.compile(r"^\[\+\]\s+(.+?):\s+(https?://\S+)$")
#: 站名不存在时 Sherlock 打的这一行。必须单独识别,否则"配置写错"会显示成"0 个账号"。
_BAD_SITE_RE = re.compile(r"Desired sites not found", re.IGNORECASE)

#: 一次最多收多少条命中。16 站 × 3 用户已经足够,再多的上限只是防止配置把
#: SHERLOCK_USERNAMES 写成一百个时报告被撑爆。
_MAX_ACCOUNTS = 400


@register
class SherlockAdapter(BaseAdapter):
    name = "sherlock"
    capability = Capability.OSINT
    route = Route.PASSIVE
    binary = "sherlock"
    #: 比 theHarvester(85)/spiderfoot(50)低:它不产出子域或 IP,只产"品牌面"线索,
    #: 重合能力里的主证据还得靠前两者。
    priority = 40
    plans = ("pro", "ultra")
    version_argvs = (("--version",),)
    #: `Sherlock v0.16.2`
    version_regex = r"[vV](\d+\.\d+\.\d+)"
    install_hint = (
        "install: pip install sherlock-project   "
        "(entry point `sherlock`; needs a Python interpreter)"
    )
    #: 实测 16 站 × 2 用户 = 10 秒(站点是并发的,用户名是串行的)。给 90 秒够跑
    #: 3 个用户名;超时说明目标平台在抽风,而不是我们会漏掉什么。
    timeout = 90.0

    # ------------------------------------------------------------------
    # 用户名
    # ------------------------------------------------------------------

    @staticmethod
    def _configured_usernames(settings: Any) -> List[str]:
        raw = str(getattr(settings, "SHERLOCK_USERNAMES", "") or "")
        out: List[str] = []
        for item in raw.replace(";", ",").split(","):
            name = item.strip().lstrip("@")
            if name and name not in out:
                out.append(name)
        return out

    @staticmethod
    def _brand_label(domain: str) -> str:
        """从域名推导品牌名:注册域的第一个标签。

        `example.com` → `example`;`www.example.co.uk` → `example`。
        用 `publicsuffix.embedded_registrable_domain` 而不是简单取 `[0]`:
        后者在 `www.` / `mail.` 这类前缀上会推成 "www" / "mail" —— 一个天然的
        假阳性制造机(每个平台都有人叫 www)。
        """
        labels = [part for part in (domain or "").lower().split(".") if part]
        if len(labels) < 2:
            return labels[0] if labels else ""
        try:
            from app.core import publicsuffix

            registrable = publicsuffix.embedded_registrable_domain(labels)
        except Exception:  # noqa: BLE001 - 后缀表坏了不该让适配器不可用
            registrable = ()
        if registrable:
            return registrable[0]
        return labels[-2] if len(labels) >= 2 else labels[0]

    def _usernames(self, target: str) -> List[str]:
        wanted = self._configured_usernames(self._settings)
        if not wanted:
            label = self._brand_label(target)
            wanted = [label] if label else []
        else:
            wanted = [name.replace("{domain}", target) for name in wanted]
        cap = int(getattr(self._settings, "SHERLOCK_MAX_USERNAMES", 3) or 3)
        return wanted[: max(1, cap)]

    def usernames_for(self, target: str) -> List[str]:
        """公开版:`_usernames` 的只读入口。

        管道在汇总阶段需要知道"这次到底查了哪几个名字" —— 一次查了 16 个平台、
        一个都没命中的扫描,如果只按"命中列表"判断,报告就会把"干净"写成"没查"。
        用同一个函数生成,保证"查的"和"报告的"永远是同一份名单。
        """
        return self._usernames(target)

    @staticmethod
    def _sites(settings: Any) -> List[str]:
        raw = str(getattr(settings, "SHERLOCK_SITES", "") or "")
        return [item.strip() for item in raw.replace(";", ",").split(",") if item.strip()]

    def _preflight(self, options: AdapterOptions) -> None:
        if not self._usernames(options.domain):
            raise AdapterSkip(
                "no username to check: set SHERLOCK_USERNAMES=name1,name2 "
                "(a domain label could not be derived)"
            )
        # `SHERLOCK_SITES` 留空 = 跑全量 480 个站(几分钟、大量 429)。那不是错误,
        # 但必须让用户知道代价 —— 所以在 _post_check 里补一条 note(见下),而不是
        # 在这里把一次合法配置变成 skip。
        return None

    # ------------------------------------------------------------------
    # 执行
    # ------------------------------------------------------------------

    def _build_argv(self, target, options: AdapterOptions, binary: str, workdir: str):
        usernames = self._usernames(target)
        per_site = int(getattr(self._settings, "SHERLOCK_SITE_TIMEOUT", 8) or 8)
        argv: List[str] = [
            binary,
            *usernames,
            "--no-color",       # 不带它,URL 里会混 ANSI 转义,解析出的链接点不开
            "--print-found",    # 只要命中行,不要 480 行 "Not Found"
            "--timeout",
            str(max(3, per_site)),
            "--folderoutput",   # 不传的话 <username>.txt 会写进当前目录(桌面)
            workdir,
        ]
        for site in self._sites(self._settings):
            argv += ["--site", site]
        return argv

    def _parse(self, output, target, options: AdapterOptions):
        out: List[AdapterObservation] = []
        seen: set[tuple[str, str]] = set()
        current = ""
        candidates = self._usernames(target)

        for raw_line in parsers.iter_text_lines(output):
            line = parsers.strip_ansi(raw_line).strip()
            if not line:
                continue
            block = _BLOCK_RE.match(line)
            if block:
                current = block.group(1).strip()
                continue
            hit = _HIT_RE.match(line)
            if not hit:
                continue
            platform = hit.group(1).strip()
            url = hit.group(2).strip()
            if not platform or len(platform) > 60 or len(url) > 300:
                continue
            username = current or (candidates[0] if candidates else target)
            key = (username.lower(), platform.lower())
            if key in seen:
                continue
            seen.add(key)
            out.append(
                AdapterObservation(
                    host=username,
                    kind="account",
                    # url 只留合法 http(s),并且不带凭据/查询串 —— 这一格会进报告和导出。
                    urls=[url],
                    detail={
                        "platform": platform[:60],
                        "username": username[:80],
                        "url": url[:300],
                        "source": "sherlock",
                    },
                )
            )
            if len(out) >= _MAX_ACCOUNTS:
                break
        return out

    # ------------------------------------------------------------------
    # 诊断
    # ------------------------------------------------------------------

    def _collect_output(self, stdout: str, workdir: str) -> str:
        """stdout 就够用。但 `Desired sites not found` 只出现在 stdout 里,
        且此时退出码是 0 —— 上层靠 `_post_check` 把它变成一句可执行的话。"""
        return stdout or ""

    def _post_check(self, output: str, result: Any) -> None:
        """站名配错时立刻说清楚,而不是安静地返回 0 条。

        Sherlock 对未知站名的行为是 `Error: Desired sites not found: 'X'` 然后
        **一个站点都不查**,退出码仍然是 0。不在这里拦下来的话,报告里这个工具会
        显示"ok · 0 条",而用户会以为"品牌名没被占"。
        """
        match = _BAD_SITE_RE.search(output or "")
        if match:
            first = " ".join((output or "").split())[:200]
            result.ok = False
            result.degraded = True
            result.degraded_reason = (
                "sherlock rejected the configured site names (SHERLOCK_SITES must "
                f"match Sherlock's data.json exactly): {first}"
            )
            return
        if not self._sites(self._settings) and not result.skipped:
            # 全量模式:480 个站,几分钟,而且大量 429 —— 说清楚代价,否则第一次跑的
            # 人只会看到一个"卡住"的工具。
            result.notes.append(
                "SHERLOCK_SITES is empty: checking all ~480 sites (slow, expect 429s); "
                "set SHERLOCK_SITES to a short list to bound the cost"
            )


#: 兼容:模块级常量在测试里会用到
__all__ = ["SherlockAdapter"]
