"""nuclei 适配器 —— 只跑"接管 / 错误配置"类模板，不跑漏洞利用。

定位:这是本层**唯一**允许碰漏洞域的工具,而它的边界是刻意的、写死在 argv 里的。

为什么用 nuclei 而不是只用自研接管检测
--------------------------------------
自研 `takeover_service` 的指纹表是手写的(十几家托管商 × 悬空页面特征)。nuclei 的
`http/takeovers/` 目录有**约 100 个模板**,覆盖 AhaSlides / Bitbucket / Cargo /
Cargo Collective / Fly.io … 这些我们不可能自己维护。

所以 Ultra 的策略是**双跑交叉**:
    自研(CNAME × 正文指纹双信号,严控误报) + nuclei(tags=takeover,模板新)

只有自研判 High 才进 `takeover.vulnerable_count`;nuclei 的命中进
`enrichment`,作为"人工复核"的第二来源。理由见 DESIGN.md §6:假阳性是安全工具
最贵的错误,不能因为"另一个工具也说它有问题"就放松双信号门槛。

安全边界(全部写死在代码里,不做成开关)
--------------------------------------
- `-tags takeover`   ← 只跑接管类模板
- `-severity critical,high,medium` ← 不要 info 级(噪音)
- `-etags dos,brute` ← 明确排除破坏性标签
- `-ni`              ← 关掉 interactsh。OOB 回调要把"我们在测这个域"登记到
                       oast.pro 之类的第三方服务器 —— 对一个"检查自家服务器"的
                       工具,这等于把资产信息广播出去
- `-duc`             ← 关掉模板自动更新检查(每轮一次外联)
- **永远不传** `-dast` / `-fuzz`(fuzzing 模板默认就不跑,传了才跑)
- **永远不传** `-code` / `-headless`(代码模板 / 无头浏览器都是另一类风险)
- **永远不传** `-automatic-scan`(它会按 wappalyzer 指纹展开成一大片模板)
- **永远不传** `-interactsh-server` / `-pd` / `-auth`(外联上传)

坑
--
1. 模板必须先装好。`-duc` 会**阻止**自动安装,所以没模板时 nuclei 会报错退出
   → 那是 degraded,原因写在 stderr 里,用户跑一次 `nuclei -ut` 即可。
2. JSON 旗标是 `-jsonl`;`-o` 同时也会往 stdout 写(所以两种都能读到)。
3. `info` 是**内联展开**的(`json:"info,inline"`),所以 `info.severity` 直接在
   顶层同名键上,不是在嵌套对象里。
4. `-or`(omit raw)可显著减小输出:`request`/`response` 原文默认进 JSON。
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

#: 允许的模板标签。改这个列表等于扩大攻击面 —— 想加之前先想清楚。
_ALLOWED_TAGS = "takeover"

#: 明确排除的标签(破坏性 / 暴力)
_EXCLUDED_TAGS = "dos,brute"


@register
class NucleiAdapter(BaseAdapter):
    name = "nuclei"
    capability = Capability.TAKEOVER
    route = Route.ACTIVE
    binary = "nuclei"
    priority = 85
    #: 单次调用上限(1.1.8)。模板多、目标多,给得比其它工具宽。
    timeout = 150.0
    plans = ("ultra",)
    install_hint = (
        "install: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest "
        "&& nuclei -ut   (templates must be present; we disable auto-update)"
    )

    def _build_argv(self, target, options: AdapterOptions, binary: str, workdir: str):
        targets = options.seed_targets()
        list_path = parsers.write_lines(f"{workdir}/targets.txt", targets)
        rate = int(getattr(self._settings, "ADAPTER_ACTIVE_RATE_LIMIT", 50) or 50)
        argv = [
            binary,
            "-l",
            list_path,
            "-jsonl",
            "-silent",
            "-nc",
            "-duc",
            "-or",              # omit raw request/response
            "-tags",
            _ALLOWED_TAGS,
            "-severity",
            "critical,high,medium",
            "-etags",
            _EXCLUDED_TAGS,
            "-ni",              # no interactsh（不向第三方 OOB 服务器登记资产）
            "-timeout",
            "10",
            "-retries",
            "1",
            "-bulk-size",
            "10",
            "-concurrency",
            "5",
        ]
        # 模板库必须显式传给 nuclei。它的默认目录同时受用户配置
        # (`%APPDATA%\nuclei\.templates-config.json`) 影响，便携包换一台机器后
        # 配置里仍可能指向旧路径；只靠启动预检"找到模板"并不代表这次调用会用它们。
        # 找到随包模板就固定用这一份，避免扫描时又去读用户目录或尝试联网更新。
        from app.services.adapters import preflight

        template_dir, non_empty = preflight.find_nuclei_templates(binary)
        if template_dir and non_empty:
            argv += ["-t", template_dir]
        if rate > 0:
            argv += ["-rl", str(rate)]
        return argv

    def _parse(self, output, target, options: AdapterOptions):
        out = []
        seen: set[str] = set()
        for obj in parsers.iter_json_objects(output):
            # info 是内联展开的：severity 可能出现在顶层，也可能只在 info 对象里
            info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
            severity = str(obj.get("severity") or info.get("severity") or "").lower()
            template = str(obj.get("template-id") or "")
            host = parsers.clean_host(
                obj.get("host") or obj.get("matched-at") or obj.get("url") or obj.get("ip")
            )
            if not host:
                continue
            key = f"{host}|{template}"
            if key in seen:
                continue
            seen.add(key)
            name = info.get("name") or ""
            out.append(
                AdapterObservation(
                    host=host,
                    kind="subdomain",
                    detail={
                        "takeover_template": template,
                        "takeover_severity": severity,
                        "takeover_name": str(name)[:120],
                        "matched_at": str(obj.get("matched-at") or obj.get("url") or "")[:300],
                        "source": "nuclei",
                    },
                )
            )
        return out
