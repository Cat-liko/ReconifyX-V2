"""SpiderFoot 的调用契约(1.1.6)。

这个适配器曾经"就绪"但永远跑不完,原因有三层,每层都不会报错:

1. **`-u passive` 不表示被动**。实测它启用 172 个模块(含爬站、端口扫描、真跑
   nmap、DNS 爆破),既慢又把授权闸绕过去了 —— 一个对外声明"一个包都不打目标"的
   适配器在主动扫目标。
2. **`sfp_crt` 慢到毁掉整次调用**。它给 crt.sh 上每张证书单独抓详情,单张 15 秒,
   证书多的域名直接撞 180 秒超时、零产出。用户看到的就是"接不上"。
3. **`-q` 把错误也一起藏掉**。官方说明:`Disable logging. This will also hide
   errors!` —— 那个工具偏偏是最容易静默失败的一个。

所以下面锁死三件事:模块清单显式传入、默认集不含慢模块、日志不压掉。
"""

import pytest
from adapter_helpers import make_settings

from app.services.adapters import runner
from app.services.adapters.base import AdapterOptions, AdapterSkip, Route
from app.services.adapters.registry import all_adapters


def _adapter(**overrides):
    settings = make_settings(**overrides)
    return settings, next(a for a in all_adapters(settings) if a.name == "spiderfoot")


def _argv(adapter, target: str = "example.com"):
    return adapter._build_argv(
        target, AdapterOptions(domain=target), r"C:\sf\sf.py", r"C:\work"
    )


class TestCommandLine:
    def test_modules_are_passed_explicitly(self):
        settings, adapter = _adapter()
        argv = _argv(adapter)

        assert "-m" in argv
        modules = argv[argv.index("-m") + 1]
        assert modules == "sfp_dnsresolve,sfp_hackertarget"

    def test_the_passive_use_case_flag_is_gone(self):
        """`-u passive` 是那条"172 个模块一起上"的命令 —— 不能再出现。"""
        _, adapter = _adapter()

        assert "-u" not in _argv(adapter)

    def test_quiet_is_not_passed(self):
        """`-q` 会把错误也藏掉;日志在 stderr,不压也不会污染解析。"""
        _, adapter = _adapter()

        assert "-q" not in _argv(adapter)

    def test_output_is_json_and_threads_are_bounded(self):
        _, adapter = _adapter()
        argv = _argv(adapter)

        assert argv[argv.index("-o") + 1] == "json"
        assert argv[argv.index("-max-threads") + 1] == "4"

    def test_python_entry_point_comes_first(self, monkeypatch):
        """打包后 sys.executable 是 exe 本身,绝不能出现在 argv[0]。"""
        monkeypatch.setattr(runner, "python_bin", lambda settings=None: r"C:\py\python.exe")
        _, adapter = _adapter()

        assert _argv(adapter)[0] == r"C:\py\python.exe"


class TestDefaultModules:
    def test_default_set_is_fast(self):
        """默认集里不能有慢模块 —— 那正是"接不上"的直接原因。"""
        settings, adapter = _adapter()

        assert "sfp_crt" not in adapter._modules
        assert adapter._modules == ("sfp_dnsresolve", "sfp_hackertarget")

    def test_every_slow_module_is_documented(self):
        """SLOW_MODULES 的每一条都要有一句解释,否则用户只知道"慢"。"""
        from app.services.adapters.spiderfoot_adapter import SpiderfootAdapter

        for name, why in SpiderfootAdapter.SLOW_MODULES.items():
            assert name.startswith("sfp_")
            assert len(why) > 10


class TestRouteHonesty:
    """配了会接触目标的模块,这个适配器就不再是被动的。"""

    def test_default_modules_keep_it_passive(self):
        _, adapter = _adapter()

        assert adapter.route is Route.PASSIVE

    def test_active_module_flips_the_route(self):
        _, adapter = _adapter(SPIDERFOOT_MODULES="sfp_spider")

        assert adapter.route is Route.ACTIVE

    def test_slow_but_passive_module_stays_passive(self):
        """sfp_crt 慢,但它不向目标发包,所以路线仍是 passive。"""
        _, adapter = _adapter(SPIDERFOOT_MODULES="sfp_crt")

        assert adapter.route is Route.PASSIVE

    def test_mixed_modules_flip_to_active(self):
        _, adapter = _adapter(SPIDERFOOT_MODULES="sfp_crt,sfp_portscan_tcp")

        assert adapter.route is Route.ACTIVE


class TestModuleParsing:
    def test_whitespace_and_duplicates_are_normalised(self):
        _, adapter = _adapter(SPIDERFOOT_MODULES=" sfp_crt , sfp_crt,sfp_dnsresolve ")

        assert adapter._modules == ("sfp_crt", "sfp_dnsresolve")

    def test_semicolons_are_accepted(self):
        _, adapter = _adapter(SPIDERFOOT_MODULES="sfp_crt;sfp_dnsresolve")

        assert adapter._modules == ("sfp_crt", "sfp_dnsresolve")

    def test_empty_list_skips_instead_of_running_nothing(self, monkeypatch):
        monkeypatch.setattr(runner, "python_ok", lambda settings=None: True)
        _, adapter = _adapter(SPIDERFOOT_MODULES="")

        with pytest.raises(AdapterSkip) as excinfo:
            adapter._preflight(AdapterOptions(domain="example.com"))

        assert "SPIDERFOOT_MODULES" in str(excinfo.value)


class TestPreflightNote:
    def _row(self):
        from app.services.adapters import preflight

        return preflight.PreflightRow(
            name="spiderfoot", available=True, path=r"C:\sf\sf.py"
        )

    def test_slow_module_is_called_out(self):
        from app.services.adapters import preflight

        settings, _ = _adapter(SPIDERFOOT_MODULES="sfp_crt,sfp_dnsresolve")

        note = preflight._depth_note(self._row(), settings)

        assert "crt.sh" in note
        assert "ADAPTER_TIMEOUT_SECONDS" in note

    def test_empty_modules_is_called_out(self):
        from app.services.adapters import preflight

        settings, _ = _adapter(SPIDERFOOT_MODULES="")

        assert "SPIDERFOOT_MODULES" in preflight._depth_note(self._row(), settings)

    def test_active_module_is_called_out(self):
        from app.services.adapters import preflight

        settings, _ = _adapter(SPIDERFOOT_MODULES="sfp_portscan_tcp")

        note = preflight._depth_note(self._row(), settings)

        assert "主动" in note and "授权" in note

    def test_healthy_default_says_nothing(self):
        from app.services.adapters import preflight

        settings, _ = _adapter()

        assert preflight._depth_note(self._row(), settings) == ""
