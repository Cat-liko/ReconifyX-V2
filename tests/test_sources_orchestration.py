"""`basic.discover` 对冗余源的编排:并发、合并、跳过、去噪。

这里测的不是"某个源解析得对不对"(那是 `tests/test_sources_*.py` 的活),而是
**它们怎么被接进发现层** —— 这段接线最容易出的三类事故:

  1. 该跳过的时候没跳过(适配器替换模式下还偷偷发 12 个第三方请求);
  2. 冗余源把不属于目标域的脏主机带进清单(归属校验被绕过);
  3. degraded 被冗余源"救活"了 —— 骨干全挂却报不降级,这是最危险的一种。

三个内置源(_fetch_crtsh / _fetch_certspotter / _fetch_fofa)一律打桩,
因为这一层不该依赖任何真实网络。
"""

import asyncio
import pathlib

import pytest
from adapter_helpers import make_settings

from app.services import basic
from app.services.sources.base import SourceResult


class _FakeSource:
    """最小可用源:返回固定主机集合,记录被调用次数。"""

    def __init__(self, name, hosts=(), *, ok=True, detail="", ip_by_fqdn=None):
        self.name = name
        self._hosts = list(hosts)
        self._ok = ok
        self._detail = detail
        self._ip_by_fqdn = ip_by_fqdn or {}
        self.calls = 0

    async def fetch(self, client, domain, settings):
        self.calls += 1
        result = SourceResult(self.name)
        for host in self._hosts:
            result.add_host(host)
        for host, ip in self._ip_by_fqdn.items():
            result.add_ip(host, ip)
        return result.finalize(self._ok, self._detail)


def _slow_fetch(original, *, delay: float):
    """把一个源的 fetch 换成"先睡一会儿再返回"的版本(只用来验证并发)。

    必须先把**原始绑定方法**抓下来再替换:直接 `src.fetch = wrapper` 之后,
    wrapper 里再 `src.fetch(...)` 就是自己调自己,会变成无限递归。
    """

    async def _fetch(client, domain, settings):
        await asyncio.sleep(delay)
        return await original(client, domain, settings)

    return _fetch


def _stub_legacy(monkeypatch, *, crtsh=(), crtsh_ok=True, certspotter=(), certspotter_ok=True):
    """把三个内置源换成固定返回。"""

    def make(name, hosts, ok=True):
        async def _fetch(client, domain, settings):
            result = SourceResult(name)
            for host in hosts:
                result.add_host(host)
            return result.finalize(ok, "" if ok else "upstream 502")

        return _fetch

    monkeypatch.setattr(basic, "_fetch_crtsh", make("crt.sh", crtsh, crtsh_ok))
    monkeypatch.setattr(basic, "_fetch_certspotter", make("certspotter", certspotter, certspotter_ok))
    monkeypatch.setattr(basic, "_fetch_fofa", make("fofa", (), False))


def _patch_sources(monkeypatch, sources, missing=()):
    monkeypatch.setattr(
        basic.passive_sources,
        "select_sources",
        lambda settings: (list(sources), list(missing)),
    )


async def _discover(settings, **kwargs):
    return await basic.discover("example.com", settings, **kwargs)


class TestOrchestration:
    async def test_extra_sources_are_merged(self, monkeypatch):
        _stub_legacy(monkeypatch, crtsh=["www.example.com"])
        _patch_sources(monkeypatch, [_FakeSource("otx", ["api.example.com"])])

        subdomains, _assets, degraded, sources, *_ = await _discover(make_settings())
        assert subdomains == ["api.example.com", "www.example.com"]
        assert degraded is False
        names = [src.name for src in sources]
        assert "otx" in names

    async def test_extra_sources_run_concurrently(self, monkeypatch):
        """每个源都是"等 I/O"的协程:并发跑的墙钟受最慢的约束,不线性累加。"""
        _stub_legacy(monkeypatch)
        slow = [_FakeSource(f"slow{i}", [f"s{i}.example.com"]) for i in range(6)]

        for src in slow:
            src.fetch = _slow_fetch(src.fetch, delay=0.1)

        _patch_sources(monkeypatch, slow)
        started = asyncio.get_running_loop().time()
        subdomains, _, _, _, *_ = await _discover(make_settings())
        elapsed = asyncio.get_running_loop().time() - started
        assert len(subdomains) == 6
        # 串行会是 0.6s;并发应该接近 0.1s。给足余量避免 CI 抖动。
        assert elapsed < 0.4

    async def test_ownership_filter_applies_to_extra_sources(self, monkeypatch):
        """冗余源是外部输入,不能因为"多"就放松归属校验。"""
        _stub_legacy(monkeypatch, crtsh=["www.example.com"])
        _patch_sources(
            monkeypatch,
            [_FakeSource("rapiddns", ["api.example.com", "evil.com", "badexample.com"])],
        )
        subdomains, _, _, _, *_ = await _discover(make_settings())
        assert subdomains == ["api.example.com", "www.example.com"]

    async def test_skipped_mode_makes_no_requests(self, monkeypatch):
        """适配器替换模式:不仅跳过内置源,也一个冗余源都不跑。"""
        _stub_legacy(monkeypatch)
        spare = _FakeSource("otx", ["api.example.com"])
        _patch_sources(monkeypatch, [spare])

        subdomains, assets, degraded, sources, *_ = await _discover(
            make_settings(), skip_backbone_sources=True
        )
        assert spare.calls == 0
        assert subdomains == [] and assets == []
        assert degraded is False
        assert "replaced" in sources[0].detail


class TestDegradedSemantics:
    async def test_secondary_sources_do_not_clear_degraded(self, monkeypatch):
        """骨干全挂 = 覆盖可能严重缺失。10 个窄源找到了东西也不改这个结论。"""
        _stub_legacy(monkeypatch, crtsh_ok=False, certspotter_ok=False)
        _patch_sources(
            monkeypatch,
            [
                _FakeSource("otx", ["a.example.com"]),
                _FakeSource("urlscan", ["b.example.com"]),
                _FakeSource("wayback", ["c.example.com"]),
            ],
        )
        subdomains, _, degraded, _, *_ = await _discover(make_settings())
        assert len(subdomains) == 3
        assert degraded is True

    async def test_one_backbone_alive_is_not_degraded(self, monkeypatch):
        _stub_legacy(monkeypatch, crtsh_ok=False, certspotter=["www.example.com"])
        _patch_sources(monkeypatch, [])
        _, _, degraded, _, *_ = await _discover(make_settings())
        assert degraded is False

    async def test_failed_extra_source_does_not_affect_degraded(self, monkeypatch):
        _stub_legacy(monkeypatch, crtsh=["www.example.com"])
        _patch_sources(monkeypatch, [_FakeSource("anubis", ok=False, detail="Timeout")])
        _, _, degraded, sources, *_ = await _discover(make_settings())
        assert degraded is False
        anubis = next(src for src in sources if src.name == "anubis")
        assert anubis.ok is False and anubis.detail == "Timeout"


class TestBudget:
    async def test_hanging_source_is_cut_by_shared_budget(self, monkeypatch):
        """一个滴数据的源不该把一次 Basic 从秒级拖到几十秒。"""
        _stub_legacy(monkeypatch, crtsh=["www.example.com"])
        hang = _FakeSource("hang", [])

        async def forever(client, domain, settings):
            await asyncio.sleep(30)
            return SourceResult("hang")

        hang.fetch = forever
        _patch_sources(monkeypatch, [hang])

        started = asyncio.get_running_loop().time()
        subdomains, _, degraded, sources, *_ = await _discover(
            make_settings(PASSIVE_EXTRA_BUDGET_SECONDS=0.2)
        )
        elapsed = asyncio.get_running_loop().time() - started

        assert "www.example.com" in subdomains      # 骨干结果照常可用
        assert degraded is False
        health = next(src for src in sources if src.name == "hang")
        assert health.ok is False
        assert "timed out after" in health.detail
        assert "shared budget" in health.detail
        assert elapsed < 3          # 预算是 0.2s,余量给 CI


class TestObservability:
    async def test_unique_contribution_is_reported(self, monkeypatch):
        """每个源独有的贡献必须能被读出来 —— 否则没人敢删任何源。"""
        _stub_legacy(monkeypatch, crtsh=["www.example.com", "shared.example.com"])
        _patch_sources(
            monkeypatch,
            [
                _FakeSource("otx", ["shared.example.com", "only-otx.example.com"]),
                _FakeSource("urlscan", ["shared.example.com"]),
            ],
        )
        _, _, _, sources, *_ = await _discover(make_settings())
        by_name = {src.name: src for src in sources}
        assert "1 host(s) no other source had" in by_name["otx"].detail
        # urlscan 与别人完全重合 → 不应声称有独有贡献
        assert "no other source" not in by_name["urlscan"].detail

    async def test_missing_key_is_reported_as_skipped(self, monkeypatch):
        _stub_legacy(monkeypatch, crtsh=["www.example.com"])
        _patch_sources(
            monkeypatch,
            [_FakeSource("otx", ["api.example.com"])],
            missing=[("virustotal", "requires VIRUSTOTAL_API_KEY (not configured)")],
        )
        _, _, _, sources, *_ = await _discover(make_settings())
        vt = next(src for src in sources if src.name == "virustotal")
        assert vt.ok is False
        assert vt.detail.startswith("skipped: requires VIRUSTOTAL_API_KEY")

    async def test_ip_metadata_from_extra_sources_becomes_assets(self, monkeypatch):
        _stub_legacy(monkeypatch, crtsh=["www.example.com"])
        source = _FakeSource(
            "hackertarget", ["api.example.com"], ip_by_fqdn={"api.example.com": "192.0.2.10"}
        )
        _patch_sources(monkeypatch, [source])
        _, assets, _, _, *_ = await _discover(make_settings())
        assert any(rec.ip == "192.0.2.10" and "api.example.com" in rec.hostnames for rec in assets)


def test_every_source_file_is_imported():
    """目录里有 `foo.py`,就必须在 `sources/__init__.py` 里被 import。

    这条测试守的是"静默失效"这一类中最刁钻的一种:新写了一个源、忘了加到
    import 清单,于是它**永远不跑**,而没有任何东西会报错。

    为什么不用 pkgutil 自动发现省掉这份清单:PyInstaller 的 PYZ 归档里
    `pkgutil.iter_modules` 扫不到模块名,自动发现的版本在源码里正常、在打包出来的
    exe 里一个源都没有(实际踩到过)。显式 import + 这条测试,两头都安全。
    """
    import app.services.sources as pkg

    directory = pathlib.Path(pkg.__file__).parent
    files = {
        path.stem
        for path in directory.glob("*.py")
        if not path.stem.startswith("_") and path.stem != "base"
    }
    imported = set(pkg.__all__)
    assert files, "没有找到任何源文件,说明测试本身走错了目录"
    assert files <= imported, f"这些源文件没有被 import:{sorted(files - imported)}"


class TestConfigGate:
    @pytest.mark.parametrize("raw,expected", [("none", 0), ("-", 0), ("off", 0)])
    async def test_none_disables_every_extra_source(self, raw, expected):
        from app.services import sources as passive_sources

        settings = make_settings(PASSIVE_EXTRA_SOURCES=raw)
        chosen, missing = passive_sources.select_sources(settings)
        assert len(chosen) == expected
        assert missing == []

    async def test_auto_skips_sources_without_keys(self):
        from app.services import sources as passive_sources

        settings = make_settings(PASSIVE_EXTRA_SOURCES="auto")
        chosen, missing = passive_sources.select_sources(settings)
        names = {src.name for src in chosen}
        # 没配 key 的源在 auto 模式下静默不出现(那不是错误)
        assert "virustotal" not in names
        assert missing == []
        # 免 key 的源应该在
        assert "urlscan" in names
        # 确定性不可用的源默认不跑(它们只会给每次扫描留一条红色 health)
        assert "anubis" not in names
        assert "otx" not in names

    async def test_naming_a_default_off_source_enables_it(self):
        """`default_enabled=False` 只是"默认不跑",不是"永远不能跑"。"""
        from app.services import sources as passive_sources

        settings = make_settings(PASSIVE_EXTRA_SOURCES="anubis")
        chosen, missing = passive_sources.select_sources(settings)
        assert [src.name for src in chosen] == ["anubis"]
        assert missing == []

    async def test_naming_a_keyed_source_without_key_reports_it(self):
        from app.services import sources as passive_sources

        settings = make_settings(PASSIVE_EXTRA_SOURCES="otx")
        chosen, missing = passive_sources.select_sources(settings)
        assert chosen == []
        assert missing and missing[0][0] == "otx"
        assert "OTX_API_KEY" in missing[0][1]

    async def test_explicit_list_reports_missing_keys(self):
        from app.services import sources as passive_sources

        settings = make_settings(PASSIVE_EXTRA_SOURCES="virustotal,urlscan")
        chosen, missing = passive_sources.select_sources(settings)
        assert [src.name for src in chosen] == ["urlscan"]
        assert [name for name, _reason in missing] == ["virustotal"]
