"""测试夹具:每个用例都从干净的进程状态开始,且绝不触碰真实外网。

业务代码里的 cache / job_store / single-flight 都是进程内单例,测试之间会互相污染:
  - 上一个用例写进缓存,下一个用例的 POST /scan 直接命中 FRESH;
  - 上一个用例留下一个还在飞的 single-flight 任务,它绑在**已经关闭的事件循环**上,
    下一个用例 await 它会直接 RuntimeError("bound to a different event loop")。

因此这里做四件事:
  1) 清空缓存与 job 存储;
  2) 清空 single-flight 的 in-flight 表与后台刷新去重集合;
  3) 把 DNS 情报查询换成固定桩 —— 单元测试不该依赖真实解析器,CI 上也不该有外网;
  4) **关闭外部工具适配层**(1.1.0)。这是整个仓库最重要的一条测试卫生规则:
     否则在装了 subfinder 的开发机上跑 pytest,测试会真的去扫域名。
     适配器自己的测试会针对单个用例重新打开它,并打桩 `runner.execute`。
"""

import pytest

from app.core import cache
from app.schemas.scan import DnsIntel
from app.services.deep import wildcard as deep_wildcard
from app.services.deep.resolve import STATUS_RESOLVED, HostResolution


async def _fake_dns_collect(domain: str, settings) -> DnsIntel:
    """离线桩:固定返回一条 A 记录,让发现层有 dns 字段可断言。"""
    return DnsIntel(domain=domain, a=["192.0.2.1"], ns=["ns1.example.net"], resolved=True)


async def _fake_resolve(hosts, domain, settings, *, budget=None):
    """离线桩:所有主机名都"解析到" 192.0.2.1(TEST-NET-1,永远不可路由)。

    为什么必须有个桩:1.1.9 的资产清单会对发现的每个子域做真实 DNS 查询。
    没有这道桩,任何跑 `scan` 的测试都会去问公网解析器 —— 在 CI 上挂,
    在有网的开发机上"碰巧能过",而那种测试等于没有。
    """
    out = {}
    for host in hosts:
        out[host] = HostResolution(host=host, status=STATUS_RESOLVED, ips=["192.0.2.1"])
    return out, "stubbed resolve (offline)"


async def _fake_ip_intel(ips, settings, *, budget=None):
    """离线桩:不做任何第三方 IP 画像(InternetDB / Team Cymru 都不碰)。"""
    return {}


async def _fake_whois(domain, settings):
    """离线桩:该域名没有注册信息可查(与真实失败区分由 whois 模块自己测试)。"""
    return None


async def _fake_banner_services(ips, ports, settings, *, budget=None):
    """离线桩:横幅抓取会连真实 TCP 端口,测试里一律空手而归。"""
    return {}, ""


async def _fake_snmp(ips, settings, *, budget=None):
    return {}, ""


async def _fake_wildcard_discover(hosts, domain, settings, *, known=None, limit=None):
    """离线桩:2.0 的泛解析探测一律"没有通配区"。

    它同样不能走真网:每个父域 5 次随机 A 查询,而测试里跑的是 example.com 这类
    公网域名 —— 在有网的开发机上"碰巧能过",在 CI 上必挂。需要通配行为的用例
    自己构造 WildcardReport 传给 wildcard.apply(见 tests/test_wildcard.py)。
    """
    return known if known is not None else deep_wildcard.WildcardReport()


@pytest.fixture(autouse=True)
def _clean_process_state(monkeypatch):
    cache._backend._store.clear()
    cache._stats.update({"fresh": 0, "stale": 0, "miss": 0})

    # app.main 持有的是同一个 job_store 实例,清它的内部容器即可
    from app.main import _pipeline_sf, _refreshing, _tasks, job_store, settings

    job_store._jobs.clear()
    job_store._active.clear()
    _refreshing.clear()
    for sf in _pipeline_sf.values():
        sf._inflight.clear()
    _tasks.clear()

    # ---- 适配层:默认全关,离线,不碰任何外部二进制或本地 SQLite ----
    monkeypatch.setattr(settings, "ADAPTERS_ENABLED", False, raising=False)
    monkeypatch.setattr(settings, "ADAPTER_DNS_MEMORY_ENABLED", False, raising=False)
    # 历史库默认关掉(1.1.3)。CLI 现在会自动写扫描快照,如果不关,任何跑 `scan`
    # 的测试都会往仓库里的 data/reconifyx.db 写数据 —— 测试之间互相污染,
    # 而且会在 git status 里留下一串二进制脏文件。需要历史的测试自己开,
    # 并且用 tmp_path 当库文件(见 tests/test_monitor.py)。
    monkeypatch.setattr(settings, "HISTORY_ENABLED", False, raising=False)

    from app.services.adapters import dns_memory, locate

    locate.clear_cache()
    dns_memory.reset_store()

    # 离线:DNS 情报查询一律走桩,避免测试依赖真实 DNS
    monkeypatch.setattr("app.main.dns_service.collect", _fake_dns_collect)

    # 离线:1.1.9 深度情报层的四个出口全部打桩。逐个理由:
    #   resolve_hosts   真实 DNS 查询(5500 个子域会让测试跑几分钟并依赖外网)
    #   ip_intel.collect 真实 HTTPS 到 InternetDB / Team Cymru
    #   whois.lookup    真实 RDAP / whois:43
    #   collect_services / collect_snmp  真实 TCP / UDP 到 192.0.2.1(不可路由,每次都要等超时)
    monkeypatch.setattr("app.services.deep.resolve.resolve_hosts", _fake_resolve)
    monkeypatch.setattr("app.services.deep.ip_intel.collect", _fake_ip_intel)
    monkeypatch.setattr("app.services.deep.whois.lookup", _fake_whois)
    monkeypatch.setattr("app.services.deep.active.collect_services", _fake_banner_services)
    monkeypatch.setattr("app.services.deep.active.collect_snmp", _fake_snmp)
    # 2.0 泛解析探测(100+ 次真实 A 查询,同一类问题)
    monkeypatch.setattr("app.services.deep.wildcard.discover", _fake_wildcard_discover)

    yield

    cache._backend._store.clear()
    locate.clear_cache()
    dns_memory.reset_store()
