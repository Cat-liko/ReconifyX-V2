"""内置骨干源的 429 冷却、取消时的任务收尾、冷却读写不占事件循环。

三条缺陷都属于"看起来在正常工作"的那一类 —— 没有异常、没有红色日志,
只是默默做错事:

S1(内置源冷却只写不读)
    crt.sh / CertSpotter / FOFA 的 429 被写进 `source_state.json`,但冷却过滤只作用于
    `select_sources()` 返回的 12 个冗余源;三个内置源由 `discover` 直接 create_task,
    永远不经过那道闸,于是下一次扫描**照样发请求**。仓库里那条真实运行留下的
    `certspotter` 冷却记录就是这么攒下来的。
    附带同源问题:`_fetch_certspotter` 用 `finalize()` 收尾,丢掉上游的 `Retry-After`;
    `_fetch_crtsh` 对 429 走 `raise_for_status`(detail 变成
    `failed after retries: HTTPStatusError`,既不标限流也进不了冷却)。

S4(取消泄露冗余源任务)
    `extra_tasks` 是裸 `create_task` 存进普通 dict,取消发生在等骨干源的时候
    `_await_extra()` 根本不会执行 —— 12 个任务既没取消也没 await,而
    `async with httpx.AsyncClient` 已经 `aclose()` 了客户端。它们随后在**已关闭的
    客户端**上继续发请求(实测 `RuntimeError: Cannot send a request, as the client
    has been closed.`)。

S5(冷却 IO 阻塞事件循环)
    冷却的读(`describe`)与写(`note_rate_limit`)都是同步文件 IO,6 个源被限流时
    逐个落盘能把 loop 整段堵住两百毫秒,期间 `/scan/{id}` 轮询、`/metrics`、
    `/healthz` 全部停摆。

全部用 stub / monkeypatch,不联网。
"""

import asyncio
import contextlib
import threading

import httpx
import pytest
from adapter_helpers import make_settings

from app.services import basic
from app.services.sources import state
from app.services.sources.base import SourceResult, rate_limited


def cooldown_settings(tmp_path, **overrides):
    """冷却打开、状态文件在 tmp_path 里的 Settings。"""
    base = dict(
        PASSIVE_COOLDOWN_ENABLED=True,
        PASSIVE_STATE_PATH=str(tmp_path / "source_state.json"),
        PASSIVE_COOLDOWN_SECONDS=900.0,
        PASSIVE_COOLDOWN_MAX_SECONDS=21600.0,
    )
    base.update(overrides)
    return make_settings(**base)


def _ok_fetch(name, hosts=()):
    """正常的源:固定返回一批主机名。"""

    async def _fetch(client, domain, settings):
        result = SourceResult(name)
        for host in hosts:
            result.add_host(host)
        return result.finalize(True)

    return _fetch


def _limited_fetch(name, retry_after="600"):
    """回 429 的源替身,返回 (取数函数, 调用计数)。"""
    calls = {"n": 0}

    async def _fetch(client, domain, settings):
        calls["n"] += 1
        resp = httpx.Response(429, headers={"Retry-After": retry_after})
        return rate_limited(SourceResult(name), resp)

    return _fetch, calls


class _OkSource:
    """冗余源替身(与 `select_sources` 返回的对象同构)。"""

    def __init__(self, name, hosts=()):
        self.name = name
        self._hosts = list(hosts)
        self.calls = 0

    async def fetch(self, client, domain, settings):
        self.calls += 1
        result = SourceResult(self.name)
        for host in self._hosts:
            result.add_host(host)
        return result.finalize(True)


def _patch_sources(monkeypatch, sources):
    monkeypatch.setattr(
        basic.passive_sources, "select_sources", lambda settings: (list(sources), [])
    )


# ===========================================================================
# S1:三个内置源也要读冷却
# ===========================================================================


@pytest.mark.parametrize(
    "name,attr",
    [
        ("crt.sh", "_fetch_crtsh"),
        ("certspotter", "_fetch_certspotter"),
        ("fofa", "_fetch_fofa"),
    ],
)
async def test_builtin_source_is_skipped_after_a_429(monkeypatch, tmp_path, name, attr):
    """内置源被限流后,下一轮必须真的不发请求,而且如实标成"跳过",不是失败。

    参数化三个源:任何一个漏掉都会让"冷却"这件事对该源形同不存在。
    """
    settings = cooldown_settings(tmp_path)
    builtin_attrs = {
        "crt.sh": "_fetch_crtsh",
        "certspotter": "_fetch_certspotter",
        "fofa": "_fetch_fofa",
    }
    limited, calls = _limited_fetch(name)
    for other_name, other_attr in builtin_attrs.items():
        if other_attr == attr:
            monkeypatch.setattr(basic, other_attr, limited)
        else:
            monkeypatch.setattr(
                basic, other_attr, _ok_fetch(other_name, ["a.example.com"])
            )
    _patch_sources(monkeypatch, [])

    # 第一轮:真的发了请求,并留下一条冷却记录(这一半以前就是好的)
    await basic.discover("example.com", settings)
    assert calls["n"] == 1
    assert state.cooldown_remaining(settings, name) > 0

    # 第二轮:冷却中 → 一次请求都不许发
    subdomains, _assets, degraded, health, _single = await basic.discover(
        "example.com", settings
    )
    assert calls["n"] == 1, "冷却中的内置源又发了请求(冷却只写不读)"

    row = next(src for src in health if src.name == name)
    assert row.ok is False
    assert row.skipped is True, "冷却中的源必须标成 skipped,不能标成失败"
    assert row.cooldown_seconds > 0
    assert row.detail.startswith("skipped: cooling down")
    assert "failed" not in row.detail

    # 另一半骨干还活着 → 冷却不该把整次扫描降级
    assert degraded is False
    # 其他来源照常供数据
    assert subdomains == ["a.example.com"]


async def test_both_backbones_cooling_is_reported_as_degraded(monkeypatch, tmp_path):
    """两个骨干源都在冷却时,degraded 必须是 True —— 但状态仍是 skipped。

    "跳过"说的是这个源没跑;"降级"说的是这份清单可能严重缺失。两件事都要如实说:
    把 skipped 改写成 ok=False 的失败是错的,但这也不代表结果完整。
    """
    settings = cooldown_settings(tmp_path)
    crtsh, crtsh_calls = _limited_fetch("crt.sh")
    certspotter, certspotter_calls = _limited_fetch("certspotter")
    monkeypatch.setattr(basic, "_fetch_crtsh", crtsh)
    monkeypatch.setattr(basic, "_fetch_certspotter", certspotter)
    monkeypatch.setattr(basic, "_fetch_fofa", _ok_fetch("fofa"))
    _patch_sources(monkeypatch, [])

    await basic.discover("example.com", settings)
    assert crtsh_calls["n"] == 1 and certspotter_calls["n"] == 1

    _subs, _assets, degraded, health, _single = await basic.discover(
        "example.com", settings
    )
    assert crtsh_calls["n"] == 1 and certspotter_calls["n"] == 1
    rows = {src.name: src for src in health}
    assert rows["crt.sh"].skipped is True
    assert rows["certspotter"].skipped is True
    assert degraded is True


async def test_all_builtins_cooling_does_not_look_like_adapter_replacement(
    monkeypatch, tmp_path
):
    """三个内置源全在冷却里 ≠ 被适配器替换。

    早退分支改成"由 `skip_backbone_sources` 决定"之前,这里是靠"一个任务都没起"
    判断的 —— 三个内置源全跳过时会走成 `skipped: replaced by adapter`,
    用户会以为自己配了适配器,而真实原因只是冷却。
    """
    settings = cooldown_settings(tmp_path)
    for name in ("crt.sh", "certspotter", "fofa"):
        state.note_rate_limit(settings, name, 600)

    calls = {"n": 0}

    async def never(client, domain, settings_):
        calls["n"] += 1
        return SourceResult("unreachable").finalize(True)

    monkeypatch.setattr(basic, "_fetch_crtsh", never)
    monkeypatch.setattr(basic, "_fetch_certspotter", never)
    monkeypatch.setattr(basic, "_fetch_fofa", never)
    _patch_sources(monkeypatch, [])

    subdomains, assets, degraded, health, _single = await basic.discover(
        "example.com", settings
    )

    assert calls["n"] == 0
    assert subdomains == [] and assets == []
    rows = {row.name: row for row in health}
    assert set(rows) == {"crt.sh", "certspotter", "fofa"}
    for row in rows.values():
        assert row.skipped is True
        assert row.detail.startswith("skipped: cooling down")
    assert "replaced by adapter" not in " ".join(row.detail for row in health)
    # 两个骨干都没跑 → 清单可能严重缺失,这个信号必须如实给出
    assert degraded is True


async def test_fetch_crtsh_429_is_rate_limited_not_a_retry(monkeypatch, tmp_path):
    """crt.sh 的 429 要标成限流并把 Retry-After 带出来,而不是重试到报错。

    旧路径 `raise_for_status()` + 重试把 detail 变成
    `failed after retries: HTTPStatusError` —— 冷却判据(grep `rate-limited` /
    `retry_after`)认不出来,于是这个源永远进不了冷却。
    """
    settings = cooldown_settings(tmp_path)
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(429, headers={"Retry-After": "1800"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await basic._fetch_crtsh(client, "example.com", settings)

    assert result.health.ok is False
    assert result.retry_after == 1800
    assert result.health.detail == "rate-limited (429, retry after 1800s)"
    assert len(requests) == 1, "429 不该触发重试:上游已经说了'等一会儿'"


async def test_fetch_certspotter_429_keeps_the_upstream_wait(tmp_path):
    """CertSpotter 的 429 必须走 rate_limited —— `finalize()` 会丢掉 Retry-After。"""
    settings = cooldown_settings(tmp_path)

    def handler(request):
        return httpx.Response(429, headers={"Retry-After": "3600"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await basic._fetch_certspotter(client, "example.com", settings)

    assert result.health.ok is False
    assert result.retry_after == 3600
    assert result.health.detail == "rate-limited (429, retry after 3600s)"


# ===========================================================================
# S4:取消 discover() 不许留下残任务
# ===========================================================================


class _SleeperSource:
    """睡很久的冗余源:取消之后它绝不该跑完(跑完说明它在已关闭的客户端上继续活)。"""

    name = "wayback"

    def __init__(self, started, finished):
        self._started = started
        self._finished = finished

    async def fetch(self, client, domain, settings):
        self._started.set()
        try:
            await asyncio.sleep(30)
            self._finished.append(client.is_closed)
        except asyncio.CancelledError:
            raise
        return SourceResult(self.name).finalize(True)


@contextlib.contextmanager
def _no_leftover_tasks(before):
    """断言退出时没有新任务还在跑。``before`` 是测试开始前的任务快照。"""
    yield
    leftover = asyncio.all_tasks() - before - {asyncio.current_task()}
    assert not leftover, f"取消后仍有任务在跑:{leftover}"


async def test_cancel_while_waiting_for_backbone_leaves_no_task_running(
    monkeypatch, tmp_path
):
    """取消发生在 `await gather(*legacy_tasks)` 期间:冗余源任务必须被取消并等完。

    旧实现的 `_await_extra()` 在这条路径上根本不会执行,12 个冗余源任务游离在
    所有 gather/wait 之外,而 `async with httpx.AsyncClient` 紧接着就 aclose 了。
    """
    settings = cooldown_settings(tmp_path)
    started = asyncio.Event()
    finished: list = []

    async def slow_crtsh(client, domain, settings_):
        await asyncio.sleep(30)
        return SourceResult("crt.sh").finalize(True)

    monkeypatch.setattr(basic, "_fetch_crtsh", slow_crtsh)
    monkeypatch.setattr(basic, "_fetch_certspotter", _ok_fetch("certspotter"))
    monkeypatch.setattr(basic, "_fetch_fofa", _ok_fetch("fofa"))
    _patch_sources(monkeypatch, [_SleeperSource(started, finished)])

    before = asyncio.all_tasks()
    with _no_leftover_tasks(before):
        task = asyncio.create_task(basic.discover("example.com", settings))
        await asyncio.wait_for(started.wait(), timeout=5)  # 冗余源确实在飞
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    assert finished == [], "被取消的源仍然跑完了 —— 它是在已关闭的客户端上继续活的"


async def test_cancel_while_waiting_for_extra_sources_leaves_no_task_running(
    monkeypatch, tmp_path
):
    """取消发生在 `_await_extra()` 的共享预算等待里:同一套收尾必须生效。"""
    settings = cooldown_settings(tmp_path)
    started = asyncio.Event()
    finished: list = []

    monkeypatch.setattr(basic, "_fetch_crtsh", _ok_fetch("crt.sh", ["a.example.com"]))
    monkeypatch.setattr(basic, "_fetch_certspotter", _ok_fetch("certspotter"))
    monkeypatch.setattr(basic, "_fetch_fofa", _ok_fetch("fofa"))
    _patch_sources(monkeypatch, [_SleeperSource(started, finished)])

    before = asyncio.all_tasks()
    with _no_leftover_tasks(before):
        task = asyncio.create_task(basic.discover("example.com", settings))
        await asyncio.wait_for(started.wait(), timeout=5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    assert finished == []


# ===========================================================================
# S5:冷却状态的读/写不进事件循环,且 N 个源只落一次盘
# ===========================================================================


class _Spy:
    """记录 state.load / state.save 的调用线程与次数。"""

    def __init__(self, monkeypatch):
        self.calls: list = []
        self.loop_thread = threading.get_ident()
        self._load = state.load
        self._save = state.save
        self._monkeypatch = monkeypatch

    def install(self):
        def load(settings):
            self.calls.append(("load", threading.get_ident()))
            return self._load(settings)

        def save(settings, data):
            self.calls.append(("save", threading.get_ident(), len(data)))
            return self._save(settings, data)

        self._monkeypatch.setattr(state, "load", load)
        self._monkeypatch.setattr(state, "save", save)
        return self

    def of(self, kind):
        return [call for call in self.calls if call[0] == kind]


async def test_many_rate_limits_are_written_once_and_off_the_loop(monkeypatch, tmp_path):
    """6 个源同时被限流 → 只落一次盘,而且读/写都不在事件循环线程上。

    为什么断言线程:这是"事件循环没有被同步文件 IO 占用"唯一可靠、且不依赖
    计时的证据(计时断言在 CI 上必然抖动)。Windows 上单次 15-25ms 的
    mkstemp+os.replace 乘以 6 就是实测的 219ms 停摆。
    """
    settings = cooldown_settings(tmp_path)
    monkeypatch.setattr(basic, "_fetch_crtsh", _ok_fetch("crt.sh", ["a.example.com"]))
    monkeypatch.setattr(basic, "_fetch_certspotter", _ok_fetch("certspotter"))
    monkeypatch.setattr(basic, "_fetch_fofa", _ok_fetch("fofa"))
    limited = [_OkSource(f"src{i}") for i in range(6)]
    for src in limited:
        src.fetch = _limited_fetch(src.name)[0]
    _patch_sources(monkeypatch, limited)

    spy = _Spy(monkeypatch).install()
    await basic.discover("example.com", settings)

    saves = spy.of("save")
    assert len(saves) == 1, f"6 个源被限流应只落一次盘,实际 {len(saves)} 次"
    assert saves[0][2] == 6  # 六条记录在一次写入里
    # 一次扫描只有两次读:开头那份冷却快照 + 批量写内部那一次"读-改-写"
    assert len(spy.of("load")) == 2
    for call in spy.calls:
        assert call[1] != spy.loop_thread, f"冷却状态 IO 跑在事件循环线程上:{call}"

    # 批量写没有丢掉语义:六个源都真的进了冷却
    for src in limited:
        assert state.cooldown_remaining(settings, src.name) > 0


async def test_no_rate_limit_means_no_state_write(monkeypatch, tmp_path):
    """没有被限流的源时连状态文件都不该碰 —— 常态扫描不该有磁盘抖动。

    读还是有一次(必须知道谁在冷却),但写必须是零次。
    """
    settings = cooldown_settings(tmp_path)
    monkeypatch.setattr(basic, "_fetch_crtsh", _ok_fetch("crt.sh", ["a.example.com"]))
    monkeypatch.setattr(basic, "_fetch_certspotter", _ok_fetch("certspotter"))
    monkeypatch.setattr(basic, "_fetch_fofa", _ok_fetch("fofa"))
    _patch_sources(monkeypatch, [_OkSource("otx", ["b.example.com"])])

    spy = _Spy(monkeypatch).install()
    await basic.discover("example.com", settings)

    assert spy.of("save") == []
    assert len(spy.of("load")) == 1
    assert not (tmp_path / "source_state.json").exists()
