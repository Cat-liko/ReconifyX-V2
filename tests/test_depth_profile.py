"""扫描深度档位(1.1.10):配置副本、键的分隔、以及 UI/API 契约。

这一层最容易出的错不是"数字算错了",而是**串档**:
  - 深度扫描改了进程级 settings,另一个正在跑的普通扫描跟着变深;
  - 深度扫描命中普通档的缓存,秒返回一份只解析了 1200 个名字的结果;
  - 报告里写着 deep,实际按普通档跑。

所以下面的用例大多在测"边界",而不是测算术:
  1) `apply` 返回副本、基座不动、普通档是同一个对象;
  2) `max(当前, 深度值)` 语义(用户在 .env 里调更狠时不被按回去);
  3) 缓存键 / 任务键 / 展示名带上深度,普通档保持与 1.1.9 完全一致的键;
  4) 两条管线跑完,**真正传给采集层的那份 settings** 是深度档的副本。
"""

import asyncio

import httpx
import pytest

import app.main as main
import app.services.basic as basic
from app.core import depth
from app.core.config import get_settings
from app.main import _plan_cache_key, _plan_display, _plan_key, app
from app.schemas.scan import ScanJobCreate


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


# ==================== 档位名归一 ====================


@pytest.mark.parametrize(
    "raw,expect",
    [
        (None, "normal"),
        ("", "normal"),
        ("auto", "normal"),
        ("DEFAULT", "normal"),
        ("normal", "normal"),
        ("Normal", "normal"),
        ("deep", "deep"),
        ("  DEEP  ", "deep"),
    ],
)
def test_normalize_accepts_known_forms(raw, expect):
    assert depth.normalize(raw) == expect


@pytest.mark.parametrize("bad", ["dep", "deeper", "深度", 1, ["deep"]])
def test_normalize_rejects_unknown_values(bad):
    """非法档位必须报错,不能静默降级成普通档。

    静默降级的后果是"我明明点了深度扫描,报告里写着 normal,而且确实没多查到东西"
    —— 用户据此会得出"深度扫描没用"的结论,而真相是参数拼错了。
    """
    with pytest.raises(ValueError):
        depth.normalize(bad)


# ==================== 配置副本 ====================


def test_apply_normal_returns_the_same_object():
    """普通档零成本:不做深拷贝,行为与 1.1.9 逐字节一致。"""
    base = get_settings()
    assert depth.apply(base, "normal") is base
    assert depth.apply(base, None) is base


def test_apply_deep_returns_a_copy_and_leaves_the_base_alone():
    base = get_settings()
    before = base.INVENTORY_MAX_RESOLVE
    deep_cfg = depth.apply(base, "deep")

    assert deep_cfg is not base
    assert deep_cfg.INVENTORY_MAX_RESOLVE == base.DEPTH_DEEP_MAX_RESOLVE
    assert deep_cfg.DEEP_MAX_BANNER_HOSTS == base.DEPTH_DEEP_MAX_BANNER_HOSTS
    assert deep_cfg.SCAN_DEPTH == "deep"
    # 基座不能被改动 —— 否则并发跑着的另一轮扫描会跟着变深
    assert base.INVENTORY_MAX_RESOLVE == before
    assert base.SCAN_DEPTH == "normal"
    assert depth.depth_of(base) == "normal"
    assert depth.depth_of(deep_cfg) == "deep"


def test_deep_never_lowers_a_value_the_operator_already_raised(monkeypatch):
    """深度档只"放大",不定值。

    运维如果已经把 INVENTORY_MAX_RESOLVE 调到 9000(他的机器扛得住),切深度档
    不该把它按回 5000 —— 否则"我已经调过了"这个事实就消失了,而且扫描反而变浅。
    """
    base = get_settings()
    monkeypatch.setattr(base, "INVENTORY_MAX_RESOLVE", 9000, raising=False)
    deep_cfg = depth.apply(base, "deep")
    assert deep_cfg.INVENTORY_MAX_RESOLVE == 9000


def test_unknown_keys_in_overrides_are_skipped(monkeypatch):
    """`.env` 与代码版本不匹配时(缺 DEPTH_DEEP_* 字段)不能整次扫描失败。"""
    base = get_settings()
    monkeypatch.delattr(base, "DEPTH_DEEP_MAX_PTR", raising=False)
    rows = depth.overrides(base, "deep")
    assert "DEEP_MAX_PTR" not in rows
    assert "INVENTORY_MAX_RESOLVE" in rows


def test_changes_and_note_describe_the_real_numbers():
    base = get_settings()
    lines = depth.changes(base, "deep")
    assert any("INVENTORY_MAX_RESOLVE" in line for line in lines)
    assert any("→" in line for line in lines)

    text = depth.note(base, "deep")
    assert "Deep scan" in text
    assert str(base.DEPTH_DEEP_MAX_RESOLVE) in text
    # 普通档不解释自己:每份报告都带一句"我是普通扫描"只会让人跳过所有说明
    assert depth.note(base, "normal") == ""


def test_note_warns_when_the_deep_layer_kill_switch_is_off(monkeypatch):
    """总闸关着时深度档只剩"预算放大",必须写出来。

    否则读报告的人会以为"深度扫描都跑了还是没有型号",而真相是横幅/SNMP 一项都没跑。
    """
    base = get_settings()
    monkeypatch.setattr(base, "DEEP_SCAN_ENABLED", False, raising=False)
    text = depth.note(base, "deep")
    assert "DEEP_SCAN_ENABLED=false" in text


def test_describe_exposes_two_levels_with_real_deltas():
    rows = depth.describe(get_settings())
    assert [r["name"] for r in rows] == ["normal", "deep"]
    deep = rows[1]
    assert deep["title"] == "深度扫描"
    assert any("INVENTORY_MAX_RESOLVE" in f for f in deep["features"])
    # 普通档不该列"变更"(它什么都没改)
    assert rows[0]["features"]


# ==================== 键与展示名 ====================


def test_cache_and_plan_keys_stay_identical_for_normal_depth():
    """普通档的键必须与 1.1.9 **完全一致**,否则升级后旧缓存与历史基线全失效。"""
    assert _plan_cache_key("example.com", "basic") == "example.com"
    assert _plan_cache_key("example.com", "pro") == "pro::example.com"
    assert _plan_cache_key("example.com", "pro", None, "normal") == "pro::example.com"
    assert _plan_key("pro") == "pro"
    assert _plan_key("pro", None, "normal") == "pro"


def test_deep_depth_gets_its_own_keys():
    """深度档与普通档不可共用缓存/历史。

    两边的子域清单可能一模一样,只有清单里 unchecked 的数量不同 —— 共用键的表现是
    "点了深度扫描,秒出结果,清单里还有 3800 个未查",而那正是深度档要解决的问题。
    """
    assert _plan_cache_key("example.com", "pro", None, "deep") == "deep:pro::example.com"
    assert _plan_key("pro", None, "deep") == "pro-deep"


def test_plan_display_understands_multi_tag_keys():
    assert _plan_display("pro") == "Pro"
    assert _plan_display("pro-deep") == "Pro（深度）"
    assert _plan_display("pro-passive") == "Pro（仅被动）"
    # 两个后缀同时出现:1.1.7 的 partition 写法会把它读成"仅主动"(正好说反)
    assert _plan_display("pro-passive-deep") == "Pro（深度 · 仅被动）"
    assert _plan_display("ultra-active") == "Ultra（仅主动）"


# ==================== 请求体校验 ====================


def test_scan_request_accepts_and_normalizes_depth():
    assert ScanJobCreate(domain="example.com", depth="DEEP").depth == "deep"
    assert ScanJobCreate(domain="example.com").depth == "normal"
    assert ScanJobCreate(domain="example.com", depth="").depth == "normal"


def test_scan_request_rejects_unknown_depth():
    with pytest.raises(Exception) as err:
        ScanJobCreate(domain="example.com", depth="dep")
    assert "depth" in str(err.value) or "unsupported" in str(err.value)


async def test_api_rejects_unknown_depth_with_422():
    async with _client() as c:
        r = await c.post("/scan", json={"domain": "example.com", "depth": "dep"})
    assert r.status_code == 422
    assert "depth" in r.text


# ==================== 端到端:真正生效的是哪一份配置 ====================


def _fake_discover_recording(seen):
    """记录"采集层实际收到的那份 settings"。

    `basic.discover(domain, settings)` 是深度档配置副本经过的第一站,所以这里看到
    的东西就是整条管线真正会用的预算 —— 比断言报告字段更有说服力。
    """

    async def fake(domain, cfg, **kwargs):
        seen.append(cfg)
        return [domain], [], False, [], []

    return fake


async def _run_one(client, domain, **body):
    r = await client.post("/scan", json={"domain": domain, "plan": "Basic", **body})
    assert r.status_code == 202, r.text
    accepted = r.json()
    job_id = accepted["job_id"]
    job = None
    for _ in range(300):
        g = await client.get(f"/scan/{job_id}")
        job = g.json()
        if job["status"] in ("completed", "failed"):
            break
        await asyncio.sleep(0.02)
    return accepted, job


async def test_deep_scan_hands_the_enlarged_settings_to_the_pipeline(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(basic, "discover", _fake_discover_recording(seen))
    monkeypatch.setattr(main.settings, "RESULT_DIR", str(tmp_path))
    base = get_settings()

    async with _client() as c:
        accepted_n, job_n = await _run_one(c, "normal.example")
        accepted_d, job_d = await _run_one(c, "deep.example", depth="deep")

    assert job_n["status"] == "completed", job_n
    assert job_d["status"] == "completed", job_d
    assert accepted_n["depth"] == "normal"
    assert accepted_d["depth"] == "deep"
    assert job_d["depth"] == "deep"

    normal_cfg, deep_cfg = seen[0], seen[1]
    assert normal_cfg.INVENTORY_MAX_RESOLVE == base.INVENTORY_MAX_RESOLVE
    assert normal_cfg.DEEP_SCAN_ENABLED == base.DEEP_SCAN_ENABLED
    assert depth.depth_of(normal_cfg) == "normal"

    assert deep_cfg is not base
    assert deep_cfg.INVENTORY_MAX_RESOLVE == base.DEPTH_DEEP_MAX_RESOLVE
    assert deep_cfg.DEEP_MAX_IP_ENRICH == base.DEPTH_DEEP_MAX_IP_ENRICH
    assert depth.depth_of(deep_cfg) == "deep"
    # 全局单例全程没被改过 —— 并发扫描不会互相污染
    assert base.SCAN_DEPTH == "normal"


async def test_deep_and_normal_do_not_share_the_discovery_cache(monkeypatch, tmp_path):
    """先深后普通:第二次必须真的重跑,而不是命中深度档那份缓存。"""
    seen = []
    monkeypatch.setattr(basic, "discover", _fake_discover_recording(seen))
    monkeypatch.setattr(main.settings, "RESULT_DIR", str(tmp_path))

    async with _client() as c:
        await _run_one(c, "cache.example", depth="deep")
        await _run_one(c, "cache.example")  # 普通档:不能命中上面那份

    assert len(seen) == 2
    assert depth.depth_of(seen[0]) == "deep"
    assert depth.depth_of(seen[1]) == "normal"


async def test_scan_payload_carries_depth_and_note(monkeypatch, tmp_path):
    """落盘的那份 JSON 必须能自证按什么力度跑的。"""
    monkeypatch.setattr(basic, "discover", _fake_discover_recording([]))
    monkeypatch.setattr(main.settings, "RESULT_DIR", str(tmp_path))

    async with _client() as c:
        _accepted, job = await _run_one(c, "payload.example", depth="deep")

    from app.core.jobs import job_store

    stored = await job_store.get(job["job_id"])
    assert stored is not None
    payload = main._job_payload(stored)
    assert payload["depth"] == "deep"
    assert "Deep scan" in payload["depth_note"]
    assert payload["plan_key"] == "basic-deep"
    # Markdown 报告里也要有一行(否则归档目录里两份报告长得一样)
    md = main.export_service.render_markdown(payload)
    assert "扫描深度" in md


async def test_meta_exposes_the_two_levels():
    async with _client() as c:
        r = await c.get("/api/meta")
    assert r.status_code == 200
    body = r.json()
    assert [d["name"] for d in body["depths"]] == ["normal", "deep"]
    deep = body["depths"][1]
    assert deep["title"] == "深度扫描"
    assert deep["features"]
    assert body["limits"]["depths"] == ["normal", "deep"]
    assert body["limits"]["deep_inventory_max_resolve"] == get_settings().DEPTH_DEEP_MAX_RESOLVE


async def test_debug_scan_reports_the_depth_it_ran_with(monkeypatch):
    """/debug/scan 的 info 也要带深度 —— 它是脚本最常用的入口。"""
    monkeypatch.setattr(basic, "discover", _fake_discover_recording([]))
    async with _client() as c:
        r = await c.get(
            "/debug/scan",
            params={"domain": "debug.example", "plan": "basic", "depth": "deep"},
        )
    assert r.status_code == 200, r.text
    info = r.json()["info"]
    assert info["depth"] == "deep"
    assert "Deep scan" in info["depth_note"]


async def test_debug_scan_rejects_unknown_depth():
    async with _client() as c:
        r = await c.get("/debug/scan", params={"domain": "example.com", "depth": "dep"})
    assert r.status_code == 400
    assert "depth" in r.text
