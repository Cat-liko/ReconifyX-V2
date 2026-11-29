"""请求守卫与指标暴露面的硬化。

这里守三件真实发生过的事:

  1. ``API_KEY`` 含非 ASCII 字符时,``hmac.compare_digest`` 抛 TypeError,
     于是**每一个**受保护端点都返回 500 —— 服务看起来活着(健康检查不走鉴权),
     但 API 全坏,连正确 key 也是 500;
  2. 只读轮询和"发起扫描"抢同一个令牌桶,批量模式把成功的扫描显示成失败;
  3. ``/metrics`` 用原始 URL path 当标签,任何人能用随机路径把内存和抓取响应撑爆。
"""

import httpx
import pytest

import app.main as main
from app.core.guards import api_key_ok, requires_guard, requires_rate_limit
from app.core.metrics import _MAX_SERIES_PER_METRIC, METRICS, Metrics, normalize_path


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test")


# ---------------------------------------------------------------------------
# 1) 非 ASCII 的 API Key
# ---------------------------------------------------------------------------


def test_non_ascii_key_is_rejected_at_startup():
    """非 ASCII 的 key 根本没法在 HTTP 头上传递,必须在启动时拒绝。

    上一版的行为是:``hmac.compare_digest`` 对非 ASCII **str** 抛 TypeError →
    每个受保护端点 500,而 /healthz 正常,于是服务看着"活着但 API 全坏"。
    """
    from pydantic import ValidationError

    from app.core.config import Settings

    with pytest.raises(ValidationError) as info:
        Settings(API_KEY="密钥")
    assert "API_KEY" in str(info.value)
    # ASCII 的随机串照常接受
    assert Settings(API_KEY="a1b2c3d4e5f6").API_KEY == "a1b2c3d4e5f6"


def test_non_ascii_provided_value_returns_false():
    """非 ASCII 的**入参**必须返回 False,不能抛异常。

    这是旧代码 500 的根因:``hmac.compare_digest`` 对非 ASCII 的 str 抛 TypeError。
    编码成 bytes 之后,任何字节序列都只是"不相等"。
    """
    assert api_key_ok("s3cret", "密钥") is False
    assert api_key_ok("密钥", "密钥") is True  # 配置层会在启动时拒绝它,但函数本身不该崩


async def test_raw_non_ascii_header_is_401_not_500(monkeypatch):
    """客户端确实可以发非 ASCII 头字节(服务端按 latin-1 解出非 ASCII str)。

    旧代码在这里抛 TypeError → 500。现在必须是 401:拒绝,但不是崩。
    """
    monkeypatch.setattr(main.settings, "API_KEY", "s3cret", raising=False)
    async with _client() as c:
        right = await c.get("/scan/abc", headers={"X-API-Key": "s3cret"})
        # 直接给字节:绕过 httpx 的 header 编码,模拟 curl 发原始字节
        weird = await c.get(
            "/scan/abc", headers=[(b"X-API-Key", "密钥".encode("utf-8"))]
        )
    assert right.status_code == 404
    assert weird.status_code == 401


# ---------------------------------------------------------------------------
# 2) 限流只管"真会干活"的调用
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path,method,expected",
    [
        # 发起扫描:扣令牌
        ("/scan", "POST", True),
        ("/scan/batch", "POST", True),
        # 只读轮询 / 导出 / 历史列表:不扣
        ("/scan/abc123", "GET", False),
        ("/scan/abc123/export", "GET", False),
        ("/scan/abc123/diff", "GET", False),
        ("/history", "GET", False),
        # 会真干活的 GET:扣
        ("/dns", "GET", True),
        ("/debug/scan", "GET", True),
        # 完全不在守卫范围内
        ("/healthz", "GET", False),
        ("/metrics", "GET", False),
    ],
)
def test_rate_limit_scope(path, method, expected):
    assert requires_rate_limit(path, method) is expected


def test_auth_still_covers_read_only_paths():
    """限流放宽了,鉴权没有:能读到资产清单和能让你去扫一个域名,都要挡。"""
    assert requires_guard("/scan/abc123") is True
    assert requires_guard("/scan/abc123/export") is True
    assert requires_guard("/history") is True


# ---------------------------------------------------------------------------
# 3) 指标标签有界
# ---------------------------------------------------------------------------


def test_opaque_ids_collapse_to_one_series():
    """``/scan/<job_id>`` 只能占一条序列,不能一个 job 一条。"""
    assert normalize_path("/scan/9f2c1ab3de44") == "/scan/<var>"
    assert normalize_path("/scan/batch") == "/scan/batch"


def test_deep_paths_are_truncated():
    assert normalize_path("/a/b/c/d/e/f") == "/a/b/c/..."


def test_series_count_is_capped():
    """随机路径洪泛时,新组合并到一条兜底序列,内存不会跟着请求数涨。"""
    metrics = Metrics()
    for index in range(_MAX_SERIES_PER_METRIC + 50):
        metrics.inc("reconifyx_requests_total", path=f"/junk{index}", status="404")
    series = metrics._series["reconifyx_requests_total"]
    assert len(series) == _MAX_SERIES_PER_METRIC + 1  # +1 是那条溢出兜底
    # 数量没丢:总值仍然等于请求数
    assert sum(series.values()) == _MAX_SERIES_PER_METRIC + 50


def test_counter_set_is_absolute_not_cumulative():
    """累计值必须用绝对赋值。用 inc 的话,每抓一次 /metrics 就再加一遍历史总量 ——
    计数器变成"抓取次数 × 真实事件数",rate()/increase() 全失真。"""
    metrics = Metrics()
    for _ in range(3):
        metrics.counter_set("reconifyx_cache_events_total", 5, outcome="fresh")
    assert metrics._series["reconifyx_cache_events_total"]['{outcome="fresh"}'] == 5


async def test_metrics_endpoint_labels_use_route_templates():
    """真实请求打进去之后,标签里不能出现客户端可控的原文。"""
    METRICS.reset()
    async with _client() as c:
        await c.get("/scan/deadbeefdeadbeef")
        await c.get("/junk-does-not-exist")
    rendered = METRICS.render()
    assert "deadbeefdeadbeef" not in rendered
    assert "/scan/{job_id}" in rendered or "/scan/<var>" in rendered
