"""输出面诚实性:同一件事实不能在 JSON 里说了、在报告里又不说。

1.1.3 给扫描结果加了 ``active_scope`` / ``probe_note`` 两个字段,用来回答
"这一轮到底有没有向目标发包"。JSON 里有、CLI 打印了、WebUI 显示了 —— 但导出的
markdown 报告漏了。后果非常具体:一份"授权闸拦掉了探活"的报告,"存活主机"一栏
是 0,读报告的人得出的结论是"这个域没有活的服务器"。

同类的还有两处:
  - 删除型 ``Set-Cookie``(登出接口的标配)被算成"不安全的 cookie",纯误报;
  - 原子写残留的 ``*.json.tmp`` 永远不被保留期清理,res/ 只增不减。
"""

import time

import httpx
import pytest

from app.core.config import Settings
from app.main import app
from app.services import export_service, headers_service


def _payload(**result_overrides):
    result = {
        "domain": "corp.example.com",
        "total_found": 4,
        "total_live": 0,
        "total_assets": 0,
        "subdomains": ["a.corp.example.com"],
        "live_assets": [],
        "probe_note": "Active probing skipped: not in allowlist",
        "active_scope": {
            "mode": "allowlist",
            "authorized": False,
            "target": "corp.example.com",
            "allowlist": [],
        },
    }
    result.update(result_overrides)
    return {
        "job_id": "abc123",
        "domain": "corp.example.com",
        "plan": "Pro",
        "plan_key": "pro",
        "created_at": "2026-11-29T10:00:00+00:00",
        "finished_at": "2026-11-29T10:00:20+00:00",
        "from_cache": False,
        "degraded": False,
        "sources": [],
        "result": result,
    }


# ---------------------------------------------------------------------------
# 1) 报告必须说明"探活为什么是 0"
# ---------------------------------------------------------------------------


def test_markdown_explains_skipped_probing():
    md = export_service.render_markdown(_payload())
    assert "主动探活" in md
    assert "Active probing skipped" in md
    assert "未授权" in md
    # 概览里仍然是 0 —— 但读者现在知道为什么是 0
    assert "| 存活主机 | 0 |" in md


def test_markdown_reports_the_denial_reason():
    """只说"未授权"而不给依据,读者除了猜没有别的办法。"""
    md = export_service.render_markdown(
        _payload(
            active_scope={
                "mode": "allowlist",
                "authorized": False,
                "target": "corp.example.com",
                "note": "target corp.example.com is not in the active-scan scope",
            }
        )
    )
    assert "未授权原因" in md
    assert "not in the active-scan scope" in md


def test_markdown_falls_back_to_the_enrichment_block():
    """1.1.3 及更早的落盘结果把授权结论记在 enrichment 里,老报告仍要能读。"""
    payload = _payload()
    scope = payload["result"].pop("active_scope")
    payload["result"]["enrichment"] = {"active_scope": scope}

    md = export_service.render_markdown(payload)

    assert "主动扫描授权" in md
    assert "未授权" in md


def test_markdown_survives_a_scan_without_any_scope_record():
    """Basic 结果、或者更早的历史文件:两个位置都没有,就不能崩也不能编。"""
    payload = _payload()
    payload["result"].pop("active_scope")
    payload["result"].pop("probe_note")

    md = export_service.render_markdown(payload)

    assert "主动扫描授权" not in md
    assert "主动探活" not in md


def test_markdown_shows_authorized_scope_too():
    md = export_service.render_markdown(
        _payload(
            probe_note="Full coverage: probed all 14 targets (cap 1000).",
            active_scope={"mode": "allowlist", "authorized": True, "target": "corp.example.com"},
        )
    )
    assert "已授权" in md
    assert "Full coverage" in md


def test_markdown_has_no_scope_lines_for_basic_scans():
    """Basic 结果没有这两块字段,不能凭空长出来两行空话。"""
    payload = _payload()
    payload["result"].pop("probe_note")
    payload["result"].pop("active_scope")
    md = export_service.render_markdown(payload)
    assert "主动探活" not in md
    assert "主动扫描授权" not in md


def test_json_export_carries_the_same_fields():
    """JSON 一直是全的 —— 这条只是防止有人把字段从 payload 里删掉。"""
    import json

    body = json.loads(export_service.render_json(_payload()))
    assert body["result"]["probe_note"]
    assert body["result"]["active_scope"]["authorized"] is False


# ---------------------------------------------------------------------------
# 2) 删除型 Set-Cookie 不该被算成不安全
# ---------------------------------------------------------------------------


def _codes(findings):
    return {finding.code for finding in findings}


def test_cookie_deletion_is_not_a_finding():
    """登出接口就是 `session=; Max-Age=0; Path=/`。浏览器拿到只会删掉它,
    不会保存也不会回传,Secure/HttpOnly/SameSite 全都没有意义。"""
    result = headers_service.analyze(
        "https://example.com/logout",
        {"content-type": "text/html"},
        Settings(),
        ["session=; Max-Age=0; Path=/; HttpOnly"],
    )
    assert not {code for code in _codes(result.findings) if code.startswith("COOKIE")}


def test_cookie_past_expires_is_not_a_finding():
    result = headers_service.analyze(
        "https://example.com/logout",
        {"content-type": "text/html"},
        Settings(),
        ["session=deleted; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/"],
    )
    assert not {code for code in _codes(result.findings) if code.startswith("COOKIE")}


def test_real_insecure_cookie_is_still_flagged():
    """不能把闸开太大:真正该报的会话 cookie 还是要报。"""
    result = headers_service.analyze(
        "https://example.com/",
        {"content-type": "text/html"},
        Settings(),
        ["session=abc123; Path=/; Max-Age=3600"],
    )
    codes = _codes(result.findings)
    assert "COOKIE_NO_SECURE" in codes
    assert "COOKIE_NO_HTTPONLY" in codes
    assert "COOKIE_NO_SAMESITE" in codes


# ---------------------------------------------------------------------------
# 3) 原子写残留的 .json.tmp 要被收拾
# ---------------------------------------------------------------------------


def _names(paths):
    return sorted(path.name for path in paths)


def test_prune_removes_atomic_write_leftovers(tmp_path):
    now = time.time()
    kept = "example.com_basic_20260103_120000_aa11bb22.json"
    old = "example.com_basic_20260101_120000_aa11bb22.json"
    for index, name in enumerate([old, old + ".tmp", kept]):
        path = tmp_path / name
        path.write_text("{}", encoding="utf-8")
        stamp = now - 100 + index
        import os

        os.utime(path, (stamp, stamp))

    removed = export_service.prune_results(tmp_path, keep=1)

    assert _names(removed) == sorted([old, old + ".tmp"])
    assert _names(tmp_path.iterdir()) == [kept]


def test_prune_leaves_user_files_alone(tmp_path):
    """用户自己放进来的文件不碰 —— 结果目录不该由一个扫描工具替他清空。"""
    user = tmp_path / "my-own-notes.json"
    user.write_text("{}", encoding="utf-8")
    for index in range(3):
        name = f"example.com_basic_2026010{index + 1}_120000.json"
        (tmp_path / name).write_text("{}", encoding="utf-8")

    export_service.prune_results(tmp_path, keep=1)

    assert user.exists()


# ---------------------------------------------------------------------------
# 4) HEAD 探活
# ---------------------------------------------------------------------------


async def test_head_on_health_endpoints_works():
    """只发 HEAD 的 uptime 监控 / 负载均衡健康检查非常多。

    当前 FastAPI 版本不再给 GET 路由自动补 HEAD,于是 HEAD /healthz 返回 405 ——
    一个"服务好得很"的进程被监控判成不可用,而 405 看起来还像"路由不存在"。
    """
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        for path in ("/healthz", "/readyz", "/", "/api/meta"):
            response = await client.head(path)
            assert response.status_code == 200, f"HEAD {path} -> {response.status_code}"
        # GET 当然还要能用
        assert (await client.get("/healthz")).status_code == 200


@pytest.mark.parametrize("path", ["/scan/whatever", "/dns"])
async def test_head_does_not_bypass_auth(path, monkeypatch):
    """补 HEAD 不能变成鉴权绕过。"""
    import app.main as main

    monkeypatch.setattr(main.settings, "API_KEY", "s3cret", raising=False)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=main.app), base_url="http://test"
    ) as client:
        assert (await client.head(path)).status_code == 401


# ---------------------------------------------------------------------------
# 5) 1.1.8 的老结果导出必须与升级前逐字节相同
# ---------------------------------------------------------------------------


def test_legacy_payload_export_is_byte_identical():
    """没有 inventory / whois 的 payload,MD 与 CSV 的前 20 列必须一模一样。

    金样 (``tests/fixtures/export_legacy_1_1_8.json``) 是**升级前**的代码渲染出来的。
    这条用例挡的是 1.1.9 最容易犯的错:在概览里无条件加"资产清单 / 识别到型号"两行,
    或者空段也打印小节标题 —— 那会让每一份老报告凭空多出几条零,读者会当成
    "扫过,但这个域什么都没有",而真相是"这一版还没有清单这一层"。
    """
    import csv
    import io
    import json
    from pathlib import Path

    gold = json.loads(
        (Path(__file__).resolve().parent / "fixtures" / "export_legacy_1_1_8.json").read_text(
            encoding="utf-8"
        )
    )["minimal"]

    assert export_service.render_markdown(_payload()) == gold["md"]

    old = list(csv.reader(io.StringIO(gold["csv"][1:])))
    new = list(csv.reader(io.StringIO(export_service.render_csv(_payload())[1:])))
    assert [row[:20] for row in old[1:]] == [row[:20] for row in new[1:]]
    assert all(cell == "" for row in new[1:] for cell in row[20:])

