"""界面中英文切换(2.1.0)的离线测试。

这层功能没有网络依赖,但跨了三个文件:Python 的元信息、i18n.js 的词表、
index.html 的静态文案。最容易犯的错是"前端换了词表,但某个字面量漏了"或
"HTML 里的中文用词改了,词表 key 却还是旧的"。下面的测试盯着这两个缝。
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import httpx

from app.core import i18n
from app.main import _api_meta, app

STATIC = Path(__file__).resolve().parents[1] / "app" / "static"
CJK = re.compile(r"[\u4e00-\u9fff]")


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


def _english_dict() -> dict[str, str]:
    """从 i18n.js 里取出 `var EN = {...};`。它被写成合法 JSON,所以不必执行 JS。"""
    source = (STATIC / "i18n.js").read_text(encoding="utf-8")
    start = source.index("var EN = ") + len("var EN = ")
    payload, _end = json.JSONDecoder().raw_decode(source[start:])
    assert isinstance(payload, dict)
    return payload


def _html_i18n_keys() -> tuple[list[str], list[str]]:
    """静态元素的 data-i18n 原文(裸属性)与 data-i18n-placeholder 的值。"""
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    texts = []
    for match in re.finditer(r"<([a-zA-Z0-9]+)\b([^>]*)>([^<]*)</\1>", html):
        if re.search(r"(?:^|\s)data-i18n(?:\s|$)", match.group(2)):
            texts.append(match.group(3).strip())
    placeholders = re.findall(r'data-i18n-placeholder="([^"]+)"', html)
    return texts, placeholders


def test_language_normalisation_accepts_region_tags():
    assert i18n.normalize_language("en") == "en"
    assert i18n.normalize_language("EN-us") == "en"
    assert i18n.normalize_language("zh-CN") == "zh"
    # 不认识的偏好回落到既有默认,而不是让只读元信息接口 422。
    assert i18n.normalize_language("fr") == "zh"
    assert i18n.normalize_language(None) == "zh"


def test_api_meta_stays_chinese_by_default():
    meta = _api_meta()
    assert CJK.search(meta.plans[0].title)
    assert meta.depths[0].title == "普通扫描"
    # 老客户端的默认响应不变:不传 lang 与 lang=zh 是同一份。
    assert _api_meta("zh").model_dump() == meta.model_dump()


async def test_api_meta_english_is_complete_and_shapes_are_unchanged():
    async with _client() as client:
        zh = (await client.get("/api/meta")).json()
        response = await client.get("/api/meta", params={"lang": "en"})
    assert response.status_code == 200
    en = response.json()

    assert [p["name"] for p in en["plans"]] == [p["name"] for p in zh["plans"]]
    assert [p["has_active"] for p in en["plans"]] == [p["has_active"] for p in zh["plans"]]
    assert [len(p["features"]) for p in en["plans"]] == [len(p["features"]) for p in zh["plans"]]
    assert {d["name"] for d in en["depths"]} == {d["name"] for d in zh["depths"]}
    assert en["limits"] == zh["limits"]
    assert en["version"] == zh["version"]

    # 计划卡与深度卡的说明全部是英文;不能只翻了标题、正文还挂着中文。
    copy = [p["title"] for p in en["plans"]]
    copy += [p["description"] for p in en["plans"]]
    copy += [line for p in en["plans"] for line in p["features"]]
    copy += [d["title"] for d in en["depths"]]
    copy += [d["description"] for d in en["depths"]]
    copy += [line for d in en["depths"] for line in d["features"] if not re.match(r"^[A-Z0-9_]+ ", line)]
    assert copy
    for line in copy:
        assert not CJK.search(line), line
    assert en["plans"][0]["title"] == "Discovery"
    assert en["depths"][0]["title"] == "Normal scan"


async def test_api_meta_unknown_language_falls_back_to_chinese():
    async with _client() as client:
        response = await client.get("/api/meta", params={"lang": "fr"})
    assert response.status_code == 200
    assert response.json()["plans"][0]["title"] == "发现"


async def test_ui_i18n_script_is_served():
    async with _client() as client:
        response = await client.get("/i18n.js")
    assert response.status_code == 200
    assert "application/javascript" in response.headers["content-type"]
    assert b"ReconifyXI18n" in response.content


def test_every_ui_message_literal_has_an_english_translation():
    """app.js 里每个 `T("…")` 的原文都得在词表中。

    只抓字面量调用：`T(note)` 这类动态文案另在渲染时回退,不在此列。
    缺少翻译不会崩 — 会静默显示中文,那正是这个测试要提前抓住的退化。
    """
    en = _english_dict()
    source = (STATIC / "app.js").read_text(encoding="utf-8")
    literals = []
    for match in re.finditer(r'\bT\(("(?:[^"\\]|\\.)*")', source):
        literals.append(json.loads(match.group(1)))
    assert len(literals) > 300
    missing = sorted({text for text in literals if text not in en})
    assert not missing, missing[:20]
    assert all(en[text].strip() for text in en)


def test_every_static_html_message_has_an_english_translation():
    en = _english_dict()
    texts, placeholders = _html_i18n_keys()
    assert len(texts) >= 15
    missing = [text for text in texts + placeholders if text not in en]
    assert not missing, missing
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert 'id="langBtn"' in html
    # 词典必须在 app.js 之前加载,否则 T() 初始化时还找不到 window.ReconifyXI18n。
    assert html.index("<script src=\"/i18n.js\"></script>") < html.index("<script src=\"/app.js\"></script>")


def test_single_click_language_wiring_is_present():
    source = (STATIC / "app.js").read_text(encoding="utf-8")
    assert "reconifyx.lang" in source
    assert "function switchLanguage" in source
    assert "loadMeta({ keepPlan: true })" in source
    # 元信息请求必须携带当前语言,否则标题翻了、计划卡里的后端文案仍是中文。
    assert "api('/api/meta?lang=' + encodeURIComponent(state.lang))" in source
