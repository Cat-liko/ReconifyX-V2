"""CLI / 监控闭环的行为硬化。

这一组盯的都是"退出码与落盘结果对不上实际发生了什么"的问题 —— 对计划任务来说,
退出码就是唯一的语言,说错一次就等于监控失效:

  - 降级跑被当成基线 → 下一次健康扫描把所有资产报成"新增",--fail-on-new 误回 3;
  - ``--revoke`` 撤到空时静默不写环境变量 → 撤了权还在打目标;
  - ``--no-adapters`` 顺手把 ``--no-sources`` 吞掉 → 以为收窄了暴露面,其实还在打源;
  - ``--json -`` 旁边再导一份文件 → stdout 被人类文案污染,管道解析失败;
  - 默认落盘失败只 warn → "成功"的扫描什么都没写出来;
  - 同一秒跑两次 → 后一份静默覆盖前一份报告。
"""

import json
from pathlib import Path

import pytest

import app.main as app_main
from app.core.config import Settings
from app.main import ScanData
from app.services import export_service, monitor_service
from reconifyx import cli


def _settings(tmp_path, **overrides):
    settings = Settings()
    settings.HISTORY_ENABLED = True
    settings.HISTORY_DB_PATH = str(tmp_path / "history.db")
    settings.HISTORY_MAX_SCANS_PER_DOMAIN = 10
    settings.ADAPTERS_ENABLED = False
    settings.ADAPTER_DNS_MEMORY_ENABLED = False
    settings.RESULT_DIR = str(tmp_path / "res")
    settings.RESULT_MAX_FILES = 0
    for key, value in overrides.items():
        setattr(settings, key, value)
    return settings


def _data(*subdomains: str) -> ScanData:
    return ScanData(
        total_found=len(subdomains),
        subdomains=list(subdomains),
        total_assets=0,
        assets=[],
    )


@pytest.fixture
def scan_env(monkeypatch, tmp_path):
    """把扫描层换成可控序列,每项是 (子域清单, degraded)。"""
    settings = _settings(tmp_path)
    monkeypatch.setattr(app_main, "settings", settings, raising=False)

    queue = [([], False)]
    calls = {"n": 0}

    async def fake_scan(domain, plan, modes=None, depth=None):
        index = min(calls["n"], len(queue) - 1)
        calls["n"] += 1
        subdomains, degraded = queue[index]
        return domain, str(plan).lower(), _data(*subdomains), degraded, []

    monkeypatch.setattr(app_main, "scan_domain", fake_scan)

    def set_results(*rows):
        queue.clear()
        for row in rows:
            if isinstance(row, tuple):
                queue.append(row)
            else:
                queue.append((list(row), False))

    return set_results, settings


# ---------------------------------------------------------------------------
# 1) 降级跑不能当基线
# ---------------------------------------------------------------------------


def test_degraded_scan_is_not_used_as_baseline(scan_env, capsys):
    """健康 → 降级 → 健康,第三次不该报出任何"新增"。

    这是 1.1.4 修的核心问题:降级那次会把它自己的空清单写成最新快照,
    下一次正常扫描拿它当基线,于是"什么都没变"的一天被报成"多了 2 个子域",
    --fail-on-new 返回 3 —— 正好和它对"当前结果"的规则相反。
    """
    set_results, _settings_obj = scan_env
    set_results((["a.example.com", "b.example.com"], False), ([], True),
                (["a.example.com", "b.example.com"], False))

    assert cli.main(["scan", "example.com", "--no-save", "--no-color", "-q"]) == cli.EXIT_OK
    # 降级那一次:显式接受它,否则会根据 degraded 返回 1
    assert (
        cli.main(["scan", "example.com", "--no-save", "--no-color", "-q", "--allow-degraded"])
        == cli.EXIT_OK
    )
    capsys.readouterr()
    code = cli.main(
        ["scan", "example.com", "--no-save", "--no-color", "--fail-on-new"]
    )
    out = capsys.readouterr().out

    assert code == cli.EXIT_OK, "降级快照被当成了基线 → 假新增 → 退出码变成 3"
    assert "新增" not in out
    # 但用户必须知道基线不是紧邻的上一次
    assert "降级" in out and "跳过" in out


def test_history_previous_can_skip_degraded_snapshots(tmp_path):
    """存储层的能力直接测:healthy_only 只认非降级行。"""
    import asyncio

    from app.core.history import HistoryStore

    async def scenario():
        store = HistoryStore(path=str(tmp_path / "h.db"), enabled=True, max_per_domain=10)
        await store.init()
        try:
            for job_id, degraded in (("old", False), ("bad", True)):
                await store.record(
                    {
                        "domain": "example.com",
                        "plan": "basic",
                        "job_id": job_id,
                        "finished_at": 100.0 + (1 if degraded else 0),
                        "degraded": degraded,
                        "subdomains": [] if degraded else ["a.example.com"],
                    }
                )
            any_prev = await store.previous("example.com", "basic", "new")
            healthy = await store.previous("example.com", "basic", "new", healthy_only=True)
            return any_prev, healthy
        finally:
            await store.close()

    any_prev, healthy = asyncio.run(scenario())
    assert any_prev["job_id"] == "bad"       # 不看健康度就是最近那条
    assert healthy["job_id"] == "old"        # 只认健康的


def test_diff_latest_normalises_plan_name(tmp_path):
    """``diff_latest()`` 的默认 plan 必须也能查到数据。

    写库时存的是小写 ``basic``,而它的默认参数以前是展示名 ``Basic`` —— 走默认
    参数调用会一条都查不到,`diff` 永远说"还没有扫描记录",而库里明明有两条。
    """
    import asyncio

    from app.core.history import HistoryStore

    settings = _settings(tmp_path)

    async def seed():
        store = HistoryStore(path=settings.HISTORY_DB_PATH, enabled=True, max_per_domain=10)
        await store.init()
        try:
            for job_id, subs, ts in (("j1", ["a.example.com"], 100.0), ("j2", ["b.example.com"], 200.0)):
                await store.record(
                    {
                        "domain": "example.com",
                        "plan": "basic",   # 小写,和 scan_domain 落库时一致
                        "job_id": job_id,
                        "finished_at": ts,
                        "degraded": False,
                        "subdomains": subs,
                    }
                )
        finally:
            await store.close()

    asyncio.run(seed())
    outcome = asyncio.run(monitor_service.diff_latest("example.com", settings=settings))
    assert outcome.usable == 2
    assert outcome.diff is not None
    assert outcome.diff.new_subdomains == ["b.example.com"]


# ---------------------------------------------------------------------------
# 2) 授权清单:撤到空必须真的撤掉
# ---------------------------------------------------------------------------


def test_revoke_everything_clears_the_allowlist(monkeypatch):
    """撤掉唯一一条授权之后,那个域必须变成"未授权"。

    旧代码在草稿为空时**不写**环境变量,于是 .env 里的旧清单原样保留 ——
    "我把唯一的目标撤权了"变成"还在打它",而报告里还写着"在授权范围内"。
    """
    from app.core.config import get_settings

    monkeypatch.setenv("ADAPTER_ACTIVE_ALLOWLIST", "only.corp.com")
    monkeypatch.setenv("ADAPTER_ACTIVE_ENABLED", "true")
    # get_settings 是 lru_cache:conftest 已经填过一次,这里必须清掉才能读到新环境变量
    get_settings.cache_clear()

    parser = cli.build_parser()
    args = parser.parse_args(["scan", "x.example.com", "--revoke", "only.corp.com"])
    cli._apply_adapter_overrides(args)

    import os

    assert os.environ["ADAPTER_ACTIVE_ALLOWLIST"] == "none"

    from app.services.adapters import scope

    get_settings.cache_clear()
    settings = get_settings()
    assert scope.allowlist(settings) == []
    # `none` 是"显式清空"的约定值,不是笔误 —— 不能出现在 rejected 里
    assert scope.summary(settings)["rejected"] == []
    allowed, reason = scope.active_verdict(settings, "only.corp.com")
    assert allowed is False
    assert reason
    get_settings.cache_clear()


def test_revoke_keeps_the_other_entries(monkeypatch):
    """撤一条留一条是正常的,不能被上面的修正带坏。"""
    from app.core.config import get_settings

    monkeypatch.setenv("ADAPTER_ACTIVE_ALLOWLIST", "keep.corp.com,drop.corp.com")
    get_settings.cache_clear()

    parser = cli.build_parser()
    args = parser.parse_args(["scan", "x.example.com", "--revoke", "drop.corp.com"])
    cli._apply_adapter_overrides(args)

    import os

    assert os.environ["ADAPTER_ACTIVE_ALLOWLIST"] == "keep.corp.com"
    get_settings.cache_clear()


# ---------------------------------------------------------------------------
# 3) --no-sources 不能被 --no-adapters 吞掉
# ---------------------------------------------------------------------------


def test_no_sources_survives_no_adapters(monkeypatch):
    """``--no-sources`` 管的是 12 个被动冗余源,和适配层是两件事。

    旧代码把它写在 ``--no-adapters`` 的 else 分支里,于是两个一起给时后者静默失效,
    用户照着帮助文本想收窄暴露面,实际仍在向 12 个第三方源发请求。
    """
    import os

    # 显式 setenv 而不是 delenv:pytest 的 monkeypatch 只对自己**记录过**的键负责复原,
    # 而 _apply_adapter_overrides 是直接写 os.environ 的 —— 没记录就等于泄漏到下一个
    # 用例(实测会把 ADAPTER_ACTIVE_SCOPE 泄成 off,让后面所有授权用例都判未授权)。
    monkeypatch.setenv("PASSIVE_EXTRA_SOURCES", "auto")
    parser = cli.build_parser()
    args = parser.parse_args(
        ["scan", "x.example.com", "--no-adapters", "--no-sources"]
    )
    cli._apply_adapter_overrides(args)

    assert os.environ["PASSIVE_EXTRA_SOURCES"] == "none"
    assert os.environ["ADAPTERS_ENABLED"] == "false"


def test_scope_off_survives_no_adapters(monkeypatch):
    """``--scope off`` 管的是"允不允许向目标发主动包",不是适配层开关。

    1.1.3 起这道闸覆盖全部出网通道(外部工具 + 自研探活 + TLS + 接管正文抓取),
    所以 ``--no-adapters --scope off`` 的合理预期是"一个主动包都不发"。
    旧代码把授权块写在适配层的 else 分支里 —— 于是 ``--scope off`` 被静默丢掉,
    自研探活照样往目标打,而报告还写着"允许主动扫描"。
    一个安全开关被同一条命令里另一个无关开关默默关掉,是最坏的一类失败。
    """
    import os

    monkeypatch.setenv("ADAPTER_ACTIVE_SCOPE", "allowlist")
    parser = cli.build_parser()
    args = parser.parse_args(["scan", "x.example.com", "--no-adapters", "--scope", "off"])
    cli._apply_adapter_overrides(args)

    assert os.environ["ADAPTER_ACTIVE_SCOPE"] == "off"
    assert os.environ["ADAPTERS_ENABLED"] == "false"


def test_authorize_survives_no_adapters(monkeypatch):
    """``--authorize`` 同理:它决定"许不许打",与"装了哪些工具"无关。"""
    import os

    from app.core.config import get_settings

    monkeypatch.setenv("ADAPTER_ACTIVE_ALLOWLIST", "")
    get_settings.cache_clear()
    parser = cli.build_parser()
    args = parser.parse_args(
        ["scan", "corp.example.com", "--no-adapters", "--authorize", "corp.example.com"]
    )
    cli._apply_adapter_overrides(args)

    assert "corp.example.com" in os.environ["ADAPTER_ACTIVE_ALLOWLIST"]
    assert os.environ["ADAPTERS_ENABLED"] == "false"
    get_settings.cache_clear()


# ---------------------------------------------------------------------------
# 4) stdout 只能放机器可读内容
# ---------------------------------------------------------------------------


def test_stdout_stays_pure_json_when_a_file_is_also_written(scan_env, tmp_path, capsys):
    """``--json - --md report.md``:stdout 必须是可以直接 jq 的纯 JSON。

    以前"已写出 + 路径"那段人类文案也打 stdout,于是管道里多出几行,解析直接失败。
    """
    set_results, _settings_obj = scan_env
    set_results(["a.example.com"])

    report = tmp_path / "report.md"
    code = cli.main(
        ["scan", "example.com", "--json", "-", "--md", str(report), "--no-color"]
    )
    captured = capsys.readouterr()

    assert code == cli.EXIT_OK
    payload = json.loads(captured.out)  # 多一个字符就会抛 JSONDecodeError
    assert payload["domain"] == "example.com"
    assert report.exists()
    # 人类文案还在,只是挪到了 stderr
    assert "已写出" in captured.err


def test_stdout_stays_pure_json_with_deep_intel(monkeypatch, capsys):
    """1.1.9 的「资产清单」「域名注册」也只能进人类摘要,不能混进 ``--json -``。

    新段最容易踩的坑是这个:为了让终端好看,顺手在渲染前 print 一行,
    管道里的 jq 就整段解析失败。JSON 必须一次解析成功,新字段在里面齐全。
    """
    from app.schemas.scan import HostAsset, Inventory, WhoisInfo

    inventory = Inventory(
        total=2,
        rows=[
            HostAsset(
                host="a.example.com",
                status="resolved",
                ips=["192.0.2.1"],
                device_note="没有开放端口证据,未做横幅/SNMP",
            )
        ],
        resolved=1,
        unresolved=1,
        note="showing 1 of 2 row(s)",
    )

    async def fake_scan(domain, plan, modes=None, depth=None):
        data = ScanData(
            total_found=1,
            subdomains=["a.example.com"],
            total_assets=0,
            assets=[],
            inventory=inventory,
            whois=WhoisInfo(
                domain="example.com", registrar="Example Registrar",
                expires_in_days=-1, source="rdap:rdap.verisign.com",
            ),
        )
        return domain, "basic", data, False, []

    monkeypatch.setattr(app_main, "scan_domain", fake_scan)
    code = cli.main(["scan", "example.com", "--json", "-", "--no-save", "--no-color"])
    out = capsys.readouterr().out

    assert code == cli.EXIT_OK
    payload = json.loads(out)  # 整段 stdout 必须能被一次解析
    assert payload["result"]["inventory"]["rows"][0]["host"] == "a.example.com"
    assert payload["result"]["whois"]["registrar"] == "Example Registrar"
    assert "资产清单" not in out  # 人类摘要不能出现在 stdout 上



# ---------------------------------------------------------------------------
# 5) 默认落盘失败不能假装成功
# ---------------------------------------------------------------------------


def test_default_save_failure_is_an_error(scan_env, tmp_path, capsys):
    """默认落盘是承诺过的行为,而且常常是这次运行唯一的产物。

    写不进去还回 0,计划任务拿到的是"报告写好了、没有变化",而磁盘上什么都没有。
    """
    _set_results, settings = scan_env
    settings.RESULT_DIR = str(tmp_path / "res")
    # 让结果目录的父路径是个普通文件 → mkdir 必然失败
    (tmp_path / "res").write_text("not a directory", encoding="utf-8")

    code = cli.main(["scan", "example.com", "--no-color", "-q"])
    err = capsys.readouterr().err

    assert code == cli.EXIT_ERROR
    assert "cannot write" in err


# ---------------------------------------------------------------------------
# 6) 同一秒的两次扫描不能互相覆盖
# ---------------------------------------------------------------------------


def test_report_filename_collision_gets_a_suffix(tmp_path):
    """文件名只精确到秒。两个任务重叠、或失败后立刻重跑,完全会同秒收尾。"""
    existing = tmp_path / "example.com_Pro_20260101_120000.json"
    existing.write_text("{}", encoding="utf-8")

    path = cli._unique_report_path(existing, {"job_id": "cli-abcdef123456"})

    assert path != existing
    assert path.name == "example.com_Pro_20260101_120000_abcdef12.json"
    # 后缀必须是 8 位十六进制,否则保留期清理认不出它
    assert export_service._RESULT_NAME_RE.search(path.name)


def test_repeated_scans_never_overwrite(scan_env, monkeypatch, tmp_path, capsys):
    """把文件名固定成同一个,连跑两次必须留下两份。"""
    _set_results, settings = scan_env
    monkeypatch.setattr(
        export_service, "suggested_filename", lambda payload, fmt: f"fixed.{fmt}"
    )

    assert cli.main(["scan", "example.com", "--no-color", "-q"]) == cli.EXIT_OK
    assert cli.main(["scan", "example.com", "--no-color", "-q"]) == cli.EXIT_OK
    capsys.readouterr()

    names = sorted(p.name for p in Path(settings.RESULT_DIR).iterdir())
    assert len(names) == 2, names


# ---------------------------------------------------------------------------
# 7) "判不了"不能伪装成"没有变化"
# ---------------------------------------------------------------------------


def test_fail_on_new_without_history_is_a_usage_error(scan_env, capsys):
    """历史库关着时 --fail-on-new 永远不可能判断出变化,退出码却是 0。"""
    _set_results, settings = scan_env
    settings.HISTORY_ENABLED = False

    code = cli.main(["scan", "example.com", "--no-save", "--no-color", "-q", "--fail-on-new"])
    err = capsys.readouterr().err

    assert code == cli.EXIT_USAGE
    assert "fail-on-new" in err


def test_diff_fail_on_new_without_baseline_is_an_error(scan_env, capsys):
    """没有基线时,`diff --fail-on-new` 的答案是"判不了",不是"没有变化"。

    否则一个敲错的域名能让计划任务永远绿着 —— 监控最坏的失效方式。
    """
    _set_results, _settings_obj = scan_env

    code = cli.main(
        ["diff", "typo.example.com", "--fail-on-new", "--no-color"]
    )
    err = capsys.readouterr().err

    assert code == cli.EXIT_ERROR
    assert "判不了" in err or "无法判断" in err


def test_diff_without_the_flag_still_returns_zero(scan_env, capsys):
    """不带 --fail-on-new 时,没有基线就是"没什么可看",不该算失败。"""
    _set_results, _settings_obj = scan_env
    assert cli.main(["diff", "typo.example.com", "--no-color"]) == cli.EXIT_OK
