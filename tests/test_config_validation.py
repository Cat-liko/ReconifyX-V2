"""配置层自检:配置写错时**启动前就报错**,而不是带着坏值跑出一份空报告。

这一组守的是 1.1.4 修的那类问题里最隐蔽的一种:不合法的配置**不会抛异常**,
只会让代码走进一个"看起来在正常工作"的分支。三个真实例子:

    PROBE_CONCURRENCY_CAP=0  → asyncio.Semaphore(0) → 扫描永久卡在 running
    PROBE_TIMEOUT_SECONDS=0  → 每个目标"立刻超时" → total_live=0,像"这个域没活主机"
    JOB_TTL_SECONDS=0        → job 刚写完就过期 → 每次轮询都 404

它们全都有"业务正常"的假象,所以必须在启动时拦下来,并说清楚是哪一项。
"""

import pytest
from pydantic import ValidationError

from app.core.config import Settings

# ---------------------------------------------------------------------------
# 1) 数值下界
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "field",
    ["PROBE_CONCURRENCY_CAP", "AUDIT_CONCURRENCY_CAP", "TAKEOVER_CONCURRENCY_CAP"],
)
def test_zero_concurrency_is_rejected(field):
    """并发数 0 = Semaphore(0) = 每个任务永远等不到令牌。

    这条最要紧:它不报错、不超时,整次扫描就卡在那里。宁可拒绝启动。
    """
    with pytest.raises(ValidationError) as info:
        Settings(**{field: 0})
    assert field in str(info.value)


@pytest.mark.parametrize(
    "field",
    ["PROBE_TIMEOUT_SECONDS", "SOURCE_TIMEOUT_SECONDS", "TLS_TIMEOUT_SECONDS"],
)
def test_zero_timeout_is_rejected(field):
    """超时 0 = 每个请求立刻超时 = 结果全空,读起来像"目标没有资产"。"""
    with pytest.raises(ValidationError) as info:
        Settings(**{field: 0.0})
    assert field in str(info.value)


def test_negative_values_are_rejected():
    with pytest.raises(ValidationError):
        Settings(PROBE_CONCURRENCY_CAP=-4)


def test_port_must_be_in_range():
    with pytest.raises(ValidationError):
        Settings(PORT=0)
    with pytest.raises(ValidationError):
        Settings(PORT=99999)


def test_tiny_job_ttl_is_rejected():
    """JOB_TTL 太小 = 客户端还没轮询到,job 已经被回收,表现成"任务不存在"。"""
    with pytest.raises(ValidationError) as info:
        Settings(JOB_TTL_SECONDS=1)
    assert "JOB_TTL_SECONDS" in str(info.value)


def test_defaults_are_valid():
    """出厂配置必须能通过自己的校验 —— 否则所有人都起不来。"""
    settings = Settings()
    assert settings.PROBE_CONCURRENCY_CAP >= 1
    assert settings.PORT == 8000


# ---------------------------------------------------------------------------
# 2) 允许 0 的项不能被误伤
# ---------------------------------------------------------------------------


def test_reset_max_files_zero_still_means_unlimited():
    """RESULT_MAX_FILES=0 是"不清理结果目录",是一个合法且有文档的取值。

    校验器要拒绝的是"坏掉的值",不是"我不喜欢但用户有意为之的值"。
    """
    assert Settings(RESULT_MAX_FILES=0).RESULT_MAX_FILES == 0


# ---------------------------------------------------------------------------
# 3) HOST 清空不能变成"监听全网卡"
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("host", ["", "   ", "\t"])
def test_blank_host_falls_back_to_loopback(host):
    """``HOST=`` 是"清空回到默认"的常见写法,但 socket.bind(("") ) 等于 INADDR_ANY。

    一个会主动探测别人域名的服务,因为"清空了一个配置"而暴露到整个局域网,
    是最不该发生的意外。空白一律兜回 127.0.0.1。
    """
    assert Settings(HOST=host).HOST == "127.0.0.1"


def test_host_is_stripped():
    assert Settings(HOST="  127.0.0.1  ").HOST == "127.0.0.1"


# ---------------------------------------------------------------------------
# 4) .env 里拼错的键要说出来
# ---------------------------------------------------------------------------


def _write_env(tmp_path, monkeypatch, body: str):
    from app.core import config

    monkeypatch.setattr(config, "BASE_DIR", tmp_path)
    (tmp_path / ".env").write_text(body, encoding="utf-8")
    return config


def test_unknown_env_keys_are_reported(tmp_path, monkeypatch, capsys):
    """``extra="ignore"`` 让拼错的键静默失效。

    安全相关的几个尤其危险:运维写了 ``APIKEY=xxx``,以为鉴权开着,实际
    ``API_KEY`` 是空的 —— 服务对局域网完全敞开,从任何界面都看不出来。
    """
    config = _write_env(tmp_path, monkeypatch, "APIKEY=oops\nPROBE_CONCURENCY_CAP=8\n")
    unknown = config._warn_unknown_env_keys()
    assert set(unknown) == {"APIKEY", "PROBE_CONCURENCY_CAP"}
    assert "APIKEY" in capsys.readouterr().err


def test_known_env_keys_are_quiet(tmp_path, monkeypatch, capsys):
    config = _write_env(tmp_path, monkeypatch, "API_KEY=real\nPORT=8100\n")
    assert config._warn_unknown_env_keys() == []
    assert capsys.readouterr().err == ""


def test_missing_env_file_is_not_an_error(tmp_path, monkeypatch):
    """没有 .env 是最正常的部署形态(全用环境变量)。"""
    from app.core import config

    monkeypatch.setattr(config, "BASE_DIR", tmp_path)
    assert config._env_file_keys() == []
    assert config._warn_unknown_env_keys() == []


def test_env_file_comments_and_blank_lines_are_skipped(tmp_path, monkeypatch):
    config = _write_env(
        tmp_path,
        monkeypatch,
        "# 注释\n\nAPI_KEY=x\n   \nPORT=8000\n",
    )
    assert config._env_file_keys() == ["API_KEY", "PORT"]


# ---------------------------------------------------------------------------
# 5) 空值等于默认值(否则 PORT= 会让 --help 都跑不出来)
# ---------------------------------------------------------------------------


def test_empty_typed_env_value_falls_back_to_default(monkeypatch):
    """``PORT=`` 会让 pydantic 去做 ``int("")`` → ValidationError → 连 --help 都崩。

    ``env_ignore_empty=True`` 之后,空值等于"没填",退回默认。
    """
    monkeypatch.setenv("PORT", "")
    assert Settings().PORT == 8000


def test_stderr_fallback_never_raises(monkeypatch):
    """在只能编 ASCII 的终端上,中文提示不能变成 UnicodeEncodeError。"""

    class _AsciiStderr:
        def __init__(self):
            self.written = []

        def write(self, text):
            text.encode("ascii")  # 模拟 cp437 终端
            self.written.append(text)

    from app.core import config

    fake = _AsciiStderr()
    monkeypatch.setattr(config.sys, "stderr", fake)
    config._safe_stderr("配置有误\n")  # 不抛异常即可
    assert fake.written and fake.written[0].isascii()
