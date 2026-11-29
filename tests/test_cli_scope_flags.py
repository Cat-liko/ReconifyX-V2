"""CLI 的授权参数(`--authorize` / `--revoke` / `--scope`)落到环境变量上的行为。

为什么单独测这一层:CLI 是运维实际打字的地方,而这三个参数的实现都是
"读旧值 → 增删 → 写环境变量"。这类读改写最容易出的两个错:

  1. **两个参数互相看不见**:`--authorize A --revoke B` 时,如果 revoke 读的是
     环境变量(还没写)而不是草稿,它就会撤销不掉 A;
  2. **撤销不倒车**:清单里写着 `test.corp.com:2026-12-31`(带有效期),
     `--revoke test.corp.com` 必须把它也吃掉 —— "撤销了却还在打"是最坏的一种意外。

环境变量是测试污染的重灾区,所以每个用例都在 fixture 里保存/还原那几个键。
"""

import os

import pytest

from app.core.config import get_settings
from app.services.adapters import scope
from reconifyx.cli import _apply_adapter_overrides

_TOUCHED = (
    "ADAPTER_ACTIVE_ALLOWLIST",
    "ADAPTER_ACTIVE_ENABLED",
    "ADAPTER_ACTIVE_SCOPE",
    "ADAPTER_ROUTE",
    "ADAPTERS_ENABLED",
)


@pytest.fixture
def clean_env():
    saved = {key: os.environ.get(key) for key in _TOUCHED}
    for key in _TOUCHED:
        os.environ.pop(key, None)
    get_settings.cache_clear()
    yield
    for key, value in saved.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value
    get_settings.cache_clear()


class _Args:
    """最小 Namespace 替身:`_apply_adapter_overrides` 只用 getattr,缺属性即有默认值。"""

    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


def _allowlist():
    return scope.summary(get_settings())["allowlist"]


def _detail():
    return scope.summary(get_settings())["allowlist_detail"]


def test_authorize_appends_and_turns_active_scanning_on(clean_env):
    _apply_adapter_overrides(_Args(authorize=["test.corp.com"]))

    assert "test.corp.com" in _allowlist()
    # 出厂测试靶不该被覆盖掉:追加不是替换
    assert "example.com" in _allowlist()
    assert os.environ["ADAPTER_ACTIVE_ENABLED"] == "true"
    assert os.environ["ADAPTER_ROUTE"] == "both"


def test_authorize_keeps_the_expiry_suffix(clean_env):
    _apply_adapter_overrides(_Args(authorize=["test.corp.com:2099-01-01"]))

    assert "test.corp.com:2099-01-01" in _detail()
    assert "test.corp.com" in _allowlist()


def test_authorize_accepts_cidr(clean_env):
    _apply_adapter_overrides(_Args(authorize=["10.0.0.0/24"]))

    assert scope.summary(get_settings())["networks"] == ["10.0.0.0/24"]
    assert scope.is_authorized("10.0.0.9", get_settings()) is True


def test_revoke_removes_an_existing_entry(clean_env):
    _apply_adapter_overrides(_Args(revoke=["example.com"]))

    assert "example.com" not in _allowlist()
    # 其他条目必须原样保留 —— 撤销一条不等于清空整份授权
    assert "scanme.sh" in _allowlist()


def test_revoke_swallows_the_dated_variant(clean_env):
    """带有效期的同一条必须一起撤销,否则会出现"撤销了却还在打"。"""
    os.environ["ADAPTER_ACTIVE_ALLOWLIST"] = "test.corp.com:2099-01-01,keep.example.net"
    get_settings.cache_clear()

    _apply_adapter_overrides(_Args(revoke=["test.corp.com"]))

    assert "test.corp.com" not in _allowlist()
    assert "keep.example.net" in _allowlist()


def test_authorize_and_revoke_in_one_run_use_one_draft(clean_env):
    """同一批参数里先加后撤:revoke 必须能看见刚加的条目。"""
    _apply_adapter_overrides(_Args(authorize=["test.corp.com"], revoke=["test.corp.com"]))

    assert "test.corp.com" not in _allowlist()


def test_revoke_of_unknown_target_changes_nothing(clean_env):
    before = _allowlist()
    _apply_adapter_overrides(_Args(revoke=["nobody.example.net"]))

    assert _allowlist() == before


def test_scope_override_is_written_through(clean_env):
    _apply_adapter_overrides(_Args(scope="off"))

    assert scope.scope_mode(get_settings()) == scope.SCOPE_OFF


def test_no_flags_leaves_the_allowlist_untouched(clean_env):
    _apply_adapter_overrides(_Args())

    assert "ADAPTER_ACTIVE_ALLOWLIST" not in os.environ


def test_no_adapters_wins_over_authorize(clean_env):
    """用户明确说 `--no-adapters` 时,适配层必须真的关着。

    注意 1.1.4 改了这条用例的**后半句**:授权清单现在照写。
    原来这里断言"``--no-adapters`` 下 ``--authorize`` 什么都不写",那反映的是一个
    意外耦合 —— 授权块被写在了适配层的 else 分支里。而 1.1.3 起这道授权闸覆盖
    **全部**主动出网(外部工具 + 自研探活 + TLS),于是
    ``--no-adapters --scope off`` 会把 ``--scope off`` 静默丢掉,自研探活照样打目标。
    现在的语义是:`--no-adapters` 只关外部工具;"许不许向这个目标发主动包"照常生效。
    """
    _apply_adapter_overrides(_Args(no_adapters=True, authorize=["test.corp.com"]))

    assert os.environ["ADAPTERS_ENABLED"] == "false"
    # 授权照写 —— 它管的不是"装了哪些工具",而是"允不允许向目标发包"
    assert "test.corp.com" in os.environ["ADAPTER_ACTIVE_ALLOWLIST"]
