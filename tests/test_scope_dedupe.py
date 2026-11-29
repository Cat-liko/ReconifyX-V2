"""A6:授权清单里的同名重复条目按"最晚到期"合并,结果与书写顺序无关。

为什么这条是安全缺陷而不是排版问题
----------------------------------
`reconifyx scan X --authorize X` 是把新授权**追加到清单末尾**的(`_apply_adapter_overrides`)。
于是排障时最自然的动作 ——

    # .env 里留着一条去年的临时授权
    ADAPTER_ACTIVE_ALLOWLIST=test.corp.com:2026-01-01

    # 现场再授权一次
    reconifyx scan test.corp.com --authorize test.corp.com
    → ADAPTER_ACTIVE_ALLOWLIST=test.corp.com:2026-01-01,test.corp.com

—— 恰好把新条目录在过期条目后面。按"先到先得"去重时,那条永久授权被静默吞掉,
用户看到"我明明授权了却不生效",下一步就会去把 `ADAPTER_ACTIVE_SCOPE` 改成 `any`。
**一个把用户逼向 `any` 的缺陷,比它本身的 bug 严重得多。**

安全方向同时要守住:去重**不能**把"过期"变成"永久"。只有用户真的写了没有到期日的
那一条,才允许永久有效;两条都写了日期时取较晚的一条。
"""

from datetime import date

import pytest

from app.core.config import Settings
from app.services.adapters import scope

#: 固定的"今天":授权判定依赖本机时钟,测试不能让结论随系统日期漂移。
_DAY = date(2026, 6, 1)
_OLD = "2026-01-01"     # 相对 _DAY 已过期
_LATE = "2099-01-01"    # 长期有效


def _settings(raw: str) -> Settings:
    settings = Settings()
    settings.ADAPTER_ACTIVE_ALLOWLIST = raw
    return settings


class TestDuplicateHostEntries:
    def test_expired_entry_then_permanent_is_authorized(self):
        """审计复现:过期条目在前、现场补的永久授权在后 → 必须生效。"""
        settings = _settings(f"test.corp.com:{_OLD},test.corp.com")
        assert scope.is_authorized("test.corp.com", settings, today=_DAY) is True
        assert scope.active_scope_reason(settings, "test.corp.com", today=_DAY) is None

    def test_permanent_entry_then_expired_is_authorized(self):
        """顺序互换必须得到同一结论 —— 否则"结果与书写顺序无关"就是空话。"""
        settings = _settings(f"test.corp.com,test.corp.com:{_OLD}")
        assert scope.is_authorized("test.corp.com", settings, today=_DAY) is True

    def test_summary_is_identical_for_both_orders(self):
        first = scope.summary(_settings(f"test.corp.com:{_OLD},test.corp.com"), today=_DAY)
        second = scope.summary(_settings(f"test.corp.com,test.corp.com:{_OLD}"), today=_DAY)

        assert first["allowlist"] == second["allowlist"] == ["test.corp.com"]
        assert first["allowlist_detail"] == second["allowlist_detail"] == ["test.corp.com"]
        assert first["expired"] == second["expired"] == []

    def test_one_merged_entry_not_two(self):
        settings = _settings(f"test.corp.com:{_OLD},test.corp.com")
        assert len(scope.entries(settings)) == 1
        assert scope.parse_allowlist(settings.ADAPTER_ACTIVE_ALLOWLIST) == ["test.corp.com"]

    @pytest.mark.parametrize(
        "raw",
        [
            f"test.corp.com:{_OLD},test.corp.com:{_LATE}",
            f"test.corp.com:{_LATE},test.corp.com:{_OLD}",
        ],
    )
    def test_latest_expiry_wins_regardless_of_order(self, raw):
        settings = _settings(raw)
        assert scope.is_authorized("test.corp.com", settings, today=_DAY) is True
        assert scope.parse_allowlist(raw) == ["test.corp.com"]

    @pytest.mark.parametrize(
        "raw",
        [
            f"test.corp.com:{_OLD},test.corp.com:2025-01-01",
            f"test.corp.com:2025-01-01,test.corp.com:{_OLD}",
        ],
    )
    def test_two_expired_copies_never_become_permanent(self, raw):
        """安全方向:去重只能取"已知的最晚日期",不能把过期授权洗成永久授权。"""
        settings = _settings(raw)
        assert scope.is_authorized("test.corp.com", settings, today=_DAY) is False
        assert scope.summary(settings, today=_DAY)["allowlist"] == []

    def test_late_expiry_is_the_one_reported(self):
        settings = _settings(f"test.corp.com:{_OLD},test.corp.com:{_LATE}")
        payload = scope.summary(settings, today=_DAY)
        assert payload["allowlist"] == ["test.corp.com"]
        assert payload["allowlist_detail"] == [f"test.corp.com:{_LATE}"]
        assert payload["expired"] == []

    def test_subdomain_of_the_merged_entry_is_authorized(self):
        settings = _settings(f"corp.example.net:{_OLD},corp.example.net")
        assert scope.is_authorized("a.b.corp.example.net", settings, today=_DAY) is True

    def test_bare_ip_duplicate_merges(self):
        settings = _settings(f"10.0.0.5:{_OLD},10.0.0.5")
        assert scope.is_authorized("10.0.0.5", settings, today=_DAY) is True
        assert scope.parse_allowlist(settings.ADAPTER_ACTIVE_ALLOWLIST) == ["10.0.0.5"]

    def test_distinct_targets_are_all_kept(self):
        settings = _settings(f"a.example.net:{_OLD},b.example.net,a.example.net")
        assert scope.parse_allowlist(settings.ADAPTER_ACTIVE_ALLOWLIST) == [
            "a.example.net",
            "b.example.net",
        ]
        assert scope.is_authorized("a.example.net", settings, today=_DAY) is True
        assert scope.is_authorized("b.example.net", settings, today=_DAY) is True


class TestDuplicateNetworkEntries:
    @pytest.mark.parametrize(
        "raw",
        [
            f"10.0.0.0/24:{_OLD},10.0.0.0/24",
            f"10.0.0.0/24,10.0.0.0/24:{_OLD}",
        ],
    )
    def test_expired_network_then_permanent_is_authorized(self, raw):
        settings = _settings(raw)
        assert scope.is_authorized("10.0.0.9", settings, today=_DAY) is True
        assert scope.summary(settings, today=_DAY)["networks"] == ["10.0.0.0/24"]

    def test_host_bits_normalized_duplicates_merge(self):
        """`10.0.0.5/24` 与 `10.0.0.0/24` 是同一条,不能变成两条各自计到期日。"""
        settings = _settings(f"10.0.0.5/24:{_OLD},10.0.0.0/24")
        assert scope.summary(settings, today=_DAY)["networks"] == ["10.0.0.0/24"]
        assert scope.is_authorized("10.0.0.9", settings, today=_DAY) is True

    def test_two_expired_network_copies_never_become_permanent(self):
        settings = _settings("10.0.0.0/24:2025-01-01,10.0.0.0/24:2026-01-01")
        assert scope.is_authorized("10.0.0.9", settings, today=_DAY) is False
        assert scope.summary(settings, today=_DAY)["networks"] == []

    def test_network_entry_still_never_authorizes_a_domain(self):
        settings = _settings(f"10.0.0.0/24:{_OLD},10.0.0.0/24")
        assert scope.is_authorized("example.com", settings, today=_DAY) is False
