"""1.1.9 深度情报层的编排测试。

这里测的是**接线**,不是算法:
  - 清单能不能从三条管线里出来;
  - 探活目标收敛会不会把"没有 A 记录"的名字挡住(1.1.8 那次 79.8 秒的元凶);
  - 主动深度阶段在未授权时是不是一个包都不发;
  - 新证据(横幅 / SNMP)能不能钻进清单的型号列;
  - 风险总账有没有接住深度层新增的三类信号。

各模块自己的行为由各自的测试文件覆盖(test_device_fingerprint / test_inventory /
test_banner_service / test_ip_intel / test_whois)。
"""

import pytest
from pydantic import ValidationError

import app.main as main
import app.services.basic as basic
from app.schemas.scan import (
    HostAsset,
    HostHttp,
    Inventory,
    IpIntel,
    ProScanData,
    ScanData,
    ServiceBanner,
    TlsInfo,
    WhoisInfo,
)
from app.services import risk_service


def _row(host, status="resolved", ips=("192.0.2.1",), ports=(), **kw) -> HostAsset:
    return HostAsset(host=host, status=status, ips=list(ips), ports=list(ports), **kw)


def _inventory(rows, **kw) -> Inventory:
    return Inventory(total=len(rows), rows=rows, **kw)


# ==================== 1) schema 接线 ====================


class TestSchemaWiring:
    def test_scan_data_accepts_deep_fields(self):
        data = ScanData(
            total_found=1,
            total_assets=0,
            inventory=_inventory([_row("a.example.com")]),
            whois=WhoisInfo(domain="example.com", registrar="Example Registrar"),
        )
        assert data.inventory is not None and data.inventory.total == 1
        assert data.whois is not None

    def test_defaults_keep_old_payload_shape(self):
        """1.1.8 的调用方取到的是 None —— 不会因为新增字段而拿到一个空壳对象。"""
        data = ScanData(total_found=0, total_assets=0)
        assert data.inventory is None
        assert data.whois is None

    def test_unknown_field_is_still_rejected(self):
        """`extra="forbid"` 是 Union 判型的命脉,新字段不能把它撞开。"""
        with pytest.raises(ValidationError):
            ScanData(total_found=0, total_assets=0, inventory_v2=None)  # type: ignore[call-arg]

    def test_pro_inherits_inventory(self):
        data = ProScanData(
            total_found=1,
            total_assets=0,
            total_live=0,
            inventory=_inventory([_row("a.example.com")]),
        )
        assert data.inventory is not None

    def test_ip_intel_lives_on_inventory_not_on_rows(self):
        """一个 IP 可能被几十台主机共用,画像只在清单上存一份。"""
        inv = _inventory([_row("a.example.com")], ip_intel={"192.0.2.1": IpIntel(ip="192.0.2.1")})
        assert "192.0.2.1" in inv.ip_intel
        assert not hasattr(inv.rows[0], "ip_intel")


# ==================== 2) 探活目标收敛 ====================


class TestProbeTargets:
    def test_no_inventory_returns_untouched(self):
        assert main._probe_targets(["a.com", "b.com"], None) == (["a.com", "b.com"], "")

    def test_all_unchecked_returns_untouched(self):
        """只勾主动 / 解析器起不来:这一轮没做过过滤,报告里也不该出现过滤说明。"""
        inv = _inventory([_row("a.com", status="unchecked", ips=())])
        assert main._probe_targets(["a.com"], inv) == (["a.com"], "")

    def test_unresolvable_names_are_dropped(self):
        inv = _inventory(
            [
                _row("a.com"),
                _row("b.com", status="nxdomain", ips=()),
                _row("c.com", status="unresolved", ips=()),
            ]
        )
        targets, note = main._probe_targets(["a.com", "b.com", "c.com"], inv)
        assert targets == ["a.com"]
        assert "no A record" in note
        # 2.0:只有"这一轮没查"(unchecked)才是调 INVENTORY_MAX_RESOLVE 能解决的。
        # 两个名字都是明确的无记录,给一句"调大上限"的提示是错误建议。
        assert "INVENTORY_MAX_RESOLVE" not in note

    def test_wildcard_names_are_dropped_with_their_own_reason(self):
        """2.0:通配名被挡住时必须说"合成",不能说"没有 A 记录"(它有)。"""
        inv = _inventory(
            [
                _row("a.com"),
                _row("b.com", status="wildcard", ips=("192.0.2.9",)),
                _row("c.com", status="nxdomain", ips=()),
            ]
        )
        targets, note = main._probe_targets(["a.com", "b.com", "c.com"], inv)
        assert targets == ["a.com"]
        assert "synthesized by a wildcard zone" in note
        assert "1 with no A record" in note

    def test_unchecked_names_keep_the_cap_hint(self):
        inv = _inventory(
            [
                _row("a.com"),
                _row("b.com", status="unchecked", ips=()),
                _row("c.com", status="unchecked", ips=()),
            ]
        )
        _targets, note = main._probe_targets(["a.com", "b.com", "c.com"], inv)
        assert "2 not checked this round" in note
        assert "INVENTORY_MAX_RESOLVE" in note

    def test_falls_back_to_everything_when_nothing_resolved(self):
        """一个都没解析出来 → 退回全量。

        这是一条反直觉但必须的兜底:解析整体失败时按解析结果过滤,等于把整次主动
        扫描变成空转,而报告只会写"存活 0"。
        """
        inv = _inventory([_row("a.com", status="nxdomain", ips=())])
        targets, note = main._probe_targets(["a.com"], inv)
        assert targets == ["a.com"]
        assert "resolver" in note


# ==================== 3) Basic 管线产出清单 ====================


class TestDiscoveryInventory:
    async def test_inventory_is_built_and_sources_are_filled(self, monkeypatch):
        async def fake_discover(domain, settings, **kwargs):
            # 真实的 discover 会通过出参字典回报来源;这里模拟一个源见过 a、另一个都没有
            kwargs["host_sources"]["a.example.com"] = ["crt.sh"]
            return ["a.example.com", "b.example.com"], [], False, [], []

        monkeypatch.setattr(basic, "discover", fake_discover)

        data, _degraded, _sources = await main._run_discovery("example.com")

        assert data.inventory is not None
        assert data.inventory.total == 2
        hosts = {row.host for row in data.inventory.rows}
        assert hosts == {"a.example.com", "b.example.com"}
        by_host = {row.host: row for row in data.inventory.rows}
        assert by_host["a.example.com"].sources == ["crt.sh"]
        # 没有来源记录的主机 = 外部工具/兜底补进来的,必须显式标注而不是留空
        assert by_host["b.example.com"].sources == ["adapter"]

    async def test_inventory_counts_add_up(self, monkeypatch):
        async def fake_discover(domain, settings, **kwargs):
            return ["a.example.com", "b.example.com", "c.example.com"], [], False, [], []

        monkeypatch.setattr(basic, "discover", fake_discover)
        data, _d, _s = await main._run_discovery("example.com")
        inv = data.inventory
        assert inv is not None
        assert (
            inv.resolved + inv.unresolved + inv.nxdomain + inv.unchecked + inv.wildcard == inv.total
        )

    async def test_deep_layer_can_be_switched_off(self, monkeypatch):
        """总闸关掉 = 与 1.1.8 的输出完全一致。这是"只加一层"的可验证证据。"""

        async def fake_discover(domain, settings, **kwargs):
            return ["a.example.com"], [], False, [], []

        monkeypatch.setattr(basic, "discover", fake_discover)
        monkeypatch.setattr(main.settings, "DEEP_SCAN_ENABLED", False, raising=False)

        data, _d, _s = await main._run_discovery("example.com")
        assert data.inventory is None
        assert data.whois is None
        assert data.subdomains == ["a.example.com"]

    async def test_whois_is_carried_into_result(self, monkeypatch):
        async def fake_discover(domain, settings, **kwargs):
            return ["a.example.com"], [], False, [], []

        async def fake_whois(domain, settings):
            return WhoisInfo(domain=domain, registrar="ACME Registrar", expires_in_days=42)

        monkeypatch.setattr(basic, "discover", fake_discover)
        monkeypatch.setattr("app.services.deep.whois.lookup", fake_whois)

        data, _d, _s = await main._run_discovery("example.com")
        assert data.whois is not None
        assert data.whois.registrar == "ACME Registrar"


    async def test_dangerous_port_lands_on_the_row_flags(self, monkeypatch):
        """回归:`attach_flags` 一度只写好了、从没被调用,`risk_flags` 恒为空。

        这种"函数写了但没人调"的缺陷不会让任何测试变红 —— 除非测试直接断言
        流水线跑完之后那一列**有内容**。
        """
        from app.schemas.scan import AssetRecord

        async def fake_discover(domain, settings, **kwargs):
            asset = AssetRecord(ip="192.0.2.1", hostnames=[domain], ports=[6379, 443])
            return [domain], [asset], False, [], []

        monkeypatch.setattr(basic, "discover", fake_discover)

        data, _degraded, _sources = await main._run_discovery("example.com")

        assert data.inventory is not None
        row = data.inventory.rows[0]
        assert "PORT_6379" in row.risk_flags
        codes = {item.code for item in (data.risk.items if data.risk else [])}
        assert "DANGEROUS_PORT_EXPOSED" in codes

# ==================== 4) Pro:主动深度阶段 ====================


def _pro_base(domain: str = "corp.io") -> ScanData:
    return ScanData(
        total_found=2,
        subdomains=[f"a.{domain}", f"b.{domain}"],
        total_assets=0,
        assets=[],
        dns=None,
        enrichment=None,
        inventory=_inventory(
            [
                _row(f"a.{domain}", ports=(22,)),
                _row(f"b.{domain}", status="nxdomain", ips=()),
            ]
        ),
    )


def _stub_pro_dependencies(monkeypatch, base: ScanData) -> None:
    async def fake_ensure(domain_key, cfg=None):  # 1.1.10:管线会把本次生效的配置一起传下来
        return base, False, []

    monkeypatch.setattr("app.main._ensure_discovery", fake_ensure)

    async def fake_audit(domain, subdomains, settings):
        return None

    monkeypatch.setattr("app.main.audit_service.audit_email_security_full", fake_audit)


def _authorize(monkeypatch, domain: str = "corp.io") -> None:
    monkeypatch.setattr(main.settings, "ADAPTER_ACTIVE_ENABLED", True, raising=False)
    monkeypatch.setattr(main.settings, "ADAPTER_ACTIVE_SCOPE", "allowlist", raising=False)
    monkeypatch.setattr(main.settings, "ADAPTER_ACTIVE_ALLOWLIST", domain, raising=False)


class TestProActiveDepth:
    async def test_banner_and_snmp_reach_the_inventory(self, monkeypatch):
        from app.services import probe_service

        base = _pro_base()
        _stub_pro_dependencies(monkeypatch, base)
        _authorize(monkeypatch)

        seen_targets = {}

        async def fake_probe(hosts, settings):
            seen_targets["hosts"] = list(hosts)
            from app.schemas.scan import LiveAsset

            return (
                [
                    LiveAsset(
                        url="https://a.corp.io",
                        host="a.corp.io",
                        status_code=200,
                        title="RouterOS",
                        server="RouterOS",
                    )
                ],
                True,
            )

        monkeypatch.setattr(probe_service, "probe_liveness", fake_probe)

        async def fake_services(ips, ports, settings, **kwargs):
            return (
                {
                    "192.0.2.1": [
                        ServiceBanner(
                            port=22,
                            service="ssh",
                            product="RouterOS",
                            banner="SSH-2.0-ROS",
                        )
                    ]
                },
                "",
            )

        async def fake_snmp(ips, settings, **kwargs):
            return {"192.0.2.1": "RouterOS RB4011iGS+ (C) 1999-2021 MikroTik"}, ""

        monkeypatch.setattr("app.services.deep.active.collect_services", fake_services)
        monkeypatch.setattr("app.services.deep.active.collect_snmp", fake_snmp)

        data, _degraded, _sources = await main._run_pro_discovery("corp.io")

        # 1) 只有解析到 IP 的那台进了探活
        assert seen_targets["hosts"] == ["a.corp.io"]
        # 2) 清单上出现了横幅与型号
        inv = data.inventory
        assert inv is not None
        row = next(r for r in inv.rows if r.host == "a.corp.io")
        assert row.services and row.services[0].port == 22
        assert row.device is not None
        assert "mikrotik" in (row.device.vendor or "").lower()
        assert row.device.evidence
        # 3) 计数跟着更新,而且 note 里写清了主动深度做了什么
        assert inv.devices_identified >= 1
        assert "active depth" in (inv.note or "")

    async def test_unauthorized_scan_sends_no_tcp(self, monkeypatch):
        from app.services import probe_service

        base = _pro_base()
        _stub_pro_dependencies(monkeypatch, base)
        monkeypatch.setattr(main.settings, "ADAPTER_ACTIVE_ENABLED", True, raising=False)
        monkeypatch.setattr(main.settings, "ADAPTER_ACTIVE_SCOPE", "allowlist", raising=False)
        monkeypatch.setattr(main.settings, "ADAPTER_ACTIVE_ALLOWLIST", "", raising=False)

        async def probe_bomb(*args, **kwargs):
            raise AssertionError("probe must not run for an unauthorized target")

        async def banner_bomb(*args, **kwargs):
            raise AssertionError("banner grab must not run when active probing is off")

        monkeypatch.setattr(probe_service, "probe_liveness", probe_bomb)
        monkeypatch.setattr("app.services.deep.active.collect_services", banner_bomb)
        monkeypatch.setattr("app.services.deep.active.collect_snmp", banner_bomb)

        data, _degraded, _sources = await main._run_pro_discovery("corp.io")

        assert data.live_assets == []
        assert data.inventory is not None
        # 跳过的原因必须留在清单上:否则"没有型号"会被读成"目标没有设备"
        assert "active depth skipped" in (data.inventory.note or "")


# ==================== 5) 风险总账接住深度层 ====================


class TestRiskDeepSignals:
    def test_dangerous_port_is_critical(self):
        data = ScanData(
            total_found=1,
            total_assets=0,
            inventory=_inventory([_row("db.example.com", ports=(6379,))]),
        )
        summary = risk_service.assess(data)
        codes = {item.code for item in summary.items}
        assert "DANGEROUS_PORT_EXPOSED" in codes
        assert summary.risk_score >= 3

    def test_ordinary_ports_are_not_flagged(self):
        data = ScanData(
            total_found=1,
            total_assets=0,
            inventory=_inventory([_row("www.example.com", ports=(80, 443, 8080))]),
        )
        summary = risk_service.assess(data)
        assert "DANGEROUS_PORT_EXPOSED" not in {item.code for item in summary.items}

    def test_cve_candidates_do_not_move_the_score(self):
        """Shodan 的 CVE 只是版本匹配,没有验证 —— 它不该拉高整份报告的等级。"""
        intel = IpIntel(ip="192.0.2.1", vulns=["CVE-2021-44228", "CVE-2022-1234"])
        data = ScanData(
            total_found=1,
            total_assets=0,
            inventory=_inventory([_row("a.example.com")], ip_intel={"192.0.2.1": intel}),
        )
        summary = risk_service.assess(data)
        assert "CVE_CANDIDATE" in {item.code for item in summary.items}
        assert summary.risk_score == 0

    def test_expired_domain_is_critical(self):
        data = ScanData(
            total_found=0,
            total_assets=0,
            whois=WhoisInfo(domain="example.com", expires_in_days=-3),
        )
        summary = risk_service.assess(data)
        codes = {item.code for item in summary.items}
        assert "DOMAIN_EXPIRED" in codes
        assert summary.risk_score >= 30

    def test_domain_near_expiry_is_warning(self):
        data = ScanData(
            total_found=0,
            total_assets=0,
            whois=WhoisInfo(domain="example.com", expires_in_days=5),
        )
        summary = risk_service.assess(data)
        assert "DOMAIN_EXPIRING" in {item.code for item in summary.items}

    def test_unknown_expiry_is_silent(self):
        """没查到日期就什么都不说 —— 不要为了填一格而编一个 0。"""
        data = ScanData(
            total_found=0,
            total_assets=0,
            whois=WhoisInfo(domain="example.com", source="none", error="timeout"),
        )
        summary = risk_service.assess(data)
        assert "DOMAIN_EXPIRED" not in {item.code for item in summary.items}
        assert "DOMAIN_EXPIRING" not in {item.code for item in summary.items}


class TestAttachFlags:
    def test_flags_land_on_rows(self):
        row = _row(
            "db.example.com",
            ports=(6379, 443),
            tls=TlsInfo(host="db.example.com", verified=False, expired=True),
            http=HostHttp(url="https://db.example.com", status_code=200, grade="F"),
        )
        data = ScanData(
            total_found=1, total_assets=0, inventory=_inventory([row])
        )
        risk_service.attach_flags(data)
        flags = data.inventory.rows[0].risk_flags
        assert "PORT_6379" in flags
        assert "TLS_EXPIRED" in flags
        assert "HEADERS_F" in flags

    def test_no_inventory_is_a_noop(self):
        data = ScanData(total_found=0, total_assets=0)
        risk_service.attach_flags(data)  # 不能抛
