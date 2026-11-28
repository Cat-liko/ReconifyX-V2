"""被动 DNS 记忆 —— 本层最便宜、最被低估的能力。

它解决的真实问题
----------------
证书透明度有保留期，第三方 API 会限流，工具会临时挂掉，用户的网络会抖。

于是同一个域名会这样：

    周一扫描：1200 个子域
    周二扫描： 300 个子域     ← 上游抖了，不是资产少了

用户看到的不是"上游不稳定"，而是"**我的资产少了 900 个**"。这是 ASM 工具最严重的
一类误报：它会让人去做完全错误的判断（以为有人下线了服务、或者以为工具坏了）。

做法：一个本地 SQLite，记下"这个域名下我们**曾经**见过哪些主机名"。

    hosts(domain, host, first_seen, last_seen, sources)

三个用途
--------
1. **召回**：本轮所有源都没给出某个曾经存在的主机时，从记忆里补回来，
   并在 `EnrichmentReport.dns_memory.recalled` 里标出补了多少条。
   这直接强化了 `basic.py` 里"绝不返回空"的承诺。
2. **不误报缩减**：`last_seen` 在保留期内（默认 180 天）就一直算"资产"，
   哪怕这轮没人报它。中间上游挂了，清单也不会缩水。
3. **first_seen 就是变更信号**：`new_hosts` = 本轮首次出现。这正是"风险变化监控"
   要的东西 —— 不需要等两次扫描做 diff，记忆库自己就有时间轴。

为什么是 SQLite 而不是 JSON 文件
--------------------------------
和 `HistoryStore` 同样的理由：标准库自带、零运维、单文件、并发写有锁。
而且"某一个域名的一次 upsert"是天然的行级操作，用 JSON 就得整份读改写。

为什么写在 `ADAPTER_DATA_DIR` 而不是 `data/reconifyx.db`
-----------------------------------------------------
`HISTORY_DB_PATH` 属于"扫描历史/差异对比"这条业务线，归 `core/history.py` 管。
DNS 记忆是**适配层的内部状态**，两者生命周期不同（可以只关一个）。
分开存，删库/迁移互不影响。

成本
----
一次扫描一次 `executemany`，走 `asyncio.to_thread`（SQLite 的同步写不能上事件循环）。
纯本地、零网络。默认开启，因为它不产生任何外部可见的行为。
"""

import asyncio
import logging
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional, Set

logger = logging.getLogger("reconifyx.dns_memory")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts (
    domain      TEXT NOT NULL,
    host        TEXT NOT NULL,
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    sources     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (domain, host)
);
CREATE INDEX IF NOT EXISTS idx_hosts_domain
    ON hosts (domain, last_seen DESC);
"""

#: 一条记录最多记住多少个来源名。合并来源是为了"这个主机是谁发现的"可追溯,
#: 不是为了完整审计 —— 超过就丢最老的。
_MAX_SOURCES = 12


@dataclass
class MemoryDelta:
    """一次 remember 的结果。字段直接映射到 schema 的 DnsMemorySummary。"""

    total_known: int = 0
    new_hosts: int = 0
    new_host_names: List[str] = field(default_factory=list)


class DnsMemoryStore:
    """被动 DNS 记忆仓库。单连接 + threading.Lock,所有 IO 丢线程。"""

    def __init__(self, path: str, enabled: bool = True, retain_days: int = 180) -> None:
        self._path = Path(path)
        self._enabled = bool(enabled)
        self._retain_seconds = max(1, int(retain_days)) * 86400
        self._conn: Optional[sqlite3.Connection] = None
        self._lock = threading.Lock()
        self._ready = False

    @property
    def enabled(self) -> bool:
        return self._enabled and self._ready

    async def init(self) -> None:
        """建库建表。失败只记日志并自我停用 —— 记忆是增强,不能拖死扫描。"""
        if not self._enabled:
            return
        try:
            await asyncio.to_thread(self._init_sync)
            self._ready = True
            logger.info("dns memory ready at %s", self._path)
        except Exception:  # noqa: BLE001
            self._enabled = False
            logger.warning("dns memory disabled: cannot open %s", self._path, exc_info=True)

    def _init_sync(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self._path), check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(_SCHEMA)
        conn.commit()
        self._conn = conn

    # -- 写入 -------------------------------------------------------------

    async def remember(
        self, domain: str, hosts: Iterable[str], source: str = ""
    ) -> MemoryDelta:
        """把本轮观测到的主机名记进记忆库。失败返回空 delta,绝不抛异常。"""
        clean = sorted({str(h).strip().lower() for h in (hosts or []) if str(h).strip()})
        if not self.enabled or not clean:
            return MemoryDelta()
        try:
            return await asyncio.to_thread(self._remember_sync, domain, clean, source)
        except Exception:  # noqa: BLE001
            logger.warning("dns memory write failed for %s", domain, exc_info=True)
            return MemoryDelta()

    def _remember_sync(self, domain: str, hosts: List[str], source: str) -> MemoryDelta:
        if self._conn is None:
            return MemoryDelta()
        now = time.time()
        delta = MemoryDelta()
        with self._lock:
            existing: dict[str, str] = {}
            cur = self._conn.execute(
                "SELECT host, sources FROM hosts WHERE domain = ?", (domain,)
            )
            for host, sources in cur.fetchall():
                existing[str(host)] = str(sources or "")

            rows = []
            for host in hosts:
                old = existing.get(host)
                if old is None:
                    delta.new_hosts += 1
                    delta.new_host_names.append(host)
                    merged = source[:64]
                else:
                    names = [s for s in old.split(",") if s]
                    if source and source[:64] not in names:
                        names.append(source[:64])
                    merged = ",".join(names[-_MAX_SOURCES:])
                # first_seen 一律传 now 是安全的:`ON CONFLICT ... DO UPDATE` 只更新
                # last_seen / sources,不会覆盖已有的 first_seen —— "首次出现时间"
                # 一旦写下就永不变(那正是它作为变更信号的价值)。
                rows.append((domain, host, now, now, merged))

            if rows:
                self._conn.executemany(
                    """
                    INSERT INTO hosts (domain, host, first_seen, last_seen, sources)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(domain, host) DO UPDATE SET
                        last_seen = excluded.last_seen,
                        sources   = excluded.sources
                    """,
                    rows,
                )
            # 清理超期记录：保留期外的名字不再召回（否则清单只增不减，
            # 那份"资产清单"两年后就没意义了）
            cutoff = now - self._retain_seconds
            self._conn.execute(
                "DELETE FROM hosts WHERE domain = ? AND last_seen < ?", (domain, cutoff)
            )
            self._conn.commit()

            cur = self._conn.execute(
                "SELECT COUNT(*) FROM hosts WHERE domain = ? AND last_seen >= ?",
                (domain, cutoff),
            )
            row = cur.fetchone()
            delta.total_known = int(row[0]) if row else 0
        return delta

    # -- 读取 -------------------------------------------------------------

    async def recall(self, domain: str) -> Set[str]:
        """取该域在保留期内见过的全部主机名。"""
        if not self.enabled:
            return set()
        try:
            return await asyncio.to_thread(self._recall_sync, domain)
        except Exception:  # noqa: BLE001
            logger.warning("dns memory read failed for %s", domain, exc_info=True)
            return set()

    def _recall_sync(self, domain: str) -> Set[str]:
        if self._conn is None:
            return set()
        cutoff = time.time() - self._retain_seconds
        with self._lock:
            cur = self._conn.execute(
                "SELECT host FROM hosts WHERE domain = ? AND last_seen >= ?",
                (domain, cutoff),
            )
            return {str(row[0]) for row in cur.fetchall()}

    async def count(self, domain: str) -> int:
        return len(await self.recall(domain))

    async def close(self) -> None:
        """关闭连接。测试与进程退出时调用。"""

        def _close() -> None:
            with self._lock:
                if self._conn is not None:
                    try:
                        self._conn.close()
                    finally:
                        self._conn = None

        try:
            await asyncio.to_thread(_close)
        except Exception:  # noqa: BLE001
            pass


# ---------------------------------------------------------------------------
# 进程级单例(测试可以替换)
# ---------------------------------------------------------------------------

_STORE: Optional[DnsMemoryStore] = None
_STORE_KEY = ""


def get_store(settings) -> DnsMemoryStore:
    """按 Settings 取(并缓存)记忆库实例。

    键里带上路径与保留期:测试换成 tmp 路径时会自然得到新实例,不需要额外重置接口。
    """
    global _STORE, _STORE_KEY

    data_dir = str(getattr(settings, "ADAPTER_DATA_DIR", "data/adapters") or "data/adapters")
    path = Path(data_dir) / "dns_memory.db"
    enabled = bool(getattr(settings, "ADAPTER_DNS_MEMORY_ENABLED", True))
    retain = int(getattr(settings, "ADAPTER_DNS_MEMORY_RETAIN_DAYS", 180) or 180)
    key = f"{path}|{enabled}|{retain}"
    if _STORE is None or _STORE_KEY != key:
        _STORE = DnsMemoryStore(str(path), enabled=enabled, retain_days=retain)
        _STORE_KEY = key
    return _STORE


def reset_store() -> None:
    """测试用:丢掉缓存的实例。"""
    global _STORE, _STORE_KEY
    _STORE = None
    _STORE_KEY = ""
