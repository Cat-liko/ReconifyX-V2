"""扫描历史(SQLite)—— 支撑"这一次比上一次多了什么"的差异对比。

为什么必须有它
--------------
ASM 的价值不在"列一次清单",而在**变化**:新冒出来的子域、突然开始解析的域名、昨天
还活着今天掉线的服务、新出现的可接管记录。只看单次结果,这些全都是噪声;有历史基线,
它们才是信号。所以每完成一次真实扫描,我们把一份"快照"写进本地 SQLite。

为什么是 SQLite
---------------
标准库自带、零运维、单文件、并发写有锁。对"本地自部署 + 单进程"这个定位,它比
引入外部存储更合适。写入放在线程里(async to_thread),绝不阻塞事件循环 ——
一次 1000 子域的扫描快照有几百 KB,JSON 序列化 + 磁盘 fsync 放在 loop 上会卡住
所有并发请求。

设计取舍
--------
- 表只存"快照",不存关系型结构:查询模式只有两种(取某域最近的 N 次、取上一次),
  为此拆十几张表毫无收益。
- 快照里存**三个关键集合**(子域名 / 存活 URL / 疑似接管域名)而不是完整 result。
  对比只需要集合差异;完整结果在 ``res/`` 的 JSON 里,也可以通过 job 拿。
- 每次写入后按 ``HISTORY_MAX_SCANS_PER_DOMAIN`` 裁剪,数据库不会无限增长。
- 所有失败都被吞掉并记日志:历史是"增强",它挂了不能影响扫描本身。
"""

import asyncio
import json
import logging
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger("reconifyx.history")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    domain       TEXT    NOT NULL,
    plan         TEXT    NOT NULL,
    job_id       TEXT    NOT NULL,
    finished_at  REAL    NOT NULL,
    risk_score   INTEGER NOT NULL DEFAULT 0,
    degraded     INTEGER NOT NULL DEFAULT 0,
    total_found  INTEGER NOT NULL DEFAULT 0,
    total_live   INTEGER NOT NULL DEFAULT 0,
    snapshot     TEXT    NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_scans_domain
    ON scans (domain, plan, finished_at DESC);
"""

# 列表接口返回的行(不含体积最大的 snapshot 字段)
_LIGHT_COLUMNS = (
    "job_id, plan, finished_at, risk_score, degraded, total_found, total_live"
)

# 快照里参与差异对比的集合字段
SNAPSHOT_SET_FIELDS = ("subdomains", "live_urls", "takeover_domains", "ip_assets")


class HistoryStore:
    """扫描历史仓库。单连接 + threading.Lock,所有 IO 都丢到线程里跑。"""

    def __init__(self, path: str, enabled: bool, max_per_domain: int):
        self._path = Path(path)
        self._enabled = enabled
        self._max_per_domain = max(1, max_per_domain)
        self._conn: Optional[sqlite3.Connection] = None
        self._lock = threading.Lock()
        self._ready = False

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def ready(self) -> bool:
        """库已建好、可读写。

        存在的理由:WebUI 走 lifespan 初始化,CLI 不走。CLI 需要一条"还没 init
        就先 init"的判据,而去读 `_ready` 这种私有字段是有代价的 —— 它让外部代码
        与实现细节耦合,以后加个连接池就会静默失效。
        """
        return bool(self._enabled and self._ready)

    async def init(self) -> None:
        """建库建表。失败只记日志并自我停用,不阻断服务启动。"""
        if not self._enabled:
            return
        try:
            await asyncio.to_thread(self._init_sync)
            self._ready = True
            logger.info("scan history ready at %s", self._path)
        except Exception:  # noqa: BLE001 - 历史是增强,坏了不能拖死服务
            self._enabled = False
            logger.warning("scan history disabled: cannot open %s", self._path, exc_info=True)

    def _init_sync(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        # timeout 是**另一个进程持有写锁**时的等待上限。默认 5 秒,
        # 而一次千级子域的扫描写快照可能刚好压在边界上;两个 exe 实例指向同一个
        # data/ 时更是常态。等久一点,换一个"慢但成功",比丢一行历史划算。
        conn = sqlite3.connect(str(self._path), check_same_thread=False, timeout=15.0)
        try:
            # WAL:读写不互相阻塞;NORMAL 同步在"进程崩溃最多丢最后一个事务"与性能间取平衡。
            #
            # 这两条 PRAGMA 是**优化**,不是正确性前提:另一个进程正持写锁时
            # `journal_mode=WAL` 会抛 "database is locked"。原来的写法是让整个
            # init 失败 → `_enabled=False` → **历史功能静默消失**,只在 /readyz 里
            # 看得见。宁可退回默认日志模式接着用,也不要静默关掉一个功能。
            for pragma in ("PRAGMA journal_mode=WAL", "PRAGMA synchronous=NORMAL"):
                try:
                    conn.execute(pragma)
                except sqlite3.Error as exc:
                    logger.warning("history: %s failed (%s); continuing", pragma, exc)
            conn.executescript(_SCHEMA)
            conn.commit()
        except Exception:
            conn.close()
            raise
        self._conn = conn

    async def close(self) -> None:
        if self._conn is None:
            return
        try:
            await asyncio.to_thread(self._close_sync)
        except Exception:  # noqa: BLE001
            logger.warning("failed to close history db", exc_info=True)

    def _close_sync(self) -> None:
        # 拿锁:否则正在写的线程会撞上"已关闭的连接",丢掉的恰好是关停那一瞬间的行。
        # dns_memory 的 close 一直是这么做的,这里漏了。
        with self._lock:
            if self._conn is None:
                return
            try:
                # 把 -wal 合回主库。WAL 模式下**已提交的数据可能还留在 -wal 里**:
                # 直接拷走 reconifyx.db 会静默丢掉这些历史(实测主库 16KB / wal 107KB)。
                # 失败不影响关闭本身,只是留给下次打开时重建。
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
            try:
                self._conn.close()
            finally:
                self._conn = None
                # 就绪位必须跟着连接一起落下(1.1.4)。以前只置 `_conn = None`,
                # `_ready` 永远是 True,于是 close() 之后 record()/previous() 看起来
                # "库还在",实际每一步都静默落空。
                self._ready = False

    # ---------------- 写入 ----------------

    async def record(self, snapshot: Dict[str, Any]) -> None:
        """记录一次完成的扫描。snapshot 需含 domain / plan / job_id / finished_at。"""
        if not (self._enabled and self._ready):
            return
        try:
            await asyncio.to_thread(self._record_sync, snapshot)
        except Exception:  # noqa: BLE001
            logger.warning("failed to record scan history", exc_info=True)

    def _record_sync(self, snapshot: Dict[str, Any]) -> None:
        domain = str(snapshot.get("domain") or "")
        plan = str(snapshot.get("plan") or "")
        if not domain or not plan:
            return
        # 判空必须在**锁内**(1.1.4)。放在锁外的话,check 与 execute 之间存在窗口:
        # close() 正好在这个窗口里把 _conn 置 None,于是这行历史被静默丢掉
        # (record() 不抛、不打日志),或者撞 AttributeError 被记成一条 warning。
        # 真实触发点是服务关停:lifespan 的 finally 先关库,而刚跑完的扫描任务
        # 还在 _finalize_completed 里写历史 —— 结果 JSON 落盘了、历史行没了,
        # 下一次 diff 显示"首次记录",当天的变化监控静默失效。
        with self._lock:
            if self._conn is None:
                return
            self._conn.execute(
                "INSERT INTO scans (domain, plan, job_id, finished_at, risk_score,"
                " degraded, total_found, total_live, snapshot)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    domain,
                    plan,
                    str(snapshot.get("job_id") or ""),
                    float(snapshot.get("finished_at") or time.time()),
                    int(snapshot.get("risk_score") or 0),
                    1 if snapshot.get("degraded") else 0,
                    int(snapshot.get("total_found") or 0),
                    int(snapshot.get("total_live") or 0),
                    json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")),
                ),
            )
            # 裁剪:只留最近 N 次(按 finished_at 倒序,含刚插入的这条)
            self._conn.execute(
                "DELETE FROM scans WHERE domain=? AND plan=? AND id NOT IN ("
                " SELECT id FROM scans WHERE domain=? AND plan=?"
                " ORDER BY finished_at DESC, id DESC LIMIT ?)",
                (domain, plan, domain, plan, self._max_per_domain),
            )
            self._conn.commit()

    # ---------------- 读取 ----------------

    async def previous(
        self,
        domain: str,
        plan: str,
        exclude_job_id: str,
        before: Optional[float] = None,
        healthy_only: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """取该 (domain, plan) 上一次**不同于本次**的完整快照(差异对比的基线)。

        ``before`` 是本次扫描的完成时间。**传它**,别依赖"最新那条":
        对历史里某一次旧任务调 `/scan/{id}/diff` 时,按 `finished_at DESC` 取到的
        是**未来**的那次扫描,新增/消失的方向会整体倒置 —— 看起来"多了一个主机",
        其实是它后来消失了。

        ``healthy_only`` 跳过降级快照(1.1.4)。为什么这是必须的:一次上游全挂的
        扫描会把它自己(几乎空白的结果)写成最新快照;下一次正常扫描拿它当基线,
        所有资产都成了"新增" —— ``--fail-on-new`` 于是对**什么都没变**的一天
        返回 3。项目自己写的规则是"不完整的数据不该用来判断变化",这条规则对
        「当前结果」生效了,对「基线」也必须生效。
        """
        if not (self._enabled and self._ready):
            return None
        try:
            return await asyncio.to_thread(
                self._previous_sync, domain, plan, exclude_job_id, before, healthy_only
            )
        except Exception:  # noqa: BLE001
            logger.warning("failed to read previous scan", exc_info=True)
            return None

    def _previous_sync(
        self,
        domain: str,
        plan: str,
        exclude_job_id: str,
        before: Optional[float] = None,
        healthy_only: bool = False,
    ) -> Optional[Dict[str, Any]]:
        if self._conn is None:
            return None
        sql = "SELECT snapshot FROM scans WHERE domain=? AND plan=? AND job_id<>?"
        params: list = [domain, plan, exclude_job_id]
        if before is not None:
            sql += " AND finished_at < ?"
            params.append(float(before))
        if healthy_only:
            sql += " AND degraded = 0"
        sql += " ORDER BY finished_at DESC, id DESC LIMIT 1"
        with self._lock:
            row = self._conn.execute(sql, tuple(params)).fetchone()
        if row is None:
            return None
        payload = json.loads(row[0])
        # 合法 JSON 但不是对象(`[]`、`123`)时,下游 `previous.get(...)` 会 AttributeError
        # → 该域的 diff 一直 500,直到下一条好数据进来。坏数据只该毁掉它自己。
        if not isinstance(payload, dict):
            logger.warning("ignoring non-object snapshot for %s/%s", domain, plan)
            return None
        return payload

    async def recent(self, domain: str, limit: int = 20) -> List[Dict[str, Any]]:
        """某域名的历史扫描列表(不含 snapshot 正文),按时间倒序。"""
        if not (self._enabled and self._ready):
            return []
        try:
            return await asyncio.to_thread(self._recent_sync, domain, limit)
        except Exception:  # noqa: BLE001
            logger.warning("failed to list scan history", exc_info=True)
            return []

    async def snapshots(
        self, domain: str, plan: str, limit: int = 2, healthy_only: bool = False
    ) -> List[Dict[str, Any]]:
        """取最近 N 次扫描的**完整快照**,按时间倒序。

        与 `previous()` 的区别是"谁决定基线":`previous()` 服务的是"刚跑完这一次,
        对比上一次";而这条是"我没有刚跑完的结果,只想看最近两次之间发生了什么"——
        `reconifyx diff <domain>` 用的就是它,这样**不必重新扫描**也能看变化,
        也就不会因为"随手查一下"而多打一轮上游。

        ``healthy_only`` 只取非降级快照(1.1.4):降级那次要么缺一大半资产、要么
        是空清单,拿它做任何一侧的对比都会得到"全新增"或"全消失"这种假结论。
        """
        if not (self._enabled and self._ready):
            return []
        try:
            return await asyncio.to_thread(
                self._snapshots_sync, domain, plan, limit, healthy_only
            )
        except Exception:  # noqa: BLE001
            logger.warning("failed to read scan snapshots", exc_info=True)
            return []

    def _snapshots_sync(
        self, domain: str, plan: str, limit: int, healthy_only: bool = False
    ) -> List[Dict[str, Any]]:
        if self._conn is None:
            return []
        sql = "SELECT snapshot FROM scans WHERE domain=? AND plan=?"
        if healthy_only:
            sql += " AND degraded = 0"
        sql += " ORDER BY finished_at DESC, id DESC LIMIT ?"
        with self._lock:
            rows = self._conn.execute(
                sql, (domain, plan, max(1, min(limit, 50)))
            ).fetchall()
        out: List[Dict[str, Any]] = []
        for row in rows:
            try:
                payload = json.loads(row[0])
            except (ValueError, TypeError):
                # 一行坏数据不该让"看变化"这件事整体失败:跳过它,继续看别的。
                logger.warning("skipping unreadable snapshot row", exc_info=True)
                continue
            if isinstance(payload, dict):
                out.append(payload)
        return out

    def _recent_sync(self, domain: str, limit: int) -> List[Dict[str, Any]]:
        if self._conn is None:
            return []
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {_LIGHT_COLUMNS} FROM scans WHERE domain=?"
                " ORDER BY finished_at DESC, id DESC LIMIT ?",
                (domain, max(1, min(limit, 200))),
            ).fetchall()
        return [
            {
                "job_id": r[0],
                "plan": r[1],
                "finished_at": r[2],
                "risk_score": r[3],
                "degraded": bool(r[4]),
                "total_found": r[5],
                "total_live": r[6],
            }
            for r in rows
        ]

    async def stats(self) -> Dict[str, int]:
        """给 /metrics 的基本统计。"""
        if not (self._enabled and self._ready):
            return {"scans": 0, "domains": 0}
        try:
            return await asyncio.to_thread(self._stats_sync)
        except Exception:  # noqa: BLE001
            return {"scans": 0, "domains": 0}

    def _stats_sync(self) -> Dict[str, int]:
        if self._conn is None:
            return {"scans": 0, "domains": 0}
        with self._lock:
            scans = self._conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            domains = self._conn.execute(
                "SELECT COUNT(DISTINCT domain) FROM scans"
            ).fetchone()[0]
        return {"scans": int(scans), "domains": int(domains)}
