"""请求守卫 —— API Key 鉴权 + 每 IP 令牌桶限流。

定位先说清楚
------------
**默认不鉴权**。本工具默认只监听 127.0.0.1,单机单用户,加鉴权只会碍事。
但一旦你把 ``HOST`` 改成 0.0.0.0(容器/内网共享),任何人都能用它去打任意域名 ——
这时候 ``API_KEY`` 就是必须的。所以这里的策略是:

  - ``API_KEY`` 为空 → 完全跳过鉴权检查(不是"空 key 也能过",而是不启用这道闸);
  - ``API_KEY`` 非空 → 所有"会对外发起探测"的路径都要求 ``X-API-Key`` 头,
    比较用 ``hmac.compare_digest`` 做定长比较,避免时序侧信道。

限流是**防误用**而不是安全边界:真正的边界是 API_KEY 和监听地址。令牌桶按客户端 IP
计数,只约束 API 路径,静态页与健康检查不计入 —— 否则浏览器一刷新就把额度耗光。

鉴权与限流**不是同一批路径**(1.1.4)
------------------------------------
上一版用同一个 ``GUARDED_PREFIXES`` 前缀同时决定"要不要鉴权"和"要不要扣令牌",
于是 ``GET /scan/{job_id}``(纯内存读取,一个包都不发)和 ``POST /scan``(跑完整条
管线)抢同一个桶。真实的后果不是理论上的:WebUI 批量模式会为 N 个 job 并发轮询,
每个 1.2s 一次,``BATCH_MAX_DOMAINS=20`` 就是约 1000 次/分钟,是默认 240/分钟的
四倍 —— 一批 20 个域名里有十几个明明在后台跑成功了,表格里却显示"失败:
rate limit exceeded"。所以两个判断分开:

    - ``requires_guard``     :要不要 API Key(数据面全要,包括轮询)
    - ``requires_rate_limit``:要不要扣令牌(只有"真会干活"的调用才扣)
"""

import hmac
import time
from typing import Dict, Tuple

# 需要守卫的路径前缀(会对外发起真实探测的端点)
GUARDED_PREFIXES = ("/scan", "/dns", "/history", "/debug")

#: 这些前缀下的 **GET** 是纯读取:轮询 job 状态、导出内存里的结果、看历史列表。
#: 它们不扣令牌 —— 一次 20 个域名的批量扫描就是 20 路 × 50 次/分钟的并发轮询,
#: 拿来和"发起一次扫描"抢同一个桶,只会把成功的扫描显示成失败。
#: 注意:鉴权不受影响,这些路径照样要 API Key(数据面必须守)。
READ_ONLY_PREFIXES = ("/scan", "/history")

#: 这些前缀下的 GET 也会真干活(查 DNS、跑整条管线),必须限流。
WORKING_GET_PREFIXES = ("/dns", "/debug")

# 不做限流的路径(健康检查与指标是给探针高频拉取的)
UNMETERED_PATHS = frozenset({"/healthz", "/readyz", "/metrics", "/openapi.json", "/docs", "/redoc"})


def requires_guard(path: str) -> bool:
    """该路径是否需要**鉴权**。

    语义是"会不会碰到目标数据",所以只读轮询也算 —— 别人能读到你的资产清单,
    和能让你去扫一个域名,是两件不同的坏事,都要挡。
    """
    if path in UNMETERED_PATHS:
        return False
    return any(path.startswith(prefix) for prefix in GUARDED_PREFIXES)


def requires_rate_limit(path: str, method: str = "GET") -> bool:
    """该请求是否要扣一个令牌。

    只有"会消耗时间或上游配额"的调用才扣:发起扫描(POST)、查 DNS、跑调试扫描。
    只读的 GET(轮询状态 / 导出结果 / 历史列表)不扣 —— 它们没有成本,却最容易
    被正常的并发轮询放大成 429。
    """
    verb = (method or "GET").upper()
    if verb not in ("GET", "HEAD"):
        # POST /scan、POST /scan/batch —— 一次就是整条管线,必须限流
        return requires_guard(path)
    if any(path.startswith(prefix) for prefix in READ_ONLY_PREFIXES):
        return False
    return any(path.startswith(prefix) for prefix in WORKING_GET_PREFIXES)


def api_key_ok(expected: str, provided: "str | None") -> bool:
    """校验 API Key。expected 为空 → 未启用鉴权,一律通过。"""
    if not expected:
        return True
    if not provided:
        return False
    # 定长比较:直接 != 会泄露"前几个字符对了"的时间信息。
    #
    # 必须先编码成 bytes 再比:CPython 的 compare_digest 只接受**纯 ASCII** 的 str,
    # 碰到中文/带重音的 key 会抛 TypeError("comparing strings with non-ASCII
    # characters is not supported")。于是 `API_KEY=密钥` 这种在中文环境里完全自然的
    # 配置会让**每一个**受保护端点返回 500 —— 服务看起来活着(健康检查不走鉴权),
    # 但 API 全坏,连正确 key 也是 500。bytes 比较对任意 UTF-8 都成立。
    return hmac.compare_digest(expected.encode("utf-8"), provided.encode("utf-8"))


class TokenBucket:
    """每 key 一个令牌桶(按客户端 IP)。

    参数含义:
      per_minute: 每分钟补充的令牌数(稳态速率);
      burst:      桶容量(允许的瞬时突发)。

    实现刻意简单:惰性补充(每次访问按经过时间补),不为每个 key 起定时器。
    条目数超过上限时清理久未访问的 key,防止被伪造源 IP 打爆内存。
    """

    __slots__ = ("_rate", "_capacity", "_buckets", "_max_buckets", "_idle_seconds")

    def __init__(self, per_minute: int, burst: int):
        self._rate = max(1, per_minute) / 60.0     # 每秒补充的令牌
        self._capacity = max(1, burst)
        self._buckets: Dict[str, Tuple[float, float]] = {}  # key -> (tokens, last_ts)
        self._max_buckets = 4096
        self._idle_seconds = 600.0

    def allow(self, key: str, now: "float | None" = None) -> bool:
        """取一个令牌。返回 False 表示应回 429。"""
        now = time.time() if now is None else now
        tokens, last = self._buckets.get(key, (float(self._capacity), now))
        # 惰性补充
        tokens = min(self._capacity, tokens + (now - last) * self._rate)
        if tokens < 1.0:
            self._buckets[key] = (tokens, now)
            self._maybe_prune(now)
            return False
        self._buckets[key] = (tokens - 1.0, now)
        self._maybe_prune(now)
        return True

    def _maybe_prune(self, now: float) -> None:
        if len(self._buckets) <= self._max_buckets:
            return
        stale = [k for k, (_, ts) in self._buckets.items() if now - ts > self._idle_seconds]
        for key in stale:
            self._buckets.pop(key, None)
        # 还是太多(可能是被大量不同源 IP 刷):直接清空,宁可短暂放宽也不无限涨
        if len(self._buckets) > self._max_buckets:
            self._buckets.clear()

    def retry_after_seconds(self, key: str) -> int:
        """给 429 响应用:距离能再取到 1 个令牌还有多久。"""
        tokens, _last = self._buckets.get(key, (0.0, 0.0))
        missing = max(0.0, 1.0 - tokens)
        return max(1, int(missing / self._rate) + 1)

    def size(self) -> int:
        return len(self._buckets)
