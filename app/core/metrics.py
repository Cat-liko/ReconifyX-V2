"""进程内指标 —— 零依赖,手写 Prometheus 文本暴露格式。

为什么不引 prometheus_client
----------------------------
那个库会把整个 ``prometheus_client`` 打进 PyInstaller 单文件包(约 1 MB),还带来
它自己的 multiprocess 目录约定。本项目是单进程本地服务,需要的只是十几个计数器。
自己实现 60 行,换掉一个依赖 + 更小的二进制体积,划算。

语义约定
--------
- counter(``inc``):只增不减,用于请求数 / 扫描数 / 错误数;
- gauge(``gauge``):瞬时值,每次采到就覆盖,用于队列长度 / 缓存条目数。
只在事件循环里读写,因此不需要锁(所有写入点都是协程)。
"""

import re
from typing import Dict, List, Optional, Tuple

#: 单个指标允许的 label 组合上限。
#:
#: 为什么必须有这个上限:``/metrics`` 是给探针高频抓的、而且(见 guards.py)不打限流。
#: 只要有一个 label 值来自请求(比如 URL path),外部就能用随机路径无限新建时间序列 ——
#: 这不只是内存问题,``render()`` 是同步拼一个 O(N) 字符串,序列一多每次抓取都会把
#: 事件循环卡住。所以这里做一道**兜底**闸:超过上限后新组合统一归到 ``__overflow__``,
#: 数值不丢(总量仍对),只是不再细分。调用方仍应先把 path 归一化成路由模板。
_MAX_SERIES_PER_METRIC = 500

#: 不透明 id 的特征:足够长的十六进制串,或长到不像静态路径段的混合串。
#: ``/scan/9f2c1ab3de44`` 只该占一条序列,而不是每个 job 一条。
_OPAQUE_SEGMENT_RE = re.compile(r"^(?:[0-9a-f]{8,}|[A-Za-z0-9_.-]{24,})$")


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _label_key(labels: Dict[str, str]) -> str:
    """稳定排序的 label 串:同一组 label 必须永远映射到同一个 key 上。"""
    if not labels:
        return ""
    inner = ",".join(f'{k}="{_escape(str(v))}"' for k, v in sorted(labels.items()))
    return "{" + inner + "}"


def _num(value: float) -> str:
    if value == int(value):
        return str(int(value))
    return repr(round(value, 6))


class Metrics:
    """登记表 + 一个计数器/仪表盘混合容器。"""

    def __init__(self) -> None:
        self._series: Dict[str, Dict[str, float]] = {}
        self._meta: Dict[str, Tuple[str, str]] = {}

    def describe(self, name: str, kind: str, help_text: str) -> None:
        """声明指标类型与说明(只影响 HELP/TYPE 注释行)。"""
        self._meta[name] = (kind, help_text)

    def inc(self, name: str, value: float = 1.0, **labels: str) -> None:
        series = self._series.setdefault(name, {})
        key = _label_key(labels)
        if key not in series and len(series) >= _MAX_SERIES_PER_METRIC:
            # 基数兜底:超出上限的新 label 组合并到一条,避免被外部输入打爆。
            key = _label_key({"__overflow__": "max series reached"})
        series[key] = series.get(key, 0.0) + value

    def counter_set(self, name: str, value: float, **labels: str) -> None:
        """把 counter 设成一个**绝对累计值**,而不是再加一笔。

        给"上游本身就是累计计数"的场合用(cache / single-flight 的 stats() 就是这种)。
        上一版用 ``inc()`` 拿累计值叠加,于是每抓一次 ``/metrics`` 就把历史总量又加
        一遍 —— 计数器变成"抓取次数 × 真实事件数",``rate()``/``increase()`` 全失真,
        缓存命中率面板永远是错的。绝对赋值才是 Prometheus 期望的 /metrics 语义。
        """
        self._series.setdefault(name, {})[_label_key(labels)] = float(value)

    def gauge(self, name: str, value: float, **labels: str) -> None:
        self._series.setdefault(name, {})[_label_key(labels)] = float(value)

    def render(self) -> str:
        lines: List[str] = []
        for name in sorted(self._series):
            kind, help_text = self._meta.get(name, ("gauge", name))
            lines.append(f"# HELP {name} {help_text}")
            lines.append(f"# TYPE {name} {kind}")
            for labels, value in sorted(self._series[name].items()):
                lines.append(f"{name}{labels} {_num(value)}")
        return "\n".join(lines) + ("\n" if lines else "")

    def reset(self) -> None:
        """清空(测试用)。"""
        self._series.clear()


METRICS = Metrics()

# ---- 指标声明(集中在这里,避免散落各处拼错名字)----
METRICS.describe("reconifyx_requests_total", "counter", "HTTP requests handled")
METRICS.describe("reconifyx_request_seconds_sum", "counter", "Total request handling time")
METRICS.describe("reconifyx_rate_limited_total", "counter", "Requests rejected by rate limiter")
METRICS.describe("reconifyx_auth_failed_total", "counter", "Requests rejected by API key check")
METRICS.describe("reconifyx_scans_total", "counter", "Scan jobs that reached a terminal state")
METRICS.describe("reconifyx_scan_failures_total", "counter", "Scan jobs that failed")
METRICS.describe("reconifyx_scan_seconds_sum", "counter", "Total scan execution time")
METRICS.describe("reconifyx_jobs", "gauge", "Scan jobs currently held in memory")
METRICS.describe("reconifyx_cache_entries", "gauge", "Entries in the result cache")
METRICS.describe("reconifyx_cache_events_total", "counter", "Cache lookups by outcome")
METRICS.describe("reconifyx_singleflight_total", "counter", "Single-flight events")
METRICS.describe("reconifyx_history_scans", "gauge", "Scan snapshots stored in history DB")
METRICS.describe("reconifyx_history_domains", "gauge", "Distinct domains in history DB")
METRICS.describe("reconifyx_build_info", "gauge", "Build information")


def normalize_path(path: str) -> str:
    """把请求路径压成有界的指标标签(路由模板的近似)。

    优先用路由模板(``/scan/{job_id}``),拿不到模板时退化成这个函数:把不透明 id
    段换成 ``<var>``,再限制段数。目标是"同一类请求永远映射到同一条序列",
    而不是"记住用户打了哪些 404 路径"。
    """
    raw = (path or "/").split("?", 1)[0]
    parts = [part for part in raw.split("/") if part]
    if not parts:
        return "/"
    normalized = ["<var>" if _OPAQUE_SEGMENT_RE.match(part) else part for part in parts]
    # 只保留前 3 段:再深的路由对运维没有诊断价值,却能让基数无限增长
    if len(normalized) > 3:
        normalized = normalized[:3] + ["..."]
    return "/" + "/".join(normalized)


def observe_request(path: str, status: int, seconds: float) -> None:
    """记账一次请求。``path`` 必须是路由模板或已归一化的路径,不能是原始 URL。"""
    METRICS.inc("reconifyx_requests_total", path=path, status=str(status))
    METRICS.inc("reconifyx_request_seconds_sum", seconds)


def render_text(extra_gauges: Optional[Dict[str, float]] = None) -> str:
    """渲染全部指标。``extra_gauges`` 用于临时注入几个采集时才拿得到的值。"""
    for name, value in (extra_gauges or {}).items():
        METRICS.gauge(name, value)
    return METRICS.render()
