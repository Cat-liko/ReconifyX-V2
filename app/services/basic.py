"""Basic 探测逻辑 —— 免费被动子域名发现引擎(零成本、可无限查、带完整性信号)。

不依赖任何付费额度。并发聚合多个免费被动数据源,并把"每个源本次是否健康"
如实上报给调用方,避免"某些源被限流 → 返回 0 子域名却 HTTP 200"这种对
付费用户致命的静默失败。

数据源分层(按稳定性 / 价值):
  骨干(证书透明度,子域名覆盖最全,互为热备):
    1. crt.sh       —— 带指数退避重试(后端偶发 502/超时)
    2. CertSpotter  —— 与 crt.sh 同类,crt.sh 挂时顶上;匿名可用,配 key 限额更高
  增强(第三方中转,唯一带出 IP+端口+指纹,补齐 assets):
    3. FOFA         —— 私人中转站,挂了不影响 degraded 判定,只是 assets 退化为空

设计要点:
  - 全异步 httpx.AsyncClient,多源并发拉取(asyncio.gather)。
  - 每个源独立超时 / 失败隔离,并返回 SourceHealth(ok/count/detail)。
  - 结果统一清洗:小写、去尾点、剥通配符、归属校验、FQDN 合法性、set 去重、升序。
  - degraded 语义:任一"骨干"源失败即视为结果可能不完整。
"""

import asyncio
import json
import logging
import math
import re
from typing import Any, Dict, List, Optional, Set, Tuple

import httpx

from app.core.config import Settings
from app.core.domain import FQDN_RE
from app.core.publicsuffix import embedded_registrable_domain
from app.schemas.scan import AssetRecord, SourceHealth
from app.services import sources as passive_sources
from app.services.sources import state as source_state
from app.services.sources.base import SourceResult, rate_limited

logger = logging.getLogger(__name__)

_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

# 哪些源属于"骨干":骨干失败才算 degraded(增强源限流是常态,不影响完整性判断)
_BACKBONE_SOURCES = {"crt.sh", "certspotter"}

#: 单源产出的容器。1.1.1 起统一在 `app/services/sources/base.py` 定义(新增源
#: 与这三个老源共用同一个类),下游的合并逻辑因此一行都不用改。
_SourceResult = SourceResult



def _is_fofa_noise(h: str, domain: str, max_depth: int) -> bool:
    """FOFA 噪声判定:子域段里嵌了别人的注册域,或层级过深 → 判为拼接垃圾。

    FOFA 的 ``domain=`` 是模糊命中,会混入别人拿本域当反代/DNS 后缀拼出的脏记录
    (如 ``ai.webproxy.jd.com.example.com``)。

    判定必须"按后缀"而不是"按单个标签":
    早期实现只要任一标签命中 TLD 表就丢弃,结果把 ``cn.example.com`` /
    ``me.example.com`` / ``co.example.com`` 这类**完全合法**的子域全部误杀
    —— 单标签恰好与某 TLD 同名是极常见的命名习惯。
    现在交给 publicsuffix.embedded_registrable_domain 判:
    只有"子域段以 ``<名字>.<公共后缀>`` 结尾"才算嵌了别人的注册域,并且认识
    ``com.cn`` / ``co.uk`` 这类两标签后缀。
    """
    if not h.endswith("." + domain):
        return False  # 恰等于 domain 或非归属,交给 _is_valid_fqdn 统一裁决
    sub = h[: -(len(domain) + 1)]
    labels = sub.split(".")
    if len(labels) > max_depth:
        return True
    return bool(embedded_registrable_domain(labels))


def _clean_host(s: str) -> str:
    s = (s or "").strip().lower().rstrip(".")
    if s.startswith("*."):
        s = s[2:]
    return s


def _is_valid_fqdn(h: str, domain: str) -> bool:
    if not h or "*" in h:
        return False
    if not (h == domain or h.endswith("." + domain)):
        return False
    return FQDN_RE.fullmatch(h) is not None


# ---------------- 各数据源 ----------------

async def _fetch_crtsh(client: httpx.AsyncClient, domain: str, s: Settings) -> _SourceResult:
    r = _SourceResult("crt.sh")
    last_err = ""
    timed_out = False
    # crt.sh 后端偶发 502/超时,做指数退避重试
    for attempt in range(s.CRTSH_RETRIES + 1):
        try:
            resp = await client.get(
                s.CRTSH_URL,
                # deduplicate=Y:crt.sh 对同一证书会在多张日志里重复返回,
                # 让服务端先去重,显著减少传输量与下面的解析开销。
                params={"q": f"%.{domain}", "output": "json", "deduplicate": "Y"},
                timeout=s.SOURCE_TIMEOUT_SECONDS,
            )
            # 429 不是瞬时故障:重试只会让上游更烦,而且重试完 detail 会变成
            # `failed after retries: HTTPStatusError` —— 既看不出是限流,也进不了
            # 冷却(冷却判据只认 `rate-limited` / `retry_after`)。所以单独收口,
            # 并把上游在 Retry-After 里写的秒数带出去。
            if resp.status_code == 429:
                return rate_limited(r, resp)
            resp.raise_for_status()
            # 超大响应(大域名动辄数十 MB)不是瞬时故障,重试也不会变小:
            # 直接判该源失败并如实上报,避免把畸形/超大 JSON 读进解析器。
            if len(resp.content) > s.SOURCE_MAX_BYTES:
                return r.finalize(
                    ok=False,
                    detail=(
                        f"response too large ({len(resp.content)} > "
                        f"{s.SOURCE_MAX_BYTES} bytes)"
                    ),
                )
            text = resp.text.strip()
            try:
                rows = resp.json()
            except json.JSONDecodeError:
                # crt.sh 偶尔返回逐行 JSON 对象
                rows = [json.loads(line) for line in text.splitlines() if line.strip()]
            for row in rows:
                name_value = row.get("name_value", "") or ""
                common = row.get("common_name", "") or ""
                for raw in name_value.split("\n") + [common]:
                    h = _clean_host(raw)
                    if h:
                        r.fqdns.add(h)
            return r.finalize(ok=True)
        except httpx.TimeoutException as exc:
            # **超时不再重试**(1.1.8)。实测 crt.sh 三分之二的失败是读超时,每次
            # 都吃满 12 秒;重试 2 次等于把"这个源挂了"变成"整次 Basic 多等 39 秒"
            # —— 而超时重试的收益极低:上游真慢的时候,再来一次也一样慢。
            # 502/404/空响应这种**快速失败**仍然重试(见下面的分支),那才是重试
            # 真正有用的场景。
            last_err = type(exc).__name__
            timed_out = True
            break
        except Exception as exc:  # noqa: BLE001
            last_err = type(exc).__name__
            if attempt < s.CRTSH_RETRIES:
                await asyncio.sleep(s.CRTSH_RETRY_BACKOFF * (2 ** attempt))
    if timed_out:
        # 措辞要准:这里没有"重试后仍失败",而是"第一次就超时,按设计不再重试"。
        # 写成 failed after retries 会让人以为它试了三次。
        return r.finalize(
            ok=False, detail=f"timeout after {s.SOURCE_TIMEOUT_SECONDS:g}s (not retried)"
        )
    return r.finalize(ok=False, detail=f"failed after retries: {last_err}")


async def _fetch_certspotter(client: httpx.AsyncClient, domain: str, s: Settings) -> _SourceResult:
    r = _SourceResult("certspotter")
    try:
        headers = {}
        if s.CERTSPOTTER_TOKEN:
            headers["Authorization"] = f"Bearer {s.CERTSPOTTER_TOKEN}"
        resp = await client.get(
            s.CERTSPOTTER_URL.format(domain=domain),
            headers=headers or None,
            timeout=s.SOURCE_TIMEOUT_SECONDS,
        )
        # 429 = 匿名限额用尽,如实标记而非静默吞掉。
        # 必须走 rate_limited 而不是 finalize:上游通常在 Retry-After 里写明要等多久,
        # finalize 会把那个数字丢掉,冷却只能退化成默认值(900s)—— 上游要求一小时的
        # 场合我们每 15 分钟又会去敲一次门,这正是冷却机制要消灭的行为。
        if resp.status_code == 429:
            return rate_limited(r, resp)
        resp.raise_for_status()
        for issuance in resp.json() or []:
            for raw in issuance.get("dns_names", []) or []:
                h = _clean_host(raw)
                if h:
                    r.fqdns.add(h)
        return r.finalize(ok=True)
    except Exception as exc:  # noqa: BLE001
        return r.finalize(ok=False, detail=type(exc).__name__)


async def _fetch_fofa(client: httpx.AsyncClient, domain: str, s: Settings) -> _SourceResult:
    """FOFA 第三方中转站:唯一能带出 IP+端口+指纹的源,用于补齐 assets。

    两步鉴权(全自动,无需手抄 cookie):
      1) 用密码 POST 解锁页,Set-Cookie 返回 mk_encrypt(有效期约 1h);
      2) 复用该 cookie POST function.php 查询,返回 extended 模式 JSON。
    结果行 7 字段:[host, ip, title, port, city, product, protocol]。
    未配置 FOFA_PASSWORD 时直接跳过(标记 skipped,不算失败)。
    """
    r = _SourceResult("fofa")
    if not s.FOFA_PASSWORD:
        return r.finalize(ok=False, detail="disabled (no password)")
    # 只对"连接层"瞬时错误退避重试(TCP 连不上/超时);中转站是三方 VPS,密集访问偶发。
    # 业务层失败(error=true / bad json)不在这里重试 —— 那是稳定故障,重试纯属浪费预算。
    last_err = ""
    for attempt in range(s.FOFA_RETRIES + 1):
        try:
            # 1) 密码换 mk_encrypt cookie(写入 client 自身的 cookie jar)
            await client.post(
                s.FOFA_UNLOCK_URL,
                data={s.FOFA_PWD_FIELD: s.FOFA_PASSWORD},
                timeout=s.SOURCE_TIMEOUT_SECONDS,
            )
            # 2) 查询:domain="example.com" 语法命中该域全部关联资产
            resp = await client.post(
                s.FOFA_QUERY_URL,
                headers={
                    "X-Requested-With": "XMLHttpRequest",
                    "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
                },
                data={
                    "action": "fofa_cx",
                    "fofa_yf": f'domain="{domain}"',
                    "fofa_ts": str(s.FOFA_RESULT_SIZE),
                },
                timeout=s.SOURCE_TIMEOUT_SECONDS,
            )
            resp.raise_for_status()
            payload = resp.json()
            break  # 请求链路走通,跳出重试(业务层解析在循环外做)
        except (httpx.TransportError, httpx.TimeoutException) as exc:
            # 连接层瞬时错误:退避重试
            last_err = type(exc).__name__
            if attempt < s.FOFA_RETRIES:
                await asyncio.sleep(s.FOFA_RETRY_BACKOFF * (2 ** attempt))
                continue
            return r.finalize(ok=False, detail=f"connect failed after retries: {last_err}")
        except Exception as exc:  # noqa: BLE001 - 非连接层异常(如 HTTP 4xx/5xx),不重试
            return r.finalize(ok=False, detail=type(exc).__name__)
    try:
        # 中转站错误(cookie 失效/额度问题)会置 error=true,如实标记而非静默吞
        if not isinstance(payload, dict) or payload.get("error"):
            detail = "unlocked failed" if isinstance(payload, dict) else "bad json"
            return r.finalize(ok=False, detail=detail)
        for row in payload.get("results", []) or []:
            if not isinstance(row, list) or len(row) < 2:
                continue
            host_field = row[0] or ""
            ip = (row[1] or "").strip()
            port = str(row[3]).strip() if len(row) > 3 and row[3] else ""
            product = (row[5] or "").strip() if len(row) > 5 else ""
            # host 字段可能是 "sub.example.com:2053" 或带协议,剥掉端口再清洗
            host = host_field.split("//")[-1].split("/")[0].split(":")[0]
            h = _clean_host(host)
            # 去噪:模糊命中的拼接垃圾(嵌别人 TLD / 层级过深)不进 fqdn,
            # 但其 IP+端口+指纹仍有价值,照常收进 ip_meta。
            if h and not _is_fofa_noise(h, domain, s.FOFA_MAX_SUB_DEPTH):
                r.fqdns.add(h)
                if _IPV4_RE.match(ip):
                    r.ip_by_fqdn.setdefault(h, set()).add(ip)
            # 端口/指纹挂到 IP 上,补齐 assets(存到 ip_meta,discover 汇总时消费)
            if _IPV4_RE.match(ip):
                meta = r.ip_meta.setdefault(ip, {"ports": set(), "products": set()})
                if port.isdigit():
                    meta["ports"].add(int(port))
                if product:
                    meta["products"].add(product)
        return r.finalize(ok=True)
    except Exception as exc:  # noqa: BLE001
        return r.finalize(ok=False, detail=type(exc).__name__)


def _merge_ip_maps(target: Dict[str, Set[str]], src: Dict[str, Set[str]]) -> None:
    for fqdn, ips in src.items():
        target.setdefault(fqdn, set()).update(ips)


def _annotate_unique(source_results: List[SourceResult], domain: str) -> None:
    """给每个源的 detail 追加"只有它找到了 N 个主机"。

    "多加几个源"是这一版的产品诉求,但半年后一定会有人问"这些源到底有没有用"。
    没有数字就没人敢删,清单只会无限变长。

    两个刻意的选择:

    1. **只统计被采纳的主机**(通过归属与 FQDN 校验的)。否则一个返回了 30 条
       别人家域名的源会显示"30 个独有主机",而它们一条都没进清单 —— 那种数字
       比没有数字更糟。
    2. **用计数法而不是两两求差**:host → 有多少个源见过它,只见过一次的才算独有。
       两两求差是 O(源数² × 主机数),泛解析域名上会真的卡住。
    """
    if len(source_results) < 2:
        return
    accepted: Dict[str, Set[str]] = {
        res.health.name: {h for h in res.fqdns if _is_valid_fqdn(h, domain)}
        for res in source_results
    }
    seen_count: Dict[str, int] = {}
    for hosts in accepted.values():
        for host in hosts:
            seen_count[host] = seen_count.get(host, 0) + 1
    for res in source_results:
        hosts = accepted.get(res.health.name) or set()
        unique = sum(1 for host in hosts if seen_count.get(host) == 1)
        if not unique:
            continue
        extra = f"{unique} host(s) no other source had"
        res.health.detail = f"{res.health.detail}; {extra}" if res.health.detail else extra


def _evidence_ledger(
    source_results: List[SourceResult], domain: str
) -> Tuple[Dict[str, int], Set[str]]:
    """返回 ``(host -> 有多少个**成功**的源报过它, 被骨干源报过的主机集合)``。

    这是"冗余"这个词唯一的可计算含义:两个互不相关的库都说某个主机存在,比一个库说
    它存在可信得多;而只有一个库说过、其余库明明跑成功了却没见到它,那是一条弱证据。

    只统计 ``ok=True`` 的源。失败/超时的源"没报告它"不能算作"没见过它" ——
    否则骨干源一挂,所有主机都会被打成"单源证据",一次扫描的每个资产都失去体重。

    第二个返回值是实测之后才补上的(理由见 ``_single_source_fqdns``)。
    """
    counts: Dict[str, int] = {}
    backbone_seen: Set[str] = set()
    for res in source_results:
        if not getattr(res.health, "ok", False):
            continue
        is_backbone = res.health.name in _BACKBONE_SOURCES
        for host in res.fqdns:
            if not _is_valid_fqdn(host, domain):
                continue
            counts[host] = counts.get(host, 0) + 1
            if is_backbone:
                backbone_seen.add(host)
    return counts, backbone_seen


def _single_source_fqdns(
    fqdns: List[str],
    support: Dict[str, int],
    backbone_seen: Set[str],
    ok_sources: int,
) -> List[str]:
    """挑出"只有一个源看到、没有任何骨干源佐证"的子域。

    这一条的第一版判据是"support == 1 就算弱",实测发现它错得很离谱:对 mozilla.org
    的一次真实扫描里,148 个子域有 125 个(84%)被打成弱证据 —— 因为 crt.sh 当次超时,
    剩下的主机几乎都只由 certspotter 一家给出。而 certspotter 是骨干源,它的结论就是
    这个工具的**主证据**,不是"可疑的旁证"。把主证据标成弱证据,等于把所有新增都隔离掉,
    监控从"太吵"直接变成"哑了"。

    所以判据收紧成:**没有任何骨干源见过,且只有一个源见过**。CT 见过的名字意味着它真的
    签发过证书,那是证据不是猜测;只有 RapidDNS / Wayback / urlscan 这类可选源见过的
    名字,才是真正的"单源孤证"。

    三个刻意的边界:

    1. **成功源少于 2 个时一律返回空**。只配了/只跑了一个源的时候,每个主机都只被一个
       源看到 —— 那不是"证据薄弱",那只是"我们只问了一个人"。
    2. 骨干源见过的,一律判**强**(理由见上)。
    3. ``support == 0``(主机只来自适配器/FOFA 兜底/DNS)不判弱:我们对它的来源没有记账,
       没有记录不等于证据薄弱。
    """
    if ok_sources < 2:
        return []
    return sorted(
        host for host in fqdns if support.get(host, 0) == 1 and host not in backbone_seen
    )


def _fill_host_sources(
    source_results: List[SourceResult],
    domain: str,
    out: Dict[str, List[str]],
) -> None:
    """把"这台主机是哪个源给出的"写进调用方传进来的字典(1.1.9)。

    为什么需要它:资产清单里的每一行都要能回答"这条记录凭什么在这里"。
    没有来源列,一份 5000 行的清单与一份 30 行的清单看起来一样权威 ——
    而实际上前者可能有 80% 只来自一个可选源。

    只记 ``ok=True`` 的源(与 `_evidence_ledger` 同一口径),只记通过归属与
    FQDN 校验的主机(与最终清单同一口径)。冷却/失败的源不参与:
    "它没被某个源看到"与"那个源这次没跑"是两件事。
    """
    for res in source_results:
        if not getattr(res.health, "ok", False):
            continue
        name = str(getattr(res.health, "name", "") or "")
        if not name:
            continue
        for host in res.fqdns:
            if not _is_valid_fqdn(host, domain):
                continue
            bucket = out.setdefault(host, [])
            if name not in bucket:
                bucket.append(name)


def _human_seconds(seconds: float) -> str:
    """把剩余秒数说成人话。给报告读的不是机器,`3120s` 需要心算。"""
    value = float(seconds or 0)
    if not math.isfinite(value):
        # `int(inf)` 会抛 OverflowError。读取侧已经夹过非有限值(见
        # state._remaining_seconds),这里是最后一道保险:报告文案永远不该
        # 成为一次扫描失败的原因。
        value = 0.0
    total = int(max(0, value))
    if total < 90:
        return f"{total}s"
    if total < 5400:
        return f"{round(total / 60)}m"
    return f"{round(total / 3600, 1)}h"


class _BuiltinSource:
    """内置源的调度载体:名字 + 取数协程函数。

    为什么需要它:冷却过滤只认 `.name`,调度只要一个可调用的 `fetch`;
    内置源原本是三个裸函数,没有名字可查。包一层之后,内置源与冗余源
    在 `_split_cooling` 看来是同一个形状,冷却规则只有一份实现。
    """

    __slots__ = ("name", "fetch")

    def __init__(self, name: str, fetch: Any):
        self.name = name
        self.fetch = fetch


def _builtin_fetchers() -> List[_BuiltinSource]:
    """三个内置源:crt.sh / CertSpotter / FOFA。

    名字必须与 `SourceHealth.name` / 冷却状态文件的 key 一致 —— 冷却读写都只认它。

    为什么用函数在**调用时**取模块全局,而不是模块级常量:测试普遍
    `monkeypatch.setattr(basic, "_fetch_crtsh", ...)` 来打桩,常量会把这些函数对象
    在 import 时就钉死,那些桩全部失效,单元测试就会开始向真实上游发请求。
    """
    return [
        _BuiltinSource("crt.sh", _fetch_crtsh),
        _BuiltinSource("certspotter", _fetch_certspotter),
        _BuiltinSource("fofa", _fetch_fofa),
    ]


def _split_cooling(
    sources: List, info: Dict[str, Dict[str, Any]]
) -> Tuple[List, List[Tuple[str, float, str]]]:
    """把"还在 429 冷却期"的源摘出来,返回 ``(能跑的源, [(名字, 剩余秒, 原因)])``。

    内置三源(`_BuiltinSource`)与冗余源(`PassiveSource`)都传进来 ——
    它们唯一的共同语言就是 `.name`,而这正是冷却状态文件的 key。

    为什么内置源也要过这里(1.1.4 修的缺陷):以前只过滤 `select_sources()` 返回的
    冗余源,而 crt.sh / CertSpotter / FOFA 由 `discover` 直接 `create_task`,
    永远不经过这道闸 —— 于是它们的 429 被**写进**状态文件,下一次扫描**照样发请求**,
    冷却只写不读。仓库 `data/source_state.json` 里那条真实运行留下的 `certspotter`
    记录就是这么来的。

    为什么要真跳过而不是"照跑但记一笔":冷却期的意义就是**不发请求**。
    照跑等于没做这件事 —— 上游看到的还是一个每十分钟敲一次门的客户端。
    """
    ready: List = []
    cooling: List[Tuple[str, float, str]] = []
    for src in sources:
        name = str(getattr(src, "name", ""))
        record = info.get(name) or {}
        try:
            remaining = float(record.get("seconds") or 0)
        except (TypeError, ValueError):
            remaining = 0.0
        if remaining > 0:
            cooling.append((name, remaining, str(record.get("reason") or "")))
        else:
            ready.append(src)
    return ready, cooling


async def _cooling_snapshot(settings: Settings) -> Dict[str, Dict[str, Any]]:
    """读一次冷却状态,并把读盘挪出事件循环。

    两个理由:
      1. `state.describe()` → `state.load()` → `path.read_text()` 是同步 IO。挂在
         事件循环上时,一次 Basic 开头的这一下会挡住所有并发请求(`/scan/{id}`
         轮询、`/metrics`、`/healthz` 全在排队)。`main._save_result` 早就把写结果
         挪进 `asyncio.to_thread`,这里与它保持一致。
      2. 读失败不能拖垮扫描:坏文件、权限不足都只该表现为"没有任何源在冷却"
         (与 `state.py` 的契约一致)。
    """
    try:
        return await asyncio.to_thread(source_state.describe, settings)
    except Exception:  # noqa: BLE001 - 冷却状态读不出来最多是少跳过几个源
        logger.debug("failed to read source cooldown state", exc_info=True)
        return {}


async def _record_rate_limits(results: List[SourceResult], settings: Settings) -> None:
    """把本次遇到的 429 / 额度耗尽写进冷却状态(一次扫描只落一次盘)。

    判据是"detail 说了限流" **或** "源自己给了 retry_after"。后者是给那些限流不体现在
    状态码上的源留的口子:hackertarget 额度用完时回的是 **200 + 一行自然语言**,
    如果只看 429,它会每轮扫描都被重试一遍(实测同一天连续三轮都是同一句
    `quota exceeded`)。

    为什么合并成一批:每次落盘都是"读 + mkstemp + os.replace",Windows 上单次
    15-25ms。6 个源同时被限流时逐个写会把事件循环整段堵住(实测 219ms 里
    `/scan/{id}`、`/metrics`、`/healthz` 全部停摆),与 `history.py` /
    `main._save_result` 刻意把落盘挪出 loop 的做法正好相反。批量写 + to_thread 之后,
    被限流的源数只影响一次线程里的小循环,不再影响事件循环。
    """
    entries: List[Tuple[str, Any, str]] = []
    for res in results:
        detail = str(getattr(res.health, "detail", "") or "")
        if not (detail.startswith("rate-limited") or getattr(res, "retry_after", None)):
            continue
        entries.append(
            (str(res.health.name), getattr(res, "retry_after", None), detail)
        )
    if not entries:
        return
    try:
        await asyncio.to_thread(source_state.note_rate_limits, settings, entries)
    except Exception:  # noqa: BLE001 - 记冷却失败不许影响扫描结果
        logger.debug("failed to record cooldowns", exc_info=True)


async def _cancel_tasks(tasks: List["asyncio.Task"]) -> None:
    """取消并**等完**一批任务。

    `t.cancel()` 只是请求取消。不等它真正结束,`async with httpx.AsyncClient` 就会
    在随后的 `__aexit__` 里 `aclose()` 客户端,而任务还在里面跑 —— 取消于是变成
    "在已关闭的客户端上继续发请求"(实测报 `RuntimeError: Cannot send a request,
    as the client has been closed.`,只在 `-X debug` 下才看得到)。

    先全部 cancel 再统一 gather:逐个 cancel+await 会让取消退化成串行等待,
    最坏要等每个源各自响应一次取消。
    """
    for task in tasks:
        task.cancel()
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)


async def _await_extra(
    tasks: Dict["asyncio.Task", object], settings: Settings
) -> List[SourceResult]:
    """等冗余源跑完,但**整组**受 `PASSIVE_EXTRA_BUDGET_SECONDS` 约束。

    为什么需要这层而不是只靠单源超时:单源超时是"每个 12 秒",一堆源里只要有一个
    在滴数据,一次 Basic 就被它拖到几十秒 —— 而"多加几个源"绝不该让扫描慢一个数量级。
    预算是全组共享的:20 秒到了还没回来的一律按"超时"记账并取消,已经回来的照常
    合并(它们本来就是可选增强)。

    返回的顺序与 `extra_sources` 一致(dict 保序),所以报告与 diff 是稳定的。
    """
    if not tasks:
        return []
    try:
        budget = float(getattr(settings, "PASSIVE_EXTRA_BUDGET_SECONDS", 20.0) or 20.0)
    except (TypeError, ValueError):
        budget = 20.0
    budget = max(1.0, budget)

    done, pending = await asyncio.wait(set(tasks), timeout=budget)
    for task in pending:
        task.cancel()
    if pending:
        # 取消之后必须再 await 一次,否则事件循环关闭时会有
        # "Task was destroyed but it is pending" 的噪声。
        await asyncio.gather(*pending, return_exceptions=True)

    out: List[SourceResult] = []
    for task, source in tasks.items():
        name = str(getattr(source, "name", "unknown"))
        if task in done:
            try:
                result = task.result()
            except asyncio.CancelledError:
                result = None
            except Exception as exc:  # noqa: BLE001 - 单源崩溃不许拖垮整层
                out.append(SourceResult(name).finalize(False, type(exc).__name__))
                continue
        else:
            result = None
        if not isinstance(result, SourceResult):
            reason = (
                f"timed out after {budget:g}s (shared budget for {len(tasks)} sources)"
                if task not in done
                else "no result"
            )
            result = SourceResult(name).finalize(False, reason)
        out.append(result)
    return out


async def discover(
    domain: str,
    settings: Settings,
    *,
    skip_backbone_sources: bool = False,
    host_sources: Optional[Dict[str, List[str]]] = None,
) -> Tuple[List[str], List[AssetRecord], bool, List[SourceHealth], List[str]]:
    """异步入口:并发聚合免费被动源。

    核心目标:用户传入域名后,尽可能收全结果。

    所有源同时开跑、并发等待各自跑完;每个源受 SOURCE_TIMEOUT_SECONDS 单条超时约束。
    本地自部署无网关限制,不再设整体墙钟截止,慢的增强源也自然跑完。

    返回 (去重升序 FQDN 列表, 轻量资产清单, degraded, 各源健康明细, 单源证据子域)。
    degraded=True 表示所有"骨干"证书透明度源均失败,结果可能不完整。

    ``degraded`` 与 429 冷却的边界
    -----------------------------
    冷却中的源在 health 里是 ``skipped``(不是失败),但它同样没有为这次结果供数据。
    骨干只有一半在冷却时 ``degraded`` 仍是 False(另一半还在,覆盖不残缺);
    两个骨干源**都在**冷却里时 ``degraded`` 会是 True —— 那不是"标成失败",
    而是"这份清单可能严重缺失"这个信号本身成立,与"骨干源真的挂了"需要的处置一样。

    ``429 冷却``(1.1.2 引入,1.1.4 覆盖内置源)
    ----
    内置的 crt.sh / CertSpotter / FOFA 与冗余源遵循同一条规则:还在冷却期就
    **不发请求**,并以 ``skipped: cooling down for …`` 出现在报告里。此前只过滤冗余源,
    内置源的 429 只写不读 —— 冷却记录攒在状态文件里,下一次扫描照样敲门。

    ``skip_backbone_sources``(1.1.0 新增,默认 False = 行为与 1.0 完全一致)
    ---------------------------------------------------------------------
    为 True 时跳过 crt.sh / CertSpotter / FOFA 三个内置源。调用方是
    `main._run_discovery`,它只在**适配器替换**生效时传 True:
    已有一个 passive 子域名适配器(subfinder 等)通过了"二进制存在 + 版本指纹"
    的就绪探测,由它提供子域清单。

    为什么这个开关必须由调用方决定,而不是在这里自己判断:这里是纯发现逻辑,
    不该知道适配层的存在(否则 `basic.py` 与适配层互相依赖,以后谁都不敢改)。
    判定"谁该供数据"是编排层的职责。

    ``host_sources``(1.1.9 新增,可选,默认 None)
    -------------------------------------------------
    传入一个字典,函数会把"每台主机被哪些源给出"填进去(``{host: [源名…]}``)。
    用**出参**而不是第 6 个返回值,是为了不破坏现有五元组的解包约定 ——
    改了返回值个数,所有调用方(含测试里的桩)都得跟着改一遍,而收益只是少一次传参。
    资产清单的"来源"列读的就是它。

    ``PASSIVE_EXTRA_SOURCES``(1.1.1 新增,默认 auto)
    ----
    除了上面三个源,再并发跑 `app/services/sources/` 里的冗余源(1.1.8 起 13 个)。
    auto = 能跑的都跑(缺 key 的静默跳过);none = 只保留 1.0 的三个;
    逗号清单 = 只跑点名的,点名却没配 key 的会以"跳过"出现在 sources 里
    (那是配置错误,必须让用户看见)。
    """
    domain = _clean_host(domain)

    if skip_backbone_sources:
        # 内置源被适配器替换:不建立任何出站请求,也不补跑冗余源(那种配置的诉求
        # 是"少发请求、少暴露"),直接返回"空但非降级"的结果,由调用方的
        # augment_passive 决定 degraded 的最终取值。
        return [], [], False, [
            SourceHealth(
                name="builtin-subdomains",
                ok=False,
                count=0,
                detail="skipped: replaced by adapter",
            )
        ], []

    extra_candidates, missing_sources = passive_sources.select_sources(settings)
    # 内置三源与冗余源共用**同一份**冷却快照:一次读盘,而且读在线程里
    # (见 _cooling_snapshot)。内置源也必须过这道闸 —— 它们以前只写不读。
    cooling_info = await _cooling_snapshot(settings)
    legacy_sources, legacy_cooling = _split_cooling(_builtin_fetchers(), cooling_info)
    extra_sources, extra_cooling = _split_cooling(extra_candidates, cooling_info)
    # 冷却中的源要在报告里"看得见"(见下面的 health 组装):用户明明配了它,
    # 这次却没数据 —— 只写日志的话,他会以为这个源坏了,然后关掉整层冗余。
    cooling_sources: List[Tuple[str, float, str]] = legacy_cooling + extra_cooling

    headers = {"User-Agent": "ReconifyX/0.1 (+asm-discovery)"}
    async with httpx.AsyncClient(headers=headers, follow_redirects=True) as client:
        # 所有源立即并发开跑,等各自跑完(单条超时由 SOURCE_TIMEOUT_SECONDS 约束)。
        # gather(return_exceptions=True) 让单源异常不拖垮整体,结果里的 Exception 由下游兜底。
        legacy_tasks: List[asyncio.Task] = []
        extra_tasks: Dict[asyncio.Task, object] = {}
        results: List[Any] = []
        try:
            legacy_tasks = [
                asyncio.create_task(src.fetch(client, domain, settings))
                for src in legacy_sources
            ]
            # 冗余源:与骨干同一批并发(create_task 立刻调度),墙钟受最慢的那个约束,
            # 整组另有一道共享预算(见 _await_extra)。
            for extra in extra_sources:
                extra_tasks[asyncio.create_task(extra.fetch(client, domain, settings))] = extra
            # 先起冗余源(已在上面 create_task),再等骨干:两者本来就是同时在飞。
            if legacy_tasks:
                results = list(await asyncio.gather(*legacy_tasks, return_exceptions=True))
            results.extend(await _await_extra(extra_tasks, settings))
        finally:
            # 取消 / 中途异常时,extra_tasks 不属于任何 gather 的所有权:不在客户端
            # 关闭之前收尾,它们会在 `async with` 退出、`aclose()` 之后继续发请求。
            # 必须在 `async with` 的**内部**收尾,顺序才对。
            await _cancel_tasks(legacy_tasks + list(extra_tasks))

    # 主干 fqdn(证书透明度 + 被动DNS,数据干净)与 FOFA fqdn 分开收集:
    # 正常路径子域名列表只用干净源;FOFA 的子域名仅在主干全空时兜底顶上,
    # 保证"绝不返回空"的同时,不让 FOFA 的模糊命中污染正常结果。
    primary_fqdns: Set[str] = set()
    fofa_fqdns: Set[str] = set()
    ip_by_fqdn: Dict[str, Set[str]] = {}
    ip_meta: Dict[str, Dict[str, Set]] = {}  # IP → {ports, products},目前仅 FOFA 填充
    health: List[SourceHealth] = []
    backbone_ok = False
    source_results: List[SourceResult] = []

    for res in results:
        if isinstance(res, Exception):
            # 兜底防止未知源崩溃
            health.append(SourceHealth(name="unknown", ok=False, detail=type(res).__name__))
            continue
        source_results.append(res)
        if res.health.name == "fofa":
            fofa_fqdns.update(res.fqdns)
        else:
            primary_fqdns.update(res.fqdns)
        _merge_ip_maps(ip_by_fqdn, res.ip_by_fqdn)
        for ip, meta in res.ip_meta.items():
            tgt = ip_meta.setdefault(ip, {"ports": set(), "products": set()})
            tgt["ports"].update(meta.get("ports", set()))
            tgt["products"].update(meta.get("products", set()))
        health.append(res.health)
        if res.health.name in _BACKBONE_SOURCES and res.health.ok:
            backbone_ok = True

    # 骨干源全挂 → 结果不可信,标记 degraded
    degraded = not backbone_ok

    # 归属校验 + FQDN 合法性 + 去重 + 升序(先只用干净的主干源)
    clean_fqdns = sorted({f for f in primary_fqdns if _is_valid_fqdn(f, domain)})
    # 兜底:主干一个子域都没拿到(crt.sh/CertSpotter 突发全挂)时,才把 FOFA 的
    # 子域名放进来顶上 —— 核心诉求"调用后绝不返回空"。此时结果已标 degraded。
    if not clean_fqdns:
        clean_fqdns = sorted({f for f in fofa_fqdns if _is_valid_fqdn(f, domain)})

    _annotate_unique(source_results, domain)

    # 证据强度账本。放在 ``_annotate_unique`` 之后是因为它俩必须用同一批已采纳主机,
    # 否则"独有贡献"与"单源证据"会给出互相矛盾的结论(一个是好事,一个是弱信号)。
    support, backbone_seen = _evidence_ledger(source_results, domain)
    if host_sources is not None:
        _fill_host_sources(source_results, domain, host_sources)
    ok_sources = sum(1 for res in source_results if res.health.ok)
    single_source = _single_source_fqdns(
        clean_fqdns, support, backbone_seen, ok_sources
    )

    # 资产聚合:免费源带出的 IP → 主机名,并叠加 FOFA 的端口 / 指纹(若有)
    # 先按 IP 归并成 set,最后一次性排序:旧实现每插一条就 sorted(set(...) | {...}),
    # 在"一个 IP 挂上万个子域"的 CDN 场景下是 O(n² log n),纯 CPU 白烧。
    hostnames_by_ip: Dict[str, Set[str]] = {}
    for fqdn, ips in ip_by_fqdn.items():
        if not _is_valid_fqdn(fqdn, domain):
            continue
        for ip in ips:
            hostnames_by_ip.setdefault(ip, set()).add(fqdn)

    assets_by_ip: Dict[str, AssetRecord] = {
        ip: AssetRecord(ip=ip, hostnames=sorted(hosts))
        for ip, hosts in hostnames_by_ip.items()
    }

    # 把 FOFA 收集到的端口 / 产品指纹挂到对应 IP 资产上。
    # ip_meta 里可能有 ip_by_fqdn 未覆盖的 IP(FOFA 命中但无合法归属 FQDN),
    # 这类裸 IP 也建资产,避免丢弃有价值的端口/指纹。
    for ip, meta in ip_meta.items():
        rec = assets_by_ip.get(ip)
        if rec is None:
            rec = assets_by_ip[ip] = AssetRecord(ip=ip)
        if meta.get("ports"):
            rec.ports = sorted(set(rec.ports) | meta["ports"])
        if meta.get("products"):
            rec.products = sorted(set(rec.products) | meta["products"])

    assets = sorted(assets_by_ip.values(), key=lambda r: r.ip)

    # 点名了却没配 key 的源:如实登记为"跳过"。这不是失败(不参与 degraded),
    # 但必须让用户看见 —— 他写进 PASSIVE_EXTRA_SOURCES 的名字被静默忽略,
    # 是那种几个月后才发现"原来一直没跑"的坑。
    for name, reason in missing_sources:
        health.append(
            SourceHealth(
                name=name, ok=False, skipped=True, count=0, detail=f"skipped: {reason}"
            )
        )

    # 冷却中的源同样要"看得见":用户明明配了它,这次却没数据 ——
    # 只写日志的话,他会以为这个源坏了,然后去关掉整层冗余。
    for name, remaining, reason in cooling_sources:
        # 把上次的原因一起说出来。只写"cooling down for 6h"而不说是"当天额度用完了",
        # 用户看到的仍然是一句没头没尾的话,下一次还得去翻日志。
        why = reason or "upstream asked us to wait"
        health.append(
            SourceHealth(
                name=name,
                ok=False,
                skipped=True,
                cooldown_seconds=float(remaining),
                count=0,
                detail=(
                    f"skipped: cooling down for {_human_seconds(remaining)}"
                    f", last run: {why}"
                ),
            )
        )

    # 本次遇到的 429 要跨运行记住,否则下一次扫描还是照样敲门。
    # 一次扫描无论几个源被限流都只落一次盘,且写在线程里(见 _record_rate_limits)。
    await _record_rate_limits(source_results, settings)

    return clean_fqdns, assets, degraded, health, single_source
