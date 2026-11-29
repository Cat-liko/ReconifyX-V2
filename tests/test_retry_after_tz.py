"""`Retry-After` 的 HTTP-date 必须按 UTC 解释 —— 与跑测试的机器在哪个时区无关。

缺陷(T2):`parsedate_to_datetime()` 对 ``-0000`` 与**无时区**的日期返回 naive
datetime,而 `parse_retry_after` 的 naive 分支拿它减 `datetime.now()`(**本机时间**)。
在 UTC+13 的主机上,"UTC 未来 3600 秒"会算成负数、被 `max(0, …)` 夹成 0,冷却退化
成 60 秒下限;UTC-11 的主机上则会被放大到 6 小时上限。同一个响应头,不同时区的机器
得出完全不同的冷却 —— 上游要求的等待时间就此失效。

所以这里的断言只依赖"日期字符串表达的是 UTC 的某个时刻"这个语义,**不**按本机
时区折算,也**不**引用本机的 `datetime.now()` 去构造期望值:如果实现偷偷用了本机
时钟,在非 UTC 机器上下面三条一定会露馅(UTC+13 上会得到 0,UTC-11 上会得到上限)。

三种形态都在覆盖范围里:
  - ``-0000``:RFC 5322 的"时区未知",语义是 UTC;
  - 完全没有时区:同上(HTTP-date 缺时区时按 UTC 处理);
  - ``GMT``:RFC 7231 的标准形态,`parsedate_to_datetime` 会返回 aware datetime。
"""

import time
from email.utils import formatdate

import pytest

from app.services.sources.base import parse_retry_after

#: 断言余量。`formatdate` 会截掉小数秒,解析结果按 int 截断,所以 1 秒级误差是正常的。
_TOLERANCE = 10


def http_date(offset_seconds: int, form: str) -> str:
    """构造一个"UTC 未来 ``offset_seconds`` 秒"的 HTTP-date,按三种形态之一输出。"""
    stamp = int(time.time()) + offset_seconds
    if form == "gmt":
        return formatdate(stamp, localtime=False, usegmt=True)
    text = formatdate(stamp, localtime=False)
    # formatdate(localtime=False) 的时区后缀就是 " -0000"(RFC 5322 的"时区未知")
    if form == "minus0000":
        assert text.endswith(" -0000"), text
        return text
    if form == "nozone":
        assert text.endswith(" -0000"), text
        return text[: -len(" -0000")]
    raise AssertionError(f"未知形态:{form}")


@pytest.mark.parametrize("form", ["minus0000", "nozone", "gmt"])
def test_http_date_is_utc_not_local(form):
    """三种形态都表示"UTC 的一小时后",解析结果都必须约等于 3600。

    旧实现只有 GMT 那一支是对的(-0000 与无时区会走 naive 分支,减本机 now);
    这条断言不依赖本机时区,却能在任何非 UTC 主机上抓出那个错误。
    """
    seconds = parse_retry_after(http_date(3600, form))
    assert seconds is not None
    assert 3600 - _TOLERANCE <= seconds <= 3600 + 1


def test_naive_forms_agree_with_the_gmt_form():
    """三种写法表达同一时刻,解析结果就必须一致。

    这条不比较绝对秒数,只比较同一实现的三个分支 —— 即使本机时区恰好是 UTC,
    它也在守"naive 按 UTC 补时区"这条规则本身。
    """
    gmt = parse_retry_after(http_date(1800, "gmt"))
    for form in ("minus0000", "nozone"):
        assert abs(parse_retry_after(http_date(1800, form)) - gmt) <= 1


@pytest.mark.parametrize("form", ["minus0000", "nozone", "gmt"])
def test_past_http_date_is_zero_not_negative(form):
    """已经过去的时刻是 0,不是负数:否则调用方得再夹一次。"""
    assert parse_retry_after(http_date(-3600, form)) == 0
