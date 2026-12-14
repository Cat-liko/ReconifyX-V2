"""响应指纹 —— 从一次 HTTP 响应里榨出技术栈,零额外网络成本(1.1.9)。

为什么需要它
------------
1.1.8 之前 `LiveAsset.tech` 只能由外部工具(httpx -tech-detect / whatweb)填。没装
工具的那台机器上,这一栏永远是空的 —— 而"这台主机跑的是什么"恰恰是资产清单里
最常被问的一行。

实际上这些信息**已经在手里了**:探活那一步已经把响应头与前 64 KiB 正文读进内存
(见 probe_service._fetch_capped)。以前只从中抠了 `<title>`,其余全部丢掉。
这个模块把丢掉的那部分捡回来:Server / X-Powered-By / Set-Cookie 名字 / meta
generator / 正文里的框架特征。

三条刻意的边界
--------------
1. **只做"证据 → 名字"的映射,不做推测**。识别不出就返回空列表,不要因为"用了
   nginx 就写 PHP"这种联想填一行假数据。
2. **版本号能留就留**(`nginx/1.18.0` 比 `nginx` 有用得多:它是 CVE 比对的唯一输入)。
3. **cookie 只留名字,绝不留值**。值里可能是会话令牌 —— 那东西不该进报告、不该进
   落盘的 JSON、更不该被贴进工单。

和 deep/device.py 的分工:这里认"软件/框架",那边认"硬件设备型号"。
`Server: RouterOS` 两边都会看到 —— 这里记 `RouterOS`,那边把它当型号证据。
"""

import re
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional

#: 单个响应最多认多少个技术指纹(防止畸形页面把清单撑爆)
_MAX_TECH = 12
#: 最多记多少个 cookie 名
_MAX_COOKIES = 8

# (响应头名, 值正则, 输出模板) —— 命中即加一条
_HEADER_RULES: tuple = (
    ("server", r"^(?P<name>[A-Za-z][\w.+-]*)(?:/|\s+)(?P<ver>\d[\w.]*)", "{name} {ver}"),
    ("server", r"^(?P<name>[A-Za-z][\w.+-]*)$", "{name}"),
    ("x-powered-by", r"^(?P<name>[A-Za-z][\w.+-]*)(?:/|\s+)(?P<ver>\d[\w.]*)", "{name} {ver}"),
    ("x-powered-by", r"^(?P<name>[A-Za-z][\w.+-]*)$", "{name}"),
    ("x-aspnet-version", r"^(?P<ver>[\d.]+)$", "ASP.NET {ver}"),
    ("x-aspnetmvc-version", r"^(?P<ver>[\d.]+)$", "ASP.NET MVC {ver}"),
    ("x-generator", r"^(?P<name>[\w .+-]+)$", "{name}"),
    ("x-drupal-cache", r".", "Drupal"),
    ("x-varnish", r".", "Varnish"),
    ("x-shopify-stage", r".", "Shopify"),
    ("x-github-request-id", r".", "GitHub Pages"),
    ("x-sucuri-id", r".", "Sucuri"),
    ("x-akamai-transformed", r".", "Akamai"),
    ("x-cache", r"(?i)cloudfront", "CloudFront"),
    ("x-cache", r"(?i)fastly", "Fastly"),
    ("cf-ray", r".", "Cloudflare"),
    ("x-fastly-request-id", r".", "Fastly"),
    ("via", r"(?i)cloudfront", "CloudFront"),
    ("via", r"(?i)google", "Google Frontend"),
    ("x-amz-cf-id", r".", "CloudFront"),
    ("x-azure-ref", r".", "Azure Front Door"),
)

#: cookie 名 → 技术。名字本身就是指纹,不需要看值。
_COOKIE_RULES: tuple = (
    ("PHPSESSID", "PHP"),
    ("JSESSIONID", "Java Servlet"),
    ("ASP.NET_SessionId", "ASP.NET"),
    (".AspNetCore.Session", "ASP.NET Core"),
    (".AspNetCore.Cookies", "ASP.NET Core"),
    ("laravel_session", "Laravel"),
    ("XSRF-TOKEN", "Laravel"),
    ("csrftoken", "Django"),
    ("sessionid", "Django"),
    ("connect.sid", "Express"),
    ("AWSALB", "AWS ALB"),
    ("AWSALBCORS", "AWS ALB"),
    ("BIGipServer", "F5 BIG-IP"),
    ("ak_bmsc", "Akamai"),
    ("__cf_bm", "Cloudflare"),
    ("wordpress_logged_in", "WordPress"),
    ("wp-settings", "WordPress"),
    ("_shopify_s", "Shopify"),
    ("SESS", "Drupal"),
    ("TS01", "Citrix NetScaler"),
    ("NSC_", "Citrix NetScaler"),
)

#: 正文特征 → 技术。全部是低误报的强特征(路径 / 全局变量名 / 注释里的签名)。
_BODY_RULES: tuple = (
    (r"/wp-content/|/wp-includes/", "WordPress"),
    (r"/sites/default/files/", "Drupal"),
    (r"/media/jui/|/components/com_", "Joomla"),
    (r"__NEXT_DATA__", "Next.js"),
    (r"__NUXT__|/_nuxt/", "Nuxt"),
    (r"ng-version=|ng-app=", "Angular"),
    (r"data-reactroot|__REACT_DEVTOOLS", "React"),
    (r"csrfmiddlewaretoken", "Django"),
    (r"__VIEWSTATE", "ASP.NET WebForms"),
    (r"Swagger UI|swagger-ui", "Swagger UI"),
    (r"id=\"app\"[^>]*>.*?vue", "Vue.js"),
    (r"grafana-app|grafanaBootData", "Grafana"),
    (r"kibanaWelcomeView|\"kibana\"", "Kibana"),
    (r"jenkins-head-icon|Jenkins", "Jenkins"),
    (r"gitlab-|GitLab", "GitLab"),
    (r"phpMyAdmin", "phpMyAdmin"),
    (r"Webmin", "Webmin"),
    (r"<meta name=\"generator\" content=\"([^\"]+)\"", None),  # 单独处理
)

# meta generator 的属性顺序不固定(`name` 在前、`content` 在前都见过),所以不能写成
# 一条要求顺序的正则 —— 先切出每个 <meta> 标签,再分别判断两个属性在不在里面。
_META_TAG_RE = re.compile(r"<meta\b[^>]*>", re.IGNORECASE)
_META_GENERATOR_NAME_RE = re.compile(r"""name\s*=\s*["']generator["']""", re.IGNORECASE)
_META_CONTENT_RE = re.compile(r"""content\s*=\s*["']([^"']{1,80})["']""", re.IGNORECASE)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


@dataclass
class ResponseFingerprint:
    """一次 HTTP 响应的指纹结果。"""

    tech: List[str] = field(default_factory=list)
    powered_by: Optional[str] = None
    cookies: List[str] = field(default_factory=list)


def _norm_headers(headers: Mapping[str, str]) -> Dict[str, str]:
    """统一成小写键的字典。

    httpx.Headers 本身大小写不敏感,但单元测试与调用方可能传普通 dict,
    所以这里不能依赖它的行为 —— 一个因为大小写而漏读的 `Server` 头,
    表现出来就是"这个站没识别出技术栈",没人会想到去查大小写。
    """
    out: Dict[str, str] = {}
    try:
        items = headers.items()
    except Exception:  # noqa: BLE001 - 不是 Mapping 就当空
        return out
    for key, value in items:
        try:
            out[str(key).lower()] = str(value)
        except Exception:  # noqa: BLE001
            continue
    return out


def _cookie_names(headers: Mapping[str, str]) -> List[str]:
    """取 Set-Cookie 的名字。httpx 的 `get_list` 能拿到多条,普通 dict 只能拿到拼接值。"""
    raw: List[str] = []
    getter = getattr(headers, "get_list", None)
    if callable(getter):
        try:
            raw = [str(v) for v in getter("set-cookie")]
        except Exception:  # noqa: BLE001
            raw = []
    if not raw:
        single = _norm_headers(headers).get("set-cookie")
        if single:
            # 没有 get_list 时,多份 Set-Cookie 可能被逗号拼在一起。cookie 的 Expires
            # 里也有逗号,所以只能按 "名字=" 的出现位置切,不能简单 split(",")
            raw = [single]
    names: List[str] = []
    for item in raw:
        for part in item.split(","):
            name = part.split(";", 1)[0].strip()
            if not name or "=" not in name:
                continue
            name = name.split("=", 1)[0].strip()
            if name and name not in names:
                names.append(name)
    return names[:_MAX_COOKIES]


def analyze(headers: Mapping[str, str], body: str = "") -> ResponseFingerprint:
    """从响应头 + 正文里识别技术栈。任何异常都返回部分结果,绝不外抛。

    ``body`` 可以只给前几十 KB(调用方本来就只读了那么多),正文规则全部在开头附近命中。
    """
    found: List[str] = []

    def add(value: Optional[str]) -> None:
        if not value:
            return
        value = value.strip()
        if not value or len(value) > 60:
            return
        if value.lower() in {v.lower() for v in found}:
            return
        if len(found) < _MAX_TECH:
            found.append(value)

    lowered = _norm_headers(headers)
    for header, pattern, template in _HEADER_RULES:
        value = lowered.get(header)
        if not value:
            continue
        try:
            match = re.search(pattern, value.strip())
        except re.error:  # 规则写错不该让探活失败
            continue
        if not match:
            continue
        try:
            add(template.format(**match.groupdict()))
        except (KeyError, IndexError):
            add(template.replace("{", "").replace("}", ""))

    powered_by = lowered.get("x-powered-by")
    if powered_by:
        powered_by = powered_by.strip()[:120]

    cookies = _cookie_names(headers)
    for name in cookies:
        for needle, tech in _COOKIE_RULES:
            if name.lower().startswith(needle.lower()):
                add(tech)
                break

    if body:
        # 正文只看前 16 KiB:特征全部出现在开头,而大页面正则跑全文纯属浪费
        sample = body[:16384]
        for tag in _META_TAG_RE.finditer(sample):
            if not _META_GENERATOR_NAME_RE.search(tag.group(0)):
                continue
            content = _META_CONTENT_RE.search(tag.group(0))
            if content:
                add(content.group(1).strip())
            break
        for pattern, tech in _BODY_RULES:
            if tech is None:
                continue
            try:
                if re.search(pattern, sample):
                    add(tech)
            except re.error:
                continue

    return ResponseFingerprint(tech=found, powered_by=powered_by, cookies=cookies)
