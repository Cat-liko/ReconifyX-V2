"""生成适配器测试 fixture(固定文本输出)。

为什么用一个脚本而不是 26 次手工写入:fixture 内容里有大量嵌套引号、XML、以及
"故意畸形"的截断样本,脚本能保证转义正确、可复现、可审阅。这个脚本是一次性的
脚手架,生成后 fixture 就是受版本管理的普通文件。

**离线硬约束**:所有内容都按各工具官方 README / 源码里的真实输出格式手写,
不含任何在线抓取结果,也不依赖任何外部二进制。
"""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "adapters"


def write(tool: str, name: str, content: str) -> None:
    path = ROOT / tool / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")
    print(f"{path.relative_to(ROOT.parent.parent)}  ({len(content)} bytes)")


def jsonl(rows) -> str:
    return "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n"


# ---------------------------------------------------------------------------
# subfinder
# ---------------------------------------------------------------------------
write(
    "subfinder",
    "basic.jsonl",
    jsonl(
        [
            {"host": "api.example.com", "input": "example.com", "source": "crtsh"},
            {"host": "www.example.com", "input": "example.com", "source": "crtsh"},
            {
                "host": "*.wild.example.com",
                "input": "example.com",
                "source": "certspotter",
                "wildcard_certificate": True,
            },
            {"host": "cdn.example.com", "input": "example.com", "sources": ["crtsh", "virustotal"]},
            # 下面三条都是**必须被丢掉**的:别人的域 / 层级过深 / 非法字符
            {"host": "evil-example.com", "input": "example.com", "source": "threatcrowd"},
            {"host": "a.b.c.d.e.f.g.example.com", "input": "example.com", "source": "urlscan"},
            {"host": "bad_host.example.com", "input": "example.com", "source": "otx"},
        ]
    ),
)

write(
    "subfinder",
    "malformed.jsonl",
    "\n".join(
        [
            "[INF] Current Version: v2.6.6",
            '{"host":"api.example.com","input":"example.com","source":"crtsh"}',
            '{"host":"half.example.com","input":"exam',  # 被截断的行
            "",
            '{"nohost":true}',
            '{"host":"www.example.com"}',
        ]
    )
    + "\n",
)

# ---------------------------------------------------------------------------
# amass(v5 的 "Session Scope" 汇总 / v4 的纯文本落盘)
# ---------------------------------------------------------------------------
write(
    "amass",
    "v5_scope.txt",
    """OWASP Amass v5.0.0
[INF] Starting enumeration for example.com

Session Scope
--------------------------------------------

FQDN:

api.example.com
mail.example.com
dev.example.com

IP Address:

192.0.2.10
192.0.2.11

ASN:

AS64500

Netblock:

192.0.2.0/24

""",
)

write(
    "amass",
    "v4_names.txt",
    """[INFO] 2026-01-01 12:00:00 Starting passive enumeration
api.example.com
staging.example.com
www.example.com
admin.example.com
example.com
notexample.com
[INFO] 2026-01-01 12:04:11 Enumeration complete
""",
)

# ---------------------------------------------------------------------------
# assetfinder / findomain(纯文本)
# ---------------------------------------------------------------------------
write(
    "assetfinder",
    "basic.txt",
    """www.example.com
api.example.com
*.dev.example.com
example.com
notexample.com
mail.example.com:8443
""",
)

write(
    "findomain",
    "basic.txt",
    """www.example.com
shop.example.com
[!] No subdomains found for other.com
blog.example.com
""",
)

# ---------------------------------------------------------------------------
# gau(纯文本 URL)
# ---------------------------------------------------------------------------
write(
    "gau",
    "basic.txt",
    """https://api.example.com/v1/users?id=1
https://api.example.com/backup/2023.sql
http://www.example.com/index.html
https://shop.example.com/cart
https://evil.example.net/phish
""",
)

# ---------------------------------------------------------------------------
# theHarvester(JSON 文件内容)
# ---------------------------------------------------------------------------
write(
    "theharvester",
    "harvest.json",
    json.dumps(
        {
            "cmd": "-d example.com -b crtsh -f harvest",
            "hosts": ["mail.example.com", "www.example.com", "evil.net"],
            "emails": ["admin@example.com", "ops@example.com", "not-an-email"],
            "ips": ["192.0.2.10", "192.0.2.11"],
            "vhosts": ["vhost.example.com"],
            "shodan": [],
        },
        ensure_ascii=False,
        indent=None,
    ),
)

# ---------------------------------------------------------------------------
# SpiderFoot(逗号单独成行的数组)
# ---------------------------------------------------------------------------
write(
    "spiderfoot",
    "events.json",
    """[
{"generated": 1750000000, "type": "Domain Name", "data": "www.example.com", "module": "sfp_dnsresolve", "source": "example.com"}
,
{"generated": 1750000001, "type": "IP Address", "data": "192.0.2.10", "module": "sfp_dnsresolve", "source": "www.example.com"}
,
{"generated": 1750000002, "type": "Email Address", "data": "admin@example.com", "module": "sfp_email", "source": "example.com"}
,
{"generated": 1750000003, "type": "URL", "data": "https://www.example.com/login", "module": "sfp_spider", "source": "www.example.com"}
,
{"generated": 1750000004, "type": "Domain Name", "data": "sub.example.com", "module": "sfp_crt", "source": "example.com"}
]
""",
)

# ---------------------------------------------------------------------------
# dnsx
# ---------------------------------------------------------------------------
write(
    "dnsx",
    "basic.jsonl",
    jsonl(
        [
            {
                "host": "api.example.com",
                "a": ["192.0.2.10"],
                "aaaa": ["2001:db8::10"],
                "cname": ["api-lb.example.net"],
                "status_code": "NOERROR",
            },
            {"host": "dev.example.com", "a": ["192.0.2.11"], "status_code": "NOERROR"},
            # 无任何解析记录 → 必须被丢掉
            {"host": "dead.example.com", "status_code": "NXDOMAIN"},
            {"host": "cdn.example.com", "cname": ["x.fastly.net"]},
        ]
    ),
)

write(
    "dnsx",
    "hyphen_keys.jsonl",
    # 三个带连字符的键 + 逗号拼接的字符串值(不同版本的真实形态)
    jsonl(
        [
            {
                "host": "www.example.com",
                "a": "192.0.2.10,192.0.2.11",
                "cname": "www.example.com.cdn.cloudflare.net",
                "cdn-name": "cloudflare",
                "cdn-type": "cdn",
                "query-time": "12ms",
                "status_code": "NOERROR",
            }
        ]
    ),
)

# ---------------------------------------------------------------------------
# tlsx
# ---------------------------------------------------------------------------
write(
    "tlsx",
    "basic.jsonl",
    jsonl(
        [
            {
                "timestamp": "2026-01-01T00:00:00Z",
                "host": "api.example.com",
                "ip": "192.0.2.10",
                "port": "443",
                "probe_status": True,
                "tls_version": "tls13",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "subject_cn": "api.example.com",
                "issuer_cn": "R3",
                "not_after": "2026-06-01T00:00:00Z",
                "subject_an": [
                    "api.example.com",
                    "staging.example.com",
                    "*.wild.example.com",
                    "other.example.net",
                ],
            }
        ]
    ),
)

# ---------------------------------------------------------------------------
# httpx
# ---------------------------------------------------------------------------
write(
    "httpx",
    "basic.jsonl",
    jsonl(
        [
            {
                "url": "https://api.example.com",
                "host": "api.example.com",
                "status_code": 200,
                "title": "API Gateway",
                "webserver": "nginx",
                "tech": ["Nginx", "PHP", "Laravel"],
                "cdn_name": "cloudflare",
                "a": ["192.0.2.10"],
                "port": "443",
                "content_type": "text/html",
            },
            {
                "url": "http://www.example.com",
                "host": "www.example.com",
                "status_code": 301,
                "webserver": "Apache",
                "tech": ["WordPress 6.4"],
                "final_url": "https://www.example.com/",
                "a": ["192.0.2.11"],
            },
            {"url": "https://dead.example.com", "host": "dead.example.com", "failed": True},
        ]
    ),
)

# Python 的 httpx CLI 输出 —— locate 必须识别出"这不是 ProjectDiscovery 的 httpx"
write(
    "httpx",
    "python_httpx.txt",
    "The httpx command line client could not run because the required dependencies "
    "were not installed.\nMake sure you've installed everything with: pip install 'httpx[cli]'\n",
)

# ---------------------------------------------------------------------------
# naabu
# ---------------------------------------------------------------------------
write(
    "naabu",
    "basic.jsonl",
    jsonl(
        [
            {"ip": "192.0.2.10", "port": 443},
            {"ip": "192.0.2.10", "port": 80},
            {"ip": "192.0.2.11", "port": 22},
            {"host": "www.example.com", "ip": "192.0.2.11", "port": 8443},
        ]
    ),
)

# ---------------------------------------------------------------------------
# nmap(完整 XML / 被超时杀掉后的截断 XML)
# ---------------------------------------------------------------------------
NMAP_HOST = """    <host starttime="1750000000" endtime="1750000010">
      <status state="up" reason="user-set"/>
      <address addr="{addr}" addrtype="ipv4"/>
      <hostnames>
        <hostname name="{name}" type="user"/>
      </hostnames>
      <ports>
        <port protocol="tcp" portid="{port}">
          <state state="open" reason="syn-ack" reason_ttl="53"/>
          <service name="{service}" product="{product}" version="{version}" method="probed" conf="10">
            <cpe>cpe:/a:{cpe}</cpe>
          </service>
        </port>
        <port protocol="tcp" portid="9">
          <state state="closed" reason="reset"/>
        </port>
      </ports>
    </host>
"""

full_xml = (
    '<nmaprun scanner="nmap" version="7.94" xmloutputversion="1.05">\n'
    + NMAP_HOST.format(
        addr="192.0.2.10",
        name="api.example.com",
        port="443",
        service="https",
        product="nginx",
        version="1.24.0",
        cpe="igor:nginx:1.24.0",
    )
    + NMAP_HOST.format(
        addr="192.0.2.11",
        name="www.example.com",
        port="22",
        service="ssh",
        product="OpenSSH",
        version="8.2p1",
        cpe="openbsd:openssh:8.2p1",
    )
    + "</nmaprun>\n"
)
write("nmap", "basic.xml", full_xml)

# 截断:丢掉最后的 </nmaprun>,模拟 -oX 在超时被杀时没写完
write("nmap", "truncated.xml", full_xml.split("</nmaprun>")[0].rstrip() + "\n")

# ---------------------------------------------------------------------------
# whatweb
# ---------------------------------------------------------------------------
write(
    "whatweb",
    "basic.json",
    json.dumps(
        [
            {
                "target": "http://www.example.com",
                "http_status": 200,
                "request_config": {},
                "plugins": {
                    "HTTPServer": {"string": ["nginx"]},
                    "WordPress": {"version": ["6.4.2"], "certainty": 80},
                    "PHP": {"version": ["8.1.27"]},
                    "IP": {"string": ["192.0.2.11"]},
                    "Country": {"string": ["UNITED STATES"]},
                    "Title": {"string": ["Example Site"]},
                },
            }
        ],
        ensure_ascii=False,
    )
    + "\n",
)

# 被超时杀掉:数组没有结尾,最后一条只写了一半
write(
    "whatweb",
    "truncated.json",
    """[{"target":"http://a.example.com","http_status":200,"request_config":{},"plugins":{"WordPress":{"version":["6.0"]}}},
{"target":"http://b.example.com","http_status":200,"request_config":{},"plugins":{"Joomla":{"version":["4.2"]}}},
{"target":"http://c.exam""",
)

# ---------------------------------------------------------------------------
# wafw00f
# ---------------------------------------------------------------------------
write(
    "wafw00f",
    "basic.json",
    json.dumps(
        [
            {
                "url": "https://www.example.com",
                "detected": True,
                "trigger_url": "https://www.example.com/?x=%3Cscript%3E",
                "firewall": "Cloudflare",
                "manufacturer": "Cloudflare Inc.",
            },
            {
                "url": "https://api.example.com",
                "detected": False,
                "trigger_url": None,
                "firewall": "None",
                "manufacturer": "None",
            },
        ],
        ensure_ascii=False,
        indent=2,
    )
    + "\n",
)

# ---------------------------------------------------------------------------
# katana
# ---------------------------------------------------------------------------
write(
    "katana",
    "basic.jsonl",
    jsonl(
        [
            {
                "timestamp": "2026-01-01T00:00:00Z",
                "request": {"method": "GET", "endpoint": "https://www.example.com/login"},
                "response": {"status_code": 200, "technologies": ["WordPress"]},
                "source": "https://www.example.com",
                "tag": "a",
                "attribute": "href",
            },
            {
                "request": {"method": "GET", "endpoint": "https://api.example.com/v1/users"},
                "response": {"status_code": 401},
                "tag": "script",
                "attribute": "src",
            },
        ]
    ),
)

# ---------------------------------------------------------------------------
# gowitness
# ---------------------------------------------------------------------------
write(
    "gowitness",
    "basic.jsonl",
    jsonl(
        [
            {
                "url": "https://www.example.com",
                "final_url": "https://www.example.com/",
                "response_code": 200,
                "title": "Example Domain",
                "technologies": [{"value": "WordPress"}, {"value": "PHP"}],
                "failed": False,
                "perception_hash": "9f2a1c",
            },
            {
                "url": "https://dead.example.com",
                "final_url": "",
                "response_code": 0,
                "title": "",
                "failed": True,
                "failed_reason": "connection refused",
            },
        ]
    ),
)

# ---------------------------------------------------------------------------
# nuclei
# ---------------------------------------------------------------------------
write(
    "nuclei",
    "basic.jsonl",
    jsonl(
        [
            {
                "template-id": "s3-takeover",
                "info": {"name": "AWS S3 Bucket Takeover", "severity": "high"},
                "host": "s3.example.com",
                "matched-at": "https://s3.example.com/",
                "type": "http",
            },
            {
                "template-id": "azure-takeover",
                "info": {"name": "Azure Takeover", "severity": "medium"},
                "host": "azure.example.com",
                "matched-at": "http://azure.example.com/",
                "type": "http",
            },
        ]
    ),
)

# ---------------------------------------------------------------------------
# subjack
# ---------------------------------------------------------------------------
write(
    "subjack",
    "basic.json",
    json.dumps(
        [
            {
                "subdomain": "cdn.example.com",
                "vulnerable": True,
                "service": "unclaimed s3 bucket",
            },
            {"subdomain": "dev.example.com", "vulnerable": False},
        ],
        ensure_ascii=False,
    )
    + "\n",
)

# ---------------------------------------------------------------------------
# Sn1per(它在 loot/ 里落的文件;我们用 "# file: " 作为拼接分隔符)
# ---------------------------------------------------------------------------
sn1per_xml = (
    '<?xml version="1.0"?><nmaprun scanner="nmap" version="7.94">'
    "<host><status state=\"up\"/><address addr=\"192.0.2.10\" addrtype=\"ipv4\"/>"
    "<hostnames><hostname name=\"api.example.com\" type=\"user\"/></hostnames>"
    '<ports><port protocol="tcp" portid="443"><state state="open"/>'
    '<service name="https" product="nginx" version="1.24.0"/></port></ports>'
    "</host></nmaprun>"
)
write(
    "sn1per",
    "loot.txt",
    "# file: domains/example.com.txt\n"
    "www.example.com\n"
    "api.example.com\n"
    "\n"
    "# file: nmap/nmap-example.com.xml\n"
    + sn1per_xml
    + "\n",
)

# ---------------------------------------------------------------------------
# 跨工具的"输出超限"样本(大段合法 JSON,用来验证截断路径)
# ---------------------------------------------------------------------------
big = "".join(
    json.dumps({"host": f"host{i}.example.com", "input": "example.com", "source": "test"}) + "\n"
    for i in range(2000)
)
write("subfinder", "huge.jsonl", big)

print("\ndone.")
