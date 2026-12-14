"""服务横幅 + SNMP:BER 手工字节、假 TCP 服务、假 UDP agent。

这一份测试有三条刻意的原则:

1. **零真实网络**。TCP 用 ``asyncio.start_server`` 在 127.0.0.1 上起假 SSH / FTP / Redis,
   UDP 用 ``loop.create_datagram_endpoint`` 起假 SNMP agent,端口一律给 0 让系统分配
   (本机很可能真的开着 21/22/6379,写死端口会让"碰巧能通"变成"测试通过")。
2. **BER 的对照物是手算的字节,不是产品代码**。编码断言对照下面 REQUEST_HEX 的逐段注释,
   解码断言对照 RESPONSE_HEX 的逐字节手写;测试里另有一个**独立**的小编码器
   (``_mtlv`` / ``_moid`` / ``_muint``)给假 agent 拼回包,不复用 banner 的实现 ——
   否则一个两边共用的编码 bug 会让两边一起错,测试永远发现不了。
3. 探针是按**端口号**查表的,而测试端口是系统分配的,所以需要探针的用例会把探针
   挂到那个随机端口上(见 ``test_grab_probes_redis_when_server_stays_silent``),
   而不是把 6379 写死。
"""

import asyncio
import socket
import time

import pytest

from app.core.config import Settings
from app.services.deep import banner

#: 手算出来的 SNMPv2c GetRequest(community=public,request-id=0x01020304,
#: OID 为 sysDescr + sysName)。逐段对照:
#:
#:   30 37                          SEQUENCE,内容 55 字节
#:     02 01 01                     version = 1 (SNMPv2c)
#:     04 06 70 75 62 6c 69 63      community = "public"
#:     A0 2A                        GetRequest,内容 42 字节
#:       02 04 01 02 03 04          request-id = 0x01020304
#:       02 01 00                   error-status = 0
#:       02 01 00                   error-index = 0
#:       30 1C                      varbind list,内容 28 字节
#:         30 0C 06 08 <oid 8B> 05 00    varbind: OID + NULL
#:         30 0C 06 08 <oid 8B> 05 00    varbind: OID + NULL
#:
#: OID 1.3.6.1.2.1.1.1.0 → 2B 06 01 02 01 01 01 00(1.3 合成 40*1+3 = 0x2B)
#: OID 1.3.6.1.2.1.1.5.0 → 2B 06 01 02 01 01 05 00
REQUEST_HEX = (
    "303702010104067075626c6963a02a020401020304020100020100301c"
    "300c06082b060102010101000500"
    "300c06082b060102010105000500"
)

#: 手写的 SNMPv2c GetResponse:request-id 同上,sysDescr = "Cisco IOS Software"(18 字节),
#: sysName = "core-sw1"(8 字节)。逐段对照:
#:
#:   30 51                                      SEQUENCE,内容 81 字节
#:     02 01 01                                 version = 1
#:     04 06 "public"
#:     A2 44                                   GetResponse,内容 68 字节
#:       02 04 01 02 03 04                    request-id
#:       02 01 00                             error-status = 0
#:       02 01 00                             error-index = 0
#:       30 36                                varbind list,内容 54 字节
#:         30 1E 06 08 <sysDescr oid> 04 12 "Cisco IOS Software"   (内容 30 字节)
#:         30 14 06 08 <sysName oid>  04 08 "core-sw1"            (内容 20 字节)
RESPONSE_HEX = (
    "305102010104067075626c6963a2440204010203040201000201003036"
    "301e06082b060102010101000412436973636f20494f5320536f667477617265"
    "301406082b060102010105000408636f72652d737731"
)

#: 假 agent 回的这个 request-id 是测试自己挑的,产品代码的递增序列被 monkeypatch 掉了。
FIXED_REQUEST_ID = 0x2A2A2A2A


# ==================== 测试脚手架 ====================


def _settings(**overrides) -> Settings:
    """一份"够快"的设置:超时压到很小,端口白名单留空(= 不限制)。

    白名单留空是有意的:用例里的服务端口是系统分配的,填不进白名单;测白名单本身的
    那个用例会自己填。
    """
    settings = Settings()
    settings.DEEP_BANNER_ENABLED = True
    settings.DEEP_BANNER_TIMEOUT_SECONDS = 2.0
    settings.DEEP_BANNER_MAX_BYTES = 2048
    settings.DEEP_BANNER_PORTS = ""
    settings.DEEP_MAX_BANNER_PORTS = 16
    settings.DEEP_SNMP_ENABLED = True
    settings.DEEP_SNMP_COMMUNITIES = "public"
    settings.DEEP_SNMP_TIMEOUT_SECONDS = 0.3
    for key, value in overrides.items():
        setattr(settings, key, value)
    return settings


@pytest.fixture(autouse=True)
def _fast_passive_read(monkeypatch):
    """把 0.8 秒的被动读压到 0.15 秒。

    用例验证的是**顺序**(先问被动读、读不到才发探针),不是那 0.8 秒的数值。
    不压短的话,每个"服务端不打招呼"的用例都要白等 0.8 秒。
    """
    monkeypatch.setattr(banner, "_PASSIVE_READ_SECONDS", 0.15)


async def _start_tcp(handler):
    """在 127.0.0.1:0 起一个假服务,返回 (server, 端口)。"""
    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


def _pretend_port(monkeypatch, port: int, real_port: int) -> None:
    """让系统分配的测试端口走真实端口的分派规则。

    ``grab`` / ``parse_banner`` 是按**端口号**选解析器的 —— 这是设计的一部分
    (smtp 在 25/465/587 上是一个服务,在 993 上不是),而测试必须用 0 端口让系统分配
    (本机可能真的开着 22/21,写死会撞)。所以这里把真实端口的分派规则抄到测试端口上:
    走的是同一条解析代码,只是端口号换了。
    """
    monkeypatch.setitem(banner._SERVICE_PARSERS, port, banner._SERVICE_PARSERS[real_port])


async def _stop_tcp(server):
    server.close()
    await server.wait_closed()


def _greeter(payload: bytes):
    """连上就发一句问候,然后等客户端关闭 —— 模拟会说先话的 SSH / FTP。"""

    async def handler(reader, writer):
        try:
            writer.write(payload)
            await writer.drain()
            # 读到 EOF 再退出:抓取端读完就关连接,handler 不会比用例活得久
            # (留一个还在 sleep 的任务,事件循环关闭时会报 "Task was destroyed")。
            await reader.read(4096)
        except (ConnectionError, OSError):
            pass
        finally:
            writer.close()

    return handler


def _silent():
    """接了连接但一个字节都不发 —— 用来测"读不到就不产生条目"和预算截断。"""

    async def handler(reader, writer):
        try:
            await reader.read(4096)
        except (ConnectionError, OSError):
            pass
        finally:
            writer.close()

    return handler


def _command_responder(state, reply: bytes):
    """读到一行客户端命令之后才回一句 —— 模拟 Redis / Memcached 这种"你问我答"。"""

    async def handler(reader, writer):
        try:
            data = b""
            while b"\r\n" not in data:
                chunk = await reader.read(64)
                if not chunk:
                    break
                data += chunk
            state["requests"].append(data)
            if data.startswith(b"PING"):
                writer.write(reply)
                await writer.drain()
            await reader.read(4096)
        except (ConnectionError, OSError):
            pass
        finally:
            writer.close()

    return handler


def _http_responder(state):
    """等一个 HTTP 请求再回 Elasticsearch 的根响应(9200 是 HTTP,不主动说话)。"""

    async def handler(reader, writer):
        try:
            state["requests"].append(await reader.read(1024))
            body = b'{"name":"node-1","cluster_name":"es","version":{"number":"8.11.3"}}'
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                + str(len(body)).encode()
                + b"\r\n\r\n"
                + body
            )
            await writer.drain()
            await reader.read(4096)
        except (ConnectionError, OSError):
            pass
        finally:
            writer.close()

    return handler


class _FakeAgent(asyncio.DatagramProtocol):
    """假 SNMP agent:收到请求就按 ``reply(request_bytes)`` 回一个包(None = 装死)。"""

    def __init__(self, reply):
        self._reply = reply
        self.requests = []
        self._transport = None

    def connection_made(self, transport):
        self._transport = transport

    def datagram_received(self, data, addr):
        self.requests.append(data)
        payload = self._reply(data) if self._reply else None
        if payload and self._transport is not None:
            self._transport.sendto(payload, addr)


async def _start_agent(reply):
    """在 127.0.0.1:0 起一个假 agent,返回 (transport, agent, 端口)。"""
    loop = asyncio.get_running_loop()
    transport, agent = await loop.create_datagram_endpoint(
        lambda: _FakeAgent(reply), local_addr=("127.0.0.1", 0)
    )
    return transport, agent, transport.get_extra_info("sockname")[1]


# ---- 独立的 BER 编码器:只给假 agent 拼回包用,不复用产品代码 ----


def _mlen(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    body = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _mtlv(tag: int, payload: bytes) -> bytes:
    return bytes([tag]) + _mlen(len(payload)) + payload


def _moid(dotted: str) -> bytes:
    arcs = [int(part) for part in dotted.split(".")]
    body = bytearray([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        body.append(arc)  # 本用例用到的 OID 除首字节外每段都 < 128
    return bytes(body)


def _muint(value: int) -> bytes:
    if value == 0:
        return b"\x00"
    body = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return b"\x00" + body if body[0] & 0x80 else body


def _mresponse(
    request_id: int,
    descr: str = "Cisco IOS Software",
    name: str = "core-sw1",
    *,
    community: bytes = b"public",
    error: int = 0,
    with_name: bool = True,
) -> bytes:
    """手写一个 GetResponse。刻意逐字节拼,不走 banner 的编码器(见模块 docstring)。"""
    varbinds = _mtlv(
        0x30,
        _mtlv(0x06, _moid(banner._OID_SYS_DESCR)) + _mtlv(0x04, descr.encode("utf-8")),
    )
    if with_name:
        varbinds += _mtlv(
            0x30,
            _mtlv(0x06, _moid(banner._OID_SYS_NAME)) + _mtlv(0x04, name.encode("utf-8")),
        )
    pdu = _mtlv(
        0xA2,
        _mtlv(0x02, _muint(request_id))
        + _mtlv(0x02, _muint(error))
        + _mtlv(0x02, b"\x00")
        + _mtlv(0x30, varbinds),
    )
    return _mtlv(0x30, _mtlv(0x02, _muint(1)) + _mtlv(0x04, community) + pdu)


def _request_community(data: bytes) -> bytes:
    """从 GetRequest 里取出 community(布局对照 REQUEST_HEX 的注释)。"""
    offset = 2 if data[1] < 0x80 else 2 + (data[1] & 0x7F)
    offset += 3  # version INTEGER: 02 01 01
    assert data[offset] == 0x04, "community 应该是 OCTET STRING"
    length = data[offset + 1]
    return data[offset + 2: offset + 2 + length]


# ==================== BER:编码对照手算字节 ====================


def test_ber_length_short_form_boundaries():
    assert banner._ber_len(0) == b"\x00"
    assert banner._ber_len(1) == b"\x01"
    assert banner._ber_len(0x7F) == b"\x7f"  # 短形式的最后一个值


def test_ber_length_long_form_boundaries():
    assert banner._ber_len(0x80) == b"\x81\x80"  # 128 = 第一个必须用长形式的值
    assert banner._ber_len(0xFF) == b"\x81\xff"
    assert banner._ber_len(0x100) == b"\x82\x01\x00"  # 进位到第二个长度字节
    assert banner._ber_len(300) == b"\x82\x01\x2c"
    assert banner._ber_len(0x10000) == b"\x83\x01\x00\x00"


def test_ber_uint_pads_when_high_bit_set():
    assert banner._ber_uint(0) == b"\x00"
    assert banner._ber_uint(0x7F) == b"\x7f"
    assert banner._ber_uint(0x80) == b"\x00\x80"  # 不补 0x00 会被读成 -128
    assert banner._ber_uint(0x01020304) == b"\x01\x02\x03\x04"


def test_ber_oid_encodes_known_oids():
    assert banner._ber_oid(banner._OID_SYS_DESCR) == bytes.fromhex("2b06010201010100")
    assert banner._ber_oid(banner._OID_SYS_NAME) == bytes.fromhex("2b06010201010500")


def test_ber_oid_round_trip_with_base128_arc():
    # 9999 = 78*128 + 15 → 续位形式 CE 0F
    assert banner._ber_oid("1.3.6.1.4.1.9999.1") == bytes.fromhex("2b06010401ce0f01")
    assert banner._decode_oid(banner._ber_oid("1.3.6.1.4.1.9999.1")) == "1.3.6.1.4.1.9999.1"


def test_ber_get_request_matches_hand_computed_bytes():
    payload = banner._ber_get_request(
        b"public", 0x01020304, (banner._OID_SYS_DESCR, banner._OID_SYS_NAME)
    )
    assert payload.hex() == REQUEST_HEX
    assert len(payload) == 57


def test_ber_read_tlv_short_length():
    tag, value, nxt = banner._read_tlv(b"\x04\x03abcZZ", 0)
    assert (tag, value, nxt) == (0x04, b"abc", 5)


def test_ber_read_tlv_long_length_one_byte():
    packet = b"\x04\x81\x80" + b"x" * 0x80
    tag, value, nxt = banner._read_tlv(packet, 0)
    assert tag == 0x04
    assert len(value) == 0x80
    assert nxt == len(packet)


def test_ber_read_tlv_long_length_two_bytes():
    packet = b"\x04\x82\x01\x2c" + b"y" * 300
    _tag, value, nxt = banner._read_tlv(packet, 0)
    assert len(value) == 300
    assert nxt == len(packet)


def test_ber_read_tlv_rejects_truncated_value():
    with pytest.raises(banner.BerError):
        banner._read_tlv(b"\x04\x05abc", 0)


def test_ber_read_tlv_rejects_indefinite_length():
    with pytest.raises(banner.BerError):
        banner._read_tlv(b"\x30\x80\x00\x00", 0)


# ==================== BER:解码对照手写的 GetResponse ====================


def test_hand_encoder_reproduces_hand_hex():
    """测试自带的编码器必须能拼出 RESPONSE_HEX —— 两边都是手写的,互相校验。"""
    assert _mresponse(0x01020304).hex() == RESPONSE_HEX


def test_parse_response_reads_hand_written_packet():
    values = banner._parse_response(bytes.fromhex(RESPONSE_HEX), 0x01020304)
    assert values[banner._OID_SYS_DESCR] == "Cisco IOS Software"
    assert values[banner._OID_SYS_NAME] == "core-sw1"


def test_parse_response_decodes_long_form_length_field():
    descr = "Huawei Versatile Routing Platform Software " * 3
    packet = _mresponse(0x01020304, descr=descr)
    assert b"\x81" in packet  # 报文确实用上了长形式,否则这条用例测不到分支
    values = banner._parse_response(packet, 0x01020304)
    assert values[banner._OID_SYS_DESCR] == descr


def test_parse_response_ignores_stale_request_id():
    values = banner._parse_response(bytes.fromhex(RESPONSE_HEX), 0x01020305)
    assert values == {}


def test_parse_response_ignores_error_status():
    packet = _mresponse(0x01020304, error=2)  # noSuchName:community 不对时最常见
    assert banner._parse_response(packet, 0x01020304) == {}


def test_parse_response_ignores_non_getresponse_pdu():
    packet = bytearray.fromhex(RESPONSE_HEX)
    packet[13] = 0xA8  # 把 GetResponse 改成 GetBulk 响应
    assert banner._parse_response(bytes(packet), 0x01020304) == {}


def test_parse_response_rejects_unexpected_pdu():
    packet = bytearray.fromhex(RESPONSE_HEX)
    packet[13] = 0xA4  # Trap:不是我们要的 PDU
    with pytest.raises(banner.BerError):
        banner._parse_response(bytes(packet), 0x01020304)


def test_parse_response_rejects_truncated_packet():
    packet = bytes.fromhex(RESPONSE_HEX)[:-1]
    with pytest.raises(banner.BerError):
        banner._parse_response(packet, 0x01020304)


# ==================== parse_banner:纯函数 ====================

PARSE_CASES = [
    # SSH:三种真实写法
    (22, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4", "ssh", "OpenSSH", "8.9p1"),
    (22, "SSH-2.0-ROS", "ssh", "ROS", None),
    (22, "SSH-2.0-Cisco-1.25", "ssh", "Cisco", "1.25"),
    (22, "SSH-1.99-OpenSSH_3.9p1", "ssh", "OpenSSH", "3.9p1"),
    # Windows 自带的 OpenSSH:版本号在 "_for_Windows_" 之后
    (22, "SSH-2.0-OpenSSH_for_Windows_8.6", "ssh", "OpenSSH", "8.6"),
    # FTP
    (21, "220 (vsFTPd 3.0.3)", "ftp", "vsFTPd", "3.0.3"),
    (21, "220 ProFTPD 1.3.5 Server (Debian)", "ftp", "ProFTPD", "1.3.5"),
    (21, "220 Microsoft FTP Service", "ftp", "Microsoft FTP Service", None),
    (21, "220 Service ready for new user.", "ftp", None, None),
    # SMTP / 提交端口
    (25, "220 mail.example.com ESMTP Postfix", "smtp", "Postfix", None),
    (587, "220 mx.example.net ESMTP Exim 4.89 Wed, 01 Jan 2026", "smtp", "Exim", "4.89"),
    (25, "220 mail.example.com Microsoft ESMTP MAIL Service", "smtp", "Microsoft ESMTP", None),
    # POP3 / IMAP(含 TLS 端口,横幅是同一套)
    (110, "+OK Dovecot ready.", "pop3", "Dovecot", None),
    (995, "+OK Dovecot ready.", "pop3", "Dovecot", None),
    (110, "+OK Microsoft Exchange Server 2003 POP3 server version 6.5.7638.1 ready.", "pop3",
     "Microsoft Exchange", "6.5.7638.1"),
    (143, "* OK [CAPABILITY IMAP4rev1 LITERAL+ SASL-IR] Dovecot ready.", "imap", "Dovecot", None),
    (993, "* OK Dovecot ready.", "imap", "Dovecot", None),
    # MySQL / MariaDB
    (3306, "\x0a8.0.35\x00\x0c\x00\x00\x00\x08\x02\x00\x00", "mysql", "MySQL", "8.0.35"),
    (3306, "\x0a5.5.5-10.3.34-MariaDB-0ubuntu0.18.04.1\x00\x08\x02\x00\x00", "mysql",
     "MariaDB", "10.3.34-MariaDB-0ubuntu0.18.04.1"),
    # Redis
    (6379, "+PONG\r\n", "redis", "redis", None),
    (6379, "-NOAUTH Authentication required.\r\n", "redis", "redis (auth required)", None),
    (6379, "-DENIED Redis is running in protected mode\r\n", "redis",
     "redis (protected mode)", None),
    # 6379 上其实是别的服务(或 3306 上挂着反代):只按端口记 service,不编产品名
    (6379, "SSH-2.0-OpenSSH_8.9p1", "redis", None, None),
    (3306, "HTTP/1.1 400 Bad Request\r\n\r\n", "mysql", None, None),
    # Elasticsearch / OpenSearch
    (9200, 'HTTP/1.1 200 OK\r\n\r\n{"name":"n","version":{"number":"8.11.3"}}',
     "elasticsearch", "Elasticsearch", "8.11.3"),
    (9200, '{"name":"n","version":{"distribution":"opensearch","number":"2.11.0"}}',
     "elasticsearch", "OpenSearch", "2.11.0"),
    (9200, 'HTTP/1.1 401 Unauthorized\r\n\r\n{"error":"security"}', "elasticsearch", None, None),
    # Memcached
    (11211, "STAT pid 1\r\nSTAT version 1.6.9\r\nEND\r\n", "memcached", "memcached", "1.6.9"),
    (11211, "ERROR\r\n", "memcached", "memcached", None),
    # VNC:服务端先发的 RFB 问候
    (5900, "RFB 003.008\n", "vnc", "VNC", "003.008"),
]


@pytest.mark.parametrize("port,raw,service,product,version", PARSE_CASES)
def test_parse_banner_identifies_service(port, raw, service, product, version):
    entry = banner.parse_banner(port, raw)
    assert entry.port == port
    assert entry.protocol == "tcp"
    assert entry.source == "banner"
    assert entry.service == service
    assert entry.product == product
    assert entry.version == version
    assert entry.banner  # 除空横幅外,原始文本必须留一份


def test_parse_banner_keeps_port_only_for_silent_services():
    for port, service in ((445, "smb"), (3389, "rdp"), (27017, "mongodb")):
        entry = banner.parse_banner(port, "")
        assert entry.service == service
        assert entry.product is None
        assert entry.version is None
        assert entry.banner == ""


def test_parse_banner_unknown_port_keeps_raw_text():
    entry = banner.parse_banner(64999, "hello there")
    assert entry.service is None
    assert entry.product is None
    assert entry.banner == "hello there"


def test_parse_banner_banner_field_is_single_line():
    entry = banner.parse_banner(21, "220 (vsFTPd 3.0.3)\r\nsecond line\r\n")
    assert entry.banner == "220 (vsFTPd 3.0.3)"
    assert "\n" not in entry.banner and "\r" not in entry.banner


def test_parse_banner_escapes_control_characters():
    entry = banner.parse_banner(3306, "8.0.35\x00\x01\x02")
    assert entry.banner == "8.0.35\\x00\\x01\\x02"
    assert entry.version == "8.0.35"


def test_parse_banner_treats_leading_newline_as_line_break():
    # MySQL 握手包第一个字节就是 0x0A(协议版本 10),对"单行"来说它是个换行:
    # 留成 \x0a 前缀没有信息量,跳过它反而让横幅从版本号开始。
    entry = banner.parse_banner(3306, "\x0a8.0.35\x00\x0c")
    assert entry.banner == "8.0.35\\x00\\x0c"


def test_parse_banner_truncates_to_configured_max_bytes():
    entry = banner.parse_banner(22, "A" * 5000)
    assert len(entry.banner) == banner._default_max_bytes()


def test_parse_banner_never_splits_an_escape_sequence():
    entry = banner.parse_banner(3306, "\x01" * 1000)
    limit = banner._default_max_bytes()
    assert len(entry.banner) == limit
    assert entry.banner.count("\\x01") == limit // 4
    assert entry.banner.endswith("\\x01")  # 不是半截的 "\x0"


# ==================== grab:真连真读 ====================


async def test_grab_reads_passive_ssh_banner(monkeypatch):
    server, port = await _start_tcp(_greeter(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4\r\n"))
    _pretend_port(monkeypatch, port, 22)
    try:
        result = await banner.grab("127.0.0.1", [port], _settings())
    finally:
        await _stop_tcp(server)
    assert len(result) == 1
    entry = result[0]
    assert entry.port == port
    assert (entry.service, entry.product, entry.version) == ("ssh", "OpenSSH", "8.9p1")
    assert entry.banner.startswith("SSH-2.0-OpenSSH_8.9p1")


async def test_grab_reads_passive_ftp_banner(monkeypatch):
    server, port = await _start_tcp(_greeter(b"220 (vsFTPd 3.0.3)\r\n"))
    _pretend_port(monkeypatch, port, 21)
    try:
        result = await banner.grab("127.0.0.1", [port], _settings())
    finally:
        await _stop_tcp(server)
    assert len(result) == 1
    assert (result[0].service, result[0].product, result[0].version) == ("ftp", "vsFTPd", "3.0.3")


async def test_grab_probes_redis_when_server_stays_silent(monkeypatch):
    state = {"requests": []}
    server, port = await _start_tcp(_command_responder(state, b"+PONG\r\n"))
    _pretend_port(monkeypatch, port, 6379)
    # 探针表按端口号索引,而这里是系统分配的端口:把探针挂到这个端口上,
    # 才能验证"被动读读不到 → 发探针 → 再读"这条路径。
    monkeypatch.setitem(banner._PROBE_PAYLOADS, port, b"PING\r\n")
    try:
        result = await banner.grab("127.0.0.1", [port], _settings())
    finally:
        await _stop_tcp(server)
    assert state["requests"][0].startswith(b"PING")
    assert len(result) == 1
    assert result[0].service == "redis"
    assert result[0].banner == "+PONG"


async def test_grab_probes_elasticsearch_http(monkeypatch):
    state = {"requests": []}
    server, port = await _start_tcp(_http_responder(state))
    _pretend_port(monkeypatch, port, 9200)
    monkeypatch.setitem(banner._PROBE_PAYLOADS, port, b"GET / HTTP/1.0\r\n\r\n")
    try:
        result = await banner.grab("127.0.0.1", [port], _settings())
    finally:
        await _stop_tcp(server)
    assert state["requests"][0].startswith(b"GET / ")
    assert len(result) == 1
    assert result[0].service == "elasticsearch"
    assert result[0].version == "8.11.3"


async def test_grab_decodes_non_utf8_handshake(monkeypatch):
    # MySQL 握手包的版本段之后全是 0x80 以上的字节:utf-8 解不了,必须退回 latin-1,
    # 否则版本号会被替换成一个问号(replace)或整条横幅消失。
    server, port = await _start_tcp(_greeter(b"\x0a5.7.44\x00\xff\xfe\xfd\x00"))
    _pretend_port(monkeypatch, port, 3306)
    try:
        result = await banner.grab("127.0.0.1", [port], _settings())
    finally:
        await _stop_tcp(server)
    assert len(result) == 1
    assert result[0].version == "5.7.44"
    assert result[0].product == "MySQL"


async def test_grab_skips_closed_port_silently():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()  # 现在这个端口上没有任何人监听
    assert await banner.grab("127.0.0.1", [port], _settings()) == []


async def test_grab_returns_empty_when_disabled():
    state = {"connects": 0}

    def tracked():
        async def handler(reader, writer):
            state["connects"] += 1
            try:
                writer.write(b"SSH-2.0-OpenSSH_9.6\r\n")
                await writer.drain()
                await reader.read(4096)
            finally:
                writer.close()

        return handler

    server, port = await _start_tcp(tracked())
    try:
        result = await banner.grab("127.0.0.1", [port], _settings(DEEP_BANNER_ENABLED=False))
        await asyncio.sleep(0.1)
    finally:
        await _stop_tcp(server)
    assert result == []
    assert state["connects"] == 0  # 总闸关着就一个连接都不该发


async def test_grab_honours_port_whitelist():
    state = {"connects": 0}

    def tracked():
        async def handler(reader, writer):
            state["connects"] += 1
            try:
                writer.write(b"220 (vsFTPd 3.0.3)\r\n")
                await writer.drain()
                await reader.read(4096)
            finally:
                writer.close()

        return handler

    server, port = await _start_tcp(tracked())
    try:
        # 白名单里没有这个随机端口 → 一个连接都不该发出去
        result = await banner.grab(
            "127.0.0.1", [port], _settings(DEEP_BANNER_PORTS="21,22,25")
        )
        await asyncio.sleep(0.1)
    finally:
        await _stop_tcp(server)
    assert result == []
    assert state["connects"] == 0


async def test_grab_filters_invalid_and_caps_port_count():
    first, first_port = await _start_tcp(_greeter(b"SSH-2.0-OpenSSH_9.6\r\n"))
    second, second_port = await _start_tcp(_greeter(b"SSH-2.0-OpenSSH_9.6\r\n"))
    try:
        result = await banner.grab(
            "127.0.0.1",
            [0, 70000, "not-a-port", first_port, second_port],
            _settings(DEEP_MAX_BANNER_PORTS=1),
        )
        # 两个端口都真实存在,但上限是 1 → 只抓排在最前面的那个
        assert [entry.port for entry in result] == [first_port]
    finally:
        await _stop_tcp(first)
        await _stop_tcp(second)


async def test_grab_returns_banners_sorted_by_port():
    bigger, bigger_port = await _start_tcp(_greeter(b"SSH-2.0-OpenSSH_9.6\r\n"))
    smaller, smaller_port = await _start_tcp(_greeter(b"SSH-2.0-OpenSSH_9.6\r\n"))
    first, second = sorted((bigger_port, smaller_port))
    try:
        result = await banner.grab(
            "127.0.0.1", [bigger_port, smaller_port], _settings()
        )
    finally:
        await _stop_tcp(bigger)
        await _stop_tcp(smaller)
    assert [entry.port for entry in result] == [first, second]


async def test_grab_respects_budget(monkeypatch):
    monkeypatch.setattr(banner, "_PASSIVE_READ_SECONDS", 3.0)
    server, port = await _start_tcp(_silent())
    started = time.monotonic()
    try:
        result = await banner.grab("127.0.0.1", [port], _settings(), budget=0.25)
    finally:
        await _stop_tcp(server)
    elapsed = time.monotonic() - started
    assert result == []  # 预算到点:没读到东西就不产生条目
    assert elapsed < 1.5  # 而不是等满 3 秒被动读


async def test_grab_caps_concurrency_at_eight():
    state = {"current": 0, "max": 0}

    def tracked():
        async def handler(reader, writer):
            state["current"] += 1
            state["max"] = max(state["max"], state["current"])
            try:
                writer.write(b"SSH-2.0-OpenSSH_9.6\r\n")
                await writer.drain()
                await reader.read(4096)
            finally:
                state["current"] -= 1
                writer.close()

        return handler

    servers = []
    ports = []
    try:
        for _ in range(9):
            server, port = await _start_tcp(tracked())
            servers.append(server)
            ports.append(port)
        result = await banner.grab("127.0.0.1", ports, _settings())
    finally:
        for server in servers:
            await _stop_tcp(server)
    assert len(result) == 9
    assert state["max"] <= banner._MAX_CONCURRENCY  # 上限 8
    assert state["max"] >= 2  # 确实是并发跑,不是一个个来


# ==================== snmp_descr:假 UDP agent ====================


async def test_snmp_descr_reads_fake_agent(monkeypatch):
    transport, agent, port = await _start_agent(lambda _data: _mresponse(FIXED_REQUEST_ID))
    monkeypatch.setattr(banner, "_SNMP_PORT", port)
    monkeypatch.setattr(banner, "_next_request_id", lambda: FIXED_REQUEST_ID)
    try:
        result = await banner.snmp_descr("127.0.0.1", _settings())
    finally:
        transport.close()
    assert result == "Cisco IOS Software | sysName=core-sw1"
    assert len(agent.requests) == 1
    # 请求里真的编码了 community 与两个 OID(否则说明报文拼错了)
    assert _request_community(agent.requests[0]) == b"public"
    assert bytes.fromhex("2b06010201010100") in agent.requests[0]
    assert bytes.fromhex("2b06010201010500") in agent.requests[0]


async def test_snmp_descr_returns_sysdescr_only(monkeypatch):
    transport, _agent, port = await _start_agent(
        lambda _data: _mresponse(FIXED_REQUEST_ID, with_name=False)
    )
    monkeypatch.setattr(banner, "_SNMP_PORT", port)
    monkeypatch.setattr(banner, "_next_request_id", lambda: FIXED_REQUEST_ID)
    try:
        result = await banner.snmp_descr("127.0.0.1", _settings())
    finally:
        transport.close()
    assert result == "Cisco IOS Software"


async def test_snmp_descr_tries_communities_in_order(monkeypatch):
    seen = []

    def reply(data):
        community = _request_community(data)
        seen.append(community)
        if community != b"public":
            return None  # 错的 community:装死(真实设备就是这样)
        return _mresponse(FIXED_REQUEST_ID)

    transport, _agent, port = await _start_agent(reply)
    monkeypatch.setattr(banner, "_SNMP_PORT", port)
    monkeypatch.setattr(banner, "_next_request_id", lambda: FIXED_REQUEST_ID)
    try:
        result = await banner.snmp_descr(
            "127.0.0.1", _settings(DEEP_SNMP_COMMUNITIES="nope, public")
        )
    finally:
        transport.close()
    assert result == "Cisco IOS Software | sysName=core-sw1"
    assert seen == [b"nope", b"public"]


async def test_snmp_descr_single_community_argument(monkeypatch):
    seen = []

    def reply(data):
        seen.append(_request_community(data))
        return _mresponse(FIXED_REQUEST_ID)

    transport, _agent, port = await _start_agent(reply)
    monkeypatch.setattr(banner, "_SNMP_PORT", port)
    monkeypatch.setattr(banner, "_next_request_id", lambda: FIXED_REQUEST_ID)
    try:
        # 传了具体 community 就只试这一个,即使 DEEP_SNMP_COMMUNITIES 里有三个
        result = await banner.snmp_descr(
            "127.0.0.1",
            _settings(DEEP_SNMP_COMMUNITIES="a,b,c"),
            community="public",
        )
    finally:
        transport.close()
    assert result == "Cisco IOS Software | sysName=core-sw1"
    assert seen == [b"public"]


async def test_snmp_descr_returns_none_on_timeout(monkeypatch):
    transport, agent, port = await _start_agent(None)  # 装死
    monkeypatch.setattr(banner, "_SNMP_PORT", port)
    started = time.monotonic()
    try:
        result = await banner.snmp_descr(
            "127.0.0.1", _settings(DEEP_SNMP_TIMEOUT_SECONDS=0.2)
        )
    finally:
        transport.close()
    assert result is None
    assert len(agent.requests) == 1
    assert time.monotonic() - started < 2.0


async def test_snmp_descr_returns_none_when_disabled(monkeypatch):
    transport, agent, port = await _start_agent(lambda _data: _mresponse(FIXED_REQUEST_ID))
    monkeypatch.setattr(banner, "_SNMP_PORT", port)
    try:
        result = await banner.snmp_descr("127.0.0.1", _settings(DEEP_SNMP_ENABLED=False))
        await asyncio.sleep(0.05)
    finally:
        transport.close()
    assert result is None
    assert agent.requests == []


async def test_snmp_descr_returns_none_without_communities(monkeypatch):
    transport, agent, port = await _start_agent(lambda _data: _mresponse(FIXED_REQUEST_ID))
    monkeypatch.setattr(banner, "_SNMP_PORT", port)
    try:
        result = await banner.snmp_descr(
            "127.0.0.1", _settings(DEEP_SNMP_COMMUNITIES=" , ")
        )
        await asyncio.sleep(0.05)
    finally:
        transport.close()
    assert result is None
    assert agent.requests == []


async def test_snmp_descr_ignores_stale_request_id(monkeypatch):
    transport, _agent, port = await _start_agent(
        lambda _data: _mresponse(0x11111111)  # 不是这一次的 request-id
    )
    monkeypatch.setattr(banner, "_SNMP_PORT", port)
    monkeypatch.setattr(banner, "_next_request_id", lambda: FIXED_REQUEST_ID)
    try:
        result = await banner.snmp_descr("127.0.0.1", _settings())
    finally:
        transport.close()
    assert result is None


async def test_snmp_descr_survives_malformed_reply(monkeypatch):
    transport, _agent, port = await _start_agent(lambda _data: b"\x30\x02\x01")
    monkeypatch.setattr(banner, "_SNMP_PORT", port)
    try:
        result = await banner.snmp_descr("127.0.0.1", _settings())
    finally:
        transport.close()
    assert result is None  # 畸形回包不能让整轮扫描抛异常


async def test_snmp_descr_returns_none_for_unreachable_port(monkeypatch):
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()  # 这个 UDP 端口上没人监听 → ICMP port unreachable 或超时
    monkeypatch.setattr(banner, "_SNMP_PORT", port)
    result = await banner.snmp_descr("127.0.0.1", _settings(DEEP_SNMP_TIMEOUT_SECONDS=0.2))
    assert result is None
