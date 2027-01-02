"""Data-driven sing-box deep-check definitions.

Every definition carries: stable code, severity, beginner title/problem/fix
in English and Simplified Chinese, and a copy-paste example. The engine in
checks.py (`_check_deep`) only decides *whether* a definition fires and at
which JSON path; all wording lives here so text can improve without touching
logic. Problem templates may use {value} {field} {type} {tag} placeholders.

Field facts (required / enum / range / deprecated / conflicts) were derived
from the official sing-box documentation (sing-box.sagernet.org,
configuration reference); see docs/field-inventory-singbox.md for the field
inventory and which entries are docs-verified vs unverified.
"""

from __future__ import annotations

from collections import namedtuple

Def = namedtuple(
    "Def",
    "code severity title zh_title problem zh_problem fix zh_fix example",
)


def raw(code, severity, title, zh_title, problem, zh_problem, fix, zh_fix,
        example):
    return Def(code, severity, title, zh_title, problem, zh_problem,
               fix, zh_fix, example)


def req(code, ctx, ctx_zh, field, field_zh, example, severity="error"):
    return Def(
        code, severity,
        f"{ctx} is missing {field}", f"{ctx_zh}缺少 {field_zh}",
        f"This {ctx} has no {field}. sing-box requires it, so this part "
        "will fail to start or never connect.",
        f"这个{ctx_zh}没有写 {field_zh}。sing-box 要求必填，不写就起不来或连不上。",
        f"Add {field} exactly as your server/provider gave it (see Example).",
        f"按服务器/服务商给的值补上 {field_zh}，看示例。",
        example)


def enum(code, field, values, example, severity="error"):
    return Def(
        code, severity,
        f"{field} has an unknown value", f"{field} 的值不认识",
        f"{field} is '{{value}}', which sing-box does not know. "
        f"Allowed values: {values}.",
        f"{field} 写的是「{{value}}」，sing-box 不认识这个值。只能填：{values}。",
        f"Change {field} to one of: {values}.",
        f"把 {field} 改成其中一个：{values}。",
        example)


def invalid(code, field, expect, expect_zh, example, severity="error"):
    return Def(
        code, severity,
        f"{field} is written incorrectly", f"{field} 写错了",
        f"{field} is '{{value}}'. It must be {expect}; sing-box will "
        "reject it or behave unexpectedly.",
        f"{field} 写的是「{{value}}」。它必须是{expect_zh}，不然 sing-box 会拒绝或行为异常。",
        f"Rewrite {field} as {expect} (see Example).",
        f"把 {field} 改成{expect_zh}，看示例。",
        example)


def conflict(code, a, b, example, severity="warn"):
    return Def(
        code, severity,
        f"{a} and {b} conflict", f"{a} 和 {b} 冲突",
        f"Both {a} and {b} are set. sing-box treats them as conflicting: "
        "one wins silently, or startup fails.",
        f"{a} 和 {b} 同时写了。sing-box 认为它们冲突：要么一个被悄悄忽略，要么直接启动失败。",
        f"Keep only one of {a} / {b} (see Example).",
        f"{a} 和 {b} 只保留一个，看示例。",
        example)


def deprecated(code, field, instead, instead_zh, example, severity="warn"):
    return Def(
        code, severity,
        f"{field} is deprecated", f"{field} 已过时",
        f"{field} is deprecated in current sing-box and will be removed; "
        "new versions may ignore or reject it.",
        f"{field} 在新版 sing-box 里已过时、以后会删除；新版本可能忽略它或直接报错。",
        f"Use {instead} instead (see Example).",
        f"改用{instead_zh}，看示例。",
        example)


def useless(code, field, why, why_zh, example, severity="info"):
    return Def(
        code, severity,
        f"{field} has no effect here", f"{field} 在这里不起作用",
        f"{field} is set, but {why}. It only makes the config harder to read.",
        f"写了 {field}，但{why_zh}。留着只会让配置更难看懂。",
        f"Remove {field}, or fix the setting it depends on (see Example).",
        f"删掉 {field}，或把依赖的设置补对，看示例。",
        example)


def exposure(code, what, what_zh, example, severity="warn"):
    return Def(
        code, severity,
        f"{what} is exposed without protection", f"{what_zh}没有保护就暴露了",
        f"{what} can be reached by other devices without a password/secret. "
        "Anyone who can reach it can use or control it.",
        f"{what_zh}不用密码就能被其他设备访问。能连上的人就能使用或控制它。",
        "Bind it to 127.0.0.1, or set a long random secret/password.",
        "改绑 127.0.0.1，或设一个够长的随机密钥/密码。",
        example)


def note(code, title, zh_title, problem, zh_problem, fix, zh_fix, example,
         severity="info"):
    return Def(code, severity, title, zh_title, problem, zh_problem,
               fix, zh_fix, example)


DEFS: list[Def] = [
    # ------------------------------------------------------------------ #
    # Config shape / unknown types
    # ------------------------------------------------------------------ #
    note("config/unknown-top-level-key", "Unknown top-level setting",
         "顶层有不认识的设置",
         "Top-level key '{value}' is not a sing-box section. It is probably "
         "a typo, and sing-box will ignore or reject it.",
         "顶层键「{value}」不是 sing-box 的配置段，多半是拼错了，sing-box 会忽略它或报错。",
         "Check the spelling against: log, dns, ntp, inbounds, outbounds, "
         "endpoints, route, experimental, services.",
         "核对拼写，顶层只能是 log、dns、ntp、inbounds、outbounds、endpoints、route、experimental、services 等。",
         '"route": { "final": "proxy" }', severity="info"),
    note("config/unknown-nested-key", "Unknown nested setting (possible typo)",
         "嵌套层有不认识的设置（可能拼写错误）",
         "Nested key '{value}' matches no documented sing-box field "
         "name. It is probably a typo and the setting never applies; "
         "it may also be a newer option this checker does not know.",
         "嵌套键「{value}」对不上任何 sing-box 文档字段名。多半是拼错了，"
         "这个设置根本没生效；也可能是检查器还不认识的新选项。",
         "Check the spelling against the official configuration "
         "reference for that section, or delete the key.",
         "对照官方配置参考里对应段落核对拼写，或者删掉这个键。",
         '"detour": "proxy"', severity="info"),
    invalid("config/section-not-list", "a list section (inbounds/outbounds/…)",
            "a JSON array [ ... ]", "JSON 数组 [ ... ]",
            '"inbounds": [ { "type": "mixed", "tag": "in" } ]'),
    invalid("config/section-not-object", "an object section (dns/route/log/…)",
            "a JSON object { ... }", "JSON 对象 { ... }",
            '"dns": { "final": "dns-remote" }'),
    invalid("config/item-not-object", "an item in a list section",
            "a JSON object { ... }", "JSON 对象 { ... }",
            '{ "type": "direct", "tag": "direct" }'),
    enum("inbound/unknown-type", "inbound type",
         "direct/mixed/socks/http/shadowsocks/vmess/trojan/naive/hysteria/"
         "shadowtls/tuic/hysteria2/vless/anytls/tun/tproxy/redirect",
         '"type": "mixed"', severity="warn"),
    enum("outbound/unknown-type", "outbound type",
         "direct/block/dns/socks/http/shadowsocks/vmess/trojan/wireguard/"
         "hysteria/vless/shadowtls/tuic/hysteria2/anytls/naive/ssh/tor/"
         "selector/urltest",
         '"type": "vless"', severity="warn"),
    enum("endpoint/unknown-type", "endpoint type",
         "wireguard/tailscale/openvpn-client/openvpn-server/openconnect/"
         "masque-client/masque-server/ikev2-client/ikev2-server",
         '"type": "wireguard"', severity="warn"),
    enum("dns/unknown-server-type", "DNS server type",
         "udp/tcp/tls/https/quic/h3/local/hosts/fakeip/dhcp/mdns/"
         "tailscale/resolved/openvpn/openconnect/ikev2",
         '"type": "https"', severity="warn"),
    enum("service/unknown-type", "service type",
         "api/derp/resolved/ssm-api/ccm/ocm/hysteria-realm/oom-killer/"
         "usbip-client/usbip-server",
         '"type": "derp"', severity="warn"),
    note("endpoint/field-wrong-type",
         "Field on the wrong endpoint type",
         "字段写到了错误的 endpoint 类型上",
         "A {value} endpoint has no {field} field: private_key/"
         "peers belong to wireguard, auth_key/control_url/"
         "state_directory and friends to tailscale, server/"
         "server_port/servers to openvpn-client (server also "
         "openconnect), listen/users/push/max_clients to "
         "openvpn-server, flavor/token/reported_os to "
         "openconnect, tls to openvpn-client/openvpn-server/"
         "openconnect, mtu/system/name to every endpoint except "
         "tailscale, and the dial fields (domain_resolver, "
         "connect_timeout, network_strategy, ...) to every "
         "endpoint except openvpn-server, which only listens. "
         "sing-box strict decoding refuses the start on the "
         "unknown field (an empty list/object value is elided "
         "and loads).",
         "{value} 类型的 endpoint 没有 {field} 这个字段："
         "private_key/peers 属于 wireguard，auth_key/"
         "control_url/state_directory 等属于 tailscale，"
         "server/server_port/servers 属于 openvpn-client"
         "（server 也属于 openconnect），listen/users/push/"
         "max_clients 属于 openvpn-server，flavor/token/"
         "reported_os 属于 openconnect，tls 属于 "
         "openvpn-client/openvpn-server/openconnect，"
         "mtu/system/name 属于除 tailscale 外的所有 "
         "endpoint，拨号字段（domain_resolver、"
         "connect_timeout、network_strategy 等）属于除 "
         "openvpn-server 外的所有 endpoint（它只监听）。"
         "sing-box 严格解码会因未知字段拒绝启动（空列表/"
         "空对象会被解码器省略，可以加载）。",
         "Remove {field} here; put it on the endpoint type it "
         "belongs to.",
         "删掉这里的 {field}；把它放到它所属的 endpoint "
         "类型上。",
         '"type": "wireguard", "private_key": "<key>", '
         '"peers": [ ... ]', severity="error"),
    note("service/field-wrong-type",
         "Field on the wrong service type",
         "字段写到了错误的 service 类型上",
         "A {value} service has no {field} field: secret/"
         "dashboard/access_control_* belong to api, config_path/"
         "verify_client_*/mesh_*/stun/home to derp, servers/"
         "cache_path to ssm-api, users and the HTTP/2 window "
         "fields to hysteria-realm, memory_limit/safety_margin/"
         "min_interval/max_interval to oom-killer, server/"
         "server_port and the dial fields to usbip-client, "
         "provider to usbip-server, devices to usbip-client/"
         "usbip-server, tls to api/derp/ssm-api/hysteria-realm, "
         "and listen/listen_port/udp_timeout to the listening "
         "services (not oom-killer, not usbip-client). "
         "oom-killer neither listens nor dials, so detour and "
         "the listen/dial options refuse there too. sing-box "
         "strict decoding refuses the start on the unknown "
         "field (an empty list/object value is elided and "
         "loads).",
         "{value} 类型的 service 没有 {field} 这个字段："
         "secret/dashboard/access_control_* 属于 api，"
         "config_path/verify_client_*/mesh_*/stun/home 属于 "
         "derp，servers/cache_path 属于 ssm-api，users 与 "
         "HTTP/2 窗口字段属于 hysteria-realm，memory_limit/"
         "safety_margin/min_interval/max_interval 属于 "
         "oom-killer，server/server_port 与拨号字段属于 "
         "usbip-client，provider 属于 usbip-server，devices "
         "属于 usbip-client/usbip-server，tls 属于 api/derp/"
         "ssm-api/hysteria-realm，listen/listen_port/"
         "udp_timeout 属于监听型 service（oom-killer 与 "
         "usbip-client 没有）。oom-killer 既不监听也不拨号，"
         "detour 与监听/拨号选项写在它上面同样拒绝启动。"
         "sing-box 严格解码会因未知字段拒绝启动（空列表/"
         "空对象会被解码器省略，可以加载）。",
         "Remove {field} here; put it on the service type it "
         "belongs to.",
         "删掉这里的 {field}；把它放到它所属的 service "
         "类型上。",
         '"type": "api", "listen": "127.0.0.1", '
         '"listen_port": 9090, "secret": "<secret>"',
         severity="error"),
    # Schema-derived deep fields (schema_fields.py; official schema.json
    # denominator, see docs/COVERAGE.md).  Matched by field name across
    # contexts, so WARN-capped: never an error for a same-named key in
    # a context the schema does not describe.
    note("schema/field-type-invalid", "Field type may be wrong (matched by name only)",
         "字段的 JSON 类型写错了",
         "Field '{field}' is written as {value}, but the official "
         "sing-box schema defines it as {type}. sing-box will reject "
         "it or ignore the setting.",
         "字段「{field}」写成了 {value}，但官方 sing-box schema 里它"
         "应该是 {type}。sing-box 会拒绝它，或把这个设置忽略掉。",
         "Rewrite {field} with the schema type (see Example), or "
         "delete it if you meant a different field.",
         "把 {field} 改成 schema 规定的类型，看示例；如果本来想写的"
         "是别的字段，就删掉它。",
         '"store": "mozilla"', severity="warn"),
    note("schema/field-enum-unknown", "Field value may be unknown (matched by name only)",
         "字段的值不在 schema 列表里",
         "Field '{field}' is '{value}', which is not one of the values "
         "the official sing-box schema allows for it: {type}.",
         "字段「{field}」写的是「{value}」，不在官方 sing-box schema "
         "允许的值里。只能填：{type}。",
         "Change {field} to one of the listed values.",
         "把 {field} 改成列表里的其中一个值。",
         '"store": "mozilla"', severity="warn"),

    # ------------------------------------------------------------------ #
    # Outbound: per-protocol required / enum / range
    # ------------------------------------------------------------------ #
    req("outbound/server-required", "proxy outbound", "代理出站",
        "server", "server（服务器地址）", '"server": "example.com"'),
    req("outbound/server-port-required", "proxy outbound", "代理出站",
        "server_port", "server_port（服务器端口）", '"server_port": 443'),
    invalid("outbound/server-port-invalid", "server_port",
            "an integer port between 1 and 65535", "1 到 65535 之间的整数端口",
            '"server_port": 443'),
    req("outbound/password-required", "proxy outbound", "代理出站",
        "password", "password（密码）",
        '"password": "copy-from-your-server"'),
    req("outbound/shadowsocks-method-required", "Shadowsocks outbound",
        "Shadowsocks 出站", "method", "method（加密方法）",
        '"method": "2022-blake3-aes-128-gcm"'),
    enum("outbound/shadowsocks-method-unknown", "Shadowsocks method",
         "2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm, "
         "2022-blake3-chacha20-poly1305, aes-128-gcm, aes-256-gcm, "
         "chacha20-ietf-poly1305, …",
         '"method": "2022-blake3-aes-128-gcm"'),
    note("outbound/shadowsocks-method-legacy", "Legacy Shadowsocks cipher",
         "Shadowsocks 用了旧加密方法",
         "Method '{value}' is a legacy cipher (CTR/CFB/RC4 family) with no "
         "authentication; traffic can be tampered with.",
         "加密方法「{value}」是旧式加密（CTR/CFB/RC4），没有认证，流量可能被篡改。",
         "Switch server and client to 2022-blake3-aes-128-gcm or "
         "chacha20-ietf-poly1305.",
         "服务端和客户端一起换成 2022-blake3-aes-128-gcm 或 chacha20-ietf-poly1305。",
         '"method": "2022-blake3-aes-128-gcm"', severity="warn"),
    note("outbound/shadowsocks-method-none", "Shadowsocks encryption is off",
         "Shadowsocks 没加密",
         "Method 'none' sends traffic unencrypted; anyone on the path can "
         "read it.",
         "method 写 none 就是不加密，路上的人都能看光你的流量。",
         "Use an AEAD method such as 2022-blake3-aes-128-gcm on both ends.",
         "两端都换成 AEAD 方法，比如 2022-blake3-aes-128-gcm。",
         '"method": "2022-blake3-aes-128-gcm"', severity="error"),
    enum("outbound/shadowsocks-plugin-unknown", "Shadowsocks plugin",
         "obfs-local or v2ray-plugin", '"plugin": "obfs-local"'),
    useless("outbound/plugin-opts-without-plugin", "plugin_opts",
            "no plugin is set, so the options are never used",
            "没写 plugin，这些选项永远用不上",
            '"plugin": "obfs-local", "plugin_opts": "obfs=http"'),
    enum("outbound/vmess-security-unknown", "VMess security",
         "auto, none, zero, aes-128-gcm, chacha20-poly1305",
         '"security": "auto"'),
    note("outbound/vmess-security-none", "VMess encryption is off",
         "VMess 没加密",
         "VMess security is '{value}': the payload itself is not encrypted "
         "(only safe inside TLS).",
         "VMess security 写的是「{value}」：内容本身不加密（只有套在 TLS 里才安全）。",
         "Use security auto, or make sure TLS is enabled.",
         "改成 security auto，或确认 TLS 已开启。",
         '"security": "auto"', severity="warn"),
    note("outbound/vmess-alter-id-legacy", "VMess alter_id uses legacy protocol",
         "VMess alter_id 用了旧协议",
         "alter_id above 0 selects the legacy VMess protocol, which is "
         "weaker and detectable.",
         "alter_id 大于 0 会用旧版 VMess 协议，更弱、也更容易被识别。",
         "Set alter_id to 0 (AEAD) on server and client.",
         "服务端和客户端都把 alter_id 改成 0（AEAD）。",
         '"alter_id": 0', severity="warn"),
    enum("outbound/vless-flow-unknown", "VLESS flow", "xtls-rprx-vision",
         '"flow": "xtls-rprx-vision"'),
    note("outbound/vless-flow-without-tls", "Vision flow without TLS/Reality",
         "Vision 流控没配 TLS/Reality",
         "flow xtls-rprx-vision needs TLS (usually Reality) to work; "
         "without it the handshake fails.",
         "flow xtls-rprx-vision 需要 TLS（通常是 Reality）才能工作；没配握手就会失败。",
         "Enable tls with Reality, or remove flow.",
         "打开 tls 并配 Reality，或删掉 flow。",
         '"tls": { "enabled": true, "server_name": "www.example.com" }',
         severity="error"),
    note("outbound/vless-flow-with-transport", "Vision flow with a transport",
         "Vision 流控又配了传输层",
         "xtls-rprx-vision is designed for plain TCP+TLS; combining it with "
         "ws/grpc/httpupgrade transport usually breaks or is rejected.",
         "xtls-rprx-vision 是给纯 TCP+TLS 用的；再配 ws/grpc/httpupgrade 传输通常会连不上或被拒绝。",
         "Remove the transport, or remove flow if you need the transport.",
         "删掉 transport；如果必须用传输层，就删掉 flow。",
         '"flow": "xtls-rprx-vision"  // no "transport" block',
         severity="warn"),
    enum("outbound/packet-encoding-unknown", "packet_encoding",
         "packetaddr or xudp (empty = disabled)", '"packet_encoding": "xudp"'),
    note("outbound/network-unknown", "Unknown network value",
         "network 的值不认识",
         "network is '{value}'. sing-box only accepts tcp or udp here "
         "(empty = both).",
         "network 写的是「{value}」。这里只能填 tcp 或 udp（不填 = 两个都开）。",
         "Set network to tcp or udp, or delete the line for both.",
         "把 network 改成 tcp 或 udp；两个都要就删掉这一行。",
         '"network": "tcp"', severity="error"),
    enum("outbound/socks-version-unknown", "SOCKS version", "4, 4a or 5",
         '"version": "5"'),
    note("outbound/auth-incomplete", "Username/password pair is incomplete",
         "用户名和密码只写了一个",
         "Only one of username/password is set; authentication will fail "
         "or be ignored.",
         "username 和 password 只写了一个；鉴权会失败或被忽略。",
         "Set both username and password, or remove both.",
         "用户名和密码要么都写，要么都删掉。",
         '"username": "me", "password": "long-random"', severity="warn"),
    invalid("outbound/http-path-invalid", "HTTP outbound path",
            "a path starting with /", "以 / 开头的路径", '"path": "/"'),
    enum("outbound/http-version-unknown", "HTTP outbound version", "1, 2 or 3",
         '"version": 2'),
    note("outbound/tls-required", "This protocol requires TLS",
         "这个协议必须开 TLS",
         "{type} does not work without TLS, but tls is missing or disabled; "
         "the connection will fail (or go plaintext).",
         "{type} 没有 TLS 就不能工作，但 tls 没写或没开启；连接会失败（或变成明文）。",
         "Add a tls block with enabled true and the server name.",
         "加上 tls 并设 enabled 为 true，填上服务器域名。",
         '"tls": { "enabled": true, "server_name": "example.com" }',
         severity="error"),
    req("outbound/hysteria-bandwidth-required", "Hysteria outbound",
        "Hysteria 出站", "up/down bandwidth", "up/down 带宽",
        '"up_mbps": 100, "down_mbps": 100'),
    invalid("outbound/hysteria-bandwidth-invalid", "Hysteria bandwidth",
            "like '100 Mbps' or a positive up_mbps/down_mbps number",
            "像「100 Mbps」这样，或正数的 up_mbps/down_mbps",
            '"up_mbps": 100, "down_mbps": 100'),
    conflict("outbound/hysteria-auth-conflict", "auth", "auth_str",
             '"auth_str": "your-password"'),
    deprecated("outbound/hysteria-recv-window-deprecated",
               "recv_window / recv_window_conn",
               "stream_receive_window / connection_receive_window",
               "stream_receive_window / connection_receive_window",
               '"stream_receive_window": "8 MB"'),
    deprecated("outbound/hysteria-mtu-discovery-deprecated",
               "disable_mtu_discovery", "disable_path_mtu_discovery",
               "disable_path_mtu_discovery",
               '"disable_path_mtu_discovery": true'),
    enum("outbound/hysteria2-obfs-type-unknown", "Hysteria2 obfs type",
         "salamander or gecko",
         '"obfs": { "type": "salamander", "password": "long-random" }'),
    req("outbound/hysteria2-obfs-password-required", "Hysteria2 obfs",
        "Hysteria2 obfs", "obfs password", "obfs 密码",
        '"obfs": { "type": "salamander", "password": "long-random" }'),
    invalid("outbound/hysteria2-bandwidth-invalid", "up_mbps/down_mbps",
            "a positive number of Mbps (0/empty = BBR)",
            "正数的 Mbps（0 或不填 = 用 BBR）",
            '"up_mbps": 100, "down_mbps": 100'),
    note("outbound/hysteria2-bandwidth-one-sided",
         "Only one bandwidth direction is set", "带宽只写了一个方向",
         "Only one of up_mbps/down_mbps is set, so Brutal congestion "
         "control applies to one direction only.",
         "up_mbps 和 down_mbps 只写了一个，Brutal 拥塞控制只对一个方向生效。",
         "Set both directions to your real bandwidth, or neither (BBR).",
         "两个方向都按真实带宽填，或都不填（用 BBR）。",
         '"up_mbps": 100, "down_mbps": 100', severity="info"),
    invalid("outbound/server-ports-invalid", "server_ports",
            "port ranges like \"2080:3000\" (a single port is not "
            "accepted)",
            "像 \"2080:3000\" 这样的端口范围（不接受单个端口）",
            '"server_ports": ["2080:3000"]'),
    conflict("outbound/server-port-and-ports", "server_port", "server_ports",
             '"server_ports": ["2080:3000"], "hop_interval": "30s"'),
    invalid("outbound/hop-interval-invalid", "hop_interval",
            "a duration like \"30s\"", "像 \"30s\" 这样的时长",
            '"hop_interval": "30s"'),
    useless("outbound/hop-interval-without-ports", "hop_interval",
            "server_ports is not set, so there is no port hopping",
            "没写 server_ports，根本没有端口跳跃",
            '"server_ports": ["2080:3000"], "hop_interval": "30s"'),
    enum("outbound/tuic-congestion-unknown", "TUIC congestion_control",
         "cubic, new_reno or bbr", '"congestion_control": "bbr"'),
    # kernel-measured (1.14.10): bogus udp_relay_mode loads silently
    # (unlike congestion_control, which is rejected) -> warn.
    enum("outbound/tuic-udp-relay-mode-unknown", "TUIC udp_relay_mode",
         "native or quic", '"udp_relay_mode": "native"',
         severity="warn"),
    conflict("outbound/tuic-udp-over-stream-conflict", "udp_over_stream",
             "udp_relay_mode", '"udp_relay_mode": "quic"'),
    note("outbound/tuic-zero-rtt", "TUIC 0-RTT handshake is on",
         "TUIC 开了 0-RTT 握手",
         "zero_rtt_handshake lets early data be replayed by an attacker; "
         "the docs recommend disabling it.",
         "zero_rtt_handshake 会让早期数据能被攻击者重放；官方文档建议关掉。",
         "Set zero_rtt_handshake to false.",
         "把 zero_rtt_handshake 改成 false。",
         '"zero_rtt_handshake": false', severity="warn"),
    invalid("outbound/tuic-heartbeat-invalid", "TUIC heartbeat",
            "a duration like \"10s\"", "像 \"10s\" 这样的时长",
            '"heartbeat": "10s"'),
    enum("outbound/shadowtls-version-unknown", "ShadowTLS version", "1, 2 or 3",
         '"version": 3'),
    useless("outbound/shadowtls-v1-password", "ShadowTLS password",
            "password only exists in ShadowTLS v2/v3; v1 ignores it",
            "password 只在 ShadowTLS v2/v3 有用，v1 会忽略它",
            '"version": 3, "password": "long-random"'),
    note("outbound/ssh-host-key-missing", "SSH accepts any host key",
         "SSH 不验证服务器身份",
         "No host_key is set, so the SSH outbound accepts any server key; "
         "a man-in-the-middle can impersonate your server.",
         "没写 host_key，SSH 出站会接受任何服务器密钥；中间人可以冒充你的服务器。",
         "Pin the server host key in host_key.",
         "把服务器的 host key 填进 host_key 固定下来。",
         '"host_key": ["ssh-ed25519 AAAA..."]', severity="warn"),
    conflict("outbound/ssh-key-conflict", "private_key", "private_key_path",
             '"private_key_path": "$HOME/.ssh/id_ed25519"'),
    note("outbound/tor-data-directory-missing", "Tor has no data directory",
         "Tor 没设数据目录",
         "Without data_directory, Tor starts very slowly every time "
         "(it rebuilds its state).",
         "没设 data_directory，Tor 每次启动都很慢（要重建状态）。",
         "Set data_directory to a persistent folder.",
         "把 data_directory 设成一个持久保存的文件夹。",
         '"data_directory": "$HOME/.cache/tor"', severity="info"),
    invalid("outbound/direct-override-invalid", "direct override_address/port",
            "an IP address and a port 1-65535", "IP 地址和 1-65535 的端口",
            '"override_address": "1.1.1.1", "override_port": 53'),
    raw("outbound/wireguard-outbound-deprecated", "error",
        "WireGuard outbound was removed", "WireGuard 出站已被删除",
        "The WireGuard outbound was deprecated in sing-box 1.11.0 and "
        "removed in 1.13.0; current kernels reject this config at "
        "startup.",
        "WireGuard 出站在 sing-box 1.11.0 已过时、1.13.0 已删除；"
        "现在的内核会直接拒绝启动这份配置。",
        "Move it to a WireGuard endpoint under \"endpoints\".",
        "把它改成 endpoints 里的 WireGuard endpoint。",
        '"endpoints": [{ "type": "wireguard", "tag": "wg" }]'),
    deprecated("outbound/block-dns-outbound-deprecated", "block outbound",
               "a route rule action (reject)",
               "路由规则动作（reject）",
               '{ "action": "reject" }'),
    raw("outbound/dns-outbound-removed", "error",
        "dns outbound was removed", "dns 出站已被删除",
        "The dns outbound was deprecated in sing-box 1.11.0 and removed "
        "in 1.13.0; current kernels reject this config at startup. "
        "(The block outbound still loads; only dns was removed.)",
        "dns 出站在 sing-box 1.11.0 已过时、1.13.0 已删除；现在的"
        "内核会直接拒绝启动这份配置。（block 出站还能用，只有 dns "
        "被删。）",
        "Use a route rule action (hijack-dns) instead.",
        "改用路由规则动作 hijack-dns。",
        '{ "action": "hijack-dns" }'),
    note("inbound/beta-only-type", "Inbound type needs a beta core",
         "入站类型需要 beta 版内核",
         "Inbound type '{value}' exists only in the sing-box 1.15 beta "
         "line; the current stable kernel rejects it as an unknown "
         "type at startup.",
         "入站类型「{value}」只在 sing-box 1.15 beta 版里有；现在的"
         "稳定版内核会把它当未知类型，启动时直接报错。",
         "Run a 1.15 beta core for this config, or pick a stable type.",
         "这份配置要用 1.15 beta 内核跑，或换成稳定版有的类型。",
         '"type": "mixed"', severity="info"),
    note("outbound/beta-only-type", "Outbound type needs a beta core",
         "出站类型需要 beta 版内核",
         "Outbound type '{value}' exists only in the sing-box 1.15 beta "
         "line; the current stable kernel rejects it as an unknown "
         "type at startup.",
         "出站类型「{value}」只在 sing-box 1.15 beta 版里有；现在的"
         "稳定版内核会把它当未知类型，启动时直接报错。",
         "Run a 1.15 beta core for this config, or pick a stable type.",
         "这份配置要用 1.15 beta 内核跑，或换成稳定版有的类型。",
         '"type": "vless"', severity="info"),
    note("endpoint/beta-only-type", "Endpoint type needs a beta core",
         "endpoint 类型需要 beta 版内核",
         "Endpoint type '{value}' exists only in the sing-box 1.15 beta "
         "line; the current stable kernel rejects it as an unknown "
         "type at startup.",
         "endpoint 类型「{value}」只在 sing-box 1.15 beta 版里有；"
         "现在的稳定版内核会把它当未知类型，启动时直接报错。",
         "Run a 1.15 beta core for this config, or pick a stable type.",
         "这份配置要用 1.15 beta 内核跑，或换成稳定版有的类型。",
         '"type": "wireguard"', severity="info"),
    note("dns/beta-only-type", "DNS server type needs a beta core",
         "DNS 服务器类型需要 beta 版内核",
         "DNS server type '{value}' exists only in the sing-box 1.15 "
         "beta line; the current stable kernel rejects it as an "
         "unknown transport type at startup.",
         "DNS 服务器类型「{value}」只在 sing-box 1.15 beta 版里有；"
         "现在的稳定版内核会把它当未知传输类型，启动时直接报错。",
         "Run a 1.15 beta core for this config, or pick a stable type.",
         "这份配置要用 1.15 beta 内核跑，或换成稳定版有的类型。",
         '"type": "https"', severity="info"),
    enum("outbound/naive-quic-congestion-unknown",
         "Naive quic_congestion_control", "bbr, bbr2, cubic or reno",
         '"quic_congestion_control": "bbr"'),
    note("outbound/naive-insecure-concurrency", "Naive insecure_concurrency is on",
         "Naive 开了 insecure_concurrency",
         "Multiple concurrent tunnel connections make NaiveProxy traffic "
         "easier to detect, defeating its design goal.",
         "多条并发隧道连接会让 NaiveProxy 流量更容易被识别，违背它的设计目的。",
         "Leave insecure_concurrency at 0 unless you accept the risk.",
         "除非你接受这个风险，否则 insecure_concurrency 保持 0。",
         '"insecure_concurrency": 0', severity="warn"),
    invalid("outbound/urltest-url-invalid", "urltest url",
            "an http(s) URL", "http(s) 网址",
            '"url": "https://www.gstatic.com/generate_204"'),
    invalid("outbound/urltest-tolerance-invalid", "urltest tolerance",
            "a non-negative number of milliseconds", "非负的毫秒数",
            '"tolerance": 50'),
    invalid("outbound/urltest-interval-invalid", "urltest interval/idle_timeout",
            "a duration like \"3m\"", "像 \"3m\" 这样的时长",
            '"interval": "3m", "idle_timeout": "30m"'),
    note("outbound/group-single-member", "Group has only one member",
         "节点组只有一个成员",
         "A selector/urltest with a single member cannot switch or fail "
         "over; it is just that node.",
         "selector/urltest 只有一个成员，没法切换或故障转移，等于就是那个节点。",
         "Add more members, or reference the node directly.",
         "多加几个成员，或直接引用那个节点。",
         '"outbounds": ["proxy-a", "proxy-b"]', severity="info"),
    note("outbound/group-self-reference", "Group contains itself",
         "节点组包含自己",
         "This group lists its own tag as a member, which loops forever.",
         "这个组把自己的 tag 写进了成员列表，会无限循环。",
         "Remove the group's own tag from its outbounds list.",
         "把组自己的 tag 从 outbounds 列表里删掉。",
         '"outbounds": ["proxy-a", "proxy-b"]', severity="error"),
    note("outbound/group-cycle", "Groups reference each other in a loop",
         "节点组互相引用成环",
         "Selector/urltest groups form a cycle, so no real node is ever "
         "reached.",
         "selector/urltest 组互相引用成环，永远到不了真实节点。",
         "Break the cycle so every group ends at real nodes.",
         "打破循环，让每个组最后都落到真实节点。",
         '"outbounds": ["proxy-a", "proxy-b"]', severity="error"),
]

DEFS += [
    # ------------------------------------------------------------------ #
    # Inbound
    # ------------------------------------------------------------------ #
    invalid("inbound/listen-port-invalid", "listen_port",
            "an integer port between 1 and 65535", "1 到 65535 之间的整数端口",
            '"listen": "127.0.0.1", "listen_port": 2080'),
    note("inbound/listen-port-missing", "Inbound has no listen_port",
         "入站没写 listen_port",
         "This inbound type listens on a port, but listen_port is missing "
         "(0 = random port), so clients cannot find it.",
         "这种入站要监听端口，但没写 listen_port（0 = 随机端口），客户端找不到它。",
         "Set listen_port to the port clients should connect to.",
         "把 listen_port 设成客户端要连的端口。",
         '"listen": "0.0.0.0", "listen_port": 443', severity="warn"),
    invalid("inbound/listen-address-invalid", "listen",
            "an IP address like 127.0.0.1 or 0.0.0.0",
            "像 127.0.0.1 或 0.0.0.0 这样的 IP 地址",
            '"listen": "127.0.0.1"'),
    note("inbound/listen-port-conflict", "Two inbounds share a listen port",
         "两个入站用了同一个监听端口",
         "Two inbounds listen on the same address and port; the second "
         "will fail to start.",
         "两个入站监听同一个地址和端口；第二个会启动失败。",
         "Give each inbound its own listen_port (TCP and UDP may share).",
         "每个入站用不同的 listen_port（TCP 和 UDP 可以共用一个端口号）。",
         '"listen_port": 2081', severity="error"),
    note("inbound/users-empty", "Server inbound has no users",
         "服务端入站没有用户",
         "This {type} inbound defines no users, so nobody can log in.",
         "这个 {type} 入站没定义任何用户，谁都登录不了。",
         "Add at least one user with a strong password/uuid.",
         "至少加一个用户，配强密码/uuid。",
         '"users": [{ "name": "me", "password": "long-random" }]',
         severity="error"),
    note("inbound/user-credential-missing", "A user is missing its credential",
         "有用户缺了登录凭据",
         "A user entry is missing its password/uuid, so that user cannot "
         "log in.",
         "有用户条目缺了 password/uuid，这个用户登录不了。",
         "Give every user its password (and uuid where required).",
         "每个用户都补上 password（需要 uuid 的也要补）。",
         '"users": [{ "name": "me", "password": "long-random" }]',
         severity="error"),
    note("inbound/user-uuid-malformed", "A user UUID is malformed",
         "有用户的 UUID 格式不对",
         "A user uuid is not a valid UUID (canonical, bare 32 hex, "
         "braces or urn:uuid: forms parse; padding does not); TUIC "
         "parses it at load and refuses to start, other protocols "
         "reject that user.",
         "有用户的 uuid 不是合法 UUID（标准形、裸 32 位十六进制、花括号或 urn:uuid: 形都能解析，首尾空格不行）；TUIC 加载时解析、写错拒绝启动，其他协议会拒绝这个用户。",
         "Generate a UUID (sing-box generate uuid) and copy it exactly.",
         "生成一个 UUID（sing-box generate uuid）并原样复制。",
         '"uuid": "123e4567-e89b-12d3-a456-426614174000"', severity="error"),
    note("inbound/duplicate-username", "Two users share a name",
         "两个用户同名",
         "Username '{value}' appears twice; per-user rules and statistics "
         "become ambiguous.",
         "用户名「{value}」出现了两次；按用户的规则和统计会分不清。",
         "Give each user a unique name.",
         "每个用户起唯一的名字。",
         '"users": [{ "name": "alice" }, { "name": "bob" }]',
         severity="warn"),
    note("inbound/tls-required", "Server inbound requires TLS",
         "服务端入站必须开 TLS",
         "{type} server inbound needs TLS, but tls is missing/disabled; "
         "clients cannot connect (or connect in plaintext).",
         "{type} 服务端入站需要 TLS，但 tls 没写或没开启；客户端连不上（或变成明文）。",
         "Add tls with a certificate (or Reality) and enabled true.",
         "加上 tls，配证书（或 Reality）并设 enabled 为 true。",
         '"tls": { "enabled": true, "certificate_path": "cert.pem", '
         '"key_path": "key.pem" }', severity="error"),
    req("inbound/shadowsocks-method-required", "Shadowsocks inbound",
        "Shadowsocks 入站", "method", "method（加密方法）",
        '"method": "2022-blake3-aes-128-gcm"'),
    note("inbound/shadowsocks-no-password", "Shadowsocks inbound has no password",
         "Shadowsocks 入站没设密码",
         "No password and no users: anyone who finds this port can use "
         "your server as an open proxy.",
         "没设 password 也没 users：谁找到这个端口都能拿你的服务器当开放代理。",
         "Set a strong password, or define users.",
         "设一个强密码，或定义 users。",
         '"password": "long-random-password"', severity="error"),
    note("inbound/managed-method", "Managed Shadowsocks needs a 2022 method",
         "托管 Shadowsocks 需要 2022 方法",
         "managed (SSM API) Shadowsocks only supports "
         "2022-blake3-aes-128-gcm / aes-256-gcm methods.",
         "managed（SSM API）Shadowsocks 只支持 2022-blake3-aes-128-gcm / aes-256-gcm 方法。",
         "Change method to 2022-blake3-aes-128-gcm.",
         "把 method 改成 2022-blake3-aes-128-gcm。",
         '"method": "2022-blake3-aes-128-gcm", "managed": true',
         severity="warn"),
    invalid("inbound/direct-override-invalid", "direct inbound override",
            "an IP address and a port 1-65535", "IP 地址和 1-65535 的端口",
            '"override_address": "1.1.1.1", "override_port": 53'),
    note("inbound/network-unknown", "Unknown inbound network value",
         "入站 network 的值不认识",
         "network is '{value}'. Only tcp/udp are accepted (empty = both).",
         "network 写的是「{value}」。只能填 tcp/udp（不填 = 两个都开）。",
         "Set network to tcp or udp, or delete the line.",
         "把 network 改成 tcp 或 udp，或删掉这一行。",
         '"network": "tcp"', severity="error"),
    # kernel-measured (1.14.10): any stack value passes `check`
    # (not validated there), so warn rather than claim rejection.
    enum("inbound/tun-stack-unknown", "TUN stack", "system, gvisor or mixed",
         '"stack": "mixed"', severity="warn"),
    invalid("inbound/tun-address-invalid", "TUN address",
            "IP prefixes like \"172.19.0.1/30\"",
            "像 \"172.19.0.1/30\" 这样的 IP 前缀",
            '"address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"]'),
    invalid("inbound/tun-route-address-invalid", "TUN route_address",
            "CIDR ranges like \"0.0.0.0/0\"", "像 \"0.0.0.0/0\" 这样的 CIDR 网段",
            '"route_address": ["0.0.0.0/0", "::/0"]'),
    invalid("inbound/tun-route-exclude-invalid",
            "TUN route_exclude_address",
            "CIDR ranges like \"192.168.0.0/16\"",
            "像 \"192.168.0.0/16\" 这样的 CIDR 网段",
            '"route_exclude_address": ["192.168.0.0/16"]'),
    invalid("inbound/tun-loopback-invalid", "TUN loopback_address",
            "IP addresses", "IP 地址", '"loopback_address": ["10.7.0.1"]'),
    useless("inbound/tun-strict-without-auto-route", "strict_route",
            "strict_route only takes effect with auto_route enabled",
            "strict_route 只有在 auto_route 开启时才生效",
            '"auto_route": true, "strict_route": true'),
    useless("inbound/tun-route-address-without-auto-route", "route_address",
            "route_address only takes effect with auto_route enabled",
            "route_address 只有在 auto_route 开启时才生效",
            '"auto_route": true, "route_address": ["0.0.0.0/0"]'),
    deprecated("inbound/tun-inet-address-deprecated",
               "inet4_address / inet6_address (and route variants)",
               "address / route_address / route_exclude_address",
               "address / route_address / route_exclude_address",
               '"address": ["172.19.0.1/30"]'),
    note("inbound/shadowtls-handshake-missing",
         "ShadowTLS has no handshake server", "ShadowTLS 没写握手服务器",
         "ShadowTLS needs a handshake server (a real TLS site) to borrow "
         "its handshake; without it probing reveals the server.",
         "ShadowTLS 需要一个握手服务器（真实 TLS 网站）来借握手；没有它，主动探测就能识破。",
         "Set handshake.server to a real TLS site and handshake.server_port 443.",
         "把 handshake.server 设成真实 TLS 网站，handshake.server_port 设 443。",
         '"handshake": { "server": "www.example.com", "server_port": 443 }',
         severity="error"),
    note("inbound/shadowtls-detour-missing", "ShadowTLS has no detour inbound",
         "ShadowTLS 没写 detour 入站",
         "ShadowTLS only wraps another inbound; without detour, decrypted "
         "traffic has nowhere to go.",
         "ShadowTLS 只是套在另一个入站外面；没写 detour，解密后的流量无处可去。",
         "Set detour to the tag of the inner inbound (e.g. Shadowsocks).",
         "把 detour 设成内层入站的 tag（比如 Shadowsocks 入站）。",
         '"detour": "ss-in"', severity="warn"),
    enum("inbound/hysteria2-obfs-type-unknown", "Hysteria2 inbound obfs type",
         "salamander or gecko",
         '"obfs": { "type": "salamander", "password": "long-random" }'),
    req("inbound/hysteria-bandwidth-required", "Hysteria inbound",
        "Hysteria 入站", "up/down bandwidth", "up/down 带宽",
        '"up_mbps": 100, "down_mbps": 100'),
    invalid("inbound/hysteria-bandwidth-invalid", "Hysteria bandwidth",
            "like '100 Mbps' or a positive up_mbps/down_mbps number",
            "像「100 Mbps」这样，或正数的 up_mbps/down_mbps",
            '"up_mbps": 100, "down_mbps": 100'),
    invalid("inbound/hysteria2-bandwidth-invalid", "up_mbps/down_mbps",
            "a positive number of Mbps (0/empty = BBR)",
            "正数的 Mbps（0 或不填 = 用 BBR）",
            '"up_mbps": 100, "down_mbps": 100'),
    invalid("inbound/hysteria2-masquerade-invalid", "Hysteria2 masquerade",
            "an http(s) URL", "http(s) 网址",
            '"masquerade": "https://example.com"'),
    invalid("inbound/anytls-padding-scheme-invalid", "AnyTLS padding_scheme",
            "lines like \"0=30-30\" and \"stop=8\"",
            "像 \"0=30-30\"、\"stop=8\" 这样的行",
            '"padding_scheme": ["stop=8", "0=30-30", "1=100-400"]'),
    enum("inbound/tuic-congestion-unknown", "TUIC inbound congestion_control",
         "cubic, new_reno or bbr", '"congestion_control": "bbr"'),
    note("inbound/tuic-zero-rtt", "TUIC server allows 0-RTT",
         "TUIC 服务端允许 0-RTT",
         "zero_rtt_handshake on the server accepts replayable early data.",
         "服务端开 zero_rtt_handshake 会接受可重放的早期数据。",
         "Set zero_rtt_handshake to false.",
         "把 zero_rtt_handshake 改成 false。",
         '"zero_rtt_handshake": false', severity="warn"),
    invalid("inbound/auth-timeout-invalid", "auth_timeout",
            "a duration like \"3s\"", "像 \"3s\" 这样的时长",
            '"auth_timeout": "3s"'),
    enum("inbound/naive-quic-congestion-unknown",
         "Naive inbound quic_congestion_control", "bbr, bbr2, cubic or reno",
         '"quic_congestion_control": "bbr"'),
    deprecated("inbound/legacy-sniff-fields",
               "sniff / sniff_override_destination / sniff_timeout / "
               "domain_strategy / udp_disable_domain_unmapping",
               "route rule actions (sniff / resolve / route-options)",
               "路由规则动作（sniff / resolve / route-options）",
               '{ "action": "sniff" }', severity="error"),
    note("inbound/detour-undefined", "Inbound detour points nowhere",
         "入站 detour 指向不存在的入站",
         "detour '{value}' is not a defined inbound tag; forwarded "
         "connections will fail.",
         "detour「{value}」不是已定义的入站 tag；转发的连接会失败。",
         "Point detour at an existing inbound tag.",
         "把 detour 改成已存在的入站 tag。",
         '"detour": "ss-in"', severity="error"),
    invalid("inbound/udp-timeout-invalid", "udp_timeout",
            "a duration like \"5m\"", "像 \"5m\" 这样的时长",
            '"udp_timeout": "5m"'),
    conflict("inbound/tcp-keep-alive-conflict", "disable_tcp_keep_alive",
             "tcp_keep_alive / tcp_keep_alive_interval",
             '"tcp_keep_alive": "5m"'),
    invalid("inbound/tcp-keep-alive-invalid", "tcp_keep_alive",
            "a duration like \"5m\"", "像 \"5m\" 这样的时长",
            '"tcp_keep_alive": "5m", "tcp_keep_alive_interval": "75s"'),
    note("inbound/set-system-proxy", "Inbound sets the system proxy",
         "入站会改系统代理",
         "set_system_proxy changes the OS proxy settings while sing-box "
         "runs; other apps will silently go through this inbound.",
         "set_system_proxy 会在 sing-box 运行时改系统代理设置；其他应用会悄悄走这个入站。",
         "Keep it only if that is intended; it is restored on exit.",
         "确认这是你想要的再保留；退出时会恢复。",
         '"set_system_proxy": false', severity="info"),

    # ------------------------------------------------------------------ #
    # TLS (shared)
    # ------------------------------------------------------------------ #
    enum("tls/min-version-unknown", "tls.min_version", "1.0, 1.1, 1.2 or 1.3",
         '"min_version": "1.2"'),
    enum("tls/max-version-unknown", "tls.max_version", "1.0, 1.1, 1.2 or 1.3",
         '"max_version": "1.3"'),
    note("tls/version-range-inverted", "TLS min_version is above max_version",
         "TLS 最低版本比最高版本还高",
         "min_version is higher than max_version, so no TLS version can "
         "ever negotiate.",
         "min_version 比 max_version 还高，没有任何 TLS 版本能协商成功。",
         "Set min_version <= max_version (e.g. 1.2 and 1.3).",
         "让 min_version 不大于 max_version（比如 1.2 和 1.3）。",
         '"min_version": "1.2", "max_version": "1.3"', severity="error"),
    note("tls/old-version", "Old TLS version is allowed",
         "允许了旧版 TLS",
         "TLS {value} is obsolete and weak; modern servers use 1.2+.",
         "TLS {value} 已经过时且不安全；现代服务器都用 1.2 以上。",
         "Raise min_version to 1.2.",
         "把 min_version 提高到 1.2。",
         '"min_version": "1.2"', severity="warn"),
    enum("tls/cipher-suite-unknown", "tls.cipher_suites",
         "standard TLS cipher suite names",
         '"cipher_suites": ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"]',
         severity="warn"),
    enum("tls/curve-preference-unknown", "tls.curve_preferences",
         "P256, P384, P521 or X25519", '"curve_preferences": ["X25519"]',
         severity="warn"),
    note("tls/alpn-duplicate", "Duplicate ALPN value", "ALPN 有重复值",
         "ALPN value '{value}' appears twice; harmless but usually a "
         "copy-paste mistake.",
         "ALPN 值「{value}」出现了两次；没大碍，但多半是复制粘贴写错了。",
         "Remove the duplicate ALPN entry.",
         "删掉重复的 ALPN 条目。",
         '"alpn": ["h2", "http/1.1"]', severity="info"),
    note("tls/alpn-empty", "Empty ALPN entry", "ALPN 有空值",
         "An ALPN entry is empty, which can break negotiation.",
         "ALPN 里有空字符串，可能让协商失败。",
         "Remove empty ALPN entries.",
         "删掉空的 ALPN 条目。",
         '"alpn": ["h2"]', severity="warn"),
    conflict("tls/disable-sni-with-server-name", "disable_sni", "server_name",
             '"server_name": "example.com"'),
    note("tls/server-name-is-ip", "TLS server_name is an IP address",
         "TLS server_name 写的是 IP",
         "server_name '{value}' is an IP; certificates are issued for "
         "domain names, so verification usually fails.",
         "server_name「{value}」是 IP；证书是发给域名的，验证通常会失败。",
         "Set server_name to the domain on the certificate.",
         "把 server_name 改成证书上的域名。",
         '"server_name": "example.com"', severity="warn"),
    note("tls/server-name-not-hostname",
         "TLS server_name is not a hostname",
         "TLS server_name 不是主机名",
         "server_name '{value}' is not a hostname. sing-box loads "
         "it and sends it verbatim as the SNI, so a pasted URL, "
         "host:port, path, wildcard or whitespace can never match "
         "the server certificate or vhost.",
         "server_name「{value}」不是主机名。sing-box 会照样加载，"
         "并把它原样当 SNI 发出去；粘贴进来的网址、主机:端口、"
         "路径、通配符或空格永远对不上服务器证书或虚拟主机。",
         "Set server_name to the plain hostname on the certificate, "
         "with no scheme, port or path.",
         "把 server_name 改成证书上的普通主机名，不要带协议、"
         "端口或路径。",
         '"server_name": "example.com"', severity="warn"),
    conflict("tls/certificate-conflict", "certificate", "certificate_path",
             '"certificate_path": "cert.pem"'),
    conflict("tls/key-conflict", "key", "key_path", '"key_path": "key.pem"'),
    note("tls/cert-without-key", "Certificate without a key",
         "有证书没私钥",
         "A server certificate is set but no key; the server cannot prove "
         "it owns the certificate.",
         "写了服务器证书但没写私钥；服务器没法证明证书是它的。",
         "Add key or key_path matching the certificate.",
         "补上和证书配对的 key 或 key_path。",
         '"certificate_path": "cert.pem", "key_path": "key.pem"',
         severity="error"),
    note("tls/key-without-cert", "Key without a certificate",
         "有私钥没证书",
         "A key is set but no certificate; there is nothing to present "
         "to clients.",
         "写了私钥但没写证书；没有东西可以出示给客户端。",
         "Add certificate or certificate_path, or use ACME/Reality.",
         "补上 certificate 或 certificate_path，或改用 ACME/Reality。",
         '"certificate_path": "cert.pem", "key_path": "key.pem"',
         severity="error"),
    conflict("tls/client-cert-conflict", "client_certificate",
             "client_certificate_path",
             '"client_certificate_path": "client-cert.pem"'),
    note("tls/client-cert-without-key", "Client certificate without a key",
         "客户端证书没配私钥",
         "client_certificate is set without client_key; mutual TLS will fail.",
         "写了 client_certificate 但没写 client_key；双向 TLS 会失败。",
         "Add client_key or client_key_path.",
         "补上 client_key 或 client_key_path。",
         '"client_certificate_path": "c.pem", "client_key_path": "c-key.pem"',
         severity="error"),
    enum("tls/utls-fingerprint-unknown", "utls fingerprint",
         "chrome, chrome_pq, chrome_pq_psk, chrome_psk, "
         "chrome_psk_shuffle, chrome_padding_psk_shuffle, firefox, "
         "safari, ios, android, edge, 360, qq, random, "
         "randomized (exact lowercase names; versioned names such "
         "as chrome_120 are rejected by current kernels)",
         '"utls": { "enabled": true, "fingerprint": "chrome" }'),
    useless("tls/utls-fingerprint-without-enabled", "utls fingerprint",
            "utls.enabled is not true, so the fingerprint is never used",
            "utls.enabled 没开，这个指纹永远用不上",
            '"utls": { "enabled": true, "fingerprint": "chrome" }'),
    note("tls/ech-no-config", "ECH is on but has no config (DNS query mode)",
         "ECH 开了但没配 config（走 DNS 查询）",
         "ECH is enabled with no config/config_path, so sing-box "
         "queries DNS for the ECHConfig of query_server_name (or "
         "the server name). That only works if the name publishes "
         "an HTTPS record with ech= and the query itself goes "
         "through a resolver you trust; otherwise ECH silently "
         "does not happen.",
         "ECH 开启了但没写 config/config_path，sing-box 会去 DNS 查询 "
         "query_server_name（或服务器名）的 ECHConfig。只有该域名发布了带 "
         "ech= 的 HTTPS 记录、且查询走的是可信解析器时才有效；否则 ECH 会"
         "悄悄不生效。",
         "Pin the ECH config (config/config_path) if you have it, "
         "or keep query mode deliberately.",
         "有 ECH config 就写死 config/config_path；没有就确认自己是有意用查询模式。",
         '"ech": { "enabled": true, "config_path": "ech.pem" }',
         severity="warn"),
    note("tls/ech-config-not-pem", "ech.config is not an ECH CONFIGS PEM block",
         "ech.config 不是 ECH CONFIGS 的 PEM 块",
         "sing-box expects ech.config as one PEM block of type "
         "ECH CONFIGS. A bare base64 ECHConfigList (the form "
         "mihomo/Xray use), the URL alphabet, extra padding, a "
         "wrong PEM type or trailing junk refuses the start "
         "('invalid ECH configs pem').",
         "sing-box 要求 ech.config 是一个类型为 ECH CONFIGS 的 PEM 块。"
         "裸 base64 的 ECHConfigList（mihomo/Xray 用的形式）、URL 字母表、"
         "多余的 padding、PEM 类型写错或块后有多余内容，都会拒绝启动"
         "（invalid ECH configs pem）。",
         "Wrap the base64 in -----BEGIN ECH CONFIGS----- / "
         "-----END ECH CONFIGS----- lines, or use config_path.",
         "把 base64 包进 -----BEGIN ECH CONFIGS----- / "
         "-----END ECH CONFIGS----- 两行之间，或改用 config_path。",
         '"ech": { "enabled": true, "config": '
         '"-----BEGIN ECH CONFIGS-----\\n<base64>\\n'
         '-----END ECH CONFIGS-----" }',
         severity="error"),
    note("tls/ech-key-not-pem", "ech.key is not an ECH KEYS PEM block",
         "ech.key 不是 ECH KEYS 的 PEM 块",
         "sing-box expects the server ech.key as one PEM block "
         "of type ECH KEYS. Bare base64, garbage and an empty "
         "string refuse the start ('invalid ECH keys pem').",
         "sing-box 要求服务端 ech.key 是一个类型为 ECH KEYS 的 PEM 块。"
         "裸 base64、乱码和空字符串都会拒绝启动（invalid ECH keys pem）。",
         "Paste the whole ECH KEYS PEM block, or use key_path.",
         "把完整的 ECH KEYS PEM 块粘贴进来，或改用 key_path。",
         '"ech": { "enabled": true, "key_path": "ech-key.pem" }',
         severity="error"),
    note("tls/ech-key-required", "Server ECH is on but has no key",
         "服务端 ECH 开了但没配 key",
         "Server-side ECH is enabled with neither key nor "
         "key_path; sing-box refuses the start ('missing ECH "
         "keys'). Unlike the client there is no query fallback.",
         "服务端 ECH 开启了，但 key 和 key_path 都没写；sing-box 会拒绝"
         "启动（missing ECH keys）。服务端没有客户端那种 DNS 查询兜底。",
         "Add key or key_path, or disable ECH.",
         "补上 key 或 key_path，或关掉 ECH。",
         '"ech": { "enabled": true, "key_path": "ech-key.pem" }',
         severity="error"),
    note("tls/ech-field-wrong-side", "ECH field on the wrong side",
         "ECH 字段写错了边",
         "ech.{field} does not exist on this side: clients take "
         "config/config_path/query_server_name, servers take "
         "key/key_path. sing-box strict decoding refuses the "
         "start on the unknown field, even when ECH is disabled.",
         "这一边没有 ech.{field} 这个字段：客户端用 "
         "config/config_path/query_server_name，服务端用 key/key_path。"
         "sing-box 严格解码会因未知字段拒绝启动，哪怕 ECH 没开启。",
         "Remove ech.{field} here; put it on the side it belongs to.",
         "删掉这里的 ech.{field}；把它放到它所属的那一边。",
         '"ech": { "enabled": true, "config_path": "ech.pem" }',
         severity="error"),
    conflict("tls/ech-config-conflict", "ech.config", "ech.config_path",
             '"ech": { "enabled": true, "config_path": "ech.pem" }'),
    conflict("tls/ech-key-conflict", "ech.key", "ech.key_path",
             '"ech": { "enabled": true, "key_path": "ech-key.pem" }'),
    note("tls/certificate-not-pem",
         "TLS certificate is not a usable CERTIFICATE PEM block",
         "TLS 证书不是可用的 CERTIFICATE PEM 块",
         "sing-box parses the inline certificate eagerly: a "
         "value with no usable CERTIFICATE PEM block (bare "
         "base64, a file path pasted as the value, the private "
         "key pasted here, a truncated body, an empty string "
         "on a server) refuses the start ('failed to find any "
         "PEM data in certificate input' / 'malformed "
         "certificate'). A chain of CERTIFICATE blocks loads.",
         "sing-box 会急切解析内联证书：没有可用 CERTIFICATE PEM 块"
         "的值（裸 base64、把文件路径当值粘贴、把私钥粘到这里、"
         "截断的正文、服务端写空字符串）都会拒绝启动"
         "（failed to find any PEM data in certificate input / "
         "malformed certificate）。多个 CERTIFICATE 块组成的链"
         "可以加载。",
         "Paste the whole -----BEGIN CERTIFICATE----- PEM "
         "block (chain included), or use certificate_path.",
         "粘贴完整的 -----BEGIN CERTIFICATE----- PEM 块"
         "（含证书链），或改用 certificate_path。",
         '"certificate_path": "cert.pem"', severity="error"),
    note("tls/key-not-pem",
         "TLS key is not a usable private-key PEM block",
         "TLS 私钥不是可用的私钥 PEM 块",
         "sing-box parses the inline key eagerly: a value "
         "with no usable PRIVATE KEY / RSA PRIVATE KEY / EC "
         "PRIVATE KEY block (bare base64, a file path pasted "
         "as the value, the certificate pasted here, an "
         "ENCRYPTED PRIVATE KEY block) refuses the start "
         "('failed to find any PEM data in key input' / "
         "'failed to parse private key').",
         "sing-box 会急切解析内联私钥：没有可用 PRIVATE KEY / "
         "RSA PRIVATE KEY / EC PRIVATE KEY 块的值（裸 base64、"
         "把文件路径当值粘贴、把证书粘到这里、ENCRYPTED "
         "PRIVATE KEY 块）都会拒绝启动（failed to find any PEM "
         "data in key input / failed to parse private key）。",
         "Paste the whole unencrypted private-key PEM block, "
         "or use key_path / client_key_path.",
         "粘贴完整的未加密私钥 PEM 块，或改用 key_path / "
         "client_key_path。",
         '"key_path": "key.pem"', severity="error"),
    note("tls/cert-key-type-mismatch",
         "Certificate and key types cannot match",
         "证书和私钥类型不可能配对",
         "The certificate public key and the private key are "
         "different algorithm families (for example an RSA "
         "certificate with an EC key); sing-box refuses the "
         "start ('private key type does not match public key "
         "type'). The pair was probably copied from two "
         "different key generations.",
         "证书公钥和私钥是不同的算法族（例如 RSA 证书配 EC "
         "私钥）；sing-box 会拒绝启动（private key type does "
         "not match public key type）。这对材料多半是从两次"
         "不同的密钥生成里抄来的。",
         "Use the key generated together with this "
         "certificate, or reissue the certificate for this key.",
         "用和这张证书一起生成的私钥，或为这把私钥重新签发证书。",
         '"certificate_path": "cert.pem", "key_path": "key.pem"',
         severity="error"),
    note("tls/key-field-wrong-side", "Key field on the wrong side",
         "私钥字段写错了边",
         "tls.{field} does not exist on this side: clients "
         "take client_key/client_key_path, servers take "
         "key/key_path. sing-box strict decoding refuses the "
         "start on the unknown field, even when TLS is "
         "disabled.",
         "这一边没有 tls.{field} 这个字段：客户端用 "
         "client_key/client_key_path，服务端用 key/key_path。"
         "sing-box 严格解码会因未知字段拒绝启动，哪怕 TLS "
         "没开启。",
         "Remove tls.{field} here; put it on the side it "
         "belongs to.",
         "删掉这里的 tls.{field}；把它放到它所属的那一边。",
         '"client_key_path": "client-key.pem"', severity="error"),
    note("tls/field-wrong-side", "TLS field on the wrong side",
         "TLS 字段写错了边",
         "tls.{field} does not exist on this side. Client-only: "
         "disable_sni, certificate_public_key_sha256, "
         "certificate_sha256, utls, fragment, record_fragment, "
         "engine. Server-only: "
         "client_certificate_public_key_sha256, "
         "client_certificate_sha256, client_authentication, "
         "certificate_provider, acme, certificate_authority. "
         "sing-box strict decoding refuses the start on the "
         "unknown field, even when TLS is disabled (an empty "
         "list/object value is elided and loads).",
         "这一边没有 tls.{field} 这个字段。仅客户端：disable_sni、"
         "certificate_public_key_sha256、certificate_sha256、utls、"
         "fragment、record_fragment、engine。仅服务端："
         "client_certificate_public_key_sha256、"
         "client_certificate_sha256、client_authentication、"
         "certificate_provider、acme、certificate_authority。"
         "sing-box 严格解码会因未知字段拒绝启动，哪怕 TLS 没开启"
         "（空列表/空对象会被解码器省略，可以加载）。",
         "Remove tls.{field} here; put it on the side it "
         "belongs to.",
         "删掉这里的 tls.{field}；把它放到它所属的那一边。",
         '"tls": { "enabled": true, "server_name": "example.com" }',
         severity="error"),
    note("tls/reality-field-wrong-side",
         "Reality field on the wrong side",
         "Reality 字段写错了边",
         "reality.{field} does not exist on this side: clients "
         "take public_key, servers take private_key, handshake "
         "and max_time_difference (short_id exists on both). "
         "sing-box strict decoding refuses the start on the "
         "unknown field, even when Reality is disabled.",
         "这一边没有 reality.{field} 这个字段：客户端用 public_key，"
         "服务端用 private_key、handshake、max_time_difference"
         "（short_id 两边都有）。sing-box 严格解码会因未知字段拒绝"
         "启动，哪怕 Reality 没开启。",
         "Remove reality.{field} here; put it on the side it "
         "belongs to.",
         "删掉这里的 reality.{field}；把它放到它所属的那一边。",
         '"reality": { "enabled": true, "public_key": "...", '
         '"short_id": "0123" }', severity="error"),
    note("inbound/field-wrong-side",
         "Outbound field on an inbound",
         "出站字段写到了入站上",
         "An inbound has no {field} field: server/server_port, "
         "the dial fields (connect_timeout, network_strategy, "
         "inet4/inet6_bind_address, ...) and the outbound "
         "credential fields (uuid, username, flow, "
         "packet_encoding, plugin, ...) belong on the outbound "
         "side; inbound credentials live in users[]. sing-box "
         "strict decoding refuses the start on the unknown "
         "field (an empty list/object value is elided and "
         "loads). Measured exceptions stay silent: "
         "domain_resolver on socks/http/mixed inbounds, a "
         "top-level password on shadowsocks/shadowtls, "
         "up/down_mbps and obfs on hysteria/hysteria2, "
         "congestion_control/zero_rtt_handshake/heartbeat on "
         "tuic, padding_scheme on anytls.",
         "入站没有 {field} 这个字段：server/server_port、拨号字段"
         "（connect_timeout、network_strategy、"
         "inet4/inet6_bind_address 等）和出站凭据字段（uuid、"
         "username、flow、packet_encoding、plugin 等）属于出站"
         "一侧；入站凭据写在 users[] 里。sing-box 严格解码会因"
         "未知字段拒绝启动（空列表/空对象会被解码器省略，可以"
         "加载）。实测例外不报：socks/http/mixed 入站的 "
         "domain_resolver、shadowsocks/shadowtls 的顶层 "
         "password、hysteria/hysteria2 的 up/down_mbps 与 obfs、"
         "tuic 的 congestion_control/zero_rtt_handshake/"
         "heartbeat、anytls 的 padding_scheme。",
         "Remove {field} here; put it on the outbound, or move "
         "the credential into users[].",
         "删掉这里的 {field}；把它放到出站上，或把凭据移进 "
         "users[]。",
         '"users": [{ "uuid": "..." }]', severity="error"),
    note("outbound/field-wrong-side",
         "Inbound field on an outbound",
         "入站字段写到了出站上",
         "An outbound has no {field} field: listen/listen_port, "
         "udp_timeout, users, handshake, fallback, masquerade "
         "and the other server-side fields belong on the "
         "inbound side. sing-box strict decoding refuses the "
         "start on the unknown field (an empty list/object "
         "value is elided and loads). brutal_debug and "
         "bbr_profile exist on hysteria2 outbounds too and "
         "stay silent there.",
         "出站没有 {field} 这个字段：listen/listen_port、"
         "udp_timeout、users、handshake、fallback、masquerade "
         "等服务端字段属于入站一侧。sing-box 严格解码会因未知"
         "字段拒绝启动（空列表/空对象会被解码器省略，可以"
         "加载）。brutal_debug 与 bbr_profile 在 hysteria2 "
         "出站上也有，那里不报。",
         "Remove {field} here; put it on the inbound it "
         "belongs to.",
         "删掉这里的 {field}；把它放到它所属的入站上。",
         '"server": "example.com", "server_port": 443',
         severity="error"),
    req("tls/reality-public-key-required", "Reality client", "Reality 客户端",
        "reality.public_key", "reality.public_key（公钥）",
        '"reality": { "enabled": true, "public_key": "..." }'),
    invalid("tls/reality-public-key-malformed", "reality.public_key",
            "a 43-character base64url X25519 key (32 bytes)",
            "43 字符的 base64url X25519 公钥（32 字节）",
            '"public_key": "copy-from-reality-keypair-output"'),
    invalid("tls/reality-short-id-malformed", "reality.short_id",
            "hex, at most 16 characters", "十六进制，最多 16 个字符",
            '"short_id": "0123456789abcdef"'),
    note("tls/reality-handshake-missing", "Reality server has no handshake site",
         "Reality 服务端没写回落站",
         "Reality server needs handshake.server (a real TLS site) to "
         "borrow its handshake.",
         "Reality 服务端需要 handshake.server（真实 TLS 网站）来借握手。",
         "Set handshake.server to a real site and server_port 443.",
         "把 handshake.server 设成真实网站，server_port 设 443。",
         '"handshake": { "server": "www.example.com", "server_port": 443 }',
         severity="error"),
    invalid("tls/reality-handshake-port-invalid", "reality handshake port",
            "a port between 1 and 65535", "1 到 65535 之间的端口",
            '"handshake": { "server": "www.example.com", "server_port": 443 }'),
    req("tls/reality-private-key-required", "Reality server", "Reality 服务端",
        "reality.private_key", "reality.private_key（私钥）",
        '"reality": { "enabled": true, "private_key": "..." }'),
    note("tls/reality-no-short-id", "Reality server has no short_id",
         "Reality 服务端没设 short_id",
         "Without short_id, anyone who knows the public key can connect; "
         "short_id is an extra gate.",
         "没设 short_id，知道公钥的人都能连进来；short_id 是多一层门禁。",
         "Generate a random short_id and share it only with your clients.",
         "生成一个随机 short_id，只发给自己的客户端。",
         '"short_id": ["0123456789abcdef"]', severity="warn"),
    invalid("tls/reality-max-time-difference-invalid",
            "reality.max_time_difference", "a duration like \"1m\"",
            "像 \"1m\" 这样的时长", '"max_time_difference": "1m"'),
    deprecated("tls/acme-inline-deprecated", "inline tls.acme",
               "a certificate_providers entry referenced by "
               "tls.certificate_provider",
               "certificate_providers 里定义、再用 tls.certificate_provider 引用",
               '"certificate_provider": "my-acme"'),
    note("tls/certificate-provider-undefined",
         "certificate_provider does not exist", "certificate_provider 不存在",
         "tls.certificate_provider '{value}' is not defined in "
         "certificate_providers.",
         "tls.certificate_provider「{value}」没有在 certificate_providers 里定义。",
         "Define it under certificate_providers or fix the tag.",
         "在 certificate_providers 里定义它，或把 tag 改对。",
         '"certificate_provider": "my-acme"', severity="error"),
    enum("tls/engine-unknown", "tls.engine", "go, apple or windows",
         '"engine": "go"', severity="warn"),
    conflict("tls/fragment-conflict", "fragment", "record_fragment",
             '"record_fragment": true'),
    invalid("tls/handshake-timeout-invalid", "tls.handshake_timeout",
            "a duration like \"5s\"", "像 \"5s\" 这样的时长",
            '"handshake_timeout": "5s"'),
    useless("tls/disabled-with-fields", "tls fields",
            "tls.enabled is false, so the other tls fields are ignored",
            "tls.enabled 是 false，其他 tls 字段都会被忽略",
            '"tls": { "enabled": true, "server_name": "example.com" }'),
    invalid("tls/certificate-pin-malformed", "certificate pin (sha256)",
            "padded base64 (44 characters ending in = for a "
            "SHA-256 hash); the unpadded 43-character form is "
            "refused at load",
            "带填充的 base64（SHA-256 哈希是 44 字符、以 = 结尾）；"
            "43 字符的无填充写法会在加载时被拒绝",
            '"certificate_public_key_sha256": ["base64-hash-here="]'),
    note("tls/certificate-pin-length",
         "Certificate pin is not 32 bytes",
         "证书 pin 不是 32 字节",
         "This pin loads but does not decode to 32 bytes, so it "
         "can never match a certificate public key hash; the "
         "connection will fail verification.",
         "这个 pin 能加载，但解码后不是 32 字节，永远匹配不上证书"
         "公钥哈希，连接会验证失败。",
         "Replace it with the base64 SHA-256 pin (44 characters "
         "ending in =) from the server.",
         "换成服务端给的 base64 SHA-256 pin（44 字符、以 = 结尾）。",
         '"certificate_public_key_sha256": ["base64-hash-here="]',
         severity="warn"),
]

DEFS += [
    # ------------------------------------------------------------------ #
    # Transport / multiplex / QUIC
    # ------------------------------------------------------------------ #
    enum("transport/type-unknown", "transport type",
         "http, ws, quic, grpc or httpupgrade",
         '"transport": { "type": "ws", "path": "/" }'),
    invalid("transport/path-invalid", "transport path",
            "a path starting with /", "以 / 开头的路径",
            '"transport": { "type": "ws", "path": "/ws" }'),
    invalid("transport/path-escape-invalid", "transport path",
            "a path whose % escapes are two hex digits each "
            "(like %20); sing-box refuses to load an invalid "
            "URL escape",
            "路径里的 % 转义必须是两个十六进制数字（如 %20）；"
            "无效 URL 转义会让 sing-box 拒绝加载",
            '"transport": { "type": "ws", "path": "/ws" }'),
    invalid("transport/ws-early-data-invalid", "ws max_early_data",
            "a non-negative byte count", "非负的字节数",
            '"max_early_data": 2048'),
    useless("transport/ws-early-data-header-without-data",
            "early_data_header_name",
            "max_early_data is not set, so early data is off",
            "没写 max_early_data，early data 是关的",
            '"max_early_data": 2048, '
            '"early_data_header_name": "Sec-WebSocket-Protocol"'),
    invalid("transport/timeout-invalid", "transport idle/ping timeout",
            "a duration like \"15s\"", "像 \"15s\" 这样的时长",
            '"idle_timeout": "15s", "ping_timeout": "15s"'),
    note("transport/quic-without-tls", "QUIC transport without TLS",
         "QUIC 传输没配 TLS",
         "QUIC transport runs over TLS/QUIC; without tls enabled it "
         "cannot connect.",
         "QUIC 传输跑在 TLS/QUIC 上；不开 tls 连不上。",
         "Enable tls (ALPN h3) for QUIC transport.",
         "为 QUIC 传输打开 tls（ALPN h3）。",
         '"tls": { "enabled": true, "alpn": ["h3"] }', severity="error"),
    note("transport/plaintext", "Transport without TLS is plaintext",
         "传输层没配 TLS，是明文",
         "ws/http/httpupgrade transport without TLS sends traffic in "
         "plaintext HTTP that anyone can read.",
         "ws/http/httpupgrade 传输没配 TLS，流量是明文 HTTP，谁都能看。",
         "Enable tls, or only use plaintext transport to localhost.",
         "打开 tls，或只对 localhost 用明文传输。",
         '"tls": { "enabled": true, "server_name": "example.com" }',
         severity="warn"),
    note("transport/incompatible-outbound",
         "Transport on a protocol that does not support it",
         "给不支持传输层的协议配了 transport",
         "{type} outbounds do not take a V2Ray transport; the transport "
         "block will be ignored or rejected.",
         "{type} 出站不支持 V2Ray transport；这个 transport 块会被忽略或报错。",
         "Remove transport, or switch to vless/vmess/trojan.",
         "删掉 transport，或换成 vless/vmess/trojan。",
         '"type": "vless", "transport": { "type": "ws", "path": "/" }',
         severity="warn"),
    invalid("transport/headers-invalid", "transport headers",
            "an object of string values", "值都是字符串的对象",
            '"headers": { "Host": "example.com" }'),
    note("transport/host-not-hostname",
         "Transport Host is not a host name",
         "传输层 Host 不是主机名",
         "The transport Host '{value}' is not a host name. "
         "sing-box loads it and sends it verbatim as the HTTP "
         "Host header, so a pasted URL, path, wildcard or "
         "whitespace can never match the server vhost routing.",
         "传输层 Host「{value}」不是主机名。sing-box 会照样加载，"
         "并把它原样当 HTTP Host 头发出去；粘贴进来的网址、路径、"
         "通配符或空格永远对不上服务器的虚拟主机路由。",
         "Set Host to the plain host name the server expects "
         "(a port is allowed), with no scheme or path.",
         "把 Host 改成服务器期望的普通主机名（可以带端口），"
         "不要带协议或路径。",
         '"headers": { "Host": "example.com" }', severity="warn"),
    note("transport/header-name-invalid",
         "Transport header name is not a valid HTTP field name",
         "传输层 header 名不是合法的 HTTP 字段名",
         "The header name '{value}' is not an HTTP field name "
         "(letters, digits and - _ . style punctuation only, "
         "no spaces or colons). sing-box loads it but silently "
         "drops the header from the handshake request, so the "
         "server never sees it.",
         "header 名「{value}」不是合法的 HTTP 字段名（只能是"
         "字母、数字和 - _ . 这类标点，不能有空格或冒号）。"
         "sing-box 能加载，但会把这个 header 从握手请求里"
         "悄悄丢掉，服务器根本看不到。",
         "Rename the header to a plain field name like "
         "X-Custom-Header, with no spaces or colon.",
         "把 header 改成普通字段名，如 X-Custom-Header，"
         "不要带空格或冒号。",
         '"headers": { "X-Custom-Header": "value" }',
         severity="warn"),
    note("transport/header-value-invalid",
         "Transport header value contains control characters",
         "传输层 header 值含有控制字符",
         "A transport header value contains control "
         "characters (such as a line break). sing-box loads "
         "it, but line breaks are rewritten to spaces before "
         "sending and other control characters go out "
         "verbatim, so the server never receives the value "
         "as written and a strict server can reject the "
         "request.",
         "某个传输层 header 的值含有控制字符（比如换行）。"
         "sing-box 能加载，但换行在发送前会被改成空格，"
         "其他控制字符则原样发出，服务器收不到写下的值，"
         "严格的服务器还可能拒绝整个请求。",
         "Remove line breaks and control characters from "
         "the header value; keep it on one line.",
         "删掉 header 值里的换行和控制字符，让它保持一行。",
         '"headers": { "X-Custom-Header": "value" }',
         severity="warn"),
    note("transport/method-invalid",
         "Transport HTTP method is not a valid method token",
         "传输层 HTTP method 不是合法的方法 token",
         "The transport method '{value}' is not an HTTP "
         "method token (letters, digits and - _ . style "
         "punctuation only, no spaces or slashes). "
         "sing-box loads it and sends it verbatim in the "
         "request line, so the request is malformed and "
         "a strict server or CDN can reject it.",
         "传输层 method「{value}」不是合法的 HTTP 方法 "
         "token（只能是字母、数字和 - _ . 这类标点，"
         "不能有空格或斜杠）。sing-box 能加载，并把它"
         "原样写进请求行，请求因此不合法，严格的服务器"
         "或 CDN 可能直接拒绝。",
         "Set method to a plain method name like GET or "
         "PUT, with no spaces or slashes; leave it empty "
         "for the default.",
         "把 method 改成普通方法名，如 GET 或 PUT，"
         "不要带空格或斜杠；留空则用默认值。",
         '"transport": { "type": "http", "method": "PUT" }',
         severity="warn"),
    enum("multiplex/protocol-unknown", "multiplex protocol",
         "smux, yamux or h2mux",
         '"multiplex": { "enabled": true, "protocol": "h2mux" }'),
    invalid("multiplex/streams-invalid", "multiplex stream/connection counts",
            "positive integers", "正整数",
            '"multiplex": { "enabled": true, "max_connections": 4, '
            '"min_streams": 4 }'),
    conflict("multiplex/max-streams-conflict", "max_streams",
             "max_connections / min_streams",
             '"multiplex": { "enabled": true, "max_streams": 32 }'),
    useless("multiplex/disabled-with-fields", "multiplex fields",
            "multiplex.enabled is not true, so they are ignored",
            "multiplex.enabled 没开，这些字段会被忽略",
            '"multiplex": { "enabled": true, "protocol": "h2mux" }'),
    invalid("multiplex/brutal-bandwidth-invalid", "brutal up_mbps/down_mbps",
            "positive Mbps values", "正数的 Mbps",
            '"brutal": { "enabled": true, "up_mbps": 50, "down_mbps": 100 }'),
    conflict("multiplex/udp-over-tcp-conflict", "multiplex", "udp_over_tcp",
             '"multiplex": { "enabled": true }'),
    invalid("quic/idle-timeout-invalid", "QUIC idle_timeout/keep_alive_period",
            "a duration like \"30s\"", "像 \"30s\" 这样的时长",
            '"idle_timeout": "30s", "keep_alive_period": "10s"'),
    invalid("quic/window-invalid", "QUIC receive window",
            "a size like \"8 MB\" (integer plus decimal unit, no "
            "MiB/decimals/bare numeric string) or a byte count "
            "(0 = default)",
            "像 \"8 MB\" 这样的大小（整数加十进制单位，不能用 "
            "MiB/小数/纯数字字符串），或字节数（0 表示默认值）",
            '"stream_receive_window": "8 MB"'),
    invalid("quic/max-streams-invalid", "QUIC max_concurrent_streams",
            "a positive integer", "正整数", '"max_concurrent_streams": 100'),
    invalid("quic/initial-packet-size-invalid", "QUIC initial_packet_size",
            "between 1200 and 65535 bytes", "1200 到 65535 字节之间",
            '"initial_packet_size": 1252'),
    note("quic/alpn-no-h3", "QUIC protocol without h3 ALPN",
         "QUIC 协议没配 h3 ALPN",
         "This QUIC-based protocol usually negotiates ALPN h3; the "
         "configured alpn does not include it.",
         "这种基于 QUIC 的协议通常协商 ALPN h3；你配的 alpn 里没有 h3。",
         "Set tls.alpn to [\"h3\"] (matching the server).",
         "把 tls.alpn 改成 [\"h3\"]（和服务端一致）。",
         '"alpn": ["h3"]', severity="warn"),
    invalid("udp-over-tcp/version-invalid", "udp_over_tcp version",
            "1 or 2", "1 或 2", '"udp_over_tcp": { "version": 2 }'),

    # ------------------------------------------------------------------ #
    # Dial fields
    # ------------------------------------------------------------------ #
    note("dial/detour-undefined", "Detour points at a missing outbound",
         "detour 指向不存在的出站",
         "detour '{value}' is not a defined outbound/endpoint tag.",
         "detour「{value}」不是已定义的出站/endpoint tag。",
         "Point detour at an existing outbound tag.",
         "把 detour 改成已存在的出站 tag。",
         '"detour": "proxy"', severity="error"),
    note("dial/detour-self", "Outbound detours through itself",
         "出站绕回自己",
         "detour points at its own tag, which loops forever.",
         "detour 指向自己的 tag，会无限循环。",
         "Remove the detour or point it at another outbound.",
         "删掉 detour，或指向另一个出站。",
         '"detour": "proxy"', severity="error"),
    invalid("dial/bind-address-invalid", "inet4/inet6_bind_address",
            "an IP address of the matching family",
            "对应地址族的 IP 地址",
            '"inet4_bind_address": "192.168.1.10"'),
    invalid("dial/routing-mark-invalid", "routing_mark",
            "an integer between 0 and 4294967295",
            "0 到 4294967295 之间的整数", '"routing_mark": 255'),
    invalid("dial/connect-timeout-invalid", "connect_timeout",
            "a duration like \"5s\"", "像 \"5s\" 这样的时长",
            '"connect_timeout": "5s"'),
    note("dial/connect-timeout-absurd", "connect_timeout is extreme",
         "connect_timeout 太极端",
         "connect_timeout '{value}' is so short/long that connections "
         "will almost always fail or hang.",
         "connect_timeout「{value}」太短/太长，连接几乎必然失败或长时间挂起。",
         "Use something like 5s-15s.",
         "改成 5s 到 15s 左右。",
         '"connect_timeout": "5s"', severity="warn"),
    deprecated("dial/domain-strategy-deprecated", "domain_strategy",
               "domain_resolver (with strategy)",
               "domain_resolver（带 strategy）",
               '"domain_resolver": { "server": "dns-local", '
               '"strategy": "prefer_ipv4" }'),
    enum("dial/domain-strategy-unknown", "domain_strategy",
         "prefer_ipv4, prefer_ipv6, ipv4_only, ipv6_only or as_is",
         '"domain_strategy": "prefer_ipv4"'),
    note("dial/domain-resolver-undefined", "domain_resolver does not exist",
         "domain_resolver 不存在",
         "domain_resolver '{value}' is not a defined DNS server tag.",
         "domain_resolver「{value}」不是已定义的 DNS 服务器 tag。",
         "Point it at a tag from dns.servers.",
         "改成 dns.servers 里存在的 tag。",
         '"domain_resolver": "dns-local"', severity="error"),
    enum("dial/domain-resolver-strategy-unknown", "domain_resolver strategy",
         "prefer_ipv4, prefer_ipv6, ipv4_only, ipv6_only or as_is",
         '"domain_resolver": { "server": "dns-local", '
         '"strategy": "prefer_ipv4" }'),
    enum("dial/network-strategy-unknown", "network_strategy",
         "default, hybrid or fallback", '"network_strategy": "default"',
         severity="warn"),
    enum("dial/network-type-unknown", "network_type / fallback_network_type",
         "wifi, cellular, ethernet or other", '"network_type": ["wifi"]'),
    invalid("dial/fallback-delay-invalid", "fallback_delay",
            "a duration like \"300ms\"", "像 \"300ms\" 这样的时长",
            '"fallback_delay": "300ms"'),
    useless("dial/bind-address-no-port-without-bind",
            "bind_address_no_port",
            "no bind address/interface is set for it to apply to",
            "没写绑定地址/接口，它无处生效",
            '"inet4_bind_address": "192.168.1.10", '
            '"bind_address_no_port": true'),
    note("dial/tcp-fast-open-and-multi-path",
         "TCP Fast Open and Multi-Path together",
         "TCP Fast Open 和 Multi-Path 同时开",
         "tcp_fast_open and tcp_multi_path together are rarely supported "
         "by servers and can break connections.",
         "tcp_fast_open 和 tcp_multi_path 同时开，服务器很少支持，可能连不上。",
         "Enable only one of them.",
         "只开其中一个。",
         '"tcp_fast_open": true', severity="info"),

    # ------------------------------------------------------------------ #
    # DNS servers / DNS policy (deep)
    # ------------------------------------------------------------------ #
    note("dns/server-field-wrong-type",
         "Field on the wrong DNS server type",
         "字段写到了错误的 DNS 服务器类型上",
         "A {value} DNS server has no {field} field: server/"
         "server_port belong to udp/tcp/tls/https/quic/h3, "
         "path/headers to https/h3 (path also hosts), tls to "
         "tls/https/quic/h3, inet4_range/inet6_range to fakeip, "
         "predefined to hosts, endpoint to tailscale/openvpn/"
         "openconnect, service to resolved, interface to "
         "dhcp/mdns, prefer_go to local/dhcp/mdns, and the dial "
         "fields (detour, domain_resolver, bind_interface, "
         "connect_timeout, network_strategy, ...) only to "
         "udp/tcp/tls/https/quic/h3/local/dhcp/mdns. "
         "strategy/timeout/client_subnet are DNS rule "
         "route-options, not server fields on any type. "
         "sing-box strict decoding refuses the start on the "
         "unknown field (an empty list/object value is elided "
         "and loads).",
         "{value} 类型的 DNS 服务器没有 {field} 这个字段："
         "server/server_port 属于 udp/tcp/tls/https/quic/h3，"
         "path/headers 属于 https/h3（path 也属于 hosts），"
         "tls 属于 tls/https/quic/h3，inet4_range/inet6_range "
         "属于 fakeip，predefined 属于 hosts，endpoint 属于 "
         "tailscale/openvpn/openconnect，service 属于 "
         "resolved，interface 属于 dhcp/mdns，prefer_go 属于 "
         "local/dhcp/mdns，拨号字段（detour、domain_resolver、"
         "bind_interface、connect_timeout、network_strategy "
         "等）只属于 udp/tcp/tls/https/quic/h3/local/dhcp/"
         "mdns。strategy/timeout/client_subnet 是 DNS 规则的 "
         "route-options，任何服务器类型上都没有。sing-box "
         "严格解码会因未知字段拒绝启动（空列表/空对象会被"
         "解码器省略，可以加载）。",
         "Remove {field} here; put it on the server type (or "
         "DNS rule) it belongs to.",
         "删掉这里的 {field}；把它放到它所属的服务器类型"
         "（或 DNS 规则）上。",
         '"type": "https", "server": "1.1.1.1", '
         '"path": "/dns-query"', severity="error"),
    req("dns/server-address-required", "remote DNS server", "远程 DNS 服务器",
        "server", "server（DNS 服务器地址）", '"server": "1.1.1.1"'),
    invalid("dns/https-path-invalid", "DoH path",
            "a path starting with /", "以 / 开头的路径", '"path": "/dns-query"'),
    invalid("dns/https-path-escape-invalid", "DoH path",
            "a path whose % escapes are two hex digits each "
            "(like %20); sing-box refuses to load an invalid "
            "URL escape",
            "路径里的 % 转义必须是两个十六进制数字（如 %20）；"
            "无效 URL 转义会让 sing-box 拒绝加载",
            '"path": "/dns-query"'),
    invalid("dns/headers-invalid", "DNS server headers",
            "an object of string values", "值都是字符串的对象",
            '"headers": { "X-Custom": "value" }'),
    enum("dns/server-strategy-unknown", "DNS server strategy",
         "prefer_ipv4, prefer_ipv6, ipv4_only, ipv6_only or as_is",
         '"strategy": "prefer_ipv4"'),
    note("dns/legacy-address-scheme-unknown", "Unknown legacy DNS address scheme",
         "旧式 DNS 地址协议不认识",
         "Legacy DNS address '{value}' uses a scheme sing-box does not "
         "know (udp/tcp/tls/https/quic/h3/dhcp/local/fakeip/rcode).",
         "旧式 DNS 地址「{value}」的协议 sing-box 不认识（只能是 udp/tcp/tls/https/quic/h3/dhcp/local/fakeip/rcode）。",
         "Use the modern format: type + server.",
         "改用新格式：type + server。",
         '"type": "https", "server": "1.1.1.1"', severity="warn"),
    raw("dns/legacy-address-format", "info",
        "legacy DNS address format is deprecated",
        "旧式 DNS 地址格式已过时",
        "This DNS server uses the legacy address format. It was "
        "deprecated in sing-box 1.12 and removed in 1.14, so current "
        "sing-box refuses to start with it (see "
        "dns/legacy-server-format-removed, which carries the error; "
        "this info code is retained for compatibility).",
        "这个 DNS 服务器用的是旧式 address 格式。它在 sing-box 1.12 "
        "已过时、1.14 已删除，新版 sing-box 会拒绝启动（错误由 "
        "dns/legacy-server-format-removed 报告；这个 info 代码为兼容"
        "而保留）。",
        "Use the modern type + server format instead (see Example).",
        "改用新格式 type + server，看示例。",
        '"type": "https", "server": "1.1.1.1"'),
    note("dns/legacy-server-format-removed",
         "Legacy DNS server format was removed in sing-box 1.14",
         "旧式 DNS 服务器格式已在 sing-box 1.14 删除",
         "This DNS server has no type, so it uses the legacy "
         "address format. That format was deprecated in sing-box "
         "1.12 and removed in 1.14: current sing-box refuses to "
         "start with this config at all (kernel-measured on "
         "1.14.10, including empty/missing address).",
         "这个 DNS 服务器没有写 type，用的是旧式 address 格式。"
         "该格式在 sing-box 1.12 已过时、1.14 已删除：新版 "
         "sing-box 会直接拒绝启动（已在 1.14.10 内核实测，"
         "address 为空或缺失也一样）。",
         "Rewrite it in the modern format: type (https/tls/udp/"
         "local/fakeip/...) plus server where the type needs one "
         "(see Example).",
         "改写成新格式：type（https/tls/udp/local/fakeip 等），"
         "需要地址的类型再加 server，看示例。",
         '{ "tag": "dns-remote", "type": "https", '
         '"server": "1.1.1.1" }', severity="error"),
    note("dns/legacy-fakeip-options-removed",
         "Legacy dns.fakeip options were removed in sing-box 1.14",
         "旧式 dns.fakeip 选项已在 sing-box 1.14 删除",
         "The dns.fakeip options block was deprecated in sing-box "
         "1.12 and removed in 1.14: current sing-box refuses to "
         "start while it is present, even empty or disabled "
         "(kernel-measured on 1.14.10). FakeIP ranges now live "
         "on a DNS server of type fakeip.",
         "dns.fakeip 选项块在 sing-box 1.12 已过时、1.14 已删除："
         "只要它还在，哪怕为空或已禁用，新版 sing-box 都会拒绝"
         "启动（已在 1.14.10 内核实测）。FakeIP 范围现在写在 "
         "type 为 fakeip 的 DNS 服务器上。",
         "Delete the dns.fakeip block and add a fakeip DNS server "
         "carrying the ranges (see Example).",
         "删掉 dns.fakeip 块，改加一个 type 为 fakeip 的 DNS "
         "服务器并把范围写在它上面，看示例。",
         '{ "tag": "fakeip", "type": "fakeip", '
         '"inet4_range": "198.18.0.0/15", '
         '"inet6_range": "2001:2::/48" }', severity="error"),
    conflict("dns/type-and-address", "type", "legacy address",
             '"type": "https", "server": "1.1.1.1"'),
    note("fakeip/range-too-small", "FakeIP range is tiny",
         "FakeIP 范围太小",
         "FakeIP range '{value}' has very few addresses; busy devices "
         "will run out of fake IPs.",
         "FakeIP 范围「{value}」地址太少；设备忙起来假 IP 会不够用。",
         "Use 198.18.0.0/15 (and 2001:2::/48 for IPv6).",
         "改用 198.18.0.0/15（IPv6 用 2001:2::/48）。",
         '"inet4_range": "198.18.0.0/15"', severity="warn"),
    note("fakeip/range-host-bits", "FakeIP range is not a network address",
         "FakeIP 范围不是网络地址",
         "FakeIP range '{value}' has host bits set; write the network "
         "address (e.g. 198.18.0.0/15, not 198.18.0.1/15).",
         "FakeIP 范围「{value}」带了主机位；要写网络地址（比如 198.18.0.0/15，不是 198.18.0.1/15）。",
         "Zero the host bits in the FakeIP range.",
         "把 FakeIP 范围的主机位清零。",
         '"inet4_range": "198.18.0.0/15"', severity="info"),
    note("fakeip/range-family-mismatch", "FakeIP range is the wrong family",
         "FakeIP 范围地址族写反了",
         "inet4_range must be IPv4 and inet6_range must be IPv6; "
         "'{value}' is in the wrong one.",
         "inet4_range 必须是 IPv4，inet6_range 必须是 IPv6；「{value}」写反了。",
         "Swap the ranges into the right fields.",
         "把两个范围换到正确的字段。",
         '"inet4_range": "198.18.0.0/15", "inet6_range": "2001:2::/48"',
         severity="error"),
    note("dns/tailscale-endpoint-required", "Tailscale DNS needs an endpoint",
         "Tailscale DNS 需要 endpoint",
         "A tailscale DNS server must name its Tailscale endpoint tag.",
         "tailscale DNS 服务器必须写明它用的 Tailscale endpoint tag。",
         "Set endpoint to your Tailscale endpoint tag.",
         "把 endpoint 设成你的 Tailscale endpoint tag。",
         '"endpoint": "ts-ep"', severity="error"),
    note("dns/tailscale-endpoint-undefined",
         "Tailscale DNS endpoint does not exist",
         "Tailscale DNS 的 endpoint 不存在",
         "endpoint '{value}' is not a defined Tailscale endpoint.",
         "endpoint「{value}」不是已定义的 Tailscale endpoint。",
         "Define the endpoint or fix the tag.",
         "定义这个 endpoint，或把 tag 改对。",
         '"endpoint": "ts-ep"', severity="error"),
    note("dns/resolved-service-undefined", "Resolved DNS service does not exist",
         "Resolved DNS 的 service 不存在",
         "service '{value}' is not a defined resolved service.",
         "service「{value}」不是已定义的 resolved service。",
         "Define a resolved service or fix the tag.",
         "定义 resolved service，或把 tag 改对。",
         '"service": "resolved-svc"', severity="error"),
    invalid("dns/timeout-invalid", "dns.timeout",
            "a duration like \"5s\"", "像 \"5s\" 这样的时长",
            '"timeout": "5s"'),
    useless("dns/reverse-mapping-without-fakeip", "reverse_mapping",
            "there is no FakeIP server whose mappings could be reversed",
            "没有 FakeIP 服务器，没有映射可反查",
            '"reverse_mapping": true  // with a fakeip server'),
    deprecated("dns/independent-cache-deprecated", "dns.independent_cache",
               "nothing (cache is always per-transport now)",
               "什么都不用写（缓存现在总是按传输隔离）",
               '// delete the independent_cache line', severity="info"),
    enum("dns/rule-action-unknown", "DNS rule action",
         "route, reject, predefined, respond or evaluate",
         '{ "action": "reject", "query_type": ["HTTPS"] }'),
    note("dns/rule-route-no-server", "DNS route rule has no server",
         "DNS 路由规则没写 server",
         "A DNS rule with action route (or no action) must name the "
         "server to use.",
         "action 为 route（或没写 action）的 DNS 规则必须写明用哪个 server。",
         "Add server with a tag from dns.servers.",
         "加上 server，填 dns.servers 里存在的 tag。",
         '{ "domain_suffix": [".cn"], "server": "dns-local" }',
         severity="error"),
    enum("dns/reject-method-unknown", "DNS reject method",
         "default or drop", '{ "action": "reject", "method": "default" }'),
    invalid("dns/query-type-unknown", "query_type",
            "DNS type names like A, AAAA, HTTPS or numbers 0-65535",
            "像 A、AAAA、HTTPS 这样的 DNS 类型名，或 0-65535 的数字",
            '"query_type": ["A", "AAAA"]'),
    invalid("dns/rule-ip-version-invalid", "ip_version", "4 or 6", "4 或 6",
            '"ip_version": 4'),
    invalid("dns/domain-regex-invalid", "domain_regex",
            "a valid Go RE2 regular expression (no lookahead, "
            "backreferences or possessive quantifiers)",
            "合法的 Go RE2 正则表达式（不支持前瞻、反向引用和占有量词）",
            '"domain_regex": ["^.*\\\\.example\\\\.com$"]'),
    invalid("dns/port-invalid", "port / source_port",
            "ports between 0 and 65535", "0 到 65535 之间的端口",
            '"port": [80, 443]'),
    invalid("dns/port-range-invalid", "port_range / source_port_range",
            "ranges like \"1000:2000\", \":2000\" or \"1000:\" with "
            "start <= end",
            "像 \"1000:2000\"、\":2000\" 或 \"1000:\" 这样的范围，"
            "起始不大于结束",
            '"port_range": ["1000:2000"]'),
    enum("dns/rule-network-unknown", "DNS rule network", "tcp or udp",
         '"network": "udp"'),
    note("dns/rule-inbound-undefined", "DNS rule inbound does not exist",
         "DNS 规则的 inbound 不存在",
         "inbound '{value}' is not a defined inbound tag; the rule will "
         "never match.",
         "inbound「{value}」不是已定义的入站 tag；这条规则永远不会命中。",
         "Fix the inbound tag.",
         "把 inbound tag 改对。",
         '"inbound": ["tun-in"]', severity="error"),
    note("dns/rule-outbound-undefined", "DNS rule outbound does not exist",
         "DNS 规则的 outbound 不存在",
         "outbound '{value}' is not a defined outbound tag; the rule "
         "will never match.",
         "outbound「{value}」不是已定义的出站 tag；这条规则永远不会命中。",
         "Fix the outbound tag.",
         "把 outbound tag 改对。",
         '"outbound": ["proxy"]', severity="error"),
    note("dns/rule-server-on-reject",
         "server on a reject DNS rule stops sing-box starting",
         "reject DNS 规则带 server 会让 sing-box 起不来",
         "This DNS rule rejects queries but also sets server. "
         "Rejected queries never reach a server, and current "
         "sing-box strict decoding rejects server here as an "
         "unknown field, so the whole config does not start "
         "(measured on sing-box 1.14.10).",
         "这条 DNS 规则是拒绝查询的，却还写了 server。被拒绝的"
         "查询根本不会到达服务器，而且新版 sing-box 的严格解码"
         "会把这里的 server 当未知字段拒绝，整个配置起不来"
         "（已在 sing-box 1.14.10 实测）。",
         "Remove server from the reject rule (keep action reject), "
         "or change the action to route if the query should go to "
         "that server.",
         "删掉 reject 规则里的 server（保留 action reject）；"
         "如果本意是把查询送到那个服务器，就把 action 改成 route。",
         '{ "action": "reject", "query_type": ["HTTPS"] }',
         severity="error"),
]

DEFS += [
    # ------------------------------------------------------------------ #
    # Route rules / rule-sets
    # ------------------------------------------------------------------ #
    enum("route/rule-action-unknown", "route rule action",
         "route, bypass, reject, hijack-dns, route-options, sniff or resolve",
         '{ "action": "sniff" }'),
    note("route/rule-route-no-outbound", "Route rule has no outbound",
         "路由规则没写 outbound",
         "A rule with action route (or no action) must name the outbound "
         "to send traffic to.",
         "action 为 route（或没写 action）的规则必须写明流量去哪个 outbound。",
         "Add outbound with an existing outbound tag.",
         "加上 outbound，填已存在的出站 tag。",
         '{ "domain_suffix": [".cn"], "outbound": "direct" }',
         severity="error"),
    enum("route/reject-method-unknown", "reject method",
         "default, drop or reply (reply is ICMP only)",
         '{ "action": "reject", "method": "default" }'),
    conflict("route/reject-no-drop-conflict", "no_drop", "method drop",
             '{ "action": "reject", "method": "default" }'),
    enum("route/sniffer-unknown", "sniff sniffer",
         "tls, http, quic, dns, stun, dtls, ssh, rdp, ntp, bittorrent",
         '{ "action": "sniff", "sniffer": ["tls", "http", "quic"] }',
         severity="warn"),
    invalid("route/sniff-timeout-invalid", "sniff timeout",
            "a duration like \"300ms\"", "像 \"300ms\" 这样的时长",
            '{ "action": "sniff", "timeout": "300ms" }'),
    note("route/sniff-timeout-absurd", "Sniff timeout is extreme",
         "嗅探超时太极端",
         "Sniff timeout '{value}' delays every connection or gives up "
         "before sniffing can work (default 300ms).",
         "嗅探超时「{value}」要么拖慢每个连接，要么还没嗅探完就放弃（默认 300ms）。",
         "Use around 300ms-1s.",
         "改成 300ms 到 1s 左右。",
         '{ "action": "sniff", "timeout": "300ms" }', severity="warn"),
    note("route/resolve-server-undefined", "Resolve action server missing",
         "resolve 动作的 server 不存在",
         "resolve server '{value}' is not a defined DNS server tag.",
         "resolve 的 server「{value}」不是已定义的 DNS 服务器 tag。",
         "Point it at a tag from dns.servers.",
         "改成 dns.servers 里存在的 tag。",
         '{ "action": "resolve", "server": "dns-remote" }', severity="error"),
    enum("route/resolve-strategy-unknown", "resolve strategy",
         "prefer_ipv4, prefer_ipv6, ipv4_only, ipv6_only or as_is",
         '{ "action": "resolve", "strategy": "prefer_ipv4" }'),
    note("route/hijack-dns-with-outbound",
         "outbound on a hijack-dns rule stops sing-box starting",
         "hijack-dns 规则带 outbound 会让 sing-box 起不来",
         "hijack-dns hands queries to the DNS module, not an "
         "outbound, and current sing-box strict decoding rejects "
         "outbound here as an unknown field, so the config does "
         "not start (measured on sing-box 1.14.10).",
         "hijack-dns 是把查询交给 DNS 模块，不走 outbound；"
         "而且新版 sing-box 的严格解码会把这里的 outbound 当"
         "未知字段拒绝，配置起不来（已在 sing-box 1.14.10 实测）。",
         "Remove outbound from the hijack-dns rule.",
         "删掉 hijack-dns 规则里的 outbound。",
         '{ "action": "hijack-dns", "protocol": "dns" }',
         severity="error"),
    invalid("route/override-port-invalid", "override_port",
            "a port between 1 and 65535", "1 到 65535 之间的端口",
            '"override_port": 443'),
    invalid("route/override-address-invalid", "override_address",
            "an IP address", "IP 地址", '"override_address": "1.1.1.1"'),
    invalid("route/udp-timeout-invalid", "route-options udp_timeout",
            "a duration like \"30s\"", "像 \"30s\" 这样的时长",
            '"udp_timeout": "30s"'),
    conflict("route/tls-fragment-conflict", "tls_fragment",
             "tls_record_fragment", '"tls_record_fragment": true'),
    note("route/rule-inbound-undefined", "Route rule inbound does not exist",
         "路由规则的 inbound 不存在",
         "inbound '{value}' is not a defined inbound tag; the rule will "
         "never match.",
         "inbound「{value}」不是已定义的入站 tag；这条规则永远不会命中。",
         "Fix the inbound tag.",
         "把 inbound tag 改对。",
         '"inbound": ["tun-in"]', severity="error"),
    invalid("route/rule-ip-version-invalid", "ip_version", "4 or 6", "4 或 6",
            '"ip_version": 4'),
    enum("route/rule-network-unknown", "route rule network",
         "tcp, udp or icmp", '"network": "tcp"'),
    enum("route/rule-protocol-unknown", "sniffed protocol",
         "tls, http, quic, dns, stun, dtls, ssh, rdp, ntp, bittorrent",
         '"protocol": "tls"', severity="warn"),
    invalid("route/domain-invalid", "domain / domain_suffix / domain_keyword",
            "a plain domain like \"example.com\" (no scheme, no port)",
            "像 \"example.com\" 这样的纯域名（不带协议、不带端口）",
            '"domain_suffix": [".example.com"]'),
    invalid("route/domain-regex-invalid", "domain_regex",
            "a valid Go RE2 regular expression (no lookahead, "
            "backreferences or possessive quantifiers)",
            "合法的 Go RE2 正则表达式（不支持前瞻、反向引用和占有量词）",
            '"domain_regex": ["^.*\\\\.example\\\\.com$"]'),
    invalid("route/process-path-regex-invalid", "process_path_regex",
            "a valid Go RE2 regular expression (no lookahead, "
            "backreferences or possessive quantifiers)",
            "合法的 Go RE2 正则表达式（不支持前瞻、反向引用和占有量词）",
            '"process_path_regex": ["^/usr/bin/.*"]'),
    invalid("route/package-name-regex-invalid", "package_name_regex",
            "a valid Go RE2 regular expression (no lookahead, "
            "backreferences or possessive quantifiers)",
            "合法的 Go RE2 正则表达式（不支持前瞻、反向引用和占有量词）",
            '"package_name_regex": ["^com\\\\.example\\\\..*"]'),
    deprecated("route/geosite-geoip-deprecated", "geosite / geoip rule items",
               "rule-sets (geosite-cn.srs / geoip-cn.srs)",
               "规则集（geosite-cn.srs / geoip-cn.srs）",
               '"rule_set": ["geosite-cn"]'),
    invalid("route/port-invalid", "port / source_port",
            "ports between 0 and 65535", "0 到 65535 之间的端口",
            '"port": [80, 443]'),
    invalid("route/port-range-invalid", "port_range / source_port_range",
            "ranges like \"1000:2000\", \":2000\" or \"1000:\" with "
            "start <= end",
            "像 \"1000:2000\"、\":2000\" 或 \"1000:\" 这样的范围，"
            "起始不大于结束",
            '"port_range": ["1000:2000"]'),
    note("route/process-path-not-absolute", "process_path is not absolute",
         "process_path 不是绝对路径",
         "process_path '{value}' is relative; it will not match the "
         "real process path.",
         "process_path「{value}」是相对路径；匹配不到真实的进程路径。",
         "Use the full path, e.g. /usr/bin/curl.",
         "写完整路径，比如 /usr/bin/curl。",
         '"process_path": ["/usr/bin/curl"]', severity="warn"),
    note("route/package-rule-platform", "package_name is Android-only",
         "package_name 只在 Android 上有效",
         "package_name rules only work on Android; elsewhere they never "
         "match.",
         "package_name 规则只在 Android 上有效；其他平台永远不会命中。",
         "Keep it for Android configs; use process_name on desktop.",
         "Android 配置可以保留；桌面端改用 process_name。",
         '"package_name": ["com.example.app"]', severity="info"),
    invalid("route/package-name-invalid", "package_name",
            "an Android package name like com.example.app",
            "像 com.example.app 这样的 Android 包名",
            '"package_name": ["com.example.app"]', severity="warn"),
    invalid("route/user-id-invalid", "user_id",
            "non-negative integers", "非负整数", '"user_id": [1000]'),
    note("route/user-rule-platform", "user/user_id rules are Linux-only",
         "user/user_id 规则只在 Linux 上有效",
         "user and user_id rules only work on Linux; elsewhere they "
         "never match.",
         "user 和 user_id 规则只在 Linux 上有效；其他平台永远不会命中。",
         "Keep them for Linux configs only.",
         "只在 Linux 配置里保留它们。",
         '"user": ["alice"]', severity="info"),
    enum("route/network-type-unknown", "network_type",
         "wifi, cellular, ethernet or other", '"network_type": ["wifi"]'),
    note("route/network-type-platform",
         "network_type needs a graphical client",
         "network_type 需要图形客户端",
         "network_type / wifi rules only work in graphical clients on "
         "Android/Apple (wifi also on Linux).",
         "network_type / wifi 规则只在 Android/Apple 图形客户端有效（wifi 在 Linux 上也可以）。",
         "Keep them only for those platforms.",
         "只在这些平台的配置里保留。",
         '"network_type": ["wifi"]', severity="info"),
    invalid("route/wifi-bssid-invalid", "wifi_bssid",
            "a MAC address like aa:bb:cc:dd:ee:ff (hyphen/dot/bare "
            "hex forms also parse; padding does not)",
            "像 aa:bb:cc:dd:ee:ff 这样的 MAC 地址（连字符/点分/裸十六进制也能解析，首尾空格不行）",
            '"wifi_bssid": ["aa:bb:cc:dd:ee:ff"]'),
    invalid("route/source-mac-invalid", "source_mac_address",
            "MAC addresses like aa:bb:cc:dd:ee:ff (hyphen/dot/bare "
            "hex forms also parse; padding does not)",
            "像 aa:bb:cc:dd:ee:ff 这样的 MAC 地址（连字符/点分/裸十六进制也能解析，首尾空格不行）",
            '"source_mac_address": ["aa:bb:cc:dd:ee:ff"]'),
    useless("route/rule-set-match-source-without-rule-set",
            "rule_set_ip_cidr_match_source",
            "the rule references no rule-set for it to apply to",
            "这条规则没引用任何规则集，它无处生效",
            '"rule_set": ["geoip-cn"], '
            '"rule_set_ip_cidr_match_source": true'),
    note("route/invert-catch-all", "Inverted catch-all matches nothing",
         "取反的兜底规则什么都不匹配",
         "A rule with invert and no match fields matches nothing at all.",
         "只有 invert、没有匹配字段的规则什么都不会匹配。",
         "Add match fields, or remove invert.",
         "补上匹配字段，或删掉 invert。",
         '{ "domain_suffix": [".cn"], "invert": true, "outbound": "proxy" }',
         severity="warn"),
    enum("route/logical-mode-unknown", "logical rule mode", "and or or",
         '{ "type": "logical", "mode": "and", "rules": [] }'),
    note("route/logical-rules-empty", "Logical rule has no sub-rules",
         "逻辑规则没有子规则",
         "A logical rule with empty rules matches nothing (and) or "
         "everything (or) in surprising ways.",
         "子规则为空的逻辑规则，匹配结果会很意外（and 什么都不匹配，or 什么都匹配）。",
         "Add sub-rules under rules.",
         "在 rules 里加上子规则。",
         '{ "type": "logical", "mode": "and", "rules": ['
         '{ "domain_suffix": [".cn"] }] }', severity="error"),
    enum("route/rule-set-type-unknown", "rule-set type",
         "local, remote or inline",
         '{ "type": "remote", "tag": "geoip-cn" }'),
    req("route/rule-set-tag-required", "rule-set", "规则集",
        "tag", "tag（名字）", '{ "type": "remote", "tag": "geoip-cn" }'),
    enum("route/rule-set-format-unknown", "rule-set format",
         "source or binary", '"format": "binary"'),
    req("route/rule-set-local-path-required", "local rule-set", "本地规则集",
        "path", "path（文件路径）",
        '{ "type": "local", "tag": "my-rules", "path": "rules.srs" }'),
    note("route/rule-set-url-not-https", "Rule-set downloads over plain HTTP",
         "规则集用明文 HTTP 下载",
         "Rule-set URL '{value}' is not HTTPS; the list can be tampered "
         "with in transit.",
         "规则集网址「{value}」不是 HTTPS；列表在传输中可能被篡改。",
         "Use an https:// URL for the rule-set.",
         "规则集改用 https:// 网址。",
         '"url": "https://example.com/geoip-cn.srs"', severity="warn"),
    note("route/rule-set-format-url-mismatch",
         "Rule-set format does not match its file",
         "规则集 format 和文件对不上",
         "format says one thing but the path/url extension (.srs = "
         "binary, .json = source) says another.",
         "format 写的一种，path/url 后缀（.srs = binary，.json = source）却是另一种。",
         "Make format match the file: .srs -> binary, .json -> source.",
         "让 format 和文件一致：.srs 对 binary，.json 对 source。",
         '"format": "binary", "url": "https://example.com/geoip-cn.srs"',
         severity="warn"),
    invalid("route/rule-set-update-interval-invalid", "update_interval",
            "a duration like \"24h\"", "像 \"24h\" 这样的时长",
            '"update_interval": "24h"'),
    note("route/rule-set-inline-empty", "Inline rule-set has no rules",
         "内联规则集没有规则",
         "An inline rule-set with empty rules never matches anything.",
         "内联规则集的 rules 是空的，永远不会命中任何东西。",
         "Add rules, or remove the rule-set.",
         "加上规则，或删掉这个规则集。",
         '"rules": [{ "domain_suffix": [".cn"] }]', severity="warn"),
    note("route/rule-set-http-client-undefined",
         "Rule-set http_client does not exist",
         "规则集的 http_client 不存在",
         "http_client '{value}' is not a defined http_clients tag.",
         "http_client「{value}」不是已定义的 http_clients tag。",
         "Define it under http_clients or fix the tag.",
         "在 http_clients 里定义它，或把 tag 改对。",
         '"http_client": "my-client"', severity="error"),
    note("route/default-http-client-undefined",
         "default_http_client does not exist",
         "default_http_client 不存在",
         "route.default_http_client '{value}' is not a defined "
         "http_clients tag.",
         "route.default_http_client「{value}」不是已定义的 http_clients tag。",
         "Define it under http_clients or fix the tag.",
         "在 http_clients 里定义它，或把 tag 改对。",
         '"default_http_client": "my-client"', severity="error"),
    note("route/default-domain-resolver-undefined",
         "default_domain_resolver does not exist",
         "default_domain_resolver 不存在",
         "route.default_domain_resolver '{value}' is not a defined DNS "
         "server tag; outbound domains cannot be resolved at startup.",
         "route.default_domain_resolver「{value}」不是已定义的 DNS 服务器 tag；开机时出站域名解析不了。",
         "Point it at a tag from dns.servers.",
         "改成 dns.servers 里存在的 tag。",
         '"default_domain_resolver": "dns-local"', severity="error"),
    invalid("route/default-mark-invalid", "route.default_mark",
            "an integer between 0 and 4294967295",
            "0 到 4294967295 之间的整数", '"default_mark": 255'),
]

DEFS += [
    # ------------------------------------------------------------------ #
    # Endpoints
    # ------------------------------------------------------------------ #
    req("endpoint/wireguard-address-required", "WireGuard endpoint",
        "WireGuard endpoint", "address", "address（隧道内地址）",
        '"address": ["10.0.0.2/32"]'),
    invalid("endpoint/wireguard-address-invalid", "WireGuard address",
            "IP prefixes like \"10.0.0.2/32\"",
            "像 \"10.0.0.2/32\" 这样的 IP 前缀",
            '"address": ["10.0.0.2/32"]'),
    req("endpoint/wireguard-private-key-required", "WireGuard endpoint",
        "WireGuard endpoint", "private_key", "private_key（私钥）",
        '"private_key": "base64-private-key"'),
    invalid("endpoint/wireguard-key-malformed", "WireGuard key",
            "a 44-character base64 key (32 bytes)",
            "44 字符的 base64 密钥（32 字节）",
            '"private_key": "generated-by-wg-genkey"'),
    invalid("endpoint/wireguard-listen-port-invalid", "WireGuard listen_port",
            "a port between 1 and 65535", "1 到 65535 之间的端口",
            '"listen_port": 51820'),
    invalid("endpoint/wireguard-mtu-absurd", "WireGuard mtu",
            "roughly 576-9000 (default 1408)", "大约 576-9000（默认 1408）",
            '"mtu": 1408', severity="warn"),
    note("endpoint/wireguard-peers-empty", "WireGuard endpoint has no peers",
         "WireGuard endpoint 没有 peer",
         "peers is empty, so the tunnel connects to nobody.",
         "peers 是空的，隧道连向谁都不知道。",
         "Add at least one peer with public_key and allowed_ips.",
         "至少加一个 peer，写上 public_key 和 allowed_ips。",
         '"peers": [{ "public_key": "...", "allowed_ips": ["0.0.0.0/0"] }]',
         severity="error"),
    note("endpoint/wireguard-peer-public-key-required",
         "WireGuard peer has no public_key",
         "WireGuard peer 缺少 public_key",
         "sing-box loads a peer without public_key (kernel-"
         "measured), but that peer has no key and can never "
         "complete a handshake.",
         "sing-box 能加载没有 public_key 的 peer（内核实测），但这个 "
         "peer 没有密钥，永远完不成握手。",
         "Add the peer's public_key (44-character base64 ending "
         "in =).",
         "补上 peer 的 public_key（44 字符、以 = 结尾的 base64）。",
         '"public_key": "peer-public-key"',
         severity="warn"),
    req("endpoint/wireguard-peer-allowed-ips-required", "WireGuard peer",
        "WireGuard peer", "allowed_ips", "allowed_ips（允许的网段）",
        '"allowed_ips": ["0.0.0.0/0", "::/0"]'),
    invalid("endpoint/wireguard-allowed-ips-invalid", "allowed_ips",
            "CIDR ranges like \"0.0.0.0/0\"", "像 \"0.0.0.0/0\" 这样的 CIDR 网段",
            '"allowed_ips": ["0.0.0.0/0", "::/0"]'),
    invalid("endpoint/wireguard-peer-port-invalid", "WireGuard peer port",
            "a port between 1 and 65535", "1 到 65535 之间的端口",
            '"address": "example.com", "port": 51820'),
    invalid("endpoint/wireguard-keepalive-invalid",
            "persistent_keepalive_interval",
            "seconds between 0 and 65535 (25 is typical behind NAT)",
            "0 到 65535 之间的秒数（NAT 后面常用 25）",
            '"persistent_keepalive_interval": 25', severity="warn"),
    invalid("endpoint/wireguard-reserved-invalid", "WireGuard reserved",
            "exactly 3 bytes, each 0-255", "正好 3 个字节，每个 0-255",
            '"reserved": [0, 0, 0]'),
    conflict("endpoint/wireguard-listen-detour-conflict", "listen_port",
             "detour", '"listen_port": 51820'),
    note("endpoint/tailscale-auth-key-plaintext",
         "Tailscale auth_key is in the config", "Tailscale auth_key 写在配置里",
         "auth_key lets anyone join your tailnet as this device; treat "
         "the file as a credential.",
         "auth_key 能让任何人以这台设备的身份加入你的 tailnet；这份文件要当凭据保管。",
         "Keep the file private; prefer a one-time, tagged auth key.",
         "文件保密；最好用一次性、带 tag 的 auth key。",
         '"auth_key": "tskey-auth-..."', severity="info"),
    note("endpoint/tailscale-control-url-not-https",
         "Tailscale control_url is not HTTPS",
         "Tailscale control_url 不是 HTTPS",
         "control_url '{value}' is not HTTPS; coordination traffic can "
         "be tampered with.",
         "control_url「{value}」不是 HTTPS；协调流量可能被篡改。",
         "Use an https:// control_url.",
         "control_url 改用 https://。",
         '"control_url": "https://controlplane.tailscale.com"',
         severity="warn"),
    invalid("endpoint/tailscale-hostname-invalid", "Tailscale hostname",
            "a DNS label (letters, digits, hyphens)",
            "DNS 标签（字母、数字、连字符）", '"hostname": "my-device"',
            severity="warn"),
    invalid("endpoint/tailscale-advertise-routes-invalid",
            "advertise_routes", "CIDR ranges like \"192.168.1.0/24\"",
            "像 \"192.168.1.0/24\" 这样的 CIDR 网段",
            '"advertise_routes": ["192.168.1.0/24"]'),
    note("endpoint/tailscale-state-directory-missing",
         "Tailscale has no state directory", "Tailscale 没设状态目录",
         "Without state_directory (and not ephemeral), the device "
         "identity may be lost on restart and need re-login.",
         "没设 state_directory（又不是 ephemeral），重启后设备身份可能丢失、要重新登录。",
         "Set state_directory to a persistent folder.",
         "把 state_directory 设成持久保存的文件夹。",
         '"state_directory": "tailscale-state"', severity="info"),
    invalid("endpoint/tailscale-udp-timeout-invalid", "Tailscale udp_timeout",
            "a duration like \"5m\"", "像 \"5m\" 这样的时长",
            '"udp_timeout": "5m"'),
    invalid("endpoint/tailscale-listen-port-invalid", "Tailscale listen_port",
            "a port between 1 and 65535", "1 到 65535 之间的端口",
            '"listen_port": 41641'),
    note("endpoint/tailscale-ssh-server-enabled",
         "Tailscale SSH server is enabled", "Tailscale SSH 服务端开着",
         "ssh_server lets tailnet users SSH into this device (per your "
         "Tailscale ACL).",
         "ssh_server 会让 tailnet 用户能 SSH 进这台设备（按你的 Tailscale ACL）。",
         "Keep it only if intended; check the SSH ACL in the admin console.",
         "确认需要再保留；去管理后台检查 SSH ACL。",
         '"ssh_server": { "enabled": false }', severity="warn"),
    note("endpoint/tailscale-exit-node-allow-lan",
         "Exit node allows LAN access", "出口节点允许访问局域网",
         "exit_node_allow_lan_access lets tailnet traffic reach your "
         "local network through this device.",
         "exit_node_allow_lan_access 会让 tailnet 流量经这台设备进入你的局域网。",
         "Disable it unless you really want LAN access from the tailnet.",
         "除非你真的想让 tailnet 访问局域网，否则关掉。",
         '"exit_node_allow_lan_access": false', severity="info"),

    # ------------------------------------------------------------------ #
    # Services
    # ------------------------------------------------------------------ #
    exposure("service/api-exposed", "sing-box API service",
             "sing-box API 服务", '"listen": "127.0.0.1", "listen_port": 9091'),
    note("service/api-no-secret", "API service has no secret",
         "API 服务没设 secret",
         "Without a secret, anyone who can reach the API can observe and "
         "control sing-box.",
         "没设 secret，能连上 API 的人就能观察和控制 sing-box。",
         "Set a long random secret.",
         "设一个够长的随机 secret。",
         '"secret": "long-random-secret"', severity="warn"),
    note("service/api-cors-wildcard", "API allows any website origin",
         "API 允许任何网站跨域访问",
         "access_control_allow_origin contains '*', so any website can "
         "call the API from your browser.",
         "access_control_allow_origin 里有「*」，任何网站都能从你的浏览器调用 API。",
         "List only the dashboard origin you use.",
         "只列你用的面板域名。",
         '"access_control_allow_origin": ["http://127.0.0.1:9091"]',
         severity="info"),
    invalid("service/api-dashboard-update-interval-invalid",
            "dashboard update_interval", "a duration like \"1d\"",
            "像 \"1d\" 这样的时长", '"update_interval": "1d"'),
    req("service/derp-config-path-required", "DERP service", "DERP 服务",
        "config_path", "config_path（derper 配置路径）",
        '"config_path": "derper.json"'),
    note("service/derp-verify-endpoint-undefined",
         "DERP verify endpoint does not exist",
         "DERP 验证用的 endpoint 不存在",
         "verify_client_endpoint '{value}' is not a defined Tailscale "
         "endpoint.",
         "verify_client_endpoint「{value}」不是已定义的 Tailscale endpoint。",
         "Define the endpoint or fix the tag.",
         "定义这个 endpoint，或把 tag 改对。",
         '"verify_client_endpoint": ["ts-ep"]', severity="error"),
    note("service/derp-verify-url-not-https",
         "DERP client verification over plain HTTP",
         "DERP 客户端验证走明文 HTTP",
         "verify_client_url '{value}' is not HTTPS; verification answers "
         "can be forged.",
         "verify_client_url「{value}」不是 HTTPS；验证结果可以被伪造。",
         "Use an https:// verification URL.",
         "验证网址改用 https://。",
         '"verify_client_url": ["https://example.com/verify"]',
         severity="warn"),
    note("service/derp-no-verify", "DERP accepts any client",
         "DERP 接受任何客户端",
         "No verify_client_endpoint/url is set, so anyone can use this "
         "DERP relay.",
         "没设 verify_client_endpoint/url，任何人都能用这个 DERP 中继。",
         "Set verify_client_endpoint to your Tailscale endpoint.",
         "把 verify_client_endpoint 设成你的 Tailscale endpoint。",
         '"verify_client_endpoint": ["ts-ep"]', severity="info"),
    req("service/derp-mesh-server-required", "DERP mesh peer", "DERP mesh 对端",
        "server/server_port", "server/server_port",
        '"mesh_with": [{ "server": "derp.example.com", '
        '"server_port": 443 }]'),
    invalid("service/derp-stun-port-invalid", "DERP STUN listen_port",
            "a port between 1 and 65535", "1 到 65535 之间的端口",
            '"stun": { "enabled": true, "listen_port": 3478 }'),
    conflict("service/derp-mesh-psk-conflict", "mesh_psk", "mesh_psk_file",
             '"mesh_psk_file": "mesh-psk.txt"'),
    note("service/ssm-api-servers-empty", "SSM API manages no servers",
         "SSM API 没管理任何服务器",
         "servers is empty or missing. The current stable kernel does "
         "not just ignore this: it crashes on startup (verified on "
         "sing-box 1.14.10).",
         "servers 是空的或没写。现在的稳定版内核不会忽略它，而是"
         "启动时直接崩溃（已在 sing-box 1.14.10 实测）。",
         "Map an endpoint path to a managed Shadowsocks inbound tag, "
         "or remove the ssm-api service.",
         "把一个路径映射到 managed 的 Shadowsocks 入站 tag，或删掉 "
         "ssm-api 服务。",
         '"servers": { "/": "ss-in" }', severity="error"),
    note("service/ssm-api-server-undefined",
         "SSM API server inbound does not exist",
         "SSM API 的服务器入站不存在",
         "servers maps to '{value}', which is not a defined inbound.",
         "servers 映射到「{value}」，但那不是已定义的入站。",
         "Point it at a Shadowsocks inbound tag.",
         "改成 Shadowsocks 入站的 tag。",
         '"servers": { "/": "ss-in" }', severity="error"),
    note("service/ssm-api-not-managed",
         "SSM API inbound is not managed", "SSM API 的入站没开 managed",
         "The Shadowsocks inbound for SSM API must set managed: true.",
         "给 SSM API 用的 Shadowsocks 入站必须设 managed: true。",
         "Add \"managed\": true to that inbound.",
         "给那个入站加上 \"managed\": true。",
         '"type": "shadowsocks", "managed": true', severity="error"),
    exposure("service/ssm-api-exposed", "SSM API service", "SSM API 服务",
             '"listen": "127.0.0.1", "listen_port": 8080'),
    note("service/resolved-listen", "Resolved service takes over DNS",
         "Resolved 服务会接管 DNS",
         "The resolved service pretends to be systemd-resolved; other "
         "programs will send it their DNS settings.",
         "resolved 服务会冒充 systemd-resolved；其他程序会把 DNS 设置交给它。",
         "Keep it only on Linux setups designed for it.",
         "只在为它设计好的 Linux 环境里保留。",
         '"type": "resolved", "tag": "resolved-svc"', severity="info"),

    # USB/IP + OOM-killer service internals (v0.53.0): semantics from
    # the official service pages / 1.14.10 JSON schema; every error
    # shape A/B-tested against the official sing-box 1.14.10 kernel
    # check (startup rejection = error, loads-but-broken = warn).
    enum("service/usbip-server-provider-unknown", "usbip-server provider",
         "default or dynamic",
         '"provider": "default"'),
    note("service/usbip-server-dynamic-devices",
         "Dynamic USB/IP server cannot list devices",
         "dynamic 的 USB/IP 服务器不能写 devices",
         "provider is dynamic, so devices are supplied at runtime "
         "through the API service; a devices field here is rejected "
         "as an unknown field at startup.",
         "provider 是 dynamic，设备由 API 服务在运行时提供；这里再写 "
         "devices 会被当作未知字段，启动时直接报错。",
         "Remove devices, or switch provider to default and keep "
         "the device matches.",
         "删掉 devices，或把 provider 改回 default 并保留设备匹配。",
         '"provider": "dynamic"', severity="error"),
    req("service/usbip-server-devices-required", "USB/IP server",
        "USB/IP 服务器", "devices", "devices（要导出的设备匹配）",
        '"devices": [{ "bus_id": "1-1" }]'),
    note("service/usbip-server-device-match-empty",
         "USB/IP server device match selects nothing",
         "USB/IP 服务器的设备匹配什么都没选",
         "A devices entry needs at least one of bus_id, vendor_id, "
         "product_id or serial with a non-zero value; sing-box "
         "rejects an empty match at startup.",
         "devices 里每条至少要写 bus_id、vendor_id、product_id、"
         "serial 之一且值非零；空匹配 sing-box 启动时直接报错。",
         "Give the match a bus_id, vendor/product id or serial.",
         "给这条匹配写上 bus_id、vendor/product id 或 serial。",
         '"devices": [{ "vendor_id": 3034, "product_id": 25783 }]',
         severity="error"),
    note("service/usbip-client-device-match-empty",
         "USB/IP client device match selects nothing",
         "USB/IP 客户端的设备匹配什么都没选",
         "A devices entry whose bus_id/serial are empty and whose "
         "vendor_id/product_id are zero matches nothing; sing-box "
         "rejects it at startup. (An entirely empty {} entry is "
         "different: it imports every exported device.)",
         "devices 里 bus_id/serial 为空、vendor_id/product_id 为零"
         "的条目什么都匹配不到，sing-box 启动时报错。（完全空的 {} "
         "不同：那是导入所有导出的设备。）",
         "Give the match a bus_id, vendor/product id or serial, "
         "or remove the entry.",
         "给这条匹配写上 bus_id、vendor/product id 或 serial，"
         "或删掉它。",
         '"devices": [{ "bus_id": "1-1" }]', severity="error"),
    invalid("service/usbip-device-id-invalid", "vendor_id / product_id",
            "an integer between 0 and 65535 (USB ids are 16-bit)",
            "0 到 65535 之间的整数（USB id 是 16 位）",
            '"vendor_id": 3034, "product_id": 25783'),
    exposure("service/usbip-server-exposed", "USB/IP server",
             "USB/IP 服务器",
             '"listen": "127.0.0.1", "listen_port": 3240'),
    invalid("service/usbip-server-listen-port-invalid",
            "usbip-server listen_port",
            "a port between 1 and 65535 (0 means the default 3240)",
            "1 到 65535 之间的端口（0 表示默认 3240）",
            '"listen_port": 3240'),
    invalid("service/usbip-client-server-port-invalid",
            "usbip-client server_port",
            "a port between 1 and 65535 (0 means the default 3240)",
            "1 到 65535 之间的端口（0 表示默认 3240）",
            '"server_port": 3240'),
    note("service/usbip-server-detour-undefined",
         "USB/IP server detour inbound does not exist",
         "USB/IP 服务器的 detour 入站不存在",
         "detour '{value}' is not a defined inbound tag, so "
         "exported-device connections have nowhere to go.",
         "detour「{value}」不是已定义的入站 tag，导出设备的连接"
         "无处可去。",
         "Point detour at a defined inbound tag, or remove it.",
         "把 detour 改成已定义的入站 tag，或删掉它。",
         '"detour": "mixed-in"', severity="error"),
    invalid("service/oom-killer-memory-limit-invalid",
            "oom-killer memory_limit",
            "a byte count or a size like \"50MB\" (integer plus "
            "B/KB/MB/GB/TB/PB/EB; \"50MiB\" and \"1.5GB\" are "
            "rejected)",
            "字节数，或像 \"50MB\" 这样的大小（整数加 "
            "B/KB/MB/GB/TB/PB/EB；\"50MiB\"、\"1.5GB\" 会被拒绝）",
            '"memory_limit": "50MB"'),
    invalid("service/oom-killer-safety-margin-invalid",
            "oom-killer safety_margin",
            "a byte count or a size like \"5MB\" (integer plus "
            "B/KB/MB/GB/TB/PB/EB)",
            "字节数，或像 \"5MB\" 这样的大小（整数加 "
            "B/KB/MB/GB/TB/PB/EB）",
            '"safety_margin": "5MB"'),
    invalid("service/oom-killer-interval-invalid",
            "oom-killer min_interval / max_interval",
            "a duration string like \"100ms\" or \"10s\" "
            "(0 means the default; negative values are rejected)",
            "像 \"100ms\"、\"10s\" 这样的时长字符串"
            "（0 表示默认；负数会被拒绝）",
            '"min_interval": "100ms", "max_interval": "10s"'),
    note("service/oom-killer-interval-order",
         "OOM-killer min_interval exceeds max_interval",
         "OOM-killer 的 min_interval 比 max_interval 还大",
         "min_interval is greater than max_interval; sing-box "
         "rejects this at startup.",
         "min_interval 大于 max_interval，sing-box 启动时直接报错。",
         "Make max_interval at least min_interval.",
         "让 max_interval 至少不小于 min_interval。",
         '"min_interval": "100ms", "max_interval": "10s"',
         severity="error"),
    note("service/oom-killer-margin-exceeds-limit",
         "OOM-killer safety margin eats the whole limit",
         "OOM-killer 的 safety_margin 吃掉了整个上限",
         "safety_margin is at least memory_limit, so the effective "
         "threshold is zero or below and the killer can trigger "
         "immediately and repeatedly.",
         "safety_margin 不小于 memory_limit，有效阈值变成零或负数，"
         "killer 可能立刻反复触发。",
         "Keep safety_margin well below memory_limit.",
         "让 safety_margin 明显小于 memory_limit。",
         '"memory_limit": "50MB", "safety_margin": "5MB"',
         severity="warn"),
    note("service/oom-killer-memory-limit-tiny",
         "OOM-killer memory limit is implausibly small",
         "OOM-killer 的内存上限小得不合理",
         "memory_limit is under 1MB (or negative), far below any "
         "running sing-box footprint, so the killer would reset "
         "connections constantly. 0 means the platform default.",
         "memory_limit 小于 1MB（或为负数），远低于 sing-box "
         "正常运行占用，killer 会不停重置连接。0 表示平台默认。",
         "Use a realistic limit such as \"50MB\", or 0 for the "
         "default.",
         "用现实一点的上限，如 \"50MB\"，或写 0 用默认值。",
         '"memory_limit": "50MB"', severity="warn"),
    note("service/oom-killer-duplicate",
         "More than one OOM-killer service",
         "有多个 OOM-killer 服务",
         "Several oom-killer services monitor the same process; "
         "they reset connections independently and fight each "
         "other. One is enough.",
         "多个 oom-killer 服务盯着同一个进程，各自重置连接、互相"
         "打架。一个就够了。",
         "Keep a single oom-killer service.",
         "只保留一个 oom-killer 服务。",
         '"type": "oom-killer", "memory_limit": "50MB"',
         severity="warn"),

    # ------------------------------------------------------------------ #
    # Experimental / log / ntp / certificate providers / http clients
    # ------------------------------------------------------------------ #
    note("experimental/cache-store-fakeip-without-fakeip",
         "store_fakeip without FakeIP", "没 FakeIP 却开了 store_fakeip",
         "cache_file.store_fakeip is on but no FakeIP server exists.",
         "cache_file.store_fakeip 开着，但没有 FakeIP 服务器。",
         "Add a fakeip DNS server or turn store_fakeip off.",
         "加上 fakeip DNS 服务器，或关掉 store_fakeip。",
         '"store_fakeip": false', severity="info"),
    useless("experimental/cache-disabled-with-fields", "cache_file fields",
            "cache_file.enabled is false, so they do nothing",
            "cache_file.enabled 是 false，这些字段不起作用",
            '"cache_file": { "enabled": true, "store_fakeip": true }'),
    deprecated("experimental/cache-store-rdrc-deprecated", "store_rdrc",
               "store_dns", "store_dns", '"store_dns": true',
               severity="info"),
    invalid("experimental/clash-controller-invalid", "external_controller",
            "host:port like \"127.0.0.1:9090\"",
            "像 \"127.0.0.1:9090\" 这样的 主机:端口",
            '"external_controller": "127.0.0.1:9090"'),
    note("experimental/clash-secret-weak", "Clash API secret is weak",
         "Clash API secret 太弱",
         "The Clash API secret is short or a placeholder; it is easy to "
         "guess.",
         "Clash API secret 太短或是占位值，很容易被猜出来。",
         "Use a long random secret.",
         "换成够长的随机 secret。",
         '"secret": "a-long-random-secret"', severity="warn"),
    note("experimental/clash-cors-private-network",
         "Clash API allows private-network access from websites",
         "Clash API 允许网站访问局域网",
         "access_control_allow_private_network lets public websites "
         "reach the Clash API on your LAN.",
         "access_control_allow_private_network 会让公网网站能访问你局域网里的 Clash API。",
         "Disable it unless a hosted dashboard needs it.",
         "除非托管面板需要，否则关掉。",
         '"access_control_allow_private_network": false', severity="warn"),
    note("experimental/clash-ui-download-not-https",
         "Clash UI downloads over plain HTTP", "Clash 面板用明文 HTTP 下载",
         "external_ui_download_url is not HTTPS; the dashboard code can "
         "be tampered with.",
         "external_ui_download_url 不是 HTTPS；面板代码可能被篡改。",
         "Use an https:// download URL.",
         "下载网址改用 https://。",
         '"external_ui_download_url": "https://example.com/ui.zip"',
         severity="warn"),
    deprecated("experimental/clash-legacy-cache-fields",
               "clash_api store_mode/store_selected/store_fakeip/cache_file",
               "experimental.cache_file", "experimental.cache_file",
               '"cache_file": { "enabled": true }', severity="info"),
    exposure("experimental/v2ray-api-exposed", "V2Ray API", "V2Ray API",
             '"listen": "127.0.0.1:8080"'),
    note("experimental/v2ray-stats-ref-undefined",
         "V2Ray stats reference does not exist",
         "V2Ray 统计引用不存在",
         "stats references '{value}', which is not a defined "
         "inbound/outbound tag.",
         "stats 引用了「{value}」，但那不是已定义的入站/出站 tag。",
         "Fix the tag or remove it from stats.",
         "把 tag 改对，或从 stats 里删掉。",
         '"stats": { "inbounds": ["mixed-in"] }', severity="warn"),
    enum("log/level-unknown", "log.level",
         "trace, debug, info, warn, warning, error, fatal or panic "
         "(exact lowercase)",
         '"log": { "level": "info" }'),
    note("log/output-in-temp", "Log file lives in a temp folder",
         "日志文件放在临时文件夹",
         "log.output is under a temp directory; logs vanish on reboot.",
         "log.output 在临时目录下；重启后日志就没了。",
         "Write logs to a persistent path.",
         "把日志写到持久保存的路径。",
         '"output": "sing-box.log"', severity="info"),
    req("ntp/server-required", "NTP", "NTP", "server", "server（时间服务器）",
        '"ntp": { "enabled": true, "server": "time.apple.com" }'),
    invalid("ntp/server-port-invalid", "NTP server_port",
            "a port between 1 and 65535", "1 到 65535 之间的端口",
            '"server_port": 123'),
    invalid("ntp/interval-invalid", "NTP interval",
            "a duration like \"30m\"", "像 \"30m\" 这样的时长",
            '"interval": "30m"'),
    note("ntp/detour-undefined", "NTP detour does not exist",
         "NTP detour 不存在",
         "ntp.detour '{value}' is not a defined outbound tag.",
         "ntp.detour「{value}」不是已定义的出站 tag。",
         "Point it at an existing outbound.",
         "改成已存在的出站。",
         '"detour": "direct"', severity="error"),
    note("ntp/write-to-system", "NTP writes to the system clock",
         "NTP 会改系统时钟",
         "write_to_system changes the OS clock; it needs privileges and "
         "can surprise other programs.",
         "write_to_system 会改操作系统时钟；需要权限，也可能让其他程序措手不及。",
         "Keep it only if sing-box should own time sync.",
         "只有想让 sing-box 管时间同步时才保留。",
         '"write_to_system": false', severity="info"),
    enum("certificate/provider-type-unknown", "certificate provider type",
         "acme, cloudflare-origin-ca or tailscale",
         '"type": "acme"'),
    req("certificate/acme-domain-required", "ACME provider", "ACME 提供者",
        "domain", "domain（证书域名）", '"domain": ["example.com"]'),
    note("certificate/acme-email-missing", "ACME has no email",
         "ACME 没写邮箱",
         "Without an email, the CA cannot warn you about expiry or "
         "account problems.",
         "没写邮箱，CA 没法通知你证书到期或账号问题。",
         "Add your email for ACME account notices.",
         "加上邮箱接收 ACME 账号通知。",
         '"email": "you@example.com"', severity="info"),
    req("certificate/cloudflare-domain-required", "Cloudflare Origin CA",
        "Cloudflare Origin CA", "domain", "domain（证书域名）",
        '"domain": ["example.com"]'),
    conflict("certificate/cloudflare-token-conflict", "api_token",
             "origin_ca_key", '"api_token": "cloudflare-api-token"'),
    note("certificate/cloudflare-no-credential",
         "Cloudflare Origin CA has no credential",
         "Cloudflare Origin CA 没凭据",
         "Neither api_token nor origin_ca_key is set, so no certificate "
         "can be issued.",
         "api_token 和 origin_ca_key 都没写，签不了证书。",
         "Set api_token (Zone SSL Edit) or origin_ca_key.",
         "写上 api_token（Zone SSL Edit 权限）或 origin_ca_key。",
         '"api_token": "cloudflare-api-token"', severity="error"),
    enum("certificate/cloudflare-request-type-unknown",
         "Cloudflare request_type", "origin-rsa or origin-ecc",
         '"request_type": "origin-ecc"'),
    enum("certificate/cloudflare-validity-unknown",
         "Cloudflare requested_validity",
         "7, 30, 90, 365, 730, 1095 or 5475 (days)",
         '"requested_validity": 365'),
    note("certificate/tailscale-endpoint-undefined",
         "Tailscale certificate endpoint does not exist",
         "Tailscale 证书的 endpoint 不存在",
         "endpoint '{value}' is not a defined Tailscale endpoint.",
         "endpoint「{value}」不是已定义的 Tailscale endpoint。",
         "Define the endpoint or fix the tag.",
         "定义这个 endpoint，或把 tag 改对。",
         '"endpoint": "ts-ep"', severity="error"),
    note("certificate/http-client-undefined",
         "Certificate provider http_client does not exist",
         "证书提供者的 http_client 不存在",
         "http_client '{value}' is not a defined http_clients tag.",
         "http_client「{value}」不是已定义的 http_clients tag。",
         "Define it under http_clients or fix the tag.",
         "在 http_clients 里定义它，或把 tag 改对。",
         '"http_client": "my-client"', severity="error"),
    enum("http-client/engine-unknown", "http client engine",
         "go or apple", '"engine": "go"', severity="warn"),
    enum("http-client/version-unknown", "http client version", "1, 2 or 3",
         '"version": 2'),
    invalid("http-client/headers-invalid", "http client headers",
            "an object of string values", "值都是字符串的对象",
            '"headers": { "User-Agent": "sing-box" }'),
    note("config/unused-outbound", "Outbound is never used",
         "出站从来没被用过",
         "Outbound '{tag}' is not referenced by route rules, groups, "
         "detours or DNS; it is dead weight (fine on servers).",
         "出站「{tag}」没被路由规则、节点组、detour 或 DNS 引用；它是闲置的（服务端配置可以不管）。",
         "Remove it, or reference it from a rule/group.",
         "删掉它，或在规则/组里引用它。",
         '{ "domain_suffix": [".cn"], "outbound": "direct" }',
         severity="info"),
    note("config/unused-dns-server", "DNS server is never used",
         "DNS 服务器从来没被用过",
         "DNS server '{tag}' is not dns.final and no rule uses it.",
         "DNS 服务器「{tag}」不是 dns.final，也没有规则用它。",
         "Remove it, or route some queries to it.",
         "删掉它，或把一些查询路由给它。",
         '{ "domain_suffix": [".cn"], "server": "dns-local" }',
         severity="info"),
    note("config/unused-rule-set", "Rule-set is never used",
         "规则集从来没被用过",
         "Rule-set '{tag}' is defined but no route/DNS rule references "
         "it; remote ones still download.",
         "规则集「{tag}」定义了但没有路由/DNS 规则引用它；远程的还会白白下载。",
         "Reference it from a rule, or remove it.",
         "在规则里引用它，或删掉它。",
         '{ "rule_set": ["geoip-cn"], "outbound": "direct" }',
         severity="info"),
    note("route/final-block", "Default route blocks everything",
         "默认路由把一切都拦了",
         "route.final points at a block outbound, so unmatched traffic "
         "is dropped.",
         "route.final 指向 block 出站，没匹配到的流量会被丢弃。",
         "Point final at your proxy selector unless blocking is intended.",
         "除非就是想拦截，否则 final 改成你的代理组。",
         '"final": "proxy"', severity="warn"),
]

DEFS += [
    invalid("dns/invalid-cidr", "DNS rule ip_cidr",
            "a CIDR range like \"192.168.0.0/16\" (bare IPs and IPv6 "
            "zones load; netmask form and leading-zero prefix bits "
            "like /024 are rejected by sing-box)",
            "像 \"192.168.0.0/16\" 这样的 CIDR 网段（裸 IP 和 IPv6 zone "
            "可以加载；掩码写法和 /024 这类前导零前缀会被 sing-box 拒绝）",
            '"ip_cidr": ["192.168.0.0/16"]'),
    invalid("fakeip/range-invalid", "FakeIP range",
            "a CIDR range like \"198.18.0.0/15\"",
            "像 \"198.18.0.0/15\" 这样的 CIDR 网段",
            '"inet4_range": "198.18.0.0/15"'),
]

DEFS += [
    req("inbound/hysteria2-obfs-password-required", "Hysteria2 obfs",
        "Hysteria2 obfs", "password", "password（混淆密码）",
        '"obfs": { "type": "salamander", "password": "secret" }'),
    invalid("inbound/tun-mac-invalid", "TUN MAC address",
            "a MAC like \"aa:bb:cc:dd:ee:ff\" (hyphen/dot/bare hex "
            "and EUI-64 also parse at load; padding refuses start)",
            "像 \"aa:bb:cc:dd:ee:ff\" 这样的 MAC 地址（连字符/点分/裸十六进制和 EUI-64 加载时也能解析，首尾空格会拒绝启动）",
            '"include_mac_address": ["aa:bb:cc:dd:ee:ff"]'),
    invalid("tls/reality-private-key-malformed", "Reality private_key",
            "a 43-character base64url X25519 key",
            "43 字符的 base64url X25519 密钥",
            '"private_key": "generated-by-sing-box"'),
]


# Coverage pass 2026-12-14 (official docs crawl): $schema, endpoint-
# backed DNS servers (openvpn/openconnect/ikev2), DNS evaluate /
# match_response semantics (1.14+), Hysteria Realm service + realm
# inbound/outbound fields, OpenVPN/OpenConnect endpoint basics.
DEFS += [
    invalid("config/schema-not-string", "$schema",
            "a string URL to the JSON schema",
            "指向 JSON schema 的字符串 URL",
            '"$schema": "https://sing-box.sagernet.org/schema.json"'),
    req("dns/endpoint-server-endpoint-required", "DNS server",
        "DNS 服务器", "endpoint", "endpoint（端点 tag）",
        '"type": "openvpn", "endpoint": "tunnel-out"'),
    invalid("dns/endpoint-server-endpoint-undefined", "endpoint",
            "the tag of a defined endpoint",
            "一个已定义端点的 tag",
            '"endpoint": "tunnel-out"'),
    invalid("dns/endpoint-server-accept-type",
            "accept_default_resolvers / accept_search_domain",
            "true or false", "true 或 false",
            '"accept_default_resolvers": true'),
    req("dns/rule-evaluate-no-server", "DNS evaluate rule",
        "DNS evaluate 规则", "server", "server（DNS 服务器 tag）",
        '"action": "evaluate", "server": "remote"'),
    invalid("dns/rule-evaluate-server-undefined", "server",
            "the tag of a defined DNS server",
            "一个已定义 DNS 服务器的 tag",
            '"action": "evaluate", "server": "remote"'),
    note("dns/match-response-without-evaluate",
         "match_response without a preceding evaluate",
         "match_response 前面没有 evaluate",
         "This rule matches on the DNS response (match_response), but "
         "no earlier rule evaluates a response with that tag, so "
         "sing-box refuses to start (measured on sing-box 1.14.10: "
         "response-based matching requires a preceding evaluate "
         "action / undefined evaluate tag).",
         "这条规则按 DNS 响应匹配（match_response），但前面没有规则"
         "用这个 tag evaluate 出响应，sing-box 会拒绝启动"
         "（已在 sing-box 1.14.10 实测）。",
         "Add an earlier rule with action evaluate for the same "
         "domains (with the same tag when match_response names "
         "one), or drop match_response.",
         "在前面加一条同域名的 evaluate 规则（match_response 写了 "
         "tag 时，evaluate 也要用同一个 tag），或去掉 match_response。",
         '"action": "evaluate", "server": "remote"',
         severity="error"),
    note("dns/response-match-without-match-response",
         "response_* fields without match_response",
         "response_* 字段没有配 match_response",
         "response_rcode / response_answer / response_ns / "
         "response_extra only take effect when match_response is true.",
         "response_rcode / response_answer / response_ns / "
         "response_extra 只有在 match_response 为 true 时才生效。",
         "Set match_response to true (with a preceding evaluate rule) "
         "or remove the response_* fields.",
         "把 match_response 设为 true（并配前置 evaluate 规则），"
         "或删掉 response_* 字段。",
         '"match_response": true, "response_rcode": "NOERROR"',
         severity="warn"),
    note("dns/rule-action-field-misplaced",
         "DNS rule field belongs to a different action",
         "DNS 规则字段写到了不属于它的 action 上",
         "{field} does not belong to a DNS rule with action "
         "{value}. Current sing-box strict decoding rejects it "
         "as an unknown field, so the config does not start "
         "(field sets from the official DNS rule-action page, "
         "measured on sing-box 1.14.10).",
         "{field} 不属于 action 为 {value} 的 DNS 规则。新版 "
         "sing-box 的严格解码会把它当未知字段拒绝，配置起不来"
         "（字段集按官方 DNS rule-action 页，已在 sing-box "
         "1.14.10 实测）。",
         "Remove {field} from this rule, or change the action "
         "to the one that owns {field}.",
         "删掉这条规则里的 {field}，或把 action 改成拥有 "
         "{field} 的那个。",
         '{ "query_type": ["HTTPS"], "action": "reject" }',
         severity="error"),
    note("route/rule-action-field-misplaced",
         "Route rule field belongs to a different action",
         "路由规则字段写到了不属于它的 action 上",
         "{field} does not belong to a route rule with action "
         "{value}. Current sing-box strict decoding rejects it "
         "as an unknown field, so the config does not start "
         "(field sets from the official route rule-action page, "
         "measured on sing-box 1.14.10).",
         "{field} 不属于 action 为 {value} 的路由规则。新版 "
         "sing-box 的严格解码会把它当未知字段拒绝，配置起不来"
         "（字段集按官方 route rule-action 页，已在 sing-box "
         "1.14.10 实测）。",
         "Remove {field} from this rule, or change the action "
         "to the one that owns {field}.",
         "删掉这条规则里的 {field}，或把 action 改成拥有 "
         "{field} 的那个。",
         '{ "port": [853], "action": "reject" }',
         severity="error"),
    note("dns/rule-action-in-nested-rule",
         "Action fields inside a logical DNS sub-rule",
         "逻辑 DNS 子规则里写了 action 字段",
         "Logical sub-rules only match; the action and its "
         "fields belong on the outer rule. sing-box rejects "
         "action fields in nested DNS rules at startup "
         "(measured on sing-box 1.14.10).",
         "逻辑子规则只负责匹配，action 和它的字段要写在外层"
         "规则上。sing-box 启动时会拒绝嵌套 DNS 规则里的 "
         "action 字段（已在 sing-box 1.14.10 实测）。",
         "Move action and its fields to the outer logical rule; "
         "keep only match fields in sub-rules.",
         "把 action 和它的字段移到外层逻辑规则上，子规则只留"
         "匹配字段。",
         '{ "type": "logical", "mode": "and", "rules": '
         '[{ "domain": ["example.com"] }], "action": "reject" }',
         severity="error"),
    note("route/rule-action-in-nested-rule",
         "Action fields inside a logical route sub-rule",
         "逻辑路由子规则里写了 action 字段",
         "Logical sub-rules only match; the action and its "
         "fields belong on the outer rule. sing-box rejects "
         "action fields in nested route rules at startup "
         "(measured on sing-box 1.14.10).",
         "逻辑子规则只负责匹配，action 和它的字段要写在外层"
         "规则上。sing-box 启动时会拒绝嵌套路由规则里的 "
         "action 字段（已在 sing-box 1.14.10 实测）。",
         "Move action and its fields to the outer logical rule; "
         "keep only match fields in sub-rules.",
         "把 action 和它的字段移到外层逻辑规则上，子规则只留"
         "匹配字段。",
         '{ "type": "logical", "mode": "and", "rules": '
         '[{ "port": [853] }], "action": "reject" }',
         severity="error"),
    note("service/removed-type",
         "Service type removed in sing-box 1.14.10",
         "该 service 类型已在 sing-box 1.14.10 删除",
         "Service type {value} was removed in sing-box 1.14.10; "
         "the kernel rejects the config at startup with an "
         "explicit removed message (measured locally).",
         "service 类型 {value} 已在 sing-box 1.14.10 删除；"
         "内核启动时会明确报 removed 并拒绝配置（已本地实测）。",
         "Remove this service, or stay on a sing-box version "
         "before 1.14.10 if you still need it.",
         "删掉这个 service；如果还要用，就先不要升级到 "
         "sing-box 1.14.10。",
         '{ "type": "api", "tag": "api" }',
         severity="error"),
    note("dns/rule-preferred-by-undefined",
         "preferred_by names a missing DNS server",
         "preferred_by 指向不存在的 DNS 服务器",
         "preferred_by '{value}' is not a defined DNS server "
         "tag. sing-box check accepts this, but startup fails "
         "when the DNS router initialises (external report "
         "sing-box#4792; check-pass measured on 1.14.10).",
         "preferred_by「{value}」不是已定义的 DNS 服务器 tag。"
         "sing-box check 能通过，但 DNS 路由初始化时启动失败"
         "（外部报告 sing-box#4792；check 通过已在 1.14.10 实测）。",
         "Point preferred_by at a tag from dns.servers.",
         "把 preferred_by 改成 dns.servers 里存在的 tag。",
         '"preferred_by": "remote", "action": "route", '
         '"server": "remote"',
         severity="error"),
    note("dns/strategy-legacy-incompatible",
         "Legacy strategy combined with new DNS features",
         "旧 strategy 与新 DNS 功能混用",
         "The legacy DNS rule strategy option (deprecated in "
         "sing-box 1.14.0, removed in 1.16.0) cannot be combined "
         "with evaluate, match_response, ip_version or query_type "
         "in the same DNS configuration; sing-box rejects the "
         "config at startup (official migration page; measured "
         "on sing-box 1.14.10).",
         "旧的 DNS 规则 strategy 选项（sing-box 1.14.0 起废弃、"
         "1.16.0 删除）不能与 evaluate、match_response、"
         "ip_version 或 query_type 出现在同一份 DNS 配置里；"
         "sing-box 启动时会拒绝（官方迁移页；已在 1.14.10 实测）。",
         "Remove strategy and migrate address filtering to "
         "evaluate + match_response.",
         "删掉 strategy，把地址过滤迁移到 evaluate + "
         "match_response。",
         '{ "domain": ["example.com"], "action": "evaluate", '
         '"server": "remote" }',
         severity="error"),
    note("dns/race-invalid",
         "race needs match_response and a final action",
         "race 需要 match_response 和最终 action",
         "race only works on a final DNS action (route, respond, "
         "reject or predefined) together with match_response; "
         "otherwise sing-box rejects the config at startup "
         "(measured on sing-box 1.14.10).",
         "race 只能用在最终 DNS action（route、respond、reject "
         "或 predefined）上，并且要配 match_response；否则 "
         "sing-box 启动时会拒绝配置（已在 1.14.10 实测）。",
         "Add match_response with a preceding evaluate rule, or "
         "remove race.",
         "加上 match_response 并配前置 evaluate 规则，或删掉 race。",
         '"match_response": true, "race": true, "action": "reject"',
         severity="error"),
    note("dns/respond-without-evaluate",
         "respond without a preceding evaluate",
         "respond 前面没有 evaluate",
         "The respond action returns the response saved by an "
         "earlier evaluate rule, but no earlier rule evaluates "
         "one, so sing-box refuses to start (measured on "
         "sing-box 1.14.10).",
         "respond 动作返回前面 evaluate 规则保存的响应，但前面"
         "没有规则 evaluate，sing-box 会拒绝启动（已在 "
         "1.14.10 实测）。",
         "Add an earlier evaluate rule for the same domains, or "
         "change this action to route/reject.",
         "在前面加一条同域名的 evaluate 规则，或把这个 action "
         "改成 route/reject。",
         '{ "domain": ["example.com"], "action": "evaluate", '
         '"server": "remote" }',
         severity="error"),
    req("service/hysteria-realm-users-required", "Hysteria Realm service",
        "Hysteria Realm 服务", "users", "users（用户列表）",
        '"users": [{ "name": "alice", "token": "secret-token" }]'),
    req("service/hysteria-realm-user-name-required", "Realm user",
        "Realm 用户", "name", "name（用户名）",
        '"users": [{ "name": "alice", "token": "secret-token" }]'),
    req("service/hysteria-realm-user-token-required", "Realm user",
        "Realm 用户", "token", "token（令牌）",
        '"users": [{ "name": "alice", "token": "secret-token" }]'),
    req("realm/server-url-required", "Hysteria2 realm",
        "Hysteria2 realm", "server_url", "server_url（realm 服务地址）",
        '"realm": { "server_url": "https://realm.example.com", '
        '"realm_id": "my-realm" }'),
    req("realm/realm-id-required", "Hysteria2 realm",
        "Hysteria2 realm", "realm_id", "realm_id（realm 标识）",
        '"realm": { "server_url": "https://realm.example.com", '
        '"realm_id": "my-realm" }'),
    enum("realm/ip-version-invalid", "realm ip_version", "4, 6",
         '"ip_version": 4'),
    conflict("realm/conflicts-with-server", "realm",
             "server / server_port / server_ports",
             '"realm": { "server_url": "https://realm.example.com", '
             '"realm_id": "my-realm" }'),
    invalid("realm/stun-servers-invalid", "realm stun_servers",
            "a list of host:port STUN servers",
            "host:port 形式的 STUN 服务器列表",
            '"stun_servers": ["stun.example.com:3478"]'),
    enum("endpoint/openvpn-mode-unknown", "OpenVPN mode",
         "tls, static_key", '"mode": "tls"', severity="warn"),
    req("endpoint/openvpn-server-required", "OpenVPN endpoint",
        "OpenVPN 端点", "server", "server（服务器地址）",
        '"type": "openvpn-client", "server": "server.example.com"',
        severity="warn"),
    enum("endpoint/openconnect-flavor-unknown", "OpenConnect flavor",
         "anyconnect, gp, fortinet, f5, pulse, nc",
         '"flavor": "anyconnect"', severity="warn"),
    req("endpoint/openconnect-server-required", "OpenConnect endpoint",
        "OpenConnect 端点", "server", "server（HTTPS 服务器地址）",
        '"type": "openconnect", "server": "https://server.example.com"',
        severity="warn"),
    invalid("endpoint/openconnect-server-not-https", "server",
            "an https:// URL", "https:// 开头的 URL",
            '"server": "https://server.example.com"', severity="warn"),
    # OpenVPN / OpenConnect endpoint internals (v0.52.0): semantics from
    # the official endpoint pages, each shape A/B-tested against the
    # official sing-box 1.14.10 kernel check (startup rejection =
    # error; silently ignored / runtime-only failure = warn).
    conflict("endpoint/openvpn-server-servers-conflict", "server",
             "servers",
             '"servers": [{ "server": "server.example.com", '
             '"server_port": 1194 }]', severity="error"),
    req("endpoint/openvpn-server-port-required", "OpenVPN client",
        "OpenVPN 客户端", "server_port", "server_port（服务器端口）",
        '"server": "server.example.com", "server_port": 1194'),
    note("endpoint/openvpn-servers-entry-invalid",
         "OpenVPN servers entry is incomplete",
         "OpenVPN servers 条目不完整",
         "A servers entry is missing its server address or a valid "
         "server_port; sing-box rejects the endpoint at startup.",
         "servers 里有一条缺服务器地址或有效的 server_port，"
         "sing-box 启动时会直接拒绝。",
         "Give every servers entry both server and server_port.",
         "给 servers 每条都写上 server 和 server_port。",
         '"servers": [{ "server": "server.example.com", '
         '"server_port": 1194 }]', severity="error"),
    enum("endpoint/openvpn-network-unknown", "OpenVPN network",
         "udp, tcp", '"network": "udp"'),
    enum("endpoint/openvpn-topology-unknown", "OpenVPN topology",
         "subnet, p2p, net30", '"topology": "subnet"'),
    enum("endpoint/openvpn-auth-retry-unknown", "OpenVPN auth_retry",
         "none, nointeract, interact", '"auth_retry": "none"'),
    enum("endpoint/openvpn-compression-unknown", "OpenVPN compression",
         "none, no, lz4, lz4-v2, stub, stub-v2, disabled, off",
         '"compression": "none"'),
    req("endpoint/openvpn-tls-required", "OpenVPN client (tls mode)",
        "OpenVPN 客户端（tls 模式）", "tls", "tls（控制通道 TLS）",
        '"tls": { "certificate_path": "ca.pem" }'),
    note("endpoint/openvpn-tls-ca-required",
         "OpenVPN client TLS has no CA or fingerprint",
         "OpenVPN 客户端 TLS 没写 CA 或指纹",
         "In tls mode the client must pin how the server certificate "
         "is verified: tls.certificate / certificate_path (the CA) or "
         "tls.peer_fingerprint. Without one sing-box refuses to start.",
         "tls 模式下客户端必须写明怎么验证服务器证书："
         "tls.certificate / certificate_path（CA）或 "
         "tls.peer_fingerprint。都不写 sing-box 起不来。",
         "Add the CA certificate or the server peer_fingerprint.",
         "补上 CA 证书，或服务器的 peer_fingerprint。",
         '"tls": { "certificate_path": "ca.pem" }', severity="error"),
    note("endpoint/openvpn-static-key-required",
         "OpenVPN static_key mode has no static key",
         "OpenVPN static_key 模式没写静态密钥",
         "static_key mode requires static_key or static_key_path; "
         "sing-box refuses to start without one.",
         "static_key 模式必须写 static_key 或 static_key_path，"
         "不写 sing-box 起不来。",
         "Add static_key_path pointing at the shared static key file.",
         "补上 static_key_path，指向双方共用的静态密钥文件。",
         '"static_key_path": "static.key"', severity="error"),
    conflict("endpoint/openvpn-static-key-conflict", "static_key",
             "static_key_path", '"static_key_path": "static.key"',
             severity="error"),
    req("endpoint/openvpn-static-address-required",
        "OpenVPN client (static_key mode)",
        "OpenVPN 客户端（static_key 模式）", "address",
        "address（隧道内地址）", '"address": ["10.8.0.2/24"]'),
    note("endpoint/openvpn-static-peer-address-required",
         "OpenVPN static_key tunnel peer address is missing",
         "OpenVPN static_key 隧道对端地址没写",
         "In static_key mode an IPv4 address needs peer_address and "
         "an IPv6 address needs peer_address_ipv6 (the tunnel peer / "
         "gateway); sing-box refuses to start without it.",
         "static_key 模式下，IPv4 address 需要 peer_address，"
         "IPv6 address 需要 peer_address_ipv6（隧道对端/网关），"
         "不写 sing-box 起不来。",
         "Add peer_address (and peer_address_ipv6 for IPv6).",
         "补上 peer_address（IPv6 再补 peer_address_ipv6）。",
         '"peer_address": "10.8.0.1"', severity="error"),
    note("endpoint/openvpn-static-username-unsupported",
         "Username/password is not supported in static_key mode",
         "static_key 模式不支持用户名/密码",
         "username/password authentication only exists in tls mode; "
         "setting it in static_key mode makes sing-box refuse to start.",
         "用户名/密码认证只在 tls 模式有；在 static_key 模式写了，"
         "sing-box 会拒绝启动。",
         "Remove username/password, or switch to tls mode.",
         "删掉 username/password，或改用 tls 模式。",
         '"mode": "tls", "username": "alice"', severity="error"),
    enum("endpoint/openvpn-key-direction-unknown",
         "OpenVPN key_direction", "server, client",
         '"key_direction": "client"'),
    note("endpoint/openvpn-tls-in-static-key",
         "tls options are not supported in static_key mode",
         "static_key 模式不支持 tls 选项",
         "static_key mode has no TLS control channel; a tls object "
         "there makes sing-box refuse to start.",
         "static_key 模式没有 TLS 控制通道；在那里写 tls 对象，"
         "sing-box 会拒绝启动。",
         "Remove the tls object, or switch to tls mode.",
         "删掉 tls 对象，或改用 tls 模式。",
         '"mode": "static_key", "static_key_path": "static.key"',
         severity="error"),
    note("endpoint/openvpn-cipher-in-tls-mode",
         "cipher is only supported in static_key mode",
         "cipher 只在 static_key 模式可用",
         "In tls mode the data-channel ciphers are negotiated via "
         "data_ciphers; a plain cipher field makes the client refuse "
         "to start.",
         "tls 模式下数据通道密码由 data_ciphers 协商；"
         "写平铺的 cipher 会让客户端拒绝启动。",
         "Use data_ciphers in tls mode; keep cipher for static_key.",
         "tls 模式改用 data_ciphers；cipher 留给 static_key 模式。",
         '"data_ciphers": ["AES-256-GCM"]', severity="error"),
    note("endpoint/openvpn-username-password-incomplete",
         "Only one of username/password is set",
         "username/password 只写了一个",
         "Username/password authentication needs both halves; with "
         "only one set the login cannot succeed as written.",
         "用户名/密码认证两个都要写；只写一个，按现在的写法登录不了。",
         "Set both username and password, or remove both.",
         "username 和 password 都写上，或都删掉。",
         '"username": "alice", "password": "secret"',
         severity="warn"),
    req("endpoint/openvpn-server-address-required", "OpenVPN server",
        "OpenVPN 服务器", "address", "address（隧道地址池）",
        '"address": ["10.8.0.1/24"]'),
    note("endpoint/openvpn-address-multiple-pools",
         "OpenVPN server has multiple address pools of one family",
         "OpenVPN 服务器同族地址池写了多个",
         "The server supports at most one IPv4 and one IPv6 address "
         "prefix; more of the same family makes sing-box refuse to "
         "start.",
         "服务器最多支持一个 IPv4 和一个 IPv6 地址前缀；"
         "同族写多了 sing-box 会拒绝启动。",
         "Keep one IPv4 prefix and at most one IPv6 prefix.",
         "只保留一个 IPv4 前缀，IPv6 最多一个。",
         '"address": ["10.8.0.1/24", "fd00::1/64"]',
         severity="error"),
    invalid("endpoint/openvpn-address-invalid", "OpenVPN address",
            "a CIDR prefix like \"10.8.0.1/24\"",
            "像 \"10.8.0.1/24\" 这样的 CIDR 前缀",
            '"address": ["10.8.0.1/24"]'),
    note("endpoint/openvpn-users-in-static-key",
         "User authentication is not supported in static_key mode",
         "static_key 模式不支持用户认证",
         "A static_key server serves one peer with the shared key; "
         "a users list there makes sing-box refuse to start.",
         "static_key 服务器只用共用密钥服务一个对端；"
         "在那里写 users 列表，sing-box 会拒绝启动。",
         "Remove users, or switch to tls mode for user logins.",
         "删掉 users，或改用 tls 模式做用户登录。",
         '"mode": "tls", "users": [{ "username": "alice", '
         '"password": "secret" }]', severity="error"),
    note("endpoint/openvpn-push-in-static-key",
         "Push options are not supported in static_key mode",
         "static_key 模式不支持 push 选项",
         "Routes/DNS can only be pushed in tls mode; push options "
         "in static_key mode make sing-box refuse to start.",
         "路由/DNS 只能在 tls 模式下发；static_key 模式写 push，"
         "sing-box 会拒绝启动。",
         "Remove push, or switch to tls mode.",
         "删掉 push，或改用 tls 模式。",
         '"mode": "tls", "push": { "dns": ["1.1.1.1"] }',
         severity="error"),
    note("endpoint/openvpn-static-remote-required",
         "UDP static_key server needs a fixed remote peer",
         "UDP static_key 服务器需要固定对端",
         "A UDP static_key server only answers one fixed peer: "
         "remote (remote_address in newer versions) and remote_port "
         "are required, otherwise sing-box refuses to start.",
         "UDP static_key 服务器只应答一个固定对端：必须写 remote"
         "（新版叫 remote_address）和 remote_port，"
         "不写 sing-box 起不来。",
         "Add remote and remote_port of the single peer.",
         "补上那个唯一对端的 remote 和 remote_port。",
         '"remote": "203.0.113.10", "remote_port": 1194',
         severity="error"),
    note("endpoint/openvpn-server-tls-certificate-required",
         "OpenVPN server TLS has no certificate",
         "OpenVPN 服务器 TLS 没写证书",
         "In tls mode the server needs tls.certificate or "
         "tls.certificate_path; sing-box refuses to start without one.",
         "tls 模式下服务器需要 tls.certificate 或 "
         "tls.certificate_path，不写 sing-box 起不来。",
         "Add the server certificate (content or path).",
         "补上服务器证书（内容或路径）。",
         '"tls": { "certificate_path": "server.pem", '
         '"key_path": "server.key" }', severity="error"),
    note("endpoint/openvpn-server-tls-key-required",
         "OpenVPN server TLS has no private key",
         "OpenVPN 服务器 TLS 没写私钥",
         "In tls mode the server needs tls.key or tls.key_path; "
         "sing-box refuses to start without one.",
         "tls 模式下服务器需要 tls.key 或 tls.key_path，"
         "不写 sing-box 起不来。",
         "Add the server private key (content or path).",
         "补上服务器私钥（内容或路径）。",
         '"tls": { "certificate_path": "server.pem", '
         '"key_path": "server.key" }', severity="error"),
    note("endpoint/openvpn-server-tls-material-conflict",
         "Certificate/key content and path are both set",
         "证书/私钥的内容和路径同时写了",
         "tls.certificate conflicts with tls.certificate_path, and "
         "tls.key conflicts with tls.key_path; sing-box refuses to "
         "start when both forms are set.",
         "tls.certificate 和 tls.certificate_path 冲突，tls.key 和 "
         "tls.key_path 也冲突；两种形式同时写 sing-box 会拒绝启动。",
         "Keep only the content form or only the path form.",
         "只保留内容形式，或只保留路径形式。",
         '"tls": { "certificate_path": "server.pem", '
         '"key_path": "server.key" }', severity="error"),
    enum("endpoint/openvpn-verify-client-certificate-unknown",
         "OpenVPN tls.verify_client_certificate",
         "require, optional, none",
         '"verify_client_certificate": "require"'),
    note("endpoint/openvpn-user-credentials-incomplete",
         "OpenVPN user is missing username or password",
         "OpenVPN 用户缺用户名或密码",
         "A users entry without both username and password can "
         "never log in as written.",
         "users 里有一条缺 username 或 password，"
         "按现在的写法永远登录不了。",
         "Give every user both username and password.",
         "给每个用户都写上 username 和 password。",
         '"users": [{ "username": "alice", "password": "secret" }]',
         severity="warn"),
    note("endpoint/openvpn-max-clients-static-key",
         "max_clients above 1 has no effect in static_key mode",
         "static_key 模式下 max_clients 大于 1 不起作用",
         "A static_key server serves exactly one peer, so "
         "max_clients must be 0 or 1; a larger value is silently "
         "ignored and does not allow more clients.",
         "static_key 服务器只服务一个对端，max_clients 只能是 0 或 1；"
         "写得更大会被悄悄忽略，并不能多接客户端。",
         "Remove max_clients, or use tls mode for many clients.",
         "删掉 max_clients，或改用 tls 模式接多个客户端。",
         '"max_clients": 1', severity="warn"),
    invalid("endpoint/openvpn-push-routes-invalid", "push.routes",
            "CIDR prefixes like \"192.168.1.0/24\"",
            "像 \"192.168.1.0/24\" 这样的 CIDR 前缀",
            '"push": { "routes": ["192.168.1.0/24"] }'),
    invalid("endpoint/openvpn-push-dns-invalid", "push.dns",
            "IP addresses like \"1.1.1.1\"",
            "像 \"1.1.1.1\" 这样的 IP 地址",
            '"push": { "dns": ["1.1.1.1"] }'),
    note("endpoint/openconnect-server-url-parts",
         "OpenConnect server URL has unsupported parts",
         "OpenConnect 服务器 URL 带了不支持的部分",
         "The server value must be an HTTPS host (scheme optional, "
         "path allowed); URL user information, queries and fragments "
         "are not supported and sing-box refuses to start.",
         "server 只能是 HTTPS 主机（可以不写 scheme，可以带路径）；"
         "URL 里的用户信息、查询串和片段都不支持，"
         "sing-box 会拒绝启动。",
         "Write just the host (and optional group path).",
         "只写主机（最多再带分组路径）。",
         '"server": "vpn.example.com/group"', severity="error"),
    req("endpoint/openconnect-token-mode-required",
        "OpenConnect token", "OpenConnect token", "token.mode",
        "token.mode（令牌模式）",
        '"token": { "mode": "totp", "secret_path": "token.txt" }'),
    enum("endpoint/openconnect-token-mode-unknown",
         "OpenConnect token.mode", "totp, hotp, stoken, oidc",
         '"token": { "mode": "totp", "secret_path": "token.txt" }'),
    note("endpoint/openconnect-token-secret-required",
         "OpenConnect token has no secret",
         "OpenConnect token 没写 secret",
         "A token block needs token.secret or token.secret_path; "
         "sing-box refuses to start without one.",
         "token 块需要 token.secret 或 token.secret_path，"
         "不写 sing-box 起不来。",
         "Add secret_path pointing at the token secret file.",
         "补上 secret_path，指向令牌密钥文件。",
         '"token": { "mode": "totp", "secret_path": "token.txt" }',
         severity="error"),
    conflict("endpoint/openconnect-token-secret-conflict",
             "token.secret", "token.secret_path",
             '"token": { "mode": "totp", '
             '"secret_path": "token.txt" }', severity="error"),
]

# code -> definition (codes are unique; enforced by tests)
BY_CODE = {d.code: d for d in DEFS}
