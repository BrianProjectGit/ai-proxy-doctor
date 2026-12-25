"""Community-pitfall checks (docs/COMMUNITY-PITFALLS.md).

Cross-field misconfigurations harvested from real community reports
(Reddit via Arctic Shift, GitHub issues/discussions and the guides that
summarise them). Each check here was verified NOT to duplicate an
existing code before being added. Wording lives in DEFS (en + zh,
beginner style); the functions only decide whether a check fires.
Details passed to the caller must never contain secrets.
"""

from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import urlparse

from .determinism import (is_ascii_digits, is_global_net,
                          is_loopback_ip)

# code -> (severity, title, zh_title, problem, zh_problem, fix, zh_fix, example)
DEFS: dict[str, tuple[str, str, str, str, str, str, str, str]] = {
    # --- sing-box ------------------------------------------------------- #
    "route/dns-hijack-after-private-direct": (
        "warn", "Private-IP direct rule sits before DNS hijack",
        "内网直连规则排在 DNS 劫持前面",
        "A rule sending private IPs direct comes before the hijack-dns "
        "rule. DNS sent to the TUN gateway (a private address) matches "
        "the direct rule first and is sent to a non-existent resolver, "
        "so all DNS can fail.",
        "一条“内网 IP 直连”规则排在 hijack-dns 前面。发给 TUN 网关"
        "（内网地址）的 DNS 会先命中直连规则，被送到一个不存在的解析器，"
        "于是所有 DNS 都可能失败。",
        "Move the sniff + hijack-dns rules above the ip_is_private "
        "direct rule.",
        "把 sniff 和 hijack-dns 规则挪到 ip_is_private 直连规则前面。",
        '{ "action": "sniff" }\n'
        '{ "protocol": "dns", "action": "hijack-dns" }\n'
        '{ "ip_is_private": true, "outbound": "direct" }'),
    "route/protocol-dns-without-sniff": (
        "warn", "protocol:dns rule without a sniff rule before it",
        "protocol:dns 规则前面没有 sniff",
        "This rule matches protocol dns, but no sniff action runs before "
        "it, so sing-box has not identified the traffic as DNS yet and "
        "the rule may never match. DNS then falls through to later rules.",
        "这条规则按 protocol dns 匹配，但前面没有 sniff，sing-box 还没"
        "识别出这是 DNS 流量，规则可能永远不命中，DNS 会落到后面的规则。",
        "Add a sniff action rule before it, or match port 53 instead "
        "(port matching works without sniff).",
        "在前面加一条 sniff 规则，或者改按 53 端口匹配（端口匹配不需要 sniff）。",
        '{ "action": "sniff" }\n'
        '{ "protocol": "dns", "action": "hijack-dns" }'),
    "dns/detour-urltest": (
        "warn", "Encrypted DNS detours through a urltest group",
        "加密 DNS 经过 urltest 组出去",
        "This DoH/DoH3 DNS server detours through a urltest group. "
        "Community reports show exchanges failing with 'missing "
        "supported outbound': the group has no single dialable outbound "
        "for the DNS transport, and health checks themselves need DNS.",
        "这个 DoH/DoH3 DNS 服务器的 detour 指向 urltest 组。社区报告里"
        "这种写法会报 missing supported outbound：组里没有一个能直接"
        "拨号的出口给 DNS 用，而且测速本身也需要 DNS。",
        "Detour DNS through a selector or a concrete node instead.",
        "让 DNS 的 detour 指向 selector 或一个具体节点，不要指向 urltest。",
        '"detour": "proxy"  // a selector or node, not urltest'),
    "outbound/server-is-fakeip": (
        "error", "Proxy server address is inside the FakeIP range",
        "代理服务器地址落在 FakeIP 范围里",
        "This outbound's server IP is inside your FakeIP range. Fake "
        "addresses only exist inside sing-box, so dialing one can never "
        "reach the real server; it usually means a fake answer got "
        "copied into the config as if it were real.",
        "这个出口的服务器 IP 落在你的 FakeIP 范围里。假地址只在 "
        "sing-box 内部存在，拨它永远到不了真实服务器；通常是把一次"
        "假解析结果当成真地址抄进了配置。",
        "Replace it with the server's real IP or domain name.",
        "换成服务器的真实 IP 或域名。",
        '"server": "203.0.113.10"  // real address, not 198.18.x.x'),
    "experimental/clash-controller-port-conflict": (
        "error", "Clash API port collides with an inbound port",
        "Clash API 端口和入站端口撞了",
        "external_controller uses the same port as a proxy inbound on an "
        "overlapping listen address. One of the two will fail to bind "
        "at startup ('address already in use').",
        "external_controller 和某个代理入站用了同一个端口、监听地址又"
        "重叠。启动时其中一个会绑定失败（address already in use）。",
        "Give the controller its own port, e.g. 127.0.0.1:9090.",
        "给控制面板一个独立端口，比如 127.0.0.1:9090。",
        '"clash_api": { "external_controller": "127.0.0.1:9090" }'),
    "outbound/shadowsocks-2022-key-length": (
        "error", "Shadowsocks 2022 key has the wrong length",
        "Shadowsocks 2022 密钥长度不对",
        "2022-blake3 methods do not take a free-form password: the key "
        "must be standard base64 (with padding) of exactly 16 bytes "
        "(aes-128) or 32 bytes (aes-256/chacha20). Multi-user client "
        "keys join with ':' and only work with the aes methods. "
        "Anything else refuses the start.",
        "2022-blake3 方法不用自由密码：密钥必须是带 padding 的标准 "
        "base64，且正好 16 字节（aes-128）或 32 字节"
        "（aes-256/chacha20）。多用户客户端密钥用 ':' 拼接，且只"
        "适用于 aes 方法。其他写法启动会被拒绝。",
        "Generate the key with the right size (openssl rand -base64 16 "
        "or 32) and copy it exactly to both ends.",
        "按正确长度生成密钥（openssl rand -base64 16 或 32），两端原样复制。",
        '"method": "2022-blake3-aes-128-gcm",\n'
        '"password": "<base64 of 16 random bytes>"'),
    "inbound/shadowsocks-2022-psk-required": (
        "error", "Shadowsocks 2022 users need a server key too",
        "Shadowsocks 2022 有 users 还需要服务端密钥",
        "A 2022-blake3 inbound with a users list still needs the "
        "top-level password: it is the server pre-shared key, and "
        "each user password is only that user's key. Without it "
        "sing-box refuses to start ('missing psk').",
        "2022-blake3 入站写了 users 列表，也仍然需要顶层的 "
        "password：那是服务端预共享密钥，每个 user 的 password "
        "只是该用户的密钥。没有它 sing-box 启动会被拒绝"
        "（missing psk）。",
        "Add the server key as the inbound password (base64 of 16 "
        "bytes for aes-128, 32 for aes-256); clients join it with "
        "their user key as server-key:user-key.",
        "把服务端密钥写进入站 password（aes-128 是 16 字节的 "
        "base64，aes-256 是 32 字节）；客户端用 "
        "服务端密钥:用户密钥 的形式拼接。",
        '"method": "2022-blake3-aes-128-gcm",\n'
        '"password": "<base64 of 16 random bytes>",\n'
        '"users": [{"name": "u1", "password": "<base64 of 16 bytes>"}]'),
    "inbound/shadowsocks-2022-chacha-multi-user": (
        "error", "Shadowsocks 2022 chacha20 has no multi-user form",
        "Shadowsocks 2022 chacha20 没有多用户形式",
        "2022-blake3-chacha20-poly1305 with a users list is "
        "rejected at startup: only the blake3-aes-*-gcm methods "
        "support multi-user keys.",
        "2022-blake3-chacha20-poly1305 带 users 列表时启动会被"
        "拒绝：只有 blake3-aes-*-gcm 方法支持多用户密钥。",
        "Switch the method to 2022-blake3-aes-256-gcm (32-byte "
        "keys), or drop users and use the single password.",
        "把 method 换成 2022-blake3-aes-256-gcm（32 字节密钥），"
        "或者删掉 users 只用单个 password。",
        '"method": "2022-blake3-aes-256-gcm"'),
    "inbound/shadowsocks-2022-key-oversize": (
        "warn", "Shadowsocks 2022 inbound key is longer than the method",
        "Shadowsocks 2022 入站密钥比方法要求长",
        "This inbound key decodes to more bytes than the method "
        "uses (16 for aes-128, 32 for aes-256/chacha20). sing-box "
        "loads it, but a client holding the exact-length key "
        "cannot handshake, so the extra bytes are not harmless.",
        "这个入站密钥解码后的字节数比方法用的多（aes-128 是 16，"
        "aes-256/chacha20 是 32）。sing-box 能加载，但拿着正确"
        "长度密钥的客户端握手会失败，多出来的字节不是无害的。",
        "Regenerate the key at the exact size (openssl rand "
        "-base64 16 or 32) and copy it to both ends.",
        "按正确长度重新生成密钥（openssl rand -base64 16 或 "
        "32），两端原样复制。",
        '"method": "2022-blake3-aes-128-gcm",\n'
        '"password": "<base64 of exactly 16 random bytes>"'),
    "inbound/managed-users-unsupported": (
        "error", "Managed Shadowsocks server cannot list users",
        "托管 Shadowsocks 服务端不能写 users",
        "A managed (SSM API) Shadowsocks inbound rejects a users "
        "list at startup: user keys are managed through the API, "
        "not the config file.",
        "托管（SSM API）Shadowsocks 入站带 users 列表时启动会被"
        "拒绝：用户密钥通过 API 管理，不写在配置文件里。",
        "Remove users from the managed inbound and manage keys "
        "through the SSM API, or drop managed for a static list.",
        "从托管入站删掉 users，改用 SSM API 管理密钥；或者去掉 "
        "managed 用静态列表。",
        '"managed": true  // no "users" list'),
    "dns/bootstrap-detour-loop": (
        "error", "DNS and proxy wait for each other at startup",
        "开机时 DNS 和代理互相等对方",
        "The proxy server is a domain name resolved through a DNS "
        "server that itself detours through that proxy. Neither can "
        "start: resolving the server needs the proxy, and the proxy "
        "needs the resolution.",
        "代理服务器是域名，要靠一个 DNS 服务器解析，而那个 DNS 又经过"
        "这个代理出去。两边互相等：解析服务器需要代理，代理需要解析结果。",
        "Resolve the proxy server with a local/direct DNS "
        "(domain_resolver pointing at a server that does not detour "
        "through the proxy), or use the server IP.",
        "让代理服务器域名用本地/直连 DNS 解析（domain_resolver 指向"
        "不经过代理的 DNS），或者直接用服务器 IP。",
        '"domain_resolver": "dns-local"  // must not detour via proxy'),
    "tun/address-overlaps-fakeip": (
        "error", "TUN address overlaps the FakeIP range",
        "TUN 地址和 FakeIP 范围重叠",
        "The TUN interface address range overlaps the FakeIP range, so "
        "the same addresses mean two different things. Connections to "
        "fake addresses can be routed as if they were the TUN itself.",
        "TUN 接口的地址范围和 FakeIP 范围重叠，同一批地址有了两种"
        "含义。连假地址的流量可能被当成 TUN 本身路由。",
        "Keep them apart: TUN e.g. 172.19.0.1/30, FakeIP 198.18.0.0/15.",
        "把两者分开：TUN 用比如 172.19.0.1/30，FakeIP 用 198.18.0.0/15。",
        '"address": ["172.19.0.1/30"]  // fakeip stays 198.18.0.0/15'),
    "fakeip/range-public": (
        "info", "FakeIP range is real public address space",
        "FakeIP 范围是真实的公网地址段",
        "This FakeIP range is public address space that belongs to "
        "real hosts on the internet. Fake answers shadow those real "
        "addresses; the reserved benchmarking range avoids that.",
        "这个 FakeIP 范围是属于互联网真实主机的公网地址段。假答案会"
        "遮住那些真实地址；用保留的测试网段就没这个问题。",
        "Prefer 198.18.0.0/15 (and 2001:2::/48 for IPv6).",
        "建议用 198.18.0.0/15（IPv6 用 2001:2::/48）。",
        '"inet4_range": "198.18.0.0/15"'),
    # --- mihomo --------------------------------------------------------- #
    "mihomo/fake-ip-filter-all-blacklist": (
        "warn", "fake-ip-filter '*' disables FakeIP for everything",
        "fake-ip-filter 写了 *，等于关掉全部 FakeIP",
        "In blacklist mode (the default), a '*' filter entry means no "
        "domain ever gets a fake IP. FakeIP is configured but silently "
        "does nothing, so domain rules see real IPs instead.",
        "黑名单模式（默认）下，过滤里写 * 表示所有域名都不给假 IP。"
        "FakeIP 配了却悄悄不起作用，域名规则看到的是真实 IP。",
        "Remove the '*' entry; list only domains that need real IPs "
        "(e.g. '*.lan'). If you meant whitelist mode, set "
        "fake-ip-filter-mode: whitelist.",
        "删掉 * 这一条，只列需要真实 IP 的域名（比如 *.lan）。"
        "如果你本意是白名单模式，设 fake-ip-filter-mode: whitelist。",
        "dns:\n  fake-ip-filter:\n    - \"*.lan\""),
    "mihomo/fake-ip-filter-stun-exempt": (
        "info", "fake-ip-filter exempts STUN hostnames from FakeIP",
        "fake-ip-filter 把 STUN 域名豁免出 FakeIP",
        "A blacklist entry matching STUN hostnames (stun.* / "
        "*.stun.*) makes those names resolve to real addresses. "
        "The exemption itself is not a leak, but STUN then "
        "bypasses FakeIP split-routing consistency: whether the "
        "real STUN endpoint is reached direct or via proxy "
        "depends on IP rules alone, and WebRTC peer discovery "
        "sees the real path. If leak guards reject STUN ports, "
        "the exemption is dead weight; if they do not, this is "
        "where the real interface address can surface.",
        "黑名单条目匹配 STUN 域名（stun.* / *.stun.*）会让这些"
        "名字解析成真实地址。豁免本身不泄漏，但 STUN 从此绕过 "
        "FakeIP 分流一致性：真实 STUN 端点走直连还是代理只靠 "
        "IP 规则，WebRTC 打洞看到的是真实路径。若防泄漏已拒绝 "
        "STUN 端口，这条豁免是死配置；若没有，真实网卡地址"
        "可能从这里暴露。",
        "Remove the STUN exemption unless calls need it; if calls "
        "need WebRTC, declare that trade-off explicitly instead "
        "of exempting hostnames silently.",
        "不需要通话就删掉 STUN 豁免；需要 WebRTC 就明确声明"
        "这个取舍，不要静默豁免域名。",
        "dns:\n  fake-ip-filter:\n    - \"*.lan\""),
    "mihomo/tun-dns-hijack-udp-only": (
        "info", "TUN DNS hijack covers UDP only, not TCP",
        "TUN 的 DNS 劫持只覆盖 UDP，不覆盖 TCP",
        "dns-hijack has no tcp:// entry, so DNS over TCP port 53 is "
        "not pulled into mihomo's DNS module and can leak or resolve "
        "differently from UDP queries.",
        "dns-hijack 里没有 tcp:// 条目，TCP 53 端口的 DNS 不会被拉进 "
        "mihomo 的 DNS 模块，可能泄漏，或和 UDP 查询结果不一致。",
        "Add '- tcp://any:53' next to '- any:53'.",
        "在 - any:53 旁边加上 - tcp://any:53。",
        "tun:\n  dns-hijack:\n    - any:53\n    - tcp://any:53"),
    "mihomo/geoip-rule-resolves-dns": (
        "info", "GEOIP/IP rule without no-resolve triggers DNS lookups",
        "GEOIP/IP 规则没加 no-resolve，会触发 DNS 查询",
        "Without no-resolve, mihomo resolves the domain just to test "
        "this IP rule. That extra lookup can leak, be slow, or return "
        "a different answer than the connection later uses.",
        "没加 no-resolve 时，mihomo 为了判断这条 IP 规则会先解析域名。"
        "这次额外查询可能泄漏、变慢，或和之后连接用的答案不一致。",
        "Append ,no-resolve unless you deliberately want resolution "
        "for this rule.",
        "在规则末尾加 ,no-resolve，除非你故意要为这条规则解析域名。",
        "- GEOIP,CN,DIRECT,no-resolve"),
    "mihomo/proxy-reality-no-fingerprint": (
        "warn", "REALITY proxy has no client-fingerprint",
        "REALITY 节点没写 client-fingerprint",
        "REALITY needs the client to present a browser TLS fingerprint. "
        "Without client-fingerprint (here or globally), mihomo clients "
        "commonly fail the handshake or are easy to distinguish.",
        "REALITY 需要客户端呈现浏览器 TLS 指纹。没写 "
        "client-fingerprint（节点上或全局都没有）时，mihomo 客户端"
        "经常握手失败，或很容易被识别出来。",
        "Add client-fingerprint: chrome to the proxy.",
        "给节点加上 client-fingerprint: chrome。",
        "client-fingerprint: chrome"),
    "mihomo/proxy-ss-plugin-udp": (
        "warn", "Shadowsocks plugin cannot carry the enabled UDP",
        "Shadowsocks 插件带不了已开启的 UDP",
        "SIP003 plugins (obfs/v2ray-plugin/...) wrap TCP only; UDP is "
        "not carried through the plugin. With udp: true, UDP traffic "
        "(calls, games, DNS) will fail or bypass the intended path.",
        "SIP003 插件（obfs/v2ray-plugin 等）只包装 TCP，UDP 不经过"
        "插件。udp: true 时，UDP 流量（通话、游戏、DNS）会失败或"
        "绕开预期的路径。",
        "Set udp: false for plugin nodes, or use a node without a "
        "plugin for UDP.",
        "带插件的节点把 udp 设为 false，或用不带插件的节点走 UDP。",
        "plugin: obfs\nudp: false"),
    "mihomo/provider-url-plaintext": (
        "warn", "Provider downloads over plaintext HTTP",
        "订阅/规则提供者用明文 HTTP 下载",
        "This provider URL is http://. Anyone on the path can read the "
        "subscription (often including your node credentials/token in "
        "the URL) or tamper with the rules/nodes you download.",
        "这个提供者 URL 是 http://。路径上的人能看到订阅内容（URL 里"
        "常带节点凭据/token），也能篡改你下载的规则/节点。",
        "Use the https:// version of the provider URL.",
        "改用 https:// 版本的提供者 URL。",
        "url: \"https://example.com/subscription\""),
    "mihomo/tun-route-exclude-fakeip": (
        "warn", "TUN excludes the FakeIP range from routing",
        "TUN 把 FakeIP 范围排除在路由外",
        "route-exclude-address overlaps the fake-ip range. Fake "
        "addresses only mean something to mihomo; excluding them from "
        "the TUN sends connections to fake IPs out to the real network, "
        "where they go nowhere.",
        "route-exclude-address 和 fake-ip 范围重叠。假地址只对 mihomo "
        "有意义；把它们排除出 TUN，等于把连假 IP 的流量送到真实"
        "网络，必然无处可去。",
        "Remove the FakeIP range from route-exclude-address.",
        "把 FakeIP 范围从 route-exclude-address 里删掉。",
        "tun:\n  route-exclude-address:\n    - 192.168.0.0/16"),
    "mihomo/fake-ip-range-public": (
        "info", "fake-ip-range is real public address space",
        "fake-ip-range 是真实的公网地址段",
        "This fake-ip range is public address space belonging to real "
        "internet hosts (a common template choice is 28.0.0.1/8). Fake "
        "answers shadow those real addresses.",
        "这个 fake-ip 范围是属于互联网真实主机的公网地址段（常见模板"
        "写法是 28.0.0.1/8）。假答案会遮住那些真实地址。",
        "Prefer the reserved benchmarking range 198.18.0.1/16.",
        "建议用保留的测试网段 198.18.0.1/16。",
        "dns:\n  fake-ip-range: 198.18.0.1/16"),
    # --- Xray ----------------------------------------------------------- #
    "xray/routing-asis-ip-rules": (
        "warn", "domainStrategy AsIs makes geoip rules unreachable",
        "domainStrategy AsIs 让 geoip 规则永远不命中",
        "With AsIs, Xray never resolves a domain to test IP rules, so "
        "geoip:/ip rules cannot match domain requests. Domestic "
        "traffic you meant to send direct keeps going via the proxy.",
        "AsIs 时 Xray 不会为判断 IP 规则而解析域名，geoip:/ip 规则"
        "对域名请求永远不命中。本想直连的国内流量会继续走代理。",
        "Use domainStrategy IPIfNonMatch (domain rules first, then IP).",
        "改用 domainStrategy IPIfNonMatch（先域名规则，再 IP 规则）。",
        '"routing": { "domainStrategy": "IPIfNonMatch" }'),
    "xray/reality-no-fingerprint": (
        "warn", "REALITY outbound has no fingerprint",
        "REALITY 出站没写 fingerprint",
        "A REALITY client must present a browser TLS fingerprint "
        "(uTLS). Without fingerprint, clients refuse the profile or "
        "the handshake is rejected / easy to distinguish.",
        "REALITY 客户端必须呈现浏览器 TLS 指纹（uTLS）。没写 "
        "fingerprint 时，客户端会拒绝这个配置，或握手被拒/容易被识别。",
        "Add \"fingerprint\": \"chrome\" to realitySettings.",
        "在 realitySettings 里加上 \"fingerprint\": \"chrome\"。",
        '"realitySettings": { "fingerprint": "chrome" }'),
    "xray/sniffing-fakedns-without-pool": (
        "warn", "Sniffing uses fakedns but no fakedns pool exists",
        "嗅探用了 fakedns，但没有 fakedns 地址池",
        "destOverride includes fakedns, but there is no top-level "
        "fakedns pool (and no 'fakedns' DNS server), so the override "
        "has nothing to map fake addresses back to domains with.",
        "destOverride 里有 fakedns，但顶层没有 fakedns 地址池（dns "
        "里也没有 fakedns 服务器），嗅探没法把假地址映射回域名。",
        "Add a fakedns pool + \"fakedns\" in dns.servers, or remove "
        "fakedns from destOverride.",
        "补上 fakedns 地址池并在 dns.servers 加 \"fakedns\"，或从 "
        "destOverride 里删掉 fakedns。",
        '"fakedns": { "ipPool": "198.18.0.0/15", "poolSize": 65535 }'),
    "xray/balancer-only-direct": (
        "warn", "Balancer only selects direct/block outbounds",
        "负载均衡器只能选到直连/拦截出站",
        "Every outbound this balancer's selector matches is freedom "
        "(direct) or blackhole (block). Traffic sent to the balancer "
        "can never reach a proxy node, whatever the health checks say.",
        "这个均衡器的 selector 匹配到的出站全是 freedom（直连）或 "
        "blackhole（拦截）。送进均衡器的流量永远到不了代理节点，"
        "测速结果再好也没用。",
        "Fix the selector prefixes so they match your proxy outbounds.",
        "改对 selector 前缀，让它匹配到代理出站。",
        '"selector": ["proxy-"]  // prefix of proxy outbound tags'),
    "xray/outbound-server-is-fakedns": (
        "error", "Proxy server address is inside the FakeDNS pool",
        "代理服务器地址落在 FakeDNS 地址池里",
        "This outbound's server IP is inside your fakedns ipPool. Fake "
        "addresses only exist inside Xray, so dialing one can never "
        "reach the real server.",
        "这个出站的服务器 IP 落在你的 fakedns ipPool 里。假地址只在 "
        "Xray 内部存在，拨它永远到不了真实服务器。",
        "Replace it with the server's real IP or domain name.",
        "换成服务器的真实 IP 或域名。",
        '"address": "203.0.113.10"  // real address, not a fake one'),
    "xray/dns-outbound-unrouted": (
        "info", "DNS outbound exists but no rule routes DNS to it",
        "有 DNS 出站，但没有规则把 DNS 送给它",
        "A protocol dns outbound is defined, but no routing rule sends "
        "traffic to it (and it is not the first/default outbound), so "
        "it never hijacks or answers DNS queries.",
        "定义了 protocol dns 出站，但没有路由规则把流量送给它（它也"
        "不是第一个/默认出站），所以它永远不会劫持或回答 DNS 查询。",
        "Add a rule like { \"port\": 53, \"outboundTag\": \"dns-out\" }.",
        "加一条规则，比如 { \"port\": 53, \"outboundTag\": \"dns-out\" }。",
        '{ "type": "field", "port": 53, "outboundTag": "dns-out" }'),
    # --- Hysteria2 ------------------------------------------------------ #
    "hysteria2/tls-sni-server-mismatch": (
        "warn", "tls.sni does not match the server host",
        "tls.sni 和服务器主机名不一致",
        "The client connects to one host but presents a different SNI. "
        "Unless the certificate really covers the SNI name, "
        "verification fails ('bad certificate') even though the server "
        "is reachable.",
        "客户端连的是一个主机名，呈现的 SNI 却是另一个。除非证书真的"
        "覆盖 SNI 那个名字，否则验证会失败（bad certificate），哪怕"
        "服务器本身能连通。",
        "Set tls.sni to the domain on the server certificate (usually "
        "the same as the server host), or remove sni.",
        "把 tls.sni 改成服务器证书上的域名（通常和 server 主机名相同），"
        "或删掉 sni。",
        "server: example.com:443\ntls:\n  sni: example.com"),
    "hysteria2/obfs-password-reuses-auth": (
        "warn", "Obfuscation password reuses the auth password",
        "混淆密码和认证密码是同一个",
        "The obfs password is identical to the authentication "
        "password. They protect different layers; reusing one secret "
        "means leaking either one compromises both, and rotating one "
        "breaks clients that only updated the other.",
        "obfs 密码和认证密码完全相同。两者保护的是不同层；共用一个"
        "秘密意味着泄漏任何一个就同时失守，轮换其中一个还会弄坏"
        "只更新了另一个的客户端。",
        "Use two different random passwords for auth and obfs.",
        "auth 和 obfs 用两个不同的随机密码。",
        "auth:\n  password: \"<random-1>\"\nobfs:\n  salamander:\n"
        "    password: \"<random-2>\""),
    "hysteria2/masquerade-proxy-loop": (
        "warn", "Masquerade proxies back to its own listen port",
        "回落站反向代理回自己的监听端口",
        "The masquerade reverse-proxies to a loopback address on the "
        "same port Hysteria listens on. Unauthenticated probes loop "
        "back into Hysteria itself instead of seeing a decoy website.",
        "回落站反向代理到本机回环地址的同一个端口，也就是 Hysteria "
        "自己监听的端口。未认证的探测会绕回 Hysteria 本身，看不到"
        "形态借用网站。",
        "Point masquerade.proxy.url at a real decoy site or a "
        "different local web server port.",
        "把 masquerade.proxy.url 指向真实的形态借用网站，或本机另一个"
        " Web 服务端口。",
        "masquerade:\n  type: proxy\n  proxy:\n"
        "    url: https://example.com\n    rewriteHost: true"),
    # --- TUIC ----------------------------------------------------------- #
    "tuic/alpn-http-extra": (
        "warn", "ALPN also offers http/1.1 or h2 next to h3",
        "ALPN 里除了 h3 还带了 http/1.1 或 h2",
        "TUIC runs over QUIC and negotiates h3. Also offering "
        "http/1.1/h2 (a common copy-paste from TCP TLS configs) can "
        "make the server pick a protocol TUIC cannot speak, and the "
        "connection fails after the handshake.",
        "TUIC 跑在 QUIC 上，协商的是 h3。ALPN 里再带 http/1.1/h2"
        "（常从 TCP TLS 配置抄过来）可能让服务器选了一个 TUIC 不会"
        "说的协议，握手后连接就失败。",
        "Leave only \"h3\" in alpn.",
        "alpn 里只留 \"h3\"。",
        '"alpn": ["h3"]'),
    "tuic/disable-native-certs-no-certs": (
        "error", "Native CAs disabled but no certificates given",
        "禁用了系统 CA，却没给任何证书",
        "disable_native_certs is on and certificates is empty/missing, "
        "so the client has no CA left to verify the server with. "
        "Verification can only fail (or tempt skip_cert_verify).",
        "disable_native_certs 开着，certificates 又是空的/没写，"
        "客户端没有任何 CA 能验证服务器。验证只会失败（或逼你开 "
        "skip_cert_verify）。",
        "List the CA certificate path in certificates, or turn "
        "disable_native_certs off.",
        "在 certificates 里列出 CA 证书路径，或关掉 "
        "disable_native_certs。",
        '"certificates": ["/etc/tuic/ca.crt"]'),
    "tuic/local-auth-reuses-relay-password": (
        "warn", "Local SOCKS password reuses the TUIC password",
        "本地 SOCKS 密码和 TUIC 密码是同一个",
        "The local inbound password equals the relay (server) "
        "password. Anyone who learns the local proxy password also "
        "learns the credential for your server account.",
        "本地入站密码和 relay（服务器）密码相同。任何人知道了本地"
        "代理密码，也就知道了你服务器账号的凭据。",
        "Use a different password for the local inbound.",
        "本地入站换一个不同的密码。",
        '"local": { "server": "127.0.0.1:1080",\n'
        '  "username": "me", "password": "<different-random>" }'),
    # --- WireGuard ------------------------------------------------------ #
    "wireguard/server-no-nat-hooks": (
        "info", "Server hooks have no NAT/forwarding rules",
        "服务器钩子里没有 NAT/转发规则",
        "This looks like a WireGuard server (ListenPort, peers without "
        "Endpoint) and it has PostUp/PreUp hooks, but none of them "
        "contain FORWARD/MASQUERADE rules. The "
        "classic symptom is 'handshake succeeds, no internet': "
        "forwarding/NAT may live elsewhere, but if it doesn't, clients "
        "reach the server and nothing beyond it.",
        "这看起来是 WireGuard 服务器（有 ListenPort、peer 没有 "
        "Endpoint），也有 PostUp/PreUp 钩子，但里面没有 "
        "FORWARD/MASQUERADE 规则。经典"
        "症状是“握手成功、没网”：转发/NAT 可能配在别处，但如果没有，"
        "客户端只能到服务器、到不了更远。",
        "Add PostUp/PostDown NAT rules (and enable IP forwarding), or "
        "ignore this if your router/firewall already does it.",
        "补上 PostUp/PostDown 的 NAT 规则（并开启 IP 转发）；如果"
        "路由器/防火墙已经做了，可以忽略。",
        "PostUp = iptables -A FORWARD -i %i -j ACCEPT; "
        "iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE"),
    "wireguard/dns-equals-endpoint": (
        "warn", "DNS server is the tunnel endpoint itself",
        "DNS 服务器就是隧道端点本身",
        "DNS points at the peer Endpoint IP. wg-quick keeps a host "
        "route to the endpoint outside the tunnel, so DNS queries to "
        "that address bypass the tunnel (and usually no DNS server "
        "answers there).",
        "DNS 指向 peer 的 Endpoint IP。wg-quick 会给端点保留一条隧道"
        "外的主机路由，所以发往该地址的 DNS 查询会绕过隧道（而且"
        "那里通常也没有 DNS 服务器应答）。",
        "Use a resolver inside the tunnel (e.g. the server's tunnel "
        "address) or a public resolver routed via AllowedIPs.",
        "用隧道内的解析器（比如服务器的隧道地址），或用经 "
        "AllowedIPs 路由的公共解析器。",
        "DNS = 10.8.0.1  // server tunnel address"),
    "wireguard/presharedkey-reuse": (
        "warn", "Same PresharedKey reused across peers",
        "多个 peer 共用同一个 PresharedKey",
        "Two or more peers share one PresharedKey. It is meant to be "
        "per-peer: one leaked client config then weakens every peer "
        "that shares it.",
        "两个或更多 peer 共用一个 PresharedKey。它本应每个 peer "
        "一份：一份客户端配置泄漏，就会连累所有共用它的 peer。",
        "Generate a separate PresharedKey per peer (wg genpsk).",
        "每个 peer 生成独立的 PresharedKey（wg genpsk）。",
        "PresharedKey = <unique per peer>"),
    # --- Field findings (real-device, 2026-12-18) ----------------------- #
    "mihomo/fakeip6-ula-pool": (
        "warn", "FakeIP IPv6 pool is in ULA space (fc00::/7)",
        "FakeIP IPv6 地址池在 ULA 空间（fc00::/7）",
        "The fake-ip-range6 pool sits inside fc00::/7 unique-local "
        "space. Browsers classify ULA as local network, so Chrome's "
        "Local Network Access checks fire permission prompts for "
        "ordinary sites whose AAAA answer is a FakeIP (real-device "
        "report, 2026-12-18). The IPv4 198.18.0.0/15 pool did not "
        "prompt in the same setup, but that is empirical, not a spec "
        "guarantee.",
        "fake-ip-range6 地址池在 fc00::/7 唯一本地地址空间里。浏览器把 "
        "ULA 归为本地网络，Chrome 的本地网络访问检查会对 AAAA 答案是 "
        "FakeIP 的普通网站弹出权限提示（2026-12-18 真机报告）。同一"
        "环境下 IPv4 的 198.18.0.0/15 池没有弹窗，但那是实测现象，"
        "不是规范保证。",
        "Move the pool to a reserved benchmarking range such as "
        "2001:2::1/64, and change tun.inet6-address to match in the "
        "same edit.",
        "把地址池移到保留的基准测试段，如 2001:2::1/64，并同步修改 "
        "tun.inet6-address，两处必须一起改。",
        "dns:\n  fake-ip-range6: 2001:2::1/64\ntun:\n"
        "  inet6-address: [2001:2:0:1::1/126]"),
    "dns/fakeip6-ula-pool": (
        "warn", "FakeIP IPv6 pool is in ULA space (fc00::/7)",
        "FakeIP IPv6 地址池在 ULA 空间（fc00::/7）",
        "The FakeIP inet6_range sits inside fc00::/7 unique-local "
        "space. Browsers classify ULA as local network, so Chrome's "
        "Local Network Access checks can fire permission prompts for "
        "ordinary sites whose AAAA answer is a FakeIP (real-device "
        "report, 2026-12-18).",
        "FakeIP 的 inet6_range 在 fc00::/7 唯一本地地址空间里。浏览器"
        "把 ULA 归为本地网络，Chrome 的本地网络访问检查会对 AAAA "
        "答案是 FakeIP 的普通网站弹出权限提示（2026-12-18 真机报告）。",
        "Move the pool to a reserved benchmarking range such as "
        "2001:2::/48 and keep the TUN IPv6 address in sync.",
        "把地址池移到保留的基准测试段，如 2001:2::/48，并让 TUN 的 "
        "IPv6 地址保持同步。",
        '"inet6_range": "2001:2::/48"'),
    "mihomo/tun-inet6-system-check": (
        "info", "TUN IPv6 can be silently disabled by the system check",
        "TUN IPv6 可能被系统检查静默停用",
        "tun.inet6-address is set. At startup mihomo checks whether "
        "the host has usable IPv6; on hosts with only ULA/link-local "
        "addresses (e.g. a NAT66 LAN without prefix delegation) the "
        "check can fail and TUN IPv6 is silently disabled while AAAA "
        "FakeIPs are still issued (real-device report, 2026-12-18). "
        "Config presence is not proof of capture: verify the TUN "
        "interface actually holds the inet6 address and IPv6 routes "
        "point into the TUN table.",
        "已设置 tun.inet6-address。mihomo 启动时会检查主机是否有可用 "
        "IPv6；在只有 ULA/链路本地地址的主机上（例如无前缀委派的 "
        "NAT66 局域网），检查可能不通过，TUN IPv6 被静默停用，但 "
        "AAAA FakeIP 照常派发（2026-12-18 真机报告）。配置齐全不等于"
        "捕获成立：要确认 TUN 接口真的拿到了 inet6 地址、IPv6 路由"
        "指向 TUN 路由表。",
        "If the TUN interface has no IPv6 address at runtime, set "
        "environment SKIP_SYSTEM_IPV6_CHECK=1 for the mihomo process "
        "(systemd: Environment= in the unit or a drop-in; mihomo "
        ">= 1.19.11), restart, and re-verify the interface address "
        "and an IPv6 exit check.",
        "如果运行时 TUN 接口没有 IPv6 地址，给 mihomo 进程设置环境变量 "
        "SKIP_SYSTEM_IPV6_CHECK=1（systemd：在 unit 或 drop-in 里写 "
        "Environment=；mihomo >= 1.19.11），重启后重新确认接口地址和 "
        "IPv6 出口。",
        "# systemd unit / drop-in\n[Service]\n"
        "Environment=SKIP_SYSTEM_IPV6_CHECK=1"),
    "mihomo/fakeip6-without-tun-inet6": (
        "warn", "AAAA FakeIPs issued but TUN has no IPv6 address",
        "派发 AAAA FakeIP 但 TUN 没有 IPv6 地址",
        "dns.ipv6 is on and fake-ip-range6 is set, so AAAA queries "
        "return FakeIP addresses, but tun.inet6-address is missing: "
        "nothing captures IPv6 traffic into the TUN, so those "
        "addresses are unconnectable or bypass the tunnel "
        "(real-device report, 2026-12-18).",
        "dns.ipv6 已开启且设置了 fake-ip-range6，AAAA 查询会返回 "
        "FakeIP 地址，但 tun.inet6-address 缺失：没有东西把 IPv6 "
        "流量捕获进 TUN，这些地址要么连不上，要么绕过隧道"
        "（2026-12-18 真机报告）。",
        "Add tun.inet6-address inside the fake-ip-range6 pool, or "
        "turn dns.ipv6 off if IPv6 is intentionally sealed.",
        "在 fake-ip-range6 池内补上 tun.inet6-address；如果 IPv6 是"
        "有意封死的，就关掉 dns.ipv6。",
        "tun:\n  inet6-address: [2001:2:0:1::1/126]"),
    "mihomo/log-level-hides-startup": (
        "info", "log-level hides TUN startup diagnostics",
        "log-level 会压掉 TUN 启动诊断信息",
        "log-level is warning/error while TUN is enabled. Startup "
        "messages that explain disabled features (the system IPv6 "
        "check, interface monitoring) are emitted below warning, so "
        "a silently degraded TUN leaves no trace in the journal "
        "(real-device report, 2026-12-18).",
        "TUN 已启用但 log-level 是 warning/error。解释功能被停用的"
        "启动信息（系统 IPv6 检查、接口监控）级别低于 warning，TUN "
        "静默降级时日志里什么都看不到（2026-12-18 真机报告）。",
        "Keep warning for daily use if you prefer; when diagnosing "
        "TUN behaviour, temporarily set log-level: info and restart.",
        "日常保持 warning 没问题；排查 TUN 行为时临时改成 "
        "log-level: info 并重启。",
        "log-level: info  # temporarily, while diagnosing"),
    "mihomo/vision-quic-not-blocked": (
        "info", "Vision flow does not block QUIC in mihomo",
        "mihomo 的 Vision flow 不会拦截 QUIC",
        "A proxy uses flow xtls-rprx-vision and no rule rejects UDP "
        "443. In mihomo the Vision flow behaves like the Xray "
        "udp443 variant: QUIC/STUN UDP is carried through (XUDP), "
        "not blocked, unlike Xray server-side Vision. That is fine "
        "if intended; it is not QUIC blocking.",
        "有节点使用 flow xtls-rprx-vision，且没有规则拒绝 UDP 443。"
        "在 mihomo 里 Vision flow 等同 Xray 的 udp443 变体：QUIC/STUN "
        "的 UDP 会被透传（XUDP），不会被拦截，和 Xray 服务端 Vision "
        "不同。有意如此没问题，但这不等于拦截了 QUIC。",
        "If you want QUIC blocked, add an explicit UDP 443 REJECT "
        "rule; otherwise ignore this note.",
        "想拦截 QUIC 就显式加一条 UDP 443 的 REJECT 规则；否则忽略"
        "这条提示。",
        "rules:\n  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"),
    "mihomo/reality-xray-compat": (
        "info", "mihomo Reality vs xray-core compatibility is empirical",
        "mihomo Reality 与 xray-core 的兼容是实测结论",
        "A proxy uses reality-opts. mihomo documentation does not "
        "guarantee Reality compatibility with newer xray-core "
        "behaviour (v26.7.11+); a working client/server pair is an "
        "empirical result, not a contract.",
        "有节点使用 reality-opts。mihomo 文档不保证与较新 xray-core"
        "（v26.7.11+）Reality 行为的兼容；当前组合能通是实测结果，"
        "不是契约保证。",
        "Before upgrading either end, verify the Reality handshake "
        "with the new pairing, and never upgrade both ends at once.",
        "升级任一端之前，先验证新组合的 Reality 握手；不要两端同时"
        "升级。",
        "# upgrade one end -> verify handshake -> upgrade the other"),
    "mihomo/respect-rules-implicit": (
        "info", "respect-rules unset; nameserver tags carry the split",
        "未设 respect-rules，分流靠 nameserver 标签",
        "dns.respect-rules is unset while every nameserver entry "
        "carries an explicit #PROXY/#DIRECT-style tag. The split "
        "currently comes from the tags, which is equivalent today, "
        "but a future untagged nameserver would silently change "
        "behaviour (field audit, 2026-12-18).",
        "dns.respect-rules 未设置，而每个 nameserver 条目都带显式 "
        "#PROXY/#DIRECT 类标签。现在的分流靠标签实现，今天等价；但"
        "以后新增一个无标签 nameserver 会静默改变行为"
        "（2026-12-18 现场审计）。",
        "Set dns.respect-rules explicitly (with "
        "proxy-server-nameserver) so the intent survives edits, or "
        "keep tagging every nameserver deliberately.",
        "显式设置 dns.respect-rules（配合 proxy-server-nameserver），"
        "让意图在后续编辑中不丢失；或者坚持每个 nameserver 都带标签。",
        "dns:\n  respect-rules: true"),

    "mihomo/ipv6-disabled-tun": (
        "info", "IPv6 disabled outright instead of captured",
        "直接关掉 IPv6，而不是捕获分流",
        "Top-level ipv6 is false with TUN enabled. Sealing IPv6 "
        "does stop IPv6 leaks, but it is avoidance, not capture: "
        "AAAA answers are suppressed, IPv6-only destinations break, "
        "and dual-stack FakeIP split routing never happens. It is "
        "a legitimate trade-off on a broken-IPv6 network; it is "
        "not equivalent to dual-stack capture (Gemini-generated "
        "config audit, 2026-12-18).",
        "TUN 已启用但顶层 ipv6 为 false。封死 IPv6 确实能止住 "
        "IPv6 泄漏，但这是回避不是捕获：AAAA 答案被抑制、纯 IPv6 "
        "目标连不上、双栈 FakeIP 分流根本不发生。IPv6 本身坏掉"
        "的网络上这是合理取捨；但它不等价于双栈捕获"
        "（2026-12-18 Gemini 生成配置审计）。",
        "Prefer ipv6: true with fake-ip-range6 (e.g. 2001:2::1/64) "
        "and tun.inet6-address so IPv6 is captured and split like "
        "IPv4; keep ipv6: false only as a deliberate seal.",
        "优先 ipv6: true 加 fake-ip-range6（如 2001:2::1/64）和 "
        "tun.inet6-address，让 IPv6 像 IPv4 一样被捕获分流；"
        "ipv6: false 只作为有意的封死保留。",
        "ipv6: true\ndns:\n  ipv6: true\n"
        "  fake-ip-range6: 2001:2::1/64\ntun:\n"
        "  inet6-address: [2001:2:0:1::1/126]"),
    "mihomo/geox-url-github-direct": (
        "info", "geox-url downloads straight from github.com",
        "geox-url 直连 github.com 下载",
        "geox-url points at github.com release downloads. On "
        "networks where GitHub is throttled or blocked, the first "
        "geodata download fails and the core may not start at all "
        "(measured 2026-12-18: official mihomo -t failed when geo "
        "data could not download). A mirror keeps first run "
        "working; auto-update still applies.",
        "geox-url 指向 github.com 的 release 下载。在 GitHub 被"
        "限速或阻断的网络上，首次 geodata 下载会失败，核心可能"
        "根本起不来（2026-12-18 实测：geo 数据下载失败时官方 "
        "mihomo -t 直接失败）。用镜像保首次运行，自动更新照常。",
        "Point geox-url at a reachable mirror (e.g. jsDelivr) or "
        "pre-place geoip.dat/geosite.dat in the config directory.",
        "把 geox-url 指向可达镜像（如 jsDelivr），或预先把 "
        "geoip.dat/geosite.dat 放进配置目录。",
        "geox-url:\n  geoip: https://cdn.jsdelivr.net/gh/"
        "MetaCubeX/meta-rules-dat@release/geoip.dat"),
    # --- external mining batch 1 (2026-12-18) -------------------------- #
    "mihomo/group-empty-fallback-fail-open": (
        "warn", "Provider group can silently fall back to direct",
        "订阅组可能静默回退直连",
        "This proxy group is filled from providers (use/filter) "
        "but sets no empty-fallback. When the provider fetch "
        "fails or the filter matches nothing, mihomo's default "
        "empty-fallback is COMPATIBLE, a direct-type placeholder: "
        "traffic meant for the proxy silently goes direct "
        "instead of failing closed.",
        "这个代理组靠订阅填充（use/filter）但没写 "
        "empty-fallback。订阅拉取失败或过滤器一个节点都没匹配"
        "时，mihomo 默认的 empty-fallback 是 COMPATIBLE，一个"
        "直连型占位：本该走代理的流量会静默直连，而不是"
        "失败关闭。",
        "Set empty-fallback: REJECT so an empty group fails "
        "closed, unless direct fallback is what you want.",
        "写 empty-fallback: REJECT，让空组失败关闭；除非你"
        "确实想要直连回退。",
        "proxy-groups:\n  - name: PROXY\n    type: select\n"
        "    use: [sub]\n    empty-fallback: REJECT"),
    "mihomo/sniffer-fakeip-proxy-hostname": (
        "warn", "Sniffer can re-resolve the proxy hostname to FakeIP",
        "嗅探可能把代理主机名重解析成 FakeIP",
        "Sniffer is on with override-destination not disabled "
        "(it defaults to true) under fake-ip, and a proxy server "
        "is a domain name that is not in fake-ip-filter or "
        "sniffer skip-domain. After sniffing, the destination "
        "hostname is re-resolved through the DNS pipeline and "
        "can come back as a FakeIP, routing the proxy connection "
        "into itself (mihomo#2740).",
        "嗅探已开启、override-destination 没关（默认 true）、"
        "且处于 fake-ip 模式，同时有代理服务器是域名且不在 "
        "fake-ip-filter 或嗅探 skip-domain 里。嗅探后目标"
        "主机名会经 DNS 管线重解析，可能拿回 FakeIP，把代理"
        "连接路由回自己身上（mihomo#2740）。",
        "Add proxy server hostnames to dns.fake-ip-filter or "
        "sniffer.skip-domain, or set override-destination: false.",
        "把代理服务器主机名加进 dns.fake-ip-filter 或嗅探 "
        "skip-domain，或设 override-destination: false。",
        "dns:\n  fake-ip-filter:\n    - \"node.example.com\"\n"
        "# or: sniffer: { override-destination: false }"),
}

_SEV = {"error": "error", "warn": "warn", "info": "info"}


def _dicts(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, list):
        return [v for v in value if isinstance(v, dict)]
    return [value] if isinstance(value, dict) else []


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    return [] if value is None else [value]


def _net(value: Any) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(str(value).strip(), strict=False)
    except (ValueError, TypeError):
        return None


def _ip(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(str(value).strip().strip("[]"))
    except (ValueError, TypeError):
        return None


def _is_public_net(net) -> bool:
    # 198.18.0.0/15 and 2001:2::/48 are not global (reserved ranges),
    # so the frozen global table separates real public space from
    # fake ranges -- stdlib net.is_global flips for broad nets
    # (0.0.0.0/0) between Python versions (docs/DETERMINISM.md).
    return bool(net) and is_global_net(net)


def _host_port(value: Any) -> tuple[str, int | None]:
    text = str(value or "").strip()
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    else:
        host, _, port = text.rpartition(":")
        if not is_ascii_digits(port):
            host, port = text, ""
    return host.strip("[]"), int(port) if is_ascii_digits(port) else None


class _Out:
    def __init__(self) -> None:
        self.rows: list[tuple[str, str, str]] = []

    def add(self, code: str, path: str, detail: str = "") -> None:
        self.rows.append((code, path, detail))


# --------------------------------------------------------------------------- #
# sing-box
# --------------------------------------------------------------------------- #

def _ss2022_bad(method: Any, password: Any) -> bool:
    # Client-side chain grammar, kernel-measured (ss2022_literal).
    from .ss2022_literal import client_chain_ok, want_len
    return want_len(method) is not None and isinstance(
        password, str) and bool(password) and not client_chain_ok(
            method, password)


def singbox_extra(cfg: dict) -> list[tuple[str, str, str]]:
    out = _Out()
    inbounds = _dicts(cfg.get("inbounds"))
    outbounds = _dicts(cfg.get("outbounds"))
    dns = cfg.get("dns") if isinstance(cfg.get("dns"), dict) else {}
    dns_servers = _dicts(dns.get("servers"))
    route = cfg.get("route") if isinstance(cfg.get("route"), dict) else {}
    rules = _dicts(route.get("rules"))
    by_tag = {str(o.get("tag")): o for o in outbounds if o.get("tag")}
    has_tun = any(str(i.get("type", "")).lower() == "tun" for i in inbounds)

    fake_nets = []
    for server in dns_servers:
        if str(server.get("type", "")).lower() == "fakeip" or \
                str(server.get("address", "")).lower() == "fakeip":
            for key in ("inet4_range", "inet6_range"):
                net = _net(server.get(key)) if server.get(key) else None
                if net is not None:
                    fake_nets.append(net)
                    if _is_public_net(net):
                        out.add("fakeip/range-public",
                                f"dns.servers.{key}", f"{key}={net}.")
                    if key == "inet6_range" and net.version == 6 and \
                            net.subnet_of(ipaddress.ip_network("fc00::/7")):
                        out.add("dns/fakeip6-ula-pool",
                                "dns.servers.inet6_range",
                                f"inet6_range={net}.")
    # TUN address vs FakeIP, controller port collision
    for i, ib in enumerate(inbounds):
        if str(ib.get("type", "")).lower() == "tun":
            for entry in _as_list(ib.get("address")):
                net = _net(entry)
                if net and any(net.version == f.version and net.overlaps(f)
                               for f in fake_nets):
                    out.add("tun/address-overlaps-fakeip",
                            f"inbounds[{i}].address", f"address={net}.")
    experimental = cfg.get("experimental") \
        if isinstance(cfg.get("experimental"), dict) else {}
    clash_api = experimental.get("clash_api") \
        if isinstance(experimental.get("clash_api"), dict) else {}
    ctrl_host, ctrl_port = _host_port(clash_api.get("external_controller"))
    if ctrl_port:
        for i, ib in enumerate(inbounds):
            port = ib.get("listen_port")
            if port == ctrl_port:
                listen = str(ib.get("listen") or "")
                if listen in ("", "0.0.0.0", "::", "*") or \
                        ctrl_host in ("", "0.0.0.0", "::", "*") or \
                        listen.strip("[]") == ctrl_host:
                    out.add("experimental/clash-controller-port-conflict",
                            "experimental.clash_api.external_controller",
                            f"port {ctrl_port} also used by "
                            f"inbounds[{i}].")
    # Route rule order: sniff / hijack-dns / private-direct
    sniff_at = next((i for i, r in enumerate(rules)
                     if str(r.get("action", "")).lower() == "sniff"), None)
    hijack_at = next((i for i, r in enumerate(rules)
                      if str(r.get("action", "")).lower() == "hijack-dns"),
                     None)
    for i, rule in enumerate(rules):
        protocols = {str(p).lower() for p in _as_list(rule.get("protocol"))}
        if "dns" in protocols and "port" not in rule and \
                "port_range" not in rule and \
                (sniff_at is None or sniff_at > i):
            out.add("route/protocol-dns-without-sniff",
                    f"route.rules[{i}]")
        if has_tun and hijack_at is not None and i < hijack_at and \
                rule.get("ip_is_private") is True:
            target = by_tag.get(str(rule.get("outbound", "")))
            if str(rule.get("outbound", "")) == "direct" or (
                    target and str(target.get("type", "")).lower()
                    == "direct"):
                out.add("route/dns-hijack-after-private-direct",
                        f"route.rules[{i}]")
    # DNS detour through urltest; bootstrap loop
    dns_by_tag = {str(s.get("tag")): s for s in dns_servers if s.get("tag")}
    for i, server in enumerate(dns_servers):
        detour = by_tag.get(str(server.get("detour", "")))
        kind = str(server.get("type", "")).lower()
        if kind in ("https", "h3") and detour and \
                str(detour.get("type", "")).lower() == "urltest":
            out.add("dns/detour-urltest", f"dns.servers[{i}].detour",
                    f"detour '{server.get('detour')}' is urltest.")
    resolver_tags = set()
    if route.get("default_domain_resolver"):
        resolver_tags.add(str(route["default_domain_resolver"]))
    for i, ob in enumerate(outbounds):
        server_host = str(ob.get("server", "") or "")
        if server_host and _ip(server_host) is None:
            tags = set(resolver_tags)
            if ob.get("domain_resolver"):
                tags.add(str(ob["domain_resolver"]))
            for tag in tags:
                dns_server = dns_by_tag.get(tag)
                if not dns_server:
                    continue
                detour_tag = str(dns_server.get("detour", "") or "")
                detour = by_tag.get(detour_tag)
                members = {str(m) for m in _as_list(
                    (detour or {}).get("outbounds"))}
                if detour_tag == str(ob.get("tag", "")) or \
                        str(ob.get("tag", "")) in members:
                    out.add("dns/bootstrap-detour-loop",
                            f"outbounds[{i}].server",
                            f"resolved via '{tag}', which detours "
                            f"through this outbound.")
                    break
        ip = _ip(server_host)
        if ip and any(ip.version == f.version and ip in f
                      for f in fake_nets):
            out.add("outbound/server-is-fakeip", f"outbounds[{i}].server")
        if str(ob.get("type", "")).lower() == "shadowsocks" and \
                _ss2022_bad(ob.get("method"), ob.get("password")):
            out.add("outbound/shadowsocks-2022-key-length",
                    f"outbounds[{i}].password",
                    f"method {ob.get('method')}.")
    for i, ib in enumerate(inbounds):
        if str(ib.get("type", "")).lower() != "shadowsocks":
            continue
        # Kernel-measured (sing-box 1.14.10, ss2022_literal): the
        # inbound password is the server PSK and each user password
        # a user PSK -- single keys, no colon chain; oversize loads
        # but cannot handshake (warn); users without a server PSK
        # refuse the start; chacha20 has no multi-user form;
        # managed servers reject a users list entirely.
        from .ss2022_literal import server_single_state, want_len
        users = _dicts(ib.get("users"))
        if ib.get("managed") is True and users:
            out.add("inbound/managed-users-unsupported",
                    f"inbounds[{i}].users")
        if want_len(ib.get("method")) is None:
            continue
        method = str(ib.get("method", "")).lower()
        if users and "chacha20" in method:
            out.add("inbound/shadowsocks-2022-chacha-multi-user",
                    f"inbounds[{i}].users")
        elif users and not ib.get("password"):
            out.add("inbound/shadowsocks-2022-psk-required",
                    f"inbounds[{i}].password")
        spots = [(ib.get("password"), f"inbounds[{i}].password")]
        spots += [(u.get("password"), f"inbounds[{i}].users[{j}].password")
                  for j, u in enumerate(users)]
        for pw, path in spots:
            state = server_single_state(method, pw, allow_oversize=True)
            if state == "bad":
                out.add("outbound/shadowsocks-2022-key-length", path,
                        f"method {ib.get('method')}.")
            elif state == "oversize":
                out.add("inbound/shadowsocks-2022-key-oversize", path,
                        f"method {ib.get('method')}.")
    return out.rows


# --------------------------------------------------------------------------- #
# mihomo
# --------------------------------------------------------------------------- #

def mihomo_extra(cfg: dict) -> list[tuple[str, str, str]]:
    out = _Out()
    dns = cfg.get("dns") if isinstance(cfg.get("dns"), dict) else {}
    tun = cfg.get("tun") if isinstance(cfg.get("tun"), dict) else {}
    fake_mode = str(dns.get("enhanced-mode", "")).lower() == "fake-ip"
    fake_net = _net(dns.get("fake-ip-range")) if dns.get("fake-ip-range") \
        else (_net("198.18.0.1/16") if fake_mode else None)
    if fake_mode and dns.get("fake-ip-range") and _is_public_net(fake_net):
        out.add("mihomo/fake-ip-range-public", "dns.fake-ip-range",
                f"fake-ip-range={fake_net}.")
    if fake_mode:
        mode = str(dns.get("fake-ip-filter-mode", "blacklist")).lower()
        entries = [str(e).strip() for e in _as_list(dns.get("fake-ip-filter"))]
        if mode in ("blacklist", "") and any(
                e in ("*", "*.*", "+.*") for e in entries):
            out.add("mihomo/fake-ip-filter-all-blacklist",
                    "dns.fake-ip-filter")
        if mode in ("blacklist", ""):
            import re as _re
            stun_entries = [
                e for e in entries
                if _re.search(r"(^|[.*+])stun([.*]|$)",
                              e.lower())]
            if stun_entries:
                out.add("mihomo/fake-ip-filter-stun-exempt",
                        "dns.fake-ip-filter",
                        f"exempts {', '.join(stun_entries[:3])}.")
    if tun.get("enable") is True:
        hijack = [str(h).strip().lower()
                  for h in _as_list(tun.get("dns-hijack"))]
        if hijack and not any(h.startswith("tcp://") for h in hijack):
            out.add("mihomo/tun-dns-hijack-udp-only", "tun.dns-hijack")
        if fake_net is not None:
            for entry in _as_list(tun.get("route-exclude-address")):
                net = _net(entry)
                if net and net.version == fake_net.version and \
                        net.overlaps(fake_net):
                    out.add("mihomo/tun-route-exclude-fakeip",
                            "tun.route-exclude-address",
                            f"excludes {net}.")
    for i, rule in enumerate(_as_list(cfg.get("rules"))):
        if not isinstance(rule, str):
            continue
        parts = [p.strip() for p in rule.split(",")]
        if parts and parts[0].upper() in ("GEOIP", "IP-CIDR", "IP-CIDR6") \
                and "no-resolve" not in [p.lower() for p in parts]:
            out.add("mihomo/geoip-rule-resolves-dns", f"rules[{i}]",
                    f"{parts[0].upper()} rule.")
    global_fp = cfg.get("global-client-fingerprint")
    for i, proxy in enumerate(_dicts(cfg.get("proxies"))):
        path = f"proxies[{i}]"
        if isinstance(proxy.get("reality-opts"), dict) and \
                not proxy.get("client-fingerprint") and not global_fp:
            out.add("mihomo/proxy-reality-no-fingerprint", path,
                    f"proxy '{proxy.get('name', i)}'.")
        if str(proxy.get("type", "")).lower() in ("ss", "shadowsocks") \
                and proxy.get("plugin") and proxy.get("udp") is True:
            out.add("mihomo/proxy-ss-plugin-udp", f"{path}.udp",
                    f"plugin {proxy.get('plugin')}.")
    # Field findings (real-device, 2026-12-18)
    fake6 = _net(dns.get("fake-ip-range6")) \
        if dns.get("fake-ip-range6") else None
    if fake6 is not None and fake6.version == 6 and \
            fake6.subnet_of(ipaddress.ip_network("fc00::/7")):
        out.add("mihomo/fakeip6-ula-pool", "dns.fake-ip-range6",
                f"fake-ip-range6={fake6}.")
    tun_on = tun.get("enable") is True
    inet6 = tun.get("inet6-address")
    if tun_on and inet6:
        out.add("mihomo/tun-inet6-system-check", "tun.inet6-address")
    if tun_on and dns.get("ipv6") is True and fake6 is not None \
            and not inet6:
        out.add("mihomo/fakeip6-without-tun-inet6", "tun.inet6-address")
    if tun_on and str(cfg.get("log-level", "")).lower() in \
            ("warning", "error"):
        out.add("mihomo/log-level-hides-startup", "log-level")
    rules = [str(r) for r in _as_list(cfg.get("rules"))]
    udp443_reject = any(
        "443" in r and "REJECT" in r.upper() and
        ("UDP" in r.upper() or "DST-PORT" in r.upper())
        for r in rules)
    for i, proxy in enumerate(_dicts(cfg.get("proxies"))):
        if str(proxy.get("flow", "")).lower() == "xtls-rprx-vision" \
                and not udp443_reject:
            out.add("mihomo/vision-quic-not-blocked", f"proxies[{i}].flow",
                    f"proxy '{proxy.get('name', i)}'.")
            break
    for i, proxy in enumerate(_dicts(cfg.get("proxies"))):
        if isinstance(proxy.get("reality-opts"), dict):
            out.add("mihomo/reality-xray-compat",
                    f"proxies[{i}].reality-opts",
                    f"proxy '{proxy.get('name', i)}'.")
            break
    if "respect-rules" not in dns:
        entries = []
        for key in ("nameserver", "fallback"):
            entries += _as_list(dns.get(key))
        entries = [e for e in entries if isinstance(e, str)]
        if entries and all("#" in e for e in entries):
            out.add("mihomo/respect-rules-implicit", "dns.respect-rules")
    for section in ("proxy-providers", "rule-providers"):
        providers = cfg.get(section) \
            if isinstance(cfg.get(section), dict) else {}
        for name, provider in providers.items():
            if isinstance(provider, dict):
                url = str(provider.get("url", "") or "")
                if url.lower().startswith("http://"):
                    out.add("mihomo/provider-url-plaintext",
                            f"{section}.{name}.url")
    if tun_on and cfg.get("ipv6") is False:
        out.add("mihomo/ipv6-disabled-tun", "ipv6")
    geox = cfg.get("geox-url") if isinstance(cfg.get("geox-url"), dict) else {}
    if any("github.com" in str(v).lower() for v in geox.values()):
        out.add("mihomo/geox-url-github-direct", "geox-url")
    # External mining batch 1 (2026-12-18)
    for i, group in enumerate(_dicts(cfg.get("proxy-groups"))):
        if (group.get("use") or group.get("filter")) and \
                not group.get("empty-fallback"):
            out.add("mihomo/group-empty-fallback-fail-open",
                    f"proxy-groups[{i}]",
                    f"group '{group.get('name', i)}'.")
    sniffer = cfg.get("sniffer") if isinstance(cfg.get("sniffer"), dict) \
        else {}
    if fake_mode and sniffer.get("enable") is True and \
            sniffer.get("override-destination") is not False:
        covered = {str(e).strip().lower().lstrip("+.")
                   for e in _as_list(dns.get("fake-ip-filter"))}
        covered |= {str(e).strip().lower().lstrip("+.")
                    for e in _as_list(sniffer.get("skip-domain"))}
        for i, proxy in enumerate(_dicts(cfg.get("proxies"))):
            server = str(proxy.get("server", "") or "").strip().lower()
            if server and _ip(server) is None and not any(
                    server == c or server.endswith("." + c)
                    for c in covered if c and "*" not in c):
                out.add("mihomo/sniffer-fakeip-proxy-hostname",
                        f"proxies[{i}].server",
                        f"proxy '{proxy.get('name', i)}'.")
                break
    return out.rows


# --------------------------------------------------------------------------- #
# Xray
# --------------------------------------------------------------------------- #

def _xray_server_addresses(ob: dict) -> list[str]:
    settings = ob.get("settings") if isinstance(ob.get("settings"), dict) \
        else {}
    addresses = []
    for key in ("vnext", "servers"):
        for node in _dicts(settings.get(key)):
            if node.get("address"):
                addresses.append(str(node["address"]))
    if settings.get("address"):
        addresses.append(str(settings["address"]))
    return addresses


def xray_extra(cfg: dict) -> list[tuple[str, str, str]]:
    out = _Out()
    inbounds = _dicts(cfg.get("inbounds"))
    outbounds = _dicts(cfg.get("outbounds"))
    routing = cfg.get("routing") if isinstance(cfg.get("routing"), dict) \
        else {}
    rules = _dicts(routing.get("rules"))
    if str(routing.get("domainStrategy", "asis")).lower() == "asis":
        for i, rule in enumerate(rules):
            ips = [str(v).lower() for v in _as_list(rule.get("ip"))]
            if any(v.startswith("geoip:") for v in ips):
                out.add("xray/routing-asis-ip-rules",
                        f"routing.rules[{i}]")
                break
    pools = []
    fakedns = cfg.get("fakedns")
    for pool in _dicts(fakedns) if isinstance(fakedns, list) else \
            ([fakedns] if isinstance(fakedns, dict) else []):
        net = _net(pool.get("ipPool")) if pool.get("ipPool") else None
        if net is not None:
            pools.append(net)
    dns = cfg.get("dns") if isinstance(cfg.get("dns"), dict) else {}
    dns_servers = [str(s).lower() for s in _as_list(dns.get("servers"))
                   if isinstance(s, str)]
    for i, ib in enumerate(inbounds):
        sniffing = ib.get("sniffing") \
            if isinstance(ib.get("sniffing"), dict) else {}
        overrides = {str(v).lower()
                     for v in _as_list(sniffing.get("destOverride"))}
        if sniffing.get("enabled") and "fakedns" in overrides and \
                not pools and "fakedns" not in dns_servers:
            out.add("xray/sniffing-fakedns-without-pool",
                    f"inbounds[{i}].sniffing.destOverride")
    by_tag = {str(o.get("tag")): o for o in outbounds if o.get("tag")}
    for i, ob in enumerate(outbounds):
        stream = ob.get("streamSettings") \
            if isinstance(ob.get("streamSettings"), dict) else {}
        if str(stream.get("security", "")).lower() == "reality":
            reality = stream.get("realitySettings") \
                if isinstance(stream.get("realitySettings"), dict) else {}
            if not reality.get("fingerprint"):
                out.add("xray/reality-no-fingerprint",
                        f"outbounds[{i}].streamSettings.realitySettings")
        for address in _xray_server_addresses(ob):
            ip = _ip(address)
            if ip and any(ip.version == p.version and ip in p
                          for p in pools):
                out.add("xray/outbound-server-is-fakedns",
                        f"outbounds[{i}].settings")
                break
    for i, bal in enumerate(_dicts(routing.get("balancers"))):
        selector = [s for s in _as_list(bal.get("selector"))
                    if isinstance(s, str) and s]
        matched = [o for tag, o in by_tag.items()
                   if any(tag.startswith(s) for s in selector)]
        fallback = by_tag.get(str(bal.get("fallbackTag", "")))
        targets = matched + ([fallback] if fallback else [])
        if matched and targets and all(
                str(o.get("protocol", "")).lower()
                in ("freedom", "blackhole") for o in targets):
            out.add("xray/balancer-only-direct",
                    f"routing.balancers[{i}].selector")
    routed_tags = {str(r.get("outboundTag")) for r in rules
                   if r.get("outboundTag")}
    for i, ob in enumerate(outbounds):
        if str(ob.get("protocol", "")).lower() == "dns" and i != 0:
            tag = str(ob.get("tag", "") or "")
            if not tag or tag not in routed_tags:
                out.add("xray/dns-outbound-unrouted", f"outbounds[{i}]")
    return out.rows


# --------------------------------------------------------------------------- #
# Hysteria2 / TUIC / WireGuard
# --------------------------------------------------------------------------- #

def hy2_extra(cfg: dict, is_client: bool) -> list[tuple[str, str, str]]:
    out = _Out()
    obfs = cfg.get("obfs") if isinstance(cfg.get("obfs"), dict) else {}
    salamander = obfs.get("salamander") \
        if isinstance(obfs.get("salamander"), dict) else {}
    obfs_password = salamander.get("password") or obfs.get("password")
    auth_passwords: list[Any] = []
    if isinstance(cfg.get("auth"), dict):
        auth = cfg["auth"]
        if auth.get("password"):
            auth_passwords.append(auth["password"])
        userpass = auth.get("userpass") \
            if isinstance(auth.get("userpass"), dict) else {}
        auth_passwords.extend(userpass.values())
    elif isinstance(cfg.get("auth"), str) and cfg["auth"]:
        auth_passwords.append(cfg["auth"])
    if obfs_password and obfs_password in auth_passwords:
        out.add("hysteria2/obfs-password-reuses-auth", "obfs")
    if is_client:
        host, _ = _host_port(cfg.get("server"))
        tls = cfg.get("tls") if isinstance(cfg.get("tls"), dict) else {}
        sni = str(tls.get("sni", "") or "")
        if host and sni and _ip(host) is None and _ip(sni) is None and \
                host.lower() != sni.lower():
            out.add("hysteria2/tls-sni-server-mismatch", "tls.sni",
                    f"server host {host}, sni {sni}.")
    else:
        _, listen_port = _host_port(cfg.get("listen"))
        masquerade = cfg.get("masquerade") \
            if isinstance(cfg.get("masquerade"), dict) else {}
        proxy = masquerade.get("proxy") \
            if isinstance(masquerade.get("proxy"), dict) else {}
        url = str(proxy.get("url", "") or "")
        if url and listen_port:
            try:
                parsed = urlparse(url)
                # .port raises ValueError on an out-of-range or
                # non-numeric port in the config URL.
                port = parsed.port or \
                    (443 if parsed.scheme == "https" else 80)
            except ValueError:
                parsed = None
                port = None
            host_ip = _ip(parsed.hostname or "") if parsed else None
            if host_ip is not None and is_loopback_ip(host_ip) and \
                    port == listen_port:
                out.add("hysteria2/masquerade-proxy-loop",
                        "masquerade.proxy.url")
    return out.rows


def tuic_extra(cfg: dict, is_client: bool) -> list[tuple[str, str, str]]:
    out = _Out()
    relay = cfg.get("relay") if isinstance(cfg.get("relay"), dict) else {}
    node = relay if is_client else cfg
    base = "relay" if is_client else ""
    alpn = [str(a).lower() for a in _as_list(node.get("alpn"))]
    if "h3" in alpn and any(a in ("http/1.1", "h2") for a in alpn):
        out.add("tuic/alpn-http-extra",
                f"{base}.alpn" if base else "alpn")
    if is_client:
        if relay.get("disable_native_certs") is True and \
                not relay.get("certificates"):
            out.add("tuic/disable-native-certs-no-certs",
                    "relay.disable_native_certs")
        local = cfg.get("local") if isinstance(cfg.get("local"), dict) \
            else {}
        if local.get("password") and relay.get("password") and \
                local["password"] == relay["password"]:
            out.add("tuic/local-auth-reuses-relay-password",
                    "local.password")
    return out.rows


def wg_extra(iface: dict, peers: list[dict]) -> list[tuple[str, str, str]]:
    out = _Out()
    def _get(node: dict, key: str) -> Any:
        for k, v in node.items():
            if str(k).lower() == key.lower():
                return v
        return None

    listen = _get(iface, "ListenPort")
    server_peers = [p for p in peers if not _get(p, "Endpoint")]
    if listen and peers and len(server_peers) == len(peers):
        hooks = " ".join(str(_get(iface, k) or "")
                         for k in ("PostUp", "PreUp"))
        # Only fire when hooks exist but look incomplete: a server
        # used purely for tunnel-internal access legitimately has
        # no NAT at all, and must stay clean.
        upper = hooks.upper()
        if hooks.strip() and "MASQUERADE" not in upper and \
                "-A FORWARD" not in upper and \
                "CHAIN FORWARD" not in upper and \
                str(_get(iface, "Table") or "").lower() != "off":
            out.add("wireguard/server-no-nat-hooks", "Interface.PostUp")
    dns_ips = {_ip(part) for part in
               str(_get(iface, "DNS") or "").split(",")}
    dns_ips.discard(None)
    for i, peer in enumerate(peers):
        host, _ = _host_port(_get(peer, "Endpoint"))
        endpoint_ip = _ip(host)
        if endpoint_ip is not None and endpoint_ip in dns_ips:
            out.add("wireguard/dns-equals-endpoint", "Interface.DNS",
                    f"peer {i} endpoint is also the DNS server.")
    psks = [str(_get(p, "PresharedKey")) for p in peers
            if _get(p, "PresharedKey")]
    if len(psks) != len(set(psks)):
        out.add("wireguard/presharedkey-reuse", "Peer.PresharedKey")
    return out.rows
