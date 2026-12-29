"""Data-driven field inventories + extra checks: Hysteria2/TUIC/WireGuard.

Field names/enums/defaults verified 2026-12-14 against:
* Hysteria2 official Full Server/Client Config (hy2.io, v2.hysteria.network)
* TUIC reference client/server config docs (EAimTY/tuic, docs.rs/lib.rs
  mirrors of the README config blocks) + installer sample configs
* wireguard.com quickstart + wg-quick(8)/wg(8) man pages
Items that could not be verified against a primary source are marked
"unverified" in the inventory notes and only ever produce info/warn.

Each check definition is one row:
  code -> (severity, en_title, zh_title, en_problem, zh_problem,
           en_fix, zh_fix, example)
Engines below emit (code, path, detail) tuples; cores.py turns them
into Findings and present.py registers titles/zh/examples from DEFS,
so a code can never exist without beginner text in both languages.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .determinism import (decode_b64_strict, is_absolute_path,
                          is_ascii_digits, is_link_local_ip,
                          is_loopback_ip,
                          is_loopback_net, is_multicast_net,
                          is_private_ip, normalize_path_key)
from .duration_literal import parse_duration_literal

# --------------------------------------------------------------------------- #
# Field inventories: (side, path, type, required, notes)
# Rendered into docs/field-inventory-others.md; counts come from here.
# --------------------------------------------------------------------------- #

HY2_FIELDS: list[tuple[str, str, str, str, str]] = [
    ("server", "listen", "host:port[-port]", "no (:443)", "port range = port hopping, Linux+nft/iptables"),
    ("server", "realm.stunServers", "list[host:port]", "no", "Realms P2P mode"),
    ("server", "realm.stunTimeout/punchTimeout/heartbeatInterval", "duration", "no", "5s/5s/30s"),
    ("server", "realm.insecure", "bool", "no", "skip rendezvous TLS verify (dev)"),
    ("server", "realm.ipMode", "enum dual|v4|v6", "no", ""),
    ("server", "realm.portMapping.enabled/timeout/lifetime", "bool/duration", "no", "UPnP/NAT-PMP"),
    ("server", "tls.cert", "path", "with tls.key", "xor acme; re-read per handshake"),
    ("server", "tls.key", "path", "with tls.cert", ""),
    ("server", "tls.sniGuard", "enum strict|disable|dns-san", "no", "default dns-san"),
    ("server", "tls.clientCA", "path", "no", "mTLS"),
    ("server", "acme.domains", "list[hostname]", "with acme", ""),
    ("server", "acme.email", "email", "no", "account contact"),
    ("server", "acme.ca", "enum letsencrypt|zerossl", "no", ""),
    ("server", "acme.listenHost", "host", "no", "no port"),
    ("server", "acme.dir", "path", "no", ""),
    ("server", "acme.type", "enum http|tls|dns", "no", "challenge type"),
    ("server", "acme.http.altPort", "port", "no", "non-80 needs forwarding"),
    ("server", "acme.tls.altPort", "port", "no", "non-443 needs forwarding"),
    ("server", "acme.dns.name", "string", "with type=dns", "DNS provider"),
    ("server", "acme.dns.config", "map", "no", "provider credentials"),
    ("server", "ech.keyPath", "path", "no", "Encrypted Client Hello"),
    ("both", "obfs.type", "enum salamander|gecko", "with obfs", "breaks HTTP/3 masquerade"),
    ("both", "obfs.salamander.password", "string", "with type", "identical both sides"),
    ("both", "obfs.gecko.password", "string", "with type", ""),
    ("both", "obfs.gecko.minPacketSize", "int bytes", "no (512)", ""),
    ("both", "obfs.gecko.maxPacketSize", "int bytes", "no (1200)", ">=min, <=2048"),
    ("both", "quic.initStreamReceiveWindow", "int bytes", "no (8MiB)", ""),
    ("both", "quic.maxStreamReceiveWindow", "int bytes", "no (8MiB)", ""),
    ("both", "quic.initConnReceiveWindow", "int bytes", "no (20MiB)", "stream:conn ratio 2:5 advised"),
    ("both", "quic.maxConnReceiveWindow", "int bytes", "no (20MiB)", ""),
    ("both", "quic.maxIdleTimeout", "duration", "no (30s)", ""),
    ("server", "quic.maxIncomingStreams", "int", "no (1024)", ""),
    ("both", "quic.disablePathMTUDiscovery", "bool", "no", ""),
    ("server", "quic.disableStatelessReset", "bool", "no", ""),
    ("client", "quic.keepAlivePeriod", "duration", "no (10s)", ""),
    ("client", "quic.disableChromeParrot", "bool", "no", "Chrome fingerprint parroting on by default"),
    ("client", "quic.sockopts.bindInterface", "string", "no", "Linux only"),
    ("client", "quic.sockopts.fwmark", "int", "no", "Linux SO_MARK"),
    ("client", "quic.sockopts.fdControlUnixSocket", "path", "no", "Linux/Android"),
    ("both", "mimic.enabled/interface/xdpMode/path/extraArgs", "bool/string", "no", "fake TCP, Linux, must match both sides; xdpMode native|skb"),
    ("both", "bandwidth.up", "rate (100 mbps)", "no", "Brutal; 0/omitted = no limit"),
    ("both", "bandwidth.down", "rate", "no", "server up = client down"),
    ("both", "bandwidth.disableLossCompensation", "bool", "no", "local upload only"),
    ("server", "ignoreClientBandwidth", "bool", "no", "disables Brutal, server bw limits inert"),
    ("both", "congestion.type", "enum bbr|reno", "no (bbr)", "non-Brutal only"),
    ("both", "congestion.bbrProfile", "enum standard|conservative|aggressive", "no", "only with type=bbr"),
    ("server", "speedTest", "bool", "no", "built-in speed test for clients"),
    ("server", "disableUDP", "bool", "no", "TCP only"),
    ("server", "udpIdleTimeout", "duration", "no (60s)", "NAT-like UDP session timeout"),
    ("server", "auth.type", "enum password|userpass|http|command", "yes", ""),
    ("server", "auth.password", "string", "with type=password", ""),
    ("server", "auth.userpass", "map user->password", "with type=userpass", "client auth is user:password"),
    ("server", "auth.http.url", "url", "with type=http", "POST addr/auth/tx, expects {ok,id}"),
    ("server", "auth.http.insecure", "bool", "no", "HTTPS backend only"),
    ("server", "auth.command", "path", "with type=command", "run as: command addr auth tx"),
    ("server", "resolver.type", "enum udp|tcp|tls|https", "no", "omitted = system resolver"),
    ("server", "resolver.udp.addr/timeout", "host:port/duration", "with type", "plaintext"),
    ("server", "resolver.tcp.addr/timeout", "host:port/duration", "with type", "plaintext"),
    ("server", "resolver.tls.addr/timeout/sni/insecure", "host:port/duration/host/bool", "with type", "DoT, default port 853"),
    ("server", "resolver.https.addr/timeout/sni/insecure", "host:port/duration/host/bool", "with type", "DoH, default port 443"),
    ("server", "sniff.enable", "bool", "no", "DPI domain extraction"),
    ("server", "sniff.timeout", "duration", "no (2s)", "TCP only"),
    ("server", "sniff.rewriteDomain", "bool", "no", ""),
    ("server", "sniff.tcpPorts", "port list/range/all", "no (all)", ""),
    ("server", "sniff.udpPorts", "port list/range/all", "no (all)", ""),
    ("server", "acl.rules", "list[{outbound,match}]", "one ACL source", "no match = catch-all"),
    ("server", "acl.rulesFile", "path", "one ACL source", ""),
    ("server", "acl.file", "path", "one ACL source", "legacy syntax (deprecated)"),
    ("server", "acl.inline", "list[string]", "one ACL source", "legacy syntax (deprecated)"),
    ("server", "acl.geoip/geosite", "path", "no", "auto-downloaded if omitted and used"),
    ("server", "acl.geoUpdateInterval", "duration", "no (168h)", ""),
    ("server", "outbounds[].name", "string", "with outbounds", "referenced by ACL"),
    ("server", "outbounds[].type", "enum direct|socks5|http", "with outbounds", "no ACL = only first used"),
    ("server", "outbounds[].socks5.addr/username/password", "host:port/string", "addr with type", ""),
    ("server", "outbounds[].http.url/insecure", "url/bool", "url with type", "HTTP outbound rejects UDP"),
    ("server", "outbounds[].direct.mode", "enum auto|64|46|6|4", "no", "YAML parses 64/46/6/4 as ints"),
    ("server", "outbounds[].direct.bindIPv4/bindIPv6", "IP", "no", "xor bindDevice"),
    ("server", "outbounds[].direct.bindDevice", "string", "no", "xor bindIPv4/6"),
    ("server", "outbounds[].direct.fastOpen", "bool", "no", "TCP fast open"),
    ("server", "trafficStats.listen", "host:port", "with trafficStats", "HTTP API, can kick users"),
    ("server", "trafficStats.secret", "string", "no (strongly advised)", "Authorization header"),
    ("server", "masquerade.type", "enum file|proxy|string", "with masquerade", "omitted = 404 for probers"),
    ("server", "masquerade.file.dir", "path", "with type=file", ""),
    ("server", "masquerade.proxy.url", "url|unix socket", "with type=proxy", ""),
    ("server", "masquerade.proxy.rewriteHost", "bool", "no", "needed for vhost upstreams"),
    ("server", "masquerade.proxy.insecure", "bool", "no", ""),
    ("server", "masquerade.proxy.xForwarded", "bool", "no", "X-Forwarded-* headers"),
    ("server", "masquerade.string.content", "string", "with type=string", ""),
    ("server", "masquerade.string.headers", "map", "no", ""),
    ("server", "masquerade.string.statusCode", "int 100-599", "no (200)", ""),
    ("server", "masquerade.listenHTTP", "host:port", "no", "TCP HTTP masquerade, :80 typical"),
    ("server", "masquerade.listenHTTPS", "host:port", "no", "TCP HTTPS masquerade, :443 typical"),
    ("server", "masquerade.forceHTTPS", "bool", "no", "redirect HTTP->HTTPS"),
    ("client", "server", "host[:port]|hysteria2:// URI|realm URI", "yes", "port defaults 443; URI form forbids separate auth/tls"),
    ("client", "realm.stunServers", "list[host:port]", "no", "Realms P2P mode (client page; same tuning as server)"),
    ("client", "realm.stunTimeout/punchTimeout", "duration", "no", "no heartbeatInterval on client"),
    ("client", "realm.insecure", "bool", "no", "skip rendezvous TLS verify (dev)"),
    ("client", "realm.ipMode", "enum dual|v4|v6", "no", ""),
    ("client", "realm.portMapping.enabled/timeout/lifetime", "bool/duration", "no", "UPnP/NAT-PMP"),
    ("server", "acl.rules[].outbound", "string", "yes per rule", "direct/reject/default built-in or a named outbound; case-insensitive"),
    ("server", "acl.rules[].match", "string", "no", "omitted = catch-all; expr language since 2.14.0"),
    ("server", "acl.rules[].hijack", "IP", "no", "redirect target address; IP only, port unchanged (2.14.0)"),
    ("server", "acl.rules[].legacy", "string", "no", "legacy-syntax lines mixed into rules (2.14.0)"),
    ("server", "acl.rules[].legacyFile", "path", "no", "legacy rules file mixed into rules (2.14.0)"),
    ("client", "auth", "string", "yes (non-URI)", "user:password for userpass"),
    ("client", "tls.sni", "hostname", "no", "defaults to server host"),
    ("client", "tls.insecure", "bool", "no", "disable verification"),
    ("client", "tls.pinSHA256", "hex fingerprint", "no", "64 hex chars, colons optional"),
    ("client", "tls.ca", "path", "no", "custom CA"),
    ("client", "tls.clientCertificate/clientKey", "path", "pair", "mTLS"),
    ("client", "tls.ech", "base64|path", "no", "server must enable ECH"),
    ("client", "transport.type", "enum udp", "no", "only udp exists"),
    ("client", "transport.udp.hopInterval", "duration", "no (30s)", "xor min/maxHopInterval"),
    ("client", "transport.udp.minHopInterval/maxHopInterval", "duration", "pair", "random hop interval"),
    ("client", "fastOpen", "bool", "no", "accepts before server confirms reachability"),
    ("client", "lazy", "bool", "no", "connect on first inbound connection"),
    ("client", "socks5.listen/username/password/disableUDP", "host:port/string/bool", "listen with mode", "at least one mode required"),
    ("client", "http.listen/username/password/realm", "host:port/string", "listen with mode", "same listen as socks5 = combined port"),
    ("client", "tcpForwarding[].listen/remote", "host:port", "pair", ""),
    ("client", "udpForwarding[].listen/remote/timeout", "host:port/duration", "pair", "timeout default 60s"),
    ("client", "tcpTProxy.listen", "host:port", "with mode", "Linux only"),
    ("client", "udpTProxy.listen/timeout", "host:port/duration", "with mode", "Linux only"),
    ("client", "tcpRedirect.listen", "host:port", "with mode", "Linux only"),
    ("client", "tun.name", "string", "no", "macOS must be utunNNN"),
    ("client", "tun.mtu", "int", "no (1500)", ""),
    ("client", "tun.timeout", "duration", "no (5m)", "UDP session timeout"),
    ("client", "tun.address.ipv4", "CIDR /30", "no", "sing-tun system stack"),
    ("client", "tun.address.ipv6", "CIDR /126", "no", ""),
    ("client", "tun.route.ipv4/ipv6", "list[CIDR]", "no", "defaults 0.0.0.0/0, ::/0 when route set"),
    ("client", "tun.route.ipv4Exclude/ipv6Exclude", "list[CIDR]", "advised", "exclude server IP or routing loop"),
]

TUIC_FIELDS: list[tuple[str, str, str, str, str]] = [
    ("client", "relay.server", "host:port", "yes", ""),
    ("client", "relay.ip (server_ip)", "IP", "no", "override DNS resolution; exact key name unverified across forks"),
    ("client", "relay.uuid", "UUID", "v5 yes", "xor token (v4)"),
    ("client", "relay.password", "string", "v5 yes", ""),
    ("client", "relay.token", "string", "v4 only", "deprecated TUIC v4 auth"),
    ("client", "relay.certificates", "list[path]", "no", "extra CA certs for TLS"),
    ("client", "relay.sni", "hostname", "no", "mihomo-style; unverified in reference client"),
    ("client", "relay.disable_sni", "bool", "no", "mihomo-style; unverified in reference client"),
    ("client", "relay.skip_cert_verify", "bool", "no", "also spelled insecure/allow_insecure in panels"),
    ("both", "udp_relay_mode", "enum native|quic", "no (native)", "client relay.* / server top-level in some forks"),
    ("both", "congestion_control", "enum cubic|new_reno|bbr", "no", "also congestion-controller in old configs"),
    ("both", "alpn", "list[string]", "no (empty)", "h3 expected; spdy/3.1 is v4-era"),
    ("both", "zero_rtt_handshake", "bool", "no (false)", "replay risk; reduce-rtt in old configs"),
    ("client", "relay.heartbeat", "duration", "no (3s)", "heartbeat-interval ms in mihomo/old configs"),
    ("client", "relay.connection_timeout", "duration", "no", "exact key name unverified; timeout also seen"),
    ("both", "send_window", "int bytes", "no (16MiB client/16MiB server)", "unacked bytes to peer"),
    ("both", "receive_window", "int bytes", "no (8-16MiB)", "per-stream unacked from peer"),
    ("both", "gc_interval", "duration", "no (3s)", "UDP fragment GC interval"),
    ("both", "gc_lifetime", "duration", "no (15s)", "UDP fragment lifetime"),
    ("client", "relay.max_udp_relay_packet_size", "int bytes", "no", "mihomo name; reference uses max_packet_size locally"),
    ("client", "local.server", "host:port", "yes", "SOCKS5 inbound"),
    ("client", "local.username/password", "string", "pair", "SOCKS5 auth"),
    ("client", "local.dual_stack", "bool", "no", ""),
    ("client", "local.max_packet_size", "int bytes", "no (1500)", "SOCKS5 external packet cap"),
    ("server", "server", "host:port", "yes", "[::]:443 dual-stack typical"),
    ("server", "users", "map UUID->password", "yes", ""),
    ("server", "certificate", "path", "pair with private_key", "also tls.certificate in fork TOML"),
    ("server", "private_key", "path", "pair with certificate", ""),
    ("server", "udp_relay_ipv6", "bool", "no (true)", "separate IPv6 UDP sockets"),
    ("server", "dual_stack", "bool", "no", "platform-dependent if unset"),
    ("server", "auth_timeout", "duration", "no (3s)", "wait for auth command"),
    ("server", "task_negotiation_timeout", "duration", "no (3s)", ""),
    ("server", "max_idle_time", "duration", "no (10s)", "idle connection close"),
    ("server", "max_external_packet_size", "int bytes", "no (1500)", "outbound UDP socket cap"),
    ("server", "restful_server", "host:port", "no", "fork/panel field, unverified in reference; online-user API"),
    ("server", "restful.token/secret", "string", "advised with restful", "fork field, unverified"),
    ("both", "log_level", "enum trace|debug|info|warn|error|off", "no (warn)", ""),
]

WG_FIELDS: list[tuple[str, str, str, str, str]] = [
    ("interface", "PrivateKey", "44-char base64 (32B)", "yes", "wg genkey; secret"),
    ("interface", "ListenPort", "port 1-65535", "no", "random if omitted; servers set it"),
    ("interface", "FwMark", "uint32", "no", "0/off clears; wg-quick sets one for /0 routes"),
    ("interface", "Address", "list[IP[/prefix]]", "wg-quick yes", "repeatable; no prefix = host route"),
    ("interface", "DNS", "list[IP|search-domain]", "no", "repeatable; resolvconf"),
    ("interface", "MTU", "int", "no (auto)", "auto = route MTU-80; PPPoE 1492->1412"),
    ("interface", "Table", "auto|off|number|name", "no (auto)", "off = no routes installed"),
    ("interface", "PreUp/PostUp/PreDown/PostDown", "shell command", "no", "run via bash as root, %i = interface; repeatable"),
    ("interface", "SaveConfig", "bool", "no (false)", "true rewrites file from live state on down"),
    ("peer", "PublicKey", "44-char base64 (32B)", "yes", "wg pubkey of peer private key"),
    ("peer", "PresharedKey", "44-char base64 (32B)", "no", "wg genpsk; identical both sides"),
    ("peer", "AllowedIPs", "list[CIDR]", "yes", "cryptokey routing; repeatable"),
    ("peer", "Endpoint", "host:port", "client yes", "hostname resolved at bring-up"),
    ("peer", "PersistentKeepalive", "seconds 0-65535", "no (off)", "25 typical behind NAT"),
]

INVENTORIES = {"hysteria2": HY2_FIELDS, "tuic": TUIC_FIELDS, "wireguard": WG_FIELDS}

# --------------------------------------------------------------------------- #
# Check definitions. Severity: error|warn|info.
# --------------------------------------------------------------------------- #

def _d(rows):
    return {r[0]: r[1:] for r in rows}


DEFS: dict[str, tuple] = {}
DEFS.update(_d([
 ("hysteria2/unknown-field","warn","Unknown top-level field (possible typo)","不认识的顶层字段（可能拼写错误）","This key is not a documented Hysteria2 client/server field, so it is silently ignored — a typo here means the setting you wanted never applies.","这个键不是 Hysteria2 文档里的字段，会被静默忽略——拼写错误意味着你想要的设置根本没生效。","Check the spelling against the full client/server config docs, or delete the key.","对照官方完整配置文档核对拼写，或者删掉这个键。","# e.g. bandwith: -> bandwidth:"),
 ("hysteria2/listen-default","info","No listen address (defaults to :443)","没写 listen（默认 :443）","listen is omitted, so the server listens on :443 UDP on all interfaces.","没写 listen，服务端默认在所有网卡的 UDP 443 端口监听。","Fine if intended; write listen explicitly to avoid surprises.","如果是故意的没问题；建议明确写上 listen 避免意外。","listen: :443"),
 ("hysteria2/listen-range-invalid","error","Listen port range is invalid","listen 端口范围写错了","The port-hopping range in listen is reversed or out of 1-65535, so the server cannot set up hopping.","listen 里的端口跳跃范围反了或超出 1-65535，服务端没法设置端口跳跃。","Write a rising range inside 1-65535, e.g. :20000-50000.","写成递增且在 1-65535 内的范围，比如 :20000-50000。","listen: :20000-50000"),
 ("hysteria2/listen-range-huge","warn","Port-hopping range is enormous","端口跳跃范围大得离谱","This hopping range spans over 20000 ports; the server must install firewall redirects for all of them, which is slow and can clash with other services.","这个端口跳跃范围超过两万个端口，服务端要为全部端口装防火墙重定向，又慢又容易和别的服务冲突。","Use a few thousand ports at most, e.g. :20000-30000.","最多用几千个端口，比如 :20000-30000。","listen: :20000-30000"),
 ("hysteria2/tls-sni-guard-unknown","error","tls.sniGuard value is not recognised","tls.sniGuard 的值不认识","sniGuard must be strict, disable or dns-san; anything else is rejected at startup.","sniGuard 只能是 strict、disable 或 dns-san；写别的启动会被拒绝。","Use strict (safest) or delete the line for the dns-san default.","用 strict（最安全），或删掉这一行用默认 dns-san。","tls:\n  sniGuard: strict"),
 ("hysteria2/tls-sni-guard-disabled","info","SNI guard is disabled","SNI 检查关掉了","sniGuard: disable accepts any SNI in the handshake, which weakens the HTTP/3 camouflage a little.","sniGuard: disable 会接受握手里任何 SNI，HTTP/3 形态会弱一点。","Prefer strict or the dns-san default unless clients need other SNIs.","除非客户端需要别的 SNI，建议用 strict 或默认 dns-san。","tls:\n  sniGuard: strict"),
 ("hysteria2/acme-domains-missing","error","ACME has no domains","ACME 没写域名","acme.domains is empty, so there is no name to issue a certificate for.","acme.domains 是空的，没有域名可以申请证书。","List your server domain(s) under acme.domains.","在 acme.domains 下面列出你的服务器域名。","acme:\n  domains:\n    - example.com"),
 ("hysteria2/acme-domain-invalid","warn","ACME domain does not look like a hostname","ACME 域名不像主机名","An acme.domains entry is not a valid hostname (IP, URL, wildcard or typo), so issuance will fail.","acme.domains 里有一项不是合法主机名（IP、网址、通配符或拼写错误），证书申请会失败。","Write plain hostnames that resolve to this server.","写能解析到这台服务器的普通主机名。","acme:\n  domains:\n    - example.com"),
 ("hysteria2/acme-email-missing","info","ACME has no email","ACME 没写邮箱","Without acme.email the CA cannot warn you about expiry or account problems.","没写 acme.email，证书到期或账户有问题时 CA 没法通知你。","Add an email you actually read.","加一个你会看的邮箱。","acme:\n  email: you@example.com"),
 ("hysteria2/acme-ca-unknown","error","acme.ca is not a known CA","acme.ca 不是已知的 CA","acme.ca must be letsencrypt or zerossl.","acme.ca 只能是 letsencrypt 或 zerossl。","Pick one of the two, or delete the line.","二选一，或者删掉这一行。","acme:\n  ca: letsencrypt"),
 ("hysteria2/acme-type-unknown","error","acme.type is not a known challenge","acme.type 不是已知的验证方式","acme.type must be http, tls or dns.","acme.type 只能是 http、tls 或 dns。","Use http (needs port 80) or dns (needs provider config).","用 http（需要 80 端口）或 dns（需要服务商配置）。","acme:\n  type: http"),
 ("hysteria2/acme-alt-port-invalid","error","ACME altPort is not a valid port","ACME altPort 不是合法端口","The ACME challenge altPort is outside 1-65535.","ACME 验证的 altPort 超出 1-65535。","Use a real port, and forward 80/443 to it.","用真实端口，并把 80/443 转发到它。","acme:\n  http:\n    altPort: 8888"),
 ("hysteria2/acme-alt-port-forwarding","info","ACME altPort needs port forwarding","ACME altPort 需要端口转发","A non-standard ACME challenge port only works if 80 (http) or 443 (tls) is forwarded/reverse-proxied to it; otherwise issuance fails.","非标准的 ACME 验证端口只有在 80（http）或 443（tls）转发/反代到它时才行，否则申请失败。","Forward the standard port to altPort, or use the dns challenge.","把标准端口转发到 altPort，或改用 dns 验证。","acme:\n  type: dns"),
 ("hysteria2/acme-dns-name-missing","error","ACME DNS challenge has no provider","ACME DNS 验证没写服务商","acme.type is dns but acme.dns.name (the DNS provider) is missing.","acme.type 是 dns，但没写 acme.dns.name（DNS 服务商）。","Set acme.dns.name and its config credentials.","写上 acme.dns.name 和对应的凭据配置。","acme:\n  type: dns\n  dns:\n    name: cloudflare"),
 ("hysteria2/auth-command-missing","error","Command auth has no command","command 鉴权没写命令","auth.type is command but auth.command is empty, so every login is rejected.","auth.type 是 command，但 auth.command 是空的，所有登录都会被拒绝。","Set auth.command to your auth program's path.","把 auth.command 设为你的鉴权程序路径。","auth:\n  type: command\n  command: /etc/hysteria/auth.sh"),
 ("hysteria2/auth-command-relative","info","Auth command is a relative path","鉴权命令是相对路径","A relative auth.command depends on the server's working directory, which differs between manual runs and systemd.","相对路径的 auth.command 取决于服务端的工作目录，手动运行和 systemd 下不一样。","Use an absolute path.","用绝对路径。","command: /etc/hysteria/auth.sh"),
 ("hysteria2/auth-http-url-invalid","error","HTTP auth URL is invalid","HTTP 鉴权网址写错了","auth.http.url is not an http:// or https:// URL, so the backend can never be reached.","auth.http.url 不是 http:// 或 https:// 网址，后端永远连不上。","Write the full backend URL.","写完整的后端网址。","auth:\n  type: http\n  http:\n    url: https://auth.example.com/check"),
 ("hysteria2/auth-http-plaintext","warn","HTTP auth sends credentials in plaintext","HTTP 鉴权明文发送凭据","The auth backend URL is plain http:// to a non-local host: client passwords travel unencrypted to it.","鉴权后端是明文 http:// 且不在本机：客户端密码会明文发过去。","Use https:// for the backend, or keep it on 127.0.0.1.","后端改用 https://，或只放在 127.0.0.1。","url: https://auth.example.com/check"),
 ("hysteria2/auth-userpass-shared-password","info","Several users share one password","多个用户共用同一个密码","Multiple userpass users have the identical password, so per-user revocation and traffic stats lose meaning.","多个 userpass 用户密码完全相同，单独吊销和流量统计就没意义了。","Give each user a different random password.","每个用户给不同的随机密码。","userpass:\n  alice: \"random-password-a\"\n  bob: \"random-password-b\""),
 ("hysteria2/auth-username-colon","warn","Username contains a colon","用户名里有冒号","Clients log in as username:password, so a colon inside the username makes the login string ambiguous.","客户端用 用户名:密码 登录，用户名里有冒号会让登录串分不清。","Rename the user without a colon.","把用户名改成不带冒号的。","userpass:\n  alice: \"a-long-random-password\""),
 ("hysteria2/speedtest-enabled","info","Built-in speed test is enabled","内置测速开着","speedTest lets authenticated clients run download/upload tests against this server, using its bandwidth.","speedTest 允许已鉴权客户端对这台服务器跑上下行测速，会占用带宽。","Keep it only if you actually use it.","确实要用才留着。","speedTest: false"),
 ("hysteria2/disable-udp","info","UDP forwarding is disabled","UDP 转发关掉了","disableUDP means only TCP works through this server; games, calls, DNS-over-UDP and QUIC sites will break for clients.","disableUDP 表示这台服务器只通 TCP；游戏、通话、UDP DNS 和 QUIC 网站对客户端都会坏。","Remove it unless UDP abuse is your concern.","除非担心 UDP 滥用，否则删掉。","disableUDP: false"),
 ("hysteria2/udp-idle-timeout-invalid","warn","udpIdleTimeout is not a valid duration","udpIdleTimeout 不是合法时长","udpIdleTimeout must be a duration like 60s or 2m.","udpIdleTimeout 要写成 60s、2m 这样的时长。","Write e.g. udpIdleTimeout: 60s.","写比如 udpIdleTimeout: 60s。","udpIdleTimeout: 60s"),
 ("hysteria2/udp-idle-timeout-absurd","warn","udpIdleTimeout is extreme","udpIdleTimeout 太极端","Very short UDP idle timeouts kill quiet UDP sessions; very long ones pin a local port per session for ages.","太短会杀掉安静的 UDP 会话；太长会让每个会话长期占一个本地端口。","60s (the default) suits most servers.","60s（默认值）适合大多数服务器。","udpIdleTimeout: 60s"),
 ("hysteria2/sniff-timeout-absurd","warn","Sniff timeout is extreme","嗅探超时太极端","sniff.timeout delays TCP connections while DPI looks for a domain; over ~10s users feel hangs, near zero it never succeeds.","sniff.timeout 会在 DPI 找域名时拖住 TCP 连接；超过约 10 秒用户会觉得卡，接近零则永远嗅探不到。","Keep the 2s default.","保持默认 2s。","sniff:\n  enable: true\n  timeout: 2s"),
 ("hysteria2/sniff-ports-invalid","warn","Sniff port list is invalid","嗅探端口列表写错了","sniff.tcpPorts/udpPorts must be 'all' or comma-separated ports/ranges like 80,443,8000-9000.","sniff.tcpPorts/udpPorts 要写 all，或逗号分隔的端口/范围如 80,443,8000-9000。","Fix the list, or delete it to sniff all ports.","改对列表，或删掉表示嗅探所有端口。","sniff:\n  tcpPorts: 80,443"),
 ("hysteria2/sniff-all-ports","info","Sniffing runs on all ports","嗅探跑在所有端口上","Sniffing is enabled with no port list, so every TCP/UDP flow is DPI-inspected; limiting to 80/443 is cheaper and less invasive.","嗅探开着又没限定端口，所有 TCP/UDP 流量都被 DPI 检查；限定 80/443 更省也更少干扰。","Set tcpPorts: 80,443 unless ACL needs more.","除非 ACL 需要更多，设 tcpPorts: 80,443。","sniff:\n  enable: true\n  tcpPorts: 80,443"),
 ("hysteria2/resolver-addr-missing","error","Resolver has no address","resolver 没写地址","The chosen resolver type has no addr, so DNS lookups have nowhere to go.","选的 resolver 类型没有 addr，DNS 查询没地方去。","Set resolver.<type>.addr, e.g. 1.1.1.1:443 for https.","写上 resolver.<类型>.addr，比如 https 用 1.1.1.1:443。","resolver:\n  type: https\n  https:\n    addr: 1.1.1.1:443\n    sni: cloudflare-dns.com"),
 ("hysteria2/resolver-addr-invalid","warn","Resolver address is not host:port","resolver 地址不是 主机:端口","resolver addr should be host:port (53 udp/tcp, 853 tls, 443 https).","resolver 的 addr 应是 主机:端口（udp/tcp 53、tls 853、https 443）。","Write e.g. 1.1.1.1:443.","写比如 1.1.1.1:443。","addr: 1.1.1.1:443"),
 ("hysteria2/resolver-timeout-absurd","warn","Resolver timeout is extreme","resolver 超时太极端","A huge resolver timeout makes every new domain hang; a tiny one fails on slow networks.","resolver 超时太大，每个新域名都会卡；太小在慢网络上直接失败。","4s-10s is the documented range.","文档范围是 4s-10s。","timeout: 4s"),
 ("hysteria2/resolver-sni-missing","warn","Encrypted resolver has no SNI","加密 resolver 没写 SNI","resolver tls/https dials an IP with no sni, so certificate verification has no name to check and may fail.","resolver tls/https 拨的是 IP 又没写 sni，证书验证没有名字可核对，可能失败。","Set sni to the DNS provider's hostname.","把 sni 设为 DNS 服务商的主机名。","sni: cloudflare-dns.com"),
 ("hysteria2/acl-legacy-syntax","info","ACL uses the legacy syntax","ACL 用的是旧语法","acl.file/inline use the legacy ACL syntax; the rules/rulesFile form is the current one.","acl.file/inline 是旧 ACL 语法；现在的写法是 rules/rulesFile。","Migrate when convenient; legacy still works.","方便时迁移；旧语法还能用。","acl:\n  rules:\n    - outbound: direct"),
 ("hysteria2/acl-empty","warn","ACL section is empty","ACL 段是空的","An acl section with no rules source does nothing; traffic all goes to the default outbound.","没有规则来源的 acl 段不起作用；流量全走默认出站。","Add rules, or delete the acl section.","加上规则，或删掉 acl 段。","acl:\n  rules:\n    - outbound: reject\n      match: geoip(\"cn\")"),
 ("hysteria2/acl-rule-no-outbound","error","ACL rule has no outbound","ACL 规则没写出站","An acl.rules entry has no outbound, so matching traffic has nowhere to go.","有一条 acl.rules 没写 outbound，匹配的流量没地方去。","Give every rule an outbound (direct/reject/yours).","每条规则都给出站（direct/reject/你定义的）。","- outbound: direct"),
 ("hysteria2/acl-rule-outbound-undefined","error","ACL rule outbound is not defined","ACL 规则的出站不存在","An acl.rules entry points at an outbound that is neither direct/reject nor a named outbound, so matching traffic has nowhere to go.","有一条 acl.rules 指向的出站既不是 direct/reject，也不是已定义的出站名，匹配的流量没地方去。","Use direct, reject, or the name of a defined outbound.","用 direct、reject，或已定义出站的名字。","acl:\n  rules:\n    - outbound: direct"),
 ("hysteria2/acl-rule-unreachable","warn","ACL rule can never be reached","ACL 规则永远匹配不到","A rule with no match condition catches everything, so rules after it never run.","没有 match 条件的规则会兜住全部流量，后面的规则永远不执行。","Move the catch-all rule to the end.","把兜底规则移到最后。","acl:\n  rules:\n    - outbound: reject\n      match: geoip(\"cn\")\n    - outbound: direct"),
 ("hysteria2/acl-rule-hijack-not-ip","error","ACL hijack target is not an IP address","ACL hijack 目标不是 IP 地址","acl.rules hijack redirects the connection to another address; it must be an IPv4/IPv6 address, not a domain name (the port is unchanged).","acl.rules 的 hijack 把连接重定向到另一个地址；必须是 IPv4/IPv6 地址，不能是域名（端口不变）。","Write the target IP, e.g. hijack: 1.1.1.1.","写目标 IP，比如 hijack: 1.1.1.1。","- outbound: default\n  hijack: 1.1.1.1"),
 ("hysteria2/acl-geo-interval-absurd","warn","Geo database update interval is extreme","Geo 数据库更新间隔太极端","acl.geoUpdateInterval far from the 168h default either hammers the download source or leaves geo data stale for months.","acl.geoUpdateInterval 离默认 168h 太远，要么频繁下载，要么 geo 数据几个月不更新。","Keep 168h (weekly).","保持 168h（每周）。","geoUpdateInterval: 168h"),
 ("hysteria2/outbound-duplicate-name","error","Two outbounds share a name","两个出站重名","Outbound names must be unique; ACL rules refer to them by name.","出站名字必须唯一；ACL 规则按名字引用。","Rename one outbound.","给其中一个改名。","outbounds:\n  - name: direct-main\n    type: direct"),
 ("hysteria2/outbound-type-unknown","error","Outbound type is not recognised","出站类型不认识","Outbound type must be direct, socks5 or http.","出站类型只能是 direct、socks5 或 http。","Pick one of the three.","三选一。","- name: main\n  type: direct"),
 ("hysteria2/outbound-socks5-addr-missing","error","SOCKS5 outbound has no address","SOCKS5 出站没写地址","A socks5 outbound without socks5.addr cannot connect anywhere.","socks5 出站没有 socks5.addr，哪儿都连不上。","Set socks5.addr to host:port.","把 socks5.addr 设为 主机:端口。","socks5:\n  addr: 127.0.0.1:1080"),
 ("hysteria2/outbound-http-url-invalid","error","HTTP outbound URL is invalid","HTTP 出站网址写错了","An http outbound needs http.url as an http:// or https:// proxy URL.","http 出站需要 http.url 是 http:// 或 https:// 的代理网址。","Write the full proxy URL.","写完整的代理网址。","http:\n  url: http://127.0.0.1:8080"),
 ("hysteria2/outbound-http-insecure","warn","HTTP outbound skips TLS verification","HTTP 出站不验证证书","outbounds http.insecure disables verification of the upstream HTTPS proxy.","出站 http.insecure 关掉了对上游 HTTPS 代理的证书验证。","Remove insecure unless the upstream is self-signed on purpose.","除非上游故意自签，否则删掉 insecure。","http:\n  url: https://proxy.example.com"),
 ("hysteria2/outbound-direct-bind-conflict","error","Direct outbound bind options conflict","direct 出站绑定选项冲突","bindDevice cannot be combined with bindIPv4/bindIPv6.","bindDevice 不能和 bindIPv4/bindIPv6 同时写。","Keep either the device or the addresses.","保留设备或地址，二选一。","direct:\n  bindDevice: eth0"),
 ("hysteria2/outbound-direct-mode-unknown","error","Direct outbound mode is not recognised","direct 出站模式不认识","direct.mode must be auto, 64, 46, 6 or 4.","direct.mode 只能是 auto、64、46、6 或 4。","Use auto unless you need a fixed family.","除非要固定协议族，用 auto。","direct:\n  mode: auto"),
 ("hysteria2/outbounds-without-acl","info","Extra outbounds are unused without ACL","没有 ACL 时多余出站不会被用","Without ACL, all traffic uses the first outbound and the rest are ignored.","没有 ACL 时所有流量用第一个出站，其余被忽略。","Add ACL rules, or delete the unused outbounds.","加上 ACL 规则，或删掉没用的出站。","acl:\n  rules:\n    - outbound: direct"),
 ("hysteria2/masquerade-status-invalid","warn","Masquerade status code is invalid","回落站状态码不合法","masquerade.string.statusCode must be an HTTP status 100-599.","masquerade.string.statusCode 必须是 100-599 的 HTTP 状态码。","Use 200 (default) or a believable error like 404.","用 200（默认）或像 404 这样可信的错误码。","string:\n  content: hello\n  statusCode: 200"),
 ("hysteria2/masquerade-proxy-url-invalid","error","Masquerade proxy URL is invalid","回落站代理网址写错了","masquerade.proxy.url must be an http(s):// URL or a unix socket path.","masquerade.proxy.url 必须是 http(s):// 网址或 unix socket 路径。","Point it at a real website, e.g. https://example.com.","指向真实网站，比如 https://example.com。","proxy:\n  url: https://example.com\n  rewriteHost: true"),
 ("hysteria2/masquerade-no-rewrite-host","info","Masquerade proxy does not rewrite Host","回落站代理没改写 Host","Without rewriteHost, virtual-host upstreams often serve the wrong site or an error to probers.","没开 rewriteHost，虚拟主机上游经常给探测者返回错站或错误。","Set rewriteHost: true for public websites.","代理公开网站时设 rewriteHost: true。","proxy:\n  url: https://example.com\n  rewriteHost: true"),
 ("hysteria2/masquerade-listen-invalid","warn","Masquerade HTTP/HTTPS listen is invalid","回落站 HTTP/HTTPS 监听写错了","masquerade.listenHTTP/listenHTTPS must be host:port with a valid port (80/443 typical).","masquerade.listenHTTP/listenHTTPS 必须是 主机:端口 且端口合法（通常 80/443）。","Use :80 and :443.","用 :80 和 :443。","masquerade:\n  listenHTTP: :80\n  listenHTTPS: :443"),
 ("hysteria2/masquerade-force-https-orphan","warn","forceHTTPS without HTTPS masquerade","forceHTTPS 没有 HTTPS 回落站配合","forceHTTPS redirects HTTP to HTTPS, but no listenHTTPS is set, so visitors land nowhere.","forceHTTPS 把 HTTP 跳到 HTTPS，但没设 listenHTTPS，访客无处可去。","Add listenHTTPS: :443, or drop forceHTTPS.","加上 listenHTTPS: :443，或删掉 forceHTTPS。","masquerade:\n  listenHTTP: :80\n  listenHTTPS: :443\n  forceHTTPS: true"),
 ("hysteria2/traffic-stats-secret-weak","warn","Traffic stats secret is weak","流量统计 secret 太弱","trafficStats.secret is short or a placeholder; the API can kick users.","trafficStats.secret 太短或占位值；这个 API 能踢用户。","Use a long random secret.","用一串够长的随机 secret。","trafficStats:\n  listen: 127.0.0.1:9999\n  secret: \"a-long-random-secret\""),
 ("hysteria2/traffic-stats-listen-invalid","warn","Traffic stats listen is invalid","流量统计监听写错了","trafficStats.listen must be host:port with a valid port.","trafficStats.listen 必须是 主机:端口 且端口合法。","Use 127.0.0.1:9999.","用 127.0.0.1:9999。","trafficStats:\n  listen: 127.0.0.1:9999"),
 ("hysteria2/quic-idle-timeout-absurd","warn","QUIC maxIdleTimeout is extreme","QUIC maxIdleTimeout 太极端","A tiny idle timeout drops quiet connections; a huge one keeps dead connections (and NAT state) alive for hours.","太小的空闲超时会断掉安静连接；太大会让死连接（和 NAT 状态）活几小时。","30s is the default.","默认 30s。","quic:\n  maxIdleTimeout: 30s"),
 ("hysteria2/quic-max-streams-absurd","warn","QUIC maxIncomingStreams is extreme","QUIC maxIncomingStreams 太极端","maxIncomingStreams far from the 1024 default either strangles multiplexing or invites resource exhaustion.","maxIncomingStreams 离默认 1024 太远，要么掐住多路复用，要么容易耗尽资源。","Keep 1024 unless measured otherwise.","没实测就保持 1024。","quic:\n  maxIncomingStreams: 1024"),
 ("hysteria2/quic-window-inconsistent","error","QUIC receive windows are inconsistent","QUIC 接收窗口自相矛盾","An initial receive window is larger than its maximum, or a stream window exceeds the connection window.","初始接收窗口比最大值还大，或流窗口超过连接窗口。","Keep init <= max and stream <= connection (8MiB/20MiB defaults).","保持 init <= max、流 <= 连接（默认 8MiB/20MiB）。","quic:\n  initStreamReceiveWindow: 8388608\n  maxConnReceiveWindow: 20971520"),
 ("hysteria2/quic-window-ratio","info","QUIC window ratio is unusual","QUIC 窗口比例不寻常","Docs advise a stream:connection receive-window ratio near 2:5; this is far off, which can waste memory or throttle streams.","文档建议流:连接接收窗口比例接近 2:5；现在差很远，可能浪费内存或限制流。","Use 8MiB stream / 20MiB connection, or delete the quic section.","用流 8MiB / 连接 20MiB，或删掉 quic 段。","quic:\n  initStreamReceiveWindow: 8388608\n  initConnReceiveWindow: 20971520"),
 ("hysteria2/congestion-bbr-profile-unknown","error","BBR profile is not recognised","BBR profile 不认识","congestion.bbrProfile must be standard, conservative or aggressive.","congestion.bbrProfile 只能是 standard、conservative 或 aggressive。","Use standard unless you know why not.","不知道为什么就用 standard。","congestion:\n  type: bbr\n  bbrProfile: standard"),
 ("hysteria2/congestion-profile-with-reno","info","BBR profile set but congestion is reno","设了 BBR profile 但拥塞控制是 reno","bbrProfile only applies when congestion.type is bbr, so it does nothing here.","bbrProfile 只在 congestion.type 为 bbr 时生效，这里不起作用。","Delete bbrProfile, or switch type to bbr.","删掉 bbrProfile，或把 type 改成 bbr。","congestion:\n  type: reno"),
 ("hysteria2/bandwidth-one-direction","info","Bandwidth set in one direction only","带宽只设了一个方向","Only one of bandwidth.up/down is set, so Brutal applies to that direction and BBR/Reno to the other. That can be intended.","bandwidth.up/down 只设了一个，那个方向用 Brutal，另一个用 BBR/Reno。这可能是故意的。","Set both if you want Brutal both ways.","两个方向都要 Brutal 就都设。","bandwidth:\n  up: 50 mbps\n  down: 100 mbps"),
 ("hysteria2/client-server-invalid","error","Client server address is invalid","客户端服务器地址写错了","server must be host or host:port with a valid port (443 if omitted), or a hysteria2:// URI.","server 必须是 主机 或 主机:端口（省略端口默认 443），或 hysteria2:// URI。","Write e.g. server: example.com:443.","写比如 server: example.com:443。","server: example.com:443"),
 ("hysteria2/client-uri-with-separate-auth","warn","URI server plus separate auth/TLS settings","URI 服务器又单独写了鉴权/TLS","When server is a hysteria2:// URI, password/TLS settings come from the URI and cannot also be specified separately.","server 是 hysteria2:// URI 时，密码/TLS 来自 URI，不能再单独写。","Keep only the URI, or switch to host:port plus explicit fields.","只保留 URI，或改成 主机:端口 加显式字段。","server: example.com:443\nauth: \"a-long-random-password\""),
 ("hysteria2/client-no-mode","error","Client has no local mode","客户端没有任何本地入口","A client needs at least one mode: socks5, http, tun, forwarding, tproxy or redirect. Without one it connects and serves nothing.","客户端至少需要一种模式：socks5、http、tun、转发、tproxy 或 redirect。没有的话连上了也什么都不提供。","Add e.g. socks5 listen 127.0.0.1:1080.","加上比如 socks5 监听 127.0.0.1:1080。","socks5:\n  listen: 127.0.0.1:1080"),
 ("hysteria2/client-mode-listen-invalid","warn","Local mode listen address is invalid","本地入口监听地址写错了","socks5/http listen must be host:port with a valid port.","socks5/http 的 listen 必须是 主机:端口 且端口合法。","Use 127.0.0.1:1080.","用 127.0.0.1:1080。","socks5:\n  listen: 127.0.0.1:1080"),
 ("hysteria2/client-mode-auth-incomplete","warn","Local proxy auth is half-configured","本地代理鉴权只配了一半","Only one of username/password is set for the local socks5/http proxy, so authentication cannot work as intended.","本地 socks5/http 代理的 username/password 只设了一个，鉴权没法按预期工作。","Set both, or neither (loopback only).","两个都设，或都不设（仅本机）。","socks5:\n  listen: 127.0.0.1:1080\n  username: user\n  password: \"a-long-random-password\""),
 ("hysteria2/client-socks5-disable-udp","info","SOCKS5 UDP is disabled","SOCKS5 UDP 关掉了","socks5.disableUDP means UDP apps (games, calls, QUIC) cannot use this proxy.","socks5.disableUDP 表示 UDP 应用（游戏、通话、QUIC）用不了这个代理。","Remove it unless UDP must be blocked.","除非必须禁 UDP，否则删掉。","socks5:\n  listen: 127.0.0.1:1080"),
 ("hysteria2/tls-pin-malformed","error","pinSHA256 is not a SHA-256 fingerprint","pinSHA256 不是 SHA-256 指纹","pinSHA256 must be 64 hex characters (colons optional), from openssl x509 -fingerprint -sha256.","pinSHA256 必须是 64 个十六进制字符（冒号可选），用 openssl x509 -fingerprint -sha256 获取。","Paste the full fingerprint.","粘贴完整指纹。","tls:\n  pinSHA256: \"AB:CD:...\"  # 64 hex chars"),
 ("hysteria2/tls-sni-invalid","warn","tls.sni is not a hostname","tls.sni 不是主机名","tls.sni should be a plain hostname matching the certificate.","tls.sni 应是和证书匹配的普通主机名。","Write e.g. sni: example.com.","写比如 sni: example.com。","tls:\n  sni: example.com"),
 ("hysteria2/tls-sni-ip","info","tls.sni is an IP address","tls.sni 是 IP 地址","Most certificates do not cover IP SANs, so SNI set to an IP often fails verification.","大多数证书不覆盖 IP SAN，SNI 设成 IP 经常验证失败。","Use the domain on the certificate.","用证书上的域名。","tls:\n  sni: example.com"),
 ("hysteria2/tls-client-cert-incomplete","error","Client certificate/key pair is incomplete","客户端证书/私钥不完整","tls.clientCertificate and tls.clientKey must be set together for mTLS.","mTLS 需要 tls.clientCertificate 和 tls.clientKey 成对。","Set both, or neither.","两个都设，或都不设。","tls:\n  clientCertificate: client.crt\n  clientKey: client.key"),
 ("hysteria2/tls-ca-with-insecure","info","Custom CA is pointless with insecure","insecure 时自定义 CA 没用","tls.ca is ignored while tls.insecure disables verification.","tls.insecure 关掉验证时，tls.ca 不起作用。","Remove insecure to actually use the CA.","删掉 insecure 才能真正用上 CA。","tls:\n  ca: custom_ca.crt"),
 ("hysteria2/fastopen-enabled","info","Fast Open changes proxy semantics","Fast Open 改变代理语义","fastOpen accepts local connections before the server confirms the destination is reachable; failures look like empty closes to apps.","fastOpen 会在服务端确认目标可达之前就接受本地连接；失败时应用只看到空关闭。","Keep it only if the latency win matters.","确实在意延迟收益才留。","fastOpen: false"),
 ("hysteria2/lazy-fastopen-combo","info","Lazy plus Fast Open","lazy 和 fastOpen 同时开","lazy defers connecting until the first inbound connection, so the first request still pays the handshake that fastOpen tries to hide.","lazy 把连接推迟到第一个入站连接，第一个请求还是要付 fastOpen 想藏起来的握手时间。","Pick one behaviour: lazy for idle savings, fastOpen for latency.","二选一：lazy 省空闲，fastOpen 省延迟。","lazy: true"),
 ("hysteria2/transport-type-unknown","error","Transport type is not recognised","transport 类型不认识","transport.type currently only supports udp.","transport.type 目前只支持 udp。","Use udp, or delete the transport section.","用 udp，或删掉 transport 段。","transport:\n  type: udp"),
 ("hysteria2/hop-interval-conflict","error","Both fixed and random hop intervals are set","固定和随机跳跃间隔同时写了","Use either hopInterval or minHopInterval/maxHopInterval, not both.","hopInterval 和 minHopInterval/maxHopInterval 只能二选一。","Keep one form.","保留一种写法。","transport:\n  type: udp\n  udp:\n    hopInterval: 30s"),
 ("hysteria2/hop-interval-absurd","warn","Port hop interval is extreme","端口跳跃间隔太极端","Hopping every second or two churns NAT/firewall state; hopping hourly defeats the purpose.","一两秒跳一次会折腾 NAT/防火墙状态；一小时跳一次又失去意义。","30s is the default.","默认 30s。","hopInterval: 30s"),
 ("hysteria2/hop-without-port-range","info","Hop interval but server has no port range","设了跳跃间隔但服务器没有端口范围","hopInterval only matters when the server address is a port range (port hopping).","hopInterval 只在服务器地址是端口范围（端口跳跃）时才有意义。","Use server: example.com:20000-50000, or delete hopInterval.","用 server: example.com:20000-50000，或删掉 hopInterval。","server: example.com:20000-50000"),
 ("hysteria2/tun-mtu-absurd","warn","TUN MTU is extreme","TUN MTU 太极端","tun.mtu far from 1500 causes fragmentation or drops on typical networks.","tun.mtu 离 1500 太远，在普通网络上会碎片化或丢包。","Keep 1500 unless your path needs less.","除非链路需要更小，保持 1500。","tun:\n  mtu: 1500"),
 ("hysteria2/tun-address-invalid","error","TUN address is not a valid CIDR","TUN 地址不是合法 CIDR","tun.address.ipv4/ipv6 must be CIDR addresses on a private range that does not clash with your LAN.","tun.address.ipv4/ipv6 必须是 CIDR 地址，用不和局域网冲突的私有段。","Use the defaults 100.100.100.101/30 and the documented IPv6 /126.","用默认 100.100.100.101/30 和文档的 IPv6 /126。","tun:\n  address:\n    ipv4: 100.100.100.101/30"),
 ("hysteria2/tun-address-prefix","warn","TUN address prefix is not /30 or /126","TUN 地址前缀不是 /30 或 /126","Hysteria TUN (sing-tun system stack) requires a /30 IPv4 and /126 IPv6 address.","Hysteria TUN（sing-tun system 栈）要求 IPv4 /30、IPv6 /126。","Change the prefix to /30 (v4) or /126 (v6).","把前缀改成 /30（v4）或 /126（v6）。","ipv4: 100.100.100.101/30"),
 ("hysteria2/tun-route-invalid","error","TUN route entry is not a valid CIDR","TUN 路由条目不是合法 CIDR","tun.route lists must contain CIDR prefixes (quote IPv6 in YAML).","tun.route 列表必须是 CIDR 前缀（YAML 里 IPv6 要加引号）。","Write e.g. ipv4: [0.0.0.0/0].","写比如 ipv4: [0.0.0.0/0]。","route:\n  ipv4: [0.0.0.0/0]"),
 ("hysteria2/tun-no-server-exclude","warn","TUN routes everything with no server exclusion","TUN 全局路由却没排除服务器","TUN route covers 0.0.0.0/0 but ipv4Exclude is empty: traffic to the Hysteria server itself can loop into the tunnel.","TUN 路由覆盖 0.0.0.0/0 但 ipv4Exclude 是空的：去 Hysteria 服务器本身的流量可能绕进隧道形成环路。","Add the server IP to ipv4Exclude.","把服务器 IP 加进 ipv4Exclude。","route:\n  ipv4: [0.0.0.0/0]\n  ipv4Exclude: [192.0.2.1/32]"),
 ("hysteria2/forwarding-listen-exposed","warn","Forwarding listen is exposed to the network","转发监听暴露在网络上","tcp/udpForwarding listens beyond this device with no authentication: anyone who can reach it reaches the forwarded service.","tcp/udpForwarding 监听在本机之外且没有鉴权：能连上的人就能访问被转发的服务。","Bind forwarding to 127.0.0.1 unless sharing is intended.","除非故意共享，把转发绑到 127.0.0.1。","tcpForwarding:\n  - listen: 127.0.0.1:6600\n    remote: 127.0.0.1:6600"),
 ("hysteria2/forwarding-remote-invalid","error","Forwarding remote is missing or invalid","转发目标缺失或写错","Each forwarding entry needs remote as host:port.","每条转发都需要 remote 为 主机:端口。","Set remote, e.g. 127.0.0.1:6600.","写上 remote，比如 127.0.0.1:6600。","- listen: 127.0.0.1:6600\n  remote: 127.0.0.1:6600"),
 ("hysteria2/forwarding-duplicate-listen","error","Two forwardings share a listen address","两条转发共用监听地址","Duplicate forwarding listen addresses collide; the second cannot bind.","转发监听地址重复会冲突；第二个绑不上。","Give each forwarding its own port.","每条转发给自己的端口。","tcpForwarding:\n  - listen: 127.0.0.1:6600\n    remote: 127.0.0.1:6600\n  - listen: 127.0.0.1:6601\n    remote: 127.0.0.1:6601"),
 ("hysteria2/tproxy-listen-invalid","warn","TProxy/redirect listen is invalid","TProxy/redirect 监听写错了","tcpTProxy/udpTProxy/tcpRedirect listen must be host:port with a valid port (Linux only).","tcpTProxy/udpTProxy/tcpRedirect 的 listen 必须是 主机:端口 且端口合法（仅 Linux）。","Use e.g. :2500 with matching firewall rules.","用比如 :2500，并配好防火墙规则。","tcpTProxy:\n  listen: :2500"),
 ("hysteria2/quic-keepalive-absurd","warn","QUIC keepAlivePeriod is extreme","QUIC keepAlivePeriod 太极端","keepAlivePeriod far from 10s either wastes battery/data or lets NAT mappings die.","keepAlivePeriod 离 10s 太远，要么费电费流量，要么让 NAT 映射过期。","Keep 10s.","保持 10s。","quic:\n  keepAlivePeriod: 10s"),
 ("hysteria2/quic-keepalive-vs-idle","warn","Keep-alive is not shorter than idle timeout","保活间隔不比空闲超时短","keepAlivePeriod >= maxIdleTimeout means the connection can be declared dead before the next keep-alive.","keepAlivePeriod >= maxIdleTimeout 意味着下一次保活之前连接就可能被判死。","Keep keep-alive well under the idle timeout (10s vs 30s).","让保活明显小于空闲超时（10s 对 30s）。","quic:\n  maxIdleTimeout: 30s\n  keepAlivePeriod: 10s"),
 ("hysteria2/quic-chrome-parrot-off","info","Chrome QUIC parroting is disabled","Chrome QUIC 形态关掉了","disableChromeParrot makes the handshake fingerprint differ from Chrome, which is easier to identify.","disableChromeParrot 让握手指纹和 Chrome 不一样，更容易被识别。","Leave parroting on unless it breaks your server cert (Ed25519).","除非它和服务器证书冲突（Ed25519），保持开启。","quic:\n  disableChromeParrot: false"),
 ("hysteria2/realm-insecure","warn","Realm rendezvous TLS verification is off","Realm 会合服务器不验证证书","realm.insecure skips TLS verification of the rendezvous server (development only).","realm.insecure 跳过会合服务器的 TLS 验证（仅供开发）。","Remove it for real use.","正式使用时删掉。","realm:\n  insecure: false"),
 ("hysteria2/realm-ip-mode-unknown","warn","realm.ipMode is not recognised","realm.ipMode 不认识","realm.ipMode must be dual, v4 or v6.","realm.ipMode 只能是 dual、v4 或 v6。","Use dual unless a family is broken.","除非某个协议族坏了，用 dual。","realm:\n  ipMode: dual"),
 ("hysteria2/realm-stun-invalid","warn","Realm STUN server entry is invalid","Realm STUN 服务器条目写错了","realm.stunServers entries must be host:port.","realm.stunServers 条目必须是 主机:端口。","Write e.g. stun.nextcloud.com:3478.","写比如 stun.nextcloud.com:3478。","realm:\n  stunServers:\n    - stun.nextcloud.com:3478"),
]))
DEFS.update(_d([
 ("tuic/unknown-field","warn","Unknown field (possible typo)","不认识的字段（可能拼写错误）","This key is not a documented TUIC client/server field. The reference core rejects unknown fields at startup, so a typo here stops the config loading (some fork builds accept extra spellings).","这个键不是 TUIC 文档里的字段。参考实现启动时会拒绝未知字段，拼写错误会让配置加载失败（个别分支版本接受额外拼写）。","Check spelling against the TUIC config reference, or delete it.","对照 TUIC 配置参考核对拼写，或删掉。","// e.g. congestion_controll -> congestion_control"),
 ("tuic/log-level-unknown","error","log_level is not recognised","log_level 不认识","log_level must be trace, debug, info, warn, error or off.","log_level 只能是 trace、debug、info、warn、error 或 off。","Use warn for daily use.","日常用 warn。","\"log_level\": \"warn\""),
 ("tuic/log-level-verbose","warn","Verbose logging is on","详细日志开着","trace/debug logs record connection details and grow fast.","trace/debug 日志会记录连接细节，涨得很快。","Set log_level to warn after troubleshooting.","排查完把 log_level 改回 warn。","\"log_level\": \"warn\""),
 ("tuic/client-server-invalid","error","Relay server address is invalid","relay 服务器地址写错了","relay.server must be host:port with a valid port.","relay.server 必须是 主机:端口 且端口合法。","Write e.g. example.com:443.","写比如 example.com:443。","\"server\": \"example.com:443\""),
 ("tuic/server-ip-invalid","warn","Relay IP override is not an IP","relay IP 覆盖不是 IP","The relay IP override (ip/server_ip) must be a literal IP address; a hostname defeats its purpose.","relay 的 IP 覆盖（ip/server_ip）必须是字面 IP；写主机名就失去意义。","Put the server's IP, or delete the override.","填服务器 IP，或删掉覆盖。","\"ip\": \"192.0.2.1\""),
 ("tuic/sni-invalid","warn","SNI is not a hostname","SNI 不是主机名","sni should be a plain hostname matching the server certificate.","sni 应是和服务器证书匹配的普通主机名。","Write e.g. example.com.","写比如 example.com。","\"sni\": \"example.com\""),
 ("tuic/sni-ip","info","SNI is an IP address","SNI 是 IP 地址","Most certificates do not cover IP SANs, so IP SNI often fails verification.","大多数证书不覆盖 IP SAN，IP SNI 经常验证失败。","Use the domain on the certificate.","用证书上的域名。","\"sni\": \"example.com\""),
 ("tuic/disable-sni","warn","SNI is disabled","SNI 关掉了","disable_sni removes the server name from the handshake; some servers/CDNs then reject or misroute, and it is itself a fingerprint.","disable_sni 把握手里的服务器名去掉；有些服务器/CDN 会拒绝或走错，而且这本身就是特征。","Leave SNI enabled unless your server requires otherwise.","除非服务器要求，保持 SNI 开启。","\"disable_sni\": false"),
 ("tuic/certificates-empty","warn","Certificates list is empty","certificates 列表是空的","An empty certificates list adds no CA; if the server uses a self-signed cert, verification will fail.","空的 certificates 列表没加任何 CA；服务器用自签证书时验证会失败。","List the CA cert path, or delete the key.","列出 CA 证书路径，或删掉这个键。","\"certificates\": [\"/etc/tuic/ca.crt\"]"),
 ("tuic/alpn-invalid-type","error","ALPN is not a list of strings","ALPN 不是字符串列表","alpn must be a JSON list like [\"h3\"], not a bare string.","alpn 必须是 JSON 列表如 [\"h3\"]，不能是裸字符串。","Wrap it in brackets.","用方括号包起来。","\"alpn\": [\"h3\"]"),
 ("tuic/alpn-duplicate","info","ALPN has duplicates","ALPN 有重复项","Duplicate ALPN entries are harmless but suggest a copy-paste mistake.","ALPN 重复项无害，但像是复制粘贴出错。","Keep each protocol once.","每个协议只留一次。","\"alpn\": [\"h3\"]"),
 ("tuic/alpn-legacy-spdy","info","ALPN includes legacy spdy/3.1","ALPN 含旧的 spdy/3.1","spdy/3.1 is a TUIC v4-era ALPN; v5 servers expect h3.","spdy/3.1 是 TUIC v4 时代的 ALPN；v5 服务器期望 h3。","Use [\"h3\"] for v5.","v5 用 [\"h3\"]。","\"alpn\": [\"h3\"]"),
 ("tuic/congestion-case","warn","Congestion control capitalisation may not match","拥塞控制大小写可能不匹配","congestion_control values are lower-case (cubic/new_reno/bbr); other cases may be rejected by strict parsers.","congestion_control 的值是小写（cubic/new_reno/bbr）；别的写法可能被严格解析器拒绝。","Write it in lower case.","写成小写。","\"congestion_control\": \"bbr\""),
 ("tuic/heartbeat-format-invalid","warn","Heartbeat is not a valid duration","heartbeat 不是合法时长","heartbeat must be a duration like \"3s\" (reference client) or milliseconds (mihomo).","heartbeat 要写成 \"3s\" 这样的时长（参考客户端）或毫秒数（mihomo）。","Use \"3s\".","用 \"3s\"。","\"heartbeat\": \"3s\""),
 ("tuic/heartbeat-too-frequent","warn","Heartbeat is very frequent","心跳太频繁","Sub-second heartbeats waste battery and data for no benefit.","亚秒心跳白白费电费流量，没有好处。","About 3s is the reference default.","参考默认约 3s。","\"heartbeat\": \"3s\""),
 ("tuic/heartbeat-too-rare","warn","Heartbeat is very rare","心跳太稀疏","Heartbeats over a minute let NAT mappings and idle timeouts kill the connection silently.","心跳超过一分钟，NAT 映射和空闲超时会悄悄杀掉连接。","About 3s-10s is typical.","一般 3s-10s。","\"heartbeat\": \"3s\""),
 ("tuic/send-window-absurd","warn","send_window is extreme","send_window 太极端","send_window far from the 16MiB default either throttles throughput (latency x bandwidth) or wastes memory per connection.","send_window 离默认 16MiB 太远，要么限制吞吐（延迟×带宽），要么每个连接浪费内存。","Delete it to use the default, unless measured.","没实测就删掉用默认值。","\"send_window\": 16777216"),
 ("tuic/receive-window-absurd","warn","receive_window is extreme","receive_window 太极端","receive_window far from the 8-16MiB default either throttles streams or wastes memory.","receive_window 离默认 8-16MiB 太远，要么限制流，要么浪费内存。","Delete it to use the default, unless measured.","没实测就删掉用默认值。","\"receive_window\": 8388608"),
 ("tuic/window-asymmetric","info","Receive window exceeds send window","接收窗口大于发送窗口","Defaults keep send_window about twice receive_window; the reverse is unusual and can unbalance throughput.","默认 send_window 约为 receive_window 两倍；反过来不寻常，可能让吞吐失衡。","Use send 16777216 / receive 8388608, or defaults.","用 send 16777216 / receive 8388608，或默认值。","\"send_window\": 16777216,\n\"receive_window\": 8388608"),
 ("tuic/gc-interval-absurd","warn","gc_interval is extreme","gc_interval 太极端","gc_interval far from 3s either burns CPU scanning fragments or lets them pile up.","gc_interval 离 3s 太远，要么烧 CPU 扫碎片，要么让碎片堆积。","Keep 3s.","保持 3s。","\"gc_interval\": \"3s\""),
 ("tuic/gc-lifetime-absurd","warn","gc_lifetime is extreme","gc_lifetime 太极端","gc_lifetime far from 15s either drops UDP fragments before reassembly or holds them (memory) for ages.","gc_lifetime 离 15s 太远，要么在重组前丢掉 UDP 碎片，要么长期占内存。","Keep 15s.","保持 15s。","\"gc_lifetime\": \"15s\""),
 ("tuic/gc-lifetime-lt-interval","info","gc_lifetime is shorter than gc_interval","gc_lifetime 比 gc_interval 还短","Fragments expire before the next GC sweep runs, so they are actually kept up to one interval longer than intended.","碎片在下一次 GC 之前就过期，实际保留时间比预期多一个间隔。","Keep lifetime (15s) above interval (3s).","让 lifetime（15s）大于 interval（3s）。","\"gc_interval\": \"3s\",\n\"gc_lifetime\": \"15s\""),
 ("tuic/packet-size-small","info","Max packet size is small","最大包长偏小","A max packet size near 512-1000 fragments ordinary UDP payloads, hurting throughput.","最大包长接近 512-1000 会让普通 UDP 载荷碎片化，伤吞吐。","1500 is the default; 1252 suits lossy/mobile paths.","默认 1500；丢包/移动网络适合 1252。","\"max_external_packet_size\": 1500"),
 ("tuic/connection-timeout-absurd","warn","Connection timeout is extreme","连接超时太极端","A connection timeout of milliseconds never connects; hours hang the client on dead servers.","毫秒级连接超时永远连不上；小时级会在死服务器上挂住客户端。","A few seconds is sane.","几秒比较合理。","\"connection_timeout\": \"5s\""),
 ("tuic/auth-timeout-absurd","warn","auth_timeout is extreme","auth_timeout 太极端","auth_timeout far from 3s either rejects slow clients or lets unauthenticated connections linger (DoS surface).","auth_timeout 离 3s 太远，要么拒绝慢客户端，要么让未鉴权连接久留（DoS 面）。","Keep 3s.","保持 3s。","\"auth_timeout\": \"3s\""),
 ("tuic/task-negotiation-timeout-absurd","warn","task_negotiation_timeout is extreme","task_negotiation_timeout 太极端","task_negotiation_timeout far from 3s stalls or drops relay setup.","task_negotiation_timeout 离 3s 太远会拖住或丢掉转发建立。","Keep 3s.","保持 3s。","\"task_negotiation_timeout\": \"3s\""),
 ("tuic/max-idle-time-absurd","warn","max_idle_time is extreme","max_idle_time 太极端","max_idle_time far from 10s either drops quiet connections or keeps dead ones (and their state) for hours.","max_idle_time 离 10s 太远，要么断掉安静连接，要么让死连接和状态留几小时。","Keep 10s, above the client heartbeat.","保持 10s，且大于客户端心跳。","\"max_idle_time\": \"10s\""),
 ("tuic/idle-lt-heartbeat","warn","Idle timeout is not above heartbeat","空闲超时不大于心跳","max_idle_time <= heartbeat means the connection can be closed as idle between heartbeats.","max_idle_time <= heartbeat 意味着连接可能在两次心跳之间被当空闲关掉。","Keep idle (10s) well above heartbeat (3s).","让空闲（10s）明显大于心跳（3s）。","\"max_idle_time\": \"10s\""),
 ("tuic/dual-stack-mismatch","warn","dual_stack does not match listen address","dual_stack 和监听地址不匹配","dual_stack with an IPv4-only listen (or disabled on [::]) means one address family cannot connect as expected.","dual_stack 配纯 IPv4 监听（或在 [::] 上关掉）意味着某个协议族连不上。","Listen on [::] with dual_stack true for both families.","两个协议族都要就监听 [::] 并开 dual_stack。","\"server\": \"[::]:443\",\n\"dual_stack\": true"),
 ("tuic/udp-relay-ipv6-disabled","info","IPv6 UDP relay is disabled","IPv6 UDP 转发关掉了","udp_relay_ipv6: false means UDP to IPv6 destinations cannot be relayed.","udp_relay_ipv6: false 表示去 IPv6 目标的 UDP 没法转发。","Leave it true unless IPv6 is broken here.","除非这里 IPv6 坏了，保持 true。","\"udp_relay_ipv6\": true"),
 ("tuic/restful-exposed","error","RESTful API is exposed to the network","RESTful API 暴露在网络上","The TUIC RESTful API (online users, kick) listens beyond this device.","TUIC RESTful API（在线用户、踢人）监听在本机之外。","Bind it to 127.0.0.1.","绑到 127.0.0.1。","\"restful_server\": \"127.0.0.1:6190\""),
 ("tuic/restful-no-token","warn","RESTful API has no token","RESTful API 没设 token","A RESTful API without a token lets anyone who can reach it list/kick users.","没 token 的 RESTful API 让能连上的人列出/踢掉用户。","Set a token, and keep it on loopback.","设 token，并保持只在本机。","\"restful_server\": \"127.0.0.1:6190\""),
 ("tuic/users-duplicate-password","info","Several users share one password","多个用户共用同一个密码","Identical user passwords defeat per-user revocation.","用户密码相同，单独吊销就没意义。","Give each UUID a different password.","每个 UUID 给不同密码。","\"users\": {\n  \"11111111-2222-3333-4444-555555555555\": \"random-a\",\n  \"22222222-3333-4444-5555-666666666666\": \"random-b\"\n}"),
 ("tuic/uuid-nil","warn","UUID is the nil UUID","UUID 是空 UUID","The all-zero UUID is a placeholder anyone can guess.","全零 UUID 是谁都能猜到的占位值。","Generate a real UUID (uuidgen).","生成真 UUID（uuidgen）。","\"uuid\": \"11111111-2222-3333-4444-555555555555\""),
 ("tuic/password-equals-uuid","warn","Password equals the UUID","密码和 UUID 一样","Using the UUID as the password means knowing the (often shared) UUID is knowing the credential.","拿 UUID 当密码，知道（常被分享的）UUID 就等于知道凭据。","Use an unrelated random password.","用无关的随机密码。","\"password\": \"a-long-random-password\""),
 ("tuic/cert-path-relative","info","Certificate/key path is relative","证书/私钥路径是相对的","Relative certificate/private_key paths depend on the working directory, which differs under systemd.","相对的 certificate/private_key 路径取决于工作目录，systemd 下不一样。","Use absolute paths.","用绝对路径。","\"certificate\": \"/etc/tuic/cert.pem\",\n\"private_key\": \"/etc/tuic/key.pem\""),
 ("tuic/cert-key-same-path","error","Certificate and key are the same file","证书和私钥是同一个文件","certificate and private_key point at the same path; one of them is wrong.","certificate 和 private_key 指向同一路径；其中一个写错了。","Point them at the cert and key files respectively.","分别指向证书和私钥文件。","\"certificate\": \"/etc/tuic/cert.pem\",\n\"private_key\": \"/etc/tuic/key.pem\""),
 ("tuic/local-missing","warn","Client has no local inbound","客户端没有本地入口","Without a local SOCKS5 inbound, nothing on this device can use the TUIC connection.","没有 local SOCKS5 入口，这台设备上什么都用不了 TUIC 连接。","Add local server 127.0.0.1:1080.","加上 local server 127.0.0.1:1080。","\"local\": { \"server\": \"127.0.0.1:1080\" }"),
 ("tuic/local-server-invalid","warn","Local SOCKS5 address is invalid","本地 SOCKS5 地址写错了","local.server must be host:port with a valid port.","local.server 必须是 主机:端口 且端口合法。","Use 127.0.0.1:1080.","用 127.0.0.1:1080。","\"local\": { \"server\": \"127.0.0.1:1080\" }"),
 ("tuic/local-auth-incomplete","warn","Local SOCKS5 auth is half-configured","本地 SOCKS5 鉴权只配了一半","Only one of local username/password is set, so SOCKS5 auth cannot work as intended.","local 的 username/password 只设了一个，SOCKS5 鉴权没法按预期工作。","Set both, or neither (loopback only).","两个都设，或都不设（仅本机）。","\"local\": {\n  \"server\": \"127.0.0.1:1080\",\n  \"username\": \"user\",\n  \"password\": \"a-long-random-password\"\n}"),
 ("tuic/local-auth-weak","warn","Local SOCKS5 password is weak","本地 SOCKS5 密码太弱","The local SOCKS5 password is short or a placeholder.","本地 SOCKS5 密码太短或占位值。","Use a long random password.","用一串够长的随机密码。","\"password\": \"a-long-random-password\""),
 ("tuic/local-max-packet-absurd","warn","Local max_packet_size is extreme","local max_packet_size 太极端","local.max_packet_size far from 1500 fragments or drops SOCKS5 UDP packets.","local.max_packet_size 离 1500 太远会让 SOCKS5 UDP 包碎片化或被丢。","Keep 1500.","保持 1500。","\"max_packet_size\": 1500"),
 ("tuic/local-dual-stack-mismatch","info","Local dual_stack does not match listen","local dual_stack 和监听不匹配","local.dual_stack disagrees with the local listen family, so one family may not reach the SOCKS5 inbound.","local.dual_stack 和本地监听协议族不一致，某个协议族可能连不上 SOCKS5 入口。","Match them: [::] with true, 127.0.0.1 with false/absent.","让它们一致：[::] 配 true，127.0.0.1 配 false 或不写。","\"local\": { \"server\": \"127.0.0.1:1080\" }"),
 ("tuic/token-weak","warn","TUIC v4 token is weak","TUIC v4 token 太弱","The v4 token is short or a placeholder; it is the only credential.","v4 token 太短或占位值；它是唯一凭据。","Use a long random token, or migrate to v5 uuid+password.","用一串够长的随机 token，或迁移到 v5 uuid+password。","\"uuid\": \"11111111-2222-3333-4444-555555555555\",\n\"password\": \"a-long-random-password\""),
 ("tuic/token-legacy","info","TUIC v4 token auth is legacy","TUIC v4 token 鉴权是旧的","Token auth is TUIC v4; current servers use uuid+password (v5).","token 鉴权是 TUIC v4；现在的服务器用 uuid+password（v5）。","Migrate to uuid+password when the server supports it.","服务器支持时迁移到 uuid+password。","\"uuid\": \"11111111-2222-3333-4444-555555555555\""),
 ("tuic/server-listen-loopback","warn","Server only listens on loopback","服务器只监听本机","The server listen address is loopback, so no remote client can connect.","服务器监听地址是本机回环，远程客户端连不上。","Listen on [::]:443 or 0.0.0.0:443.","监听 [::]:443 或 0.0.0.0:443。","\"server\": \"[::]:443\""),
 ("tuic/server-listen-missing","error","Server has no listen address","服务器没写监听地址","A TUIC server config needs server (listen host:port).","TUIC 服务端配置需要 server（监听 主机:端口）。","Add \"server\": \"[::]:443\".","加上 \"server\": \"[::]:443\"。","\"server\": \"[::]:443\""),
 ("tuic/max-external-packet-small","info","max_external_packet_size is small","max_external_packet_size 偏小","Values well under 1200 truncate/fragment ordinary UDP replies.","远小于 1200 的值会截断/碎片化普通 UDP 应答。","1500 is the default.","默认 1500。","\"max_external_packet_size\": 1500"),
]))
DEFS.update(_d([
 ("wireguard/unknown-interface-key","warn","Unknown [Interface] key (possible typo)","不认识的 [Interface] 键（可能拼写错误）","wg-quick passes unknown keys to wg, which rejects them; a typo here breaks bring-up or silently drops a setting.","wg-quick 把不认识的键传给 wg，wg 会拒绝；拼写错误会让启动失败或设置丢失。","Check spelling: PrivateKey/Address/DNS/MTU/ListenPort/FwMark/Table/hooks/SaveConfig.","核对拼写：PrivateKey/Address/DNS/MTU/ListenPort/FwMark/Table/钩子/SaveConfig。","[Interface]\nPrivateKey = <44-char base64>"),
 ("wireguard/unknown-peer-key","warn","Unknown [Peer] key (possible typo)","不认识的 [Peer] 键（可能拼写错误）","Unknown [Peer] keys are rejected by wg; a typo (e.g. AllowedIP) breaks the tunnel.","不认识的 [Peer] 键会被 wg 拒绝；拼写错误（比如 AllowedIP）会弄坏隧道。","Check spelling: PublicKey/PresharedKey/AllowedIPs/Endpoint/PersistentKeepalive.","核对拼写：PublicKey/PresharedKey/AllowedIPs/Endpoint/PersistentKeepalive。","[Peer]\nAllowedIPs = 0.0.0.0/0, ::/0"),
 ("wireguard/duplicate-key","warn","Key is defined twice","键定义了两次","A non-repeatable key appears twice; the later value wins and the earlier is silently lost.","不可重复的键出现两次；后面的生效，前面的被静默丢掉。","Keep one definition (Address/DNS/AllowedIPs/hooks may repeat).","只保留一处（Address/DNS/AllowedIPs/钩子可以重复）。","MTU = 1420"),
 ("wireguard/saveconfig-true","warn","SaveConfig will overwrite this file","SaveConfig 会覆盖这个文件","SaveConfig = true rewrites the config from live state on shutdown, overwriting hand edits made while it was up (and persisting learned endpoints/peers).","SaveConfig = true 在关闭时用运行状态重写配置，覆盖运行期间的手工编辑（还会保存学到的 endpoint/peer）。","Leave SaveConfig off for hand-managed files.","手工管理的文件关掉 SaveConfig。","SaveConfig = false"),
 ("wireguard/saveconfig-invalid","warn","SaveConfig is not true/false","SaveConfig 不是 true/false","SaveConfig must be true or false.","SaveConfig 必须是 true 或 false。","Write SaveConfig = false, or delete the line.","写 SaveConfig = false，或删掉这一行。","SaveConfig = false"),
 ("wireguard/table-off-full-tunnel","warn","Table = off with a full tunnel","全局隧道却 Table = off","Table = off installs no routes, so despite AllowedIPs 0.0.0.0/0 nothing actually enters the tunnel unless you add routes yourself.","Table = off 不装任何路由，所以尽管 AllowedIPs 是 0.0.0.0/0，除非你自己加路由，流量根本不进隧道。","Use Table = auto, or add your own routes in PostUp.","用 Table = auto，或在 PostUp 里自己加路由。","Table = auto"),
 ("wireguard/table-invalid","warn","Table value is not recognised","Table 的值不认识","Table must be auto, off, a routing-table number, or a table name.","Table 必须是 auto、off、路由表编号或表名。","Use auto unless you manage routes yourself.","除非自己管理路由，用 auto。","Table = auto"),
 ("wireguard/table-custom","info","Custom routing table","自定义路由表","A custom Table puts routes in that table with no policy rules added; you must add ip rule entries yourself or traffic will not use them.","自定义 Table 把路由放进那个表且不加策略规则；你必须自己加 ip rule，否则流量不会用这些路由。","Pair it with PostUp ip rule commands, or use auto.","配合 PostUp 的 ip rule 命令，或用 auto。","Table = auto"),
 ("wireguard/fwmark-invalid","warn","FwMark is not a valid mark","FwMark 不是合法标记","FwMark must be a 32-bit number (or 0/off to clear).","FwMark 必须是 32 位数字（或 0/off 清除）。","Delete it to let wg-quick choose, unless you need a specific mark.","不需要特定标记就删掉让 wg-quick 选。","FwMark = 51820"),
 ("wireguard/fwmark-with-table-off","info","FwMark set but Table = off","设了 FwMark 但 Table = off","With Table = off wg-quick adds no policy routing, so the fwmark only helps if your own rules match it.","Table = off 时 wg-quick 不加策略路由，fwmark 只有你的规则匹配它才有用。","Add matching ip rule commands, or drop one of the two.","加匹配的 ip rule 命令，或删掉其中一个。","Table = auto"),
 ("wireguard/hooks-present","info","Config runs shell hooks as root","配置会以 root 运行 shell 钩子","PreUp/PostUp/PreDown/PostDown are executed by bash as root on every up/down. Only use configs whose hooks you have read — a shared config with hooks is code execution.","PreUp/PostUp/PreDown/PostDown 每次 up/down 都由 bash 以 root 执行。只用你读过钩子的配置——带钩子的共享配置等于代码执行。","Read every hook line before wg-quick up.","wg-quick up 之前读完每一行钩子。","PostUp = iptables -A FORWARD -i %i -j ACCEPT"),
 ("wireguard/hooks-dangerous","warn","Hook contains a dangerous pattern","钩子里有危险写法","A hook downloads-and-executes code, recursively deletes, or world-widens permissions. That is rarely what a tunnel config should do.","钩子里有下载即执行、递归删除或放开权限的写法。隧道配置很少应该这样做。","Remove it, or replace with a pinned, reviewed command.","删掉，或换成固定版本、审过的命令。","PostUp = sysctl -w net.ipv4.ip_forward=1"),
 ("wireguard/hooks-unpaired","info","PostUp without PostDown (or vice versa)","有 PostUp 没 PostDown（或反过来）","Setup hooks without matching teardown hooks leave firewall rules/routes behind after wg-quick down.","只有设置钩子没有对应的拆除钩子，wg-quick down 后会留下防火墙规则/路由。","Add the matching PostDown/PreDown cleanup.","加上对应的 PostDown/PreDown 清理。","PostDown = iptables -D FORWARD -i %i -j ACCEPT"),
 ("wireguard/hooks-unbalanced-quotes","warn","Hook has unbalanced quotes","钩子引号不配对","A hook line has an odd number of quotes, so bash will likely fail or run something unintended.","钩子行引号数量是奇数，bash 很可能失败或运行意料之外的东西。","Fix the quoting and test the command manually.","改好引号并手动测试命令。","PostUp = echo \"up %i\""),
 ("wireguard/address-no-prefix","info","Address has no prefix length","Address 没写前缀长度","An Address without /prefix is treated as a host route (/32 or /128). Fine for clients, surprising for servers expecting a subnet.","没写 /前缀 的 Address 按主机路由（/32 或 /128）处理。客户端没问题，期望子网的服务器会意外。","Write the prefix explicitly, e.g. 10.0.0.2/32 or 10.0.0.1/24.","明确写前缀，比如 10.0.0.2/32 或 10.0.0.1/24。","Address = 10.0.0.2/32"),
 ("wireguard/address-prefix-absurd","warn","Address prefix is absurdly wide","Address 前缀宽得离谱","A tunnel Address with a near-/0 prefix claims a huge range as local, breaking routing to real hosts.","隧道 Address 前缀接近 /0 会把巨大范围当本地，弄坏到真实主机的路由。","Use /32 (client) or your tunnel subnet (server).","用 /32（客户端）或你的隧道子网（服务器）。","Address = 10.0.0.2/32"),
 ("wireguard/address-duplicate","warn","Duplicate interface address","接口地址重复","The same Address is listed twice.","同一个 Address 列了两次。","Keep it once.","只保留一次。","Address = 10.0.0.2/32"),
 ("wireguard/address-link-local","warn","Tunnel address is link-local","隧道地址是链路本地地址","169.254.0.0/16 or fe80::/10 tunnel addresses clash with link-local semantics and neighbour discovery.","169.254.0.0/16 或 fe80::/10 隧道地址和链路本地语义、邻居发现冲突。","Use RFC1918 / ULA space, e.g. 10.0.0.2/32, fd00::2/128.","用私有/ULA 段，比如 10.0.0.2/32、fd00::2/128。","Address = 10.0.0.2/32, fd00::2/128"),
 ("wireguard/address-ipv6-missing","warn","IPv6 full tunnel but no IPv6 address","IPv6 全局隧道却没 IPv6 地址","AllowedIPs includes ::/0 but [Interface] has no IPv6 Address, so IPv6 traffic has no tunnel source address.","AllowedIPs 含 ::/0，但 [Interface] 没 IPv6 Address，IPv6 流量没有隧道源地址。","Add an IPv6 Address, e.g. fd00::2/128.","加上 IPv6 Address，比如 fd00::2/128。","Address = 10.0.0.2/32, fd00::2/128"),
 ("wireguard/address-ipv4-missing","warn","IPv4 full tunnel but no IPv4 address","IPv4 全局隧道却没 IPv4 地址","AllowedIPs includes 0.0.0.0/0 but [Interface] has no IPv4 Address.","AllowedIPs 含 0.0.0.0/0，但 [Interface] 没 IPv4 Address。","Add an IPv4 Address, e.g. 10.0.0.2/32.","加上 IPv4 Address，比如 10.0.0.2/32。","Address = 10.0.0.2/32"),
 ("wireguard/dns-invalid-entry","warn","DNS entry is neither IP nor hostname","DNS 条目既不是 IP 也不是主机名","DNS entries must be resolver IPs or search-domain hostnames.","DNS 条目必须是解析器 IP 或搜索域主机名。","Write e.g. DNS = 10.0.0.1.","写比如 DNS = 10.0.0.1。","DNS = 10.0.0.1"),
 ("wireguard/dns-search-domain-only","warn","DNS has search domains but no server","DNS 只有搜索域没有服务器","All DNS entries are search domains, so no resolver is actually set; with a full tunnel queries may leak to the local resolver.","DNS 条目全是搜索域，没真正设解析器；全局隧道下查询可能泄漏到本地解析器。","Add a resolver IP inside the tunnel.","加上隧道内的解析器 IP。","DNS = 10.0.0.1, example.internal"),
 ("wireguard/dns-duplicate","info","Duplicate DNS server","DNS 服务器重复","The same DNS server is listed twice.","同一个 DNS 服务器列了两次。","Keep it once.","只保留一次。","DNS = 10.0.0.1"),
 ("wireguard/dns-public-plaintext","info","Public plaintext DNS inside the tunnel","隧道内用公开明文 DNS","DNS goes to a public resolver in plaintext (inside the tunnel, so the local network cannot see it, but the resolver sees all queries).","DNS 明文发给公开解析器（在隧道内，本地网络看不见，但解析器能看到全部查询）。","Use a tunnel-side resolver if you trust it more.","更信任隧道侧解析器就用它。","DNS = 10.0.0.1"),
 ("wireguard/dns-loopback-full-tunnel","info","Loopback DNS with a full tunnel","全局隧道配回环 DNS","DNS = 127.0.0.1 with a full tunnel depends on a local stub resolver; if it forwards via the physical interface, queries leak.","全局隧道下 DNS = 127.0.0.1 依赖本地 stub 解析器；如果它经物理网卡转发，查询会泄漏。","Verify the stub forwards through the tunnel, or set tunnel DNS.","确认 stub 经隧道转发，或设隧道 DNS。","DNS = 10.0.0.1"),
 ("wireguard/mtu-high-fragmentation","warn","MTU is high for WireGuard overhead","MTU 对 WireGuard 开销来说偏高","WireGuard adds ~60-80 bytes; MTU above 1420 fragments on 1500-byte paths, and above 1412 on PPPoE (1492).","WireGuard 增加约 60-80 字节开销；MTU 超过 1420 在 1500 链路上碎片化，PPPoE（1492）上超过 1412 就碎。","Use 1420, 1412 on PPPoE, or delete MTU for auto.","用 1420，PPPoE 用 1412，或删掉 MTU 自动决定。","MTU = 1420"),
 ("wireguard/mtu-ipv6-too-small","warn","MTU is below the IPv6 minimum","MTU 低于 IPv6 最小值","IPv6 requires MTU >= 1280; below that, IPv6 through the tunnel breaks or relies on fragmentation hacks.","IPv6 要求 MTU >= 1280；低于这个值，隧道里的 IPv6 会坏或依赖碎片化 hack。","Use 1280-1420.","用 1280-1420。","MTU = 1420"),
 ("wireguard/listenport-privileged","info","ListenPort is a privileged/well-known port","ListenPort 是特权/知名端口","Ports below 1024 need privilege and are heavily scanned; WireGuard usually uses a high UDP port.","1024 以下端口需要特权且被大量扫描；WireGuard 通常用高位 UDP 端口。","Use e.g. 51820 unless camouflage requires otherwise.","除非形态需要，用比如 51820。","ListenPort = 51820"),
 ("wireguard/publickey-duplicate","warn","Two peers share a PublicKey","两个 Peer 共用 PublicKey","Duplicate peer public keys mean WireGuard cannot tell the peers apart; one shadows the other.","Peer 公钥重复意味着 WireGuard 分不清它们；一个会遮住另一个。","Each peer needs its own keypair.","每个 Peer 需要自己的密钥对。","[Peer]\nPublicKey = <unique 44-char base64>"),
 ("wireguard/peer-key-equals-private","error","Peer PublicKey equals your PrivateKey","Peer 的 PublicKey 等于你的 PrivateKey","The peer PublicKey is identical to this interface's PrivateKey — a copy-paste error, and it means the private key was shared.","Peer 的 PublicKey 和本接口的 PrivateKey 完全一样——复制粘贴错误，而且意味着私钥被分享出去了。","Generate a fresh keypair; never share PrivateKey.","重新生成密钥对；永远不要分享 PrivateKey。","PrivateKey = <wg genkey output>"),
 ("wireguard/presharedkey-duplicate","info","PresharedKey reused across peers","PresharedKey 在多个 Peer 间复用","The same PresharedKey on several peers weakens the extra symmetric layer if one peer leaks it.","多个 Peer 用同一个 PresharedKey，一个 Peer 泄漏就削弱这层对称加密。","Generate a separate wg genpsk per peer.","每个 Peer 单独 wg genpsk。","PresharedKey = <wg genpsk output>"),
 ("wireguard/key-all-zero","error","Key is all zeros (placeholder)","密钥全零（占位值）","An all-zero key is a placeholder from an example, not a real key; the tunnel cannot work and anyone knows it.","全零密钥是示例占位值，不是真密钥；隧道用不了，而且谁都知道。","Generate real keys with wg genkey / wg genpsk.","用 wg genkey / wg genpsk 生成真密钥。","PrivateKey = <wg genkey output>"),
 ("wireguard/key-noncanonical","warn","Key base64 is non-canonical","密钥 base64 不规范","The key decodes but is not the canonical base64 encoding (padding bits set) — often a hand-edited or corrupted copy.","密钥能解码但不是规范 base64 编码（填充位被改）——常是手改或复制损坏。","Copy the key exactly as generated.","原样复制生成的密钥。","PublicKey = <44-char base64>"),
 ("wireguard/allowedips-host-bits","info","AllowedIPs has host bits set","AllowedIPs 带主机位","An AllowedIPs entry like 10.0.0.1/24 is normalised to 10.0.0.0/24; writing the network address avoids confusion.","像 10.0.0.1/24 的 AllowedIPs 会被规范化为 10.0.0.0/24；写网络地址避免混淆。","Write the network address.","写网络地址。","AllowedIPs = 10.0.0.0/24"),
 ("wireguard/allowedips-duplicate","info","Duplicate AllowedIPs entry","AllowedIPs 条目重复","The same AllowedIPs range is listed twice for a peer.","同一个 AllowedIPs 范围列了两次。","Keep it once.","只保留一次。","AllowedIPs = 0.0.0.0/0, ::/0"),
 ("wireguard/allowedips-multicast","warn","AllowedIPs includes multicast","AllowedIPs 含组播","Multicast ranges (224.0.0.0/4, ff00::/8) in AllowedIPs rarely work as intended over WireGuard.","AllowedIPs 里的组播段（224.0.0.0/4、ff00::/8）在 WireGuard 上很少按预期工作。","Remove multicast unless you have a tested design.","没有实测方案就删掉组播。","AllowedIPs = 10.0.0.0/24"),
 ("wireguard/allowedips-loopback","warn","AllowedIPs includes loopback","AllowedIPs 含回环","Routing 127.0.0.0/8 or ::1/128 into the tunnel breaks local services that expect loopback.","把 127.0.0.0/8 或 ::1/128 路由进隧道会弄坏依赖回环的本地服务。","Remove loopback from AllowedIPs.","从 AllowedIPs 删掉回环。","AllowedIPs = 0.0.0.0/0, ::/0"),
 ("wireguard/endpoint-hostname-bootstrap","info","Hostname endpoint, full tunnel, no DNS","主机名 Endpoint、全局隧道、没设 DNS","A hostname Endpoint is resolved with system DNS at bring-up, before the tunnel exists; with a full tunnel and no tunnel DNS, that bootstrap lookup (and later re-resolution) depends on the local resolver and leaks.","主机名 Endpoint 在隧道建立前用系统 DNS 解析；全局隧道又没设隧道 DNS 时，这次启动查询（和之后的重新解析）依赖本地解析器，会泄漏。","Use an IP endpoint for reliability/privacy, or accept bootstrap DNS.","要可靠/隐私就用 IP endpoint，或接受启动 DNS。","Endpoint = 192.0.2.1:51820"),
 ("wireguard/endpoint-private-ip","warn","Endpoint is a private IP","Endpoint 是私有 IP","A private-IP endpoint only works on the same LAN/tunnel; from elsewhere the tunnel never connects.","私有 IP endpoint 只在同一局域网/隧道 内有效；别处永远连不上。","Use the server's public IP or hostname.","用服务器公网 IP 或主机名。","Endpoint = example.com:51820"),
 ("wireguard/endpoint-loopback","warn","Endpoint is loopback","Endpoint 是回环地址","A loopback endpoint points at this same machine; usually a copy-paste error outside testing.","回环 endpoint 指向本机；测试之外通常是复制粘贴错误。","Use the real server address.","用真实服务器地址。","Endpoint = example.com:51820"),
 ("wireguard/keepalive-missing-nat","info","No PersistentKeepalive behind NAT","NAT 后没设 PersistentKeepalive","A client with an Endpoint but no PersistentKeepalive can lose its NAT mapping while idle, so inbound tunnel traffic stops until it sends again.","有 Endpoint 但没 PersistentKeepalive 的客户端空闲时会丢 NAT 映射，入站隧道流量要等它再发送才恢复。","Set PersistentKeepalive = 25 on NATed clients.","NAT 后的客户端设 PersistentKeepalive = 25。","PersistentKeepalive = 25"),
 ("wireguard/keepalive-on-server","info","Keepalive on a listening server peer","监听服务器的 Peer 设了保活","A server peer without Endpoint does not need PersistentKeepalive; it just adds chatter and can pin stale endpoints.","没有 Endpoint 的服务器 Peer 不需要 PersistentKeepalive；只会增加流量并可能固定过期 endpoint。","Remove it on the server side.","服务器侧删掉。","# server [Peer]: no PersistentKeepalive"),
 ("wireguard/keepalive-long","warn","PersistentKeepalive is long for NAT","PersistentKeepalive 对 NAT 来说太长","Keepalive over ~120s exceeds many NAT UDP timeouts, so the mapping still dies between pings.","保活超过约 120 秒会超过很多 NAT 的 UDP 超时，映射还是会在两次 ping 之间死掉。","25s is the usual NAT value.","NAT 常用 25 秒。","PersistentKeepalive = 25"),
 ("wireguard/table-off-no-hooks","info","Table = off and no route hooks","Table = off 且没有路由钩子","Table = off with no PostUp route commands means wg-quick installs no routes at all; only manually routed traffic uses the tunnel.","Table = off 且没有 PostUp 路由命令，wg-quick 不装任何路由；只有手动路由的流量走隧道。","Add routes in PostUp, or use Table = auto.","在 PostUp 加路由，或用 Table = auto。","Table = auto"),
]))

# --------------------------------------------------------------------------- #
# Engines: emit (code, path, detail). Never raise on garbage input.
# --------------------------------------------------------------------------- #

_HOSTNAME = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")


def parse_duration(value: Any) -> float | None:
    """Seconds for Go-style durations / bare numbers, else None.

    String grammar is the strict Go shape (v0.66.0: ``.5s``,
    ``5.s``, ``+5s``, compound parts parse).  Bare numbers stay
    accepted: these YAML cores were not kernel-measured here,
    so no tightening beyond the measured sing-box/Xray shape.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if not isinstance(value, str):
        return None
    s = value.strip()
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        pass
    return parse_duration_literal(s)


def _host_port(value: Any) -> tuple[str, str]:
    if value is None:
        return "", ""
    s = str(value).strip()
    if s.startswith("[") and "]" in s:
        rest = s[s.index("]") + 1:]
        return s[1:s.index("]")], rest[1:] if rest.startswith(":") else ""
    if ":" in s:
        host, port = s.rsplit(":", 1)
        return host, port
    return s, ""


def _port_ok(port_s: str) -> bool:
    try:
        return 1 <= int(port_s) <= 65535
    except (ValueError, TypeError):
        return False


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _is_hostname(host: str) -> bool:
    return bool(_HOSTNAME.match(host or ""))


def _public_host(host: str) -> bool:
    if host in ("", "0.0.0.0", "::", "*"):
        return True
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return not (is_loopback_ip(ip) or is_private_ip(ip)
                    or is_link_local_ip(ip))
    except ValueError:
        return host != "localhost"


def _weak(value: Any) -> bool:
    if not isinstance(value, str):
        return True
    v = value.strip()
    return len(v) < 8 or v.lower() in (
        "password", "123456", "12345678", "changeme", "your_password",
        "your-password", "example", "test", "secret", "pass")


def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


class _Emit:
    def __init__(self) -> None:
        self.out: list[tuple[str, str, str]] = []

    def __call__(self, code: str, path: str = "", detail: str = "") -> None:
        assert code in DEFS, code
        self.out.append((code, path, detail))


_HY2_TOP = {
    "listen", "realm", "tls", "acme", "ech", "obfs", "quic", "mimic",
    "bandwidth", "ignoreClientBandwidth", "congestion", "speedTest",
    "disableUDP", "udpIdleTimeout", "auth", "resolver", "sniff", "acl",
    "outbounds", "trafficStats", "masquerade", "server", "transport",
    "fastOpen", "lazy", "socks5", "http", "tcpForwarding", "udpForwarding",
    "tcpTProxy", "udpTProxy", "tcpRedirect", "tun",
}


def hy2_extra(cfg: dict, is_client: bool) -> list[tuple[str, str, str]]:
    e = _Emit()
    for key in cfg:
        if key not in _HY2_TOP:
            e("hysteria2/unknown-field", str(key), f"Unknown key '{key}'.")
    _hy2_quic_congestion(e, cfg)
    _hy2_realm(e, cfg)
    if is_client:
        _hy2_client_extra(e, cfg)
    else:
        _hy2_server_extra(e, cfg)
    return e.out


def _hy2_realm(e: _Emit, cfg: dict) -> None:
    realm = _dict(cfg.get("realm"))
    if realm.get("insecure") is True:
        e("hysteria2/realm-insecure", "realm.insecure")
    mode = realm.get("ipMode")
    if mode is not None and str(mode).lower() not in ("dual", "v4", "v6"):
        e("hysteria2/realm-ip-mode-unknown", "realm.ipMode", f"ipMode={mode!r}.")
    for i, srv in enumerate(_list(realm.get("stunServers"))):
        host, port = _host_port(srv)
        if not host or not _port_ok(port):
            e("hysteria2/realm-stun-invalid", f"realm.stunServers[{i}]",
              f"Entry {srv!r}.")


def _hy2_quic_congestion(e: _Emit, cfg: dict) -> None:
    quic = _dict(cfg.get("quic"))
    idle = parse_duration(quic.get("maxIdleTimeout")) \
        if "maxIdleTimeout" in quic else None
    if idle is not None and not (5 <= idle <= 600):
        e("hysteria2/quic-idle-timeout-absurd", "quic.maxIdleTimeout",
          f"maxIdleTimeout={quic.get('maxIdleTimeout')!r}.")
    streams = quic.get("maxIncomingStreams")
    if isinstance(streams, int) and not (16 <= streams <= 65536):
        e("hysteria2/quic-max-streams-absurd", "quic.maxIncomingStreams",
          f"maxIncomingStreams={streams}.")
    w = {k: quic.get(k) for k in (
        "initStreamReceiveWindow", "maxStreamReceiveWindow",
        "initConnReceiveWindow", "maxConnReceiveWindow")}
    nums = {k: v for k, v in w.items() if isinstance(v, int)}
    inconsistent = (
        ("initStreamReceiveWindow" in nums and "maxStreamReceiveWindow" in nums
         and nums["initStreamReceiveWindow"] > nums["maxStreamReceiveWindow"])
        or ("initConnReceiveWindow" in nums and "maxConnReceiveWindow" in nums
            and nums["initConnReceiveWindow"] > nums["maxConnReceiveWindow"])
        or ("maxStreamReceiveWindow" in nums and "maxConnReceiveWindow" in nums
            and nums["maxStreamReceiveWindow"] > nums["maxConnReceiveWindow"]))
    if inconsistent:
        e("hysteria2/quic-window-inconsistent", "quic", f"Windows: {nums}.")
    elif "initStreamReceiveWindow" in nums and "initConnReceiveWindow" in nums \
            and nums["initConnReceiveWindow"] > 0:
        ratio = nums["initStreamReceiveWindow"] / nums["initConnReceiveWindow"]
        if not (0.2 <= ratio <= 0.6):
            e("hysteria2/quic-window-ratio", "quic",
              f"Stream:conn ratio is {ratio:.2f}, docs advise ~0.40.")
    keep = parse_duration(quic.get("keepAlivePeriod")) \
        if "keepAlivePeriod" in quic else None
    if keep is not None and not (1 <= keep <= 120):
        e("hysteria2/quic-keepalive-absurd", "quic.keepAlivePeriod",
          f"keepAlivePeriod={quic.get('keepAlivePeriod')!r}.")
    if keep is not None and idle is not None and keep >= idle:
        e("hysteria2/quic-keepalive-vs-idle", "quic.keepAlivePeriod",
          f"keepAlivePeriod={keep:g}s, maxIdleTimeout={idle:g}s.")
    if quic.get("disableChromeParrot") is True:
        e("hysteria2/quic-chrome-parrot-off", "quic.disableChromeParrot")
    cong = _dict(cfg.get("congestion"))
    profile = cong.get("bbrProfile")
    if profile is not None:
        if str(cong.get("type", "bbr")).lower() == "reno":
            # With reno the profile is ignored entirely, even a
            # bogus value loads (official 2.14.1, measured).
            e("hysteria2/congestion-profile-with-reno", "congestion.bbrProfile")
        elif str(profile).lower() not in ("standard", "conservative", "aggressive"):
            e("hysteria2/congestion-bbr-profile-unknown",
              "congestion.bbrProfile", f"bbrProfile={profile!r}.")
    bw = _dict(cfg.get("bandwidth"))
    if bool(bw.get("up")) != bool(bw.get("down")):
        e("hysteria2/bandwidth-one-direction", "bandwidth")


def _hy2_server_extra(e: _Emit, cfg: dict) -> None:
    listen = cfg.get("listen")
    if listen is None:
        e("hysteria2/listen-default", "listen")
    else:
        _, port_s = _host_port(listen)
        if "-" in port_s:
            lo_s, _, hi_s = port_s.partition("-")
            if not (_port_ok(lo_s) and _port_ok(hi_s)) or int(lo_s) > int(hi_s):
                e("hysteria2/listen-range-invalid", "listen",
                  f"listen={listen!r}.")
            elif int(hi_s) - int(lo_s) > 20000:
                e("hysteria2/listen-range-huge", "listen",
                  f"Range spans {int(hi_s) - int(lo_s) + 1} ports.")
    tls = _dict(cfg.get("tls"))
    guard = tls.get("sniGuard")
    if guard is not None:
        if str(guard).lower() not in ("strict", "disable", "dns-san"):
            e("hysteria2/tls-sni-guard-unknown", "tls.sniGuard",
              f"sniGuard={guard!r}.")
        elif str(guard).lower() == "disable":
            e("hysteria2/tls-sni-guard-disabled", "tls.sniGuard")
    acme = _dict(cfg.get("acme"))
    if acme:
        domains = _list(acme.get("domains"))
        if not domains:
            e("hysteria2/acme-domains-missing", "acme.domains")
        for i, dom in enumerate(domains):
            if not _is_hostname(str(dom)):
                e("hysteria2/acme-domain-invalid", f"acme.domains[{i}]",
                  f"Domain {dom!r}.")
        if not acme.get("email"):
            e("hysteria2/acme-email-missing", "acme.email")
        ca = acme.get("ca")
        if ca is not None and str(ca).lower() not in ("letsencrypt", "zerossl"):
            e("hysteria2/acme-ca-unknown", "acme.ca", f"ca={ca!r}.")
        atype = str(acme.get("type", "")).lower()
        if atype and atype not in ("http", "tls", "dns"):
            e("hysteria2/acme-type-unknown", "acme.type", f"type={atype!r}.")
        for sub, default in (("http", 80), ("tls", 443)):
            alt = _dict(acme.get(sub)).get("altPort")
            if alt is not None:
                if not (isinstance(alt, int) and 1 <= alt <= 65535):
                    e("hysteria2/acme-alt-port-invalid", f"acme.{sub}.altPort",
                      f"altPort={alt!r}.")
                elif alt != default:
                    e("hysteria2/acme-alt-port-forwarding",
                      f"acme.{sub}.altPort", f"altPort={alt}, standard {default}.")
        if atype == "dns" and not _dict(acme.get("dns")).get("name"):
            e("hysteria2/acme-dns-name-missing", "acme.dns.name")
    auth = _dict(cfg.get("auth"))
    atype = str(auth.get("type", "")).lower()
    if atype == "command":
        cmd = auth.get("command")
        if not cmd:
            e("hysteria2/auth-command-missing", "auth.command")
        elif isinstance(cmd, str) and not is_absolute_path(cmd):
            e("hysteria2/auth-command-relative", "auth.command", f"command={cmd!r}.")
    if atype == "http":
        url = str(_dict(auth.get("http")).get("url", ""))
        if url and not url.lower().startswith(("http://", "https://")):
            e("hysteria2/auth-http-url-invalid", "auth.http.url", f"url={url!r}.")
        elif url.lower().startswith("http://"):
            host, _ = _host_port(url[7:].split("/")[0])
            if _public_host(host):
                e("hysteria2/auth-http-plaintext", "auth.http.url",
                  f"Backend host {host}.")
    if atype == "userpass":
        users = _dict(auth.get("userpass"))
        passwords = [str(v) for v in users.values() if v]
        if len(passwords) != len(set(passwords)):
            e("hysteria2/auth-userpass-shared-password", "auth.userpass")
        for user in users:
            if ":" in str(user) or not str(user).strip():
                e("hysteria2/auth-username-colon", "auth.userpass",
                  f"Username {user!r}.")
    if cfg.get("speedTest") is True:
        e("hysteria2/speedtest-enabled", "speedTest")
    if cfg.get("disableUDP") is True:
        e("hysteria2/disable-udp", "disableUDP")
    if "udpIdleTimeout" in cfg:
        secs = parse_duration(cfg.get("udpIdleTimeout"))
        if secs is None:
            e("hysteria2/udp-idle-timeout-invalid", "udpIdleTimeout",
              f"udpIdleTimeout={cfg.get('udpIdleTimeout')!r}.")
        elif not (5 <= secs <= 3600):
            e("hysteria2/udp-idle-timeout-absurd", "udpIdleTimeout",
              f"udpIdleTimeout={secs:g}s.")
    sniff = _dict(cfg.get("sniff"))
    if sniff.get("enable") is True:
        if "timeout" in sniff:
            secs = parse_duration(sniff.get("timeout"))
            if secs is None or not (0.1 <= secs <= 10):
                e("hysteria2/sniff-timeout-absurd", "sniff.timeout",
                  f"timeout={sniff.get('timeout')!r}.")
        for key in ("tcpPorts", "udpPorts"):
            val = sniff.get(key)
            if val is not None and not _port_list_ok(val):
                e("hysteria2/sniff-ports-invalid", f"sniff.{key}", f"{key}={val!r}.")
        if not sniff.get("tcpPorts") and not sniff.get("udpPorts"):
            e("hysteria2/sniff-all-ports", "sniff")
    resolver = _dict(cfg.get("resolver"))
    if resolver:
        rtype = str(resolver.get("type", "")).lower()
        sub = _dict(resolver.get(rtype))
        if rtype in ("udp", "tcp", "tls", "https"):
            addr = sub.get("addr")
            if not addr:
                e("hysteria2/resolver-addr-missing", f"resolver.{rtype}.addr")
            else:
                host, port = _host_port(addr)
                if not host or not _port_ok(port):
                    e("hysteria2/resolver-addr-invalid", f"resolver.{rtype}.addr",
                      f"addr={addr!r}.")
                elif rtype in ("tls", "https") and _is_ip(host) \
                        and not sub.get("sni"):
                    e("hysteria2/resolver-sni-missing", f"resolver.{rtype}.sni")
            if "timeout" in sub:
                secs = parse_duration(sub.get("timeout"))
                if secs is None or not (0.5 <= secs <= 30):
                    e("hysteria2/resolver-timeout-absurd",
                      f"resolver.{rtype}.timeout", f"timeout={sub.get('timeout')!r}.")
    acl = _dict(cfg.get("acl"))
    if "acl" in cfg:
        if acl.get("file") or acl.get("inline"):
            e("hysteria2/acl-legacy-syntax", "acl")
        if not any(acl.get(k) for k in ("rules", "rulesFile", "file", "inline")):
            e("hysteria2/acl-empty", "acl")
        rules = [_dict(r) for r in _list(acl.get("rules"))]
        # Built-ins direct/reject/default; names are case-insensitive
        # (official ACL docs, 2.14.0 expr engine).
        _ob_names = {"direct", "reject", "default"} | {
            str(o.get("name")).lower() for o in
            (_dict(x) for x in _list(cfg.get("outbounds")))
            if o.get("name")}
        for i, rule in enumerate(rules):
            # Legacy entries mixed into rules (2.14.0): {legacy: "..."}
            # or {legacyFile: path} carry their own outbound per line.
            if rule.get("legacy") or rule.get("legacyFile"):
                continue
            if not rule.get("outbound"):
                e("hysteria2/acl-rule-no-outbound", f"acl.rules[{i}]")
            elif str(rule["outbound"]).lower() not in _ob_names:
                e("hysteria2/acl-rule-outbound-undefined",
                  f"acl.rules[{i}].outbound",
                  f"outbound={rule['outbound']!r}.")
            hijack = rule.get("hijack")
            if hijack is not None and not _is_ip(str(hijack).strip()):
                e("hysteria2/acl-rule-hijack-not-ip",
                  f"acl.rules[{i}].hijack", f"hijack={hijack!r}.")
            if i < len(rules) - 1 and not rule.get("match"):
                e("hysteria2/acl-rule-unreachable", f"acl.rules[{i}]",
                  "Catch-all rule is not last.")
        if "geoUpdateInterval" in acl:
            secs = parse_duration(acl.get("geoUpdateInterval"))
            if secs is None or not (3600 <= secs <= 8760 * 3600):
                e("hysteria2/acl-geo-interval-absurd", "acl.geoUpdateInterval",
                  f"geoUpdateInterval={acl.get('geoUpdateInterval')!r}.")
    outbounds = [_dict(o) for o in _list(cfg.get("outbounds"))]
    names = [str(o.get("name")) for o in outbounds if o.get("name")]
    if len(names) != len(set(names)):
        e("hysteria2/outbound-duplicate-name", "outbounds")
    if len(outbounds) > 1 and not cfg.get("acl"):
        e("hysteria2/outbounds-without-acl", "outbounds",
          f"{len(outbounds)} outbounds, no acl.")
    for i, ob in enumerate(outbounds):
        path = f"outbounds[{i}]"
        otype = str(ob.get("type", "")).lower()
        if otype and otype not in ("direct", "socks5", "http"):
            e("hysteria2/outbound-type-unknown", f"{path}.type", f"type={otype!r}.")
        elif otype == "socks5":
            addr = _dict(ob.get("socks5")).get("addr")
            host, port = _host_port(addr)
            if not addr or not host or not _port_ok(port):
                e("hysteria2/outbound-socks5-addr-missing", f"{path}.socks5.addr",
                  f"addr={addr!r}.")
        elif otype == "http":
            http = _dict(ob.get("http"))
            url = str(http.get("url", ""))
            if not url.lower().startswith(("http://", "https://")):
                e("hysteria2/outbound-http-url-invalid", f"{path}.http.url",
                  f"url={url!r}.")
            if http.get("insecure") is True:
                e("hysteria2/outbound-http-insecure", f"{path}.http.insecure")
        elif otype == "direct":
            direct = _dict(ob.get("direct"))
            if direct.get("bindDevice") and (
                    direct.get("bindIPv4") or direct.get("bindIPv6")):
                e("hysteria2/outbound-direct-bind-conflict", f"{path}.direct")
            mode = direct.get("mode")
            if mode is not None and str(mode).lower() not in ("auto", "64", "46", "6", "4"):
                e("hysteria2/outbound-direct-mode-unknown", f"{path}.direct.mode",
                  f"mode={mode!r}.")
    masq = _dict(cfg.get("masquerade"))
    if masq:
        mtype = str(masq.get("type", "")).lower()
        if mtype == "string":
            status = _dict(masq.get("string")).get("statusCode")
            if status is not None and not (
                    isinstance(status, int) and 100 <= status <= 599):
                e("hysteria2/masquerade-status-invalid",
                  "masquerade.string.statusCode", f"statusCode={status!r}.")
        if mtype == "proxy":
            proxy = _dict(masq.get("proxy"))
            url = str(proxy.get("url", ""))
            if url and not (url.lower().startswith(
                    ("http://", "https://", "unix://")) or url.startswith("/")):
                e("hysteria2/masquerade-proxy-url-invalid", "masquerade.proxy.url",
                  f"url={url!r}.")
            elif url.lower().startswith(("http://", "https://")) \
                    and proxy.get("rewriteHost") is not True:
                e("hysteria2/masquerade-no-rewrite-host",
                  "masquerade.proxy.rewriteHost")
        for key in ("listenHTTP", "listenHTTPS"):
            if masq.get(key):
                host, port = _host_port(masq.get(key))
                if not _port_ok(port):
                    e("hysteria2/masquerade-listen-invalid", f"masquerade.{key}",
                      f"{key}={masq.get(key)!r}.")
        if masq.get("forceHTTPS") is True and not masq.get("listenHTTPS"):
            e("hysteria2/masquerade-force-https-orphan", "masquerade.forceHTTPS")
    stats = _dict(cfg.get("trafficStats"))
    if stats:
        if stats.get("secret") and _weak(stats.get("secret")):
            e("hysteria2/traffic-stats-secret-weak", "trafficStats.secret")
        if stats.get("listen"):
            _, port = _host_port(stats.get("listen"))
            if not _port_ok(port):
                e("hysteria2/traffic-stats-listen-invalid", "trafficStats.listen",
                  f"listen={stats.get('listen')!r}.")


def _port_list_ok(value: Any) -> bool:
    if isinstance(value, int):
        return 1 <= value <= 65535
    s = str(value).strip().lower()
    if s == "all":
        return True
    if not s:
        return False
    for part in s.split(","):
        part = part.strip()
        if "-" in part:
            lo, _, hi = part.partition("-")
            if not (_port_ok(lo) and _port_ok(hi)) or int(lo) > int(hi):
                return False
        elif not _port_ok(part):
            return False
    return True


def _hy2_client_extra(e: _Emit, cfg: dict) -> None:
    server = str(cfg.get("server", "")).strip()
    is_uri = server.lower().startswith(("hysteria2://", "hy2://"))
    if server and not is_uri and "://" not in server:
        host, port = _host_port(server)
        # host may be a port range for hopping: example.com:20000-50000
        port_main = port.split("-")[0]
        if not host or (port and not _port_ok(port_main)):
            e("hysteria2/client-server-invalid", "server", f"server={server!r}.")
    if is_uri and (cfg.get("auth") or cfg.get("tls") or cfg.get("obfs")):
        e("hysteria2/client-uri-with-separate-auth", "server")
    modes = ("socks5", "http", "tun", "tcpForwarding", "udpForwarding",
             "tcpTProxy", "udpTProxy", "tcpRedirect")
    if not any(cfg.get(m) for m in modes):
        e("hysteria2/client-no-mode", "")
    for mode in ("socks5", "http"):
        sub = _dict(cfg.get(mode))
        if sub:
            if sub.get("listen"):
                _, port = _host_port(sub.get("listen"))
                if not _port_ok(port):
                    e("hysteria2/client-mode-listen-invalid", f"{mode}.listen",
                      f"listen={sub.get('listen')!r}.")
            if bool(sub.get("username")) != bool(sub.get("password")):
                e("hysteria2/client-mode-auth-incomplete", mode)
    if _dict(cfg.get("socks5")).get("disableUDP") is True:
        e("hysteria2/client-socks5-disable-udp", "socks5.disableUDP")
    tls = _dict(cfg.get("tls"))
    pin = tls.get("pinSHA256")
    if pin:
        cleaned = str(pin).replace(":", "").replace(" ", "")
        if not re.fullmatch(r"[0-9A-Fa-f]{64}", cleaned):
            e("hysteria2/tls-pin-malformed", "tls.pinSHA256")
    sni = tls.get("sni")
    if sni:
        if _is_ip(str(sni)):
            e("hysteria2/tls-sni-ip", "tls.sni", f"sni={sni!r}.")
        elif not _is_hostname(str(sni)):
            e("hysteria2/tls-sni-invalid", "tls.sni", f"sni={sni!r}.")
    if bool(tls.get("clientCertificate")) != bool(tls.get("clientKey")):
        e("hysteria2/tls-client-cert-incomplete", "tls")
    if tls.get("ca") and tls.get("insecure") is True:
        e("hysteria2/tls-ca-with-insecure", "tls.ca")
    if cfg.get("fastOpen") is True:
        e("hysteria2/fastopen-enabled", "fastOpen")
        if cfg.get("lazy") is True:
            e("hysteria2/lazy-fastopen-combo", "lazy")
    transport = _dict(cfg.get("transport"))
    if transport:
        ttype = str(transport.get("type", "")).lower()
        if ttype and ttype != "udp":
            e("hysteria2/transport-type-unknown", "transport.type",
              f"type={ttype!r}.")
        udp = _dict(transport.get("udp"))
        if udp.get("hopInterval") and (
                udp.get("minHopInterval") or udp.get("maxHopInterval")):
            e("hysteria2/hop-interval-conflict", "transport.udp")
        for key in ("hopInterval", "minHopInterval", "maxHopInterval"):
            if key in udp:
                secs = parse_duration(udp.get(key))
                if secs is None or not (5 <= secs <= 3600):
                    e("hysteria2/hop-interval-absurd", f"transport.udp.{key}",
                      f"{key}={udp.get(key)!r}.")
        if any(k in udp for k in ("hopInterval", "minHopInterval")):
            _, port = _host_port(server)
            if "-" not in port:
                e("hysteria2/hop-without-port-range", "transport.udp")
    tun = _dict(cfg.get("tun"))
    if tun:
        mtu = tun.get("mtu")
        if isinstance(mtu, int) and not (576 <= mtu <= 9000):
            e("hysteria2/tun-mtu-absurd", "tun.mtu", f"mtu={mtu}.")
        address = _dict(tun.get("address"))
        for fam, want in (("ipv4", 30), ("ipv6", 126)):
            val = address.get(fam)
            if val:
                try:
                    iface = ipaddress.ip_interface(str(val))
                except ValueError:
                    e("hysteria2/tun-address-invalid", f"tun.address.{fam}",
                      f"{fam}={val!r}.")
                else:
                    if iface.network.prefixlen != want:
                        e("hysteria2/tun-address-prefix", f"tun.address.{fam}",
                          f"{fam}={val!r}, want /{want}.")
        route = _dict(tun.get("route"))
        for key in ("ipv4", "ipv6", "ipv4Exclude", "ipv6Exclude"):
            for i, entry in enumerate(_list(route.get(key))):
                try:
                    ipaddress.ip_network(str(entry), strict=False)
                except ValueError:
                    e("hysteria2/tun-route-invalid", f"tun.route.{key}[{i}]",
                      f"Entry {entry!r}.")
        v4_routes = [str(x) for x in _list(route.get("ipv4"))]
        if "0.0.0.0/0" in v4_routes and not route.get("ipv4Exclude"):
            e("hysteria2/tun-no-server-exclude", "tun.route.ipv4Exclude")
    seen_listen: set[str] = set()
    for mode in ("tcpForwarding", "udpForwarding"):
        for i, entry in enumerate(_list(cfg.get(mode))):
            entry = _dict(entry)
            path = f"{mode}[{i}]"
            listen = str(entry.get("listen", ""))
            host, _ = _host_port(listen)
            if listen and _public_host(host):
                e("hysteria2/forwarding-listen-exposed", f"{path}.listen",
                  f"listen={listen!r}.")
            remote = entry.get("remote")
            rhost, rport = _host_port(remote)
            if not remote or not rhost or not _port_ok(rport):
                e("hysteria2/forwarding-remote-invalid", f"{path}.remote",
                  f"remote={remote!r}.")
            if listen:
                if listen in seen_listen:
                    e("hysteria2/forwarding-duplicate-listen", f"{path}.listen",
                      f"listen={listen!r}.")
                seen_listen.add(listen)
    for mode in ("tcpTProxy", "udpTProxy", "tcpRedirect"):
        sub = _dict(cfg.get(mode))
        if sub.get("listen"):
            _, port = _host_port(sub.get("listen"))
            if not _port_ok(port):
                e("hysteria2/tproxy-listen-invalid", f"{mode}.listen",
                  f"listen={sub.get('listen')!r}.")


_TUIC_TOP = {
    "relay", "local", "log_level", "server", "listen", "users",
    "certificate", "cert", "private_key", "private-key", "key", "tls",
    "congestion_control", "congestion-controller", "alpn",
    "udp_relay_mode", "udp-relay-mode", "udp_relay_ipv6",
    "zero_rtt_handshake", "reduce-rtt", "dual_stack", "auth_timeout",
    "task_negotiation_timeout", "max_idle_time",
    "max_external_packet_size", "max_udp_relay_packet_size",
    "send_window", "receive_window", "gc_interval", "gc_lifetime",
    "restful_server", "restful", "skip_cert_verify", "insecure",
}
_TUIC_RELAY = {
    "server", "ip", "server_ip", "uuid", "password", "token",
    "certificates", "disable_native_certs", "sni", "disable_sni",
    "skip_cert_verify",
    "skip-cert-verify", "insecure", "allow_insecure", "udp_relay_mode",
    "udp-relay-mode", "congestion_control", "congestion-controller",
    "alpn", "zero_rtt_handshake", "reduce-rtt", "heartbeat",
    "heartbeat-interval", "connection_timeout", "timeout", "send_window",
    "receive_window", "gc_interval", "gc_lifetime",
    "max_udp_relay_packet_size", "max-udp-relay-packet-size",
    "max_idle_time",
}
_TUIC_LOCAL = {"server", "listen", "username", "password", "dual_stack",
               "max_packet_size"}


def _tuic_duration(e: _Emit, node: dict, key: str, path: str,
                   code: str, lo: float, hi: float) -> float | None:
    if key not in node:
        return None
    secs = parse_duration(node.get(key))
    if secs is None or not (lo <= secs <= hi):
        e(code, path, f"{key}={node.get(key)!r}.")
    return secs


def tuic_extra(cfg: dict, is_client: bool) -> list[tuple[str, str, str]]:
    e = _Emit()
    for key in cfg:
        if key not in _TUIC_TOP:
            e("tuic/unknown-field", str(key), f"Unknown key '{key}'.")
    level = cfg.get("log_level")
    if level is not None:
        if str(level).lower() not in ("trace", "debug", "info", "warn",
                                      "error", "off"):
            e("tuic/log-level-unknown", "log_level", f"log_level={level!r}.")
        elif str(level).lower() in ("trace", "debug"):
            e("tuic/log-level-verbose", "log_level", f"log_level={level!r}.")
    relay = _dict(cfg.get("relay"))
    node = relay if is_client else cfg
    base = "relay" if is_client else ""
    p = (lambda k: f"{base}.{k}" if base else k)
    for key in relay:
        if key not in _TUIC_RELAY:
            e("tuic/unknown-field", f"relay.{key}", f"Unknown key 'relay.{key}'.")
    # ALPN shape
    alpn = node.get("alpn")
    if alpn is not None and not isinstance(alpn, list):
        e("tuic/alpn-invalid-type", p("alpn"), f"alpn={alpn!r}.")
    elif isinstance(alpn, list):
        lowered = [str(a).lower() for a in alpn]
        if len(lowered) != len(set(lowered)):
            e("tuic/alpn-duplicate", p("alpn"))
        if "spdy/3.1" in lowered:
            e("tuic/alpn-legacy-spdy", p("alpn"))
    cc = node.get("congestion_control", node.get("congestion-controller"))
    if isinstance(cc, str) and cc.lower() in ("cubic", "new_reno", "bbr") \
            and cc != cc.lower():
        e("tuic/congestion-case", p("congestion_control"), f"value={cc!r}.")
    # windows / gc / packets (both sides)
    for key, code in (("send_window", "tuic/send-window-absurd"),
                      ("receive_window", "tuic/receive-window-absurd")):
        val = node.get(key)
        if isinstance(val, int) and not (65536 <= val <= 2**30):
            e(code, p(key), f"{key}={val}.")
    send, recv = node.get("send_window"), node.get("receive_window")
    if isinstance(send, int) and isinstance(recv, int) and recv > send > 0:
        e("tuic/window-asymmetric", p("receive_window"),
          f"send={send}, receive={recv}.")
    gc_i = _tuic_duration(e, node, "gc_interval", p("gc_interval"),
                          "tuic/gc-interval-absurd", 0.1, 300)
    gc_l = _tuic_duration(e, node, "gc_lifetime", p("gc_lifetime"),
                          "tuic/gc-lifetime-absurd", 0.1, 3600)
    if gc_i is not None and gc_l is not None and gc_l < gc_i:
        e("tuic/gc-lifetime-lt-interval", p("gc_lifetime"),
          f"gc_lifetime={gc_l:g}s < gc_interval={gc_i:g}s.")
    for key in ("max_udp_relay_packet_size", "max_external_packet_size"):
        val = node.get(key)
        if isinstance(val, int) and 512 <= val < 1000:
            e("tuic/packet-size-small", p(key), f"{key}={val}.")
        if key == "max_external_packet_size" and isinstance(val, int) \
                and 1000 <= val < 1200:
            e("tuic/max-external-packet-small", p(key), f"{key}={val}.")
    idle = _tuic_duration(e, node, "max_idle_time", p("max_idle_time"),
                          "tuic/max-idle-time-absurd", 1, 3600)
    if is_client:
        _tuic_client_extra(e, cfg, relay, idle)
    else:
        _tuic_server_extra(e, cfg, idle)
    return e.out


def _tuic_client_extra(e: _Emit, cfg: dict, relay: dict,
                       idle: float | None) -> None:
    server = relay.get("server")
    if server:
        host, port = _host_port(server)
        if not host or not _port_ok(port):
            e("tuic/client-server-invalid", "relay.server", f"server={server!r}.")
    for key in ("ip", "server_ip"):
        if relay.get(key) and not _is_ip(str(relay[key])):
            e("tuic/server-ip-invalid", f"relay.{key}", f"{key}={relay[key]!r}.")
    sni = relay.get("sni")
    if sni:
        if _is_ip(str(sni)):
            e("tuic/sni-ip", "relay.sni", f"sni={sni!r}.")
        elif not _is_hostname(str(sni)):
            e("tuic/sni-invalid", "relay.sni", f"sni={sni!r}.")
    if relay.get("disable_sni") is True:
        e("tuic/disable-sni", "relay.disable_sni")
    certs = relay.get("certificates")
    if isinstance(certs, list) and not certs:
        e("tuic/certificates-empty", "relay.certificates")
    hb_raw = relay.get("heartbeat", relay.get("heartbeat-interval"))
    hb = None
    if hb_raw is not None:
        hb = parse_duration(hb_raw)
        # mihomo/old style: bare number = milliseconds
        if isinstance(hb_raw, (int, float)) and not isinstance(hb_raw, bool) \
                and hb_raw >= 100:
            hb = float(hb_raw) / 1000.0
        if hb is None:
            e("tuic/heartbeat-format-invalid", "relay.heartbeat",
              f"heartbeat={hb_raw!r}.")
        elif hb < 1:
            e("tuic/heartbeat-too-frequent", "relay.heartbeat",
              f"heartbeat={hb:g}s.")
        elif hb > 60:
            e("tuic/heartbeat-too-rare", "relay.heartbeat",
              f"heartbeat={hb:g}s.")
    if idle is not None and hb is not None and idle <= hb:
        e("tuic/idle-lt-heartbeat", "relay.max_idle_time",
          f"max_idle_time={idle:g}s, heartbeat={hb:g}s.")
    for key in ("connection_timeout", "timeout"):
        _tuic_duration(e, relay, key, f"relay.{key}",
                       "tuic/connection-timeout-absurd", 0.5, 300)
    if relay.get("token"):
        if _weak(relay.get("token")):
            e("tuic/token-weak", "relay.token")
        e("tuic/token-legacy", "relay.token")
    uuid_v = str(relay.get("uuid", ""))
    if uuid_v == "00000000-0000-0000-0000-000000000000":
        e("tuic/uuid-nil", "relay.uuid")
    if relay.get("password") and str(relay["password"]) == uuid_v and uuid_v:
        e("tuic/password-equals-uuid", "relay.password")
    local = _dict(cfg.get("local"))
    if not local:
        e("tuic/local-missing", "local")
    else:
        for key in local:
            if key not in _TUIC_LOCAL:
                e("tuic/unknown-field", f"local.{key}",
                  f"Unknown key 'local.{key}'.")
        listen = local.get("server") or local.get("listen")
        if listen:
            host, port = _host_port(listen)
            if not host or not _port_ok(port):
                e("tuic/local-server-invalid", "local.server",
                  f"server={listen!r}.")
            dual = local.get("dual_stack")
            if dual is True and host not in ("::", "[::]", ""):
                e("tuic/local-dual-stack-mismatch", "local.dual_stack")
            if dual is False and host in ("::", "[::]"):
                e("tuic/local-dual-stack-mismatch", "local.dual_stack")
        if bool(local.get("username")) != bool(local.get("password")):
            e("tuic/local-auth-incomplete", "local")
        elif local.get("password") and _weak(local.get("password")):
            e("tuic/local-auth-weak", "local.password")
        val = local.get("max_packet_size")
        if isinstance(val, int) and not (512 <= val <= 65535):
            e("tuic/local-max-packet-absurd", "local.max_packet_size",
              f"max_packet_size={val}.")


def _tuic_server_extra(e: _Emit, cfg: dict, idle: float | None) -> None:
    listen = cfg.get("server") or cfg.get("listen")
    if not listen:
        e("tuic/server-listen-missing", "server")
    else:
        host, _ = _host_port(listen)
        try:
            ip = ipaddress.ip_address(host.strip("[]"))
            if is_loopback_ip(ip):
                e("tuic/server-listen-loopback", "server", f"server={listen!r}.")
        except ValueError:
            pass
        dual = cfg.get("dual_stack")
        if dual is True and host == "0.0.0.0":
            e("tuic/dual-stack-mismatch", "dual_stack")
        if dual is False and host in ("::", "[::]"):
            e("tuic/dual-stack-mismatch", "dual_stack")
    if cfg.get("udp_relay_ipv6") is False:
        e("tuic/udp-relay-ipv6-disabled", "udp_relay_ipv6")
    _tuic_duration(e, cfg, "auth_timeout", "auth_timeout",
                   "tuic/auth-timeout-absurd", 0.1, 120)
    _tuic_duration(e, cfg, "task_negotiation_timeout",
                   "task_negotiation_timeout",
                   "tuic/task-negotiation-timeout-absurd", 0.1, 120)
    users = _dict(cfg.get("users"))
    passwords = [str(v) for v in users.values() if v]
    if len(passwords) != len(set(passwords)):
        e("tuic/users-duplicate-password", "users")
    for uuid_v, password in users.items():
        if str(uuid_v) == "00000000-0000-0000-0000-000000000000":
            e("tuic/uuid-nil", "users")
        if password and str(password) == str(uuid_v):
            e("tuic/password-equals-uuid", "users")
    cert = cfg.get("certificate") or cfg.get("cert") \
        or _dict(cfg.get("tls")).get("certificate")
    key = cfg.get("private_key") or cfg.get("private-key") or cfg.get("key") \
        or _dict(cfg.get("tls")).get("private_key")
    if cert and key and normalize_path_key(str(cert)) == normalize_path_key(str(key)):
        e("tuic/cert-key-same-path", "certificate")
    for label, val in (("certificate", cert), ("private_key", key)):
        if val and isinstance(val, str) and not is_absolute_path(val):
            # Echo only path-shaped values; a PEM block or bare
            # secret pasted here must not land in finding text.
            shown = (repr(val) if ("/" in val or "." in val)
                     and not any(c in val for c in " \t\r\n")
                     and len(val) <= 200
                     else f"<redacted, {len(val)} chars>")
            e("tuic/cert-path-relative", label, f"{label}={shown}.")
    restful = cfg.get("restful_server") or _dict(cfg.get("restful")).get("listen") \
        or _dict(cfg.get("restful")).get("server")
    if restful:
        host, _ = _host_port(restful)
        if _public_host(host):
            e("tuic/restful-exposed", "restful_server", f"listen={restful!r}.")
        token = cfg.get("restful_token") or _dict(cfg.get("restful")).get("token") \
            or _dict(cfg.get("restful")).get("secret")
        if not token:
            e("tuic/restful-no-token", "restful_server")


_WG_IFACE_KEYS = {"PrivateKey", "Address", "DNS", "MTU", "ListenPort",
                  "FwMark", "Table", "PreUp", "PostUp", "PreDown",
                  "PostDown", "SaveConfig"}
_WG_PEER_KEYS = {"PublicKey", "PresharedKey", "AllowedIPs", "Endpoint",
                 "PersistentKeepalive"}
_HOOKS = ("PreUp", "PostUp", "PreDown", "PostDown")
_DANGEROUS_HOOK = re.compile(
    r"(curl|wget)[^|]*\|[ \t\n\r\f\v]*(sudo[ \t\n\r\f\v]+)?(ba)?sh\b|rm[ \t\n\r\f\v]+-[a-z]*r[a-z]*f[ \t\n\r\f\v]+/([ \t\n\r\f\v]|$)"
    r"|chmod[ \t\n\r\f\v]+(-R[ \t\n\r\f\v]+)?777\b|mkfs|dd[ \t\n\r\f\v]+.*of=/dev/", re.I)


def _wg_items(value: Any) -> list[str]:
    if not isinstance(value, str):
        return []
    return [p.strip() for p in value.split(",") if p.strip()]


def _key_checks(e: _Emit, value: Any, path: str) -> None:
    if not isinstance(value, str) or not value.strip():
        return
    v = value.strip()
    if set(v.rstrip("=")) == {"A"} and len(v) == 44:
        e("wireguard/key-all-zero", path)
        return
    if len(v) == 44 and v.endswith("="):
        import base64
        raw = decode_b64_strict(v)
        if raw is None:
            return
        if len(raw) == 32 and base64.b64encode(raw).decode() != v:
            e("wireguard/key-noncanonical", path)


def wg_extra(iface: dict, peers: list[dict],
             duplicates: list[str] | None = None) -> list[tuple[str, str, str]]:
    e = _Emit()
    for dup in duplicates or []:
        e("wireguard/duplicate-key", dup, f"Key {dup} defined twice.")
    for key in iface:
        if key not in _WG_IFACE_KEYS:
            e("wireguard/unknown-interface-key", f"Interface.{key}",
              f"Unknown key '{key}'.")
    _key_checks(e, iface.get("PrivateKey"), "Interface.PrivateKey")
    save = iface.get("SaveConfig")
    if save is not None:
        if str(save).strip().lower() == "true":
            e("wireguard/saveconfig-true", "Interface.SaveConfig")
        elif str(save).strip().lower() != "false":
            e("wireguard/saveconfig-invalid", "Interface.SaveConfig",
              f"SaveConfig={save!r}.")
    all_allowed: list[str] = []
    for peer in peers:
        all_allowed += _wg_items(peer.get("AllowedIPs"))
    full_v4 = "0.0.0.0/0" in all_allowed
    full_v6 = "::/0" in all_allowed
    table = iface.get("Table")
    hooks = {k: str(iface[k]) for k in _HOOKS if iface.get(k)}
    if table is not None:
        t = str(table).strip()
        if t.lower() == "off":
            if full_v4 or full_v6:
                e("wireguard/table-off-full-tunnel", "Interface.Table")
            if not hooks.get("PostUp"):
                e("wireguard/table-off-no-hooks", "Interface.Table")
            if iface.get("FwMark"):
                e("wireguard/fwmark-with-table-off", "Interface.FwMark")
        elif t.lower() == "auto":
            pass
        elif is_ascii_digits(t) and 0 < int(t) <= 4294967295:
            e("wireguard/table-custom", "Interface.Table", f"Table={t}.")
        elif re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", t):
            e("wireguard/table-custom", "Interface.Table", f"Table={t}.")
        else:
            e("wireguard/table-invalid", "Interface.Table", f"Table={table!r}.")
    fwmark = iface.get("FwMark")
    if fwmark is not None and str(fwmark).strip().lower() not in ("off",):
        s = str(fwmark).strip()
        try:
            val = int(s, 0)
            if not (0 <= val <= 4294967295):
                raise ValueError
        except ValueError:
            e("wireguard/fwmark-invalid", "Interface.FwMark", f"FwMark={fwmark!r}.")
    if hooks:
        e("wireguard/hooks-present", "Interface",
          "Hooks: " + ", ".join(sorted(hooks)) + ".")
        for name, cmd in hooks.items():
            for line in cmd.splitlines():
                if _DANGEROUS_HOOK.search(line):
                    e("wireguard/hooks-dangerous", f"Interface.{name}",
                      "Dangerous pattern in hook.")
                if line.count('"') % 2 or line.count("'") % 2:
                    e("wireguard/hooks-unbalanced-quotes", f"Interface.{name}")
        if bool(hooks.get("PostUp")) != bool(hooks.get("PostDown")) or \
                bool(hooks.get("PreUp")) != bool(hooks.get("PreDown")):
            # Only nag when a setup hook lacks teardown (common case).
            if (hooks.get("PostUp") and not hooks.get("PostDown")) or \
                    (hooks.get("PreDown") and not hooks.get("PreUp")):
                e("wireguard/hooks-unpaired", "Interface")
    addresses = _wg_items(iface.get("Address"))
    if len(addresses) != len(set(addresses)):
        e("wireguard/address-duplicate", "Interface.Address")
    has_v4 = has_v6 = False
    for addr in addresses:
        if "/" not in addr:
            e("wireguard/address-no-prefix", "Interface.Address",
              f"Address {addr}.")
        try:
            iface_ip = ipaddress.ip_interface(addr)
        except ValueError:
            continue
        if iface_ip.version == 4:
            has_v4 = True
            if iface_ip.network.prefixlen < 8:
                e("wireguard/address-prefix-absurd", "Interface.Address",
                  f"Address {addr}.")
        else:
            has_v6 = True
            if iface_ip.network.prefixlen < 16:
                e("wireguard/address-prefix-absurd", "Interface.Address",
                  f"Address {addr}.")
        if is_link_local_ip(iface_ip.ip):
            e("wireguard/address-link-local", "Interface.Address",
              f"Address {addr}.")
    if addresses and full_v6 and not has_v6:
        e("wireguard/address-ipv6-missing", "Interface.Address")
    if addresses and full_v4 and not has_v4:
        e("wireguard/address-ipv4-missing", "Interface.Address")
    dns = _wg_items(iface.get("DNS"))
    if len(dns) != len(set(dns)):
        e("wireguard/dns-duplicate", "Interface.DNS")
    dns_ips = []
    for entry in dns:
        if _is_ip(entry):
            dns_ips.append(ipaddress.ip_address(entry))
        elif not _is_hostname(entry) and "." not in entry:
            e("wireguard/dns-invalid-entry", "Interface.DNS", f"Entry {entry!r}.")
        elif not re.fullmatch(r"[A-Za-z0-9_.-]+", entry):
            e("wireguard/dns-invalid-entry", "Interface.DNS", f"Entry {entry!r}.")
    if dns and not dns_ips and (full_v4 or full_v6):
        e("wireguard/dns-search-domain-only", "Interface.DNS")
    for ip in dns_ips:
        if is_loopback_ip(ip) and (full_v4 or full_v6):
            e("wireguard/dns-loopback-full-tunnel", "Interface.DNS",
              f"DNS {ip}.")
        elif not (is_private_ip(ip) or is_loopback_ip(ip)
                      or is_link_local_ip(ip)):
            e("wireguard/dns-public-plaintext", "Interface.DNS", f"DNS {ip}.")
    mtu_raw = iface.get("MTU")
    if mtu_raw is not None:
        try:
            mtu = int(str(mtu_raw).strip())
        except ValueError:
            mtu = None
        if mtu is not None:
            if 1420 < mtu <= 9000:
                e("wireguard/mtu-high-fragmentation", "Interface.MTU",
                  f"MTU={mtu}.")
            if 576 <= mtu < 1280 and (full_v6 or has_v6):
                e("wireguard/mtu-ipv6-too-small", "Interface.MTU", f"MTU={mtu}.")
    listen_port = iface.get("ListenPort")
    if listen_port is not None:
        try:
            if 1 <= int(str(listen_port).strip()) < 1024:
                e("wireguard/listenport-privileged", "Interface.ListenPort",
                  f"ListenPort={listen_port}.")
        except ValueError:
            pass
    public_keys: list[str] = []
    psks: list[str] = []
    private = str(iface.get("PrivateKey", "")).strip()
    for i, peer in enumerate(peers):
        base = f"Peer[{i}]"
        for key in peer:
            if key not in _WG_PEER_KEYS:
                e("wireguard/unknown-peer-key", f"{base}.{key}",
                  f"Unknown key '{key}'.")
        pub = str(peer.get("PublicKey", "")).strip()
        if pub:
            if pub in public_keys:
                e("wireguard/publickey-duplicate", f"{base}.PublicKey")
            public_keys.append(pub)
            if private and pub == private:
                e("wireguard/peer-key-equals-private", f"{base}.PublicKey")
        _key_checks(e, peer.get("PublicKey"), f"{base}.PublicKey")
        psk = str(peer.get("PresharedKey", "")).strip()
        if psk:
            if psk in psks:
                e("wireguard/presharedkey-duplicate", f"{base}.PresharedKey")
            psks.append(psk)
        _key_checks(e, peer.get("PresharedKey"), f"{base}.PresharedKey")
        allowed = _wg_items(peer.get("AllowedIPs"))
        if len(allowed) != len(set(allowed)):
            e("wireguard/allowedips-duplicate", f"{base}.AllowedIPs")
        for entry in allowed:
            try:
                net = ipaddress.ip_network(entry, strict=False)
                strict_net = ipaddress.ip_network(entry, strict=True)
            except ValueError:
                try:
                    net = ipaddress.ip_network(entry, strict=False)
                except ValueError:
                    continue
                e("wireguard/allowedips-host-bits", f"{base}.AllowedIPs",
                  f"{entry} normalises to {net}.")
            if is_multicast_net(net):
                e("wireguard/allowedips-multicast", f"{base}.AllowedIPs",
                  f"Entry {entry}.")
            if is_loopback_net(net):
                e("wireguard/allowedips-loopback", f"{base}.AllowedIPs",
                  f"Entry {entry}.")
        endpoint = peer.get("Endpoint")
        keepalive = peer.get("PersistentKeepalive")
        if endpoint:
            host, _ = _host_port(endpoint)
            if _is_ip(host):
                ip = ipaddress.ip_address(host.strip("[]"))
                if is_loopback_ip(ip):
                    e("wireguard/endpoint-loopback", f"{base}.Endpoint",
                      f"Endpoint={endpoint!r}.")
                elif is_link_local_ip(ip) or any(
                        ip in ipaddress.ip_network(n)
                        for n in ("10.0.0.0/8", "172.16.0.0/12",
                                  "192.168.0.0/16", "fc00::/7")):
                    # NB: the private table also covers TEST-NET doc ranges;
                    # endpoint-private deliberately means RFC1918/ULA only.
                    e("wireguard/endpoint-private-ip", f"{base}.Endpoint",
                      f"Endpoint={endpoint!r}.")
            elif host and (full_v4 or full_v6) and not iface.get("DNS"):
                # Hostname endpoint + full tunnel + no tunnel DNS: the
                # bootstrap lookup is the only DNS that ever happens
                # outside, and re-resolution after network changes
                # depends on the (possibly leaking) system resolver.
                e("wireguard/endpoint-hostname-bootstrap", f"{base}.Endpoint",
                  f"Endpoint host {host}.")
            if keepalive is None and not iface.get("ListenPort"):
                e("wireguard/keepalive-missing-nat",
                  f"{base}.PersistentKeepalive")
        elif keepalive is not None and iface.get("ListenPort"):
            e("wireguard/keepalive-on-server", f"{base}.PersistentKeepalive")
        if keepalive is not None:
            try:
                ka = int(str(keepalive).strip())
                if 120 < ka <= 3600:
                    e("wireguard/keepalive-long", f"{base}.PersistentKeepalive",
                      f"PersistentKeepalive={ka}.")
            except ValueError:
                pass
    return e.out
