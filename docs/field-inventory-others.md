# Field inventory: Hysteria2 / TUIC / WireGuard

Generated from `src/ai_proxy_doctor/others_fields.py` (`INVENTORIES` + `DEFS`);
regenerate rather than hand-editing counts.

Sources verified 2026-12-14: Hysteria2 official Full Server/Client Config
(hy2.io, v2.hysteria.network); TUIC reference client/server config docs
(EAimTY/tuic README via docs.rs/lib.rs mirrors) plus installer sample
configs; wireguard.com quickstart and wg-quick(8)/wg(8) man pages.
Rows marked *unverified* could not be confirmed against a primary source
(fork/panel/mihomo spellings) and only produce info/warn findings.

Coverage pass 2026-12-14: added client-side `realm.*` rows and
`acl.rules[].outbound/match` subfield rows for Hysteria2, plus the
`hysteria2/acl-rule-outbound-undefined` check.
Tier1 round 2 (2026-12-15, Hysteria2 2.14.0 expr ACL): added
`acl.rules[].hijack/legacy/legacyFile` rows (130 hysteria2 rows)
and the `hysteria2/acl-rule-hijack-not-ip` check; legacy-mixed
entries, the built-in `default` outbound and case-insensitive
names are no longer false positives. WireGuard grouped row
`PreUp/PostUp/PreDown/PostDown` expands to 4 fields (17 expanded).
See `docs/COVERAGE.md` for the per-core coverage matrix.

## Counts

| Core | Inventoried fields | Check codes (total) | New in this expansion |
|---|---:|---:|---:|
| hysteria2 | 130 | 127 | 91 |
| tuic | 37 | 66 | 48 |
| wireguard | 14 | 65 | 44 |

Check-code counts are the `present.TITLES` registry entries with the
core prefix; every code has severity, path, English + 简体中文 beginner
text, a fix example, and a trigger test in
`tests/test_others_expansion.py`.

## hysteria2 fields (130)

| Side | Field | Type | Required | Notes |
|---|---|---|---|---|
| server | `listen` | host:port[-port] | no (:443) | port range = port hopping, Linux+nft/iptables |
| server | `realm.stunServers` | list[host:port] | no | Realms P2P mode |
| server | `realm.stunTimeout/punchTimeout/heartbeatInterval` | duration | no | 5s/5s/30s |
| server | `realm.insecure` | bool | no | skip rendezvous TLS verify (dev) |
| server | `realm.ipMode` | enum dual\|v4\|v6 | no |  |
| server | `realm.portMapping.enabled/timeout/lifetime` | bool/duration | no | UPnP/NAT-PMP |
| server | `tls.cert` | path | with tls.key | xor acme; re-read per handshake |
| server | `tls.key` | path | with tls.cert |  |
| server | `tls.sniGuard` | enum strict\|disable\|dns-san | no | default dns-san |
| server | `tls.clientCA` | path | no | mTLS |
| server | `acme.domains` | list[hostname] | with acme |  |
| server | `acme.email` | email | no | account contact |
| server | `acme.ca` | enum letsencrypt\|zerossl | no |  |
| server | `acme.listenHost` | host | no | no port |
| server | `acme.dir` | path | no |  |
| server | `acme.type` | enum http\|tls\|dns | no | challenge type |
| server | `acme.http.altPort` | port | no | non-80 needs forwarding |
| server | `acme.tls.altPort` | port | no | non-443 needs forwarding |
| server | `acme.dns.name` | string | with type=dns | DNS provider |
| server | `acme.dns.config` | map | no | provider credentials |
| server | `ech.keyPath` | path | no | Encrypted Client Hello |
| both | `obfs.type` | enum salamander\|gecko | with obfs | breaks HTTP/3 masquerade |
| both | `obfs.salamander.password` | string | with type | identical both sides |
| both | `obfs.gecko.password` | string | with type |  |
| both | `obfs.gecko.minPacketSize` | int bytes | no (512) |  |
| both | `obfs.gecko.maxPacketSize` | int bytes | no (1200) | >=min, <=2048 |
| both | `quic.initStreamReceiveWindow` | int bytes | no (8MiB) |  |
| both | `quic.maxStreamReceiveWindow` | int bytes | no (8MiB) |  |
| both | `quic.initConnReceiveWindow` | int bytes | no (20MiB) | stream:conn ratio 2:5 advised |
| both | `quic.maxConnReceiveWindow` | int bytes | no (20MiB) |  |
| both | `quic.maxIdleTimeout` | duration | no (30s) |  |
| server | `quic.maxIncomingStreams` | int | no (1024) |  |
| both | `quic.disablePathMTUDiscovery` | bool | no |  |
| server | `quic.disableStatelessReset` | bool | no |  |
| client | `quic.keepAlivePeriod` | duration | no (10s) |  |
| client | `quic.disableChromeParrot` | bool | no | Chrome fingerprint parroting on by default |
| client | `quic.sockopts.bindInterface` | string | no | Linux only |
| client | `quic.sockopts.fwmark` | int | no | Linux SO_MARK |
| client | `quic.sockopts.fdControlUnixSocket` | path | no | Linux/Android |
| both | `mimic.enabled/interface/xdpMode/path/extraArgs` | bool/string | no | fake TCP, Linux, must match both sides; xdpMode native\|skb |
| both | `bandwidth.up` | rate (100 mbps) | no | Brutal; 0/omitted = no limit |
| both | `bandwidth.down` | rate | no | server up = client down |
| both | `bandwidth.disableLossCompensation` | bool | no | local upload only |
| server | `ignoreClientBandwidth` | bool | no | disables Brutal, server bw limits inert |
| both | `congestion.type` | enum bbr\|reno | no (bbr) | non-Brutal only |
| both | `congestion.bbrProfile` | enum standard\|conservative\|aggressive | no | only with type=bbr |
| server | `speedTest` | bool | no | built-in speed test for clients |
| server | `disableUDP` | bool | no | TCP only |
| server | `udpIdleTimeout` | duration | no (60s) | NAT-like UDP session timeout |
| server | `auth.type` | enum password\|userpass\|http\|command | yes |  |
| server | `auth.password` | string | with type=password |  |
| server | `auth.userpass` | map user->password | with type=userpass | client auth is user:password |
| server | `auth.http.url` | url | with type=http | POST addr/auth/tx, expects {ok,id} |
| server | `auth.http.insecure` | bool | no | HTTPS backend only |
| server | `auth.command` | path | with type=command | run as: command addr auth tx |
| server | `resolver.type` | enum udp\|tcp\|tls\|https | no | omitted = system resolver |
| server | `resolver.udp.addr/timeout` | host:port/duration | with type | plaintext |
| server | `resolver.tcp.addr/timeout` | host:port/duration | with type | plaintext |
| server | `resolver.tls.addr/timeout/sni/insecure` | host:port/duration/host/bool | with type | DoT, default port 853 |
| server | `resolver.https.addr/timeout/sni/insecure` | host:port/duration/host/bool | with type | DoH, default port 443 |
| server | `sniff.enable` | bool | no | DPI domain extraction |
| server | `sniff.timeout` | duration | no (2s) | TCP only |
| server | `sniff.rewriteDomain` | bool | no |  |
| server | `sniff.tcpPorts` | port list/range/all | no (all) |  |
| server | `sniff.udpPorts` | port list/range/all | no (all) |  |
| server | `acl.rules` | list[{outbound,match}] | one ACL source | no match = catch-all |
| server | `acl.rulesFile` | path | one ACL source |  |
| server | `acl.file` | path | one ACL source | legacy syntax (deprecated) |
| server | `acl.inline` | list[string] | one ACL source | legacy syntax (deprecated) |
| server | `acl.geoip/geosite` | path | no | auto-downloaded if omitted and used |
| server | `acl.geoUpdateInterval` | duration | no (168h) |  |
| server | `outbounds[].name` | string | with outbounds | referenced by ACL |
| server | `outbounds[].type` | enum direct\|socks5\|http | with outbounds | no ACL = only first used |
| server | `outbounds[].socks5.addr/username/password` | host:port/string | addr with type |  |
| server | `outbounds[].http.url/insecure` | url/bool | url with type | HTTP outbound rejects UDP |
| server | `outbounds[].direct.mode` | enum auto\|64\|46\|6\|4 | no | YAML parses 64/46/6/4 as ints |
| server | `outbounds[].direct.bindIPv4/bindIPv6` | IP | no | xor bindDevice |
| server | `outbounds[].direct.bindDevice` | string | no | xor bindIPv4/6 |
| server | `outbounds[].direct.fastOpen` | bool | no | TCP fast open |
| server | `trafficStats.listen` | host:port | with trafficStats | HTTP API, can kick users |
| server | `trafficStats.secret` | string | no (strongly advised) | Authorization header |
| server | `masquerade.type` | enum file\|proxy\|string | with masquerade | omitted = 404 for probers |
| server | `masquerade.file.dir` | path | with type=file |  |
| server | `masquerade.proxy.url` | url\|unix socket | with type=proxy |  |
| server | `masquerade.proxy.rewriteHost` | bool | no | needed for vhost upstreams |
| server | `masquerade.proxy.insecure` | bool | no |  |
| server | `masquerade.proxy.xForwarded` | bool | no | X-Forwarded-* headers |
| server | `masquerade.string.content` | string | with type=string |  |
| server | `masquerade.string.headers` | map | no |  |
| server | `masquerade.string.statusCode` | int 100-599 | no (200) |  |
| server | `masquerade.listenHTTP` | host:port | no | TCP HTTP masquerade, :80 typical |
| server | `masquerade.listenHTTPS` | host:port | no | TCP HTTPS masquerade, :443 typical |
| server | `masquerade.forceHTTPS` | bool | no | redirect HTTP->HTTPS |
| client | `server` | host[:port]\|hysteria2:// URI\|realm URI | yes | port defaults 443; URI form forbids separate auth/tls |
| client | `realm.stunServers` | list[host:port] | no | Realms P2P mode (client page; same tuning as server) |
| client | `realm.stunTimeout/punchTimeout` | duration | no | no heartbeatInterval on client |
| client | `realm.insecure` | bool | no | skip rendezvous TLS verify (dev) |
| client | `realm.ipMode` | enum dual\|v4\|v6 | no |  |
| client | `realm.portMapping.enabled/timeout/lifetime` | bool/duration | no | UPnP/NAT-PMP |
| server | `acl.rules[].outbound` | string | yes per rule | direct/reject/default built-in or a named outbound; case-insensitive |
| server | `acl.rules[].match` | string | no | omitted = catch-all; expr language since 2.14.0 |
| server | `acl.rules[].hijack` | IP | no | redirect target address; IP only, port unchanged (2.14.0) |
| server | `acl.rules[].legacy` | string | no | legacy-syntax lines mixed into rules (2.14.0) |
| server | `acl.rules[].legacyFile` | path | no | legacy rules file mixed into rules (2.14.0) |
| client | `auth` | string | yes (non-URI) | user:password for userpass |
| client | `tls.sni` | hostname | no | defaults to server host |
| client | `tls.insecure` | bool | no | disable verification |
| client | `tls.pinSHA256` | hex fingerprint | no | 64 hex chars, colons optional |
| client | `tls.ca` | path | no | custom CA |
| client | `tls.clientCertificate/clientKey` | path | pair | mTLS |
| client | `tls.ech` | base64\|path | no | server must enable ECH |
| client | `transport.type` | enum udp | no | only udp exists |
| client | `transport.udp.hopInterval` | duration | no (30s) | xor min/maxHopInterval |
| client | `transport.udp.minHopInterval/maxHopInterval` | duration | pair | random hop interval |
| client | `fastOpen` | bool | no | accepts before server confirms reachability |
| client | `lazy` | bool | no | connect on first inbound connection |
| client | `socks5.listen/username/password/disableUDP` | host:port/string/bool | listen with mode | at least one mode required |
| client | `http.listen/username/password/realm` | host:port/string | listen with mode | same listen as socks5 = combined port |
| client | `tcpForwarding[].listen/remote` | host:port | pair |  |
| client | `udpForwarding[].listen/remote/timeout` | host:port/duration | pair | timeout default 60s |
| client | `tcpTProxy.listen` | host:port | with mode | Linux only |
| client | `udpTProxy.listen/timeout` | host:port/duration | with mode | Linux only |
| client | `tcpRedirect.listen` | host:port | with mode | Linux only |
| client | `tun.name` | string | no | macOS must be utunNNN |
| client | `tun.mtu` | int | no (1500) |  |
| client | `tun.timeout` | duration | no (5m) | UDP session timeout |
| client | `tun.address.ipv4` | CIDR /30 | no | sing-tun system stack |
| client | `tun.address.ipv6` | CIDR /126 | no |  |
| client | `tun.route.ipv4/ipv6` | list[CIDR] | no | defaults 0.0.0.0/0, ::/0 when route set |
| client | `tun.route.ipv4Exclude/ipv6Exclude` | list[CIDR] | advised | exclude server IP or routing loop |

## tuic fields (37)

| Side | Field | Type | Required | Notes |
|---|---|---|---|---|
| client | `relay.server` | host:port | yes |  |
| client | `relay.ip (server_ip)` | IP | no | override DNS resolution; exact key name unverified across forks |
| client | `relay.uuid` | UUID | v5 yes | xor token (v4) |
| client | `relay.password` | string | v5 yes |  |
| client | `relay.token` | string | v4 only | deprecated TUIC v4 auth |
| client | `relay.certificates` | list[path] | no | extra CA certs for TLS |
| client | `relay.sni` | hostname | no | mihomo-style; unverified in reference client |
| client | `relay.disable_sni` | bool | no | mihomo-style; unverified in reference client |
| client | `relay.skip_cert_verify` | bool | no | also spelled insecure/allow_insecure in panels |
| both | `udp_relay_mode` | enum native\|quic | no (native) | client relay.* / server top-level in some forks |
| both | `congestion_control` | enum cubic\|new_reno\|bbr | no | also congestion-controller in old configs |
| both | `alpn` | list[string] | no (empty) | h3 expected; spdy/3.1 is v4-era |
| both | `zero_rtt_handshake` | bool | no (false) | replay risk; reduce-rtt in old configs |
| client | `relay.heartbeat` | duration | no (3s) | heartbeat-interval ms in mihomo/old configs |
| client | `relay.connection_timeout` | duration | no | exact key name unverified; timeout also seen |
| both | `send_window` | int bytes | no (16MiB client/16MiB server) | unacked bytes to peer |
| both | `receive_window` | int bytes | no (8-16MiB) | per-stream unacked from peer |
| both | `gc_interval` | duration | no (3s) | UDP fragment GC interval |
| both | `gc_lifetime` | duration | no (15s) | UDP fragment lifetime |
| client | `relay.max_udp_relay_packet_size` | int bytes | no | mihomo name; reference uses max_packet_size locally |
| client | `local.server` | host:port | yes | SOCKS5 inbound |
| client | `local.username/password` | string | pair | SOCKS5 auth |
| client | `local.dual_stack` | bool | no |  |
| client | `local.max_packet_size` | int bytes | no (1500) | SOCKS5 external packet cap |
| server | `server` | host:port | yes | [::]:443 dual-stack typical |
| server | `users` | map UUID->password | yes |  |
| server | `certificate` | path | pair with private_key | also tls.certificate in fork TOML |
| server | `private_key` | path | pair with certificate |  |
| server | `udp_relay_ipv6` | bool | no (true) | separate IPv6 UDP sockets |
| server | `dual_stack` | bool | no | platform-dependent if unset |
| server | `auth_timeout` | duration | no (3s) | wait for auth command |
| server | `task_negotiation_timeout` | duration | no (3s) |  |
| server | `max_idle_time` | duration | no (10s) | idle connection close |
| server | `max_external_packet_size` | int bytes | no (1500) | outbound UDP socket cap |
| server | `restful_server` | host:port | no | fork/panel field, unverified in reference; online-user API |
| server | `restful.token/secret` | string | advised with restful | fork field, unverified |
| both | `log_level` | enum trace\|debug\|info\|warn\|error\|off | no (warn) |  |

## wireguard fields (14)

| Side | Field | Type | Required | Notes |
|---|---|---|---|---|
| interface | `PrivateKey` | 44-char base64 (32B) | yes | wg genkey; secret |
| interface | `ListenPort` | port 1-65535 | no | random if omitted; servers set it |
| interface | `FwMark` | uint32 | no | 0/off clears; wg-quick sets one for /0 routes |
| interface | `Address` | list[IP[/prefix]] | wg-quick yes | repeatable; no prefix = host route |
| interface | `DNS` | list[IP\|search-domain] | no | repeatable; resolvconf |
| interface | `MTU` | int | no (auto) | auto = route MTU-80; PPPoE 1492->1412 |
| interface | `Table` | auto\|off\|number\|name | no (auto) | off = no routes installed |
| interface | `PreUp/PostUp/PreDown/PostDown` | shell command | no | run via bash as root, %i = interface; repeatable |
| interface | `SaveConfig` | bool | no (false) | true rewrites file from live state on down |
| peer | `PublicKey` | 44-char base64 (32B) | yes | wg pubkey of peer private key |
| peer | `PresharedKey` | 44-char base64 (32B) | no | wg genpsk; identical both sides |
| peer | `AllowedIPs` | list[CIDR] | yes | cryptokey routing; repeatable |
| peer | `Endpoint` | host:port | client yes | hostname resolved at bring-up |
| peer | `PersistentKeepalive` | seconds 0-65535 | no (off) | 25 typical behind NAT |
