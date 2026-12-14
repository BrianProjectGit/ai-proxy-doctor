# mihomo field inventory

Field inventory and check catalogue for the mihomo / Clash.Meta engine.
Generated from `src/proxy_doctor/mihomo_fields.py` (the data-driven
registry the engine runs), so counts here always match the code.

## Sources

Official mihomo documentation at <https://wiki.metacubex.one>,
accessed 2026-12-14: general, DNS (+ process diagram), TUN, sniffer,
proxies (common / TLS / transport + per-type pages for ss, vmess,
vless, trojan, hysteria2, tuic, wireguard, snell, anytls),
proxy-groups, rules, sub-rules, rule-providers, proxy-providers,
inbound/listeners, experimental, and the official example config
(<https://wiki.metacubex.one/en/example/conf/>). NTP / iptables
fields cross-checked against the mihomo config reference.
Fields that could not be verified against the docs are marked
*unverified* below and their generated checks are capped at `info`
severity.

## Counts

- Documented fields in inventory: **329** section.field entries
  (the same field name under different proxy types counts once per
  type, because validation context differs).
- Generated per-field checks (type / enum / range / format /
  required): **486**
- Explicit cross-field / semantic checks: **178**
- New mihomo checks in this expansion: **664**
- Pre-existing mihomo checks kept: **15**
- **Total mihomo checks registered: 679**
- Severity mix of new checks: 244 error / 319 warn / 101 info

False-positive guards: provider node names are unknown offline, so
undefined-name checks that could point at provider nodes are
suppressed when `proxy-providers` exist; YAML anchors / aliases /
merge keys are resolved by the parser and unresolved aliases are
skipped rather than guessed; unknown proxy / rule / listener types
warn instead of erroring (forward compatibility).

## Fields by section

### general — top-level setting (顶层设置), 39 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `mixed-port` | int | range 0..65535 |  | docs |
| `port` | int | range 0..65535 |  | docs |
| `socks-port` | int | range 0..65535 |  | docs |
| `redir-port` | int | range 0..65535 |  | docs |
| `tproxy-port` | int | range 0..65535 |  | docs |
| `allow-lan` | bool |  |  | docs |
| `bind-address` | str | format: ip-or-star |  | docs |
| `lan-allowed-ips` | list_str | format: cidr |  | docs |
| `lan-disallowed-ips` | list_str | format: cidr |  | docs |
| `authentication` | list_str | format: auth-entry |  | docs |
| `skip-auth-prefixes` | list_str | format: cidr |  | docs |
| `mode` | str | one of: rule, global, direct |  | docs |
| `log-level` | str | one of: silent, error, warning, warn, info, debug |  | docs |
| `ipv6` | bool |  |  | docs |
| `keep-alive-interval` | int | range 0..3600 |  | docs |
| `keep-alive-idle` | int | range 0..3600 |  | docs |
| `disable-keep-alive` | bool |  |  | docs |
| `find-process-mode` | str | one of: always, strict, off |  | docs |
| `external-controller` | str | format: hostport |  | docs |
| `external-controller-unix` | str |  |  | docs |
| `external-controller-pipe` | str |  |  | docs |
| `external-controller-tls` | str | format: hostport |  | docs |
| `external-controller-routing-mark` | int | range 0..4294967295 |  | docs |
| `external-doh-server` | str |  |  | docs |
| `secret` | str |  |  | docs |
| `external-ui` | str |  |  | docs |
| `external-ui-name` | str |  |  | docs |
| `external-ui-url` | str | format: https-url |  | docs |
| `unified-delay` | bool |  |  | docs |
| `tcp-concurrent` | bool |  |  | docs |
| `interface-name` | str |  |  | docs |
| `routing-mark` | int | range 0..4294967295 |  | docs |
| `global-client-fingerprint` | str |  |  | docs |
| `geodata-mode` | bool |  |  | docs |
| `geodata-loader` | str | one of: standard, memconservative |  | docs |
| `geo-auto-update` | bool |  |  | docs |
| `geo-update-interval` | int | range 1..8760 |  | docs |
| `global-ua` | str |  |  | docs |
| `etag-support` | bool |  |  | docs |

### controller-cors — controller CORS setting (控制面板 CORS 设置), 2 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `allow-origins` | list_str |  |  | docs |
| `allow-private-network` | bool |  |  | docs |

### tls — API TLS setting (API TLS 设置), 3 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `certificate` | str |  |  | docs |
| `private-key` | str |  |  | docs |
| `ech-key` | str |  |  | docs |

### geox-url — geodata download URL (Geo 数据下载地址), 4 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `geoip` | str | format: https-url |  | docs |
| `geosite` | str | format: https-url |  | docs |
| `mmdb` | str | format: https-url |  | docs |
| `asn` | str | format: https-url |  | docs |

### dns — DNS setting (DNS 设置), 23 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `enable` | bool |  |  | docs |
| `cache-algorithm` | str | one of: lru, arc |  | docs |
| `prefer-h3` | bool |  |  | docs |
| `use-hosts` | bool |  |  | docs |
| `use-system-hosts` | bool |  |  | docs |
| `respect-rules` | bool |  |  | docs |
| `listen` | str | format: hostport |  | docs |
| `ipv6` | bool |  |  | docs |
| `default-nameserver` | list_str | format: dns-server |  | docs |
| `enhanced-mode` | str | one of: fake-ip, redir-host, normal |  | docs |
| `fake-ip-range6` | str | format: cidr |  | docs |
| `fake-ip-filter-mode` | str | one of: blacklist, whitelist, rule |  | docs |
| `fake-ip-filter` | list_str |  |  | docs |
| `fake-ip-ttl` | int | range 0..86400 |  | docs |
| `nameserver-policy` | dict |  |  | docs |
| `nameserver` | list_str | format: dns-server |  | docs |
| `fallback` | list_str | format: dns-server |  | docs |
| `proxy-server-nameserver` | list_str | format: dns-server |  | docs |
| `proxy-server-nameserver-policy` | dict |  |  | docs |
| `direct-nameserver` | list_str | format: dns-server |  | docs |
| `direct-nameserver-follow-policy` | bool |  |  | docs |
| `fallback-filter` | dict |  |  | docs |
| `fallback-lazy-query` | bool |  |  | docs |

### dns-fallback-filter — DNS fallback-filter setting (DNS fallback-filter 设置), 5 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `geoip` | bool |  |  | docs |
| `geoip-code` | str | format: geoip-code |  | docs |
| `geosite` | list_str |  |  | docs |
| `ipcidr` | list_str | format: cidr |  | docs |
| `domain` | list_str |  |  | docs |

### tun — TUN setting (TUN 设置), 30 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `enable` | bool |  |  | docs |
| `stack` | str | one of: system, gvisor, mixed, mips |  | docs |
| `auto-route` | bool |  |  | docs |
| `auto-redirect` | bool |  |  | docs |
| `auto-detect-interface` | bool |  |  | docs |
| `dns-hijack` | list_str | format: hijack |  | docs |
| `dns-mode` | str | one of: disabled, native, hijack |  | docs |
| `device` | str |  |  | docs |
| `mtu` | int | range 0..65535 |  | docs |
| `strict-route` | bool |  |  | docs |
| `gso` | bool |  |  | docs |
| `gso-max-size` | int | range 0..1048576 |  | docs |
| `inet4-address` | list_str | format: cidr |  | docs |
| `inet6-address` | list_str | format: cidr |  | docs |
| `inet4-route-address` | list_str | format: cidr |  | docs |
| `inet6-route-address` | list_str | format: cidr |  | docs |
| `inet4-route-exclude-address` | list_str | format: cidr |  | unverified (info) |
| `inet6-route-exclude-address` | list_str | format: cidr |  | unverified (info) |
| `udp-timeout` | int | range 0..86400 |  | docs |
| `iproute2-table-index` | int | range 0..4294967295 |  | docs |
| `iproute2-rule-index` | int | range 0..4294967295 |  | docs |
| `endpoint-independent-nat` | bool |  |  | docs |
| `include-interface` | list_str |  |  | docs |
| `exclude-interface` | list_str |  |  | docs |
| `include-address-set` | list_str |  |  | unverified (info) |
| `exclude-address-set` | list_str |  |  | unverified (info) |
| `include-package` | list_str |  |  | unverified (info) |
| `exclude-package` | list_str |  |  | unverified (info) |
| `include-uid` | list |  |  | unverified (info) |
| `exclude-uid` | list |  |  | unverified (info) |

### sniffer — sniffer setting (域名嗅探设置), 9 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `enable` | bool |  |  | docs |
| `force-dns-mapping` | bool |  |  | docs |
| `parse-pure-ip` | bool |  |  | docs |
| `override-destination` | bool |  |  | docs |
| `sniff` | dict |  |  | docs |
| `force-domain` | list_str |  |  | docs |
| `skip-domain` | list_str |  |  | docs |
| `skip-src-address` | list_str | format: cidr |  | docs |
| `skip-dst-address` | list_str | format: cidr |  | docs |

### profile — profile setting (profile 设置), 2 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `store-selected` | bool |  |  | docs |
| `store-fake-ip` | bool |  |  | docs |

### experimental — experimental setting (experimental 设置), 4 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `quic-go-disable-gso` | bool |  |  | docs |
| `quic-go-disable-ecn` | bool |  |  | docs |
| `dialer-ip4p-convert` | bool |  |  | docs |
| `fingerprints` | list_str |  |  | docs |

### ntp — NTP setting (NTP 设置), 6 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `enable` | bool |  |  | docs |
| `write-to-system` | bool |  |  | docs |
| `server` | str |  |  | docs |
| `port` | int | range 1..65535 |  | docs |
| `interval` | int | range 1..10080 |  | docs |
| `dialer-proxy` | str |  |  | docs |

### iptables — iptables setting (iptables 设置), 4 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `enable` | bool |  |  | docs |
| `inbound-interface` | str |  |  | docs |
| `bypass` | list_str | format: cidr |  | docs |
| `dns-redirect` | bool |  |  | docs |

### proxy — proxy node field (节点字段), 27 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `name` | str |  | yes | docs |
| `type` | str |  | yes | docs |
| `server` | str |  |  | docs |
| `port` | int | range 1..65535 |  | docs |
| `udp` | bool |  |  | docs |
| `ip-version` | str | one of: dual, ipv4, ipv6, ipv4-prefer, ipv6-prefer |  | docs |
| `interface-name` | str |  |  | docs |
| `routing-mark` | int | range 0..4294967295 |  | docs |
| `dialer-proxy` | str |  |  | docs |
| `tfo` | bool |  |  | docs |
| `mptcp` | bool |  |  | docs |
| `client-fingerprint` | str |  |  | docs |
| `skip-cert-verify` | bool |  |  | docs |
| `sni` | str |  |  | docs |
| `servername` | str |  |  | docs |
| `alpn` | list_str |  |  | docs |
| `fingerprint` | str | format: fingerprint |  | docs |
| `tls` | bool |  |  | docs |
| `network` | str |  |  | docs |
| `ws-opts` | dict |  |  | docs |
| `grpc-opts` | dict |  |  | docs |
| `http-opts` | dict |  |  | docs |
| `h2-opts` | dict |  |  | docs |
| `xhttp-opts` | dict |  |  | docs |
| `reality-opts` | dict |  |  | docs |
| `ech-opts` | dict |  |  | docs |
| `smux` | dict |  |  | docs |

### proxy-ws-opts — WebSocket option (WebSocket 选项), 4 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `path` | str |  |  | docs |
| `headers` | dict |  |  | docs |
| `max-early-data` | int | range 0..1048576 |  | unverified (info) |
| `early-data-header-name` | str |  |  | unverified (info) |

### proxy-grpc-opts — gRPC option (gRPC 选项), 1 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `grpc-service-name` | str |  |  | docs |

### proxy-reality-opts — REALITY option (REALITY 选项), 3 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `public-key` | str |  | yes | docs |
| `short-id` | str |  |  | docs |
| `support-x25519mlkem768` | bool |  |  | unverified (info) |

### proxy-ss — ss node field (ss 节点字段), 6 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `cipher` | str |  | yes | docs |
| `password` | str |  | yes | docs |
| `plugin` | str | one of: obfs, v2ray-plugin, gost-plugin, shadow-tls, restls, kcptun, jls |  | docs |
| `plugin-opts` | dict |  |  | docs |
| `udp-over-tcp` | bool |  |  | docs |
| `udp-over-tcp-version` | int | one of: 1, 2 |  | docs |

### proxy-ssr — ssr node field (ssr 节点字段), 6 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `cipher` | str |  | yes | docs |
| `password` | str |  | yes | docs |
| `protocol` | str | one of: origin, auth_sha1_v4, auth_aes128_md5, auth_aes128_sha1, auth_chain_a, auth_chain_b |  | docs |
| `protocol-param` | str |  |  | docs |
| `obfs` | str | one of: plain, http_simple, http_post, random_head, tls1.2_ticket_auth, tls1.2_ticket_fastauth |  | docs |
| `obfs-param` | str |  |  | docs |

### proxy-vmess — vmess node field (vmess 节点字段), 6 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `uuid` | str | format: uuid | yes | docs |
| `alterId` | int | range 0..65535 |  | docs |
| `cipher` | str | one of: auto, none, zero, aes-128-gcm, chacha20-poly1305 | yes | docs |
| `packet-encoding` | str | one of: , packetaddr, xudp |  | docs |
| `global-padding` | bool |  |  | docs |
| `authenticated-length` | bool |  |  | docs |

### proxy-vless — vless node field (vless 节点字段), 4 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `uuid` | str | format: uuid | yes | docs |
| `flow` | str | one of: , xtls-rprx-vision |  | docs |
| `packet-encoding` | str | one of: , packetaddr, xudp |  | docs |
| `encryption` | str |  |  | unverified (info) |

### proxy-trojan — trojan node field (trojan 节点字段), 1 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `password` | str |  | yes | docs |

### proxy-hysteria — hysteria node field (hysteria 节点字段), 9 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `auth-str` | str |  |  | docs |
| `auth` | str |  |  | unverified (info) |
| `obfs` | str |  |  | docs |
| `protocol` | str | one of: udp, wechat-video, faketcp |  | unverified (info) |
| `up` | any | format: bandwidth |  | docs |
| `down` | any | format: bandwidth |  | docs |
| `recv-window-conn` | int | range 0..1073741824 |  | unverified (info) |
| `recv-window` | int | range 0..1073741824 |  | unverified (info) |
| `disable-mtu-discovery` | bool |  |  | unverified (info) |

### proxy-hysteria2 — hysteria2 node field (hysteria2 节点字段), 11 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `password` | str |  | yes | docs |
| `ports` | str | format: port-range |  | docs |
| `hop-interval` | int | range 1..3600 |  | docs |
| `up` | any | format: bandwidth |  | docs |
| `down` | any | format: bandwidth |  | docs |
| `obfs` | str | one of: , salamander, gecko |  | docs |
| `obfs-password` | str |  |  | docs |
| `obfs-min-packet-size` | int | range 0..2048 |  | unverified (info) |
| `obfs-max-packet-size` | int | range 0..2048 |  | unverified (info) |
| `cwnd` | int | range 0..1073741824 |  | unverified (info) |
| `udp-mtu` | int | range 576..65535 |  | unverified (info) |

### proxy-tuic — tuic node field (tuic 节点字段), 12 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `uuid` | str | format: uuid |  | docs |
| `password` | str |  |  | docs |
| `token` | str |  |  | docs |
| `udp-relay-mode` | str | one of: native, quic |  | docs |
| `congestion-controller` | str | one of: cubic, new_reno, bbr |  | docs |
| `reduce-rtt` | bool |  |  | docs |
| `request-timeout` | int | range 0..120000 |  | docs |
| `max-udp-relay-packet-size` | int | range 576..65535 |  | docs |
| `fast-open` | bool |  |  | docs |
| `max-open-streams` | int | range 0..100000 |  | docs |
| `disable-sni` | bool |  |  | unverified (info) |
| `heartbeat-interval` | int | range 0..120000 |  | unverified (info) |

### proxy-wireguard — wireguard node field (wireguard 节点字段), 13 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `private-key` | str | format: wgkey | yes | docs |
| `public-key` | str | format: wgkey |  | docs |
| `pre-shared-key` | str | format: wgkey |  | docs |
| `ip` | str | format: ip |  | docs |
| `ipv6` | str | format: ip |  | docs |
| `allowed-ips` | list_str | format: cidr |  | docs |
| `reserved` | list |  |  | docs |
| `mtu` | int | range 576..9000 |  | docs |
| `persistent-keepalive` | int | range 0..65535 |  | docs |
| `peers` | list |  |  | docs |
| `remote-dns-resolve` | bool |  |  | docs |
| `dns` | list_str |  |  | docs |
| `amnezia-wg-option` | dict |  |  | unverified (info) |

### proxy-snell — snell node field (snell 节点字段), 5 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `psk` | str |  | yes | docs |
| `userkey` | str |  |  | docs |
| `version` | int | one of: 1, 2, 3, 4, 5, 6 |  | docs |
| `obfs-opts` | dict |  |  | docs |
| `reuse` | bool |  |  | unverified (info) |

### proxy-socks5 — socks5 node field (socks5 节点字段), 2 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `username` | str |  |  | docs |
| `password` | str |  |  | docs |

### proxy-http — http node field (http 节点字段), 3 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `username` | str |  |  | docs |
| `password` | str |  |  | docs |
| `headers` | dict |  |  | unverified (info) |

### proxy-ssh — ssh node field (ssh 节点字段), 6 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `username` | str |  | yes | docs |
| `password` | str |  |  | docs |
| `private-key` | str |  |  | docs |
| `private-key-passphrase` | str |  |  | docs |
| `host-key` | list_str |  |  | unverified (info) |
| `host-key-algorithms` | list_str |  |  | unverified (info) |

### proxy-mieru — mieru node field (mieru 节点字段), 7 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `username` | str |  | yes | docs |
| `password` | str |  | yes | docs |
| `port-range` | str | format: port-range |  | unverified (info) |
| `transport` | str | one of: TCP, UDP |  | unverified (info) |
| `multiplexing` | str |  |  | unverified (info) |
| `handshake-mode` | str |  |  | unverified (info) |
| `traffic-pattern` | str |  |  | unverified (info) |

### proxy-anytls — anytls node field (anytls 节点字段), 5 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `password` | str |  | yes | docs |
| `idle-session-check-interval` | int | range 0..86400 |  | unverified (info) |
| `idle-session-timeout` | int | range 0..86400 |  | unverified (info) |
| `min-idle-session` | int | range 0..1000 |  | unverified (info) |
| `client-metadata` | str |  |  | unverified (info) |

### group — proxy-group field (代理组字段), 22 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `name` | str |  | yes | docs |
| `type` | str | one of: select, url-test, fallback, load-balance, relay | yes | docs |
| `proxies` | list_str |  |  | docs |
| `use` | list_str |  |  | docs |
| `url` | str | format: url |  | docs |
| `interval` | int |  |  | docs |
| `timeout` | int |  |  | docs |
| `max-failed-times` | int | range 0..1000 |  | docs |
| `tolerance` | int |  |  | docs |
| `lazy` | bool |  |  | docs |
| `strategy` | str | one of: consistent-hashing, round-robin, sticky-sessions |  | docs |
| `filter` | str | format: regex |  | docs |
| `exclude-filter` | str | format: regex |  | docs |
| `exclude-type` | str |  |  | docs |
| `include-all` | bool |  |  | docs |
| `include-all-providers` | bool |  |  | docs |
| `include-all-proxies` | bool |  |  | unverified (info) |
| `empty-fallback` | str |  |  | docs |
| `disable-udp` | bool |  |  | docs |
| `hidden` | bool |  |  | docs |
| `icon` | str |  |  | docs |
| `expected-status` | any | format: expected-status |  | docs |

### rule-provider — rule-provider field (规则订阅字段), 10 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `type` | str | one of: http, file, inline | yes | docs |
| `behavior` | str | one of: domain, ipcidr, classical | yes | docs |
| `format` | str | one of: yaml, text, mrs |  | docs |
| `url` | str | format: url |  | docs |
| `path` | str |  |  | docs |
| `interval` | int |  |  | docs |
| `proxy` | str |  |  | docs |
| `header` | dict |  |  | docs |
| `size-limit` | int | range 0..1073741824 |  | docs |
| `payload` | list |  |  | docs |

### proxy-provider — proxy-provider field (节点订阅字段), 14 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `type` | str | one of: http, file, inline | yes | docs |
| `url` | str | format: url |  | docs |
| `path` | str |  |  | docs |
| `interval` | int |  |  | docs |
| `proxy` | str |  |  | docs |
| `size-limit` | int | range 0..1073741824 |  | docs |
| `header` | dict |  |  | docs |
| `health-check` | dict |  |  | docs |
| `filter` | str | format: regex |  | docs |
| `exclude-filter` | str | format: regex |  | docs |
| `exclude-type` | str |  |  | docs |
| `override` | dict |  |  | docs |
| `payload` | list |  |  | docs |
| `age-secret-key` | str |  |  | docs |

### provider-health-check — health-check field (健康检查字段), 6 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `enable` | bool |  |  | docs |
| `url` | str | format: url |  | docs |
| `interval` | int |  |  | docs |
| `timeout` | int |  |  | docs |
| `lazy` | bool |  |  | docs |
| `expected-status` | any | format: expected-status |  | docs |

### listener — listener field (入站监听字段), 11 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `name` | str |  | yes | docs |
| `type` | str |  | yes | docs |
| `port` | any |  |  | docs |
| `listen` | str |  |  | docs |
| `udp` | bool |  |  | docs |
| `rule` | str |  |  | docs |
| `proxy` | str |  |  | docs |
| `users` | any |  |  | docs |
| `certificate` | str |  |  | docs |
| `private-key` | str |  |  | docs |
| `routing-mark` | int | range 0..4294967295 |  | docs |

### tunnel — tunnel field (端口转发字段), 4 fields

| field | kind | enum / range / format | required | verified |
|---|---|---|---|---|
| `network` | list_str |  |  | docs |
| `address` | str | format: hostport | yes | docs |
| `target` | str | format: hostport | yes | docs |
| `proxy` | str |  |  | docs |

## Proxy types recognised

`anytls`, `compatible`, `direct`, `dns`, `easytier`, `http`, `hysteria`, `hysteria2`, `masque`, `mieru`, `openvpn`, `pass`, `reject`, `rematch`, `shadowquic`, `snell`, `socks5`, `ss`, `ssh`, `ssr`, `sudoku`, `tailscale`, `trojan`, `trusttunnel`, `tuic`, `vless`, `vmess`, `wireguard`, `zerotier`

Per-field specs exist for: ss, ssr, vmess, vless, trojan, hysteria,
hysteria2, tuic, wireguard, snell, socks5, http, ssh, mieru, anytls
(plus common fields for every type).

## Rule types recognised

`AND`, `DOMAIN`, `DOMAIN-KEYWORD`, `DOMAIN-REGEX`, `DOMAIN-SUFFIX`, `DOMAIN-WILDCARD`, `DSCP`, `DST-PORT`, `GEOIP`, `GEOSITE`, `IN-NAME`, `IN-PORT`, `IN-TYPE`, `IN-USER`, `IP-ASN`, `IP-CIDR`, `IP-CIDR6`, `IP-SUFFIX`, `MATCH`, `NETWORK`, `NOT`, `OR`, `PROCESS-NAME`, `PROCESS-NAME-REGEX`, `PROCESS-PATH`, `PROCESS-PATH-REGEX`, `RULE-SET`, `SRC-GEOIP`, `SRC-IP-ASN`, `SRC-IP-CIDR`, `SRC-IP-SUFFIX`, `SRC-PORT`, `SUB-RULE`, `UID`

## Listener types recognised

`anytls`, `http`, `hysteria2`, `mieru`, `mixed`, `redir`, `shadowquic`, `shadowsocks`, `snell`, `socks`, `ss`, `sudoku`, `tproxy`, `trojan`, `trusttunnel`, `tuic`, `tun`, `tunnel`, `vless`, `vmess`

## Explicit cross-field checks

| code | severity | title |
|---|---|---|
| `mihomo/section-wrong-type` | error | A whole section has the wrong shape |
| `mihomo/unknown-top-level-key` | info | Unknown top-level key |
| `mihomo/proxy-not-mapping` | error | A proxy entry is not a mapping |
| `mihomo/group-not-mapping` | error | A proxy-group entry is not a mapping |
| `mihomo/listener-not-mapping` | error | A listener entry is not a mapping |
| `mihomo/provider-not-mapping` | error | A provider entry is not a mapping |
| `mihomo/rule-not-string` | error | A rule is not text |
| `mihomo/mode-direct` | warn | Mode is direct: everything bypasses the proxy |
| `mihomo/mode-global` | info | Mode is global: rules are ignored |
| `mihomo/log-debug` | warn | Debug logging left on |
| `mihomo/log-silent` | info | Logging is silent |
| `mihomo/secret-weak` | warn | Controller secret is weak or a placeholder |
| `mihomo/secret-without-controller` | info | Secret set but no controller |
| `mihomo/external-ui-without-controller` | warn | Dashboard UI set but no controller |
| `mihomo/external-ui-url-without-ui` | warn | Dashboard download URL but no UI folder |
| `mihomo/controller-cors-open` | warn | Controller CORS allows every website |
| `mihomo/external-doh-no-secret` | info | API DoH server does not check the secret |
| `mihomo/port-conflict` | error | Two inbound ports are the same |
| `mihomo/no-inbound` | info | No inbound is enabled |
| `mihomo/transparent-port-no-firewall` | info | Transparent port needs firewall rules |
| `mihomo/ipv6-mismatch` | warn | IPv6 switches disagree |
| `mihomo/lan-ips-without-allow-lan` | info | LAN IP lists have no effect while allow-lan is off |
| `mihomo/auth-weak-password` | warn | Inbound password is weak |
| `mihomo/auth-duplicate-user` | warn | Same inbound user defined twice |
| `mihomo/skip-auth-too-broad` | warn | Skip-auth range covers everyone |
| `mihomo/skip-auth-without-auth` | info | Skip-auth set but no authentication |
| `mihomo/global-fingerprint-deprecated` | info | global-client-fingerprint is deprecated |
| `mihomo/geo-auto-update-no-interval` | info | Geo auto-update without an interval |
| `mihomo/geox-url-unknown-key` | info | Unknown geox-url key |
| `mihomo/find-process-always` | info | Process matching always on |
| `mihomo/tls-cert-key-incomplete` | warn | API TLS certificate/key incomplete |
| `mihomo/controller-tls-without-controller` | warn | HTTPS controller without HTTP controller |
| `mihomo/dns-no-nameserver` | warn | DNS enabled but no nameserver |
| `mihomo/dns-disabled-fake-ip` | warn | FakeIP configured but DNS disabled |
| `mihomo/dns-listen-public` | warn | DNS server listens on all interfaces |
| `mihomo/default-nameserver-not-ip` | warn | default-nameserver must be an IP |
| `mihomo/fake-ip-range-too-small` | warn | FakeIP range is tiny |
| `mihomo/fake-ip-filter-without-fake-ip` | info | fake-ip-filter set but mode is not fake-ip |
| `mihomo/fake-ip-filter-rule-syntax` | warn | fake-ip-filter rule-mode entry looks wrong |
| `mihomo/nameserver-policy-value-type` | error | nameserver-policy value has the wrong shape |
| `mihomo/nameserver-policy-ruleset-undefined` | error | nameserver-policy uses a missing rule-set |
| `mihomo/respect-rules-no-proxy-server-nameserver` | warn | respect-rules needs proxy-server-nameserver |
| `mihomo/prefer-h3-respect-rules` | warn | prefer-h3 with respect-rules is discouraged |
| `mihomo/fallback-filter-without-fallback` | info | fallback-filter set but no fallback |
| `mihomo/direct-nameserver-follow-policy-useless` | info | direct-nameserver-follow-policy has no effect |
| `mihomo/proxy-server-policy-useless` | info | proxy-server-nameserver-policy has no effect |
| `mihomo/use-hosts-off-with-hosts` | info | hosts defined but use-hosts is off |
| `mihomo/dns-fragment-proxy-undefined` | warn | DNS server pinned to a missing proxy |
| `mihomo/hosts-invalid-address` | error | hosts entry is not an IP address |
| `mihomo/hosts-empty` | info | hosts section is empty |
| `mihomo/tun-auto-redirect-without-auto-route` | warn | auto-redirect without auto-route |
| `mihomo/tun-strict-route-without-auto-route` | info | strict-route without auto-route |
| `mihomo/tun-no-dns-hijack` | info | TUN without DNS hijack |
| `mihomo/tun-dns-hijack-dns-disabled` | warn | DNS hijack but DNS module disabled |
| `mihomo/tun-mtu-absurd` | warn | TUN MTU looks wrong |
| `mihomo/tun-interface-include-exclude` | warn | include-interface and exclude-interface together |
| `mihomo/tun-endpoint-independent-nat` | info | Endpoint-independent NAT is on |
| `mihomo/sniffer-no-sniff` | info | Sniffer enabled but nothing to sniff |
| `mihomo/sniffer-unknown-protocol` | warn | Unknown sniff protocol |
| `mihomo/sniffer-ports-invalid` | warn | Sniff ports look wrong |
| `mihomo/sniffer-force-skip-overlap` | info | Domain in both force-domain and skip-domain |
| `mihomo/profile-store-fake-ip-no-fake-ip` | info | store-fake-ip without fake-ip mode |
| `mihomo/experimental-fingerprints-deprecated` | info | experimental.fingerprints is legacy |
| `mihomo/ntp-write-to-system` | info | NTP writes to the system clock |
| `mihomo/ntp-no-server` | warn | NTP enabled but no server |
| `mihomo/ntp-dialer-proxy-undefined` | warn | NTP dialer-proxy does not exist |
| `mihomo/iptables-no-transparent-port` | warn | iptables on but no transparent port |
| `mihomo/iptables-and-tun` | info | iptables and TUN both enabled |
| `mihomo/proxy-type-unknown` | warn | Unknown proxy type |
| `mihomo/proxy-server-missing` | error | Proxy has no server |
| `mihomo/proxy-port-missing` | error | Proxy has no port |
| `mihomo/proxy-name-collision` | error | Proxy and group share a name |
| `mihomo/proxy-skip-cert-verify` | warn | Certificate verification is off for this node |
| `mihomo/proxy-dialer-proxy-undefined` | error | dialer-proxy does not exist |
| `mihomo/proxy-dialer-proxy-self` | error | Node dials through itself |
| `mihomo/proxy-dialer-cycle` | error | dialer-proxy chain loops |
| `mihomo/proxy-password-weak` | warn | Node password looks weak or placeholder |
| `mihomo/proxy-network-unknown` | warn | Unknown transport network for this node type |
| `mihomo/proxy-ws-opts-missing` | info | WebSocket transport without ws-opts |
| `mihomo/proxy-ws-path-invalid` | warn | WebSocket path does not start with / |
| `mihomo/proxy-grpc-service-missing` | warn | gRPC transport without service name |
| `mihomo/proxy-reality-public-key-malformed` | warn | REALITY public-key looks malformed |
| `mihomo/proxy-reality-short-id-malformed` | warn | REALITY short-id looks malformed |
| `mihomo/proxy-reality-without-tls` | info | REALITY without tls: true |
| `mihomo/proxy-ss-cipher-unknown` | warn | Unknown Shadowsocks cipher |
| `mihomo/proxy-ss-cipher-none` | error | Shadowsocks cipher is none (no encryption) |
| `mihomo/proxy-ss-cipher-stream` | warn | Old stream cipher |
| `mihomo/proxy-ss-2022-key-length` | warn | SS-2022 password is not a valid key |
| `mihomo/proxy-ss-plugin-opts-missing` | info | SS plugin without plugin-opts |
| `mihomo/proxy-ssr-cipher-unknown` | warn | Unknown SSR cipher |
| `mihomo/proxy-vmess-alterid-nonzero` | warn | VMess alterId is not 0 (legacy protocol) |
| `mihomo/proxy-vmess-cipher-none` | warn | VMess cipher none/zero (no encryption) |
| `mihomo/proxy-vless-flow-without-tls` | warn | Vision flow without TLS/REALITY |
| `mihomo/proxy-vless-flow-with-transport` | warn | Vision flow with ws/grpc transport |
| `mihomo/proxy-trojan-tls-disabled` | error | Trojan with tls: false |
| `mihomo/proxy-hysteria-auth-missing` | warn | Hysteria node has no auth |
| `mihomo/proxy-hysteria-bandwidth-missing` | info | Hysteria node has no up/down bandwidth |
| `mihomo/proxy-hysteria2-obfs-no-password` | error | Hysteria2 obfs without obfs-password |
| `mihomo/proxy-hysteria2-obfs-password-unused` | info | obfs-password set but obfs is empty |
| `mihomo/proxy-tuic-credentials-conflict` | error | TUIC token mixed with uuid/password |
| `mihomo/proxy-tuic-credentials-missing` | error | TUIC node has no credentials |
| `mihomo/proxy-tuic-reduce-rtt` | info | TUIC reduce-rtt (0-RTT) replay risk |
| `mihomo/proxy-tuic-disable-sni` | warn | TUIC disable-sni is on |
| `mihomo/proxy-wireguard-public-key-missing` | error | WireGuard node has no public-key |
| `mihomo/proxy-wireguard-ip-missing` | warn | WireGuard node has no ip |
| `mihomo/proxy-wireguard-allowed-ips-empty` | warn | WireGuard allowed-ips is empty |
| `mihomo/proxy-wireguard-reserved-invalid` | warn | WireGuard reserved value looks wrong |
| `mihomo/proxy-snell-udp-old-version` | warn | Snell UDP on an old version |
| `mihomo/proxy-snell-obfs-mode-unknown` | warn | Unknown Snell obfs mode |
| `mihomo/proxy-username-password-pair` | warn | Username/password only half set |
| `mihomo/proxy-ssh-no-credential` | warn | SSH node has no password or key |
| `mihomo/proxy-ssh-passphrase-without-key` | info | Key passphrase without a key |
| `mihomo/proxy-anytls-client-metadata` | info | AnyTLS client-metadata is sent |
| `mihomo/group-duplicate-name` | error | Duplicate proxy-group name |
| `mihomo/group-relay-deprecated` | warn | relay group type was removed |
| `mihomo/group-health-url-missing` | info | Auto group without a health-check URL |
| `mihomo/group-interval-too-small` | warn | Health-check interval is very small |
| `mihomo/group-interval-invalid` | error | Health-check interval is not positive |
| `mihomo/group-tolerance-invalid` | warn | Tolerance looks wrong |
| `mihomo/group-tolerance-unused` | info | tolerance on a group that does not use it |
| `mihomo/group-strategy-unused` | info | strategy on a non-load-balance group |
| `mihomo/group-use-undefined` | error | Group uses a missing provider |
| `mihomo/group-empty-fallback-undefined` | warn | empty-fallback does not exist |
| `mihomo/group-self-reference` | error | Group contains itself |
| `mihomo/group-cycle` | error | Proxy groups loop |
| `mihomo/group-filter-without-source` | info | Group filter but no member source |
| `mihomo/group-exclude-type-unknown` | info | exclude-type value not recognised |
| `mihomo/rule-malformed` | error | Rule is malformed |
| `mihomo/rule-type-unknown` | warn | Unknown rule type |
| `mihomo/rule-match-not-last` | error | MATCH rule is not last |
| `mihomo/rule-duplicate` | info | Duplicate rule |
| `mihomo/rule-domain-payload-invalid` | warn | Domain rule payload looks wrong |
| `mihomo/rule-regex-invalid` | warn | Rule regex may be invalid |
| `mihomo/rule-cidr-invalid` | error | IP rule payload is not a valid range |
| `mihomo/rule-cidr-family-mismatch` | warn | IP rule family mismatch |
| `mihomo/rule-geoip-payload-invalid` | warn | GEOIP payload looks wrong |
| `mihomo/rule-geosite-payload-invalid` | warn | GEOSITE payload looks wrong |
| `mihomo/rule-set-undefined` | error | RULE-SET uses a missing rule-provider |
| `mihomo/rule-port-invalid` | warn | Port rule payload looks wrong |
| `mihomo/rule-network-invalid` | warn | NETWORK rule payload is not tcp/udp |
| `mihomo/rule-process-empty` | warn | Process rule payload is empty |
| `mihomo/rule-in-name-undefined` | warn | IN-NAME rule uses a missing listener |
| `mihomo/rule-uid-dscp-invalid` | warn | UID/DSCP rule payload looks wrong |
| `mihomo/rule-asn-invalid` | warn | IP-ASN payload looks wrong |
| `mihomo/rule-logical-malformed` | error | Logical rule parentheses are wrong |
| `mihomo/rule-sub-rule-undefined` | error | SUB-RULE uses a missing sub-rule set |
| `mihomo/rule-no-resolve-useless` | info | no-resolve on a rule that never resolves |
| `mihomo/rule-unknown-option` | warn | Unknown rule option |
| `mihomo/rules-empty` | warn | Rules list is empty |
| `mihomo/rule-provider-http-no-url` | error | HTTP rule-provider has no URL |
| `mihomo/rule-provider-file-no-path` | error | File rule-provider has no path |
| `mihomo/rule-provider-inline-no-payload` | error | Inline rule-provider has no payload |
| `mihomo/rule-provider-mrs-classical` | error | mrs format cannot be classical |
| `mihomo/rule-provider-interval-too-small` | warn | Rule-provider updates very often |
| `mihomo/rule-provider-proxy-undefined` | warn | Rule-provider downloads via a missing proxy |
| `mihomo/rule-provider-path-format-mismatch` | info | Rule file extension does not match format |
| `mihomo/proxy-provider-http-no-url` | error | HTTP proxy-provider has no URL |
| `mihomo/proxy-provider-file-no-path` | error | File proxy-provider has no path |
| `mihomo/proxy-provider-inline-no-payload` | error | Inline proxy-provider has no payload |
| `mihomo/proxy-provider-interval-too-small` | warn | Proxy-provider updates very often |
| `mihomo/proxy-provider-proxy-undefined` | warn | Proxy-provider downloads via a missing proxy |
| `mihomo/provider-health-check-interval-too-small` | warn | Health-check interval is very small |
| `mihomo/provider-health-check-no-url` | info | Health check enabled without a URL |
| `mihomo/provider-unused` | info | Provider is never used |
| `mihomo/listener-duplicate-name` | error | Duplicate listener name |
| `mihomo/listener-type-unknown` | warn | Unknown listener type |
| `mihomo/listener-port-missing` | error | Listener has no port |
| `mihomo/listener-port-invalid` | error | Listener port is invalid |
| `mihomo/listener-public-no-auth` | warn | Listener open to the network without auth |
| `mihomo/listener-rule-undefined` | warn | Listener rule set does not exist |
| `mihomo/listener-proxy-undefined` | warn | Listener proxy does not exist |
| `mihomo/listener-cert-key-incomplete` | warn | Listener certificate/key incomplete |
| `mihomo/listener-users-type` | warn | Listener users shape looks wrong |
| `mihomo/tunnel-malformed` | error | Tunnel entry is malformed |
| `mihomo/tunnel-network-unknown` | warn | Tunnel network is not tcp/udp |
| `mihomo/tunnel-address-public` | warn | Tunnel listens on all interfaces |
| `mihomo/tunnel-proxy-undefined` | warn | Tunnel proxy does not exist |
| `mihomo/tunnel-network-missing` | info | Tunnel has no network |
