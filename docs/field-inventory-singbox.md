# sing-box field inventory

Built from the official sing-box configuration reference
(https://sing-box.sagernet.org/configuration/), fetched 2026-12-14,
plus the sample configs in `examples/samples/`. Every field below was
considered for a check: type, range, enum, required, cross-field and
deprecated rules are implemented as data-driven definitions in
`src/proxy_doctor/field_defs.py` (346 checks after the 2026-12-14
coverage pass) on top of the 113 pre-existing sing-box checks —
459 sing-box checks total.

**Field rows in this inventory: 377** (+ coverage-pass rows below) (counted programmatically;
rows grouping several sub-fields, e.g. `utls{enabled,fingerprint}`,
count once, so the true field count is higher).

Verification column: `V` = read on an official docs page or search
snippet of one; `U` = unverified (docs page unreachable / newer than
the fetched reference) — checks depending on `U` facts use generous
known-value sets and `warn` severity so newer cores are not flagged
as errors. Unknown type/enum values are `error` only where sing-box
itself rejects the config at startup; deliberate-but-risky designs
are `warn`/`info` per CONTRIBUTING.md.

## Top level (14)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `$schema` | string | JSON schema URL | editor hint only | V |
| `log` | object | - | - | V |
| `dns` | object | - | - | V |
| `ntp` | object | - | - | V |
| `inbounds` | list | - | - | V |
| `outbounds` | list | - | - | V |
| `endpoints` | list | - | 1.11+ | V |
| `route` | object | - | - | V |
| `experimental` | object | - | - | V |
| `services` | list | - | 1.12+ | V |
| `certificate_providers` | list | - | 1.14+ | V |
| `http_clients` | list | - | 1.14+ | V |
| `network_namespaces` | list | - | newer | U |
| `certificate` | object | - | newer | U |

## log (4)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `disabled` | bool | - | - | V |
| `level` | enum | trace/debug/info/warn/error/fatal/panic | - | V |
| `output` | path | - | - | V |
| `timestamp` | bool | - | - | V |

## ntp (7)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `enabled` | bool | - | - | V |
| `server` | string | required if enabled | - | V |
| `server_port` | port | 1-65535, default 123 | - | V |
| `interval` | duration | default 30m | - | V |
| `detour` | tag | outbound | - | V |
| `write_to_system` | bool | - | - | V |
| `dial fields` | object | see Dial | - | V |

## dns (top) (11)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `servers` | list | - | - | V |
| `rules` | list | - | - | V |
| `final` | tag | dns server | - | V |
| `strategy` | enum | prefer_ipv4/prefer_ipv6/ipv4_only/ipv6_only | - | V |
| `disable_cache` | bool | - | - | V |
| `disable_expire` | bool | - | - | V |
| `independent_cache` | bool | - | deprecated 1.14 | V |
| `cache_capacity` | int | >0 | - | V |
| `reverse_mapping` | bool | - | - | V |
| `client_subnet` | CIDR | - | - | V |
| `fakeip` | object | legacy | deprecated | V |

## dns server (common) (21)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `type` | enum | udp/tcp/tls/https/quic/h3/local/hosts/fakeip/dhcp/mdns/rcode/tailscale/resolved | - | V |
| `tag` | string | - | - | V |
| `server` | string | required for network types | - | V |
| `server_port` | port | 1-65535 | - | V |
| `path` | string | https/h3, starts / | - | V |
| `headers` | object | https/h3 | - | V |
| `tls` | object | see TLS | - | V |
| `strategy` | enum | see dns.strategy | - | V |
| `timeout` | duration | - | - | U |
| `detour` | tag | outbound | - | V |
| `address` | string | legacy format | deprecated | V |
| `address_resolver` | tag | legacy | deprecated | V |
| `address_strategy` | enum | legacy | deprecated | V |
| `inet4_range` | CIDR | fakeip | - | V |
| `inet6_range` | CIDR | fakeip | - | V |
| `endpoint` | tag | tailscale, required | - | V |
| `service` | tag | resolved | - | V |
| `rcode` | enum | rcode server | - | U |
| `hosts/path` | object | hosts server | - | U |
| `interface` | string | dhcp/mdns | - | U |
| `dial fields` | object | see Dial | - | V |

## dns rule matchers (39)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `inbound` | matcher | - | - | V |
| `ip_version` | matcher | - | - | V |
| `query_type` | matcher | - | - | V |
| `network` | matcher | - | - | V |
| `auth_user` | matcher | - | - | V |
| `protocol` | matcher | - | - | V |
| `domain` | matcher | - | - | V |
| `domain_suffix` | matcher | - | - | V |
| `domain_keyword` | matcher | - | - | V |
| `domain_regex` | matcher | - | - | V |
| `geosite` | matcher | - | - | V |
| `source_geoip` | matcher | - | - | V |
| `geoip` | matcher | - | - | V |
| `source_ip_cidr` | matcher | - | - | V |
| `source_ip_is_private` | matcher | - | - | V |
| `ip_cidr` | matcher | - | - | V |
| `ip_is_private` | matcher | - | - | V |
| `source_port` | matcher | - | - | V |
| `source_port_range` | matcher | - | - | V |
| `port` | matcher | - | - | V |
| `port_range` | matcher | - | - | V |
| `process_name` | matcher | - | - | V |
| `process_path` | matcher | - | - | V |
| `process_path_regex` | matcher | - | - | V |
| `package_name` | matcher | - | - | V |
| `user` | matcher | - | - | V |
| `user_id` | matcher | - | - | V |
| `clash_mode` | matcher | - | - | V |
| `network_type` | matcher | - | - | V |
| `network_is_expensive` | matcher | - | - | V |
| `network_is_constrained` | matcher | - | - | V |
| `wifi_ssid` | matcher | - | - | V |
| `wifi_bssid` | matcher | - | - | V |
| `rule_set` | matcher | - | - | V |
| `rule_set_ip_cidr_match_source` | matcher | - | - | V |
| `invert` | matcher | - | - | V |
| `outbound` | matcher | - | - | V |
| `client` | matcher | - | - | V |
| `preferred_by` | matcher | - | - | V |

## dns rule actions (11)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `action` | enum | route/route-options/reject/predefined | - | V |
| `server` | tag | route | - | V |
| `method` | enum | reject: default/drop | - | V |
| `no_drop` | bool | reject | - | V |
| `rcode` | enum | predefined | - | U |
| `answer/ns/extra` | list | predefined | - | U |
| `strategy` | enum | route-options | - | V |
| `disable_cache` | bool | route-options | - | V |
| `rewrite_ttl` | int | route-options | - | V |
| `client_subnet` | CIDR | route-options | - | V |
| `type/mode/rules` | logical | and/or | - | V |

## inbound (common + listen) (23)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `type` | enum | direct/mixed/socks/http/shadowsocks/vmess/trojan/naive/hysteria/shadowtls/tuic/hysteria2/vless/anytls/tun/tproxy/redirect | - | V |
| `tag` | string | - | - | V |
| `listen` | IP | required (non-tun) | - | V |
| `listen_port` | port | 1-65535 | - | V |
| `bind_interface` | string | - | - | V |
| `routing_mark` | int | Linux | - | V |
| `reuse_addr` | bool | - | - | V |
| `netns` | string | - | - | U |
| `tcp_fast_open` | bool | - | - | V |
| `tcp_multi_path` | bool | - | - | V |
| `disable_tcp_keep_alive` | bool | - | - | V |
| `tcp_keep_alive` | duration | default 5m | - | V |
| `tcp_keep_alive_interval` | duration | default 75s | - | V |
| `udp_fragment` | bool | - | - | V |
| `udp_timeout` | duration | default 5m | - | V |
| `detour` | tag | inbound | - | V |
| `sniff/sniff_override_destination/sniff_timeout` | legacy | - | removed 1.13 | V |
| `domain_strategy` | legacy | - | removed 1.13 | V |
| `udp_disable_domain_unmapping` | legacy | - | removed 1.13 | V |
| `users` | list | per type | - | V |
| `tls` | object | see TLS | - | V |
| `multiplex` | object | see Multiplex | - | V |
| `transport` | object | see Transport | - | V |

## inbound per type (30)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `mixed/socks/http: users[].username/password` | field | - | - | V |
| `mixed: set_system_proxy` | field | - | - | V |
| `shadowsocks: method` | field | - | - | V |
| `shadowsocks: password` | field | - | - | V |
| `shadowsocks: managed` | field | - | - | V |
| `shadowsocks: destinations` | field | - | - | V |
| `vmess/vless: users[].uuid` | field | - | - | V |
| `vless: users[].flow` | field | - | - | V |
| `trojan/anytls: users[].password` | field | - | - | V |
| `anytls: padding_scheme` | field | - | - | V |
| `naive: users, network, quic_congestion_control` | field | - | - | V |
| `hysteria: up/down, up_mbps/down_mbps, users[].auth/auth_str` | field | - | - | V |
| `hysteria2: users[].password, obfs, masquerade, ignore_client_bandwidth` | field | - | - | V |
| `shadowtls: version, users, handshake{server,server_port}, strict_mode, wildcard_sni` | field | - | - | V |
| `tuic: users[].uuid/password, congestion_control, zero_rtt_handshake, auth_timeout` | field | - | - | V |
| `direct: override_address, override_port, network` | field | - | - | V |
| `tun: interface_name` | field | - | - | V |
| `tun: address` | field | - | - | V |
| `tun: mtu` | field | - | - | V |
| `tun: auto_route` | field | - | - | V |
| `tun: auto_redirect + marks` | field | - | - | V |
| `tun: strict_route` | field | - | - | V |
| `tun: route_address` | field | - | - | V |
| `tun: route_exclude_address` | field | - | - | V |
| `tun: route_address_set/exclude_set` | field | - | - | V |
| `tun: loopback_address` | field | - | - | V |
| `tun: stack system/gvisor/mixed` | field | - | - | V |
| `tun: inet4/6_address (deprecated)` | field | - | - | V |
| `tun: dns_mode/dns_address (1.14)` | field | - | - | V |
| `tun: include/exclude interface/mac/package (newer)` | field | - | - | V |

## outbound (common) (10)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `type` | enum | direct/block/dns/selector/urltest/socks/http/shadowsocks/vmess/trojan/naive/hysteria/shadowtls/vless/tuic/hysteria2/anytls/wireguard/ssh/tor | - | V |
| `tag` | string | - | - | V |
| `server` | string | required per type | - | V |
| `server_port` | port | 1-65535 | - | V |
| `network` | enum | tcp/udp | - | V |
| `tls` | object | see TLS | - | V |
| `multiplex` | object | see Multiplex | - | V |
| `transport` | object | see Transport | - | V |
| `udp_over_tcp` | object | version 1/2 | - | V |
| `dial fields` | object | see Dial | - | V |

## outbound per type (19)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `selector: outbounds, default, interrupt_exist_connections` | field | - | - | V |
| `urltest: outbounds, url, interval, tolerance, idle_timeout, interrupt_exist_connections` | field | - | - | V |
| `socks: version 4/4a/5, username, password` | field | - | - | V |
| `http: username, password, path, headers, version 1/2/3` | field | - | - | V |
| `shadowsocks: method, password, plugin, plugin_opts` | field | - | - | V |
| `vmess: uuid, security, alter_id, packet_encoding` | field | - | - | V |
| `vless: uuid, flow xtls-rprx-vision, packet_encoding` | field | - | - | V |
| `trojan: password` | field | - | - | V |
| `anytls: password, idle_session_*` | field | - | - | V |
| `naive: username, password, quic, quic_congestion_control, insecure_concurrency` | field | - | - | V |
| `hysteria: up/down or up_mbps/down_mbps, auth/auth_str, recv_window* (deprecated), disable_mtu_discovery (deprecated)` | field | - | - | V |
| `hysteria2: password, obfs salamander/gecko, up_mbps/down_mbps, server_ports, hop_interval, realm` | field | - | - | V |
| `tuic: uuid, password, congestion_control, udp_relay_mode, udp_over_stream, zero_rtt_handshake, heartbeat` | field | - | - | V |
| `shadowtls: version 1/2/3, password (v2/v3)` | field | - | - | V |
| `ssh: user, password, private_key/private_key_path, host_key, host_key_algorithms, client_version` | field | - | - | V |
| `tor: executable_path, extra_args, data_directory, torrc` | field | - | - | V |
| `direct: override_address, override_port` | field | - | - | V |
| `wireguard outbound (deprecated -> endpoint)` | field | - | - | V |
| `block/dns outbound (deprecated -> rule actions)` | field | - | - | V |

## endpoint wireguard (15)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `address (required)` | field | - | - | V |
| `private_key (required)` | field | - | - | V |
| `listen_port` | field | - | - | V |
| `mtu (default 1408)` | field | - | - | V |
| `system` | field | - | - | V |
| `name` | field | - | - | V |
| `peers[] (required)` | field | - | - | V |
| `peers[].public_key (required)` | field | - | - | V |
| `peers[].pre_shared_key` | field | - | - | V |
| `peers[].allowed_ips (required)` | field | - | - | V |
| `peers[].address` | field | - | - | V |
| `peers[].port` | field | - | - | V |
| `peers[].persistent_keepalive_interval` | field | - | - | V |
| `peers[].reserved` | field | - | - | V |
| `detour (conflicts listen_port)` | field | - | - | V |

## endpoint tailscale (18)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `state_directory` | field | - | - | V |
| `auth_key` | field | - | - | V |
| `control_url` | field | - | - | V |
| `ephemeral` | field | - | - | V |
| `hostname` | field | - | - | V |
| `accept_routes` | field | - | - | V |
| `exit_node` | field | - | - | V |
| `exit_node_allow_lan_access` | field | - | - | V |
| `advertise_routes` | field | - | - | V |
| `advertise_tags` | field | - | - | V |
| `listen_port` | field | - | - | V |
| `system_interface` | field | - | - | V |
| `system_interface_name` | field | - | - | V |
| `system_interface_mtu` | field | - | - | V |
| `udp_timeout` | field | - | - | V |
| `ssh_server` | field | - | - | V |
| `taildrop_directory` | field | - | - | V |
| `relay_server_port` | field | - | - | V |

## route (top) (15)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `rules` | field | - | - | V |
| `rule_set` | field | - | - | V |
| `final` | field | - | - | V |
| `auto_detect_interface` | field | - | - | V |
| `override_android_vpn` | field | - | - | V |
| `default_interface` | field | - | - | V |
| `default_mark` | field | - | - | V |
| `default_domain_resolver` | field | - | - | V |
| `default_network_strategy` | field | - | - | V |
| `default_network_type` | field | - | - | V |
| `default_fallback_network_type` | field | - | - | V |
| `default_fallback_delay` | field | - | - | V |
| `default_http_client` | field | - | - | V |
| `find_process` | field | - | - | V |
| `find_neighbor` | field | - | - | V |

## route rule matchers (37)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `inbound` | matcher | - | - | V |
| `ip_version` | matcher | - | - | V |
| `network` | matcher | - | - | V |
| `auth_user` | matcher | - | - | V |
| `protocol` | matcher | - | - | V |
| `client` | matcher | - | - | V |
| `domain` | matcher | - | - | V |
| `domain_suffix` | matcher | - | - | V |
| `domain_keyword` | matcher | - | - | V |
| `domain_regex` | matcher | - | - | V |
| `geosite` | matcher | - | - | V |
| `source_geoip` | matcher | - | - | V |
| `geoip` | matcher | - | - | V |
| `source_ip_cidr` | matcher | - | - | V |
| `source_ip_is_private` | matcher | - | - | V |
| `source_mac_address` | matcher | - | - | V |
| `ip_cidr` | matcher | - | - | V |
| `ip_is_private` | matcher | - | - | V |
| `source_port` | matcher | - | - | V |
| `source_port_range` | matcher | - | - | V |
| `port` | matcher | - | - | V |
| `port_range` | matcher | - | - | V |
| `process_name` | matcher | - | - | V |
| `process_path` | matcher | - | - | V |
| `process_path_regex` | matcher | - | - | V |
| `package_name` | matcher | - | - | V |
| `user` | matcher | - | - | V |
| `user_id` | matcher | - | - | V |
| `clash_mode` | matcher | - | - | V |
| `network_type` | matcher | - | - | V |
| `network_is_expensive` | matcher | - | - | V |
| `network_is_constrained` | matcher | - | - | V |
| `wifi_ssid` | matcher | - | - | V |
| `wifi_bssid` | matcher | - | - | V |
| `rule_set` | matcher | - | - | V |
| `rule_set_ip_cidr_match_source` | matcher | - | - | V |
| `invert` | matcher | - | - | V |

## route rule actions (12)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `action` | enum | route/bypass/reject/hijack-dns/route-options/sniff/resolve | - | V |
| `outbound` | tag | route | - | V |
| `method` | enum | reject default/drop | - | V |
| `no_drop` | bool | reject, conflicts drop | - | V |
| `sniffer` | list | sniff | - | U |
| `timeout` | duration | sniff, default 300ms | - | V |
| `server/strategy/disable_cache/rewrite_ttl/client_subnet` | fields | resolve | - | V |
| `override_address/override_port` | fields | route-options | - | V |
| `udp_timeout` | duration | route-options | - | V |
| `tls_fragment/tls_fragment_fallback_delay/tls_record_fragment` | fields | route-options | - | V |
| `udp_connect/udp_timeout` | fields | route-options | - | U |
| `type/mode/rules` | logical | and/or | - | V |

## rule-set (10)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `type local/remote/inline` | field | - | - | V |
| `tag (required)` | field | - | - | V |
| `format source/binary` | field | - | - | V |
| `path (local)` | field | - | - | V |
| `url (remote)` | field | - | - | V |
| `download_detour` | field | - | - | V |
| `update_interval` | field | - | - | V |
| `http_client` | field | - | - | V |
| `rules (inline)` | field | - | - | V |
| `initial_path` | field | - | - | V |

## TLS (shared) (27)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `enabled` | field | - | - | V |
| `disable_sni` | field | - | - | V |
| `server_name` | field | - | - | V |
| `insecure` | field | - | - | V |
| `alpn` | field | - | - | V |
| `min_version` | field | - | - | V |
| `max_version` | field | - | - | V |
| `cipher_suites` | field | - | - | V |
| `curve_preferences` | field | - | - | V |
| `certificate` | field | - | - | V |
| `certificate_path` | field | - | - | V |
| `key` | field | - | - | V |
| `key_path` | field | - | - | V |
| `client_certificate` | field | - | - | V |
| `client_certificate_path` | field | - | - | V |
| `client_key` | field | - | - | V |
| `client_key_path` | field | - | - | V |
| `certificate_provider` | field | - | - | V |
| `certificate_public_key_sha256` | field | - | - | V |
| `engine` | field | - | - | V |
| `fragment` | field | - | - | V |
| `record_fragment` | field | - | - | V |
| `handshake_timeout` | field | - | - | V |
| `utls{enabled,fingerprint}` | field | - | - | V |
| `ech{enabled,config,config_path,key,key_path,query_server_name}` | field | - | - | V |
| `reality{enabled,handshake,private_key,public_key,short_id,max_time_difference}` | field | - | - | V |
| `acme (inline, deprecated)` | field | - | - | V |

## transport (V2Ray) (6)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `type http/ws/quic/grpc/httpupgrade` | field | - | - | V |
| `http: host, path, method, headers, idle_timeout, ping_timeout` | field | - | - | V |
| `ws: path, headers, max_early_data, early_data_header_name` | field | - | - | V |
| `quic: (tls required)` | field | - | - | V |
| `grpc: service_name, idle_timeout, ping_timeout, permit_without_stream` | field | - | - | V |
| `httpupgrade: host, path, headers` | field | - | - | V |

## multiplex + brutal (7)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `enabled` | field | - | - | V |
| `protocol smux/yamux/h2mux` | field | - | - | V |
| `max_connections` | field | - | - | V |
| `min_streams` | field | - | - | V |
| `max_streams` | field | - | - | V |
| `padding` | field | - | - | V |
| `brutal{enabled,up_mbps,down_mbps}` | field | - | - | V |

## QUIC / HTTP2 (shared) (7)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `idle_timeout` | field | - | - | V |
| `keep_alive_period` | field | - | - | V |
| `stream_receive_window` | field | - | - | V |
| `connection_receive_window` | field | - | - | V |
| `max_concurrent_streams` | field | - | - | V |
| `initial_packet_size` | field | - | - | V |
| `disable_path_mtu_discovery` | field | - | - | V |

## dial (shared) (18)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `detour` | field | - | - | V |
| `bind_interface` | field | - | - | V |
| `inet4_bind_address` | field | - | - | V |
| `inet6_bind_address` | field | - | - | V |
| `bind_address_no_port` | field | - | - | V |
| `routing_mark` | field | - | - | V |
| `reuse_addr` | field | - | - | V |
| `netns` | field | - | - | V |
| `connect_timeout` | field | - | - | V |
| `tcp_fast_open` | field | - | - | V |
| `tcp_multi_path` | field | - | - | V |
| `udp_fragment` | field | - | - | V |
| `domain_resolver{server,strategy}` | field | - | - | V |
| `network_strategy` | field | - | - | V |
| `network_type` | field | - | - | V |
| `fallback_network_type` | field | - | - | V |
| `fallback_delay` | field | - | - | V |
| `domain_strategy (deprecated, removed 1.14)` | field | - | - | V |

## services (6)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `api: listen/listen_port, secret, access_control_allow_origin, access_control_allow_private_network` | field | - | - | V |
| `api: dashboard{enabled,path,download_url,http_client,update_interval}, tls` | field | - | - | V |
| `derp: listen fields, tls, config_path (required), verify_client_endpoint/url/inbound/key, home` | field | - | - | V |
| `derp: mesh_with[]{server,server_port}, mesh_psk/mesh_psk_file, stun{enabled,listen,listen_port}` | field | - | - | V |
| `resolved: listen fields` | field | - | - | V |
| `ssm-api: listen fields, servers (required), cache_path, tls` | field | - | - | V |

## experimental (4)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `cache_file{enabled,path,cache_id,store_fakeip,store_dns,store_rdrc (deprecated),rdrc_timeout}` | field | - | - | V |
| `clash_api{external_controller,external_ui,external_ui_download_url,external_ui_download_detour,secret,default_mode,access_control_allow_origin,access_control_allow_private_network}` | field | - | - | V |
| `clash_api legacy store_mode/store_selected/store_fakeip/cache_file/cache_id (deprecated)` | field | - | - | V |
| `v2ray_api{listen,stats{enabled,inbounds,outbounds,users}}` | field | - | - | V |

## certificate providers + http clients (6)

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| `provider type acme/cloudflare-origin-ca/tailscale` | field | - | - | V |
| `tag` | field | - | - | V |
| `acme: domain, data_directory, default_server_name, email, provider, http_client, account_key, key_type, profile` | field | - | - | V |
| `cloudflare: domain (required), api_token xor origin_ca_key, request_type, requested_validity` | field | - | - | V |
| `tailscale: endpoint` | field | - | - | V |
| `http_clients[]: tag, engine, version, headers, tls, dial, http2/quic fields` | field | - | - | V |

## Unverified / deliberately generous

- Exact `sniffer` protocol list and route `protocol` list: generous
  set, unknown values are `warn`.
- `network_strategy` values (`default`/`hybrid`/`fallback`): `warn`.
- Newer types (bridge/snell/tailcat/cloudflared, ccm/ocm services,
  masque-client/masque-server endpoints): accepted as known,
  per-field checks not yet derived (docs are JS-rendered; search
  snippets confirmed existence/purpose only). OpenVPN/OpenConnect
  endpoints and openvpn/openconnect/ikev2 DNS servers got basic
  checks in the coverage pass below; their full field sets remain
  partially unverified.
- DNS `rcode`/`hosts`/`dhcp`/`mdns` server sub-fields and predefined
  DNS action payloads: shape not verified, no checks derived.
- `certificate` top-level object and `network_namespaces`: accepted
  as known top-level keys only.

## Coverage pass 2026-12-14 (official docs crawl)

Sources: configuration index, DNS rule / rule-action pages, endpoint
index + openvpn-client / openvpn-server / openconnect pages, DNS
server pages (openvpn / openconnect / ikev2 / tailscale), service
index + ssm-api / ccm / ocm / hysteria-realm pages, hysteria2
inbound/outbound pages, changelog and migration pages — all under
https://sing-box.sagernet.org/ (JS-rendered; evidence is search
snippets of the official pages plus the docs sitemap mirror, so
newer-than-sitemap fields are marked U). See `docs/COVERAGE.md`.

| Field | Kind | Constraint | Notes | Verified |
| --- | --- | --- | --- | --- |
| DNS server types `openvpn`/`openconnect`/`ikev2`/`tailscale`: `endpoint` | string | required, must reference a defined endpoint | 1.14+/1.15+ | V |
| DNS server `accept_default_resolvers`, `accept_search_domain` | bool | - | endpoint-backed servers | V |
| DNS rule action `evaluate` (`server` required/defined), `respond` | enum | - | 1.14+ response matching | V |
| DNS rule `match_response`, `response_rcode/answer/ns/extra` | bool/enum/list | needs preceding `evaluate` | 1.14+ | V |
| DNS rule `race`, `speculative`, `domain_label_count`, `search_domain_available`, `source_mac_address`, `source_hostname`, `dns_server_address`, `dns_search_domain` | mixed | inventoried, no semantic check yet | 1.14+/1.15+ | V/U |
| service `hysteria-realm`: listen fields, `tls`, http2 fields, `users[]{name,token}` required | list | name+token required per user | 1.14+ | V |
| hysteria2 inbound/outbound `realm{server_url,token,realm_id,stun_servers,stun_domain_resolver,ip_version,port_mapping{enabled,timeout},http_client}` | object | server_url+realm_id required; ip_version 4\|6; outbound conflicts with server/server_port/server_ports | 1.14+ | V |
| hysteria2 `bbr_profile`, `disable_chrome_parrot`, obfs `gecko{min_packet_size,max_packet_size}`, `hop_interval_max` | mixed | inventoried; gecko/hop checks not yet derived | 1.14+ | V/U |
| endpoint `openvpn-client`: `mode` tls\|static_key, `server`/`servers[]`, `on_demand` | enum/string | basic checks only | 1.14+/1.15+ | V/U |
| endpoint `openvpn-server`: listen fields, `push`, routes, `block_outside_dns` | mixed | inventoried only | 1.14+ | U |
| endpoint `openconnect`: `server` https URL required, `flavor` anyconnect\|gp\|fortinet\|f5\|pulse\|nc, `token{mode,secret,secret_path}`, `on_demand` | enum/string | basic checks only | 1.14+/1.15+ | V/U |
| service `ccm` / `ocm`, endpoint `masque-client`/`masque-server` | - | existence confirmed, fields not extracted | newer | U |
