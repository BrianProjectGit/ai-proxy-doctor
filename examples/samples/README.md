# Sample configs (sanitized)

Legitimate-shaped configs used as a 0-error gate in
`tests/test_others_expansion.py`: every file here must audit with
**zero errors** (info notes such as "hooks run as root" are allowed).

Attribution / provenance — structure follows the official documentation
examples; every hostname, user, password, secret and key is a dummy
value invented for this repo (WireGuard keys are sequential-byte
base64, not real keypairs). No third-party config was copied verbatim.

| File | Core/side | Structure source |
|---|---|---|
| `hysteria2-server-acme.yaml` | Hysteria2 server | Official Full Server Config, hy2.io (v2.hysteria.network) |
| `hysteria2-client-socks5.yaml` | Hysteria2 client | Official Full Client Config, hy2.io |
| `tuic-server.json` | TUIC server | TUIC reference server config (EAimTY/tuic README) |
| `tuic-client.json` | TUIC client | TUIC reference client config (EAimTY/tuic README) |
| `wireguard-server.conf` | WireGuard server | wireguard.com quickstart + wg-quick(8) |
| `wireguard-client-split.conf` | WireGuard client | wireguard.com quickstart + wg-quick(8) |
| `singbox-inline-ruleset-endpoint.json` | sing-box client | Official docs shape: inline/local/remote rule-sets, WireGuard endpoint, urltest, `strategy: as_is`, `chrome_pq` fingerprint (schema enum regression) |
| `mihomo-providers-groups.yaml` | mihomo client | Official wiki shape: proxy/rule providers, url-test/fallback/load-balance groups, logic rules, respect-rules DNS |
| `xray-balancer-observatory.json` | Xray client | Official docs shape: leastPing balancer + observatory + balancerTag routing |
| `mihomo-gost-snell.yaml` | mihomo client | Official docs/config.yaml shape: gost-relay relay+wss+mux hop + dialer-proxy, Snell v6 userkey/mode, multi-user Shadowsocks listener, fake-ip-disable-mapping (v1.19.34/35) |
| `hysteria2-server-acl-expr.yaml` | Hysteria2 server | Official ACL docs (2.14.0 expr engine): per-user match, hijack, legacy lines mixed into rules, built-in default outbound |
| `xray-xdrive-client.json` | Xray client | Official transport docs shape: VLESS + XDRIVE + TLS + VLESS Encryption + mux (v26.11.9) |
| `singbox-ikev2-masque-endpoints.json` | sing-box client | Official schema shape: IKEv2 client + MASQUE client endpoints (1.15 beta), DNS detour via endpoint |
| `singbox-openvpn-openconnect-endpoints.json` | sing-box client | Official docs shape: OpenVPN client (tls mode, CA path) + OpenConnect endpoint (bare-host server, totp token) |

| `singbox-http-client-rulesets.json` | sing-box client | Official docs shape: `http_clients` (free-form headers map) + `route.default_http_client` + per-rule-set `http_client` override, selector/urltest policy groups, sniff action with sniffer list |
| `singbox-logical-selector-hosts.json` | sing-box client | Official docs shape: logical and/or DNS+route rules, hosts `predefined` free-form map, nested selectors, ws transport headers map, listable `network: [tcp, udp]` |
| `mihomo-sniffer-policy-maps.yaml` | mihomo client | Official wiki shape: sniffer sniff map (HTTP/TLS/QUIC ports), force/skip-domain, skip-src/dst-address, nameserver-policy / proxy-server-nameserver-policy / hosts free-form maps, select/url-test groups |
| `mihomo-tlsmirror-amnezia.yaml` | mihomo client | Official wiki shape: VMess + tlsmirror-opts embedded traffic generator, WireGuard + AmneziaWG v2 options |
| `xray-policy-levels-sniffing.json` | Xray client | Official docs shape: policy levels free-form numeric-key map + system stats, sniffing destOverride, DNS hosts map + expectedIPs, balancer selector |

Field-by-field inventory and verification notes:
`docs/field-inventory-others.md`.
| `xray-masque-warp.json` | Xray client+server | Official MASQUE/WARP docs shape: WARP outbound (throwaway P-256 pair, not a registered device) + MASQUE inbound users/address/mtu |
