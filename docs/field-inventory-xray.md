# Xray-core field inventory

Built from the official Xray documentation (https://xtls.github.io/en/config/ and its per-module pages; verified 2026-12-14) plus the config shapes in XTLS/Xray-examples. Coverage pass 2026-12-14 additionally crawled https://xtls.github.io/llms-full.txt page by page (66 config pages) and added: `env` cross checks, `geodata` + asset contexts, hysteria/masque/tun inbound settings, hysteria/masque outbound settings, `hysteriaSettings` + masquerade, `masqueSettings`, `finalmask` + item + `quicParams` + `udpHop`, REALITY limit objects, and scattered fields (burst `httpMethod`, tunnel `allowedNetwork`/`portMap`, http/socks `users` alias, shadowsocks `level`/`email`, mKCP `cwndMultiplier`/`maxSendingWindow`, xhttp placement fields, sockopt toggles). Both config eras are inventoried as aliases (network/method, dest/target, publicKey/password, clients/users, dokodemo-door/tunnel, tcpSettings/rawSettings, loglevel/logLevel). See `docs/COVERAGE.md` for the coverage matrix and remaining gaps (sockopt `happyEyeballs`/`customSockopt` internals, freedom fragment/noise/firewall internals, xdriveSettings internals; masque `warp` internals modelled v0.30.0, xhttp `extra`/`xmux`/`downloadSettings` v0.28.0).

## Counts

- Contexts (documented objects): **88**
- Field entries across contexts: **505**
- Unique field names: **328**
- Executable field specs (type/range/enum/required): **350 rows, 349 distinct codes**
- Cross-field / security checks: **100**
- Unknown-field checks (one per context, INFO): **87**
- Original hand-written Xray checks (cores.py): **16**
- **Total xray/* codes: 552**

## How the inventory becomes checks

- `src/ai_proxy_doctor/xray_checks.py` holds `ALLOWLISTS` (this inventory), `FIELD_SPECS` (one row per checked field: context, field, code, severity, validator kind, enum/range params, en + 简体中文 titles) and `CROSS_CATALOG` (cross-field, security and deprecated checks with full bilingual text).
- Validators cover enums, booleans, integer ranges, ports and port ranges, UUIDs, 32-byte base64 keys, REALITY shortIds, IPs/CIDRs, host:port, URLs, paths, durations, x.y.z versions, weak/placeholder credentials, cron expressions, plain filenames, bandwidth strings and required fields (required only fires when the parent object is present, so stub configs stay clean).
- Unknown fields are INFO only (typo hint, never an error), so fields from a newer Xray than the docs snapshot do not break CI.
- Semantics that could not be verified from the docs (e.g. XHTTP downloadSettings matching, tcpcongestion names, sc* range strings) are INFO severity.
- Beginner text in `present.py` is generated from the catalog by `scripts/generate_xray_present.py`; codes added after the last generator run are registered at import time from the same catalogs (setdefault, generated entries win). Do not edit the generated block by hand.
- Legit sample corpus: `examples/samples/xray-*.json` (0 errors, enforced by tests/test_xray_checks.py).

## Fields by context

### top (17)

`api`, `burstObservatory`, `dns`, `env`, `fakedns`, `geodata`, `inbounds`, `log`, `metrics`, `observatory`, `outbounds`, `policy`, `reverse`, `routing`, `stats`, `transport`, `version`

### log (6)

`access`, `dnsLog`, `error`, `logLevel`, `loglevel`, `maskAddress`

### api (3)

`listen`, `services`, `tag`

### dns (14)

`clientIP`, `clientIp`, `disableCache`, `disableFallback`, `disableFallbackIfMatch`, `enableParallelQuery`, `hosts`, `queryStrategy`, `script`, `serveExpiredTTL`, `serveStale`, `servers`, `tag`, `useSystemHosts`

### dns-server (11)

`address`, `clientIP`, `clientIp`, `domains`, `expectIPs`, `expectedIPs`, `finalQuery`, `port`, `queryStrategy`, `skipFallback`, `unexpectedIPs`

### routing (4)

`balancers`, `domainStrategy`, `rules`, `script`

### rule (20)

`attrs`, `balancerTag`, `domain`, `inboundTag`, `ip`, `localIP`, `localPort`, `network`, `outboundTag`, `port`, `process`, `protocol`, `ruleTag`, `source`, `sourceIP`, `sourcePort`, `type`, `user`, `vlessRoute`, `webhook`

### balancer (4)

`fallbackTag`, `selector`, `strategy`, `tag`

### balancer-strategy (2)

`settings`, `type`

### policy (2)

`levels`, `system`

### policy-level (8)

`bufferSize`, `connIdle`, `downlinkOnly`, `handshake`, `statsUserDownlink`, `statsUserOnline`, `statsUserUplink`, `uplinkOnly`

### policy-system (4)

`statsInboundDownlink`, `statsInboundUplink`, `statsOutboundDownlink`, `statsOutboundUplink`

### fakedns-pool (2)

`ipPool`, `poolSize`

### metrics (2)

`listen`, `tag`

### observatory (4)

`enableConcurrency`, `probeInterval`, `probeURL`, `subjectSelector`

### burst (2)

`pingConfig`, `subjectSelector`

### burst-ping (5)

`destination`, `httpMethod`, `interval`, `sampling`, `timeout`

### reverse (2)

`bridges`, `portals`

### reverse-endpoint (2)

`domain`, `tag`

### version (2)

`max`, `min`

### inbound (8)

`allocate`, `listen`, `port`, `protocol`, `settings`, `sniffing`, `streamSettings`, `tag`

### allocate (3)

`concurrency`, `refresh`, `strategy`

### sniffing (6)

`destOverride`, `domainsExcluded`, `enabled`, `ipsExcluded`, `metadataOnly`, `routeOnly`

### outbound (8)

`mux`, `protocol`, `proxySettings`, `sendThrough`, `settings`, `streamSettings`, `tag`, `targetStrategy`

### mux (4)

`concurrency`, `enabled`, `xudpConcurrency`, `xudpProxyUDP443`

### proxySettings (2)

`tag`, `transportLayer`

### stream (19)

`finalmask`, `grpcSettings`, `httpSettings`, `httpupgradeSettings`, `hysteriaSettings`, `kcpSettings`, `masqueSettings`, `method`, `network`, `rawSettings`, `realitySettings`, `security`, `sockopt`, `tcpSettings`, `tlsSettings`, `wsSettings`, `xdriveSettings`, `xhttpSettings`, `xtlsSettings`

### tcpSettings (2)

`acceptProxyProtocol`, `header`

### kcpSettings (11)

`congestion`, `cwndMultiplier`, `downlinkCapacity`, `header`, `maxSendingWindow`, `mtu`, `readBufferSize`, `seed`, `tti`, `uplinkCapacity`, `writeBufferSize`

### wsSettings (7)

`acceptProxyProtocol`, `headers`, `heartbeatPeriod`, `host`, `maxEarlyData`, `path`, `useBrowserForwarding`

### httpSettings (6)

`headers`, `health_check_timeout`, `host`, `method`, `path`, `read_idle_timeout`

### grpcSettings (8)

`authority`, `health_check_timeout`, `idle_timeout`, `initial_windows_size`, `multiMode`, `permit_without_stream`, `serviceName`, `user_agent`

### httpupgradeSettings (4)

`acceptProxyProtocol`, `headers`, `host`, `path`

### xhttpSettings (20)

`downloadSettings`, `headers`, `host`, `keepAlivePeriod`, `mode`, `noGRPCHeader`, `noSSEHeader`, `path`, `scMaxConcurrentPosts`, `scMaxEachPostBytes`, `scMinPostsIntervalMs`, `scStreamUpServerSecs`, `seqKey`, `seqPlacement`, `sessionKey`, `sessionPlacement`, `uplinkChunkSize`, `uplinkDataKey`, `uplinkDataPlacement`, `xmux`

### tlsSettings (19)

`allowInsecure`, `alpn`, `certificates`, `cipherSuites`, `curvePreferences`, `disableSystemRoot`, `echConfigList`, `echServerKeys`, `echSockopt`, `enableSessionResumption`, `fingerprint`, `masterKeyLog`, `maxVersion`, `minVersion`, `pinnedPeerCertSha256`, `rejectUnknownSni`, `serverName`, `useSystemCA`, `verifyPeerCertByName`

### tls-cert (8)

`buildChain`, `certificate`, `certificateFile`, `key`, `keyFile`, `ocspStapling`, `oneTimeLoading`, `usage`

### realitySettings (20)

`dest`, `fingerprint`, `limitFallbackDownload`, `limitFallbackUpload`, `maxClientVer`, `maxTimeDiff`, `minClientVer`, `mldsa65Seed`, `mldsa65Verify`, `password`, `privateKey`, `publicKey`, `serverName`, `serverNames`, `shortId`, `shortIds`, `show`, `spiderX`, `target`, `xver`

### sockopt (20)

`V6Only`, `acceptProxyProtocol`, `addressPortStrategy`, `customSockopt`, `dialerProxy`, `domainStrategy`, `happyEyeballs`, `interface`, `mark`, `tcpFastOpen`, `tcpKeepAliveIdle`, `tcpKeepAliveInterval`, `tcpMaxSeg`, `tcpMptcp`, `tcpUserTimeout`, `tcpWindowClamp`, `tcpcongestion`, `tproxy`, `trustedXForwardedFor`, `v6only`

### in-vless (5)

`clients`, `decryption`, `fallbacks`, `flow`, `users`

### in-vmess (5)

`clients`, `default`, `detour`, `disableInsecureEncryption`, `users`

### in-trojan (3)

`clients`, `fallbacks`, `users`

### in-shadowsocks (8)

`clients`, `email`, `ivCheck`, `level`, `method`, `network`, `password`, `users`

### in-socks (6)

`accounts`, `auth`, `ip`, `udp`, `userLevel`, `users`

### in-http (4)

`accounts`, `allowTransparent`, `userLevel`, `users`

### in-tunnel (10)

`address`, `allowedNetwork`, `followRedirect`, `network`, `port`, `portMap`, `rewriteAddress`, `rewritePort`, `timeout`, `userLevel`

### in-wireguard (4)

`mtu`, `peers`, `secretKey`, `workers`

### client-vless (5)

`email`, `flow`, `id`, `level`, `reverse`

### client-vmess (5)

`alterId`, `email`, `id`, `level`, `security`

### client-trojan (3)

`email`, `level`, `password`

### client-shadowsocks (4)

`email`, `level`, `method`, `password`

### fallback (6)

`alpn`, `dest`, `name`, `path`, `type`, `xver`

### account (3)

`level`, `pass`, `user`

### out-blackhole (1)

`response`

### out-dns (7)

`address`, `network`, `port`, `rewriteAddress`, `rewritePort`, `rules`, `userLevel`

### out-freedom (7)

`domainStrategy`, `firewall`, `fragment`, `noise`, `proxyProtocol`, `redirect`, `userLevel`

### out-loopback (2)

`inboundTag`, `sniffing`

### out-http (1)

`servers`

### out-socks (2)

`servers`, `version`

### out-shadowsocks (1)

`servers`

### out-trojan (1)

`servers`

### out-vless (1)

`vnext`

### out-vmess (1)

`vnext`

### out-wireguard (8)

`address`, `domainStrategy`, `kernelMode`, `mtu`, `peers`, `reserved`, `secretKey`, `workers`

### server-basic (3)

`address`, `port`, `users`

### server-shadowsocks (7)

`address`, `email`, `level`, `method`, `ota`, `password`, `port`

### server-trojan (6)

`address`, `email`, `flow`, `level`, `password`, `port`

### vnext (3)

`address`, `port`, `users`

### user-vless (6)

`email`, `encryption`, `flow`, `id`, `level`, `reverse`

### user-vmess (5)

`alterId`, `email`, `id`, `level`, `security`

### wg-peer (5)

`allowedIPs`, `endpoint`, `keepAlive`, `preSharedKey`, `publicKey`

### geodata (3)

`assets`, `cron`, `outbound`

### geodata-asset (2)

`file`, `url`

### in-hysteria (2)

`users`, `version`

### client-hysteria (3)

`auth`, `email`, `level`

### in-masque (4)

`address`, `clients`, `mtu`, `users`

### client-masque (3)

`email`, `level`, `pass`

### in-tun (11)

`autoOutboundsInterface`, `autoSystemDnsToGateway`, `autoSystemRoutingTable`, `autoSystemWfpBlockLeak`, `desc`, `dns`, `gateway`, `guid`, `mtu`, `name`, `userLevel`

### out-hysteria (3)

`address`, `port`, `version`

### out-masque (3)

`address`, `port`, `remoteDNS`

### hysteriaSettings (4)

`auth`, `masquerade`, `udpIdleTimeout`, `version`

### hysteria-masquerade (8)

`content`, `dir`, `headers`, `insecure`, `rewriteHost`, `statusCode`, `type`, `url`

### masqueSettings (6)

`headers`, `host`, `pass`, `path`, `user`, `warp`

### finalmask (3)

`quicParams`, `tcp`, `udp`

### finalmask-item (2)

`settings`, `type`

### finalmask per-mask settings (v0.27.0, official FinalMask page)

Contexts keyed by (direction, mask type): `fm-tcp-header-custom`
(clients/servers/errors, 2-D) + `fm-tcp-header-item`
(delay/rand/randRange/type/packet), `fm-proxy-protocol` (version),
`fm-fragment` (packets/lengths/delays/maxSplit), `fm-sudoku`
(password/ascii/customTable/customTables/paddingMin/paddingMax),
`fm-filter` (allowedSourceIPs/blockedSourceIPs),
`fm-udp-header-custom` (client/server) + `fm-udp-header-item`
(rand/randRange/type/packet), `fm-mkcp-legacy` (header/value),
`fm-noise` (reset/noise) + `fm-noise-item`
(rand/randRange/type/packet/delay), `fm-salamander`
(password/packetSize), `fm-xdns` (domains/resolvers/extraPoll) +
`fm-xdns-domain` (names/lenLimit/labelLimit/types/edns0/alphabet)
+ `fm-xdns-resolver` (addrs/worker/tlsConfig/quicConfig),
`fm-xicmp` (dgram/ips), `fm-realm`
(url/stunServers/tlsConfig/ipMode/portMapping) +
`fm-realm-port-mapping` (enabled/timeout/lifetime), `fm-udphop`
(mode/interval/remoteIPs/remotePorts).

### quicParams (14)

`bbrProfile`, `brutalDown`, `brutalUp`, `congestion`, `debug`, `disablePathMTUDiscovery`, `initConnectionReceiveWindow`, `initStreamReceiveWindow`, `keepAlivePeriod`, `maxConnectionReceiveWindow`, `maxIdleTimeout`, `maxIncomingStreams`, `maxStreamReceiveWindow`, `udpHop`

### quic-udphop (2)

`interval`, `ports`

### reality-limit (3)

`afterBytes`, `burstBytesPerSec`, `bytesPerSec`

### stats (0)


