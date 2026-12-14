# Xray-core field inventory

Built from the official Xray documentation (https://xtls.github.io/en/config/ and its per-module pages: log, api, dns, routing, policy, inbound, outbound, transport, TLS, REALITY, sockopt, fakedns; verified 2026-12-14) plus the config shapes in XTLS/Xray-examples. Both config eras are inventoried as aliases (network/method, dest/target, publicKey/password, clients/users, dokodemo-door/tunnel, tcpSettings/rawSettings, loglevel/logLevel).

## Counts

- Contexts (documented objects): **71**
- Field entries across contexts: **420**
- Unique field names: **284**
- Executable field specs (type/range/enum/required): **255 rows, 254 distinct codes**
- Cross-field / security checks: **92**
- Unknown-field checks (one per context, INFO): **70**
- Original hand-written Xray checks (cores.py): **16**
- **Total xray/* codes: 432**

## How the inventory becomes checks

- `src/proxy_doctor/xray_checks.py` holds `ALLOWLISTS` (this inventory), `FIELD_SPECS` (one row per checked field: context, field, code, severity, validator kind, enum/range params, en + 简体中文 titles) and `CROSS_CATALOG` (cross-field, security and deprecated checks with full bilingual text).
- Validators cover enums, booleans, integer ranges, ports and port ranges, UUIDs, 32-byte base64 keys, REALITY shortIds, IPs/CIDRs, host:port, URLs, paths, durations, x.y.z versions, weak/placeholder credentials and required fields (required only fires when the parent object is present, so stub configs stay clean).
- Unknown fields are INFO only (typo hint, never an error), so fields from a newer Xray than the docs snapshot do not break CI.
- Semantics that could not be verified from the docs (e.g. XHTTP downloadSettings matching, tcpcongestion names, sc* range strings) are INFO severity.
- Beginner text in `present.py` is generated from the catalog by `scripts/generate_xray_present.py`; do not edit the generated block by hand.
- Legit sample corpus: `examples/samples/xray-*.json` (0 errors, enforced by tests/test_xray_checks.py).

## Fields by context

### top (17)

`env`, `log`, `api`, `dns`, `routing`, `policy`, `inbounds`, `outbounds`, `stats`, `fakedns`, `metrics`, `observatory`, `burstObservatory`, `geodata`, `version`, `reverse`, `transport`

### log (6)

`access`, `error`, `logLevel`, `loglevel`, `dnsLog`, `maskAddress`

### api (3)

`tag`, `listen`, `services`

### dns (14)

`hosts`, `servers`, `clientIp`, `clientIP`, `queryStrategy`, `disableCache`, `serveStale`, `serveExpiredTTL`, `disableFallback`, `disableFallbackIfMatch`, `enableParallelQuery`, `useSystemHosts`, `tag`, `script`

### dns-server (11)

`address`, `port`, `domains`, `expectedIPs`, `expectIPs`, `unexpectedIPs`, `skipFallback`, `queryStrategy`, `clientIP`, `clientIp`, `finalQuery`

### routing (4)

`domainStrategy`, `rules`, `balancers`, `script`

### rule (20)

`type`, `domain`, `ip`, `port`, `sourcePort`, `localPort`, `network`, `sourceIP`, `source`, `localIP`, `user`, `vlessRoute`, `inboundTag`, `protocol`, `attrs`, `process`, `outboundTag`, `balancerTag`, `ruleTag`, `webhook`

### balancer (4)

`tag`, `selector`, `strategy`, `fallbackTag`

### balancer-strategy (2)

`type`, `settings`

### policy (2)

`levels`, `system`

### policy-level (8)

`handshake`, `connIdle`, `uplinkOnly`, `downlinkOnly`, `statsUserUplink`, `statsUserDownlink`, `statsUserOnline`, `bufferSize`

### policy-system (4)

`statsInboundUplink`, `statsInboundDownlink`, `statsOutboundUplink`, `statsOutboundDownlink`

### fakedns-pool (2)

`ipPool`, `poolSize`

### metrics (2)

`tag`, `listen`

### observatory (4)

`subjectSelector`, `probeURL`, `probeInterval`, `enableConcurrency`

### burst (2)

`subjectSelector`, `pingConfig`

### burst-ping (4)

`destination`, `interval`, `sampling`, `timeout`

### reverse (2)

`bridges`, `portals`

### reverse-endpoint (2)

`tag`, `domain`

### version (2)

`min`, `max`

### inbound (8)

`listen`, `port`, `protocol`, `settings`, `streamSettings`, `tag`, `sniffing`, `allocate`

### allocate (3)

`strategy`, `refresh`, `concurrency`

### sniffing (6)

`enabled`, `destOverride`, `metadataOnly`, `domainsExcluded`, `ipsExcluded`, `routeOnly`

### outbound (8)

`sendThrough`, `protocol`, `settings`, `tag`, `streamSettings`, `mux`, `proxySettings`, `targetStrategy`

### mux (4)

`enabled`, `concurrency`, `xudpConcurrency`, `xudpProxyUDP443`

### proxySettings (2)

`tag`, `transportLayer`

### stream (19)

`network`, `method`, `security`, `tcpSettings`, `rawSettings`, `kcpSettings`, `wsSettings`, `httpSettings`, `grpcSettings`, `httpupgradeSettings`, `xhttpSettings`, `hysteriaSettings`, `masqueSettings`, `xdriveSettings`, `tlsSettings`, `realitySettings`, `xtlsSettings`, `sockopt`, `finalmask`

### tcpSettings (2)

`acceptProxyProtocol`, `header`

### kcpSettings (9)

`mtu`, `tti`, `uplinkCapacity`, `downlinkCapacity`, `congestion`, `readBufferSize`, `writeBufferSize`, `seed`, `header`

### wsSettings (7)

`acceptProxyProtocol`, `path`, `host`, `headers`, `maxEarlyData`, `useBrowserForwarding`, `heartbeatPeriod`

### httpSettings (6)

`host`, `path`, `read_idle_timeout`, `health_check_timeout`, `method`, `headers`

### grpcSettings (8)

`serviceName`, `multiMode`, `idle_timeout`, `health_check_timeout`, `permit_without_stream`, `initial_windows_size`, `authority`, `user_agent`

### httpupgradeSettings (4)

`acceptProxyProtocol`, `path`, `host`, `headers`

### xhttpSettings (20)

`host`, `path`, `mode`, `headers`, `scMaxEachPostBytes`, `scMaxConcurrentPosts`, `scMinPostsIntervalMs`, `scStreamUpServerSecs`, `xmux`, `downloadSettings`, `noGRPCHeader`, `noSSEHeader`, `keepAlivePeriod`, `sessionPlacement`, `sessionKey`, `seqPlacement`, `seqKey`, `uplinkDataPlacement`, `uplinkDataKey`, `uplinkChunkSize`

### tlsSettings (19)

`serverName`, `verifyPeerCertByName`, `rejectUnknownSni`, `allowInsecure`, `alpn`, `minVersion`, `maxVersion`, `cipherSuites`, `certificates`, `useSystemCA`, `disableSystemRoot`, `enableSessionResumption`, `fingerprint`, `pinnedPeerCertSha256`, `curvePreferences`, `masterKeyLog`, `echServerKeys`, `echConfigList`, `echSockopt`

### tls-cert (8)

`ocspStapling`, `oneTimeLoading`, `usage`, `buildChain`, `certificateFile`, `keyFile`, `certificate`, `key`

### realitySettings (20)

`show`, `dest`, `target`, `xver`, `serverNames`, `privateKey`, `minClientVer`, `maxClientVer`, `maxTimeDiff`, `shortIds`, `mldsa65Seed`, `limitFallbackUpload`, `limitFallbackDownload`, `serverName`, `fingerprint`, `publicKey`, `password`, `shortId`, `mldsa65Verify`, `spiderX`

### sockopt (20)

`mark`, `tcpMaxSeg`, `tcpFastOpen`, `tproxy`, `domainStrategy`, `dialerProxy`, `acceptProxyProtocol`, `trustedXForwardedFor`, `tcpKeepAliveInterval`, `tcpKeepAliveIdle`, `tcpUserTimeout`, `tcpcongestion`, `interface`, `V6Only`, `v6only`, `tcpWindowClamp`, `tcpMptcp`, `addressPortStrategy`, `customSockopt`, `happyEyeballs`

### in-vless (5)

`clients`, `users`, `decryption`, `fallbacks`, `flow`

### in-vmess (5)

`clients`, `users`, `default`, `detour`, `disableInsecureEncryption`

### in-trojan (3)

`clients`, `users`, `fallbacks`

### in-shadowsocks (6)

`method`, `password`, `network`, `clients`, `users`, `ivCheck`

### in-socks (5)

`auth`, `accounts`, `udp`, `ip`, `userLevel`

### in-http (3)

`accounts`, `allowTransparent`, `userLevel`

### in-tunnel (8)

`address`, `port`, `network`, `timeout`, `followRedirect`, `userLevel`, `rewriteAddress`, `rewritePort`

### in-wireguard (4)

`secretKey`, `peers`, `mtu`, `workers`

### client-vless (5)

`id`, `flow`, `email`, `level`, `reverse`

### client-vmess (5)

`id`, `alterId`, `email`, `level`, `security`

### client-trojan (3)

`password`, `email`, `level`

### client-shadowsocks (4)

`method`, `password`, `email`, `level`

### fallback (6)

`name`, `alpn`, `path`, `dest`, `xver`, `type`

### account (3)

`user`, `pass`, `level`

### out-blackhole (1)

`response`

### out-dns (7)

`network`, `address`, `port`, `rewriteAddress`, `rewritePort`, `userLevel`, `rules`

### out-freedom (7)

`domainStrategy`, `redirect`, `userLevel`, `fragment`, `noise`, `firewall`, `proxyProtocol`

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

`secretKey`, `address`, `peers`, `mtu`, `workers`, `reserved`, `kernelMode`, `domainStrategy`

### server-basic (3)

`address`, `port`, `users`

### server-shadowsocks (7)

`address`, `port`, `method`, `password`, `level`, `ota`, `email`

### server-trojan (6)

`address`, `port`, `password`, `level`, `email`, `flow`

### vnext (3)

`address`, `port`, `users`

### user-vless (6)

`id`, `encryption`, `flow`, `level`, `email`, `reverse`

### user-vmess (5)

`id`, `alterId`, `security`, `level`, `email`

### wg-peer (5)

`publicKey`, `preSharedKey`, `allowedIPs`, `endpoint`, `keepAlive`

### stats (0)

(empty object; any field is unknown)

