# 抗泄漏扩充调研（2026-12-14）

> 范围：只调研、不改代码。只收「仅凭配置文件静态可判定或可疑」的泄漏向量；
> 浏览器 WebRTC 策略、系统 DNS、防火墙 kill-switch 等配置外因素只在能映射到
> 配置字段时收录，并注明误报风险。字段名以官方文档为准（见文末来源），
> 社区/GFW 文献只用于解释向量，不用于定字段名。

## 方法与判定原则

1. **现有覆盖核对**：对 `src/ai_proxy_doctor/*.py` 全部检测代码字符串做了
   grep 盘点（2026-12-14 本机实测），下表「状态」据此标注：
   - ✅ 已有：已有同义检测代码（给出代码名）；
   - ◐ 部分：已有相邻检测，但本行是更细/跨字段的组合判定；
   - ○ 新候选：未见同义代码，建议新增（给出建议代码名）。
2. **意图不可知原则**：分流配置里「国内直连、Apple 直连、局域网直连」是
   合法意图，不是泄漏本身。凡依赖意图的候选一律建议 `info/warn`，
   且文案须写「若你的意图是全局代理则……」，不得报 `error`。
   同理不建议在服务端加 CN 黑洞路由——那是部署策略，不是配置缺陷。
3. **严重度**：`error`=几乎必然泄漏/失效；`warn`=常见意图下泄漏；
   `info`=隐私面扩大或需用户确认意图。
4. **误报风险**列写明合法场景；实现时应把这些场景做成降级/豁免条件。

## A. DNS 明文、detour 与 bootstrap

| # | 候选（建议代码） | 核心 | 配置字段（官方拼写） | 检测逻辑 | 严重度 | 误报风险 | 状态 | 来源 |
|---|---|---|---|---|---|---|---|---|
| A1 | `dns/plaintext` | sing-box | `dns.servers[].type: udp/tcp` 或旧式 `address: 8.8.8.8` | 明文服务器被 rules/final 引用且 detour 非代理出站 | warn | 国内分流故意用明文国内 DNS 且只查国内域名 | ✅ `dns/plaintext`、`dns/plaintext-via-direct` | [sing-box legacy DNS](https://sing-box.sagernet.org/configuration/dns/server/legacy/) |
| A2 | `dns/encrypted-via-direct` | sing-box | `type: https/tls/quic/h3` + `detour: direct类` | 加密 DNS 直连：查询内容不泄漏，但解析器看到真实 IP、且 SNI/目标 IP 暴露在用境外解析器 | info | 国内 DoH（阿里/腾讯）直连是标准分流做法 | ✅ `dns/encrypted-via-direct` | 同上 |
| A3 | `dns/doh-no-detour-default-direct` | sing-box | https/tls 服务器无 `detour`，且 `route.final` 为 direct | 无 detour 时走默认出站；默认直连则境外 DoH 直连（同 A2 但更隐蔽，用户以为已走代理） | warn | 默认出站是 selector 且当前选中代理（静态不可知） | ○ 新候选 | 同上（detour 缺省=默认出站） |
| A4 | `dns/bootstrap-plaintext-foreign` | sing-box/mihomo | sing-box `domain_resolver`/`route.default_domain_resolver`；mihomo `dns.default-nameserver` | bootstrap 解析器是境外明文 IP（如 8.8.8.8:53）：节点域名/DoH 域名查询明文泄漏且易被投毒 | warn | bootstrap 只查一个节点域名、且在境外网络环境 | ◐ 有 `dns/server-bootstrap`、`mihomo/default-nameserver-not-ip`，未判「境外明文」 | [mihomo DNS](https://wiki.metacubex.one/en/config/dns/) |
| A5 | `dns/dhcp-local-final` | sing-box | `type: dhcp/local` | dhcp/local 作 final 或被 catch-all rule 引用：运营商解析器看到全部域名 | error/warn | 仅作国内域名/局域网域名解析 | ✅ `dns/dhcp-leak`、`dns/dhcp-as-final`、`dns/local-resolver` | sing-box legacy DNS |
| A6 | `dns/rule-catchall-to-plaintext` | sing-box | `dns.rules[]` 无域名条件 + `server` 指向明文/dhcp | 首条无条件规则把所有查询送明文，后面的加密规则永远不命中 | warn | 单解析器极简配置（用户知情） | ○ 新候选（现有 `dns/unreachable-rule` 只判不可达，不判泄漏方向） | sing-box legacy DNS |
| A7 | `xray/dns-localhost-server` | Xray | `dns.servers: ["localhost"]` | localhost=系统 DNS，不受 Xray 控制；作唯一/兜底服务器时域名走系统解析器 | warn | 服务端配置、或系统 DNS 已是可信 DoH stub | ○ 新候选 | [Xray DNS](https://xtls.github.io/en/config/dns.html) |
| A8 | `xray/dns-plus-local-bypass` | Xray | `https+local://`、`tcp+local://`、`quic+local://` | `+local` 明确不经路由、Freedom 直连：客户端配置里出现即绕过代理查 DNS | warn | 服务端/旁路由本机使用（官方注明 generally server-side） | ○ 新候选 | Xray DNS |
| A9 | `xray/dns-plaintext-udp` | Xray | `dns.servers` 裸 IP/`tcp://` | 明文 UDP/TCP DNS；且默认经路由——若路由规则未把 53/该 IP 送代理则直连泄漏 | warn | 已有路由规则把 DNS 服务器 IP 送代理出站（需跨段核对） | ◐ 有 `xray/dns-plaintext`，未做「路由是否覆盖该服务器 IP」核对 | Xray DNS |
| A10 | `hysteria2/resolver-plaintext` | Hysteria2 服务端 | `resolver.type: udp/tcp` + `resolver.udp.addr` | 服务端用明文解析客户端请求域名：服务端所在地解析器看到全部目标域名 | info | 服务端在境外、解析器可信 | ✅ `hysteria2/resolver-plaintext`、`resolver-insecure` | [Hysteria2 服务端](https://www.hy2.io/docs/advanced/Full-Server-Config/) |
| A11 | `dns/doh-server-domain-no-hosts` | sing-box/Xray | DoH 地址为域名且无 bootstrap/hosts 映射 | 解析 DoH 域名本身要查 DNS，形成鸡生蛋，可能回落系统 DNS | warn | 系统 DNS 可信或域名在 hosts 里（跨段核对可豁免） | ◐ 有 `dns/server-bootstrap`、`dns/bootstrap-detour-loop` | Xray DNS（hosts 提示） |
| A12 | `mihomo/dns-disabled-system` | mihomo | `dns.enable: false`（或缺省）+ TUN 开启 | 官方：enable=false 用系统 DNS；TUN 下系统 DNS 查询可能不进核心 | warn | 系统 DNS 已指向核心监听或可信 stub | ◐ 有 `mihomo/dns-disabled-fake-ip`、`dns-no-nameserver` | mihomo DNS |

## B. FakeIP 缺口、HTTPS/SVCB/AAAA、ECS 与缓存持久化

| # | 候选 | 核心 | 字段 | 检测逻辑 | 严重度 | 误报风险 | 状态 | 来源 |
|---|---|---|---|---|---|---|---|---|
| B1 | `dns/https-svcb-not-rejected` | sing-box | `dns.rules[].query_type: HTTPS/SVCB` + `action: reject` | FakeIP 模式下未拒绝 HTTPS(65)/SVCB(64)：真实 IP/ECH 配置经 SVCB 返回，绕过 FakeIP 分流、可能直连真实 IP | warn | 非 FakeIP 模式（真实解析）无需拒绝 | ✅ `dns/https-svcb-not-rejected` | sing-box 模板惯例（query_type HTTPS→reject） |
| B2 | `mihomo/disable-qtype-65-missing` | mihomo | nameserver 附加参数 `disable-qtype-65` | fake-ip 模式下 nameserver 未带 `disable-qtype-65`：HTTPS 记录真实答案与 FakeIP 并存 | info | 客户端/浏览器不查 HTTPS 记录 | ○ 新候选 | mihomo DNS（附加参数段） |
| B3 | `dns/aaaa-not-handled` | sing-box | `query_type: AAAA` 规则 / fakeip `inet6_range` / `strategy` | AAAA 未进 FakeIP 也未拒绝：真实 IPv6 返回后可能绕过 IPv4 分流直连 | warn | 双栈全代理且 IPv6 路由完整 | ✅ `dns/aaaa-not-handled`、`fakeip/no-inet6-range` | sing-box legacy DNS |
| B4 | `mihomo/fake-ip-no-range6-ipv6-on` | mihomo | `dns.ipv6: true` + 无 `fake-ip-range6` + TUN 无 inet6 | 开 IPv6 解析却无 FakeIP v6 池/TUN v6 地址：AAAA 真实地址无处路由，易直连或失败回落 | warn | TUN 完整接管 IPv6 且规则覆盖 | ◐ 有 `mihomo/ipv6-mismatch`、`fake-ip-no-range` | mihomo DNS |
| B5 | `dns/client-subnet-*`（ECS） | sing-box | `dns.client_subnet`、服务器级、规则级 `client_subnet` | ECS 把客户端子网告诉上游权威：/32、/128 暴露精确 IP；私网段暴露局域网形态 | warn/info | 故意用 ECS 换 CDN 就近调度（如填运营商大段） | ✅ `dns/client-subnet-present/-too-specific/-private/-invalid` | sing-box legacy DNS；[ECS 隐私研究](https://www.researchgate.net/publication/303913034_Understanding_the_Privacy_Implications_of_ECS) |
| B6 | `mihomo/ecs-param-present` | mihomo | nameserver 附加参数 `ecs=`、`ecs-override=true` | 同 B5，mihomo 写法在 URL 参数里，现有 ECS 检测只覆盖 sing-box/Xray 形态 | warn/info | 同 B5 | ○ 新候选 | mihomo DNS（`#proxy&ecs=1.1.1.1/24&ecs-override=true`） |
| B7 | `xray/dns-client-ip-ecs` | Xray | `dns.clientIp`、服务器级 `clientIP`（注意大小写差异） | ECS 暴露子网（官方自动掩码 /24、/96）；填真实公网 IP 即向解析器声明所在地 | info | 填的是代理出口子网做 CDN 调度 | ◐ 有 `dns-client-ip-invalid` 类校验，未判隐私面 | Xray DNS |
| B8 | `fakeip/store-persistence-privacy` | sing-box/mihomo | sing-box `experimental.cache_file.store_fakeip`（新版 `store_dns`）；mihomo `profile.store-fake-ip` | FakeIP 映射/ DNS 缓存落盘：域名访问历史以映射表形式持久化，设备被查时可还原 | info | 用户需要重启后映射稳定（长连接/局域网共享） | ◐ 有 `experimental/cache-store-fakeip-without-fakeip`，未判隐私面 | sing-box cache_file 字段（本地字段清单核对） |
| B9 | `dns/cache-cross-mode-pollution` | sing-box | `dns.independent_cache`（旧）/ 无独立缓存 + 多服务器分流 | 国内/境外解析结果共用缓存：切换模式或同一域名先后命中不同服务器时，污染/直连答案被复用 | info | 单服务器或策略固定 | ◐ 有 `dns/independent-cache-*`、`disable-cache`、`disable-expire` | sing-box legacy DNS |
| B10 | `xray/dns-serve-stale-never-expire` | Xray | `dns.serveStale: true` + `serveExpiredTTL: 0` | 官方：serveExpiredTTL=0 永不过期——过期（可能被投毒/直连时代）的答案长期复用 | info | 性能优先、解析器可信 | ○ 新候选 | Xray DNS |
| B11 | `fakeip/filter-broad-real-ip` | mihomo/sing-box | mihomo `fake-ip-filter`（blacklist）含 `+.com`/`*` 类宽后缀；sing-box DNS 规则把宽域名集送真实解析 | FakeIP 豁免过宽=大批域名拿真实 IP，域名分流失效、IP 规则误判直连 | warn | whitelist 模式下宽后缀含义相反（须先判 `fake-ip-filter-mode`） | ◐ 有 `mihomo/fake-ip-filter-all-blacklist`，未判宽后缀 | mihomo DNS |
| B12 | `dns/reverse-mapping-off-fakeip` | sing-box | `dns.reverse_mapping` 缺失/false + FakeIP + IP 规则 | 无反向映射时纯 IP 连接无法还原域名，域名规则不命中、落到 IP/final（可能直连） | info | 路由全靠 FakeIP 段+域名规则、无 IP 规则 | ✅ `dns/no-reverse-mapping` | sing-box 字段清单 |

## C. mihomo fallback / policy / respect-rules 组合

| # | 候选 | 核心 | 字段 | 检测逻辑 | 严重度 | 误报风险 | 状态 | 来源 |
|---|---|---|---|---|---|---|---|---|
| C1 | `mihomo/respect-rules-off-foreign-nameserver` | mihomo | `dns.respect-rules: false` + nameserver 为境外 DoH/DoT | DNS 连接不遵守路由规则=直连境外解析器，真实 IP 暴露给解析器、SNI 暴露给路径 | warn | nameserver 是国内 DoH（分流标准做法） | ○ 新候选（现有只有 `respect-rules-no-proxy-server-nameserver`） | mihomo DNS |
| C2 | `mihomo/respect-rules-prefer-h3` | mihomo | `respect-rules: true` + `prefer-h3: true` | 官方明确强烈不建议同用：DoH 走 H3/UDP 可能绕过路由或失败回落 | warn | 实验配置 | ◐ 有 `mihomo/prefer-h3-respect-rules`（疑似已覆盖，标注部分待实现核对） | mihomo DNS |
| C3 | `mihomo/fallback-plaintext-or-direct` | mihomo | `dns.fallback` 为明文 IP 或带 `#DIRECT` | fallback 本应是可信境外解析；明文/直连使「防污染」通道本身泄漏+可投毒 | warn | fallback 是国内可信解析做反向分流 | ○ 新候选 | mihomo DNS |
| C4 | `mihomo/fallback-filter-geoip-off` | mihomo | 有 `fallback` 但 `fallback-filter.geoip: false` 且无 geosite/domain/ipcidr | 过滤全关时 nameserver 的污染答案可能被直接采用，fallback 形同虚设 | info | 用户只用 fallback 做超时备份 | ◐ 有 `fallback-filter-without-fallback`（反向情形） | mihomo DNS |
| C5 | `mihomo/nameserver-policy-plaintext` | mihomo | `nameserver-policy` 值含明文 IP/`system` 且键为宽后缀/geosite:gfw 类 | 本应走可信解析的域名被 policy 送明文/系统 DNS | warn | policy 键是国内域名集、值是国内 DNS（标准） | ○ 新候选（现有只查 ruleset 未定义/值类型） | mihomo DNS |
| C6 | `mihomo/direct-nameserver-system` | mihomo | `direct-nameserver: [system]` | 直连出口域名用系统 DNS：运营商看到全部直连域名（若直连集含敏感域名即泄漏） | info | 直连集=国内域名，系统 DNS=国内解析（常见） | ○ 新候选 | mihomo DNS |
| C7 | `mihomo/proxy-server-nameserver-plaintext` | mihomo | `proxy-server-nameserver` 明文/`system` | 节点域名明文查询：暴露在用哪个节点域名，且可被投毒指向假节点 | warn | 节点是 IP 直连、无域名需解析 | ○ 新候选（现有 `proxy-server-policy-useless` 不判此） | mihomo DNS |
| C8 | `mihomo/nameserver-hash-direct-foreign` | mihomo | nameserver 条目 `#DIRECT` 且主机为境外 DoH | 单条强制直连境外解析器（同 C1 的条目级版本，respect-rules 开了也绕过） | warn | 国内 DoH 带 #DIRECT 是标准写法，须按主机地域判 | ○ 新候选 | mihomo DNS（`#` 附加参数） |
| C9 | `mihomo/fallback-lazy-query-off-double-query` | mihomo | `fallback` 存在 + `fallback-lazy-query: false`（默认） | nameserver 与 fallback 并行双查：同一域名同时暴露给国内+境外解析器 | info | 为速度/防污染故意双查（经典 Clash 行为） | ○ 新候选 | mihomo DNS |
| C10 | `singbox/dns-rule-outbound-any-plaintext` | sing-box | DNS 规则 `outbound: any` → 明文服务器 | 出站自身解析（节点域名等）走明文，暴露节点域名 | warn | any 规则指向国内解析只查国内节点 | ○ 新候选 | sing-box DNS 规则字段 |

## D. IPv6、TUN 与局域网范围

| # | 候选 | 核心 | 字段 | 检测逻辑 | 严重度 | 误报风险 | 状态 | 来源 |
|---|---|---|---|---|---|---|---|---|
| D1 | `wireguard/ipv6-leak` | WireGuard | `AllowedIPs` 只有 `0.0.0.0/0` 无 `::/0` | IPv6 流量不进隧道直连，真实 v6 地址暴露 | warn | 网络无 IPv6 / 故意 v6 直连 | ✅ `wireguard/ipv6-leak`、`ipv4-leak` | 本地 WireGuard 检测 |
| D2 | `mihomo/ipv6-mismatch` | mihomo | 顶层 `ipv6`、`dns.ipv6`、TUN `inet6-address` 三者不一致 | 任一层开/关错位：AAAA 有答案但无路由、或 TUN 接管 v6 但解析不给 v6 后回落 | warn | 纯 v4 环境故意全关（一致则不报） | ✅ `mihomo/ipv6-mismatch` | mihomo DNS/TUN |
| D3 | `tun/no-ipv6-address-auto-route` | sing-box | TUN `address` 只有 v4 + `auto_route: true` | TUN 不接管 IPv6，系统 v6 默认路由直连（经典 IPv6 泄漏） | warn | 设备/网络无 IPv6；或路由层另行封 v6 | ○ 新候选（现有 `tun/no-address` 只判全无） | [sing-box TUN](https://sing-box.sagernet.org/en/docs/configuration/inbound/tun/) |
| D4 | `tun/route-address-v4-only` | sing-box/mihomo | `route_address`/`route-address` 只有 `0.0.0.0/1+128.0.0.0/1` 无 `::/1+8000::/1` | 自定义路由只覆盖 v4，v6 绕过 TUN | warn | 同 D3 | ○ 新候选 | sing-box TUN / [mihomo TUN](https://wiki.metacubex.one/en/config/inbound/tun/) |
| D5 | `tun/route-exclude-too-broad` | sing-box/mihomo/Hysteria2 | `route_exclude_address`/`route-exclude-address`/`tun.route.ipv4Exclude,ipv6Exclude` 含大段公网（如 /8 以下公网段、运营商段） | 排除段过宽=整段公网绕过代理直连；只应排除局域网+节点 IP/32 | warn | 旁路由故意排除国内大段做分流（须 info 降级） | ◐ 有 `mihomo/tun-route-exclude-fakeip`、`hysteria2/tun-no-server-exclude` | 同上；[Hysteria2 客户端](https://www.hy2.io/docs/advanced/Full-Client-Config/) |
| D6 | `tun/dns-mode-disabled` | sing-box | TUN `dns_mode: disabled`（1.14+）或 `auto_route` 开但 dns_mode 非 hijack/native | 官方：disabled 不配系统 DNS 也不劫持 53，应用 DNS 可能走原解析器 | warn | 另有 hijack-dns 路由规则覆盖（跨段核对可豁免） | ○ 新候选 | sing-box TUN（dns_mode/dns_address） |
| D7 | `mihomo/tun-dns-hijack-tcp-missing` | mihomo | `tun.dns-hijack: [any:53]` 无 `tcp://any:53` | 只劫持 UDP 53，TCP 53 查询（大响应/DoT 前身）绕过 | info | 应用只用 UDP 53 | ◐ 有 `mihomo/tun-dns-hijack-udp-only`（疑似已覆盖） | mihomo TUN |
| D8 | `tun/strict-route-off-windows` | sing-box/mihomo | `strict_route: false`/缺失 + `auto_route: true` | Windows 多宿主 DNS 泄漏、Linux 不支持网络不封堵；官方 strict_route 正为防此 | warn | Apple/Android 平台 strict_route 不实现（报了是误报，须平台感知或 info） | ✅ `tun/strict-route-off`、`mihomo/tun-no-strict-route` | sing-box TUN |
| D9 | `route/private-direct-includes-cgnat-public` | sing-box/mihomo | 私网直连规则 CIDR 含 `100.64.0.0/10` 之外公网、或 `ip_is_private` 与宽 CIDR 并存 | 「局域网直连」写宽了把公网段也直连 | info | 运营商 CGNAT 内网服务需直连 | ○ 新候选 | sing-box 路由字段 |
| D10 | `hysteria2/tun-route-ipv6-missing` | Hysteria2 客户端 | `tun.route.ipv4` 有、`ipv6` 缺失/空 | TUN 只代理 v4，v6 直连泄漏（官方示例 ipv6 用 `2000::/3`） | warn | 无 v6 网络 | ◐ 有 `hysteria2/tun-route-invalid`、`tun-no-server-exclude` | Hysteria2 客户端 |

## E. UDP：WebRTC/STUN、QUIC、NTP、APNs、captive portal

| # | 候选 | 核心 | 字段 | 检测逻辑 | 严重度 | 误报风险 | 状态 | 来源 |
|---|---|---|---|---|---|---|---|---|
| E1 | `inbound/http-only-no-udp` | sing-box/Xray/mihomo | 只有 http 入站（无 socks/mixed/TUN） | HTTP 代理不载 UDP：WebRTC STUN、QUIC、DNS-over-UDP 全部绕过代理直连 | warn | 仅给单应用走 TCP 代理、浏览器已禁非代理 UDP（配置外） | ○ 新候选 | [UDP 泄漏说明](https://proxy-gratis.hawxtech.net/blog/udp-leaks-outside-the-tunnel-webrtc-and-quic-on-tcp-proxies) |
| E2 | `outbound/udp-not-supported-final` | sing-box | final/默认出站协议不支持 UDP（如纯 TCP 类）且无 UDP 拒绝规则 | UDP 流量或直连回落或静默失败后应用改直连；应显式 reject UDP 或换支持 UDP 的出站 | warn | 出站实际支持 UDP-over-TCP 类封装（须按协议白名单判） | ○ 新候选 | 同上 |
| E3 | `route/udp-direct-catchall` | sing-box/mihomo/Xray | `network: udp`→direct 的宽规则排在代理规则前；mihomo `NETWORK,UDP,DIRECT` | 全部 UDP 直连=WebRTC/QUIC/STUN 真实 IP 暴露 | warn | 故意 UDP 直连保游戏/通话质量（意图确认型 info） | ○ 新候选 | 同上 |
| E4 | `route/stun-ports-direct` | 通用 | 规则把 3478/5349/19302 UDP 送 direct | STUN 专门用来探真实公网 IP，直连即 WebRTC 泄漏 | warn | 自建 TURN/STUN 在局域网 | ○ 新候选 | 同上（STUN 端口） |
| E5 | `route/quic-443-udp-direct` | 通用 | UDP 443→direct 宽规则 | QUIC/HTTP3 直连：真实 IP+SNI（QUIC Initial 可读）暴露，且与 TCP 代理出口不一致 | warn | 故意 H3 直连提速 | ○ 新候选 | 同上 |
| E6 | `ntp/detour-direct-foreign` | sing-box/mihomo | sing-box `ntp.detour: direct`+境外 `ntp.server`；mihomo `ntp.dialer-proxy` 缺失（默认 DIRECT） | NTP 明文 UDP 直连境外：暴露真实 IP+设备在线规律；且时间同步本身是 Reality/TLS 前置 | info | NTP 服务器是国内/Apple 且直连为标准做法（官方默认 time.apple.com 直连） | ◐ 有 `ntp/detour-undefined`、`mihomo/ntp-*`，未判直连方向 | [mihomo NTP](https://wiki.metacubex.one/en/config/ntp/) |
| E7 | `route/apns-direct-broad-17` | 通用 | `17.0.0.0/8`→direct 或 `*.push.apple.com` 直连且无端口限制 | APNs 直连本身合理（5223/443），但整 /8 直连把全部 Apple 服务（含 iCloud）放直连 | info | 用户故意 Apple 全直连保推送/定位 | ○ 新候选 | [Apple 企业网络](https://support.apple.com/en-us/101555) |
| E8 | `sniffer/skip-apple-push-missing` | mihomo | sniffer 开启但 `skip-domain` 无 `+.push.apple.com` | 嗅探改写 APNs 长连接目标可能断推送；反之 force 嗅探 Apple 域名暴露面扩大（可用性>泄漏，info） | info | 非 Apple 设备环境 | ○ 新候选（现有 `sniffer-force-skip-overlap`） | mihomo 示例配置 |
| E9 | `tun/exclude-captive-portal-missing` | sing-box/mihomo | TUN `exclude_package` 无 `com.android.captiveportallogin`；FakeIP filter 无 captive 域名 | 门户探测被代理/FakeIP 吞掉→系统判无网或探测流量走代理暴露；官方示例默认排除该包 | info | 非 Android / 无门户网络 | ○ 新候选 | sing-box TUN 示例 |
| E10 | `dns/fakeip-captive-apple-domains` | mihomo/sing-box | fake-ip-filter 无 `captive.apple.com` 类、且 Apple 域名进 FakeIP | 门户/连通性探测拿 FakeIP 后行为异常，可能触发系统回落直连探测 | info | Apple 全代理且工作正常 | ○ 新候选 | Apple 企业网络（captive.apple.com） |

## F. 过宽直连、geo 缺口与进程规则

| # | 候选 | 核心 | 字段 | 检测逻辑 | 严重度 | 误报风险 | 状态 | 来源 |
|---|---|---|---|---|---|---|---|---|
| F1 | `route/final-direct` | sing-box/mihomo/Xray | `route.final: direct`；mihomo `MATCH,DIRECT`；Xray 首出站 freedom | 兜底直连：所有未命中规则（新域名、新 App）默认泄漏而非默认代理 | warn | 白名单代理模式（只代理清单内）是合法意图 | ✅ `route/final-direct`、`mihomo/rules-no-match` 相邻 | sing-box 路由 |
| F2 | `route/domain-suffix-direct-too-broad` | 通用 | direct 规则域名后缀为公共后缀级（`.com/.net/.cn`、单段后缀） | 一条规则放行整个 TLD 直连 | warn | `.cn` 直连是部分分流模板的故意写法（info 降级） | ○ 新候选 | 通用规则语义 |
| F3 | `route/ip-cidr-direct-too-broad` | 通用 | direct 的 IP-CIDR 前缀 ≤/8 公网段（非私网） | 大段公网直连，同 D5 的规则层版本 | warn | 国内 IP 段直连模板 | ○ 新候选 | 通用 |
| F4 | `route/geoip-cn-direct-no-geosite` | sing-box/mihomo | 只有 `geoip:cn→direct` 无 geosite 域名规则，且 DNS 为真实解析 | 纯 IP 分流：境外域名解析到国内 CDN IP 被直连、国内域名解析到境外 IP 被代理，域名信息在解析阶段已泄漏 | info | FakeIP 模式下域名规则在连接层仍生效（须结合模式判） | ◐ 有 `route/no-cn-direct`（反向）、`mihomo/geoip-rule-resolves-dns` | [Xray DNS 分流](https://xtls.github.io/en/document/level-1/routing-with-dns.html) |
| F5 | `route/geosite-gfw-only-proxy` | 通用 | 只有 `geosite:gfw→proxy`+final direct | 黑名单模式：未收录的境外域名全部直连泄漏（与 F1 组合判定） | info | 黑名单模式是合法低干扰选择 | ○ 新候选 | 同上 |
| F6 | `geo/rule-set-no-auto-update` | sing-box/mihomo | rule-set/rule-provider 无 `update_interval`/`interval` 或间隔极长 | geo 数据过期：新 IP 段/域名误判直连 | info | 离线/固定配置故意不更新 | ◐ 有 `route/rule-set-update-*`、`mihomo/geo-auto-update-no-interval` | sing-box 路由 |
| F7 | `route/process-direct-browser` | sing-box/mihomo | `process_name`/`PROCESS-NAME` 把浏览器/系统进程送 direct 排在域名规则前 | 整浏览器直连，域名规则全失效 | warn | 故意浏览器直连+其他应用代理 | ○ 新候选（现有只查进程规则平台/空值） | mihomo 规则语义 |
| F8 | `mihomo/find-process-off-with-process-rules` | mihomo | `find-process-mode: off` + 存在 PROCESS-* 规则 | 进程规则永不命中，流量落到后续规则/final（可能直连） | warn | strict 模式由核心自动判断（只报 off） | ◐ 有 `mihomo/find-process-always`（反向） | mihomo 全局字段 |
| F9 | `route/package-exclude-broad` | sing-box | TUN `exclude_package` 含浏览器/大批应用或 `include_package` 过窄 | 被排除应用全部直连（含其 DNS/WebRTC） | info | 分应用代理是合法意图（银行/国内 App 排除常见） | ○ 新候选 | sing-box TUN |
| F10 | `route/rule-order-direct-before-proxy` | 通用 | 宽 direct 规则（私网/geoip-cn）排在具体 proxy 域名规则之前且可覆盖之 | 顺序错误使代理规则不可达（泄漏型不可达，区别于一般 unreachable） | warn | 规则集内部顺序静态不可知（只判显式规则） | ◐ 有 `route/unreachable-rule`、`route/dns-hijack-after-private-direct` | sing-box 路由 |

## G. 嗅探、SNI/ECH、uTLS 与 Reality 参数

| # | 候选 | 核心 | 字段 | 检测逻辑 | 严重度 | 误报风险 | 状态 | 来源 |
|---|---|---|---|---|---|---|---|---|
| G1 | `xray/sniffing-dest-override-missing-quic` | Xray | `sniffing.destOverride` 有 http/tls 无 quic/fakedns | QUIC 流量不嗅探：域名规则不命中，UDP443 落 final；FakeDNS 无 fakedns 项则映射不还原 | warn | 故意不嗅探 QUIC 保性能 | ◐ 有 `xray/sniffing-dest-override`、`sniffing-fakedns-without-pool` | [Xray 入站嗅探](https://raw.githubusercontent.com/XTLS/Xray-docs-next/main/docs/en/config/inbound.md) |
| G2 | `xray/sniffing-route-only-false-ip-dest` | Xray | `sniffing.routeOnly: false` + 透明代理入站 | 嗅探域名替换目标 IP 后重新解析：可能二次 DNS 泄漏/CDN 调度错位；routeOnly=true 只用于路由更稳 | info | SOCKS 入站本就是域名目标，无此问题 | ○ 新候选（现有 `sniffing-route-only-*` 查组合合法性） | 同上 |
| G3 | `xray/sniffing-metadata-only-no-domain` | Xray | `sniffing.metadataOnly: true` 且 destOverride 含 tls/http | 官方：metadataOnly 时除 fakedns 外嗅探器不启动，tls/http 嗅探实际失效→域名规则不命中 | warn | 只用 fakedns 还原域名 | ◐ 有 `sniffing-metadata-only-override` | 同上 |
| G4 | `mihomo/sniffer-override-destination-off` | mihomo | `sniffer.override-destination: false` + redir-host + 域名规则 | 嗅探到域名不覆盖目标，规则仍按 IP 判，可能直连 | info | fake-ip 模式下目标本就是域名映射 | ○ 新候选 | [mihomo 示例](https://wiki.metacubex.one/en/example/conf/) |
| G5 | `tls/ech-enabled-gfw-block-risk` | sing-box | `tls.ech.enabled: true` + 直连出站 | ECH 隐藏 SNI 但部分地区直接阻断 ECH/ESNI 握手（文献：2020 起阻断 ESNI）；直连 ECH 可能整站不可达后回落 | info | 境外网络/代理内 ECH 无此问题（只报直连） | ◐ 有 `tls/ech-*` 合法性检查，未判部署风险 | [DNEye 研究](https://www3.cs.stonybrook.edu/~mikepo/papers/dneye.pam22.pdf) |
| G6 | `tls/disable-sni-direct` | sing-box/mihomo | `tls.disable_sni: true` / mihomo `disable-sni` | 无 SNI 直连易被中间盒按异常 TLS 处理/阻断，且与真实浏览器指纹不一致 | info | 代理内层 TLS 关 SNI 是常见配置 | ◐ 有 `tls/disable-sni-with-server-name` | sing-box TLS 字段 |
| G7 | `tls/utls-fingerprint-rare` | sing-box/Xray/mihomo | `tls.utls.fingerprint` / Xray `fingerprint` / mihomo `client-fingerprint` 为冷门值（非 chrome/firefox/safari 类） | uTLS 指纹与宣称的浏览器不一致/过于罕见，成为 DPI 特征 | info | 故意用 randomized 类指纹 | ◐ 有 `tls/utls-fingerprint-unknown`、`xray/reality-no-fingerprint`、`mihomo/proxy-reality-no-fingerprint` | Xray Reality 字段 |
| G8 | `reality/server-name-implausible` | sing-box/Xray/mihomo | Reality `server_name`/`serverName(s)` 为被墙域名、CDN 大站、与节点 IP 地理明显不符的域名（如 archive.org 类） | 借用域名须真实可达且地理合理，否则 SNI 与 IP 不一致被识别/阻断 | warn | 静态只能查已知坏名单，地理判断需外部数据（只做名单版） | ◐ 有 `outbound/reality-no-server-name`、`xray/reality-no-server-names` | Xray Reality 字段 |
| G9 | `reality/short-id-empty-or-shared` | 通用 | `short_id`/`shortId(s)` 为空或全零 | 空 shortId 降低 Reality 鉴别强度、更易被主动探测区分 | info | 服务端故意允许空 shortId 兼容旧客户端 | ◐ 有 `tls/reality-no-short-id`、`xray/reality-no-short-ids` | 同上 |
| G10 | `hysteria2/sniff-rewrite-domain` | Hysteria2 服务端 | `sniff.enable: true` + `sniff.rewriteDomain: true` | 服务端嗅探并改写域名后重新解析：目标域名暴露给服务端解析器（与 A10 叠加） | info | 服务端自有可信解析、为 ACL 分流需要 | ✅ `hysteria2/sniff-rewrite-domain`、`sniff-all-ports` | Hysteria2 服务端 |

## H. 跨段组合与其它

| # | 候选 | 核心 | 字段 | 检测逻辑 | 严重度 | 误报风险 | 状态 | 来源 |
|---|---|---|---|---|---|---|---|---|
| H1 | `clash/global-dns-via-direct` | sing-box | clash_mode Global 规则→direct 类 DNS | 全局模式下 DNS 仍直连解析=模式切换泄漏 | warn | Global 只切路由不切 DNS 的故意设计 | ✅ `clash/global-dns-via-direct`、`clash/direct-dns-via-proxy` | sing-box clash 模式 |
| H2 | `dns/final-plaintext-foreign` | sing-box | `dns.final` 指向境外明文服务器 | 未命中规则的查询（新域名）默认明文境外解析，兼具泄漏+投毒 | warn | final 是国内明文（降 info） | ○ 新候选（现有 `dns/no-final`、`final-special-server`） | sing-box legacy DNS |
| H3 | `outbound/server-domain-resolved-plaintext` | sing-box/Xray | 节点 `server` 为域名 + bootstrap/default 解析器明文或系统 | 节点域名查询泄漏在用节点（A4/C7 的 sing-box/Xray 版跨段判定） | warn | 节点域名是公开机场域名、不敏感 | ◐ 有 `outbound/bootstrap-dns` | Xray DNS |
| H4 | `route/rule-set-download-direct` | sing-box/mihomo | rule-set `download_detour: direct` / rule-provider `proxy: DIRECT` 且 URL 为境外 | 规则集下载直连：暴露在用代理规则、且可被投毒篡改分流 | warn | 规则集在国内 CDN | ◐ 有 `route/rule-set-no-download-detour`、`rule-set-url-not-https` | sing-box 路由 |
| H5 | `mihomo/provider-url-direct-foreign` | mihomo | proxy-provider `url` 境外 https + `proxy: DIRECT`/缺省直连 | 订阅下载直连暴露订阅地址与真实 IP 关联 | info | 订阅服务商要求直连更新 | ◐ 有 `mihomo/provider-url-plaintext` | mihomo provider 字段 |
| H6 | `dns/hosts-hardcoded-stale-ip` | 通用 | `hosts`/`dns.hosts` 硬编码公网 IP 映射 | 硬编码 IP 过期后连到错误/被回收 IP，且绕过域名分流与证书校验预期 | info | hosts 映射 DoH/节点域名做 bootstrap（合法且推荐，须豁免已知用途） | ◐ 有 `dns/hosts-*`、`mihomo/hosts-*` 合法性检查 | Xray DNS（hosts） |
| H7 | `inbound/set-system-proxy-no-tun` | sing-box | `set_system_proxy: true` 且无 TUN | 系统代理只覆盖守规矩的应用；不读系统代理的应用、UDP、WebRTC 全部直连 | info | 桌面端故意只代理浏览器 | ◐ 有 `inbound/set-system-proxy` | sing-box 客户端手册 |
| H8 | `xray/dns-outbound-unrouted` | Xray | dns outbound 存在但路由无 53→dns 规则 | 劫持链断裂：应用 DNS 不进内置模块，走系统/直连 | warn | 另有 dokodemo/tunnel 暴露 53 | ✅ `xray/dns-outbound-unrouted` | Xray DNS |

## 统计与优先级建议

- 本表共 **82** 条候选：✅ 已有 15 条、◐ 部分覆盖 31 条、
  ○ 新候选 36 条（按上表逐行机械计数，◐ 中 C2/D7 疑似已覆盖，
  实现前需读代码确认触发条件再定级）。
- **第一批（高价值、低误报）**：A3、A6、A8、C1、C3、C7、D3、D4、
  E1、E3、F2、F3、F8、G1、H2——触发条件纯静态、合法场景少。
- **第二批（需意图降级文案）**：C5、C6、C9、E6、E7、F5、F7、F9、
  B8、B11——一律 info/warn + 「若意图是……」文案。
- **第三批（需跨段核对）**：A9、D6、F4、F10、H3——要把 DNS 段、
  路由段、入站段拼起来判，误报控制靠豁免条件。
- **不做**：服务端 CN 黑洞类建议（部署策略非缺陷）；依赖外部地理
  数据的 Reality 域名地理判定（G8 只做已知坏名单）；浏览器/系统层
  WebRTC 策略（配置外，只在 E1/E3 映射到入站/规则时提示）。

## 来源

官方文档（字段名依据，2026-12-14 查阅）：

- sing-box TUN：https://sing-box.sagernet.org/en/docs/configuration/inbound/tun/
- sing-box 旧式 DNS 服务器：https://sing-box.sagernet.org/configuration/dns/server/legacy/
- sing-box 路由：https://sing-box.sagernet.org/configuration/route/
- mihomo DNS：https://wiki.metacubex.one/en/config/dns/
- mihomo TUN：https://wiki.metacubex.one/en/config/inbound/tun/
- mihomo NTP：https://wiki.metacubex.one/en/config/ntp/
- Xray 内置 DNS：https://xtls.github.io/en/config/dns.html
- Xray 入站嗅探：https://raw.githubusercontent.com/XTLS/Xray-docs-next/main/docs/en/config/inbound.md
- Hysteria2 服务端全字段：https://www.hy2.io/docs/advanced/Full-Server-Config/
  （v2.hysteria.network 的镜像域名，字段与官方一致）
- Hysteria2 客户端全字段：https://www.hy2.io/docs/advanced/Full-Client-Config/

社区/文献（向量解释）：

- ECS 隐私研究：https://www.researchgate.net/publication/303913034_Understanding_the_Privacy_Implications_of_ECS
- DNEye（DoH/DoT/ESNI 阻断测量）：https://www3.cs.stonybrook.edu/~mikepo/papers/dneye.pam22.pdf
- Apple 企业网络端口/APNs：https://support.apple.com/en-us/101555
- UDP/WebRTC/QUIC 泄漏说明：https://proxy-gratis.hawxtech.net/blog/udp-leaks-outside-the-tunnel-webrtc-and-quic-on-tcp-proxies
