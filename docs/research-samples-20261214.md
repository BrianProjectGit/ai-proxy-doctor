# ai-proxy-doctor 样本与检查扩展调研（2026-12-14）

> 目的：Chief 指出当前 215 条检查太少（sing-box 113、Hysteria2 32、WireGuard 21、TUIC 18、Xray 16、mihomo 15）。本文件汇总官方字段清单、样本配置来源、野外误配与候选新检查，作为扩充依据。仅调研，未改代码。示例全部脱敏（`example.com`、占位 UUID/密码），不含真实节点、订阅或凭据。
>
> 候选新检查数量：mihomo 80、Xray 65、sing-box 36、Hysteria2 33、TUIC 32、WireGuard 34、Shadowsocks 22、V2Ray/VMess/VLESS 24，合计 326 条候选。落地原则：先做引用完整性与确定性错误（误报最低），再做组合兼容性、顺序语义，最后启发式风险（多为 warn/info）。每条检查须标注适用格式（原生服务端/原生客户端/mihomo/sing-box/分享链接），避免字段名跨格式误报；区分「当前版本非法 / 已弃用 / 合法但危险」。

---

## 1. mihomo / Clash.Meta（现 15 条，候选 +80）

官方主源：快速配置 https://wiki.metacubex.one/en/example/conf/ ；通用 https://wiki.metacubex.one/en/config/general/ ；DNS https://wiki.metacubex.one/en/config/dns/ ；proxy-providers https://wiki.metacubex.one/en/config/proxy-providers/ ；TUN https://wiki.metacubex.one/en/config/inbound/listeners/tun/

### 1.1 字段清单（按段）

- **general**：`mode: rule|global|direct`、`log-level`、`ipv6`；入站 `port/socks-port/mixed-port/redir-port/tproxy-port`；`allow-lan`、`bind-address`、`lan-allowed-ips`（默认全网）、`lan-disallowed-ips`、`authentication`、`skip-auth-prefixes`；`find-process-mode`、`unified-delay`、`tcp-concurrent`、`keep-alive-*`、`interface-name`、`routing-mark`；控制面 `external-controller/secret/external-controller-cors/external-controller-unix/pipe/tls/external-doh-server`（Unix/Pipe/DoH 不校验 secret）、`external-ui*`；`profile.store-selected/store-fake-ip`、`geodata-mode/loader`、`geo-auto-update/interval`、`geox-url{geoip,geosite,mmdb,asn}`；`tls{certificate,private-key,ech-key}`；根级 `global-client-fingerprint` 已弃用（改每节点 `client-fingerprint`）。
- **dns**：`enable/listen/ipv6/cache-algorithm/prefer-h3/use-hosts/use-system-hosts/respect-rules`；`enhanced-mode: fake-ip|redir-host`（默认 redir-host）、`fake-ip-range/range6/ttl/filter-mode/filter`；`default-nameserver`（必须 IP）、`nameserver/fallback/fallback-filter/fallback-lazy-query/nameserver-policy/proxy-server-nameserver(+policy)/direct-nameserver(+follow-policy)`；nameserver URL `#` 参数（`#proxy`、`#RULES`、ecs、跳过校验等）。硬约束：`respect-rules: true` 必须配 `proxy-server-nameserver`，且强烈不建议与 `prefer-h3` 同用。
- **tun**：`enable/stack: system|gvisor|mixed/dns-hijack/auto-route/auto-redirect/auto-detect-interface`；listener 形式另有 `dns-mode/mtu/inet4-address/inet6-address/strict-route/include-uid/package` 等。
- **sniffer**：`enable/sniff{HTTP/TLS/QUIC: ports, override-destination}/skip-domain`，社区扩展 `force-dns-mapping/parse-pure-ip/force-domain` 等需按版本核对。
- **proxies**：通用 `name/type/server/port/udp/dialer-proxy/interface-name/routing-mark/ip-version/tfo/mptcp`；类型 ss/ssr/vmess/vless/trojan/snell/http/socks5/hysteria/hysteria2/tuic/wireguard/ssh/direct/reject/anytls 等（原版 Clash 不认 vless/hy2/tuic/wg/anytls 与 SS2022）；TLS 类 `tls/servername/skip-cert-verify/alpn/client-fingerprint/fingerprint/reality-opts/flow`；各协议特有字段见官方 proxies 页。
- **proxy-groups**：`select/url-test/fallback/load-balance`（旧 `relay` 新版可能已移除，改 `dialer-proxy`）；`proxies/use/include-all*/filter/exclude-filter/exclude-type/icon/hidden/disable-udp/default-selected`；健康检查 `url/interval/tolerance/timeout/lazy/expected-status/max-failed-times`。
- **rules**：自上而下首命中；`DOMAIN*/GEOSITE/IP-CIDR*/GEOIP/IP-ASN/PROCESS-*/DST-PORT/NETWORK/IN-TYPE/UID/RULE-SET/AND/OR/NOT/SUB-RULE/MATCH`；内置策略 `DIRECT/REJECT/REJECT-DROP/PASS`。来源 https://github.com/metacubex/meta-docs/blob/HEAD/docs/config/rules/index.en.md
- **rule-providers**：`type: http|file|inline`、`behavior: domain|ipcidr|classical`、`format: yaml|text|mrs`（mrs 仅 domain/ipcidr）、`url/path/interval/proxy/header/payload/size-limit`，YAML 锚点复用。
- **proxy-providers**：`type/url/path/interval/proxy/size-limit/header/filter/exclude-filter/payload`、`health-check{enable,url,interval,timeout,lazy,expected-status}`、`override{additional-prefix/suffix,proxy-name,tfo,udp,skip-cert-verify,dialer-proxy,client-fingerprint,override-expr}`。
- **listeners/tunnels/hosts**：命名入站（含服务端型 ss/vmess/vless/trojan/hy2/tuic/anytls）、`tunnels` 转发、`hosts` 静态映射、`ntp/experimental`（版本差异大，只报 info）。

### 1.2 样本来源（URL）

- https://wiki.metacubex.one/en/example/conf/ （官方 GEOSITE 版 + RULE-SET/mrs 版）
- https://wiki.metacubex.one/en/config/dns/ 、https://wiki.metacubex.one/en/config/proxy-providers/
- https://gist.github.com/liuran001/5ca84f7def53c70b554d3f765ff86a33 、https://gist.github.com/HydrangeaPurple/ec91f9eb1f28e0646646e614106f6943 （懒人配置，注意时效）
- https://clashjiaocheng.com/en/docs/handbook/quick-config.html 、https://github.com/cg-spring/clash-mihomo-config/blob/HEAD/README_EN.md
- https://blog.e.show/posts/mihomo-config-anatomy/ 、https://clash-dev.com/zh-CN/troubleshooting.html

### 1.3 野外高频误配（Top）

引用断裂（组引用已删节点整份加载失败）；MATCH 不在最后；IP 规则无 `no-resolve` 排域名规则前触发本地解析泄漏；TUN+fake-ip-filter 缺 NTP/STUN/局域网后缀；DNS 死循环（respect-rules 无 proxy-server-nameserver）；default-nameserver 写域名；控制面 `0.0.0.0:9090` 空 secret+CORS `*`；allow-lan 开放代理；dns.listen 对外开放；地区组 filter 正则误伤、信息节点污染 url-test；url-test 无 tolerance/interval 过小；节点字段与内核版本不匹配（global-client-fingerprint/relay 残留）；skip-cert-verify 批量 override；UDP 缺失或强开；provider path 冲突/越界；IPv6 半开；geox-url 失效；YAML Tab/锚点/正则未加引号/组名逗号冲突。

### 1.4 候选新检查（80 条，字段 — 失败模式 — 严重度）

general/安全：1 mode 非法值 error；2 mode global 无 GLOBAL 组 error；3 mode direct 却配完整分流 warn；4 无任何入站 warn；5 mixed-port 与 port/socks-port 冲突 error；6 端口越界/特权 error；7 allow-lan 无认证全网 error；8 skip-auth-prefixes 含 0.0.0.0/0 error；9 authentication 示例弱口令 warn；10 external-controller 全网空 secret error；11 secret 占位/过短 warn；12 CORS * + 私网 + 无 secret error；13 external-doh/unix/pipe 不校验 secret warn；14 global-client-fingerprint 残留 warn；15 log-level debug 长期 info；16 find-process-mode off 却有 PROCESS 规则 warn；17 interface-name 不存在 error；18 geodata-mode 与文件后缀不匹配 error；19 有 GEO 规则无更新源 info；20 geo-update-interval 过小 info。

dns：21 dns.enable false 却开 TUN/fake-ip warn；22 enhanced-mode 缺失默认 redir-host info；23 fake-ip-range 与 LAN/TUN 重叠 error；24 fake-ip-filter 缺局域网后缀 warn；25 filter=["*"] blacklist 失效 warn；26 whitelist 过窄 warn；27 rule 模式语法错/无 MATCH error；28 default-nameserver 含域名 error；29 nameserver 空 error；30 nameserver 全明文境外 warn；31 respect-rules 无 proxy-server-nameserver error；32 respect-rules+prefer-h3 warn；33 nameserver #引用不存在组 error；34 proxy-server-nameserver-policy 无主字段 info；35 direct-nameserver-follow-policy 无主字段 info；36 fallback-filter 地区不符 info；37 dns.listen 0.0.0.0:53 warn；38 顶层 ipv6 与 dns.ipv6 不一致 warn；39 nameserver-policy 引用不存在 rule-set warn。

tun/sniffer/listeners：40 tun 开 dns 关无 hijack warn；41 dns-hijack 缺 53 warn；42 stack 非法 error；43 auto-route false 无手动路由 warn；44 TUN 与 redir/tproxy 双劫持 warn；45 sniffer 关且纯 IP 规则多 info；46 sniffer override-destination 全局误开 info；47 listeners 重名/端口冲突 error；48 listeners.proxy 引用不存在 error；49 服务端 listener 弱密码无 TLS warn；50 tunnels 引用不存在 error。

proxies/groups：51 节点重名/与组重名 error；52 缺 type/server/port error；53 旧内核不支持类型 warn；54 skip-cert-verify warn；55 Reality 缺 public-key/servername/fingerprint error；56 flow 非法或非 VLESS error；57 SS 弱 cipher/2022 密码长度 warn/error；58 dialer-proxy 不存在/成环 error；59 组全空 error；60 组引用不存在 error；61 组循环引用 error；62 filter 正则非法 error；63 健康检查缺 url/interval warn；64 url-test 无 tolerance info；65 relay 组已移除 warn；66 disable-udp 与 UDP 规则冲突 warn。

rules/providers：67 无 MATCH warn；68 MATCH 不在最后 error；69 规则策略不存在 error；70 RULE-SET 未定义 error/未引用 info；71 IP 规则无 no-resolve 排前 warn；72 DOMAIN-KEYWORD 过宽 warn；73 逻辑规则括号/内含 MATCH error；74 SUB-RULE 未定义 error；75 mrs+classical 不支持 error；76 provider path 重复/越界 error；77 proxy-provider http 无 url error；78 interval 过小 info；79 provider.proxy 依赖自身组死循环 error；80 override 全量 skip-cert-verify/udp warn。

---

## 2. Xray-core（现 16 条，候选 +65）

官方：https://xtls.github.io/en/config/ （文档跟踪最新版，可能含预发布字段）；REALITY https://xtls.github.io/en/config/transports/reality.html ；传输 https://xtls.github.io/en/config/transport.html ；DNS https://xtls.github.io/en/config/dns.html ；routing https://xtls.github.io/en/config/routing.html

### 2.1 字段清单

- **顶层**：`env/log/api/dns/routing/policy/inbounds/outbounds/stats/fakedns/metrics/observatory/burstObservatory/geodata/version{min,max}`，支持多文件拆分。
- **Inbound**：通用 `listen/port/protocol/settings/tag/sniffing{enabled,destOverride,metadataOnly,routeOnly,domainsExcluded}/streamSettings/allocate`；协议 tunnel/http/shadowsocks/socks/trojan/vless/vmess/wireguard/hysteria/masque/tun；VLESS `clients[]{id,flow,email,level}/decryption/fallbacks[]/reverse`，flow 仅空或 `xtls-rprx-vision`。官方：`security: none` 时 VLESS/Trojan 只能连私网。
- **Outbound**：通用 `sendThrough/protocol/settings/tag/streamSettings/targetStrategy/mux/proxySettings`；`outbounds[0]` 为默认出口；协议 blackhole/dns/freedom/http/loopback/shadowsocks/socks/trojan/vless/vmess/wireguard/hysteria/masque；freedom `domainStrategy/redirect/fragment/noises`；dns outbound 只处理明文 DNS。`targetStrategy`（目标解析）≠ `sockopt.domainStrategy`（服务器域名解析）。
- **streamSettings**：`method: raw|xhttp|grpc|websocket|httpupgrade|mkcp|hysteria|masque` + 各 `*Settings`；`security: none|tls|reality`；`sockopt/finalmask`。兼容性：REALITY 仅 raw/xhttp/grpc；MASQUE 必须 TLS。REALITY 服务端 `target/xver/serverNames/privateKey/shortIds/mldsa65Seed/limitFallback*`，客户端 `serverName/fingerprint/password(公钥)/shortId/spiderX`，未认证流量转发 target，目标应支持 TLS1.3+H2、非跳转。TLS `serverName/verifyPeerCertByName/rejectUnknownSni/alpn/minVersion/maxVersion/allowInsecure/fingerprint/certificates[]/echConfigList/pinnedPeerCertSha256` 等。WS `path/host/headers/heartbeatPeriod`；gRPC `authority/serviceName/multiMode/idle_timeout`；sockopt `mark/tproxy/domainStrategy/dialerProxy/acceptProxyProtocol/tcpKeepAlive*/interface/happyEyeballs` 等（domainStrategy 用内置 DNS 解析服务器域名可死循环）。
- **DNS/FakeDNS**：`hosts/servers/clientIp/queryStrategy/disableCache/serveStale/disableFallback/enableParallelQuery/useSystemHosts/tag`；server 对象 `address/port/domains/expectedIPs/unexpectedIPs/skipFallback/queryStrategy/cacheLifetime`；`fakedns.ipPool/poolSize`，前提是 DNS 查询路由到 FakeDNS 且 inbound 开 sniffing 还原。
- **Routing/Balancer/Observatory**：`domainStrategy/rules[]/balancers[]`；rule `domain/ip/port/sourcePort/network/source/user/inboundTag/protocol/process/outboundTag/balancerTag`；balancer `tag/selector/fallbackTag/strategy{type: random|roundRobin|leastPing|leastLoad,settings}`；leastPing/leastLoad 必须配 observatory/burstObservatory。
- **Policy/API/Stats/Metrics/Log/Geodata**：`policy.levels.*{handshake,connIdle,uplinkOnly,downlinkOnly,statsUser*,bufferSize}`、`api{tag,listen,services[]}`、`stats{}`、`metrics{tag,listen}`（均空核心无法启动）、`log{access,error,loglevel,dnsLog,maskAddress}`。

### 2.2 样本来源（URL）

https://xtls.github.io/en/config/ ；https://raw.githubusercontent.com/XTLS/REALITY/main/README.md ；https://xtls.github.io/document/level-2/tproxy_ipv4_and_ipv6.html ；https://xtls.github.io/en/document/level-1/fallbacks-lv1.html ；https://xtls.github.io/en/config/transports/xhttp.html ；非官方汇总 https://www.samnet.dev/learn/guides/xray-config-examples/

### 2.3 野外高频误配

REALITY 四元组不一致（私钥/公钥、shortId、serverName、target）；target 不支持 TLS1.3/H2 或跳转域名；Vision flow 两端不一致或用在 ws/grpc；VLESS/Trojan 明文公网；allowInsecure 常开；outbounds[0] 放错默认出口；路由全匹配在前；domainStrategy 与 geoip 规则不匹配；sniffing 未开或 destOverride 无 routeOnly；DNS 循环；DNS 分流与路由分流不一致；FakeDNS 只配一半；tag 重复/引用不存在；balancer 无 observatory；API/metrics 暴露公网；本地入站监听 0.0.0.0 无认证；旧 V2Ray 字段照抄；gRPC alpn/authority 错；WS path/host 不一致；policy 超时过短/buffer 过大。

### 2.4 候选新检查（65 条）

X1 version 约束冲突 warn；X2 顶层未知字段 warn；X3 loglevel debug warn；X4 log 路径不可写 warn；X5 api.listen 非 loopback error；X6 HandlerService 公网 error；X7 metrics 公网 error；X8 metrics tag/listen 均空 error；X9 stats 开但 policy 未开 info；X10 handshake 过小 warn；X11 connIdle 过小 warn；X12 bufferSize 过大 warn；X13 user level 无 policy info；X14 socks/http 0.0.0.0 无认证 error；X15 inbound 端口重复 error；X16 端口范围过大 warn；X17 Unix socket+UDP error；X18 sniffing 关却有域名规则 warn；X19 destOverride fakedns 无 FakeDNS error；X20 destOverride 无 routeOnly warn；X21 domainsExcluded 过宽 info；X22 VLESS id 非 UUID error；X23 VLESS/Trojan security none 公网 error；X24 Vision+ws/grpc/mkcp error；X25 fallbacks dest 自指 error；X26 fallbacks xver 不一致 warn；X27 REALITY target 不可达 error；X28 serverNames 空/通配 error；X29 shortIds 非 hex/超长 error；X30 shortIds 含空字符串 warn；X31 privateKey 出现在 outbound error；X32 客户端公钥空/格式错 error；X33 fingerprint 空/冷门 warn；X34 fallback 限速固定值 warn；X35 REALITY+ws/httpupgrade/mkcp error；X36 allowInsecure error；X37 serverName 与证书不一致 warn；X38 alpn 与传输不匹配 error；X39 minVersion 过低 warn；X40 证书路径不存在 error；X41 rejectUnknownSni false info；X42 WS path 不以 / 开头 warn；X43 WS 明文公网 error；X44 gRPC serviceName 非法 warn；X45 XHTTP mode 两端不一致 error；X46 downloadSettings 引用不存在 error；X47 dialerProxy 不存在/自引用 error；X48 proxySettings 环路 error；X49 tproxy 非透明代理 warn；X50 sockopt.domainStrategy DNS 死循环 error；X51 sendThrough 非本机 warn；X52 outbounds[0] blackhole/direct 无全匹配 warn；X53 outboundTag/balancerTag 不存在 error；X54 全匹配后规则不可达 warn；X55 AsIs+geoip 规则 warn；X56 IPOnDemand 延迟 info；X57 geosite/geoip 类别拼错 warn；X58 balancer selector 无匹配 error；X59 leastPing 无 observatory error；X60 probeInterval 过短 info；X61 DNS 全明文直连 warn；X62 hosts 映射私网 warn；X63 UseIPv6 无 IPv6 warn；X64 fakedns 网段与 LAN 重叠 error；X65 geodata HTTP 无校验 warn。

---

## 3. sing-box（现 113 条，候选 +36）

官方：https://sing-box.sagernet.org/configuration/inbound/ 、https://sing-box.sagernet.org/configuration/dns/ 、https://sing-box.sagernet.org/configuration/route/ 、迁移 https://sing-box.sagernet.org/migration/ 、弃用 https://sing-box.sagernet.org/deprecated/ 。注意版本迁移：旧 DNS address URI、geosite/geoip、WireGuard outbound、inline ACME 已弃用/移除，检查须版本感知。

### 3.1 字段清单（增量重点）

- 顶层 `$schema/log/dns/ntp/certificate_providers/http_clients/endpoints/inbounds/outbounds/route/services/experimental{cache_file,clash_api,v2ray_api,debug}`。
- DNS server 类型（1.12+）local/udp/tcp/tls/https/quic/h3/dhcp/fakeip/hosts/rcode；rule action route/reject/predefined/evaluate/respond。
- Inbound 类型 direct/mixed/socks/http/tun/redirect/tproxy/shadowsocks/vmess/trojan/naive/hysteria/shadowtls/vless/tuic/hysteria2/anytls/snell/cloudflared；Listen Fields 与 TUN 全字段（address/mtu/auto_route/strict_route/route_address(_set)/route_exclude_address(_set)/stack 1.15 弃用/platform.http_proxy/include_*/exclude_*）。
- Outbound/Endpoint：selector/urltest 必填 outbounds；endpoint wireguard/tailscale/openvpn/openconnect 与 outbound 共享 tag 命名空间；Dial Fields 全套。
- Route：rules/rule_set/final/auto_detect_interface/default_interface/find_process/default_domain_resolver/default_network_strategy 等；rule action route/reject/hijack-dns/sniff/resolve/route-options/bypass（sniff/resolve/route-options 非 final）；rule-set local/remote/inline、format source/binary。
- TLS/ECH/uTLS/REALITY、V2Ray transport（http/ws/quic/grpc/httpupgrade）、multiplex（smux/yamux/h2mux/brutal）、udp_over_tcp、QUIC 类带宽/端口跳跃字段。

### 3.2 样本来源（URL）

https://sing-box.sagernet.org/manual/proxy/client/ ；https://sing-box.sagernet.org/manual/proxy-protocol/trojan/ ；https://sing-box.sagernet.org/configuration/route/ ；https://sing-box.sagernet.org/configuration/dns/ ；https://sing-box.sagernet.org/configuration/outbound/selector/ ；https://sing-box.sagernet.org/configuration/outbound/urltest/ ；社区索引 https://deepwiki.com/chika0801/sing-box-examples

### 3.3 野外高频误配

旧配置直接升级字段被移除；TUN 无防回环（auto_route 无 auto_detect_interface）；域名规则在 sniff 前；hijack-dns 顺序错；final 指向错误/为空默认首 outbound；selector/urltest 引用错误；rule-set 下载回环；FakeIP 与 TUN/LAN 冲突；IPv6 半开；strict_route 误伤 Docker/Tailscale；入站/Clash API 暴露；tls.insecure 常开；REALITY 参数不一致；hy2/tuic 带宽乱填；multiplex 与 Vision 冲突；UDP 误杀/误放；detour 环路；进程规则平台不支持；cache_file 未开。

### 3.4 候选新检查（36 条）

S1 顶层未知字段 error；S2 log trace/debug+文件 warn；S3 inbound tag 重复 error；S4 outbound/endpoint tag 重复 error；S5 mixed/socks/http 0.0.0.0 无 users error；S6 tun auto_route 无防回环 error；S7 strict_route 误伤 warn；S8 tun.address 网段重叠 error；S9 tun.mtu 过大 warn；S10 tun.stack 新版弃用 info；S11 route.final 不存在 error；S12 final 空且首 outbound direct/block warn；S13 域名规则在 sniff 前 warn；S14 ip_cidr 在 resolve 前 warn；S15 全匹配后不可达 warn；S16 rule_set 未定义 error；S17 remote rule-set HTTP 明文 warn；S18 remote rule-set 无 cache 且下载走代理 warn；S19 selector 含自身/不存在 error；S20 selector.default 不在列表 error；S21 urltest interval 过短/HTTP info；S22 urltest 单节点 info；S23 detour 环 error；S24 tls.insecure error；S25 server_name 不一致 warn；S26 utls 启用 info（官方不推荐）；S27 reality short_id 非法 error；S28 reality private_key 在 outbound error；S29 Vision+multiplex warn；S30 brutal 带宽远超链路 warn；S31 hy2 端口跳跃防火墙 warn；S32 tuic zero_rtt warn；S33 SS 弱方法 warn；S34 WG allowed_ips 全隧道未预期 warn；S35 Tailscale auth_key 明文 error；S36 clash_api 非 loopback 无 secret error。

---

## 4. Hysteria2（现 32 条，候选 +33）

官方服务端 https://www.hy2.io/docs/advanced/Full-Server-Config/ ；客户端 https://cc2b7425.hy2doc.pages.dev/docs/advanced/Full-Client-Config/ ；mihomo https://wiki.metacubex.one/en/config/proxies/hysteria2/ ；sing-box 出站见其 outbound/hysteria2 文档页。机场格式与原生字段名不同，须分开建模。

字段：服务端 `listen`（UDP，端口跳跃范围）/`realm`、TLS（`tls.cert/key/sniGuard/clientCA`）与 ACME 二选一、`ech.keyPath`、`obfs salamander|gecko`、QUIC 窗口、`mimic`、`bandwidth/ignoreClientBandwidth/congestion`、`speedTest/disableUDP/udpIdleTimeout`、`auth password|userpass|http|command`、`resolver`、`sniff`、`acl`、`outbounds direct|socks5|http`、`trafficStats{listen,secret}`、`masquerade file|proxy|string`。客户端 `server/auth/tls{sni,insecure,pinSHA256,ca}/transport.udp.hopInterval/obfs/quic/bandwidth/fastOpen/lazy/socks5/http/tcpForwarding/udpForwarding/tproxy/redirect/tun`。分享链接参数 sni/insecure/pinSHA256/obfs/obfs-password/mport，别名混乱是转换高发区。

误配：当 TCP 节点只放行 TCP；sni 与证书不一致、sniGuard 终止握手；自签只开 insecure 不 pin；obfs 单端开启/密码填反；bandwidth 按套餐峰值填爆 Brutal、上下行填反；端口跳跃服务端未放行整段 UDP；userpass 漏 username 前缀；Hysteria1 字段套用；alpn 乱填；up/down 单位混杂丢单位。

候选 33 条：server/listen 缺失致命；端口非法致命；server 带 scheme 高；password 空致命；弱口令高；URI 特殊字符未转义高；userpass 嫌疑中；sni 为 IP 高；sni 与 server 无关中；insecure 无 pin 高；pin 格式非法高；obfs 有值无密码致命；有 obfs 密码无 obfs 高；obfs 值非法致命；gecko 包大小关系非法高；obfs 密码等于认证密码中；up/down 只填一端低；up/down 为 0 语义中；up/down 异常大高；单位可疑中；ports 范围反转高；port 与 ports 不一致中；hop-interval 过小中；alpn 非 h3/重复中；sing-box tls.enabled false 致命；network tcp 期望 UDP 中；服务端 tls+acme 同存致命；acme http 无 80 说明高；无 masquerade 低；masquerade proxy 缺 rewriteHost 中；trafficStats 公网无 secret 致命；auth.http/resolver insecure 高；quic 窗口/超时异常中。

## 5. TUIC（现 18 条，候选 +32）

v5 UUID+password 与 v4 token 不兼容；mihomo https://wiki.metacubex.one/en/config/proxies/tuic/ ；sing-box 入/出站文档；参考实现 https://lib.rs/crates/tuic-server 、https://docs.rs/crate/tuic-client/1.0.0-alpha0/source/README.md 。

字段：服务端 `server/users{uuid:password}/certificate/private_key/congestion_control/alpn/udp_relay_ipv6/zero_rtt_handshake/dual_stack/auth_timeout/max_idle_time/max_external_packet_size/send_window/receive_window/gc_*`；客户端 `relay{server,uuid,password,ip,certificates,udp_relay_mode,congestion_control,alpn,zero_rtt_handshake,disable_sni,heartbeat,windows}`；mihomo `token/uuid/password/heartbeat-interval/disable-sni/reduce-rtt/udp-relay-mode/congestion-controller/max-udp-relay-packet-size/cwnd`。

误配：v4/v5 混写；uuid/password 填反；disable-sni 与 sni 同写；alpn 字符串冒充列表；congestion 字段名跨格式照抄；udp_relay_mode quic 与 udp_over_stream 冲突；0-RTT 滥开；allow_insecure 长期；heartbeat 单位差 1000 倍；证书单域名而 server 用 IP。

候选 32 条：uuid/token 全缺致命；token+uuid 同存高；仅 token 目标 sing-box 高；uuid 非法/全零高；password 空致命；password 等于 uuid 中；server/port 缺失致命；server 带 scheme 高；sni 为 IP/带端口高；disable-sni 与 sni 冲突中；disable-sni 降级中；insecure 无指纹高；alpn 字符串类型中；alpn 逗号未拆/空项中；alpn 无 h3 低；拥塞值非法高；字段名跨格式错误中；udp-relay-mode 非法高；udp_over_stream 冲突致命；0-RTT 中；heartbeat 量级可疑中；timeout 过小中；包长非法中；cwnd 异常低；ip 覆盖非法高；服务端 users 空致命；users 键非 UUID 高；证书/私钥只写一个致命；dual_stack 与监听不符中；udp_relay_ipv6 不符低；窗口倒挂低；链接密码未编码高。

## 6. WireGuard（现 21 条，候选 +34）

官方 wg-quick https://www.man7.org/linux/man-pages/man8/wg-quick.8.html ；sing-box endpoint https://sing-box.sagernet.org/configuration/endpoint/wireguard/ ；mihomo https://wiki.metacubex.one/en/config/proxies/wg/ 。无官方 URI 标准，机场链接别名极乱。

字段：Interface `PrivateKey/ListenPort/FwMark` + wg-quick `Address/DNS/MTU/Table/PreUp/PostUp/PreDown/PostDown/SaveConfig`；Peer `PublicKey/PresharedKey/AllowedIPs/Endpoint/PersistentKeepalive`。

误配：0.0.0.0/0 漏 ::/0 IPv6 泄漏；多 peer AllowedIPs 重叠；客户端 Address 与服务端 AllowedIPs 不一致握手成功数据被丢；私钥公钥填反/多设备共用；Endpoint 填隧道 IP/IPv6 无方括号/域名不更新；NAT 无 keepalive；MTU 照抄大包黑洞；DNS 不可达/泄漏；PostUp 网卡名写错、SaveConfig 覆盖；WARP reserved 缺失/长度非 3。

候选 34 条：Interface 缺失/多个致命；无 Peer 致命；私钥缺失致命；私钥格式非法致命；公钥格式非法致命；私钥等于 peer 公钥高；多 peer 公钥重复高；预共享密钥格式非法高；Address 缺失致命；Address 非 CIDR 中；AllowedIPs 重叠高；服务端 peer 全网 ACL 高；只有 v4 全隧道 IPv6 泄漏高；只有 v6 全隧道 IPv4 泄漏高；AllowedIPs 非法 CIDR 中；Endpoint 缺端口中；IPv6 无方括号高；Endpoint 带 scheme 高；Endpoint 私网宣称远程中；ListenPort 混淆中；keepalive 非法中；NAT 无 keepalive 低；keepalive 过小低；MTU 异常中；MTU 带单位中；DNS 不可达/泄漏中；Table off 无路由高；PostUp 含 curl|sh 等致命；SaveConfig true 低；FwMark 冲突低；reserved 长度非 3 高；mihomo 多 peer 顶层字段被忽略中；remote-dns-resolve false 却写 dns 低；私钥文件权限提示高。

## 7. Shadowsocks（新引擎候选 22 条）与 V2Ray/VMess/VLESS（候选 24 条）

SS 官方 https://shadowsocks.org/doc/configs.html 、SIP002/SIP022；sing-box/mihomo ss 页。误配：AEAD-2022 密码非定长 PSK/Base64 化；旧流式加密残留；method 大小写；插件名跨生态不一致；udp 未开；密码未编码；ShadowTLS 字段混淆；iPSK 拼接被截断。候选：method 缺失/未知/弱加密/非规范；2022 密钥长度/EIH 段非法；password 空/短；server/port 缺失；plugin 与 opts 单边；插件别名不匹配；obfs mode/host；v2ray-plugin mode/host/path/tls；shadow-tls host/password/version；udp-over-tcp 冲突/版本；sing-box udp_over_tcp+multiplex 冲突；ss:// 2022 Base64 userinfo 违规；plugin 缺斜杠；未编码保留字符；timeout 异常。

V2Ray：协议/传输/安全三层放错层最常见；REALITY/Vision/XHTTP 为 Xray 生态。mihomo https://wiki.metacubex.one/en/config/proxies/vmess/ 、传输 https://wiki.metacubex.one/en/config/proxies/transport/ 。误配：VMess 时间偏差/alterId 旧协议；cipher none 无 TLS；ws path/Host/sni 填反；VLESS 裸奔；REALITY 公私钥/shortId/serverName 错；Vision 写到 ws/grpc；packet-encoding 跨内核；订阅转换类型错误。候选 24 条：uuid 非法；alterId 类型/旧协议；cipher 非法/none 明文；VLESS encryption 乱填/security none 公网；network 与 opts 不匹配；ws path/Host 错；sni 为 IP；insecure；alpn 类型错；grpc serviceName 缺失；Vision 传输不符致命；flow 旧值；REALITY 公钥/shortId 格式；客户端出现私钥致命；packet-encoding 非法；fingerprint 非法；xhttp mode/alpn 不符；routing tag 不存在/默认 direct。

## 8. 机场/订阅层通用（跨协议单独成组）

内核不匹配（原版 Clash 吃新协议整份失败）；格式错位（Base64 当 YAML、按 UA 返回不同格式）；重名与引用断裂、全半角/emoji 逐字不匹配；YAML 基础错误（Tab、冒号无空格、密码未加引号、布尔字符串、端口字符串）；字段名跨格式照抄；安全降级批量下发（全节点 skip-cert-verify/关 SNI/占位 UUID）；UDP 宣称与实际不一致；过期占位节点残留；订阅自带 DNS 覆盖本地；订阅链接即凭据、配置含服务端私钥按致命处理。

## 9. 落地顺序建议

1. 引用完整性（tag/组/provider/rule-set/detour 环）——误报最低收益最高，mihomo/Xray 先补到 60+ 主要靠这一类加顺序语义。
2. 组合兼容性三维表（协议×传输×安全，REALITY/Vision/MASQUE/multiplex）。
3. 顺序语义（不可达规则、sniff/resolve/hijack 顺序、DNS 与 route 一致性、Clash Mode 配对）。
4. 暴露面与安全降级（监听过宽、API 暴露、insecure、明文 DNS、弱凭据）多为 warn/error 分级。
5. 版本感知（合法/弃用/移除三态，标注适用版本与迁移链接）。
6. 样本回归库：用本文件 URL 的官方示例形态做脱敏夹具（好配置应 0 error），机场模板形态做误报防线夹具。
