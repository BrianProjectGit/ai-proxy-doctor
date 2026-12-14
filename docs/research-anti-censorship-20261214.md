# 抗审查可检测性扩展调研（2026-12-14）

> 范围：ai-proxy-doctor 静态配置分析能新增的“可被审查者识别”类检查。只调研，不改代码。
> 语言：简体中文。字段名以各核心官方文档为准（见文末来源）；社区/二手来源已标注可信度。
> 结论先行：**静态配置只能指出“配置形态与已知检测面重合”，不能证明会被封、更不能证明不会被封。** 见第 5 节。

## 1. 威胁模型与证据分级

审查者能力（按公开测量文献，强弱排序）：

1. **被动 DPI**：SNI 过滤（TLS 明文 SNI、QUIC Initial 可解密读 SNI）、协议指纹（固定长度/固定头）、全加密流量启发式、TLS ClientHello 指纹（JA3/JA4 类）、封装 TLS 握手（TLS-in-TLS）的包长序列分类。
2. **主动探测**：对可疑 IP:端口回放/构造握手，看服务端是否像代理一样响应（Shadowsocks 自 2019 年起被测到；REALITY/Hysteria2 masquerade/ShadowTLS 的设计目标就是让探测者看到真站点）。
3. **残余封锁与 IP/端口封锁**：触发后对三元组（客户端 IP、服务端 IP、服务端端口）封约 180 秒，或整 IP 封锁——这与配置无关，与 IP 声誉/ASN/邻居有关，静态分析看不到。
4. **流量分析**：包长、时序、上下行比例、长连接、Brutal 式不退让发送等行为特征——配置只能提示“可能产生这种行为”，不能测出实际分布。

关键文献锚点：

- **全加密流量检测（USENIX Security 2023，Wu 等）**：2021 年 11 月起 GFW 被动检测并实时封锁全加密 TCP（Shadowsocks、VMess、obfs4 等）。方法不是识别协议，而是用豁免启发式排除正常流量后封其余：字节 popcount 比例、可打印 ASCII 比例/连续长度、常见协议指纹（如 TLS 记录头 `[\x16-\x17]\x03[\x00-\x09]`）。触发后三元组残余封锁 180 秒；当时只监控约 26% 连接、只针对热门数据中心 IP 段；UDP 不受此系统影响。推论：**裸 SS/VMess（无 TLS 外观）本身就是检测面，换 AEAD-2022 只解决重放探测，不解决熵外观。**
- **QUIC SNI 审查（USENIX Security 2025，Zohaib 等）**：2024-04-07 起 GFW 大规模解密 QUIC Initial 包读 SNI，按独立于 TLS/DNS 的封锁名单封锁（名单约为 DNS 名单 60%）；只看首个数据报、源端口大于目的端口、只封 QUIC v1、不重组被拆分的 Initial。推论：**Hysteria2/TUIC 骑 QUIC 没有天然隐蔽性，SNI 仍是明文等价物；SNI 切片（quic-go 0.52+、Firefox 137+ 等已集成）是库层缓解，配置层看不到版本就不能断言。**
- **封装 TLS 握手指纹（USENIX Security 2024，Xue 等）**：内层 TLS ClientHello 在外层加密隧道里造成的包长三元组/突发序列可分类，23 种混淆代理配置（SS、VMess、VLESS、Trojan、obfs4 等）检出率多在 70% 以上，ISP 实测误报率 <0.1%；多路复用（mux）显著降低检出（vmess-tls+mux 约 15%），随机填充单独作用有限。推论：**“套了 TLS”不等于不可分类；Vision padding、AnyTLS padding_scheme、mux/smux、XHTTP 都是针对这一面的，配置缺失时应提示，但有这些字段也不能宣称免疫。**
- **主动探测 Shadowsocks（IMC 2020，Alice 等，经 GFW Report）**：用首包长度+熵猜测 SS 后发探测包（含重放/变异重放）。AEAD-2022（SIP022）的强制时间戳+盐重放过滤针对的正是重放探测。
- **ESNI/ECH 与域名前置**：GFW 自 2020 年中起封 ESNI；ECH 扩展本身可被识别并丢弃（俄罗斯 TSPU 2024-11 起按 Cloudflare 共享外层名 `cloudflare-ech.com` 封 ECH 的 ClientHello）。域名前置已被 Google/Amazon（2018）等 CDN 关闭，SNI 与 Host 不一致现在多被 CDN 拒绝或成为异常信号——**不要再把“CDN 前置”当默认推荐，配置里出现 SNI≠Host 的 WS/XHTTP 应提示可能已失效或更显眼。**
- **WireGuard 指纹**：握手发起恒 148 字节、响应 92 字节、cookie 64 字节，包头恒为 `01/02/03/04 00 00 00`；官方立场是混淆应在 WG 之上层做。换端口对 DPI 无效。混淆选项：AmneziaWG（Jc/Jmin/Jmax 垃圾包、S1–S4 填充、H1–H4 自定义头，与原版不互通）、udp2raw（FakeTCP，需 root）、wstunnel（WS/HTTP2 over 443，TCP-over-TCP 代价）。

证据分级（写进检查文案时必须区分）：

| 等级 | 含义 | 文案措辞 |
|---|---|---|
| A 测量文献 | 有同行评审/大规模测量 | “已被测到可被……检测” |
| B 官方文档 | 核心官方明确说明的特征/警告 | “官方文档指出这是特征/不建议” |
| C 社区共识 | 多个实现/指南一致，无测量 | “通常被认为更显眼” |
| D 推断 | 由协议结构推导，未测 | “可能形成……形态，未经测量证实” |

## 2. 各核心字段核对（精确名/值）

### 2.1 Xray（xtls.github.io）

- REALITY：`streamSettings.security="reality"`，`realitySettings` 服务端字段 `target`（旧名 `dest`，别名）、`xver`、`serverNames[]`（不支持 `*` 通配，可含 `""` 表示接受无 SNI）、`privateKey`、`minClientVer`/`maxClientVer`、`maxTimeDiff`、`shortIds[]`（偶数长度 hex、≤16 字符，含 `""` 时客户端可空）、`mldsa65Seed`、`limitFallbackUpload`/`limitFallbackDownload{afterBytes,bytesPerSec,burstBytesPerSec}`；客户端字段 `serverName`（须在服务端 `serverNames` 内；填 IP 则不发 SNI，此时服务端须含 `""`）、`fingerprint`（必填；`unsafe` 不支持；MLKEM 份额取决于核心与 uTLS 版本，并非指纹名保证：Xray 自家客户端的 `chrome`/`firefox`/`safari` 预设自 26.3.27 起带 X25519MLKEM768；mihomo 锁定的 metacubex/utls 只有 `chrome` 带（且须 `support-x25519mlkem768: true`，默认 false 会剥离）；上游 sing-box 直接剥离该份额。Xray 服务端 >= 26.9.8 拒绝无 X25519MLKEM768（位于 X25519 之前）的 ClientHello（2026-12-15 核实：XTLS/REALITY 8cdf7bf、MetaCubeX/mihomo#3193、SagerNet/sing-box#4520））、`password`（旧名 `publicKey`，即 x25519 公钥）、`shortId`、`mldsa65Verify`、`spiderX`（建议每客户端不同）。REALITY 只能配 `RAW`/`XHTTP`/`gRPC` 传输。官方明确：回落限速“本身是特征，不建议启用；面板/一键脚本须随机化”；`target` 若在 Cloudflare 等 CDN 后，服务端会变成转发器可被滥用扫描；借同 ASN 证书是最佳实践；启用 mldsa65 时 `target` 证书须 >3500 字节否则成指纹。
- TLS：`tlsSettings{serverName,allowInsecure(已弃用,改 pinnedPeerCertSha256),alpn,fingerprint,rejectUnknownSni,verifyPeerCertByName}`；`fingerprint` 默认 `chrome`，`unsafe`=原生 Go TLS；uTLS 只模拟 ClientHello，其余层不模拟，且会覆盖部分 TLS 选项、ALPN 默认强制 `h2,http/1.1`。
- fragment/noise：旧 `freedom` 出站 `settings.fragment{packets:"tlshello"|"1-3",length:"100-200",interval:"10-20"}`、`settings.noises[]{type:rand|str|hex|base64,packet,delay}`；新版已迁到 `streamSettings.finalmask` 的 fragment/noise mask（freedom 写法弃用告警）。官方定位：绕 SNI 黑名单类简单审查。
- XHTTP：`xhttpSettings{host,path,mode:auto|packet-up|stream-up|stream-one,extra{headers,xPaddingBytes(默认 100-1000),xPaddingObfsMode,xPaddingKey,xPaddingHeader,xPaddingMethod:repeat-x|tokenish,uplinkHTTPMethod,xmux{...}}}`；默认 padding 形态是 `Referer: ...?x_padding=XXX` / 响应头 `X-Padding`，`xPaddingObfsMode:false` 时保留此旧形态。
- VLESS flow：`xtls-rprx-vision`（内层握手随机填充 + TLS 1.3 数据直通，避免 TLS-in-TLS 双加密特征）；REALITY 官方不建议配 XTLS 以外协议，理由是其 TLS-in-TLS 特征“明显且已被针对”。

### 2.2 sing-box（sing-box.sagernet.org）

- 出站 `tls{enabled,server_name,disable_sni,insecure,alpn,min_version,max_version,cipher_suites,curve_preferences,utls{enabled,fingerprint},ech{enabled,config,config_path,query_server_name},fragment,fragment_fallback_delay(默认 500ms),record_fragment,reality{enabled,public_key,short_id}}`。`fragment`/`record_fragment` 自 1.12.0，官方原话：只对付明文包匹配的简单防火墙，“不应被用来规避真正的审查”，先试 `record_fragment`，只用于已知被封的 server name。`utls.fingerprint` 值：`chrome`(空默认)/`firefox`/`edge`/`safari`/`360`/`qq`/`ios`/`android`/`random`/`randomized`；`chrome_psk` 等自 1.10.0 移除回落 chrome。官方对 utls 标注 Not Recommended：uTLS 多次被研究者发现指纹漏洞，真浏览器是 BoringSSL/NSS，只抄 ClientHello 结构无法复制实现行为；要抗 TLS 指纹推荐 NaiveProxy。QUIC 上自定义 TLS 特性只有 ECH 可用（utls/fragment 对 QUIC 无效）。
- 路由动作同名字段：`tls_fragment`/`tls_fragment_fallback_delay`/`tls_record_fragment`（1.12.0+）。
- ShadowTLS 入站：`version:1|2|3`(默认 1)、`password`(v2)、`users`(v3)、`handshake{server,server_port}`、`handshake_for_server_name`、`strict_mode`(仅 v3)、`wildcard_sni:off|authed|all`(1.12.0+)。出站必须开 tls，`tls.server_name` 须为借用站点名。
- AnyTLS（1.12.0+）：入站 `users[]`、`padding_scheme[]`（默认 `stop=8,0=30-30,1=100-400,2=400-500,c,...`；空/省略用内置默认）、`tls`、`fallback`/`fallback_for_alpn`。官方注：无证据 GFW 按 HTTP 响应检测 AnyTLS，开标准 http/s 端口本身是更大特征。
- Hysteria2：入站 `obfs{type:salamander|gecko,password,min_packet_size,max_packet_size}`、`masquerade`（字符串 URL 或对象 `type:file|proxy|string`）、`up_mbps`/`down_mbps`、`ignore_client_bandwidth`；出站 `server_ports[]`、`hop_interval`(默认 30s)、`hop_interval_max`、`obfs` 同上。tls 必填。
- TUIC：仅 v5，`uuid`+`password`、`congestion_control:cubic|new_reno|bbr`、`udp_relay_mode:native|quic`、`udp_over_stream`、`zero_rtt_handshake`、`heartbeat`，tls 必填（`tls.disable_sni` 在 tls 块内）。注意链接参数 `reduce_rtt` 不是 sing-box 字段名，写进配置会被静默忽略。
- SS：`method`（含 `2022-blake3-aes-128-gcm` 等）、`password`、`multiplex{enabled,protocol:smux|yamux|h2mux,padding}`、`udp_over_tcp`；插件靠 detour 链 ShadowTLS 等，无内置 simple-obfs。
- WireGuard 端点：`mtu`、`persistent_keepalive_interval` 等；无混淆字段（原版 WG 形态）。

### 2.3 mihomo（wiki.metacubex.one）

- 通用：`client-fingerprint`（uTLS，如 `chrome`/`random`，与证书指纹 `fingerprint` 是两回事）、`reality-opts{public-key,short-id,support-x25519mlkem768}`、`ech-opts`、`skip-cert-verify`、`name-cert-verify`、`servername`/`sni`、`alpn`、`smux{enabled,protocol,max-connections,...}`。
- 传输：`network:tcp|ws|grpc|h2|http|xhttp|...`，`ws-opts{path,headers{Host},max-early-data,early-data-header-name,v2ray-http-upgrade}`，`grpc-opts{grpc-service-name(默认 GunService),grpc-user-agent,ping-interval,max-connections,min-streams,max-streams}`，`h2-opts{host[],path}`（mihomo H2 不做多路复用，官方建议 gRPC 或 sing-mux）。
- Hysteria2：`ports`(如 `443-8443`，设了忽略 `port`)、`hop-interval`(秒，默认 30，最小 5，可为范围)、`obfs:salamander|gecko`、`obfs-password`、`obfs-min-packet-size`/`obfs-max-packet-size`、`up`/`down`、`sni`、`skip-cert-verify`。
- TUIC：`congestion-controller:cubic|new_reno|bbr|bbr_meta_v1|bbr_meta_v2`、`udp-relay-mode:native|quic`、`reduce-rtt`、`disable-sni`、`heartbeat-interval`(毫秒，默认 10000)、`alpn:[h3]`；支持 v4 token 与 v5 uuid+password。
- SS：`plugin:obfs|v2ray-plugin|gost-plugin|shadow-tls|restls|kcptun|jls`，`plugin-opts` 随插件而异：obfs `{mode:tls|http,host}`；v2ray-plugin `{mode:websocket,host,path,tls,mux}`；shadow-tls `{host,password,version:1|2|3}`；restls `{host,password,version-hint}`；jls `{host,username,password}`；kcptun `{key,crypt,mode}`。另有 `udp-over-tcp`/`udp-over-tcp-version:1|2`、`smux`。
- WireGuard：`type:wireguard`，`private-key`/`public-key`/`pre-shared-key`/`allowed-ips`/`persistent-keepalive`/`mtu`；无 AmneziaWG 字段（原版形态）。

### 2.4 Hysteria2 官方（v2.hysteria.network / hy2.io 文档）

- 服务端：`listen: :443`（UDP）、`tls{cert,key}` 或 `acme{domains,email}`、`auth{type:password|userpass|http|command}`、`obfs{type:salamander|salamander:{password}}`，新版另有实验性 `gecko{password,minPacketSize,maxPacketSize}`（QUIC 握手包分片+随机填充）；官方警告：开 obfs 后与标准 QUIC 不兼容、不再是合法 HTTP/3 服务端（即 masquerade 对标准浏览器失效，两者取舍）。
- `masquerade{type:file|proxy|string, file:{dir}, proxy:{url,rewriteHost,insecure,xForwarded}, string:{content,headers,statusCode}}`；不写 masquerade 则未认证请求回 404（社区实测；官方说“不在乎审查可省略”）。
- 带宽/Brutal：客户端声明 `bandwidth{up,down}` 触发 Brutal（固定速率、丢包不退让、按丢包率加速补偿）；不声明用 BBR 类；服务端 `ignoreClientBandwidth:true` 强制非 Brutal；`bandwidth{up,down}` 服务端限速。另有 `listenHTTPS` 类字段在部分版本用于同端口 TCP 伪装（字段名随版本变，检查前须核版本——本调研未在官方全文页确认其现行名，列为待核）。
- 客户端：`server: host:port` 或端口跳跃 `host:20000-50000`、`auth`、`tls{sni,insecure,pinSHA256}`、`bandwidth`、`obfs` 同服务端、`fastOpen`、`lazy`。
- URI：`hysteria2://password@host:port/?sni=&insecure=0|1&obfs=salamander&obfs-password=&pinSHA256=`，端口跳跃写在 port 段范围。

### 2.5 Shadowsocks（SIP002/SIP003/SIP022）

- SIP002 URI：`ss://userinfo@host:port/?plugin=...#tag`；流/AEAD 的 userinfo 为 base64url(`method:password`)，AEAD-2022 **禁止** base64url，须明文 percent-encode（PSK 本身是 base64，`+/=` 须转义）。`plugin` 格式 `name;key=value;...`，如 `obfs-local;obfs=http;obfs-host=example.com`、`v2ray-plugin;server`。
- SIP022（2022）：`2022-blake3-aes-128-gcm`(16 字节密钥)/`2022-blake3-aes-256-gcm`/`2022-blake3-chacha20-poly1305`/`2022-blake3-chacha8-poly1305`(32 字节)，密钥为 base64 随机字节而非口令；强制时间戳+重放过滤；多用户（SIP023）仅 aes-128/256-gcm。
- 插件（SIP003）：simple-obfs `obfs=http|tls;obfs-host=`（只伪造首包外观，UDP 不走插件）；v2ray-plugin WS±TLS；ShadowTLS/Restls/JLS 做真 TLS 握手借用。

### 2.6 TUIC / WireGuard

- TUIC v5：QUIC+TLS1.3，`alpn` 常用 `h3`（也有 `spdy/3.1` 旧值）；`zero_rtt_handshake/reduce-rtt` 有重放风险，参考实现明确不推荐开；无 masquerade、无 obfs——未认证 QUIC 探测的响应形态取决于实现，配置层无伪装字段可查。
- WireGuard：`[Interface] PrivateKey/ListenPort(默认 51820)/MTU`、`[Peer] PublicKey/PresharedKey/Endpoint/AllowedIPs/PersistentKeepalive`。固定包长/包头见上；`PersistentKeepalive` 固定间隔（如 25s）产生周期性小包时序特征（D 级推断）。

## 3. 候选检查表（72 条）

列说明：核心=适用配置形态；配置模式=触发条件（字段精确名）；可检测风险=审查者看到什么；检测逻辑=ai-proxy-doctor 从配置如何判定；严重度=建议级别（error/warning/info）×证据等级；误报风险=合法场景；来源=主要依据 URL（短链见文末对照表）。

| # | 核心 | 配置模式 | 可检测风险 | 检测逻辑（静态） | 严重度 | 误报风险 | 来源 |
|---|---|---|---|---|---|---|---|
| 1 | 通用 TCP | 裸 SS/VMess/obfs 类出站或入站，无 TLS/WS/插件外观 | 全加密流量启发式直接命中，实时封+残余封锁 | protocol∈{shadowsocks,vmess} 且 security 为空/none 且无 plugin/detour 外观层 | warning·A | 内网/专线/非审查地区合法使用；UDP 不受此系统影响须区分 | [U23] |
| 2 | 通用 TLS | SNI 为已知被封域名形态或与服务端 IP 无关的借用名 | SNI 黑名单 RST（TLS）/丢包（QUIC） | serverName/sni/server_name 命中内置高风险名单（需维护名单并标注时效） | warning·A | 名单过期；同名合法站点；地区差异 | [U25] |
| 3 | 通用 TLS | 无 SNI：`disable_sni:true` / REALITY serverName 填 IP / TUIC `disable-sni:true` | 无 SNI 的 TLS 本身稀有，成为异常类；部分服务端直接拒绝 | 上述字段为真或 serverName 为 IP 字面量 | info·C | IP 证书站点、内网 mTLS 合法无 SNI | [X-TLS] |
| 4 | 通用 TLS | `allowInsecure:true`/`insecure:true`/`skip-cert-verify:true` 且无 pin | 不是 DPI 特征，是 MITM/主动探测可冒充服务端；自签证书形态可被扫描识别 | 上述为真且无 `pinnedPeerCertSha256`/`fingerprint`(证书)/`pinSHA256` | warning·B | 自签+带外核对指纹的部署（有 pin 时不报） | [X-TLS] |
| 5 | 通用 TLS | ALPN 与传输矛盾：ws 配 `alpn:[h2]`、grpc 配 `http/1.1`、QUIC 配非 h3 | ALPN 与后续行为不一致，握手指纹异常 | network 与 alpn 组合查表 | warning·C | 特殊 CDN/反代确实如此协商 | [M-TR] |
| 6 | 通用 TLS | 无 uTLS：Xray `fingerprint:"unsafe"`、sing-box utls 未开、mihomo 无 `client-fingerprint` | Go 原生 ClientHello 指纹（JA3/JA4 类）与浏览器不符 | 字段缺失/unsafe 且 security=tls（注意 Xray 默认 chrome、sing-box 默认不开，两核默认相反） | warning·B | 服务端入站无此概念；非浏览器客户端本就该是 Go 指纹 | [S-TLS] |
| 7 | 通用 TLS | uTLS 指纹与平台/ALPN 不一致：如 `fingerprint:ios` 却 alpn h2+桌面 UA 形态 | 跨层不一致（ClientHello 像 iOS、行为像桌面） | fingerprint 值与 alpn/headers User-Agent 粗查 | info·D | 静态配置看不到真实 UA/平台，易误报，宜低级别 | [S-TLS] |
| 8 | 通用 TLS | `fingerprint:random/randomized`（sing-box）或 mihomo `client-fingerprint:random` | 随机指纹不对应任何真实浏览器群体，本身异常 | 值∈{random,randomized} | info·C | 故意随机化对抗名单匹配的用户 | [S-TLS] |
| 9 | 通用 | 代理端口为知名代理默认端口（8388、1080、8443 等）且协议裸露 | 端口扫描+协议探测的优先目标 | listen_port/port∈默认表 且无外观层 | info·C | 合法服务也用这些端口；端口本身不构成证据 | [U23] |
| 10 | 通用 | 入站监听 `0.0.0.0`/`::` 且无认证或弱口令字段 | 主动探测可直接验证为开放代理 | listen 为通配且 users/password 缺失或极短 | error·B | 故意开放的公共节点；防火墙在配置外 | [HY2] |
| 11 | 通用 | 同一 IP 多协议裸露：SS+VMess+WG 等多入站同机同配置 | 任一协议被探测确认，整 IP 连带封锁 | 同文件多 inbound 计数且含裸协议 | warning·C | 多协议冗余是常见抗封策略，文案须说清连带风险而非劝删 | [U23] |
| 12 | 通用 | DNS 明文/国内解析代理域名：出站 server 为域名且 dns 为明文 UDP | DNS 污染/日志先于连接暴露目标 | server 为域名且 dns server 为 udp:// 明文或缺失 | warning·B | 系统 DNS 已加密但配置外不可见 | [S-TLS] |
| 13 | Xray REALITY | `target` 为 CDN 后站点（如 Cloudflare 域名形态）或与 `serverNames` 不一致 | 回落转发成 CDN 转发器被扫描滥用；SNI 与证书 SAN 不符 | target 主机不在 serverNames 且非其子域；已知 CDN 域名启发式（标注不确定） | warning·B | target 本就支持多 SAN；无法静态确认 CDN 归属 | [X-R] |
| 14 | Xray REALITY | `limitFallbackUpload/Download.bytesPerSec>0` | 官方明说回落限速是特征 | 任一 bytesPerSec>0 | warning·B | 面板已随机化参数（静态看不出随机性） | [X-R] |
| 15 | Xray REALITY | `shortIds:[""]` 且仅此一项 / `shortId:""` | 空 shortId 降低区分度、疑似一键脚本默认 | shortIds 仅含空串 | info·C | 个人单用户合法简化 | [X-R] |
| 16 | Xray REALITY | `serverNames` 含 `""`（接受无 SNI） | 无 SNI 连接形态稀有（见 #3）且 target 可能拒绝无 SNI 握手 | serverNames 含空串 | info·B | 已验证 target 接受无 SNI 的部署 | [X-R] |
| 17 | Xray REALITY | 客户端 `fingerprint` 非 chrome/firefox/safari | MLKEM 不保证、指纹与 target 的 PQ 能力不一致 | fingerprint∉{chrome,firefox,safari}（Xray 客户端）；mihomo 非 chrome 或未开 support-x25519mlkem768；sing-box 上游 | warn/info·A（服务端 >=26.9.8 时必断，版本未知故不报 error） | target 不支持 PQ 时无影响 | [X-R] |
| 18 | Xray REALITY | REALITY 配非 VLESS 协议（VMess/Trojan/SS over reality） | 官方：TLS-in-TLS 特征明显且已被针对 | security=reality 且 protocol≠vless | warning·B | 实验/兼容部署 | [R-README] |
| 19 | Xray VLESS | `flow` 为空且 security=tls/reality、network=tcp | 无 Vision padding，内层 TLS 握手包长可分类 | flow 缺失/空 | info·A | 已用 mux/XHTTP/AnyTLS 等其他缓解 | [U24] |
| 20 | Xray | `spiderX` 缺失或多客户端相同 | 爬虫路径一致性特征（官方建议每客户端不同） | spiderX 为空或同文件重复 | info·B | 单客户端无所谓 | [X-R] |
| 21 | Xray | `show:true`（realitySettings/tlsSettings 调试） | 不直接暴露流量，但日志泄漏调试信息 | show==true | info·B | 本地调试 | [X-R] |
| 22 | Xray fragment | `fragment.packets` 非 tlshello（如 `1-3` 全切）或 length 极小（<10） | 分片形态本身异常、性能差、可能被重组型 DPI 识别 | packets/length/interval 范围查 | info·C | 对付简单 SNI 匹配确实有效 | [X-FRAG] |
| 23 | Xray fragment | fragment 用于 REALITY 出站 | REALITY 的 SNI 本是借用名，分片无收益反增异常 | 同 outbound 同时有 realitySettings 与 fragment/finalmask fragment | info·D | 借用名本身被封时分片有意义 | [X-FRAG] |
| 24 | Xray noises | `noises` type=str/hex 固定内容 | 固定噪声包成新指纹 | noises 内容为常量且多节点相同 | info·D | 单节点固定噪声仍可能骗过简单嗅探 | [X-FRAG] |
| 25 | Xray XHTTP | `xPaddingObfsMode:false`/缺失（默认 Referer x_padding + X-Padding 头） | 固定 padding 位置/键名是协议指纹 | extra 缺失或 xPaddingObfsMode≠true | info·B | 旧客户端兼容需要 | [X-XHTTP] |
| 26 | Xray XHTTP | `xPaddingBytes` 为固定单值（如 `100`） | 固定头长可分类 | 值不含 `-` 范围 | info·C | 带宽受限故意固定 | [X-XHTTP] |
| 27 | Xray XHTTP | `mode:packet-up` 且 path 为 `/`、无 headers | 大量小 POST+固定路径形态 | mode/path/headers 组合 | info·D | CDN 后合法 API 也如此 | [X-XHTTP] |
| 28 | Xray WS/gRPC | ws `path:/`、grpc `serviceName:GunService`(默认) | 默认路径/服务名是现成指纹库条目 | path=="/" 或 serviceName∈{GunService,""} | warning·C | 反代后路径被改写，配置外不可见 | [M-TR] |
| 29 | sing-box | `tls.fragment:true` 用于普通代理出站（非直连被封 SNI） | 官方：只对付简单防火墙、不应规避真审查；分片时序异常 | fragment=true 且 outbound 为代理协议 | info·B | 确实只为某个被封 SNI 直连 | [S-TLS] |
| 30 | sing-box | `tls.utls.enabled:true`（已开） | 官方 Not Recommended：uTLS 多次被发现指纹漏洞 | utls.enabled==true 时提示残余风险而非错误 | info·B | 不开更差（Go 指纹）；文案须平衡 | [S-TLS] |
| 31 | sing-box | utls fingerprint 为已移除值 `chrome_psk*`/`chrome_pq*` | 静默回落 chrome，用户以为的指纹不存在 | 值∈移除表 | warning·B | 旧配置兼容回落本是设计 | [S-TLS] |
| 32 | sing-box | `tls.ech.enabled:true` 且无 `config/config_path`（靠 DNS 取 ECHConfig） | ECH 扩展可被识别丢弃；DNS 取配置环节可被污染/封锁 | ech.enabled 且 config 两字段皆空 | info·A | 大 CDN 外层名下 ECH 正常工作 | [S-TLS] |
| 33 | sing-box | QUIC 出站（hy2/tuic）配 `utls`/`fragment` | QUIC 上这些字段无效，假安全感 | type∈{hysteria2,tuic} 且 tls.utls/fragment 存在 | warning·B | 字段被忽略无害，但误导用户 | [S-TLS] |
| 34 | sing-box ShadowTLS | `version:1`（默认）或 `2` | v1/v2 已被证明可区分，社区共识须 v3 | version 缺失或 <3 | warning·C | 旧客户端兼容 | [S-STLS] |
| 35 | sing-box ShadowTLS | v3 但 `strict_mode:false`/缺失 | 非严格模式对探测的响应形态可区分 | version=3 且 strict_mode≠true | warning·C | 兼容性原因关严格模式 | [S-STLS] |
| 36 | sing-box ShadowTLS | `wildcard_sni:all` | 任意 SNI 都转发，成开放转发面/扫描目标 | wildcard_sni=="all" | warning·B | 故意做多域名借用 | [S-STLS] |
| 37 | sing-box ShadowTLS | 内层 SS 入站监听非 loopback（与 ShadowTLS 同文件） | 裸 SS 端口与伪装端口同 IP，探测直达真协议 | shadowsocks inbound listen 非 127.0.0.1/::1 且存在 shadowtls detour | warning·A | 内层端口有防火墙（配置外） | [U23] |
| 38 | sing-box AnyTLS | `padding_scheme:[]` 显式空（与省略不同语义时）或 stop 极小 | 无填充时 TLS-in-TLS 包长特征回归 | padding_scheme 为空数组（须核版本语义） | info·C | 版本差异：空=默认的版本会误报，须按版本门控 | [S-ANY] |
| 39 | sing-box AnyTLS | AnyTLS 无 `fallback` 且端口 443 | 未认证探测响应与真 HTTPS 不同（官方称无证据被按此检测） | fallback 与 fallback_for_alpn 皆空 | info·B | 官方明确降级此风险，勿夸大 | [S-ANY] |
| 40 | sing-box | `multiplex.enabled:false`/缺失于 SS/VMess over TLS | 无 mux 时封装 TLS 握手检出率显著更高 | multiplex 未开且外层为 TLS | info·A | mux 有队头阻塞/兼容代价 | [U24] |
| 41 | mihomo | `client-fingerprint` 缺失于 tls/reality 节点 | 同 #6（mihomo 默认无 uTLS） | type∈{vless,vmess,trojan,ss+shadow-tls...} 且字段缺失 | warning·C | 节点为 QUIC 时不适用，须排除 hy2/tuic | [M-TR] |
| 42 | mihomo | reality-opts 存在但无 `client-fingerprint` | REALITY 依赖 uTLS 塑形 ClientHello，缺失即形态错误 | reality-opts 非空且 client-fingerprint 空 | warning·B | 核心有默认指纹的版本 | [M-TR] |
| 43 | mihomo | ws-opts `headers.Host` 与 `servername`/sni 不一致 | 域名前置形态：CDN 多已拒绝 SNI≠Host，且更显眼 | Host≠servername 且两者皆非空 | warning·C | 合法 CDN 回源 Host 不同 | [M-TR] |
| 44 | mihomo | `max-early-data>0` 且 `early-data-header-name` 为默认 | 0-RTT early data 头形态+重放面 | max-early-data>0 | info·C | CDN 明确支持 early data | [M-TR] |
| 45 | mihomo | grpc-opts 缺失（默认 GunService） | 同 #28 | network=grpc 且 grpc-service-name 空/默认 | warning·C | 服务端确实默认名且在 CDN 后 | [M-TR] |
| 46 | mihomo | `smux.enabled:true` 但 protocol 为默认且 max-connections=1 | mux 收益有限却增帧形态（收益/风险提示） | smux 字段组合 | info·D | 调优中配置 | [M-TR] |
| 47 | mihomo SS | `plugin:obfs, plugin-opts.mode:http` | 明文 HTTP 伪装首包，后续全加密，现代 DPI 易识 | mode=="http" | warning·C | 只对付最简单过滤的网络 | [M-SS] |
| 48 | mihomo SS | `plugin:obfs, mode:tls, host` 为知名大站名但 server IP 与之无关 | 假 TLS 握手（非真握手）+SNI/IP 不匹配可主动验证 | mode=tls 且 host 为内置大站表 | info·C | host 为自有域名时不报（靠名单区分） | [M-SS] |
| 49 | mihomo SS | shadow-tls `version:1|2` | 同 #34 | plugin-opts.version<3 | warning·C | 旧服务端 | [M-SS] |
| 50 | mihomo | `ech-opts` 启用 | 同 #32 | ech-opts 非空 | info·A | 同 #32 | [M-TR] |
| 51 | Hysteria2 | 无 obfs 且 sni 为自有/可疑域名 | QUIC Initial 解密读 SNI，名单命中即封 | obfs 空且 sni/server_name 非空 | warning·A | sni 为未被封的普通域名时风险低，文案分级 | [U25] |
| 52 | Hysteria2 | 服务端无 `masquerade` | 未认证探测回 404/异常，与真 HTTP/3 站点可区分 | masquerade 缺失（服务端配置） | warning·B | 不在乎审查的部署官方允许省略 | [HY2] |
| 53 | Hysteria2 | `masquerade.type:string` 且 content 为默认/短字符串 | 固定短响应明显非真站点 | type=string 且 content 长度<阈值或为示例值 | info·C | 故意极简占位页 | [HY2] |
| 54 | Hysteria2 | obfs 开启同时配 masquerade | 官方：obfs 后不再是合法 HTTP/3，masquerade 对浏览器失效，配置自相矛盾 | obfs 非空且 masquerade 非空 | warning·B | 双实例分端口部署写在同一文件 | [HY2] |
| 55 | Hysteria2 | `up/down`（Brutal 带宽）声明远超合理值或上下行极不对称 | Brutal 不退让发送成流量行为特征；超声明致自伤丢包 | up/down 数值>阈值（如 >1Gbps）或比例>20:1 | info·C | 真实带宽确实如此 | [HY2] |
| 56 | Hysteria2 | 端口跳跃范围极大（如 `20000-50000`/`ports:all`） | 大范围 UDP 端口活动形态异常、易触发扫描告警 | ports 范围宽度>10000 | info·D | 服务端确实全端口监听（iptables REDIRECT） | [M-HY2] |
| 57 | Hysteria2 | `hop-interval` 为固定小值（如 5，mihomo 最小） | 周期性换端口时序规律 | hop-interval<=5 且为单值非范围 | info·D | 抗单端口封锁的激进策略 | [M-HY2] |
| 58 | Hysteria2 | `insecure:1`/`skip-cert-verify:true` 且无 pinSHA256 | 同 #4，QUIC 版 | 同 #4 逻辑 | warning·B | 自签+pin 时不报 | [HY2] |
| 59 | TUIC | `zero_rtt_handshake:true`/`reduce-rtt:true` | 0-RTT 重放面，参考实现明确不推荐 | 任一为真 | warning·B | 性能优先且接受重放风险 | [TUIC] |
| 60 | TUIC | `alpn` 非 `[h3]`（如 spdy/3.1 或空） | ALPN 异常于 HTTP/3 生态 | alpn 不含 h3 | info·C | 旧服务端要求 spdy/3.1 | [TUIC] |
| 61 | TUIC | v4 token 形态（mihomo token 字段） | 旧版协议、生态已弃，形态更易归类 | token 非空且 uuid 空 | info·C | 存量服务端 | [TUIC] |
| 62 | QUIC 通用 | hy2/tuic 端口非 443 且无 obfs | 非 443 的 QUIC 更稀有、更易被单独处置 | port≠443 且 obfs 空 | info·C | 443 被占/运营商封 443 UDP | [U25] |
| 63 | SS | 流密码 method（aes-*-cfb、rc4-md5、chacha20 等） | 无认证加密，主动探测/篡改面大，协议已淘汰 | method∈流密码表 | error·B | 极旧设备兼容 | [SS] |
| 64 | SS | AEAD 旧版（aes-256-gcm 等）无插件裸跑 | 全加密外观+重放探测面（2022 才有强制重放过滤） | method 为 SIP004 AEAD 且无 plugin/detour | warning·A | 有外层 TLS/ShadowTLS 时降级 | [U23] |
| 65 | SS | 2022 method 但 password 非 base64 定长密钥形态 | 配置错误或弱密钥，服务端可能回落/拒绝成探测信号 | 解码后长度≠16/32 字节 | error·B | 多用户拼接密钥（SIP023 `key1:key2`）须先拆分再判 | [SS] |
| 66 | SS | SIP002 URI 中 2022 userinfo 被 base64url 编码 | 违反 SIP002，客户端解析差异成兼容/识别问题 | ss:// 解析后 method 为 2022 且 userinfo 非明文 percent 形态 | warning·B | 非标准客户端自有格式 | [SS] |
| 67 | SS | simple-obfs `obfs-host` 为大站名（bing.com 等示例值） | 示例默认值成指纹库条目 | obfs-host∈示例表{bing.com,www.bing.com,...} | warning·C | 确实借用该站且服务端一致 | [SS] |
| 68 | SS | `udp-over-tcp` 开启且无外观层 | UDP 封装进全加密 TCP，形态同 #1 | udp_over_tcp/udp-over-tcp 为真且裸跑 | info·C | 网络只放 TCP 时必需 | [M-SS] |
| 69 | WireGuard | 原版 WG 直连（无 AmneziaWG/udp2raw/wstunnel 迹象） | 148/92 固定包长+固定头，DPI 一包识别，换端口无效 | type=wireguard 或 [Interface]/[Peer] 且无混淆字段 | warning·A | 非审查网络/企业 VPN 合法使用 | [WG] |
| 70 | WireGuard | `ListenPort:51820`（默认） | 默认端口扫描优先 | ListenPort==51820 或缺失 | info·C | 合法 WG 本就常用默认端口 | [WG] |
| 71 | WireGuard | `PersistentKeepalive` 固定值（如 25） | 周期小包时序特征 | persistent-keepalive>0 | info·D | NAT 保活必需，几乎人人开——宜最低级别或只作说明 | [WG] |
| 72 | WireGuard | `AllowedIPs:0.0.0.0/0,::/0` 全隧道且 endpoint 为境外单 IP | 长连接大流量单点形态（行为层，配置仅提示） | AllowedIPs 含全网段 | info·D | 全隧道是正常 VPN 用法，误报极高，只宜作上下文说明不计分 | [WG] |

补充候选（未计入 72，可作第二批）：Xray `finalmask` noise 固定包、sing-box `tls.engine` 非 go 时字段失效提示、mihomo `restls` script 默认值、hy2 `gecko` min/maxPacketSize 固定值、TUIC `heartbeat` 固定间隔、SS 多用户密钥复用、REALITY `minClientVer` 过高导致旧客户端回落真站点的差异响应、XHTTP `sessionIDPlacement` 默认路径形态、NaiveProxy 自签证书（官方警告改变流量行为、 defeating purpose）。

## 4. 优先级建议

- **P0（证据 A/B、误报低、先做）**：#1 裸全加密、#4/#58 insecure 无 pin、#10 无认证监听、#13/#14 REALITY target/限速、#18 REALITY 非 VLESS、#33 QUIC 上无效字段、#37 内层 SS 裸露、#51 QUIC SNI、#52 无 masquerade、#54 obfs+masquerade 矛盾、#63 流密码、#65 2022 密钥形态、#69 原版 WG。
- **P1（证据 B/C）**：#6/#41/#42 uTLS 缺失、#28/#45 默认路径/服务名、#34/#35/#49 ShadowTLS 版本、#47 obfs http、#59 TUIC 0-RTT、#64 旧 AEAD 裸跑、#67 示例 obfs-host。
- **P2（info 说明类，勿计入健康分扣分或轻扣）**：其余 D 级与时序类（#7、#22–24、#27、#46、#56、#57、#71、#72）。这类最容易把“正常配置”刷成满屏警告，损害工具可信度。

文案纪律：每条提示须含证据等级与“这不等于会被封”；健康分不应因 D 级项大幅下降；名单类检查（#2、#48、#67）须标注名单日期与来源，过期名单比没有名单更糟。

## 5. 静态配置分析不能证明什么（诚实边界）

1. **不能证明会被封**：封锁取决于审查者当时的名单、IP/ASN 声誉、邻居流量、地区与运营商、触发阈值与残余封锁状态——配置里一个都没有。同一配置在不同 IP/时间结果可完全相反。
2. **不能证明不会被封**：包长/时序分类（TLS-in-TLS）、跨层 RTT 差异、ML 流量分类、主动探测的响应细节都发生在运行时；字段齐全（Vision+mux+padding）只是降低已知检测面的重合度。
3. **看不到版本与实现差异**：SNI 切片、uTLS parrot 新旧、QUIC 库行为随核心版本变；配置不写版本时，检查只能按“未知”处理，不能默认最新或最旧。
4. **看不到服务端真实状态**：客户端配置里的借用 SNI 是否真被服务端接受、target 证书大小、masquerade 内容质量、fallback 是否真转发——静态只能查字段一致性。
5. **看不到配置外防护**：防火墙、反代改写路径、CDN 前置、端口转发、双实例分工都可能使一条警告不成立（误报）或使一条“安全”判断不成立（漏报）。
6. **名单类判断必然过期**：被封域名、示例默认值、默认端口表都是时间敏感的；必须带日期、允许用户关闭，且不能把名单命中写成确定性结论。
7. **行为类特征只能提示不能测量**：Brutal 速率、keepalive 周期、长连接比例的实际可分性取决于真实流量分布，配置数值只是先验。
8. 因此产品定位应是：**“配置形态与已知检测面的重合度审计”**，输出风险提示与改法，而不是“抗封评分/不会被封保证”。任何总分都须注明不含 IP、版本、运行时行为三项。

## 6. 来源对照表

| 短名 | URL | 类型 |
|---|---|---|
| X-R | https://xtls.github.io/en/config/transports/reality.html | Xray 官方 |
| X-TLS | https://xtls.github.io/en/config/transports/tls.html | Xray 官方 |
| R-README | https://github.com/XTLS/REALITY/blob/main/README.md | REALITY 官方 |
| X-FRAG | https://github.com/lcuwx2016/xtls/blob/HEAD/docs/en/config/outbounds/freedom.md | Xray 文档镜像（fragment/noises 字段） |
| X-XHTTP | https://lcuwx2016.github.io/xtls/en/config/transports/xhttp.html | Xray 文档镜像 |
| S-TLS | https://sing-box.sagernet.org/configuration/shared/tls/ | sing-box 官方 |
| S-STLS | https://sing-box.sagernet.org/configuration/inbound/shadowtls/ | sing-box 官方 |
| S-ANY | https://sing-box.sagernet.org/configuration/inbound/anytls/ | sing-box 官方 |
| M-TR | https://wiki.metacubex.one/en/config/proxies/transport/ | mihomo 官方 wiki |
| M-HY2 | https://wiki.metacubex.one/en/config/proxies/hysteria2/ | mihomo 官方 wiki |
| M-SS | https://wiki.metacubex.one/en/config/proxies/ss/ | mihomo 官方 wiki |
| HY2 | https://www.hy2.io/docs/advanced/Full-Server-Config/ | Hysteria2 官方文档（v2.hysteria.network 同源） |
| SS | https://shadowsocks.org/doc/sip002.html | Shadowsocks 官方 SIP002（SIP022 字段经同站及实现文档核对） |
| TUIC | https://docs.rs/crate/tuic-client/1.0.0-alpha0/source/README.md | TUIC 参考实现（字段名；sing-box/mihomo 差异见 2.2/2.3） |
| WG | https://courses.axx.no/rdwgcourse/level-4-expert/06-censorship-and-obfuscation/index.html | WG 混淆综述（二手；148/92 固定包长为协议结构事实） |
| U23 | https://www.usenix.org/conference/usenixsecurity23/presentation/wu-mingshi?ref=news.risky.biz | USENIX Security 2023 全加密流量检测 |
| U25 | https://www.usenix.org/conference/usenixsecurity25/presentation/zohaib | USENIX Security 2025 QUIC SNI 审查 |
| U24 | https://ensa.fi/slides/tls-usenix24-slides.pdf | USENIX Security 2024 封装 TLS 握手指纹（作者幻灯片） |

待核项（实现前须再核，勿凭本文直接编码）：Hysteria2 `listenHTTPS` 现行字段名与版本；sing-box AnyTLS `padding_scheme:[]` 在各版本的确切语义；Xray `finalmask` fragment/noise 的现行字段结构（freedom 旧写法已弃用）；mihomo restls/jls plugin-opts 完整字段；ECH 在各核心的 `ech-opts` 子字段名。
