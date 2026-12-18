# 社区踩坑收集（Community Pitfalls）

从社区真实报告里收集的误配置、报错与坑，并逐条判断能不能做成
ai-proxy-doctor 的静态检测。收集日期：2026-12-14。本文不收录任何帖子里的
真实凭据、真实 IP、UUID 或密钥；示例一律用保留网段/占位符。

## 收集方法与来源

- **Reddit（Arctic Shift 只读 API）**：`https://arctic-shift.photon-reddit.com`
  的 `/api/posts/search`。按任务清单试了 singbox、Clash、v2ray、selfhosted、
  WireGuard、hysteria、shadowsocks、xray 八个版面。实测限制：
  - 关键词搜索（`query=`/`title=`）在这些版面全部超时返回 422，
    改为拉取各版面最近 100 帖后本地按关键词过滤；
  - r/singbox 几乎无帖、r/Clash 是游戏版面、r/xray 与代理无关，
    这三个版面没有可用材料（如实记录，不硬凑）；
  - r/hysteria、r/shadowsocks 连最近帖子列表也超时；
  - 有效材料主要来自 r/WireGuard、r/v2ray、r/selfhosted。
- **GitHub issues / 讨论与社区总结**：SagerNet/sing-box、MetaCubeX/mihomo、
  XTLS/Xray-core、apernet/hysteria、EAimTY/tuic 相关 issue，以及把
  issue 结论汇总成文的社区指南（每条都给原始链接）。
- 每条候选检测在实现前都先与现有全部检测代码核对：已覆盖的标
  「已有覆盖」，本轮新实现的标检测代码，静态配置里判断不了的标
  「不可静态检测」并说明原因。

状态图例：✅ 本轮已实现 / ☑ 已有覆盖 / ⏸ 候选未实现 / 🚫 不可静态检测。

---

## sing-box

### 1. 内网直连规则排在 DNS 劫持前面，全部 DNS 失败
- 来源：https://github.com/rithsila/singbox-config/blob/HEAD/SKILL.md
- 核心：sing-box
- 症状：TUN 开启后所有域名解析失败、整机断网。
- 根因：`ip_is_private: true → direct` 排在 `hijack-dns` 前面时，
  发给 TUN 网关（内网地址）的 DNS 先命中直连，被送到不存在的解析器。
- 候选检测：TUN 存在且私网直连规则在第一条 hijack-dns 之前 → 警告。
- 状态：✅ `route/dns-hijack-after-private-direct`

### 2. protocol:dns 规则前面没有 sniff，规则永远不命中
- 来源：https://github.com/minlaxz/nekohasekai/blob/HEAD/docs/research/sing-box-route-matching.md
- 核心：sing-box
- 症状：写了 `protocol: dns → hijack-dns`，但 DNS 还是漏/不走预期路径。
- 根因：`protocol` 匹配依赖 sniff 先识别流量；`port: 53` 不需要 sniff。
  没有前置 sniff 时 protocol 规则可能永远不命中。
- 候选检测：protocol 含 dns、无端口匹配、且前面没有 sniff 规则 → 警告。
- 状态：✅ `route/protocol-dns-without-sniff`

### 3. DoH 的 detour 指向 urltest 组，报 missing supported outbound
- 来源：https://github.com/SagerNet/sing-box/issues/3792
- 核心：sing-box
- 症状：`dns: exchange failed ...: missing supported outbound`，全部解析失败。
- 根因：urltest 组没有可供 DNS 传输直接拨号的单一出口，测速本身又需要 DNS。
- 候选检测：https/h3 DNS 服务器的 detour 指向 urltest 类型出站 → 警告。
- 状态：✅ `dns/detour-urltest`

### 4. 代理服务器地址抄成了 FakeIP
- 来源：https://github.com/bojieli/tunless/blob/HEAD/docs/MACOS.md （假 IP 被当真地址使用的一类问题）
- 核心：sing-box / mihomo / Xray 通用
- 症状：节点永远连不上，日志像超时。
- 根因：把一次 FakeIP/FakeDNS 解析结果抄进配置当服务器地址；假地址只在
  核心内部存在，拨它到不了真实服务器。
- 候选检测：出站 server IP 落在 FakeIP/FakeDNS 范围内 → 错误。
- 状态：✅ `outbound/server-is-fakeip`、`xray/outbound-server-is-fakedns`

### 5. TUN 模式 DNS 只剩 dhcp://auto，明文泄漏给运营商
- 来源：https://github.com/2dust/v2rayn/issues/8865
- 核心：sing-box（客户端生成配置）
- 症状：TUN 开启后 DNS 全部走本地 DHCP 解析器，泄漏测试显示运营商 DNS。
- 根因：生成配置里只有一个 dhcp DNS 服务器，自定义 DoH 没被带进来，
  DNS 规则还引用不存在的服务器名。
- 候选检测：dhcp/local 服务器、悬空引用。
- 状态：☑ 已有覆盖（`dns/dhcp-leak`、`dns/local-resolver`、
  `dns/rule-server-undefined` 等）

### 6. 明文远程 DNS 无 detour 直连，健康检查连环失败
- 来源：https://stan370.github.io/en/2026/09/15/macos-tun/
- 核心：sing-box
- 症状：ping 通、网页全挂，日志 `process DNS packet: ... connection refused`，
  urltest 节点全灭，macOS 甚至杀掉 TUN。
- 根因：远程明文 UDP 53 无 detour 从物理网卡直出被丢弃/重置，
  urltest 探测域名解析又依赖这个死掉的 DNS。
- 候选检测：明文 DNS 直连、加密 DNS 直连。
- 状态：☑ 已有覆盖（`dns/plaintext-via-direct`、`dns/encrypted-via-direct`）

### 7. local DNS 与 TUN auto_route 形成解析死循环
- 来源：https://github.com/6buO5piO/sing-box-magicnet/issues/880 （镜像自 SagerNet/sing-box#3636）
- 核心：sing-box
- 症状：TUN + `type: local` DNS 时解析无限循环。
- 根因：系统解析器发出的查询又被 TUN 捕获回 sing-box。
- 候选检测：TUN auto_route + local DNS 服务器被规则/final 引用。
- 状态：⏸ 候选未实现（需区分平台与 exclude_uid 等合法豁免，易误报；
  已有 `dns/local-resolver` 部分覆盖）

### 8. Tailscale endpoint 缺默认解析器，missing default resolvers
- 来源：https://github.com/SagerNet/sing-box/issues/2938
- 核心：sing-box
- 症状：`dns: exchange failed ...: missing default resolvers`。
- 根因：endpoint 需要解析控制面域名，但配置没有可用的默认 DNS 解析器。
- 候选检测：tailscale endpoint + 无 dns.final/默认解析器。
- 状态：⏸ 候选未实现（已有 endpoint/tailscale 系列与 `dns/no-final`；
  精确触发条件需对照版本行为再定）

### 9. 代理域名与 DNS 互相等待的开机死锁
- 来源：https://github.com/minlaxz/nekohasekai/blob/HEAD/docs/research/sing-box-tun-inbound.md
  及第 6 条的死锁分析
- 核心：sing-box
- 症状：开机后节点全灭、DNS 全灭，单看每一块配置都“没错”。
- 根因：代理服务器域名靠某个 DNS 解析，而那个 DNS 的 detour 又经过
  这个代理（或包含它的 selector）出去。
- 候选检测：outbound 域名 + domain_resolver/default_domain_resolver
  指向的 DNS detour 回到该 outbound → 错误。
- 状态：✅ `dns/bootstrap-detour-loop`

### 10. Clash API 端口与入站端口冲突
- 来源：社区常见启动报错 `address already in use`（控制面板与 mixed 入站
  都用同一端口）；同类问题见 mihomo 的端口冲突报告。
- 核心：sing-box
- 症状：启动失败，或控制面板/代理入站其中一个起不来。
- 根因：external_controller 与入站 listen_port 相同且监听地址重叠。
- 候选检测：端口相同且地址重叠 → 错误（已有入站之间冲突检测，
  未覆盖控制面板）。
- 状态：✅ `experimental/clash-controller-port-conflict`

### 11. TUN 地址与 FakeIP 范围重叠
- 来源：https://github.com/minlaxz/nekohasekai/blob/HEAD/docs/research/sing-box-tun-inbound.md
- 核心：sing-box
- 症状：连假地址的流量行为怪异、路由错乱。
- 根因：TUN 接口网段与 FakeIP 网段重叠，同一批地址两种含义。
- 候选检测：TUN address 网段与 fakeip inet 范围重叠 → 错误。
- 状态：✅ `tun/address-overlaps-fakeip`

### 12. FakeIP 范围用公网地址段（如 28.0.0.0/8）
- 来源：https://github.com/MetaCubeX/mihomo/issues/2072 （配置里
  fake-ip-range 为公网段的实例）
- 核心：sing-box / mihomo
- 症状：某些真实网站连不上或被假地址遮住。
- 根因：假答案占用了属于真实主机的公网地址空间。
- 候选检测：FakeIP 范围为全球可路由地址 → 提示（不少模板故意这样写，
  故只提示不警告）。
- 状态：✅ `fakeip/range-public`、`mihomo/fake-ip-range-public`

### 13. Shadowsocks 2022 用自由密码、密钥长度不对
- 来源：https://potatso.com/docs/protocols/shadowsocks/
- 核心：sing-box / mihomo / Xray（后两者已有覆盖）
- 症状：连不上且无握手报错，像超时。
- 根因：2022-blake3 方法要求 base64 密钥且长度固定
  （aes-128 为 16 字节，其余 32 字节），不是自由密码。
- 候选检测：sing-box ss 出站/入站密码 base64 解码长度校验 → 错误。
- 状态：✅ `outbound/shadowsocks-2022-key-length`
  （mihomo `mihomo/proxy-ss-2022-key-length`、Xray `xray/ss-2022-key-length`
  此前已有）

### 14. 旧版字段被新版核心拒绝（sniff/domain_strategy 写在入站上等）
- 来源：https://github.com/xxxKimihiro/KonoBoxForAndroid/pull/30
- 核心：sing-box
- 症状：升级核心后启动即报 decode error。
- 根因：1.12/1.13 移除的字段（入站 sniff、inet4_address、WireGuard
  出站等）还留在生成配置里。
- 候选检测：已移除字段检测。
- 状态：☑ 已有覆盖（`inbound/legacy-sniff-fields`、
  `inbound/tun-inet-address-deprecated`、
  `outbound/wireguard-outbound-deprecated`、`dns/legacy-address-format` 等）

### 15. REALITY 客户端关掉 uTLS
- 来源：https://dev.to/ricco020/sing-box-reality-7-broken-configs-tested-and-the-error-each-one-prints-sing-box-1149-2b24
- 核心：sing-box
- 症状：启动失败 `uTLS is required by reality client`，或握手被拒。
- 根因：REALITY 客户端必须呈现浏览器指纹。
- 候选检测：reality 开启但 utls 未启用。
- 状态：☑ 已有覆盖（`tls/utls-fingerprint-without-enabled` 等；
  显式 `utls.enabled: false` 且无 fingerprint 的组合列为后续候选）

---

## mihomo（Clash.Meta）

### 16. fake-ip-filter 写了 *，FakeIP 悄悄失效
- 来源：https://github.com/MetaCubeX/mihomo/issues/1546 （配置中
  fake-ip-filter 含 `*` 的实例）
- 核心：mihomo
- 症状：FakeIP 模式开了，但域名拿到真实 IP，分流不按预期。
- 根因：黑名单模式下 `*` 表示所有域名都不给假 IP。
- 候选检测：fake-ip 模式 + 黑名单 + 过滤含 `*` → 警告
  （白名单模式的 `*` 是合法写法，不报）。
- 状态：✅ `mihomo/fake-ip-filter-all-blacklist`

### 17. fake-ip-filter-mode 理解反了（黑白名单）
- 来源：https://github.com/MetaCubeX/mihomo/issues/2072
- 核心：mihomo
- 症状：想让国内域名返回真实 IP，结果还是假 IP（或反过来）。
- 根因：blacklist = 命中过滤的给真实 IP；whitelist = 只有命中的给假 IP，
  语义与直觉相反。
- 候选检测：模式与过滤内容组合提示。
- 状态：⏸ 候选未实现（意图无法从配置推断；第 16 条覆盖了最极端的一种）

### 18. TUN 的 dns-hijack 只写 any:53，TCP DNS 绕过
- 来源：https://github.com/MetaCubeX/mihomo/issues/854 及社区 TUN/DNS
  泄漏指南 https://clashmetaapp.com/en/blog/articles/clash-tun-dns-leak-prevention-yaml-2026.html
- 核心：mihomo
- 症状：UDP 查询被劫持，TCP 53 查询走系统解析器，泄漏测试不一致。
- 根因：`any:53` 只覆盖 UDP，TCP 需要 `tcp://any:53`。
- 候选检测：tun 开启、dns-hijack 非空但无 tcp:// 条目 → 提示。
- 状态：✅ `mihomo/tun-dns-hijack-udp-only`

### 19. Windows TUN 不开 strict-route 时 IPv6 DNS 泄漏
- 来源：https://github.com/MetaCubeX/mihomo/issues/854
- 核心：mihomo
- 症状：抓包看到物理网卡向路由器 IPv6 DNS 发查询。
- 根因：Windows 智能多宿主解析在所有网卡上发查询，strict-route 的
  WFP 规则才能拦住。
- 候选检测：TUN 未开 strict-route。
- 状态：☑ 已有覆盖（`mihomo/tun-no-strict-route`）

### 20. GEOIP 规则不加 no-resolve 触发额外解析
- 来源：https://dementor.cn/en/gemini-routing/ （规则顺序与解析时机一类问题）
  及 Clash 社区长期共识
- 核心：mihomo
- 症状：分流慢、DNS 泄漏测试出现意外解析器、结果与连接不一致。
- 根因：为判断 GEOIP/IP-CIDR 规则，核心先解析域名。
- 候选检测：GEOIP/IP-CIDR/IP-CIDR6 规则无 no-resolve → 提示。
- 状态：✅ `mihomo/geoip-rule-resolves-dns`

### 21. REALITY 节点没写 client-fingerprint
- 来源：https://www.lddi.net/en/tutorials/proxy-guide?chapter=6
- 核心：mihomo
- 症状：REALITY 节点握手失败或易被识别。
- 根因：mihomo REALITY 客户端必须呈现浏览器 TLS 指纹，该字段必填。
- 候选检测：reality-opts 存在且节点/全局都无 client-fingerprint → 警告。
- 状态：✅ `mihomo/proxy-reality-no-fingerprint`

### 22. Shadowsocks 插件节点开 udp: true
- 来源：https://github.com/ExclaveNetwork/Exclave/wiki/Configuration
- 核心：mihomo / Shadowsocks 通用
- 症状：TCP 正常，通话/游戏/DNS 等 UDP 不通或绕行。
- 根因：SIP003 插件只包装 TCP，UDP 不经过插件。
- 候选检测：ss 节点有 plugin 且 udp: true → 警告。
- 状态：✅ `mihomo/proxy-ss-plugin-udp`

### 23. 订阅/规则提供者用 http:// 明文下载
- 来源：社区订阅泄漏/投毒报告的共性问题；对照
  https://github.com/MetaCubeX/mihomo/issues/1763 （provider 更新失败一类）
- 核心：mihomo
- 症状：订阅 token/节点凭据被路径上的人看到，或规则被篡改。
- 根因：provider URL 为 http 明文（geox-url 此前已有 https 校验，
  provider 没有）。
- 候选检测：proxy-providers/rule-providers 的 url 以 http:// 开头 → 警告。
- 状态：✅ `mihomo/provider-url-plaintext`

### 24. TUN 把 FakeIP 网段排除出路由
- 来源：https://clashxxx.com/en/blog/articles/clash-tun-fake-ip-dns-leak-fix-2026.html
- 核心：mihomo
- 症状：拿到假 IP 后连接无处可去，网页打不开。
- 根因：route-exclude-address 含 FakeIP 网段，假地址被送出 TUN
  到真实网络。
- 候选检测：route-exclude-address 与 fake-ip-range 重叠 → 警告。
- 状态：✅ `mihomo/tun-route-exclude-fakeip`

### 25. FakeIP 让系统服务域名解析到假地址（Apple CloudKit 等）
- 来源：https://github.com/clash-verge-rev/clash-verge-rev/issues/7341
  及 https://github.com/bojieli/tunless/blob/HEAD/docs/MACOS.md
- 核心：mihomo
- 症状：公证/系统服务超时，域名解析到 198.18 段。
- 根因：需要真实地址的系统域名没进 fake-ip-filter。
- 候选检测：fake-ip 模式且过滤里没有常见系统域名。
- 状态：⏸ 候选未实现（系统域名清单随平台变化，硬编码易过期/误报）

### 26. respect-rules 开了但 DNS 出口仍泄漏
- 来源：https://github.com/MetaCubeX/mihomo/issues/1594
- 核心：mihomo
- 症状：IP 显示国外，DNS 出口显示国内。
- 根因：respect-rules、nameserver-policy、fake-ip-filter 白名单与
  dns-hijack 为空等组合下，查询没有按预期路径走。
- 候选检测：respect-rules 无 proxy-server-nameserver、dns-hijack 为空等。
- 状态：☑ 已有覆盖（`mihomo/respect-rules-no-proxy-server-nameserver`、
  `mihomo/tun-no-dns-hijack`、`mihomo/dns-plaintext` 等）

---

## Xray

### 27. domainStrategy AsIs 让 geoip:cn 永远不命中
- 来源：https://dementor.cn/en/gemini-routing/
- 核心：Xray
- 症状：配了 geoip:cn 直连，国内流量还是走代理。
- 根因：AsIs 不为 IP 规则解析域名，geoip 规则对域名请求不命中。
- 候选检测：domainStrategy 显式 AsIs 且规则含 geoip: → 警告。
- 状态：✅ `xray/routing-asis-ip-rules`

### 28. REALITY 客户端没写 fingerprint
- 来源：https://velivpn.com/guides/reality-verification-failed/
- 核心：Xray
- 症状：客户端拒绝配置或握手被拒，日志只有笼统的验证失败。
- 根因：REALITY 客户端必须带 uTLS 指纹（fp）。
- 候选检测：出站 realitySettings 无 fingerprint → 警告
  （服务端不需要，不报）。
- 状态：✅ `xray/reality-no-fingerprint`

### 29. REALITY 四件套对不上：公钥/shortId/SNI/flow
- 来源：https://tunnelhq.com/blog/xray-reality-not-working/ 、
  https://github.com/xtls/xray-core/issues/2728
- 核心：Xray / sing-box / mihomo 通用
- 症状：客户端 `received real certificate` / `reality verification
  failed`，服务端 `REALITY: processed invalid connection`，三种错误
  日志长得一样。
- 根因：pbk 与服务端私钥不配、sid 不在 shortIds、sni 不在 serverNames、
  flow 两端不一致、dest 不是可达的 TLS 1.3 站点等。
- 候选检测：单份配置内能查的：dest 不在 serverNames、空 shortId、
  flow 与传输不兼容、serverName 缺失。
- 状态：☑ 已有覆盖（`xray/reality-dest-not-in-server-names`、
  `xray/reality-empty-short-id-allowed`、`xray/vision-over-non-tcp`、
  `xray/reality-no-server-name` 等）；跨端比对 🚫 不可静态检测
  （只有一份配置时无从比对）

### 30. 嗅探 destOverride 写了 fakedns 却没配地址池
- 来源：Xray FakeDNS 社区配置讨论的共性错误（对照
  https://2v2ray.com/en/blog/articles/xray-routing-json-deep-dive-2026.html
  的嗅探说明）
- 核心：Xray
- 症状：域名规则不命中，FakeDNS 像没开一样。
- 根因：destOverride 引用 fakedns，但顶层没有 fakedns 池、
  dns.servers 里也没有 "fakedns"。
- 候选检测：嗅探开启且 destOverride 含 fakedns 且无池 → 警告
  （此前只有反方向的 `xray/fakedns-not-used`）。
- 状态：✅ `xray/sniffing-fakedns-without-pool`

### 31. 负载均衡器只能选到直连/拦截
- 来源：Xray balancer selector 前缀匹配的社区误用（selector 写成
  出站名子串而非前缀、或只匹配到 direct）
- 核心：Xray
- 症状：流量进了 balancer 却永远直连/被拦截，节点测速再好也没用。
- 根因：selector 前缀只匹配到 freedom/blackhole 出站。
- 候选检测：balancer 匹配到的出站（含 fallback）全是
  freedom/blackhole → 警告。
- 状态：✅ `xray/balancer-only-direct`

### 32. DNS 出站定义了却没有规则把 DNS 送给它
- 来源：Xray DNS 劫持配置的共性遗漏（对照第 30 条的路由说明）
- 核心：Xray
- 症状：以为开了 DNS 劫持，实际查询照常走系统解析器。
- 根因：protocol dns 出站存在，但没有 port 53 规则指向它，
  它也不是默认（第一个）出站。
- 候选检测：dns 出站非首位且无规则引用其 tag → 提示。
- 状态：✅ `xray/dns-outbound-unrouted`

### 33. 规则顺序反了：兜底规则在前面
- 来源：https://dementor.cn/en/gemini-routing/
- 核心：Xray / mihomo / sing-box 通用
- 症状：精确规则写了却永远不生效，无任何报错。
- 根因：路由从上往下首个命中即停，宽泛/兜底规则遮住了后面的规则。
- 候选检测：全匹配规则之后还有规则。
- 状态：☑ 已有覆盖（`xray/routing-rule-unreachable`、
  `mihomo/rule-match-not-last`、`route/unreachable-rule`）

### 34. 不开嗅探，域名规则对 IP 请求失效
- 来源：https://dementor.cn/en/gemini-routing/
- 核心：Xray
- 症状：domain/geosite 规则大面积不命中。
- 根因：请求只带已解析 IP 时，没有嗅探就恢复不出域名。
- 候选检测：有 protocol/attrs 规则但嗅探全关等。
- 状态：☑ 已有覆盖（`xray/routing-attrs-no-sniffing`、
  `xray/sniffing-dest-override`）

---

## Hysteria2

### 35. 客户端 tls.sni 与 server 主机名不一致，证书验证失败
- 来源：https://dementor.cn/en/troubleshooting/hysteria2-connect-failed/
- 核心：Hysteria2
- 症状：`tls: bad certificate`，服务器明明可达。
- 根因：SNI 不是证书覆盖的域名（抄配置时改了 server 没改 sni，或反之）。
- 候选检测：client server 为域名、tls.sni 为另一个域名 → 警告。
- 状态：✅ `hysteria2/tls-sni-server-mismatch`

### 36. obfs 密码与 auth 密码共用一个
- 来源：https://dementor.cn/en/troubleshooting/hysteria2-connect-failed/
  （obfs 只在一端设置/密码对不上时服务端毫无日志一类问题）
- 核心：Hysteria2
- 症状：泄漏一处等于两层全失守；轮换一个密码弄坏只更新了另一个的客户端。
- 根因：两个不同层级的秘密用了同一个值（图省事复制粘贴）。
- 候选检测：obfs 密码等于任一 auth 密码 → 警告（不回显密码本身）。
- 状态：✅ `hysteria2/obfs-password-reuses-auth`

### 37. 回落站反向代理回自己的监听端口
- 来源：https://github.com/minlaxz/nekohasekai/blob/HEAD/docs/research/hysteria2.md
  （masquerade 行为说明）
- 核心：Hysteria2
- 症状：未认证探测看到的不是形态借用网站，而是循环/异常响应。
- 根因：masquerade.proxy.url 指向本机回环的同一端口，即 Hysteria 自己。
- 候选检测：masquerade 代理 URL 为回环地址且端口等于 listen 端口 → 警告。
- 状态：✅ `hysteria2/masquerade-proxy-loop`

### 38. 云防火墙只开了 TCP 没开 UDP / 端口跳跃范围没开
- 来源：https://dementor.cn/en/troubleshooting/hysteria2-connect-failed/
- 核心：Hysteria2（及所有 UDP 协议）
- 症状：`timeout: no recent network activity`，服务端无日志。
- 根因：安全组 TCP/UDP 是两条规则；只开 443/tcp 时 QUIC 一个包都进不来；
  端口跳跃还要开整个 UDP 范围。
- 候选检测：无（防火墙状态不在配置文件里）。
- 状态：🚫 不可静态检测（文档提示：先查 UDP 可达性，再查配置）

### 39. ACME 签发失败：80 端口被占/DNS 没指过来/证书路径读不了
- 来源：https://dementor.cn/en/hysteria2-install/
- 核心：Hysteria2
- 症状：服务反复重启，日志里 ACME 报错；或手动证书路径在 root 家目录下
  服务用户读不了。
- 根因：HTTP-01 需要 80 端口空闲且 A 记录指向本机；证书文件权限不对。
- 候选检测：acme 字段完整性已有覆盖；端口占用/权限不在配置内。
- 状态：☑ 已有覆盖（`hysteria2/acme-*` 系列）+ 🚫 运行环境部分不可静态检测

### 40. 带宽方向写反 / ignoreClientBandwidth 语义反直觉
- 来源：https://github.com/minlaxz/nekohasekai/blob/HEAD/docs/research/hysteria2.md
- 核心：Hysteria2
- 症状：速度被莫名限住，或 BBR 客户端被拒。
- 根因：up/down 是服务器视角；ignoreClientBandwidth 在有/无带宽设置时
  含义相反。
- 候选检测：带宽数值合理性、单向设置、被忽略等。
- 状态：☑ 已有覆盖（`hysteria2/bandwidth-*` 系列）

### 41. obfs 与 masquerade 同时开，形态借用失效
- 来源：https://github.com/minlaxz/nekohasekai/blob/HEAD/docs/research/hysteria2.md
- 核心：Hysteria2
- 症状：探测者看到的是沉默而不是网站，形态借用白配。
- 根因：混淆后端口不再说真 QUIC，无法装成 HTTP/3 网站。
- 候选检测：obfs 与 masquerade 并存。
- 状态：☑ 已有覆盖（`hysteria2/obfs-masquerade-conflict`）

---

## TUIC

### 42. ALPN 抄了 TCP 配置，带 http/1.1/h2
- 来源：https://github.com/ExclaveNetwork/Exclave/wiki/Configuration
- 核心：TUIC
- 症状：握手后连接失败，或协商出 TUIC 不会说的协议。
- 根因：TUIC over QUIC 只协商 h3；mihomo/sing-box 服务端要求显式 h3，
  原版实现默认无 ALPN，混写最容易出事。
- 候选检测：alpn 同时含 h3 与 http/1.1/h2 → 警告
  （缺 h3 此前已有 `tuic/alpn-no-h3`）。
- 状态：✅ `tuic/alpn-http-extra`

### 43. disable_native_certs 开了却没给 certificates
- 来源：TUIC 参考客户端配置说明（certificates/disable_native_certs 字段）
  https://hub.docker.com/r/liyuanbiao/tuic-client
- 核心：TUIC
- 症状：证书验证必然失败，最后被逼开 skip_cert_verify。
- 根因：系统 CA 被禁用、自定义 CA 列表又为空，没有任何信任根。
- 候选检测：disable_native_certs: true 且 certificates 空/缺失 → 错误。
  （同时把该字段补进已知字段表，避免误报 unknown-field。）
- 状态：✅ `tuic/disable-native-certs-no-certs`

### 44. 本地 SOCKS 密码与服务器密码相同
- 来源：凭据复用的共性问题（同第 36 条）
- 核心：TUIC
- 症状：本地代理密码泄漏 = 服务器账号凭据泄漏。
- 根因：local.password 与 relay.password 复制成同一个。
- 候选检测：两者相等 → 警告（不回显密码）。
- 状态：✅ `tuic/local-auth-reuses-relay-password`

### 45. disable_sni / SNI 与证书域名对不上
- 来源：https://github.com/ExclaveNetwork/Exclave/wiki/Configuration
- 核心：TUIC
- 症状：TLS 握手失败，日志只说证书/SNI 问题。
- 根因：关了 SNI 又用需要 SNI 分流/验证的证书，或 SNI 不是证书域名。
- 候选检测：disable_sni、SNI 格式/IP。
- 状态：☑ 已有覆盖（`tuic/disable-sni`、`tuic/sni-invalid`、`tuic/sni-ip`）

### 46. 0-RTT 重放风险被当性能开关乱开
- 来源：TUIC 参考配置注释（zero_rtt_handshake 警告）
  https://hub.docker.com/r/liyuanbiao/tuic-client
- 核心：TUIC
- 症状：无症状，但有重放攻击面。
- 根因：0-RTT 早期数据可被重放，收益又因多路复用很小。
- 候选检测：zero_rtt_handshake 开启。
- 状态：☑ 已有覆盖（`tuic/zero-rtt-replay`）

---

## WireGuard / Shadowsocks 通用

### 47. 握手成功但没网：服务器没开转发/NAT
- 来源：https://www.reddit.com/r/WireGuard/comments/1y1slnp/wireguard_handshake_succeeds_but_internet_stops/
  及 https://thebackroomtech.com/wireguard-handshake-no-traffic-allowedips-mtu-nat-fix/
- 核心：WireGuard
- 症状：显示最近握手和流量，一开隧道就没网。
- 根因：服务器 IP 转发未开或没有 MASQUERADE，客户端只能到服务器本身。
- 候选检测：服务器形态（ListenPort + peer 无 Endpoint）且已有
  PostUp/PreUp 钩子但里面没有 FORWARD/MASQUERADE → 提示。
  （完全没有钩子的纯隧道内访问是合法干净配置，故不报，避免误报；
  这是本条的收窄版。）
- 状态：✅ `wireguard/server-no-nat-hooks`（收窄版）

### 48. DNS 写成端点 IP，查询绕过隧道
- 来源：https://www.reddit.com/r/WireGuard/comments/1xsyyuf/i_had_an_ip_leak_on_my_vpn_thats_hosted_through/
  （IP/DNS 泄漏一类报告）
- 核心：WireGuard
- 症状：DNS 泄漏，或 DNS 根本不应答。
- 根因：wg-quick 给端点保留隧道外主机路由，DNS 指向端点 IP 就绕出隧道。
- 候选检测：DNS IP 等于任一 peer Endpoint IP → 警告。
- 状态：✅ `wireguard/dns-equals-endpoint`

### 49. 多个 peer 共用同一个 PresharedKey
- 来源：https://www.reddit.com/r/WireGuard/comments/1yc1015/
  （PSK 轮换讨论的反面：共用即连累）
- 核心：WireGuard
- 症状：无症状；一份客户端配置泄漏连累所有共用 peer。
- 根因：图省事给所有 peer 发同一把 PSK。
- 候选检测：PresharedKey 在 peer 间重复 → 警告（不回显密钥）。
- 状态：✅ `wireguard/presharedkey-reuse`

### 50. 酒店/运营商网络封 UDP，默认端口 51820 假死
- 来源：https://www.reddit.com/r/WireGuard/comments/1yjjc7n/why_wireguard_dies_on_hotel_wifi_and_4g/
  及 https://www.reddit.com/r/WireGuard/comments/1xqi18s/wireguard_handshake_packages_gets_filtered/
- 核心：WireGuard（及所有 UDP 协议）
- 症状：家里完美，酒店 Wi-Fi/4G 显示已连接但什么都不通。
- 根因：访客网络只放行 TCP 80/443 与 UDP 53/443，WireGuard 纯 UDP
  被过滤；客户端仍显示“已连接”。
- 候选检测：无（网络环境不在配置里；把端口改到 443 是部署建议，
  不是配置错误）。
- 状态：🚫 不可静态检测

### 51. 隧道开着但定位/出口没变（分流或 AllowedIPs 太窄）
- 来源：https://www.reddit.com/r/WireGuard/comments/1xeuewg/tunnel_not_affecting_location/
  及 https://www.reddit.com/r/WireGuard/comments/1yid1zl/android_wireguard_split_tunnel_configuration/
- 核心：WireGuard
- 症状：握手正常，App 显示的还是本地位置。
- 根因：AllowedIPs 只含隧道网段（分流），或 IPv6 没进隧道，
  或 DNS 没走隧道。
- 候选检测：IPv4/IPv6 泄漏、DNS 在隧道外等。
- 状态：☑ 已有覆盖（`wireguard/ipv4-leak`、`wireguard/ipv6-leak`、
  `wireguard/dns-outside-tunnel`）

### 52. Endpoint 域名 IP 变了，客户端还连旧地址
- 来源：https://lightscend.co.jp/wordpress/en/wireguard-x-vpn-2/
- 核心：WireGuard
- 症状：动态 DNS 换 IP 后隧道再也握不上手，重启就好。
- 根因：WireGuard 只在加载配置时解析 Endpoint 域名，之后不重解析。
- 候选检测：Endpoint 为域名时提示重解析问题。
- 状态：☑ 已有覆盖（`wireguard/endpoint-hostname-bootstrap`）

### 53. MTU 黑洞：ping 通、网页卡死
- 来源：https://thebackroomtech.com/wireguard-handshake-no-traffic-allowedips-mtu-nat-fix/
- 核心：WireGuard
- 症状：小包通、大包（HTTPS/SSH）卡住。
- 根因：PPPoE/多层封装下 MTU 过大且 ICMP 碎片通知被过滤。
- 候选检测：MTU 数值合理性。
- 状态：☑ 已有覆盖（`wireguard/mtu-absurd`、
  `wireguard/mtu-high-fragmentation`）

### 54. Shadowsocks 插件 host 默认值各家不一致
- 来源：https://github.com/ExclaveNetwork/Exclave/wiki/Configuration
- 核心：Shadowsocks
- 症状：同一节点在一个客户端能连、另一个不能。
- 根因：v2ray-plugin 不写 host 时官方默认某个公共域名，
  其他实现默认不同，服务端按 Host 分流时对不上。
- 候选检测：plugin-opts 缺 host。
- 状态：⏸ 候选未实现（缺 host 在很多部署里合法，误报风险高；
  已有 `mihomo/proxy-ss-plugin-opts-missing` 覆盖更粗的一层）

### 55. 游戏/UDP 流量不走代理
- 来源：https://www.reddit.com/r/V2Ray/comments/y9gi3h/game_traffic_not_routing_through_v2rayn/
- 核心：v2ray/Xray 通用
- 症状：浏览器走代理，游戏流量直连或不通。
- 根因：系统代理只覆盖 TCP/HTTP 类流量，UDP 需要 TUN 或
  出站/入站显式开 UDP。
- 候选检测：socks 入站 udp 关闭、路由 network 限定等。
- 状态：☑ 已有覆盖（network 系列字段检测）；部署形态本身 🚫 不可静态检测

---

## 本轮实现汇总

新实现 32 条（sing-box 9、mihomo 8、Xray 6、Hysteria2 3、TUIC 3、
WireGuard 3），全部带英文+简体中文新手文案与示例，代码在
`src/ai_proxy_doctor/community_checks.py`，测试在
`tests/test_community_checks.py`。实现前逐条与现有代码核对过，
上文标 ☑ 的均为核对时确认已有覆盖、未重复实现。

顺带修正两个自带示例里被新检测命中的真问题：
`examples/mihomo-config.yaml` 的 GEOIP 规则补 `no-resolve`，
`examples/xray-config.json` 的 REALITY 出站补 `fingerprint`。
