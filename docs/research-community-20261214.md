# 社区真实误配置收集（Reddit / GitHub issues）2026-12-14

来源：GitHub issues（SagerNet/sing-box、MetaCubeX/mihomo、XTLS/Xray-core、HyNetworks/hysteria、tuic-protocol 等）、官方文档/迁移指南、社区排障文；Reddit 经 Arctic Shift API 检索（小版块几乎无帖、活跃版块关键词搜索多次 422 Timeout，仅 r/selfhosted 有少量可用样本），ReddAPI 因 REDDAPI_KEY 未设置未调用。已脱敏，无真实凭据/节点/订阅链接。

条数：sing-box 30、mihomo 35、Xray 16、Hysteria2 14、TUIC 12、WireGuard 14，共 121 条。

# sing-box + mihomo/Clash.Meta 真实误配置调研（简体中文）

> 方法与限制（2026-12-14）：Arctic Shift API 无 key 实测——小版块列表可达（r/singbox 仅 1 帖、r/sing_box 2 帖、r/ClashVerge 1 帖，r/ClashMeta/r/mihomo 0 帖），但带 subreddit+query/title 的关键词搜索在 v2ray/clash/selfhosted/homelab/vpn/china_irl 等版块反复返回 422 Timeout（fields 参数另致 400），故 Reddit 侧无可用误配置样本，不编造帖子。ReddAPI：`~/workspace/tools/reddapi/reddapi.py` 存在但 REDDAPI_KEY 环境变量未设置，未调用。主体证据来自 GitHub issues（SagerNet/sing-box、MetaCubeX/mihomo、clash-verge-rev）、官方文档/迁移指南与社区排障文；每条给出处 URL。已脱敏，无真实凭据/节点/订阅链接。候选检查代码为建议命名，severity 为 error/warn/info。
> 合计：sing-box 30 条 + mihomo 35 条 = 65 条。

## sing-box（30 条）

### S1. TUN+FakeIP DNS 回环：自身解析被 TUN 捕获后连向 fake IP
- 症状：直连域名超时/连接重置，日志见 dial 198.18.x.x timeout
- 根因：DNS 服务器 detour/默认解析走 direct 且未排除自身流量，解析请求再入 TUN 被 hijack
- 候选检查：`singbox/dns-self-loopback`（error）
- 来源：https://github.com/SagerNet/sing-box/issues/2643

### S2. hijack-dns 前未 sniff
- 症状：protocol=dns 规则不命中，DNS 绕过或全网断
- 根因：协议嗅探未先执行，protocol 条件无从匹配；或只匹配 port 53 漏 TCP DNS
- 候选检查：`singbox/hijack-dns-without-sniff`（error）
- 来源：https://github.com/rithsila/singbox-config/blob/HEAD/SKILL.md

### S3. hijack-dns 用 AND 而非 OR(protocol=dns,port=53)
- 症状：部分 DNS 泄漏、TUN 网关私网地址被 ip_is_private 直连规则吞掉
- 根因：条件过严/规则顺序错，DNS 打到不存在的网关地址
- 候选检查：`singbox/hijack-dns-logical-or`（error）
- 来源：https://github.com/rithsila/singbox-config/blob/HEAD/SKILL.md

### S4. Windows TUN 未 strict_route 导致多宿主 DNS 泄漏
- 症状：DNS 泄漏测试显示物理网卡 DNS
- 根因：Windows 智能多宿主名称解析向所有接口发查询，IPv6 尤甚
- 候选检查：`singbox/tun-strict-route-windows`（warn）
- 来源：https://github.com/6buO5piO/sing-box-magicnet/issues/3556

### S5. auto_route 未配 auto_detect_interface/default_interface/bind_interface
- 症状：代理连接回环进 TUN、全网不通
- 根因：自身出站未绑定物理接口，默认路由指向 TUN
- 候选检查：`singbox/auto-route-loopback`（error）
- 来源：https://sing-box.sagernet.org/en/docs/configuration/inbound/tun/

### S6. WireGuard endpoint(system) 与 TUN 默认路由回环、route_exclude /32 不生效预期
- 症状：握手完成但无回程、ping 超时
- 根因：WG 握手 UDP 被 TUN 默认路由捕获形成环路
- 候选检查：`singbox/wg-endpoint-tun-loop`（error）
- 来源：https://github.com/SagerNet/sing-box/issues/3858

### S7. strict_route+auto_route 使外部 IPv6 入站不可达(NAS/BT)
- 症状：开启后外部无法访问本机 IPv6 服务端口
- 根因：严格路由拦截非 TUN 入站/回程路径
- 候选检查：`singbox/strict-route-ipv6-inbound`（warn）
- 来源：https://github.com/6buO5piO/sing-box-magicnet/issues/1711

### S8. TUN MTU 9000 与物理链路不匹配
- 症状：大包/视频卡顿、TLS 分片丢包、重传高
- 根因：虚拟网卡 MTU 远大于底层链路且无 PMTU 发现
- 候选检查：`singbox/tun-mtu-too-large`（warn）
- 来源：https://www.jichang.blog/posts/sing-box-advanced-rule-set-dns-routing-handbook-2026/

### S9. 旧版 inet4_address/inet6_address、geosite/geoip 字段残留
- 症状：升级 1.12+ 后启动失败 unknown field
- 根因：字段已移除，应迁 address 与 rule-set(.srs)
- 候选检查：`singbox/legacy-fields-removed`（error）
- 来源：https://github.com/sagernet/sing-box/blob/HEAD/docs/deprecated.md

### S10. 旧 DNS 格式(address:fakeip+独立 fakeip 块)订阅
- 症状：1.14 报 legacy DNS fakeip options removed、订阅无法导入
- 根因：服务商模板未更新到 type:fakeip 新格式
- 候选检查：`singbox/legacy-dns-fakeip-format`（error）
- 来源：https://nordic-devs.com/en/blog/sing-box-android/

### S11. 特殊出站 block/dns 残留
- 症状：1.13+ 启动失败
- 根因：应改 rule action reject/hijack-dns
- 候选检查：`singbox/legacy-special-outbounds`（error）
- 来源：https://github.com/sagernet/sing-box/blob/HEAD/docs/deprecated.md

### S12. download_detour 旧字段/隐式默认 HTTP client
- 症状：1.14 弃用警告、未来规则集下载失败
- 根因：应迁 http_client 并显式指定下载出站
- 候选检查：`singbox/ruleset-download-detour-legacy`（warn）
- 来源：https://github.com/sagernet/sing-box/blob/HEAD/docs/deprecated.md

### S13. 远程 rule-set 下载走代理且代理未就绪/URL 不可达、无本地缓存
- 症状：分流失效、全部走 final 兜底
- 根因：启动期规则集加载超时且无 cache_file 回退
- 候选检查：`singbox/ruleset-download-no-cache`（error）
- 来源：https://www.jichang.blog/posts/sing-box-advanced-rule-set-dns-routing-handbook-2026/

### S14. cache_file 未 enabled 却用 store_fakeip/规则集缓存
- 症状：重启后 FakeIP 映射丢失、反查失败、证书/路由异常
- 根因：store_fakeip 依赖 experimental.cache_file.enabled
- 候选检查：`singbox/cache-file-not-enabled`（warn）
- 来源：https://github.com/johanchane/clashtui/blob/HEAD/.agents/skills/migrating-sing-box-configs/SKILL.md

### S15. FakeIP 规则未排除国内/内网域名且映射不持久化
- 症状：国内站走代理、办公系统证书错误
- 根因：DNS 规则顺序错：fakeip 在 cn 直连规则之前
- 候选检查：`singbox/fakeip-cn-not-excluded`（warn）
- 来源：https://www.jichang.blog/posts/sing-box-advanced-rule-set-dns-routing-handbook-2026/

### S16. dns.final/default 为 fakeip 或内部查询命中 fakeip
- 症状：节点域名解析异常/内部解析被拒
- 根因：内部 DNS 查询应跳过 fakeip，默认服务器不能是 fakeip
- 候选检查：`singbox/dns-final-fakeip`（error）
- 来源：https://github.com/SagerNet/sing-box/releases/tag/v1.8.0

### S17. 缺 route.default_domain_resolver / 出站 domain_resolver
- 症状：missing address resolver、节点域名无法解析、panic
- 根因：域名型 DNS 服务器/出站无解析器形成鸡生蛋
- 候选检查：`singbox/missing-domain-resolver`（error）
- 来源：https://github.com/SagerNet/sing-box/issues/2514

### S18. DNS 服务器域名用自身/远端解析、address_resolver 旧字段
- 症状：启动失败或解析链泄漏
- 根因：DoH 域名需本地 domain_resolver 先解析
- 候选检查：`singbox/dns-server-domain-resolver`（error）
- 来源：https://github.com/johanchane/clashtui/blob/HEAD/.agents/skills/migrating-sing-box-configs/SKILL.md

### S19. Clash Mode 规则大小写/值不一致(Global vs global、default_mode)
- 症状：切 Global/Direct 不生效
- 根因：clash_mode 匹配值与 default_mode/面板模式字符串不一致
- 候选检查：`singbox/clash-mode-case-mismatch`（warn）
- 来源：https://github.com/SagerNet/sing-box/issues/1931

### S20. 有 clash_mode 规则但未启用 clash_api/default_mode
- 症状：模式切换无入口、规则永不命中或恒命中
- 根因：default_mode 本身无直接作用，靠 clash_mode 规则项消费
- 候选检查：`singbox/clash-mode-without-api`（warn）
- 来源：https://github.com/sagernet/sing-box/blob/HEAD/docs/configuration/experimental/clash-api.md

### S21. clash_api external_controller 绑 0.0.0.0 无 secret
- 症状：局域网可控制代理/切换节点
- 根因：控制面暴露且无鉴权
- 候选检查：`singbox/clash-api-exposed-no-secret`（error）
- 来源：https://github.com/SagerNet/sing-box/issues/1931

### S22. external_controller 端口冲突/残留进程
- 症状：bind address already in use、重启循环
- 根因：旧实例未退出或与其它客户端同端口 9090
- 候选检查：`singbox/controller-port-conflict`（error）
- 来源：https://github.com/SagerNet/sing-box/issues/3572

### S23. route 规则以为会自动解析域名匹配 geoip/rule-set IP 段
- 症状：国内域名走代理、IP 直连却正常
- 根因：路由匹配不主动解析域名，需 FakeIP/嗅探/resolve 动作
- 候选检查：`singbox/route-no-domain-resolve`（warn）
- 来源：https://github.com/SagerNet/sing-box/issues/945

### S24. DNS 规则用旧地址过滤字段 ip_cidr/ip_is_private 无 match_response
- 症状：1.14 弃用/启动拒绝、GeoIP DNS 分流失效
- 根因：应迁 evaluate+match_response 响应匹配
- 候选检查：`singbox/dns-legacy-address-filter`（warn）
- 来源：https://sing-box.sagernet.org/en/docs/migration/

### S25. independent_cache/store_rdrc 旧字段残留
- 症状：升级警告、DNS 缓存不持久化预期落空
- 根因：1.14 应删 independent_cache、store_rdrc 改 store_dns
- 候选检查：`singbox/dns-cache-legacy-fields`（info）
- 来源：https://sing-box.sagernet.org/en/docs/migration/

### S26. TUN stack 字段(gvisor/mixed)与新版/构建标签不符
- 症状：1.15 弃用警告、无 with_gvisor 时行为变化
- 根因：stack 已弃用，应移除用新栈
- 候选检查：`singbox/tun-stack-deprecated`（info）
- 来源：https://sing-box.sagernet.org/en/docs/migration/

### S27. IPv6 策略与 TUN 地址不一致(strategy ipv4_only 却配 inet6/反之)
- 症状：AAAA 返回但无 IPv6 路由、连接超时回退慢
- 根因：DNS 策略、TUN 地址、路由三者不一致
- 候选检查：`singbox/ipv6-strategy-tun-mismatch`（warn）
- 来源：https://github.com/rithsila/singbox-config/blob/HEAD/SKILL.md

### S28. selector/urltest 引用不存在的 outbound tag、final 指向不存在
- 症状：启动失败/全部流量无出站
- 根因：订阅转换后 tag 改名未同步引用
- 候选检查：`singbox/outbound-reference-missing`（error）
- 来源：https://github.com/SagerNet/sing-box/issues/1525

### S29. 同机服务经 direct 访问本机 IP 超时(ip_is_private 命中但回环路径问题)
- 症状：访问本机 HTTP 服务失败、访问他机正常
- 根因：私网规则与本机回环/源地址选择冲突
- 候选检查：`singbox/direct-localhost-hairpin`（warn）
- 来源：https://github.com/SagerNet/sing-box/issues/1931

### S30. QUIC/UDP443 未处理与分流预期冲突
- 症状：浏览器走 QUIC 绕过域名规则或 UDP 不通
- 根因：未 reject QUIC 或代理不支持 UDP
- 候选检查：`singbox/quic-udp443-policy`（info）
- 来源：https://proxycove.com/en/blog/proxy-routing-po-domenam-sing-box-mihomo-2026

## mihomo / Clash.Meta（35 条）

### M1. TUN 未 strict-route 时 Windows IPv6 DNS 泄漏
- 症状：抓包见应用向路由器 IPv6 DNS 发查询
- 根因：Windows 多宿主解析绕过 TUN，strict-route 用 WFP 阻断
- 候选检查：`mihomo/tun-strict-route-ipv6-dns-leak`（warn）
- 来源：https://github.com/metacubex/mihomo/issues/854

### M2. macOS 休眠唤醒后系统 DNS 被还原、TUN 仍显示开启
- 症状：唤醒后 DNS 泄漏、重启客户端恢复
- 根因：客户端未监听唤醒通知重应用系统 DNS(fake-ip+TUN)
- 候选检查：`mihomo/macos-wake-dns-not-reapplied`（warn）
- 来源：https://github.com/clash-verge-rev/clash-verge-rev/issues/7593

### M3. fake-ip-filter 缺 *.lan/*.local/NTP/STUN/联网探测域名
- 症状：内网、微信语音、Windows 显示无 Internet、游戏语音哑火
- 根因：需真实 IP 的域名拿到 198.18.x.x 后连接超时
- 候选检查：`mihomo/fake-ip-filter-missing-bypass`（warn）
- 来源：https://www.jichangzhinan.co/articles/clash-verge-rev-advanced-scripts-mihomo-meta-overrides/

### M4. fake-ip-filter-mode=whitelist/blacklist 语义弄反
- 症状：国内域名仍返回 fakeip 或境外返回真实 IP 泄漏
- 根因：whitelist 仅匹配才给 fake-ip，与直觉相反
- 候选检查：`mihomo/fake-ip-filter-mode-inverted`（warn）
- 来源：https://github.com/MetaCubeX/mihomo/issues/2072

### M5. fake-ip-filter 写 RULE-SET: 语法与 mode 不匹配
- 症状：过滤不生效
- 根因：blacklist 模式下规则集引用写法/分类错误
- 候选检查：`mihomo/fake-ip-filter-ruleset-syntax`（warn）
- 来源：https://github.com/MetaCubeX/mihomo/issues/2072

### M6. fake-ip-range 用非保留段(如 28.0.0.1/8)或与局域网重叠
- 症状：真实地址被劫持、内网不可达
- 根因：fake-ip 段应避开真实路由段，常用 198.18.0.1/16
- 候选检查：`mihomo/fake-ip-range-overlap`（error）
- 来源：https://github.com/MetaCubeX/mihomo/issues/2072

### M7. respect-rules=true 但未配 proxy-server-nameserver
- 症状：节点域名解析失败/鸡生蛋、全网断
- 根因：DNS 遵守路由时节点域名需独立解析通道
- 候选检查：`mihomo/respect-rules-no-proxy-server-ns`（error）
- 来源：https://wiki.metacubex.one/en/config/dns/

### M8. respect-rules 与 prefer-h3/#h3=true 标签组合
- 症状：DNS 请求被强制进规则、解析异常
- 根因：官方不推荐 respect-rules 与 prefer-h3 同用
- 候选检查：`mihomo/respect-rules-prefer-h3`（warn）
- 来源：https://github.com/MetaCubeX/mihomo/issues/1960

### M9. nameserver-policy 境外 DoH 未加 #RULES/代理标记且 respect-rules=false
- 症状：DNS 出口显示国内、泄漏、CDN 泛播不走代理
- 根因：境外 DNS 查询直连发出，未经代理
- 候选检查：`mihomo/nameserver-policy-dns-egress-leak`（warn）
- 来源：https://github.com/MetaCubeX/mihomo/issues/1594

### M10. default-nameserver 写域名型 DoH 或为空
- 症状：DNS 服务器域名无法解析、启动后解析全失败
- 根因：default-nameserver 须为 IP 型引导解析
- 候选检查：`mihomo/default-nameserver-not-ip`（error）
- 来源：https://wiki.metacubex.one/en/config/dns/

### M11. fallback+fallback-filter geoip-code 与预期国家不符
- 症状：国内域名被 fallback 境外解析、CDN 绕远
- 根因：配置 fallback 默认启用过滤且 geoip-code=CN
- 候选检查：`mihomo/fallback-filter-geoip-code`（info）
- 来源：https://wiki.metacubex.one/en/config/dns/

### M12. dns.enable=false/无 dns 段却开 TUN
- 症状：系统 DNS 泄漏、fake-ip 不生效
- 根因：TUN 劫持无内部 DNS 模块承接
- 候选检查：`mihomo/tun-without-dns`（error）
- 来源：https://github.com/retort-hubbub/clash-verge-tui/blob/HEAD/docs/DIAGNOSTICS.md

### M13. dns.listen=:53 与 systemd-resolved/系统 DNS 冲突
- 症状：监听占用、启动失败
- 根因：53 端口被本地 stub 占用，应改 127.0.0.1:1053 等
- 候选检查：`mihomo/dns-listen-53-conflict`（error）
- 来源：https://github.com/retort-hubbub/clash-verge-tui/blob/HEAD/docs/DIAGNOSTICS.md

### M14. enhanced-mode=redir-host 却配 fake-ip-range/filter
- 症状：配置被忽略、分流行为与预期不符
- 根因：fake-ip 字段仅 fake-ip 模式生效
- 候选检查：`mihomo/fake-ip-fields-ignored-redir-host`（info）
- 来源：https://github.com/retort-hubbub/clash-verge-tui/blob/HEAD/docs/DIAGNOSTICS.md

### M15. sniffer override-destination=true+fake-ip 且节点域名不在 fake-ip-filter/skip-domain
- 症状：代理链超时 context deadline exceeded、路由回环
- 根因：嗅探后重解析节点域名得到 fake-ip 再入规则
- 候选检查：`mihomo/sniffer-override-fakeip-loop`（error）
- 来源：https://github.com/metacubex/mihomo/issues/2740

### M16. mode=global/direct 却以为 rules 生效
- 症状：分流失效、全代理或全直连
- 根因：global/direct 不走 rules 列表
- 候选检查：`mihomo/mode-not-rule`（warn）
- 来源：https://www.clash-kr.com/en/blog/articles/clash-rules-mainland-overseas-routing.html

### M17. MATCH 不在最后/其后规则不可达
- 症状：后续 GEOSITE/GEOIP 规则永不命中
- 根因：规则自上而下首命中，MATCH 无条件匹配
- 候选检查：`mihomo/match-not-last`（error）
- 来源：https://www.clash-route.com/en/blog/articles/geodata-database-update-guide.html

### M18. GEOIP/GEOSITE 数据文件与 geodata-mode 不匹配(dat vs mmdb)
- 症状：GEOIP,CN 不匹配、流量全落 MATCH
- 根因：geodata-mode=true 用 geoip.dat，false 用 mmdb
- 候选检查：`mihomo/geodata-mode-file-mismatch`（error）
- 来源：https://github.com/MetaCubeX/mihomo/issues/1083

### M19. GEOIP 规则缺 no-resolve 触发额外解析/泄漏与延迟
- 症状：IP 规则先解析域名、DNS 暴露
- 根因：no-resolve 表示该 IP 规则不主动触发 DNS 查询
- 候选检查：`mihomo/geoip-missing-no-resolve`（info）
- 来源：https://www.clash-kr.com/en/blog/articles/clash-rules-mainland-overseas-routing.html

### M20. proxy-groups 引用不存在的节点/组(订阅更新改名、Merge 删节点)
- 症状：proxy group [x]: proxy [y] not found、配置加载失败
- 根因：合并后引用完整性未对齐
- 候选检查：`mihomo/proxy-group-reference-missing`（error）
- 来源：https://www.jichangzhinan.co/articles/clash-verge-rev-advanced-scripts-mihomo-meta-overrides/

### M21. rules 目标策略组不存在/大小写全角空格不一致
- 症状：校验失败、订阅更新后无法加载
- 根因：组名须与 proxies/proxy-groups 精确一致
- 候选检查：`mihomo/rule-target-missing`（error）
- 来源：https://clashapp.org/en-US/clash-blog/clash-party-subscription-update-invalid-config-recovery.html

### M22. 订阅返回 HTML/Base64 而非 YAML、或缺 proxies/proxy-providers
- 症状：invalid yaml / 导入失败
- 根因：导入了面板页、错误格式或被 CF 拦截
- 候选检查：`mihomo/subscription-not-yaml`（error）
- 来源：https://clash-verge.biz/clients/clash-verge-rev

### M23. 直接改订阅缓存文件、更新后被覆盖
- 症状：自定义 DNS/规则更新后消失
- 根因：远程订阅刷新覆盖本地编辑，应使用 Merge/覆写
- 候选检查：`mihomo/subscription-edit-overwritten`（warn）
- 来源：https://clash69.com/en/blog/articles/clash-verge-rev-fake-ip-setup-windows-2026.html

### M24. YAML 重复顶层 dns:/tun: 键
- 症状：后键覆盖前键或解析报错、设置莫名失效
- 根因：粘贴片段时未合并进已有段
- 候选检查：`mihomo/yaml-duplicate-top-keys`（error）
- 来源：https://clash69.com/en/blog/articles/clash-verge-rev-fake-ip-setup-windows-2026.html

### M25. rule-provider behavior/format 与文件不匹配(domain/ipcidr/classical、yaml/text/mrs)
- 症状：rule-set load failed、规则不生效
- 根因：provider 类型与内容格式不一致
- 候选检查：`mihomo/rule-provider-behavior-format`（error）
- 来源：https://www.jichangzhinan.co/articles/clash-verge-rev-advanced-scripts-mihomo-meta-overrides/

### M26. TUN auto-route 未排除局域网/Tailscale/Docker 网段(route-exclude-address)
- 症状：内网、虚拟局域网节点、Docker 不可达
- 根因：默认路由捕获本应直连的私网/ overlay 流量
- 候选检查：`mihomo/tun-route-exclude-lan-overlay`（warn）
- 来源：https://github.com/MetaCubeX/mihomo/issues/1414

### M27. 节点在虚拟局域网(Tailscale/ZeroTier)未指定 interface-name
- 症状：节点超时、tcping 却通
- 根因：mihomo 只走 WAN 口，不看主机路由表
- 候选检查：`mihomo/proxy-interface-name-overlay`（warn）
- 来源：https://github.com/MetaCubeX/mihomo/issues/1414

### M28. Hysteria2/UDP 节点流量回环进 TUN(auto-detect-interface 失效/未开)
- 症状：开 TUN 全网断、日志见节点 UDP 源自 198.18.0.1
- 根因：自身 UDP 未绑定物理接口被 TUN 捕获再分发
- 候选检查：`mihomo/udp-node-tun-loopback`（error）
- 来源：https://tools.cooconsbit.com/en/articles/clash-verge-tun-not-working-tailscale-hysteria2-en

### M29. Tailscale MagicDNS 抢占系统 DNS、dns-hijack 看不到查询
- 症状：DNS 污染/泄漏、mihomo 无 DNS 日志
- 根因：100.100.100.100 专属路由比 TUN 分流更具体
- 候选检查：`mihomo/magicdns-hijack-bypass`（warn）
- 来源：https://tools.cooconsbit.com/en/articles/clash-verge-tun-not-working-tailscale-hysteria2-en

### M30. external-controller 绑 0.0.0.0 且 secret 为空/弱口令
- 症状：局域网可控制核心、改节点/模式
- 根因：控制面暴露无鉴权
- 候选检查：`mihomo/controller-exposed-no-secret`（error）
- 来源：https://github.com/metacubex/mihomo/issues/854

### M31. allow-lan=true+bind-address=* 无意开放代理端口
- 症状：局域网任意设备可用代理
- 根因：订阅默认开放 LAN 访问
- 候选检查：`mihomo/allow-lan-open-proxy`（warn）
- 来源：https://github.com/metacubex/mihomo/issues/854

### M32. ipv6 总开关与 dns.ipv6 不一致
- 症状：AAAA 空解析或 IPv6 泄漏/超时
- 根因：顶层 ipv6 与 dns.ipv6 语义不同需对齐
- 候选检查：`mihomo/ipv6-switch-mismatch`（warn）
- 来源：https://github.com/MetaCubeX/mihomo/issues/1438

### M33. tun.stack=system/mixed 平台不兼容(macOS 升级后)
- 症状：TUN 开启但代理流量不通、无日志，gvisor 正常
- 根因：栈与系统/版本组合问题
- 候选检查：`mihomo/tun-stack-platform`（warn）
- 来源：https://github.com/metacubex/mihomo/issues/2668

### M34. tun.mtu=9000 与链路不匹配
- 症状：大包丢包、部分站点卡顿
- 根因：同 sing-box MTU 问题
- 候选检查：`mihomo/tun-mtu-too-large`（warn）
- 来源：https://github.com/MetaCubeX/mihomo/issues/1584

### M35. 浏览器 Secure DNS(DoH) 绕过系统/TUN DNS
- 症状：DNS 泄漏测试异常、fake-ip 不生效
- 根因：浏览器自带 DoH 直连境外解析
- 候选检查：`mihomo/browser-secure-dns-bypass`（info）
- 来源：https://www.clash13.com/en/blog/articles/clash-verge-rev-dns-fake-ip-setup-windows-2026.html

---

# Xray-core + Hysteria2 + TUIC + WireGuard 真实误配调研

> 日期：2026-12-14。方法：Arctic Shift API（`https://arctic-shift.photon-reddit.com/api/posts/search`，按 subreddit+title 限定）、ReddAPI 客户端检查、browser.search 查 GitHub issue/文档。
> 限制说明（事实）：`REDDAPI_KEY` 环境变量未设置，ReddAPI 未能使用；Arctic Shift 对 r/WireGuard、r/v2ray、r/shadowsocks、r/homelab、r/OpenWrt、r/PiVPN、r/vpn 的关键词搜索多次返回 `422 Timeout. Maybe slow down a bit`（活跃版块关键词搜索受限），仅 r/selfhosted 成功返回（如 WireGuard 标题 20 条、Hysteria 标题 2 条）。其余条目以 GitHub issue/官方文档/协议说明为来源。所有凭据已脱敏，仅用占位符。
> 严重度：critical=完全不通/安全失效；high=大概率不通或泄露；medium=性能/隐蔽性受损；low=提示性。

## 一、Xray-core（16 条）

| # | 误配 | 来源 URL | 症状 | 根因 | 候选检查（代码建议，严重度） |
|---|---|---|---|---|---|
| X1 | Reality `xver:1` 但 dest 是真实外站而非本地 fallback inbound | https://github.com/XTLS/Xray-core/issues/2724 | `REALITY: processed invalid connection`，客户端连不上 | xver=1 会向 dest 注入 PROXY protocol 头，外站无法解析；该 issue 以改 `xver:0` 修复 | `if reality.xver!=0 and not is_local_dest(dest): error`（critical） |
| X2 | 客户端 SNI/`serverName` 不在服务端 `serverNames` 列表内 | https://github.com/XTLS/Xray-core/issues/2724 | 同上 invalid connection，日志无细节 | Reality 校验 SNI 必须命中 serverNames，否则按未认证流量转发 dest | 跨端比对：`client.serverName in server.serverNames`（critical） |
| X3 | `dest` 与 `serverNames` 域名不一致且证书不匹配（非 steal-oneself 场景） | https://github.com/XTLS/Xray-core/issues/2724 | 能连但隐蔽性差/偶发失败，讨论中被指出应一致 | 探测者看到的证书域名与 SNI 不符，形成指纹 | `warn if dest_host not in serverNames`（medium） |
| X4 | dest 选证书记录过大的站点（如 www.microsoft.com 证书记录 8273B > 8192 硬上限） | https://github.com/xtls/xray-core/issues/6356 | 间歇握手失败 `handshake did not complete successfully`，换 dest 即好 | REALITY 解析目标证书记录有 8192 字节上限 | 内置大证书站点黑名单/提示：`if dest_host in {www.microsoft.com,...}: warn`（high） |
| X5 | dest 选 CDN 大站（cloudflare/microsoft/apple）且服务器 IP 不在该 ASN | https://dev.to/horusvpn/your-reality-server-shouldnt-pretend-to-be-wwwcloudflarecom-how-we-picked-better-targets-2334 | 能用但易被 SNI↔ASN 不匹配识别 | 该域名本不应出现在 VPS ASN，审查只需比对 SNI 与 IP 归属 | `if dest_host in CDN_BIG_SITES: warn 建议同 ASN/就近站点`（medium） |
| X6 | dest 不支持 TLS1.3 / X25519 / h2，或 dest 不可达/端口非 443 且无端口 | https://dev.to/eqvps/your-own-vlessxray-server-on-a-vps-when-wireguard-gets-blocked-2j0d | 握手失败 | Reality 借用目标 TLS 特征，目标须 TLS1.3+h2；dest 格式须 host:port | `validate dest has :port; warn if port!=443`（high） |
| X7 | 客户端 `shortId` 不在服务端 `shortIds`、或 shortId 非偶数长度 hex / 超 16 字符 | https://dev.to/ricco020/sing-box-reality-7-broken-configs-tested-and-the-error-each-one-prints-sing-box-1149-2b24 | 服务端 `processed invalid connection`，客户端 `reality verification failed` | shortId 是认证材料之一，格式为 ≤16 字符偶数长 hex | `re.fullmatch(r'[0-9a-fA-F]{0,16}',sid) and len(sid)%2==0`；跨端成员检查（critical） |
| X8 | 客户端误填复数字段 `serverNames`/`shortIds`（应为单数 serverName/shortId） | https://errors.standardbeagle.com/XTLS/Xray-core/non-empty-servernames-please-use-servername-i/ | 启动报错 `non-empty "serverNames", please use "serverName" instead` | 新版以字段区分入/出站，客户端出现服务端字段即判定错误 | `if outbound.reality.serverNames or shortIds: error`（critical） |
| X9 | 客户端 realitySettings 误填 `dest/target/privateKey`（服务端字段） | https://github.com/notacircle/xray-studio/blob/HEAD/tools/.build/docs-cache/en_config_transports_reality.md | 核心误判为服务端配置，行为异常 | 核心靠 target 是否存在区分 client/server | `if outbound.reality has dest/target/privateKey: error`（critical） |
| X10 | flow 两端不一致：服务端 Vision、客户端空 flow（或反之） | https://velivpn.com/guides/xtls-vision/ | 服务端 `account is rejected since the client flow is empty` / `not able to use the flow` | Vision 须两端一致，分享链接常丢 flow | 跨端比对 `client.flow==server.clients[].flow`（critical） |
| X11 | Vision 配 ws/xhttp 等非 RAW 传输、或无 TLS/Reality、或开 mux | https://velivpn.com/guides/xtls-vision/ | `XTLS only supports TLS and REALITY directly`，连接失败 | Vision 仅 RAW+TLS/Reality，且不能在 mux 流内 | `if flow and (network not in {tcp,raw} or security not in {tls,reality} or mux.enabled): error`（critical） |
| X12 | 旧 flow `xtls-rprx-direct/splice` 或 sing-box 客户端用 `xtls-rprx-vision-udp443` | https://velivpn.com/guides/xtls-vision/ | 启动/导入报错 unsupported flow | 旧 flow 已在 1.8.0 移除；udp443 变体仅 Xray 客户端认识 | flow 白名单 `{ '', xtls-rprx-vision, xtls-rprx-vision-udp443 }` 并按核心提示（high） |
| X13 | sniffing 开 destOverride 但 `routeOnly:false`（默认） | https://github.com/kian-irani/kian_v2ray/commit/94bd6737aeca4a363af9e95b7f222b65232b648e | 每连接多一次 DNS 解析、延迟/丢包、UDP/QUIC 受干扰 | 嗅探域名替换了真实目的并重新解析 | `if sniffing.enabled and not routeOnly: warn 建议 routeOnly:true`（medium） |
| X14 | routing `domainStrategy:AsIs` 却写 geoip 规则 / 嗅探到域名后 IP 规则不匹配 | https://github.com/XTLS/Xray-core/discussions/4645 | 规则不命中、流量走错 outbound；改 IPIfNonMatch/IPOnDemand 才好 | AsIs 不解析域名，IP 规则无从匹配 | `if any ip/geoip rule and domainStrategy==AsIs: warn`（high） |
| X15 | balancer leastPing 未配 observatory，或启动初期探测未完成流量落到第一个 outbound（direct） | https://github.com/XTLS/Xray-core/issues/872 | 本应走代理的流量直连（泄露） | 无观测数据时 balancer 回退首个 outbound，常为 direct | `if balancer.strategy in {leastPing,leastLoad} and not observatory: error; warn if selector 含 direct`（high） |
| X16 | VLESS fallbacks 与 nginx/WS 回落配置不匹配（path/dest/xver），升级后回落断裂 | https://github.com/XTLS/Xray-core/issues/3216 | fallback 到 WS 失败 | fallbacks 的 dest/path 须与后端 inbound/nginx 一致，xver 须后端支持 PROXY protocol | 校验 `fallbacks[].dest` 指向存在的本地端口/inbound；`xver>0` 时提示后端需支持（high） |

补充 Xray 候选：DNS 泄漏类——只配 `dns`/`fakedns` 但应用 DNS 不进 Xray、FakeDNS 池与本地网段重叠、DNS 规则 outbound tag 不存在（来源 https://www.v2ray-pro.com/en/blog/articles/xray-dns-leak-prevention-fakedns-2026.html ）；UDP/443 在 Vision 下被拒属预期行为、误判为故障（来源 https://github.com/XTLS/Xray-core/issues/4213 与 X12 来源）；`maxTimeDiff` 过小且客户端时钟漂移导致认证失败（字段见 https://github.com/masx200/xray-core-nat-project/blob/HEAD/Xray-docs-next-main/docs/en/config/transport.md ）；`spiderX` 全客户端相同/为空降低伪装多样性（同前）。

## 二、Hysteria2（14 条）

| # | 误配 | 来源 URL | 症状 | 根因 | 候选检查（严重度） |
|---|---|---|---|---|---|
| H1 | obfs 写法错误：`obfs: {type: salamander, password: ...}` 少一层 `salamander:` | https://github.com/HyNetworks/hysteria/issues/1364 | 启动 FATAL `obfs.salamander.password: PSK must be at least 4 bytes`（密码明明够长） | 正确结构是 `obfs.salamander.password`，平铺 password 被忽略为空 | YAML 结构校验：`obfs.type` 存在时必须有 `obfs.<type>.password`（critical） |
| H2 | obfs 密码 <4 字节，或两端 obfs 类型/密码不一致、一端开一端不开 | https://github.com/HyNetworks/hysteria/issues/1364 | 启动失败或握手无响应（静默丢弃） | Salamander 以 PSK 混淆 UDP，不匹配的包无法还原 | `len(obfs_password)>=4`；跨端比对 type+password（critical） |
| H3 | 同时开 obfs 与 masquerade 指望伪装网站 | https://github.com/minlaxz/nekohasekai/blob/HEAD/docs/research/hysteria2.md | 探测者只得到沉默，masquerade 不生效 | obfs 后端口不再说真 QUIC，无法像 HTTP/3 网站 | `if obfs and masquerade: warn 二选一`（medium） |
| H4 | 未配 masquerade，未认证请求一律 404 | https://tunnelhq.com/blog/hysteria2-protocol-explained/ | 探测可见固定 404 指纹；密码错时客户端报 `authentication error, HTTP status code: 404` | 无 masquerade 时默认 404；认证成功才返回 233 | `if not masquerade: warn 建议 file/proxy 真实内容`（medium） |
| H5 | masquerade proxy 未开 `rewriteHost` 或 url 不可达/需登录 | https://wuldi.com/news/hysteria2-vpn-on-vps-ubuntu-24-04?lng=en | 伪装站打开异常/Host 不符 | 反代需改写 Host，上游须公开可达 | `if masquerade.type==proxy and not rewriteHost: warn`（low） |
| H6 | bandwidth 上下行写反（服务端 up=客户端下载、down=客户端上传） | https://github.com/minlaxz/nekohasekai/blob/HEAD/docs/research/hysteria2.md | 下载快上传慢或反之、速度被卡 | 带宽以服务端视角定义，极易反 | 文档化提示 + `warn if up/down 与角色明显反常`（medium） |
| H7 | Brutal 带宽填得比真实链路高（如照抄 1gbps/默认 100mbps） | https://tunnelhq.com/blog/hysteria2-protocol-explained/ | 越跑越慢、不稳定、浪费流量、bufferbloat | Brutal 固定速率不退让，丢包还加速补偿 | `warn if mbps>1000 或提示填实测 80-90%`（high） |
| H8 | `ignoreClientBandwidth/ignore_client_bandwidth` 语义误解：配了 up/down 又开它会拒绝 BBR 客户端 | https://github.com/minlaxz/nekohasekai/blob/HEAD/docs/research/hysteria2.md | 部分客户端连不上/被拒 | 未配带宽时它强制 BBR；配了带宽时它拒绝想用 BBR 的客户端 | 组合校验并给出两种语义说明（high） |
| H9 | 客户端不填带宽却指望 Brutal（实际回退 BBR），或只填一个方向 | https://tunnelhq.com/blog/hysteria2-protocol-explained/ | 速度不及预期、单向慢 | 某方向无客户端带宽值该方向用 BBR | `if only one of up/down set: warn`（low） |
| H10 | 只放行 TCP 443、未放行 UDP 443（云安全组/防火墙） | https://github.com/thelastshadow-b/xrayr/blob/HEAD/docs/hysteria2-configuration.md | 客户端超时、服务端无日志 | Hy2 是 QUIC/UDP，同号 TCP 口无关 | 配置外提示检查 UDP；listen 端口与防火墙清单比对（critical） |
| H11 | ACME 与 tls 同时配、或 ACME 时 80 端口被占/DNS 未指向 | https://www.hy2.io/docs/advanced/Full-Server-Config/ | 证书签发失败、启动报错 | tls 与 acme 二选一；HTTP-01 需 80 空闲且域名解析到本机 | `if tls and acme: error`（critical） |
| H12 | 自签证书 + 客户端 `insecure:true`（而非 pinSHA256），或 SNI 与证书名不符 | https://dementor.cn/en/hysteria2-install/ | 能连但可被中间人伪造；新版 Xray 移除 allowInsecure 后节点全挂 | insecure 关闭校验；pinSHA256 只认该证书 | `if insecure: warn 改 pinSHA256`；SNI/证书名一致性提示（high） |
| H13 | 端口跳跃：客户端写范围但服务端未做 DNAT/范围监听，或范围未在防火墙放行 | https://www.lzwjava.com/hysteria2-port-hopping-guide-en | 跳到未转发端口即断连 | 服务端需 iptables/nft 把范围重定向到监听口（新版 listen 范围仅 Linux 且需 nft/iptables） | `if listen 含范围: 提示需 Linux+nft/iptables；客户端范围与服务端范围比对`（high） |
| H14 | sniff 开启且 timeout 过大/端口全开，旧版本 <2.9.2 有大 header DoS | http://svdb.positive.security/vuln/GHSA-jqc5-2p7q-fqfc | 服务端内存耗尽 OOM | sniff HTTP header 解析无上限（已修复版本前） | `if sniff.enable: warn 升级 >=2.9.2 并收窄 tcpPorts/timeout`（high） |

补充 Hy2 候选：gecko obfs 客户端不支持时订阅条目静默消失（https://github.com/sagernet/sing-box/issues/4171 ）；`sniGuard:strict` 与客户端 SNI 不符直接断 TLS（https://www.hy2.io/docs/advanced/Full-Server-Config/ ）；QUIC 接收窗口照抄超大值在低配 VPS 内存压力（H1 issue 配置即此类）。

## 三、TUIC（12 条）

| # | 误配 | 来源 URL | 症状 | 根因 | 候选检查（严重度） |
|---|---|---|---|---|---|
| T1 | ALPN 不一致：官方实现默认无 ALPN，mihomo 默认 `h3` | https://github.com/ExclaveNetwork/Exclave/wiki/Configuration | 握手失败 | 两端 ALPN 必须显式对齐，跨实现默认值不同 | 跨端比对 `alpn`；`warn if alpn 为空且对端实现未知`（critical） |
| T2 | 开 `zero_rtt_handshake/reduce-rtt` | https://docs.rs/crate/tuic-client/1.0.0-alpha0/source/README.md | 可被重放攻击；多路复用下收益极小 | 0-RTT 数据可重放，官方强烈建议关 | `if zero_rtt/reduce_rtt: warn/error`（high） |
| T3 | 0-RTT 与 v5 认证叠加：用 session resumption 提前认证 | https://github.com/ppdragon16/outbound/commit/c0480e77a9ed805183e04b4e03105ed78012b563 | 服务端 CloseWithError 0x0、认证失败 | v5 token 是完整握手的 TLS exporter，0-RTT 时不一致 | `if reduce_rtt and version==5: warn 需清 session cache`（high） |
| T4 | congestion_control 填非法值或照抄 hy2 的 brutal | https://velivpn.com/protocols/hysteria2-vs-tuic/ | 被忽略回退默认 cubic 或启动报错 | TUIC 只有 cubic/new_reno/bbr，无 Brutal | 白名单 `{cubic,new_reno,bbr}`（high） |
| T5 | 不填 congestion_control 以为默认 bbr（sing-box 默认 cubic） | https://velivpn.com/protocols/hysteria2-vs-tuic/ | 丢包链路速度差 | 各实现默认不同 | `if not set: info 当前实现默认 cubic，建议显式 bbr`（low） |
| T6 | v4 token 与 v5 uuid+password 混用 | https://velivpn.com/protocols/hysteria2-vs-tuic/ | 连不上、条目被拒 | v4/v5 不兼容，部分客户端已弃 v4 | `if token 与 uuid 同时出现或缺 password: error`（critical） |
| T7 | udp_relay_mode 写错/两端不一致（native=datagram，quic=每包一 stream） | https://docs.oxi-proxy.dev/clash/en/config/outbounds/tuic/ | UDP 不通或开销大；未知字符串有的实现静默回退 quic | 模式决定 UDP 承载方式，拼写错误被吞 | 白名单 `{native,quic}`，未知值 error 而非回退（high） |
| T8 | `disable_sni:true` 同时证书/SNI 校验依赖 SNI，或 SNI 与证书 CN 不符 | https://docs.rs/crate/tuic-client/1.0.0-alpha0/source/README.md | TLS 校验失败 | HOST 须是证书中的名字；关 SNI 后部分服务端无法选证书 | `if disable_sni: warn; sni 与 server 域名比对`（medium） |
| T9 | heartbeat-interval 单位误填：mihomo 是毫秒，填 10 以为 10 秒 | https://dellenford.store:443/ps/p/aHR0cHM6Ly9jb3JlLXR1dG9yaWFsLmFyZ3NtZW50LmNvbS9taWhvbW8vdHVpYw/ | 心跳过频费电/或填 10000 到秒单位实现永不心跳被 NAT 踢 | 不同实现单位不同（ms vs s/duration） | `if heartbeat<100 (ms 实现): warn 疑似秒误填`（medium） |
| T10 | max_idle_time 小于 heartbeat 间隔 | https://docs.sanaei.dev/docs/config/tuic/ | 空闲即断、频繁重连 | 服务端空闲超时（默认 15s 级）先于心跳触发 | 跨端 `if max_idle_time <= heartbeat: error`（high） |
| T11 | 自签证书未给完整链/未关 native certs、skip-cert-verify 常开 | https://docs.rs/crate/tuic-client/1.0.0-alpha0/source/README.md | 校验失败或安全失效 | 自签需提供完整证书链 | `if skip-cert-verify/insecure: warn`（high） |
| T12 | max_udp_relay_packet_size 照抄 1500 但路径 MTU 小，native 模式大包丢弃 | https://docs.oxi-proxy.dev/clash/en/config/outbounds/tuic/ | 大 UDP 包（游戏/DNS 大响应）丢 | datagram 不能分片超过路径承载 | `warn if >1400 且 udp_relay_mode==native`（medium） |

补充 TUIC 候选：字段名跨实现差异 `congestion_control` vs `congestion-controller`、`zero_rtt_handshake` vs `reduce-rtt` 混写被静默忽略（https://github.com/lureiny/v2raymg/commit/b6c1f497f5dd475ff0bbcb7397df67e2e620b19f ）；uuid 非法被部分实现静默置零（同前）；auth_timeout 过小高延迟下认证超时（https://docs.sanaei.dev/docs/config/tuic/ ）；socks5 入站误填 username/password 字段导致 `No available handshake method`（https://github.com/tuic-protocol/tuic/issues/51 ）。

## 四、WireGuard（14 条）

| # | 误配 | 来源 URL | 症状 | 根因 | 候选检查（严重度） |
|---|---|---|---|---|---|
| W1 | 全隧道只写 `AllowedIPs=0.0.0.0/0` 漏 `::/0` | https://www.proxyhorizon.com/blog/set-up-wireguard-vpn-server | IPv6 流量绕过隧道泄露真实地址 | AllowedIPs 是路由表，未覆盖的地址族走直连 | `if 0.0.0.0/0 in AllowedIPs and ::/0 not in: warn IPv6 泄露`（high） |
| W2 | 客户端 AllowedIPs 只写隧道网段却指望全隧道/访问家庭 LAN | https://www.systemstackhq.com/problems/wireguard-handshake-but-no-traffic/ | 握手成功但 LAN/互联网不通 | 目的不在 AllowedIPs 内则包不进隧道 | 提示 AllowedIPs 双重语义；与预期网段比对（high） |
| W3 | 服务端 peer AllowedIPs 与客户端 Address 不一致（如 /32 写错一位） | https://stackharbor.com/en/knowledge-base/wireguard-vpn-setup/ | 包被静默丢弃、无日志 | 服务端 AllowedIPs 是入站 ACL，源 IP 不符即丢 | 跨端 `client.Address in server.peer.AllowedIPs`（critical） |
| W4 | 两个 peer 的 AllowedIPs 重叠/相同（复制配置忘改地址） | https://fvpn.net/en/blog/wireguard-allowedips/ | 后配的 peer 抢走路由，先配的静默失效 | 同接口每个前缀只有一个属主 | 接口内前缀重叠检测（critical） |
| W5 | 同一客户端配置复制到两台设备共用 | https://natbox.io/guides/wireguard-vpn | 两设备互相踢下线 | 同密钥/地址的 endpoint 来回漂移 | 文档提示；检测同 PublicKey 多 peer（medium） |
| W6 | 未配 DNS 或 DNS 写了但 wg-quick 无 resolvconf/systemd-resolved 不生效 | https://stackharbor.com/en/knowledge-base/wireguard-vpn-setup/ | 能 ping IP 不能开域名、或 DNS 泄露到 ISP | DNS 行靠 resolvconf 落地，各 OS 行为不同 | `if full-tunnel and not DNS: warn`（high） |
| W7 | 浏览器 DoH 绕过隧道 DNS | https://Osztromok.com/linux/remote-access-and-networking/vpn/vpn_lesson_08/ | DNS 泄露测试仍见 ISP/浏览器解析器 | DoH 不走系统 DNS | 提示性检查说明（medium） |
| W8 | MTU 过大（1500/默认 1420 在 PPPoE/移动网络仍大） | https://thebackroomtech.com/wireguard-handshake-no-traffic-allowedips-mtu-nat-fix/ | ping 通、小页面可开、大下载/SSH 挂起 | 封装开销 60-80B，ICMP 分片消息被滤形成黑洞 | `if MTU>1420: warn; 提示 PPPoE/移动可降 1280-1380`（high） |
| W9 | NAT/CGNAT 后客户端未设 PersistentKeepalive | https://blog.creativeclicks.art/2026-11-03-why-wireguard-fails-to-pass-traffic-across-carrier-grade-nat-cgnat-setting-.html | 空闲约 30-120 秒后隧道假死 | UDP NAT 映射过期，WG 默认不发保活 | `if client peer 无 keepalive: warn 建议 25`（medium） |
| W10 | PersistentKeepalive 写在 [Interface] 而非 [Peer]、或服务端也乱加 | https://www.hvr.biz/articles/topic.php?slug=wireguard-mesh-on-pi-4s-fails-to-connect-behind-cgnat-how-to | 保活不生效 | 该字段属于 Peer 段 | 段落归属校验（medium） |
| W11 | Endpoint 用动态域名指望自动重解析 | https://www.linuxthai.org/en/article/wireguard-ddns-endpoint-stale-reresolve | 对端 IP 变化后永久断连，keepalive 也救不回 | WG 只在启动时解析一次并记住 IP | `if Endpoint 是域名: warn 需外部重解析脚本`（high） |
| W12 | `Table=off` 却指望 wg-quick 自动加路由 | https://pandadefender.com/blog/connected-but-nothing-loads-mtu-dns-and-handshake-checks | 隧道起但流量不进隧道 | Table=off 时不创建任何路由 | `if Table==off: warn 需手动路由`（high） |
| W13 | 本地网段与对端 LAN 相同（如两边都是 192.168.1.0/24） | https://www.systemstackhq.com/problems/wireguard-handshake-but-no-traffic/ | LAN 不可达/路由歧义 | 同网段无法区分本地与隧道 | AllowedIPs 与常见 LAN 重叠提示（medium） |
| W14 | 明文 WireGuard 在强 DPI/公共网络被封（端口+协议特征），误以为配置错误反复改 | https://www.reddit.com/r/selfhosted/comments/1po4wo8/ | 家里能用、公共网络/出国后连上无流量 | UDP 特征与端口被识别封锁；同类帖 r/selfhosted 1xzs1pc 亦报出国一周后失效 | 提示性：换端口/套 UDP 混淆或改 Reality/Hy2（low） |

补充 WG 候选：服务端未开 ip_forward/无 NAT masquerade 时握手成功但无互联网（https://gsandip.com.np/wireguard-handshake-but-no-connection/ ）；Endpoint 写服务端内网 IP 供外网客户端用（https://dev.to/mango7777/how-to-configure-wireguard-the-vpn-you-should-have-switched-to-years-ago-3l4e ）；ListenPort 固定在客户端降低 NAT 穿透灵活性（https://www.vpnsmith.com/downloads/wireguard-cheat-sheet.pdf?src=it-mtu ）；PresharedKey 两端不一致握手永不成功且无报错（WG 静默丢弃特性，检查项为跨端比对存在性）。

## 统计

- 主表条目：Xray 16 + Hysteria2 14 + TUIC 12 + WireGuard 14 = **56 条**（另有每节补充候选若干）。
- Reddit 实测：Arctic Shift 仅 r/selfhosted 成功（WireGuard 20 条、Hysteria 2 条），其余版块关键词搜索超时；ReddAPI 因 `REDDAPI_KEY` 未设置未用。

## Reddit 全站搜索补充（ReddAPI，2026-12-15）

方法与限制（如实记录）：使用 ReddAPI 连接器客户端共 30 次请求（search-posts 24 次、search-comments 5 次、版块 hot 1 次），本月额度由 61 降至 31。`search-posts` 端点返回结果与查询基本无关（疑似忽略 query 返回热门帖，如 "sing-box dns leak" 返回 r/mildlyinfuriating 等），且客户端输出截断 12000 字符导致 JSON 不完整；`search-comments` 结果相关性较好。以下仅收录可核实的真实帖子/评论，不编造。与上文 121 条去重后新增要点如下：

### R1. Reality 借用 TLS 与服务器 IP 地理/归属不一致引来主动探测
- 症状：Reality 节点被主动探测、很快被封。
- 根因：借用的 SNI/证书站点与 VPS IP 段归属明显不符（如在 Amazon IP 段上呈现 Apple 的 TLS），审查方启发式识别"愚蠢配置"。
- 来源：https://www.reddit.com/r/chinalife/comments/1y01y9i/ （search-comments "reality vless" 命中评论）
- 候选检查：`censor/reality-dest-ip-mismatch`（info/warn，静态只能提示 dest 域名与已知云厂商 IP 段的合理性，需 live 辅助）。

### R2. 机场暗中将特定服务分流至机房随机 IPv6 出口
- 症状：标称家宽节点，Google 等服务实际走机房随机 IPv6，出口不一致、账号风控。
- 根因：服务端分流规则与宣传不符；客户端配置层面表现为 IPv6 出口与 IPv4 出口归属不一致。
- 来源：https://www.reddit.com/r/dumbclub/comments/1ykc3d6/
- 候选检查：live 侧 `live/egress-v4-v6-mismatch`（v4/v6 出口归属对比）；静态 `leak/ipv6-exit-uncontrolled`。

### R3. Hysteria2（UDP/QUIC 类）比 Reality+TCP 更易被封
- 症状：Hy2 性能好但封锁概率更高；xray+reality+xhttp 长期未封。
- 根因：UDP 流量特征与 QUIC 指纹在部分审查环境更显眼。
- 来源：https://www.reddit.com/r/chinalife/comments/1y01y9i/ 同帖评论串（search-comments "hysteria2" 命中）
- 候选检查：`censor/udp-protocol-block-risk`（info，抗审查子评分校准依据）。

### R4. 普通线路 IP（非优化线路）很快被封，协议再好也救不了
- 症状：日本普通 VPS IP 迅速被 GFW 封锁；需 CN2 GIA/CMIN2 等优化线路或换 IP。
- 根因：IP 段声誉/线路质量是独立变量，配置正确不等于可用。
- 来源：https://www.reddit.com/r/VPS/comments/1t0s6ty/
- 候选检查：文档提示类；live 侧节点连通性与 IP 声誉提示，不做静态 error。

### R5. WireGuard/OpenVPN 明文协议在俄罗斯等环境已被 DPI 识别封锁
- 症状：标准 WG/OpenVPN 脚本（如 PiVPN）不可用；需 vless+tcp/grpc/xhttp/ws+reality/tls 或 hysteria 类混淆。
- 根因：协议握手指纹固定，DPI 直接识别；另有"16KB kill"类基于流量体积的阻断。
- 来源：https://www.reddit.com/r/ru_linux/comments/1wa4f2t/ 、https://www.reddit.com/r/KafkaFPS/comments/1y8a9nx/
- 候选检查：`censor/wireguard-plain-fingerprint`（warn/info，已有方向，补充社区证据与 16KB 阻断说明）。

### R6. 可枚举入口点导致整批封锁
- 症状：商业 VPN 的 Stealth 协议在中国被完全封锁，讨论建议 Xray VLESS+REALITY/XHTTP 与不可枚举入口。
- 根因：入口 IP/域名可被批量枚举时，协议混淆失效。
- 来源：search-posts "xray vless tls" 命中帖（r/ProtonVPN 技术反馈帖，标题 "Technical Feedback: Why Stealth is completely blocked in mainland China"）
- 候选检查：文档/生成器提示类（自建节点 vs 商业入口的风险差异），不做静态 error。

统计：本节新增 6 条（R1–R6），其中可直接转静态检查 3 条（R1/R3/R5）、live 检查 2 条（R2/R4）、文档提示 1 条（R6）。
