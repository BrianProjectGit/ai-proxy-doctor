# 客户端与平台设置知识库

> 配置文件只是一半。另一半在客户端应用和操作系统里：iOS 隧道开关、
> Android 分应用、Windows TUN 服务模式、macOS 系统代理与 TUN 的区别、
> 路由器透明代理的防火墙顺序。同一份配置在一个客户端防泄漏，
> 在另一个客户端可能直接断网或裸奔。
> 本文档是知识库的人类版；机器版在 `src/ai_proxy_doctor/clients.py`，
> 两者同步维护。证据等级：official=官方文档，community=社区实测，
> inferred=平台机制推断。拿不准的只做 info 提醒，不做 error。
> 当前计数（2026-12-15）：156 条设置中 official 76、community 70、
> inferred 10——近一半是社区资料，可能随客户端版本过时；
> kb-stale 只按客户端版本与已验证版本比较，不依赖当前日期。

## 总原则：配置能管的，写进配置

**能在配置文件里设的，尽量在配置文件里设明**（显式优于客户端
默认值）：生成器把 DNS 策略、路由 final、TUN 栈、缓存、模式、
IPv6、嗅探等行为全部写进生成的配置，客户端改默认值也不会悄悄
改变行为。doctor 用 `client/implicit-defaults` 标记「本可写明却
靠默认值」的配置。**配置管不了的**（应用开关、系统设置、服务器
设置）才进配套指南，且每项写清在哪设、设什么、为什么、设错后果，
小白可照做。

## 两类客户端，建模不同

- **生成型**（sing-box 官方/MT、Streisand、Hiddify）：应用设置在运行
  时生成/覆盖最终配置。典型：Hiddify 默认只取 sing-box 配置的
  `outbounds`，DNS/路由/inbounds 由应用设置重建，除非开
  `enable-full-config` [official]。只看导入文件必然漏检——必须把
  「客户端 + 平台 + 应用设置」作为上下文。
- **配置型**（Surge、Loon、Quantumult X、Shadowrocket）：隧道/DNS/
  IPv6/MitM 开关基本在配置文件段里，静态检查覆盖率最高；但仍有
  配置外变量：QX 的 Enhanced Compatibility 全局开关、Shadowrocket
  的 Global Routing 三模式（Proxy/Direct 整体绕过规则）、Loon 插件
  合并注入、Surge 新版把诊断设置移出 profile（旧键静默忽略）。

## 捕获层与规则层（先分清）

流量先被「捕获」进核心（系统代理 / TUN / VpnService / 路由器
重定向），核心再按规则决定直连/代理/拒绝。配置写对但捕获层没开
等于没生效；捕获层全开但规则直连也不等于全代理。

| 捕获方式 | 覆盖 | 盲区 |
|---|---|---|
| 系统代理 | 认系统代理的应用，基本只有 TCP | 终端工具、游戏、UDP、忽略代理的应用、自带 DoH |
| TUN/虚拟网卡 | 几乎全部 TCP/UDP | 被排除路由、IPv6 未纳入、其他 VPN 抢路由、加密 DNS |
| Android 分应用 | 选中的应用 | 列表外应用完全直连 |
| 路由器透明代理 | 整个局域网 | 路由器自身流量、DoH/DoT、IPv6、fwmark 回环 |

## 客户端 × 平台矩阵

| 客户端 | 平台 | 核心/格式 | 关键配置外设置 |
|---|---|---|---|
| sing-box MT | iOS | sing-box | Include All Networks、Always On、Tunnel 设置页；enforceRoutes 与无 route_address 的 TUN 组合可全断网 [community 实测] |
| sing-box 官方 | iOS/Android/macOS/Windows/Linux | sing-box | 同上；Android 分应用覆盖 include_package；per-app 与 Always-on+Lockdown 冲突 [official] |
| Streisand | iOS/macOS | Xray（证据冲突，按 Xray 处理） | 应用 DNS DoH/DoT/DoU（DoU 明文泄漏）、Routing 预设与订阅规则叠加 |
| Shadowrocket | iOS | 自有 .conf | Global Routing 三模式整体绕过规则、IPv6 开关、MitM |
| Quantumult X | iOS/macOS | 自有 .conf | Enhanced Compatibility 全局开关、MitM、DNS no-system |
| Surge | iOS/macOS | 自有 profile | Enhanced Mode、include-all-networks（与 SSID suspend 组合全断网）、IPv6 双开关（ipv6 × ipv6-vif）、加密 DNS 默认直连发出 |
| Loon | iOS | 自有 .conf | 插件合并注入、ip-mode × ipv6-vif 双开关、MitM CA 随配置分享 |
| Hiddify | 全平台 | sing-box | enable-full-config（不开只取 outbounds）、服务模式、Connection sharing |
| Clash Verge Rev | Windows/macOS/Linux | mihomo | TUN 与系统代理双开关、Service Mode、Merge/Script 覆盖订阅 |
| FlClash | Android/桌面 | mihomo | TUN/VPN 模式、Android App access control |
| v2rayN | Windows/Linux | Xray/sing-box | Enable Tun（管理员）、路由预设重写配置、Allow connections from the LAN |
| NekoBox | Android | sing-box/Xray | Apps VPN mode 分应用、常开 VPN + 无 VPN 阻断（仓库已 archived，1.4.2 最后一版） |
| OpenWrt | 路由器 | sing-box/mihomo/Xray | dnsmasq/53 重定向、IPv6 RA/NAT66、TPROXY 防火墙顺序 |
| Stash | iOS/macOS | Clash YAML | On Demand SSID 排除、Allow LAN、MitM CA |
| Egern | iOS/macOS | 自有 YAML | 全局 MITM、模块注入绕过、allow_external_connections |
| Clash Mi | iOS/Android/macOS/Windows/Linux | mihomo | TUN 覆写组合、面板密钥、X-HWID |
| Clash Party | Windows/macOS/Linux | mihomo | DNS Override、Auto-Switch Profile by WiFi SSID、覆写层 |
| ClashMetaForAndroid | Android | mihomo | Bypass Private Network、Age Secret Key、Access Control |
| Surfboard | Android | Surge 风格 .conf | VPN HTTP Proxy 与 USER-AGENT 规则、dns-server system |
| v2rayNG | Android | Xray | 开机自动连接、订阅自定义头凭据 |
| Husi | Android/Windows/macOS/Linux | sing-box | HTTP 代理绕过名单、ca.pem 信任、桌面 TUN 守护进程 |
| Karing | iOS/Android/macOS/Windows/Linux | sing-box（改版核心） | 跨订阅应用规则、网络共享、下载来源（不在 Google Play） |
| Bettbox | Windows/macOS/Linux/Android | mihomo | 托管分流预设、Android 后台权限 |
| Sparkle | Windows/macOS/Linux | mihomo | 系统代理保护、核心通道、覆写 |
| V2RayXS / V2rayU | macOS | Xray（U 含 sing-box） | 全局/PAC/手动/Tun 模式；TUN IPv6 与未匹配默认出口 |
| ClashX Meta | macOS | mihomo | General 段被忽略、代理忽略名单 |
| OpenClash / Nikki | 路由器 | mihomo | 透明代理模式、DNS 控制、Mixin 覆盖、内核模块 |
| PassWall / PassWall2 / SSR-Plus | 路由器 | Xray/sing-box 等 | 透明代理开关、DNS 防污染组件、iptables/nftables 构建匹配 |
| daed | Linux | dae eBPF | 休眠前停代理、Docker 特权、面板绑定 |
| Exclave | Android | V2Ray 改版 | 默认/legacy 构建、APK 签名核对 |
| WireGuard 官方 | iOS/Android/Windows/macOS | WireGuard | AllowedIPs 双栈、隧道 DNS、常开激活 |
| AmneziaWG / AmneziaVPN | iOS/Android/Windows/macOS（+Linux） | AmneziaWG/WireGuard | .conf 导入、分流名单、协议选择 |
| Happ | iOS/Android/Windows/macOS/Linux | Xray | 下载来源防仿冒 |
| Potatso / Fair VPN / NapsternetV | iOS（Fair 含 macOS，Npv 含 Android） | mihomo/Xray 等 | 应用身份防混淆（同名不同开发者） |
| Throne | Windows/Linux/macOS | sing-box/Xray | 路由配置与节点配置分离、macOS 未签名+特权核心 |

**合计 42 客户端、99 个已验证组合**（2026-12-15 逐项对照官方
文档/GitHub/商店页核实）。跳过未验证：FoXray（商店下架）、
AnXray（仓库 404）、V2Box 设置、HomeProxy 设置（无官方手册）、
已死项目 NekoRay/Qv2ray/Matsuri/SagerNet 应用、ClashX Pro、
Clash for Android。宁缺毋滥，不凑数。

逐项设置清单（每项：期望值、为什么、危险等级、证据等级）在
`clients.py` 注册表里，`ai-proxy-doctor guide --platform <平台>
--client <客户端> 配置` 直接生成配套指南。

## Apple 隧道底座（iOS 客户端共性）

- `includeAllNetworks`：几乎所有流量强制进隧道；开启后
  excludedRoutes 失效、enforceRoutes 被忽略；副作用含 AirDrop/
  APNs/局域网不可达 [official]。
- `enforceRoutes`：分流隧道下隧道路由优先于本地路由；与无
  route_address 的 TUN 配置组合在 sing-box MT 上实测全断网
  [community]。官方 Apple 客户端 UI 只暴露 Always On +
  Include All Networks，enforceRoutes 等无独立开关 [official]——
  指南按「知道它存在、默认不动」处理。
- `excludeAPNs` / `excludeLocalNetworks` /
  `excludeCellularServices` / `excludeDeviceCommunication`：
  仅与 includeAllNetworks 组合有效 [official]。Surge 用正向命名
  `include-*` 写进配置，极性相反，跨客户端映射注意翻转。
- iOS 无真 per-app（需 MDM）；`process_name` 规则在 iOS 不生效。

## 危险开关共性清单

includeAllNetworks 副作用、MitM + 自签 CA 全局信任、LAN 共享无
认证（allow-lan / Allow LAN）、加密 DNS 跳过证书验证或直连发出、
IPv6 半开（双开关只开一个）、On Demand/SSID 触发裸奔、Android
per-app 与 Lockdown 冲突、external-controller 监听 0.0.0.0 无
secret、Merge/Script 远程脚本改配置、自动更新订阅的来源审查。

## 版本化与同步机制（客户端也在更新）

知识库不是写一次就完事，按下面机制持续同步：

1. **版本化条目**：目标是每个客户端条目记录 `verified_up_to`（已验证
   版本上限）、`changelog_url`、`last_verified` 日期。用户用
   `--client-version <版本>` 声明自己的版本；比已验证版本新时
   doctor 发 `client/kb-stale` 提醒，指南顶部也标注验证版本与
   changelog 链接。
2. **Release 监控**：官方发布源清单在 `clients.RELEASE_FEEDS`
   （sing-box/mihomo/Xray/Hysteria2/Clash Verge/FlClash/v2rayN/
   NekoBox/Hiddify 的 GitHub releases）。每日进化任务检查新版：
   diff changelog → 更新矩阵/检查/指南 → 回归样本 → 更新
   `verified_up_to` 与 `last_verified`。App Store 客户端
   （Shadowrocket/QX/Surge/Loon/Streisand）无可靠 feed，靠指南
   更新时人工核商店版本，条目标记未版本化。
3. **弃用处理**：字段/设置生命周期表 `clients.DEPRECATIONS`
   （合法 → deprecated → removed，含替代字段）；检查按声明版本
   判定（`client/deprecated-setting`），旧版本不误报。
4. **诚实边界**：闭源客户端无官方文档时证据降级 community，
   相关检查只做 warn/info；版本未知时不假设开关位置。

## 用法

```bash
# 平台/客户端感知审计
ai-proxy-doctor check --platform ios --client sing-box-mt --client-version 1.14 config.json
# 配套设置指南（中英）
ai-proxy-doctor guide --platform ios --client sing-box-mt --lang zh config.json
# 生成配置 + 配套指南一起出
ai-proxy-doctor generate --from "vless://..." --platform ios --client sing-box-mt -o config.json --guide-output guide.md
```

agent JSON 在声明 platform/client 时增加 `platform`、`client`、
`client_guidance[]`（additive，schema 不变）。


## Tier1 客户端版本核实（2026-12-15）

逐个对照官方 release/tag 或官方文档/App Store 商店页核实版本，
且记录的每个设置名都确认仍以同名存在（开源客户端查 tag 处的
locale/资源文件；闭源查官方手册/App Store 文案）：

| 客户端 | verified_up_to | 核实方式 |
|---|---|---|
| Clash Verge Rev | 2.5.10 | tag v2.5.10 的 en locale：Tun Mode / System Proxy / Install Service / Switch to service mode |
| v2rayN | 7.25.6 | tag 7.25.6 的 ResUI.resx：Enable Tun / Allow connections from the LAN / Routing |
| FlClash | 0.9.5 | tag v0.9.5 的 intl_en.arb：TUN / App access control。仓库已从 chen08209 转移到 concord-net（同 repo id），链接已更新 |
| Hiddify | 5.9.15 | 官方文档站 5.9.15 版页面：Service mode、Connection sharing（原记录 Allow LAN 已改名）、enable-full-config 键 |
| NekoBox | 1.4.2 | tag 1.4.2 的 strings.xml：Apps VPN mode（原记录 Per-app proxy 已改名）。仓库已 archived（GitHub API 核实），1.4.2 是最后一版 |
| Quantumult X | 1.9.1 | App Store 版本 + 官方 crossutility/Quantumult-X sample.conf：Enhanced Compatibility（misc settings）、[dns]、[mitm] |
| Surge | 6.12.0 | 官方手册 Enhanced Mode/DNS 页 + Mac release notes。双版本线：iOS 6.0.1 / Mac 6.12.0 稳定（6.13.0 beta）；verified_up_to 按 Mac 线记，因为记录的 Enhanced Mode 开关是 macOS 的 |
| Loon | 3.5.4 | App Store 版本 + 官方文档 nsloon.app DNS 页：dns-server / doh-server（文档含 3.5.2+ 字段） |
| Shadowrocket | （留空） | App Store 当前 2.2.93，但无官方手册（搜到的「official manual」站是 SEO 冒充站），商店文案也不提记录的 Global Routing/IPv6 开关名——填了就是猜。changelog_url 指向 App Store 页 |

### Tier1 剩余客户端核实（2026-12-15 第二轮）

| 客户端 | verified_up_to | 核实方式 |
|---|---|---|
| ClashMetaForAndroid | 2.11.38 | 官方 release v2.11.38（2026-12-12）；tag 处 design strings.xml：Bypass Private Network、Age Secret Key、Access Control Mode/Packages。记录名已按官方名修正 |
| OpenClash | 0.48.002 | 官方 release v0.48.002（2026-10-12）；tag 处 zh-cn .po：Running Mode、LAN Access Control Mode、Proxy IPv6 Traffic / IPv6 Proxy Mode、DNS Hijacking Mode。原记录 0.48 精确化 |
| Clash Party | 2.0.5 | 官方 release v2.0.5（2026-11-20）；tag 处 en-US.json：DNS Override / DNS Settings、Auto-Switch Profile by WiFi SSID、TUN、Override。原记录「DNS 覆写保护」在 locale 里不存在，已改官方名 |
| sing-box MT | 1.14.12 | App Store 1.14.12（2026-12-10，Metamerism LLC）；1.14 起 iOS/tvOS 官方客户端即以 MT 名义回 App Store（官方 changelog）。商店文案不提 NE 开关名，开关名证据仍为 community/官方 Apple features 页（Include All Networks / Always On） |
| sing-box 官方 | 1.14.9 | GitHub release v1.14.9（2026-12-11）；官方 docs/clients/apple+android features 页（tag v1.14.9）：Include All Networks、Always On、Android Per-app proxy。1.14.9 新增：App Store 版拒绝 `tun.loopback_address` → `client/ios-loopback-address` warn |

## 证据诚实说明（2026-12-15 审计）

### Tier2 剩余客户端核实（2026-12-15 第三轮）

| 客户端 | verified_up_to | 核实方式 |
|---|---|---|
| Throne | 1.4.6 | 官方 releases/latest（2026-12-15 实时抓取）；release notes 确认 rule-based routing profiles 与 macOS 未签名构建 |
| PassWall | 26.12.13-1 | Openwrt-Passwall 官方 GitHub releases 最新条目（2026-12-15 实时抓取，release badge 载明版本） |
| PassWall2 | 26.12.1-1 | 同上，release 正文载明 Passwall2 Version；官方 README 仍有 Enable transparent proxy |
| Nikki | 1.27.0 | nikkinikki-org 官方 releases（Full Changelog v1.26.2...v1.27.0）；README 仍列 Profile Mixin 与 Redirect/TPROXY/TUN |
| Shadowrocket（Tier1 复核） | （留空） | App Store 2.2.93（2026-12-15 实时抓取）仍不提记录的配置模式/IPv6 开关名，无官方手册，填了就是猜 |

42 个客户端中 34 个填了 `verified_up_to`（Tier1 核实前 22 个）；
其余 8 个没有可核实的官方版本证据，`client/kb-stale` 对它们
不会触发——这表示“未知”，不表示“最新”。99 个组合是官方
文档/社区来源的整理，未在真机逐一验证。补齐 `verified_up_to`
只能用官方发布记录逐个核实，不猜测填写。
