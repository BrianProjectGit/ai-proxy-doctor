# 维护优先级（按使用量排序）

> 2026-12-15 制定（Chief 指令：9 个核心、42 个客户端维护面很宽，
> 不断完善的顺序从最多人使用的开始）。每日进化选題先看本文：
> Tier 1 先深化，Tier 2 维持，Tier 3 只监控。方案本身随生态
> 变化持续进化——每季度或生态大变时重跑数据、重排分层。

## 数据与口径（先读）

- 数据抓取日期：**2026-12-15**，GitHub API 实时 star/fork 数。
- star 是**代理指标**，不是真实用户数：它偏向开源、桌面、
  英文社区；闭源 iOS 客户端（Shadowrocket、Surge、Quantumult X、
  Loon）没有可比的 star，只能用规则仓库 star、官方 sample 仓库
  star 作弱信号，并结合中文社区实际使用面判断。分层是维护
  资源分配依据，不是用户量断言。
- 核心的「使用量」还要看被客户端内嵌的程度：mihomo 被大量
  Clash 系客户端内嵌，sing-box 被 sing-box 系客户端内嵌，
  Xray 被 v2rayN/v2rayNG 等内嵌——内嵌面比核心自身 star 更重要。

## 核心排序（2026-12-15 实测）

| 排名 | 核心 | GitHub star | 备注 |
|---|---|---:|---|
| 1 | Xray (XTLS/Xray-core) | 43,476 | v2rayN/v2rayNG 内嵌；Reality 生态中心 |
| 2 | sing-box (SagerNet/sing-box) | 40,916 | 官方客户端 + MT + 大量衍生客户端内嵌 |
| 3 | mihomo (MetaCubeX/mihomo) | 36,648 | Clash 系客户端全家内嵌，实际触达面可能最大 |
| 4 | V2Ray (v2fly/v2ray-core) | 34,854 | 历史存量大，新部署多已转 Xray/sing-box |
| 5 | Hysteria2 (apernet/hysteria) | 23,393 | 机场/自建热门协议 |
| 6 | Shadowsocks (libev 16,183 + rust 11,048) | ~27k 合计 | 存量巨大，协议本身变化慢 |
| 7 | WireGuard (wireguard-go 4,720) | — | star 低估：内核级部署、路由器/VPN 标配 |
| 8 | TUIC (EAimTY/tuic) | 3,296 | 参考实现更新慢（2025-05 后未推），生态转 fork |
| 9 | Quantumult X 引擎（原生 .conf） | sample 仓 3,222 | 闭源；iOS 中文圈实际使用面远大于 star |

## 客户端排序（2026-12-15 实测，开源）

| 排名 | 客户端 | GitHub star | 平台 |
|---|---|---:|---|
| 1 | Clash Verge Rev | 164,472 | Windows/macOS/Linux |
| 2 | v2rayN | 122,812 | Windows/Linux/macOS |
| 3 | FlClash | 69,386 | Android/桌面 |
| 4 | v2rayNG | 67,724 | Android |
| 5 | ClashMetaForAndroid | 51,416 | Android |
| 6 | Hiddify | 35,065 | 全平台 |
| 7 | OpenClash | 28,562 | OpenWrt 路由器 |
| 8 | Clash Party | 27,579 | 桌面 |
| 9 | NekoBox (Android) | 23,713 | Android（更新放缓） |
| 10 | Karing | 16,631 | 全平台 |
| 11 | Stash（规则仓） | 13,575 | iOS/macOS |
| 12 | Clash Mi | 11,147 | 全平台 |
| 13 | Throne (NekoRay 后继) | 8,956 | 桌面 |
| 14 | GUI.for.SingBox | 8,244 | 桌面 |
| 15 | Sparkle | 8,143 | 桌面 |
| 16 | Bettbox | 5,802 | 桌面/Android |
| 17 | Husi | 1,969 | Android/桌面 |

闭源 iOS 客户端（无可比 star，按中文社区使用面与规则生态判断，
证据等级 B）：Shadowrocket（规则仓 32,917 star）> Surge
（blackmatrix7 规则仓 28,801）≈ Quantumult X > Loon > Stash >
Egern。iOS 是中文代理用户的主力平台，这一组实际优先级高于
star 表面排名。

## 分层

### Tier 1 — 先深化（每日进化优先投入）

- 核心：**Xray、sing-box、mihomo、Hysteria2**，及 Quantumult X
  原生引擎（iOS 使用面 + geosite 缺失的独特泄漏面）。
- 客户端：**Clash Verge Rev、v2rayN、FlClash、v2rayNG、
  ClashMetaForAndroid、Hiddify、Shadowrocket、Surge、
  Quantumult X、Loon、sing-box 官方/MT、NekoBox、OpenClash、
  Clash Party**。
- 深化标准：官方文档覆盖 diff 随上游版本更新、verified_up_to
  与官方最新版同步、误报样本覆盖主流配置形态、release 监控
  第一时间跟进。

### Tier 2 — 维持（跟上游大版本，不主动扩面）

- 核心：Shadowsocks、WireGuard、V2Ray（存量大但变化慢；
  V2Ray 新功能优先看 Xray 是否已覆盖）。
- 客户端：Karing、Stash、Clash Mi、Throne、Sparkle、Bettbox、
  Egern、PassWall/PassWall2/SSR-Plus/Nikki（路由器）、
  sing-box 衍生桌面客户端。
- 维持标准：检查不误报、指南可用、verified_up_to 季度核对。

### Tier 3 — 只监控（不投入新功能，坏了才修）

- 核心：TUIC（参考实现停滞，等生态定型再评估）。
- 客户端：其余长尾（Streisand、Surfboard、Husi、V2RayXS、
  V2rayU、ClashX Meta、daed、Exclave、Amnezia 系、Happ、
  Potatso、Fair VPN、NapsternetV、WireGuard 官方 App 等）。
- 监控标准：组合保留在矩阵里（真实且已验证），kb-stale 提醒
  照常；用户报告问题或上游大改时才升级处理。

## 执行规则

1. 每日进化选題：先看 Tier 1 有无上游新版/新字段/误报报告，
   有则优先；没有再往 Tier 2/3 或横向轨道（防泄漏、抗审查、
   live）走。
2. 新核心/新客户端加入前先过使用量门槛：star 或社区使用面
   达到 Tier 2 水平才加，不为凑数扩面。
3. 分层每季度重跑数据复核；客户端停更（如 NekoBox 更新放缓）
   降层，爆发式增长升层，变更记录在本文。
