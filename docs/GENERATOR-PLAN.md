# ai-proxy-doctor 配置生成器计划

> 状态：**已实现**（生成器 v1：分享链接/订阅 → sing-box/mihomo/Xray，
> split/global/minimal；v2：acl4ssr profile、原子写入、Surge/Quantumult X/
> Loon 节点行、服务端生成，见 docs/generator-v2.md）。本文保留为原始设计。

## 为什么做生成器

ai-proxy-doctor 现在是验证器：AI 写配置，doctor 确定性检查。下一步补上
另一半——**从节点信息直接生成配置**。理由：

- 用户手里通常只有一条分享链接或一个订阅地址，不是一份完整配置。
  从链接到可用配置之间，DNS 分流、FakeIP、TUN 参数这些最容易写错
  的部分恰好是 doctor 最懂的部分。
- 模板生成是确定性的：同一输入同一输出，可逐行审查，不像 AI 现场
  编一份。生成后立刻用 doctor 自检，**0 error 才输出**，把验证闭环
  变成生成闭环。
- AI 仍然负责理解需求（选核心、选模板、问平台），生成器负责把需求
  落成不出错的配置，doctor 负责兜底。三者分工不变。

## 输入

### 1. 节点信息

- 分享链接：`vless://`、`vmess://`、`trojan://`、`ss://`、
  `hysteria2://`（含 `hy2://` 别名）、`tuic://`。每种链接一个解析器，
  字段按各协议的通行分享格式解析（query 参数、base64 段、备注名），
  解析不了的字段明确报错，绝不猜。
- 手动字段：协议、服务器、端口、UUID/密码、传输层、TLS/SNI、
  Reality 公钥与 shortId 等，用结构化参数或 JSON 输入，供 AI 填。

### 2. 订阅

- Clash YAML 订阅（proxies 列表）、sing-box JSON 订阅
  （outbounds 列表）、base64 编码的链接列表（每行一条分享链接）。
- 订阅只取节点信息，**不照搬订阅里的分流/DNS 规则**——规则由模板
  按用户需求生成，避免把机场的规则和本地需求打架。

### 3. 需求参数

| 参数 | 取值 | 说明 |
|---|---|---|
| `--core` | sing-box / mihomo / xray / hysteria2 / tuic / wireguard | 目标核心；节点协议与核心能力不匹配时明确报错（如 WireGuard 核心只收 WG 节点） |
| `--platform` | ios / android / desktop / router | 平台坑由模板吸收（如 iOS 不开 enforceRoutes、路由器 TUN 栈选择） |
| `--profile` | minimal / split / global / tun | 见模板一节 |
| `--fakeip` | on / off | split/tun 模板默认开，minimal/global 默认关 |
| `--clash-mode` | on / off | 生成 Rule/Global/Direct 三模式且 DNS 与路由规则成对出现（doctor 的 clash 检查保证一致） |
| `--inbound` | tun / mixed / socks | 入站形式 |
| `--dns` | remote-doh / local / system 等 | DNS 偏好；split 模板强制国内外分开解析 |

## 模板（profiles）

- **minimal**：一个节点、mixed 入站、远程 DoH、全部走代理。给
  「先连上再说」的场景，配置最短。
- **split**：国内外分流（CN 直连、其余走代理）、FakeIP、分流 DNS
  （国内域名本地解析、国外域名远程 DoH 经代理）、局域网与 Apple
  服务直连。可选 Clash Mode。
- **global**：全部走代理（含 DNS），FakeIP 可选，防泄漏优先。
- **tun**：TUN 入站接管全系统流量 + split 或 global 路由，平台
  参数（MTU、栈、路由排除）按 `--platform` 填。

每个模板 × 每个核心一份生成函数；模板参数有默认值，默认值本身
必须能通过 doctor 自检（见下）。

## 生成 → 自检闭环（硬性）

```
输入解析 ──> 模板生成 ──> doctor audit（同进程调用）
                              │
                    errors == 0 ──> 输出配置 + 评分
                    errors  > 0 ──> 不输出配置，输出 findings
                                    （生成器 bug，修模板，不许绕过）
```

- 生成的配置必须 **0 error** 才允许输出；warnings 一并报告。
- 每个模板 × 核心 × 平台组合都有测试：用样例节点生成 → audit →
  断言 0 error。模板改动若引入 error，测试先红。
- 这条闭环同时是生成器的质量门槛和 doctor 的回归测试：生成器
  覆盖的配置形态越多，doctor 的误报越早暴露。

## 密钥与隐私

- 节点链接和订阅里全是密钥（UUID、密码、私钥）：**永不写日志、
  永不回显到报告、永不上传**。错误信息只报字段名和位置，不报值。
- 生成的配置文件权限默认 600；输出到 stdout 时提醒用户其中含密钥。
- 订阅 URL 本身就是密钥：不记录、不转发，请求不带多余 header。

## 订阅拉取安全

订阅 URL 是用户给的任意地址，拉取必须防 SSRF 和资源耗尽：

- 只允许 `http://` / `https://`；解析后 IP 若落在私有/回环/链路
  本地网段则拒绝（防打内网），重定向每一跳重新检查，最多 5 跳。
- 响应大小上限（如 5 MB）、超时上限（如 15 秒）、只接受文本
  内容类型；超限明确报错，不截断后硬解析。
- 拉取是生成器唯一的联网动作，且必须由用户显式提供 URL 触发；
  doctor 的 audit 路径保持完全离线不变。

## CLI 设计（草案）

```bash
# 从分享链接生成 sing-box 分流配置（iOS）
ai-proxy-doctor generate --from 'vless://...' --core sing-box \
    --profile split --platform ios -o config.json

# 从订阅生成 mihomo 配置，全部节点进一个自动测速组
ai-proxy-doctor generate --from https://example.com/sub --core mihomo \
    --profile split --platform desktop -o config.yaml

# 从本地文件（链接列表 / Clash YAML / sing-box JSON）
ai-proxy-doctor generate --from nodes.txt --core sing-box --profile tun

# 只看生成结果评分、不写文件
ai-proxy-doctor generate --from 'hysteria2://...' --core sing-box \
    --profile minimal --dry-run
```

- `generate` 是子命令；现有 audit 用法（`ai-proxy-doctor config.json`）
  完全不变，向后兼容。
- `--format agent` 同样适用于 generate：输出 JSON 含生成路径、
  doctor 评分、findings；配置本体只写文件或经 `--stdout` 输出，
  不混进 agent JSON（防密钥进日志）。

## 分阶段

| 阶段 | 内容 | 验收 |
|---|---|---|
| G1 | 分享链接解析器（6 种协议）+ 节点中间模型 | 每种协议样例链接解析测试；畸形链接 fuzz 不崩溃 |
| G2 | sing-box 模板（minimal/split/global/tun）+ 自检闭环 | 模板×平台组合生成后 0 error |
| G3 | mihomo 模板 + Clash Mode 生成 | 同上；clash 检查 0 error |
| G4 | 订阅拉取（Clash YAML / sing-box JSON / base64 列表）+ SSRF 防护 | 私有 IP/超限/重定向测试 |
| G5 | xray / hysteria2 / tuic / wireguard 模板 | 同 G2 |
| G6 | CLI 子命令、agent 格式、文档（README/AGENTS/SKILL/llms） | 全测试 + 双语示例 |

顺序理由：先链接后订阅（链接无联网风险），先 sing-box/mihomo
（用户量最大、doctor 检查最深），订阅拉取的联网面最后加且单独
审查。
