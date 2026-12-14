# ai-proxy-doctor 多核心计划

> 状态（2026-12-15 审计）：已实现（8 核心）。本文保留为设计记录，
> 与现状冲突时以 README/CHANGELOG 为准。

> 2026-12-14 更名：sing-box-doctor → **ai-proxy-doctor**。原因很简单：
> AI 写的配置不只有 sing-box。mihomo、Xray 同样是 AI 生成配置的
> 重灾区，验证器应该一个工具全覆盖，而不是每个核心一个工具。

## 定位不变

AI 负责生成和修改配置，ai-proxy-doctor 负责确定性验证：同一份配置
跑一百次结果一样，规则写死在代码里可逐条审查。error 清零才算
完成。人只看最后评分。输出层（颜色、小白文案、英文+简体中文、
`--format agent` 稳定 JSON）所有核心共用，AI 学一次用法即可。

## 架构

```
配置文本 ──> 核心识别 (--core auto|sing-box|mihomo|xray|hysteria2|tuic|wireguard)
                │
                ├─ sing-box 引擎 (JSON, checks.py, 113 条)
                ├─ Xray 引擎    (JSON, cores.py, v0.6.0 起步 16 条)
                ├─ mihomo 引擎  (YAML, cores.py, v0.6.0 起步 15 条)
                ├─ Hysteria2 引擎 (YAML, cores.py, v0.7.0 起步 32 条)
                ├─ TUIC 引擎    (JSON, cores.py, v0.7.0 起步 18 条)
                └─ WireGuard 引擎 (INI .conf, cores.py, v0.7.0 起步 21 条)
                │
                └─> 共用 Finding / 评分 / 文案 / agent JSON 输出
```

- **一个核心一个引擎**，检查代码互不干扰；新核心只加引擎，不动输出层。
- **识别规则**：mihomo 看特征键（proxies / proxy-groups / mixed-port /
  字符串 rules / dns.enhanced-mode）和 YAML 顶层键；Xray 看
  inbounds/outbounds 的 `protocol` 字段和 routing 的 `outboundTag`；
  其余默认 sing-box（向后兼容）。识别不准时用 `--core` 手动指定。
- **mihomo YAML**：零依赖原则不变，内置一个刻意做小的 YAML 子集
  解析器（缩进映射/列表、标量、流式集合、注释），fuzz 测试保证
  不崩溃。不支持锚点/标签等高级 YAML；解析失败明确报错退出 2，
  绝不猜。后续若真实配置频繁用到子集外语法，再评估扩围。
- **检查代号**按核心加前缀（`dns/`、`clash/` 为 sing-box 历史代号
  保持不变；新核心用 `xray/`、`mihomo/`），代号即 API，永不改名。

## 核心路线图（按顺序，每日一版推进）

| 阶段 | 核心 | 状态 | 检查重点 |
|---|---|---|---|
| 1 | sing-box | 已有 113 条 | DNS 泄漏、FakeIP、分流、Clash Mode、平台坑 |
| 2 | Xray-core | v0.6.0 起步 16 条 | 开放代理入站、API 暴露、REALITY dest/serverNames/shortIds、allowInsecure、路由悬空引用、明文 DNS、嗅探改写、freedom 兜底直连；后续：VLESS/VMess/Trojan 字段、传输层（ws/grpc/xhttp）、fallbacks、balancer 策略、observatory |
| 3 | mihomo / Clash.Meta | v0.6.0 起步 15 条 | allow-lan 无认证、external-controller 暴露、FakeIP 网段冲突、enhanced-mode 与 TUN 打架、明文 DNS、分组悬空成员、规则无 MATCH 兜底；后续：proxy-providers/rule-providers、sniffer、geodata、hosts、nameserver-policy、TUN 栈与路由排除 |
| 4 | Hysteria2 | v0.7.0 起步 32 条 | 服务端/客户端 YAML：无鉴权/弱密码、obfs 无密码与 masquerade 冲突、带宽荒谬值、TLS/ACME、masquerade 类型、trafficStats 暴露、resolver 明文、ACL 悬空出站、本地入口暴露；后续：端口跳跃、userpass/http 鉴权深化、quic 参数 |
| 5 | TUIC | v0.7.0 起步 18 条 | uuid 格式/缺失、弱密码、token 与 uuid 混写、拥塞控制、ALPN h3、UDP 中继模式、0-RTT 重放、skip_cert_verify、本地入口暴露、服务端 users/证书；后续：max 包长与心跳深化 |
| 6 | WireGuard | v0.7.0 起步 21 条 | 密钥格式（44 字符 base64）、AllowedIPs 全隧道/IPv6 泄漏/多 Peer 重叠、DNS 缺失与隧道外 DNS、Endpoint、MTU、PersistentKeepalive、INI 解析器 fuzz；后续：密钥误分享提示、wg-quick 钩子脚本审查 |
| 7 | Shadowsocks / V2Ray | 计划 | 加密方式过时（rc4/aes-cfb）、插件、VMess alterId 与时间同步 |
| 8 | 配置生成器 | 计划（v0.7.0 后下一个主要阶段） | 从分享链接/订阅/手动字段按模板生成配置，生成后 doctor 自检 0 error 才输出；见 [GENERATOR-PLAN.md](GENERATOR-PLAN.md) |
| 9 | 跨核心 | 计划 | 同一份意图多核心对照（分流一致性）、订阅配置模式、自动修复 `--fix`、MCP server、GitHub Action + SARIF |

## 验证门槛（每个核心、每一版都适用）

1. 设计先行；涉及核心行为先查官方文档核实，不靠记忆猜；
   查不到的判断降级为 info 或不加。
2. 误报审查：逐条新检查想合法配置反例（官方示例、机场订阅、
   极简配置、服务端配置）。误报是 bug，宁可漏报不误报 error。
3. 健壮性：畸形输入永不崩溃，fuzz 测试覆盖每个引擎和解析器。
4. 每条检查有稳定代号 + 英文/简体中文小白文案 + 修改示例 + 测试。
5. 全部测试通过、所有示例双语跑通、好配置 0 error，才推送；
   一次批量推送，过程静默，只报告最终结果。

## 兼容承诺

- 旧名命令和 Python 包曾保留为（2026-12-15 改名 ai-proxy-doctor 后已全部移除，无 shim）
  兼容别名（v0.6.0 起），旧脚本和 import 不用改。
- sing-box 检查代号、严重程度、退出码、agent JSON schema 不变；
  新增字段（如 agent 输出的 `core`）只做加性扩展。
- 仓库改名后 GitHub 自动重定向旧链接。
