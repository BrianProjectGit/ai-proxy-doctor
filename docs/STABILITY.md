# 稳定性与弃用政策（Stability Policy）

## 检查代码（finding codes）

- 代码字符串（如 `mihomo/reality-mlkem-not-enabled`）是公开 API：
  agent 与 CI 可以按代码做 `--only`/`--ignore` 与基线对比。
- 已发布代码不改名、不复用为不同含义；语义变化走新代码 +
  CHANGELOG 说明，旧代码保留至少一个 minor 版本并标记弃用。
- severity 变化是行为变化，必须在 CHANGELOG 中单独列出；
  error 只用于“核心会拒绝或必然泄漏/失效”的确定性问题，
  证据不足时用 warn/info（见审计的 MLKEM 分级原则）。
- 新增代码必须同时进入注册表（标题/中文/修复建议/severity），
  MCP catalog 不得出现 severity 为空的代码。
- 一个代码只有一个 severity。同一风险在不同上下文等级不同时，
  拆新代码（如 `outbound/tls-insecure` error 与
  `inbound/tls-insecure` warn、`*-pinned` info），不复用同一代码
  发不同等级；注册表 severity 必须与实际发出等级一致
  （live/* 亦然）。

## Severity 分级哲学（2026-12-15 审计后统一）

- **error**：核心会拒绝、必然失效/泄漏，或确定性的安全暴露
  （如客户端关证书验证且无 pin：sing-box `tls.insecure`、Xray
  `allowInsecure`、mihomo `skip-cert-verify`、QX
  `tls-verification=false`、Hysteria2/TUIC 同类，一律 error，
  不因订阅生态常见而降级；生成器本来就拒绝这类节点）。
- **warn**：很可能有问题但证据或语义不确定：服务端 insecure
  （语义弱于客户端关验证）、QX 有 pin 但官方未说明关总开关后
  pin 是否仍生效、可扩展的协议/类型注册表出现未知值
  （sing-box unknown-type、mihomo proxy-type、Xray
  inbound/outbound protocol——新版核心可能新增，warn 不硬失败）、
  schema 按字段名匹配的深层检查、mihomo 订阅来源段
  （proxy/group/listener）的枚举未知值。
- **info**：取舍提示与已补偿的风险：关验证但有可验证的 pin
  （`certificate_public_key_sha256` / `pinnedPeerCertSha256` /
  `fingerprint` / `pinSHA256`）为 info；未知字段、新版选项提示
  为 info。
- **封闭枚举**（官方文档列全的模式/策略值）未知为 error；
  与上一条的区别是值域是否可扩展，而不是核心不同。
- 证据不足时降级而不是夸大：MLKEM、QX pin、Shadowrocket 等
  证据等级 B/C 的结论封顶 warn/info。hardening（leak/robust）
  每条带证据等级 A（测量文献）/B（官方文档）/C（社区/观察）/
  D（推断），见 agent JSON `evidence_grade`。

## 退出码与 agent JSON

- 0 = 无 error（`--strict` 时无 warn）；1 = 审计失败；
  2 = 用法/输入错误；141 = 输出管道已关闭且结果未知。
- agent JSON `schema_version` 只在破坏性变化时递增；字段只增不删。

## 已知破坏性变更

- v0.16.0/v0.17.0：命令与包更名为 ai-proxy-doctor /
  ai_proxy_doctor，旧名不保留别名（PyPI 同名包属于他人）。
