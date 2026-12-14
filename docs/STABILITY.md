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

## 退出码与 agent JSON

- 0 = 无 error（`--strict` 时无 warn）；1 = 审计失败；
  2 = 用法/输入错误；141 = 输出管道已关闭且结果未知。
- agent JSON `schema_version` 只在破坏性变化时递增；字段只增不删。

## 已知破坏性变更

- v0.16.0/v0.17.0：命令与包更名为 ai-proxy-doctor /
  ai_proxy_doctor，旧名不保留别名（PyPI 同名包属于他人）。
