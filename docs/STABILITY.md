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

## 注册表冻结（v0.86.0 起生效）

自 v0.86.0 起，检查代码注册表正式冻结，并由机器强制执行，
不再只是文档承诺：

- 仓库根目录的 `registry-snapshot.json` 是冻结基线：
  `{"schema": 1, "frozen_at_version": "0.86.0", "codes": {...}}`，
  `codes` 记录每个已发布代码及其 severity，按代码排序、
  格式确定性生成。冻结时注册表共 3,479 个代码。
- `tests/test_stability_freeze.py` 断言快照与当前注册表
  （`present.py` 的 `TITLES`/`SEVERITIES`，两者键集必须一致）
  完全相等。任何代码被删除、改名或改 severity 而未同步更新
  快照，测试套件直接失败。
- 上文“旧代码保留至少一个 minor 版本并标记弃用”是删除前的
  最低要求；冻结之后，真正删除（或改名、改 severity）只能
  随 major 版本发布，见下节 semver 承诺。

## Semver 承诺

版本号遵循 Semantic Versioning，检查代码注册表是公开 API
的一部分：

- **major（破坏性）**：删除或改名已发布代码、改变已发布代码
  的 severity、把代码复用为不同含义、删除 agent JSON 字段或
  改变退出码含义。此类变更必须在 CHANGELOG 中单独列出，
  并按下面流程以 `--allow-breaking` 重新冻结快照。
- **minor（新增）**：新增检查代码、新增可选字段/命令/选项等
  向后兼容的新增。新增代码必须在同一变更中更新快照。
- **patch（修正）**：不改变代码集合与 severity 的修正，
  包括标题/说明/修复建议的文案修正、误报修复（不改代码与
  severity 时）、文档与内部重构。若误报修复需要改 severity
  或删代码，则按 major 处理，不借 patch 通道。

## 快照更新流程

更新快照只用脚本，不手工编辑 `registry-snapshot.json`：

```bash
python3 scripts/update_registry_snapshot.py           # 重新生成
python3 scripts/update_registry_snapshot.py --check   # 只校验，不写文件
```

- 默认模式允许新增代码；若重新生成会删除代码（含改名，
  即删除加新增）或改变 severity，脚本拒绝写入、以非零码
  退出并逐条列出被拒的变更。
- `--check` 校验快照与当前注册表完全相等（代码与 severity
  都一致）；即使只是新增代码未更新快照，`--check` 也失败，
  提醒在同一变更中更新快照。
- `--allow-breaking` 显式允许删除/改名/severity 变化，并
  打印全部变更。纪律：只用于 major 版本发布；使用前先在
  CHANGELOG 写明破坏性变更，提交时快照 diff 与 CHANGELOG
  一起审查。破坏性更新会把 `frozen_at_version` 更新为该
  major 版本（新冻结基线）；普通新增更新保留原
  `frozen_at_version`（记录冻结起始版本）。

## 已知弃用（待 major 版本移除）

- v0.95.0 起弃用、不再发出：
  `mihomo/proxy-reality-public-key-malformed`（warn）与
  `mihomo/proxy-reality-short-id-malformed`（warn）。
  mihomo 1.19.35 内核实测两种形状都让 mihomo 加载时拒绝
  整个配置，实时检查改发新 error 码
  `mihomo/proxy-reality-public-key-invalid` 与
  `mihomo/proxy-reality-short-id-invalid`；旧码按冻结政策
  以已发布 severity 保留，下一个 major 版本移除。

## 已知破坏性变更

- v0.16.0/v0.17.0：命令与包更名为 ai-proxy-doctor /
  ai_proxy_doctor，旧名不保留别名（PyPI 同名包属于他人）。

## English summary

- Finding codes are public API: agents and CI may key `--only` /
  `--ignore` lists and baselines on them. Each code has exactly
  one severity (`error` / `warn` / `info`); when the same risk
  needs different severities in different contexts, it gets
  separate codes.
- **Registry freeze (effective v0.86.0):** `registry-snapshot.json`
  in the repository root records every published code and its
  severity (3,479 codes at freeze time, sorted, deterministic
  formatting). `tests/test_stability_freeze.py` asserts the
  snapshot exactly equals the live registry, so a removal,
  rename or severity change cannot slip in unnoticed.
- **Semantic versioning promise:** removing or renaming a code,
  changing its severity, or reusing it with a different meaning
  is a breaking change and requires a major-version bump;
  adding codes or other backward-compatible features is a minor
  bump; wording fixes and other corrections that change neither
  the code set nor any severity are patch releases.
- **Updating the snapshot:** run
  `python3 scripts/update_registry_snapshot.py` (never edit the
  snapshot by hand). Additions are allowed; the script refuses
  removals/renames/severity changes with a non-zero exit and
  writes nothing. `--check` verifies the snapshot exactly
  matches the registry without writing. `--allow-breaking`
  explicitly permits a breaking regeneration and prints every
  change; it is reserved for major releases, must be announced
  in the CHANGELOG, and re-freezes the snapshot at that version.
- Exit codes: 0 = no errors (no warnings under `--strict`),
  1 = audit failed, 2 = usage/input error, 141 = output pipe
  closed with the result unknown. Agent JSON fields are only
  ever added; its `schema_version` increments only on breaking
  changes.
