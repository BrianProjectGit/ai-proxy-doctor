# ai-proxy-doctor AI-first 转型计划

> 状态：P1 已在 v0.5.0 落地（2026-12-14 批准）；P2（auto-fix）
> 与 P3（MCP）其后已落地。P4 的 SARIF/GitHub annotations
> 已在 v0.82.0 落地（v1.0 分发准则重新提升，取代 v0.80.0
> 元审查的降级），P4 的 GitHub Action 包装已在 v0.83.0
> 落地，P4 完成；P5（community rule packs）未落地。本文是后续阶段的依据，
> 与 [EVOLUTION.md](EVOLUTION.md) 的每日路线图配合使用：路线图排顺序，
> 本文定方向。冲突时以本文为准。

## 为什么转

配置的作者变了。以前是人写配置、人犯错、人用工具查；现在是 AI 写
配置、AI 改配置。AI 犯错的方式和人不同：它不会打错字，但会一本正经
地编造不存在的字段、把旧版写法用在新版上、把 DNS 规则和路由规则的
模式配错，还自信满满。

AI 生成的东西，必须由一个**不是 AI 的东西**来验证。ai-proxy-doctor
就是那个东西：

- **确定性**：同一份配置跑一百次，结果完全一样。规则写死在代码里，
  可以逐条审查、逐条测试。
- **离线只读**：不联网、不改配置。AI 把配置交给它，不产生任何副作用。
- **结构化输出**：每条问题都有稳定代码、位置、原因、改法和示例，
  AI 拿到就能自己修，不需要人翻译。

类比：没人会说"都有 AI 写代码了，还要测试干什么"。AI 写得越快，
测试越重要。ai-proxy-doctor 就是 AI 写代理配置时的测试环节。

> v0.6.0 更新：项目更名为 ai-proxy-doctor 并扩展到多核心
> （sing-box / mihomo / Xray），见 [MULTI-CORE-PLAN.md](MULTI-CORE-PLAN.md)。
> v0.7.0 更新：新增 Hysteria2 / TUIC / WireGuard 三个引擎（共 215 条
> 检查）；下一个主要阶段是配置生成器——从分享链接/订阅按模板生成
> 配置，生成后自检 0 error 才输出，见 [GENERATOR-PLAN.md](GENERATOR-PLAN.md)。
> AI-first 五阶段不变，与多核心深化、生成器穿插推进；agent 接口
> （代号、schema、退出码）跨核心共用。

## 目标用户

| 优先级 | 用户 | 他们怎么用 |
| --- | --- | --- |
| 第一 | AI agent（编码助手、运维 agent、聊天机器人背后的工具调用） | 改完配置自动跑一遍，error 清零才算完成；读 `--format agent` 的 JSON 自己修 |
| 第二 | 用 AI 管代理核心的人 | 看评分和结论，确认 AI 没把配置改坏 |
| 第三 | 手写配置的人 | 命令行直接跑，看白话解释和修改示例（原有体验不降级） |

设计取舍冲突时：agent 的可解析性 > 人的阅读体验 > 功能数量。
但人的体验不许倒退——文本输出、颜色、简体中文/英文双语都保留。

## 不变的原则

1. **零依赖**：纯 Python 3.10+ 标准库。agent 环境千奇百怪，装不上
   就等于不存在。
2. **代码即 API**：检查代码（`dns/plaintext` 这类）永不改名、永不删除；
   输出 schema 版本化，破坏性变更才升大版本。
3. **误报是 bug**：宁可漏报，不可误报 error。agent 会无条件执行
   error 的修改建议，误报等于指挥 agent 把好配置改坏。
4. **不碰密钥**：工具永远不上传、不回显配置里的密码/UUID/服务器地址
   到 finding 文本里（只报位置和类型）。
5. **验证门槛**：每版全测试通过 + 示例全跑 + 好配置 0 error，
   才允许发布。见 EVOLUTION.md 的 operating rules。

## 阶段计划

### P1：agent 接口（v0.5.0，本版已完成）

让任何 AI 拿到这个仓库，立刻知道怎么用它验证配置。

交付物：

- `AGENTS.md`：给 AI 的操作手册——什么时候跑、确切命令、怎么读输出、
  修复循环（跑 → 按 next_actions 修 → 重跑，直到 0 error）、禁止事项。
- `llms.txt`：机器可读的一页摘要（用途、命令、退出码、schema 指针）。
- `--format agent`：稳定的版本化 JSON schema（`schema_version: "1.0"`），
  含评分、计数、findings（code/severity/path/title/problem/fix/example）、
  `summary.next_actions`（按优先级排好的前 10 个修复动作）。
  旧 `--json` 保持兼容，不动。
- `SKILL.md`：agent 技能格式（name/description/何时用/工作流/命令），
  支持技能安装的框架可以直接装。
- README 双语重新定位：标题改为"给 AI 生成的 sing-box 配置做确定性
  验证"，新增 For AI agents / 给 AI agent 的快速开始。
- `examples/agent-workflow.md`：完整的修复循环实录（坏配置 → JSON →
  逐条修 → 干净）。

验证门槛：agent 格式 schema 字段有测试锁定；退出码与旧格式一致；
AGENTS.md / llms.txt / SKILL.md 存在性有测试；示例工作流里的输出是
真实运行结果，不是手写的。

### P2：自动修复循环（--fix）

让 agent 不只是"知道错在哪"，还能"一键修好机械性错误"，人只审 diff。

交付物：

- `--fix --dry-run`（默认）：输出 unified diff，只修机械性、安全的问题
  （模式名大小写、缺 HTTPS/SVCB 拒绝规则、FakeIP 网段改官方值、
  clash_api 绑回 127.0.0.1 等白名单内的修复）。
- `--fix --write`：写回文件，先备份（`.bak`），写完自动重跑验证，
  error 没减少就回滚并报告。
- 每条可自动修复的检查在 agent 输出里带 `fixable: true` 和修复说明；
  不可自动修复的明确标 `fixable: false`，agent 不许自己发挥。
- 修复后必须保持 JSON 格式可读（缩进、键序尽量不变），diff 要小。

验证门槛：每个自动修复有 golden diff 测试；修复后重跑 doctor，
对应 finding 消失且不新增 error；畸形配置下 --fix 不崩溃、不写坏文件。

### P3：MCP server + 技能打包

让 agent 不用拼命令行，直接以工具调用的方式用 doctor。

交付物：

- MCP server（stdio）：工具 `audit_config`（传 JSON 文本或路径）、
  `explain_code`（查一条检查的原理和示例）、`list_checks`。
  返回与 `--format agent` 相同的 schema。
- 零依赖约束下的实现方式在 P3 设计文档里定（手写 JSON-RPC 子集，
  不引入 SDK 依赖，或者把 MCP 做成可选 extra）。
- SKILL.md 升级为可分发技能包（附安装说明、触发条件、示例对话）。
- 主流 agent 框架的接入片段（MCP 配置 JSON、技能目录结构）写进 README。

验证门槛：MCP 协议握手 + 三个工具的端到端测试；与 CLI 输出同配置
同结果（一致性测试）。

### P4：CI / GitHub Action + SARIF

让验证发生在提交时，而不是出事后。dotfiles 仓库、机场订阅转换仓库、
配置模板仓库都是目标。

交付物：

- `action.yml` composite action：输入配置路径、严格程度、语言；
  输出评分和 error 数；PR 里以 annotation 形式标出问题行。
  （v0.83.0 已交付：paths/format/fail-on 等输入，exit-code/
  sarif-files 输出；评分未作输出，exit-code 即门禁信号。）
- `--format sarif`：给 GitHub code scanning 的标准格式。（v0.82.0 已交付）
- `--format github`：workflow command 格式的 annotation。（v0.82.0 已交付）
- README 给出可直接抄的 workflow 示例（agent 维护的仓库尤其适用：
  AI 提 PR，doctor 在 CI 里把关）。（v0.83.0 已交付，双语。）

验证门槛：action 自测 workflow；SARIF 输出过 schema 校验；
annotation 位置与 finding path 对应。

### P5：生态（规则包 + 订阅配置）

从"一个工具"变成"一套可扩展的验证层"。

交付物：

- 社区规则包：`--rules pack.json`，用户/agent 自定义检查
  （路径 + 条件 + 代码/级别/文案），有 schema 校验，规则包不能执行代码。
- 订阅/机场配置专项：多节点卫生（重复服务器、死组、转换器注入的
  不安全默认值）、节点数与 urltest 成本、名称模式检查。
- 配置模板与生成辅助：分流模板（国内直连/国外代理/Apple 直连等），
  生成即带 doctor 验证，模板本身保证 0 error。
- 匿名真实案例库：doctor 抓到过的泄漏模式（脱敏后）作为回归测试
  和文档素材。

验证门槛：规则包 schema 正反测试；机场合成 fixture（假节点）；
模板生成后 doctor 0 error 的端到端测试。

## 与每日路线图的关系

EVOLUTION.md 的 30 天主题（DNS/FakeIP/路由/入站/出站协议/TLS/平台/
性能/安全/迁移……）继续推进——检查覆盖面是地基，AI-first 是用法。
顺序上把 P2（--fix）、P3（MCP）、P4（Action/SARIF）提前到检查主题
之间穿插，不再排到最后。EVOLUTION.md 已按此重排。

## 风险与退出条件

- sing-box 官方若把语义检查做进 `sing-box check`，本工具价值大幅
  缩水；届时转向"官方检查的补充层 + agent 接口"，不硬撑。
- 模型若强到不再编造字段，验证需求下降但不会消失（配置仍会随
  sing-box 版本演进而过期，迁移检查仍有价值）。
- 误报率是生命线：agent 无条件执行建议，一次把好配置改坏，
  用户就会关掉整个验证环节。任何阶段都不许为赶进度牺牲这一点。
