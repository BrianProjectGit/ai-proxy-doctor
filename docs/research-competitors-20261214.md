# 同类项目调研（2026-12-14）

> 目的：看 GitHub 上同类项目怎么做、有什么素材可借鉴。**只借鉴想法与功能，不抄代码**：
> 本项目是 MIT 许可，而下表多数项目是 GPL-3.0 / AGPL-3.0，抄代码会污染许可；
> 规则集数据多为 GPL / CC-BY-SA，引用时只链接、不打包。
> 星数是 2026-12-14 前后 GitHub API / 搜索快照的约数，会随时间变化。

## 一句话结论

**没有直接竞品。** 全网找不到「多核心 + 确定性语义检查 + AI-first 输出」的工具：
现有生态分成四摊——订阅转换（subconverter/Sub-Store）、GUI 客户端（Clash Verge Rev/v2rayN）、
服务端面板（3x-ui/s-ui）、规则集数据（ACL4SSR/Loyalsoldier/meta-rules-dat）。
它们全都「生成或运行配置」，但没有一个在生成后做独立的语义审计：
转换器输出什么样全靠模板，面板靠核心自己的 `check` 兜底，GUI 靠用户自己发现 DNS 泄漏。
ai-proxy-doctor 的空位正是这四摊之间的验证层，而且可以反过来给这四摊供血
（转换后验证、面板生成后验证、模板仓库 CI 验证）。

## 对比表

| 项目 | 星数约 | 许可 | 类别 | 做什么 | 检查/验证能力 | 留下的空缺 |
|---|---|---|---|---|---|---|
| [clash-verge-rev](https://github.com/clash-verge-rev/clash-verge-rev) | 164k | GPL-3.0 | GUI 客户端 | Tauri+mihomo 桌面客户端，订阅/规则/脚本覆写 | 依赖 mihomo `-t`；脚本覆写无静态检查 | 覆写脚本写错、DNS 泄漏配置无人提醒 |
| [v2rayN](https://github.com/2dust/v2rayN) | 123k | GPL-3.0 | GUI 客户端 | Xray/sing-box 多核心桌面客户端 | 核心自带 check；分享链接解析 | 跨核心转换后字段丢失/降级不报告 |
| [3x-ui](https://github.com/MHSanaei/3x-ui) | 51k | GPL-3.0 | 服务端面板 | Xray 入站/用户/订阅管理，Reality 一键生成 | 生成时表单校验；应用前跑 xray test | 生成配置的语义问题（fallbacks、routing 悬空）靠人看 |
| [hiddify-app](https://github.com/hiddify/hiddify-app) | 35k | NOASSERTION | GUI 客户端 | sing-box 多平台自动代理客户端 | 内部生成配置，无独立审计 | 自动生成的分流/DNS 策略不可审计 |
| [Loyalsoldier/clash-rules](https://github.com/Loyalsoldier/clash-rules) | 29k | GPL-3.0 | 规则集数据 | Clash RULE-SET 规则集 | 无 | 引用方写错 rule-provider 无人查 |
| [v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) | 21k | GPL-3.0 | 规则集数据 | geoip/geosite dat 加强版，多核心通用 | 无 | dat 与核心版本/geodata 模式不匹配 |
| [subconverter](https://github.com/tindy2013/subconverter) | 17k | GPL-3.0 | 订阅转换 | 订阅格式互转，INI 外部配置模板定义分组/规则 | 无输出验证，模板写错静默产出坏配置 | **转换后验证是全生态最大空缺** |
| [nekoray](https://github.com/MatsuriDayo/nekoray) | 15k | GPL-3.0 | GUI 客户端 | Qt+sing-box 配置管理器（已停更） | 核心 check | 停更后用户迁移配置无人验证 |
| [clashctl](https://github.com/nelvko/clashctl) | 15k | MIT | CLI 工具 | 服务器上优雅使用 clash/mihomo 代理环境 | 安装/启停脚本，无配置审计 | 服务器配置 DNS/allow-lan 暴露 |
| [BPB-Worker-Panel](https://github.com/bia-pain-bache/BPB-Worker-Panel) | 14k | GPL-3.0 | 生成面板 | CF Worker 生成 VLESS/Trojan/Warp 订阅，多核心 | 生成参数表单校验 | 生成的链式代理/DNS 设置无审计 |
| [Sub-Store](https://github.com/sub-store-org/Sub-Store) | 11k | AGPL-3.0 | 订阅管理 | 订阅聚合/过滤/重命名/格式转换，脚本操作符 | 节点级过滤，无配置级语义检查 | 聚合后重名、引用断裂、安全降级批量下发 |
| [s-ui](https://github.com/alireza0/s-ui) | 10k | GPL-3.0 | 服务端面板 | sing-box Web 面板，入站/出站/路由管理 | 应用前 sing-box check | 面板生成的路由/DNS 组合问题 |
| [Hiddify-Manager](https://github.com/hiddify/hiddify-manager) | 9.8k | GPL-3.0 | 服务端面板 | 多用户多协议一键安装面板 | 安装脚本校验 | 同 3x-ui |
| [Throne](https://github.com/throneproj/Throne) | 8.9k | GPL-3.0 | GUI 客户端 | sing-box 跨平台 GUI | 核心 check | 同 v2rayN |
| [GUI.for.SingBox](https://github.com/GUI-for-Cores/GUI.for.SingBox) | 8.2k | GPL-3.0 | GUI 客户端 | Wails+Vue sing-box 桌面端，插件/订阅 | 插件生成配置无审计 | 插件生态的配置质量 |
| [ACL4SSR](https://github.com/ACL4SSR/ACL4SSR) | 7.0k | CC-BY-SA-4.0 | 规则/模板 | SSR ACL + Clash 规则碎片 + subconverter pref.ini | 无 | 模板与新核心字段漂移 |
| [sublink-worker](https://github.com/7Sageer/sublink-worker) | 5.7k | MIT | 订阅转换 | CF Worker 一键订阅转换，多格式输出 | 无输出验证 | 同 subconverter |
| [SubConverter-Extended](https://github.com/Aethersailor/SubConverter-Extended) | 1.1k | GPL-3.0 | 订阅转换 | subconverter 后端增强，mihomo proxy-providers | 无 | 同上 |
| [sing-geosite](https://github.com/SagerNet/sing-geosite) | 1.0k | NOASSERTION | 规则集数据 | sing-box geosite 数据库与 rule-sets | 无 | rule-set 引用/更新间隔问题 |
| [subweb](https://github.com/stilleshan/subweb) | 618 | GPL-3.0 | 转换前端 | subconverter 的 Web 前端 | 表单校验 | 生成链接参数错误 |
| [subconverter-rs](https://github.com/lonelam/subconverter-rs) | 329 | — | 订阅转换 | Rust/WASM 重写 subconverter，协议矩阵表 | 无 | 同上；其协议支持矩阵表值得学 |
| [gg4924/sing-box-subscribe](https://github.com/gg4924/sing-box-subscribe) | 154（已归档，fork 2503） | 无 | 配置生成 | 模板+机场订阅生成 sing-box config，clash_mode 分组分流 | 无 | 模板生成无验证；fork 数说明需求真实 |
| [typebox](https://github.com/jiang-zhexin/typebox) | 86 | GPL-3.0 | 类型/schema | sing-box 配置的 TypeScript 类型 | 类型级校验 | 只有类型，没有语义 |
| [meta-json-schema](https://github.com/dongchengjie/meta-json-schema) | 39 | MIT | schema | Clash Meta 的 JSON Schema | 编辑器补全/类型校验 | schema 过时与语义检查缺失 |
| [awesome-sing-box](https://github.com/oceanapplications/awesome-sing-box) | 8 | CC0 | awesome 列表 | sing-box 客户端/面板/规则集/工具清单 | — | 可投稿收录 |
| sing-box 官方 schema | — | GPL-3.0（核心） | schema | `https://sing-box.sagernet.org/schema.json`，Draft 2020-12 | 编辑器校验；`additionalProperties` 严格会误杀新字段 | 语义层（泄漏/模式一致性）官方不做 |
| rithsila/singbox-config（SKILL.md） | — | — | AI 技能 | 教 AI 生成/修改 sing-box 客户端配置的技能文件 | 靠 AI 自觉 + 官方文档 | **生成后无确定性验证，正是 doctor 的位置** |
| TyrantLucifer mihomo-proxy-config（SKILL.md） | — | MIT | AI 技能 | 教 AI 在 Linux 服务器配 mihomo，含模板与坑（`+.` 前缀、respect-rules） | 模板末尾 `mihomo -t` | 同上 |

## 各类项目的架构与可借鉴点

### 1. 订阅转换（subconverter / Sub-Store / sublink-worker）
- 架构：节点解析层（分享链接/订阅格式 → 统一节点模型）+ 模板层（INI 外部配置定义分组与规则）+ 输出层（各客户端格式）。
- 可借鉴：统一节点模型的设计（生成器输入层）；INI 模板的分组/规则表达方式（生成器 profile 可兼容 ACL4SSR 风格模板）；
  Sub-Store 的操作符流水线（过滤→重命名→排序→输出）适合生成器的节点预处理；
  subconverter-rs 的「协议×格式支持矩阵」表——doctor 应维护同样的覆盖矩阵并公开。
- 空缺：全部没有输出验证。doctor 的生成器只要做到「转换后自检 0 error 才输出」，就是对这一整类的差异化。

### 2. GUI 客户端（Clash Verge Rev / v2rayN / Throne / GUI.for.SingBox / Hiddify）
- 架构：核心进程管理 + 配置覆写/合并层（Verge 的脚本覆写、GUI.for.SingBox 的插件）+ 订阅管理。
- 可借鉴：配置覆写/合并的语义（doctor 检查时应能模拟覆写后的最终配置）；Verge 保留未知字段的做法
  （`enable_builtin_enhanced` 之类开关背后的教训：校验不能过滤新字段）；GUI.for.Cores 的插件模型。
- 空缺：覆写脚本和插件生成的配置从不做语义审计，DNS 泄漏类问题在客户端生态里靠社区口口相传。

### 3. 服务端面板（3x-ui / s-ui / Hiddify-Manager / BPB）
- 架构：DB 存入站/用户 → 渲染核心配置 → 核心 check → 原子替换 → 重载；3x-ui 还带订阅服务器（按 UA 出 raw/JSON/Clash）。
- 可借鉴：render→check→atomic apply→保留最近 N 个 revision 的流水线（doctor 的 --fix/生成器应同样做）；
  Reality 参数生成与坑的文档化方式（dest/SNI/shortId/flow 的成套校验正是 doctor 已有检查的来源）；
  按 UA 分发订阅格式的思路（生成器输出格式选择）。
- 空缺：面板只保证「核心能启动」，不保证「配置是对的」——fallbacks 顺序、routing 悬空、DNS 策略问题全靠用户。

### 4. 规则集与模板（ACL4SSR / Loyalsoldier / meta-rules-dat / sing-geosite）
- 架构：数据仓库 + 每日 CI 构建（.list/.mrs/.srs/dat 多格式产出）。
- 可借鉴：多格式产出与每日构建的发布节奏；规则分类体系（广告/国内/流媒体/AI 服务等分组命名已成事实标准，
  生成器 profile 直接沿用这套命名用户最熟悉）；jsDelivr 镜像保证国内可达（生成配置里的 rule-set URL 应给镜像选项）。
- 空缺：模板仓库没有 CI 验证「模板+示例节点生成的完整配置是否合法」，doctor 可以做这个 CI 角色。

### 5. Schema 与类型（官方 schema.json / typebox / meta-json-schema）
- 架构：JSON Schema Draft 2020-12 / TS 类型，编辑器补全与类型校验。
- 可借鉴：**字段库存的现成来源**——官方 schema.json 就是 sing-box 全字段清单，覆盖率目标应以它为分母；
  meta-json-schema 同理是 mihomo 字段清单。schema 的 enum/类型/必填可机械派生第一层检查。
- 空缺与教训：schema 严格模式会误杀新核心字段（flutter_sing_box 的处理是「只诊断不拦截」），
  doctor 的未知字段检查必须同理降级为 info；schema 只管形状，不管语义（泄漏、模式一致性、引用完整性它都查不了）。

### 6. AI 技能类（singbox-config SKILL.md / mihomo-proxy-config SKILL.md）
- 架构：纯提示词技能，教 AI 按模板生成配置，末尾让 AI 自己跑核心 check。
- 可借鉴：它们总结的平台坑（iOS enforceRoutes、SFM system proxy 条件、mihomo `+.` 前缀、respect-rules）
  是现成的检查候选与生成模板素材；技能文件的分发方式（skills 市场）是 doctor SKILL.md 的投放渠道。
- 空缺：纯提示词没有确定性，AI 说「检查过了」不等于真检查过。doctor 作为这些技能的验证后端，是最自然的组合。

## 借鉴清单（按优先级）

1. **官方 schema 做字段库存分母**：拉 sing-box schema.json + meta-json-schema，建覆盖率矩阵，机械派生类型/枚举/必填检查。直达 1000+ 目标。
2. **转换后验证定位**：生成器/转换输出必须自检 0 error 才交付，对 subconverter/Sub-Store/sublink-worker 整类形成差异化；同时提供「验证别人转换结果」的独立模式。
3. **统一节点模型 + 分享链接解析全集**：学 subconverter/Sub-Store 的协议覆盖（AnyTLS、mieru、Snell 等新协议也要跟），生成器输入层一次做全。
4. **ACL4SSR 风格模板兼容**：生成器 profile 支持 INI 模板的分组/规则表达，存量用户零迁移成本；分组命名沿用事实标准。
5. **render→check→atomic apply→revision 流水线**：学面板的配置应用方式，--fix 和生成器写文件都走这条路，可回滚。
6. **未知字段只诊断不拦截**：学 flutter_sing_box 对 schema 的处理，避免新核心字段被误报。
7. **协议×格式支持矩阵公开表**：学 subconverter-rs，README 放覆盖矩阵，缺口透明。
8. **节点预处理操作符**：学 Sub-Store 的过滤/重命名/地区分组，生成器加 `--filter/--rename` 类选项。
9. **规则集 URL 镜像选项**：生成配置时 rule-set/geodata 给 jsDelivr 等国内可达镜像。
10. **给模板/规则仓库做 CI 验证**：提供 GitHub Action，模板仓库 PR 时自动验证生成配置——既是功能也是获客渠道。
11. **投稿 awesome 列表与技能市场**：awesome-sing-box（CC0）、agentscli skills 市场投放 SKILL.md。
12. **覆写/合并语义模拟**：检查 Verge 式覆写后的最终配置，而不只是原始订阅。

## 风险与注意

- 许可：上表 GPL/AGPL 项目只能借鉴想法，代码与规则数据不可打包进 MIT 的 doctor；引用规则集只给链接。
- 星数与活跃度变化快，本表是 2026-12-14 快照；subconverter 原版已数月未推送，生态重心在 Sub-Store 与各 GUI。
- GUI/面板类不是竞品是渠道：doctor 的增长路径是被它们（或用它们的人）调用验证，而不是替代它们。
