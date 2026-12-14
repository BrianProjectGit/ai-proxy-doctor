# proxy-doctor 🩺

[English](README.md) | **简体中文**

[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)](pyproject.toml)

**给 AI 生成的代理配置做确定性验证——[sing-box](https://sing-box.sagernet.org/)、mihomo（Clash.Meta）、Xray、Hysteria2、TUIC、WireGuard。**

> v0.6.0 由 sing-box-doctor 更名为 proxy-doctor，因为它已经不只查一个核心了。旧命令 `sing-box-doctor` 和旧包名 `sing_box_doctor` 仍可使用。多核心计划见 [docs/MULTI-CORE-PLAN.md](docs/MULTI-CORE-PLAN.md)。

现在写配置的是 AI。它不会打错字，但会编造不存在的字段、把旧版写法用在新版上、把 DNS 规则和路由规则配得自相矛盾，还自信满满。`sing-box check` 只能告诉你配置能不能解析。proxy-doctor 是循环里那个"不是 AI"的检查：同一份配置，永远同一个结论——DNS 泄漏、FakeIP 冲突、分流错误、Clash 模式不一致、危险的默认设置，都查得出来。

- 🤖 **为 AI agent 而建**：稳定的版本化 JSON（`--format agent`）、按优先级排好的 `next_actions`、[AGENTS.md](AGENTS.md) + [SKILL.md](SKILL.md)，任何 agent 拿到就知道怎么跑修复循环
- 🔒 **零依赖**：纯 Python 3.10+ 标准库
- 🕵️ **离线只读**：不联网、不改配置、不回显密钥
- 👤 **人也能看懂**：带颜色的新手向说明，英文和简体中文，附可直接抄的修改示例
- 🧪 **适合 CI**：明确的退出码（0 通过 / 1 有错误 / 2 读不了）
- 📱 **懂客户端与平台**：配置对不对取决于应用+系统设置——42 客户端、99 个已验证的客户端×平台组合（sing-box MT、Stash、Egern、Clash Mi、Karing、Hiddify、Clash Verge/Party、Sparkle、Bettbox、v2rayN/NG、Throne、Husi、OpenClash/PassWall/Nikki、WireGuard、Amnezia…），`--platform/--client/--client-version` 检查、配套设置指南（`proxy-doctor guide`）、版本化知识库与过期提醒。文档：[docs/CLIENT-SETTINGS.md](docs/CLIENT-SETTINGS.md)
- 🛡️ **防泄漏 + 抗审查**：85 条语义检查（`leak/`+`censor/`：DNS/IPv6/UDP 泄漏路径、协议可指纹性、Reality/伪装质量）、独立的防泄漏分与抗审查分子评分、生成器加固档案（`--profile stealth|anti-leak`）。文档：[docs/ANTI-LEAK.md](docs/ANTI-LEAK.md) · [docs/ANTI-CENSORSHIP.md](docs/ANTI-CENSORSHIP.md) · [docs/ROADMAP-STEALTH.md](docs/ROADMAP-STEALTH.md)
- 🧩 **新旧格式都认**：现代 `"type": "https"` 和旧版 `"address": "https://..."` DNS 写法都支持

## 给 AI agent

创建或修改任何代理配置（sing-box、mihomo、Xray，核心自动识别，也可用 `--core` 指定）之后、应用之前：

```bash
proxy-doctor --format agent config.json
# 不安装，从克隆的仓库直接跑：
PYTHONPATH=src python3 -m proxy_doctor --format agent config.json
```

按 `summary.next_actions` 的优先级逐条修，修完重跑，直到 `summary.errors == 0`（最多 5 轮，还不行就问用户）。不许用屏蔽错误的方式让它"通过"。完整说明：[AGENTS.md](AGENTS.md) · 输出格式：[docs/agent-output-schema.md](docs/agent-output-schema.md) · 完整示例：[examples/agent-workflow.md](examples/agent-workflow.md) · 机器摘要：[llms.txt](llms.txt)。

## 给人看的快速开始

```bash
pip install git+https://github.com/BrianProjectGit/proxy-doctor.git
# 或：pipx install git+https://github.com/BrianProjectGit/proxy-doctor.git
proxy-doctor config.json
```

> ⚠️ **本项目不在 PyPI 上。** PyPI 上的 `proxy-doctor` 是另一个无关项目，
> 不要从 PyPI 安装同名的 `proxy-doctor` 包，那会装上别人的工具。
> 请按上面从 GitHub 安装，或克隆源码直接运行。

不想安装也可以直接从源码运行：

```bash
git clone https://github.com/BrianProjectGit/proxy-doctor
cd proxy-doctor
PYTHONPATH=src python3 -m proxy_doctor config.json
```

## 检查内容

| 类别 | 检查项 |
| --- | --- |
| DNS 服务器 | 明文 UDP/TCP DNS、使用本地/系统解析器、加密 DNS 经 `direct` 出站、detour 指向不存在的 outbound |
| DNS 策略 | `dns.final` 缺失或指向不存在的服务器、HTTPS/SVCB 查询未拒绝、AAAA 与 FakeIP 的配合、DNS 规则引用不存在的服务器或规则集 |
| FakeIP | 有 TUN 却没开 FakeIP、FakeIP 定义了却没有规则路由过去、FakeIP 网段与局域网私有网段重叠、CIDR 不合法 |
| 路由 | `route.final` 缺失/不存在、`final: direct` 导致默认泄漏、引用不存在的 outbound/规则集、没有国内直连分流规则、`auto_detect_interface` 关闭 |
| 暴露面 | Clash API 绑 `0.0.0.0` 且无密钥（或有密钥仍警告）、`mixed`/`http`/`socks` 入站无认证监听所有接口 |
| 平台 | `enforceRoutes: true`、没开 `cache_file`（重启丢 FakeIP 映射和规则集缓存）、TUN 的 `auto_route`/`strict_route` 关闭 |
| 卫生 | tag 重复、`tls.insecure: true`（等于主动关闭证书验证） |
| 出站 | Reality/TLS 缺 `server_name`、VLESS/VMess UUID 格式错误或缺失、域名服务器无 `domain_resolver`（启动期 DNS 泄漏）、detour 循环、selector/urltest 空组或引用不存在成员、urltest 探测间隔小于 30 秒 |
| 路由（深入） | 被 catch-all 规则遮蔽的不可达规则、`ip_cidr` 不合法、`process_name` 平台限制、远程规则集无 `download_detour` 或更新过于频繁 |
| DNS（深入） | `strategy` 值不认识、FakeIP 缺一个地址族、独立缓存与反向映射建议、DNS tag 与 outbound tag 重名、不可达的 DNS 规则 |
| 入站 | TUN `mtu` 荒谬、TUN 无 `address`、局域网代理入站无认证、tproxy/redirect 需要防火墙规则提醒 |
| 运维与密钥 | 生产环境 `log.level: debug/trace`、缓存文件放临时目录、Clash `default_mode: Global`、明文密码/密钥、客户端配置里出现 `private_key` |
| DNS（深入 II） | `rcode`/`dhcp`/`hosts` 服务器误用、`dns.final` 指向特殊用途服务器、`client_subnet`（EDNS）泄漏（不合法、`/32` 过细、私有网段）、`disable_cache`/`disable_expire` 取舍、`independent_cache` 放错位置、`cache_capacity` 合理性、规则 `rewrite_ttl` 合理性、FakeIP 规则缺短 TTL、加密 DNS 用域名导致的启动期泄漏 |
| Clash 模式 | 跨引擎一致性：从路由与 DNS 规则中收集所有模式（含自定义模式）成对检查——`default_mode` 无规则、模式名大小写不一致、Global/Direct 路由无对应 DNS 规则（或反之）、Direct 的 DNS 经代理、Global 的 DNS 明文/直连泄漏、Global 路由指向 direct、Direct 路由指向代理、模式规则被遮蔽或位置太靠后、FakeIP 与 Direct 冲突、缺 `external_controller` |

每条发现都有白话标题、稳定的代码（如 `dns/plaintext`）、严重级别（`error` / `warn` / `info`）、位置、问题说明、具体的修改方法，常见问题还附可直接抄的示例。

## 用法

```text
usage: proxy-doctor [-h] [--json] [--format {text,json,agent}] [--only CODES]
                       [--ignore CODES] [--min-severity {error,warn,info}]
                       [--strict] [--quiet] [--lang {en,zh,auto}]
                       [--color {auto,always,never}] [--no-color] [--version] config
```

终端里输出带颜色：错误红色、警告黄色、提示青色、怎么改/示例绿色、评分按分数段着色；管道输出自动关色，`NO_COLOR`/`--no-color` 强制关，`--color always` 强制开。说明有英文和简体中文两个版本，都是新手向，带可直接抄的修改示例。

每次运行都会给出健康分（0-100：每个 error -15、warning -5、info -1），JSON 输出里也有 `score` 字段。带 `//` 或 `/* */` 注释的配置（JSONC 风格）也能读。`--only`/`--ignore` 按代码过滤（前缀以 `/` 结尾，如 `dns/`）。

### 语言选择

```bash
proxy-doctor config.json              # auto：中文环境自动用简体中文，否则英文
proxy-doctor --lang zh config.json    # 简体中文
proxy-doctor --lang en config.json    # English
```

`--lang auto`（默认）读取 `LC_ALL`/`LANG`：`zh*` 环境（如 `zh_CN.UTF-8`）自动用简体中文，其他环境用英文。显式写 `--lang en|zh` 永远优先。所有检查在两种语言下都有完整文案，不会出现中英文混排。

退出码：`0` 无错误（警告默认不失败，`--strict` 时失败）、`1` 有错误、`2` 配置读不了或 JSON 不合法。

### 转换、解释、对比

```bash
proxy-doctor convert config.json --to mihomo -o config.yaml   # sing-box <-> mihomo <-> xray
proxy-doctor explain --lang zh config.yaml                   # 这个配置是做什么的？
proxy-doctor diff old.json new.json                          # 语义对比，不是文本对比
```

**转换**把所有代理节点（vless/vmess/trojan/ss/hysteria2/tuic）抽到统一的
节点模型，再用已验证的模板生成目标核心的配置（`--profile
split|global|minimal`、`--platform ios|android|desktop`）。节点会被完整
保留；路由/DNS/入站是重新生成的，不是逐条翻译规则——命令会明确说明，
带不走的东西（不支持的出站、Xray 专有的 spiderX 等）会报告为
skipped/warning，绝不静默丢弃。会生成坏配置的组合（hysteria2/tuic 转
Xray、xhttp 转 sing-box、不安全的 TLS）会直接失败且不输出任何东西。
只有通过 doctor 审计且 0 错误时才输出。

**解释**用通俗语言（英文或简体中文，`--format json` 输出语义摘要）说明
节点、分组、入站、路由、DNS 和模式，绝不显示凭据。**对比**做语义
diff——节点/分组/入站的新增、删除、变更，路由/DNS 规则的新增、删除、
重排，final/模式变化——忽略格式；凭据变化只报告「已变更」，不显示
具体值。退出码 `0` 相同、`1` 有差异、`2` 读不了。三者也都是 MCP
工具（`convert_config`、`explain_config`、`diff_configs`）和库函数。

## 实时验证（可选）：静态推断 vs 网络证据

默认审计是**静态**的：只根据配置逻辑推断问题，离线、确定性。生成配置时也是静态 0 错误才输出。**实时验证**是独立的可选子命令，在核心运行时用真实网络证据确认：

```bash
proxy-doctor live config.json                 # 先打印会离开本机的内容，询问确认
proxy-doctor live config.json --egress        # + 出口 IP 直连 vs 经本地代理入站对比
proxy-doctor live config.json --dns-test-domain example.org   # 用你自己的权威域名测 DNS 泄漏
proxy-doctor live config.json --format agent --yes            # agent JSON（需用户批准）
```

五项检查：核心二进制校验（sing-box check / xray run -test / mihomo -t，有才跑）、节点连通与延迟（TCP+TLS 握手，不发凭据）、出口 IP 对比、DNS 泄漏（默认不用第三方泄漏站；用你自己的权威域名看解析器来源）、FakeIP 抽查。探测前会打印确切披露内容；无 `--yes` 需确认；配置内容、UUID、密码、密钥永不发送。静态 = 配置逻辑推断，实时 = 实际网络证据，两者互补。默认出口端点为 Cloudflare `https://1.1.1.1/cdn-cgi/trace`（备用 cloudflare.com；`--egress-url` 可覆盖，可自托管）；参考 DoH 为 Cloudflare/Quad9；永不使用第三方泄漏测试站。详情：[docs/live-verification.md](docs/live-verification.md) · 端点隐私：[docs/LIVE-PRIVACY.md](docs/LIVE-PRIVACY.md)。

## 常见问题

**能替代 `sing-box check` 吗？**
不能，两个一起跑。`sing-box check` 查格式，proxy-doctor 查意图。配置完全合法也照样可以泄漏 DNS。

**会把我的配置上传吗？**
不会。本地离线静态分析，UUID 和服务器地址不会离开你的机器。（但也不要把真实配置贴到公开 issue 里。）

**我就是故意用明文 DNS / `final: direct`，怎么让它闭嘴？**
用 `--ignore dns/plaintext,route/final-direct` 过滤掉。发现只是建议：只有 `error` 才会让退出码失败（警告需要 `--strict`）。

## 路线图

AI-first 分阶段推进：**P1 agent 接口**（本版：AGENTS.md、SKILL.md、llms.txt、`--format agent`）、**P2 自动修复循环**（`--fix` 先出 diff）、**P3 MCP server + 技能打包**、**P4 CI/GitHub Action + SARIF**、**P5 生态**（社区规则包、订阅配置）。完整计划见 [docs/AI-FIRST-PLAN.md](docs/AI-FIRST-PLAN.md)。v0.7.0 起支持六个核心共 215 条检查（sing-box 113、Hysteria2 32、WireGuard 21、TUIC 18、Xray 16、mihomo 15）；好配置示例见 examples/hysteria2-config.yaml、examples/tuic-config.json、examples/wireguard.conf（均 100 分）。下一个主要阶段是配置生成器：分享链接/订阅/手动字段输入、模板生成、自检 0 error 才输出，计划见 [docs/GENERATOR-PLAN.md](docs/GENERATOR-PLAN.md)。

底层检查继续每天一个版本：30 天主题路线图覆盖 sing-box、mihomo、Xray、Hysteria2、TUIC、WireGuard 的各个方面（DNS、FakeIP、路由、入站、协议、TLS/Reality、Clash 模式、平台差异、性能、安全、版本迁移），目标 v1.0.0。见 [docs/EVOLUTION.md](docs/EVOLUTION.md)。Clash 模式检查的设计见 [docs/clash-mode-design.md](docs/clash-mode-design.md)。连贯的 Clash 模式示例（Rule/Global/Direct 与 DNS 规则成对）在 [examples/clash-mode-config.json](examples/clash-mode-config.json)，rcode/hosts/EDNS/缓存的正确写法在 [examples/dns-deep-config.json](examples/dns-deep-config.json)（0 错误、0 警告），设计见 [docs/dns-deep-design.md](docs/dns-deep-design.md)。

## 贡献

欢迎提交新的检查项，尤其是你亲自踩过的泄漏坑。见 [CONTRIBUTING.md](CONTRIBUTING.md)。如果它帮你抓到过一次泄漏，点个 ⭐ 能帮更多人赶在运营商之前发现问题。

## 许可证

[MIT](LICENSE)
