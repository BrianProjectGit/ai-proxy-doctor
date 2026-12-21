# 官方文档覆盖矩阵

> **2026-12-15 审计修正（先读）**：下文 2026-12-14 的百分比是
> 当时口径的历史记录，测试数/样本数已过时（当前以 README 与
> CHANGELOG 为准）。三点必须分清：(1) “schema 分母 100%”是
> 同义反复——分母来自同一份 schema 派生的清单，只能证明清单
> 与 schema 一致，不能证明语义覆盖；(2) 语义覆盖（跨字段/
> 运行时语义）估算 sing-box 约 85%、Xray 约 60%，mihomo 的
> “每字段一条生成检查”大多是类型/枚举形状检查；(3) 检查代码
> 总数含约 824 条 wrong-type 形状代码，计数口径见 README。
> 百分比是估算，不是实测覆盖率。

2026-12-14 逐页爬取/抓取各核心官方文档，与 `docs/field-inventory-*.md`
对比后整理。本轮同时把发现的缺失字段补进清单，并为可直接落地的字段
新增数据驱动检查（英文 + 简体中文文案 + 测试）。

## 口径（先读这一段，否则百分比没有意义）

- **字段** = 某个具体上下文（context/section）里文档记载的配置键。
  同名字段出现在不同上下文（如不同代理类型）分别计数，因为校验
  上下文不同。
- **已清单** = 字段已进入对应 `field-inventory-*.md`（含分组行；
  分组行展开后真实字段数更高，文中会注明）。
- **有检查** = 字段至少有一条可执行检查（类型/枚举/范围/格式/
  必填/跨字段语义）。仅被识别（如 Xray 未知字段 INFO 提示）不算
  语义检查，单独注明。
- **覆盖率**给两个数：清单覆盖率（已清单 ÷ 文档字段）和检查覆盖率
  （有检查 ÷ 文档字段）。分母能精确枚举时给精确值；文档是
  JS 渲染、只能靠搜索摘要/sitemap 枚举时给估算并注明分母口径，
  不冒充 100%。
- 别名/旧拼写（如 Xray `clients`/`users`、mihomo TUN
  `route-address-set` 与 `include-address-set`）单独计数并注明。
- 未知/新版字段一律 warn/info，不报 error，避免新版核心被误杀。

## 汇总

| 核心 | 文档页（已枚举） | 文档字段（分母口径） | 已清单 | 有检查 | 清单覆盖率 | 检查覆盖率 |
|---|---|---:|---:|---:|---:|---:|
| sing-box | 约 109（sitemap 镜像约 102 + 1.14/1.15 新页） | 清单行 377（分组行，展开更高）+ 缺口 | 377 行 | 459 条检查（346 数据驱动 + 113 原有） | 约 90–95%（估算） | 约 85%（估算） |
| mihomo | 约 78 个配置页（mkdocs 导航） | 约 720（估算：673 已清单 + 已知缺口约 47） | 673 | 673（每个已清单字段都有生成检查）+ 186 跨字段 | 约 93%（估算） | 约 93%（估算） |
| Xray | 66 个配置页（llms-full.txt） | 505 已清单 + 缺口约 75 ≈ 580（估算） | 505（88 上下文，328 个不同字段名） | 350 个字段有规格检查；505 全部有未知字段识别 | 约 87%（估算） | 约 60% 语义 / 87% 含识别 |
| Hysteria2 | 2 个完整配置页（服务端/客户端）+ 高级页 | 127 行（分组行，展开更高） | 127 行 | 123 条检查代码 | 约 98–100%（完整配置页口径） | 约 95%（估算） |
| TUIC | 参考实现 client/server README + 安装器样本 | 37 行（含 fork/面板拼写） | 37 行 | 66 条检查代码 | 参考实现口径约 95%（估算） | 约 90%（估算） |
| WireGuard | quickstart + wg(8) + wg-quick(8) | 17（展开计数） | 17 | 65 条检查代码 | 100%（wg+wg-quick 口径） | 100% |

验证结果（2026-12-14 本轮结束时）：全量测试 240 个全部通过
（`PYTHONPATH=src python3 -m unittest discover -s tests`）；
`examples/samples/` 19 个样本逐个运行 CLI 退出码均为 0（0 errors）。
未推送、未改版本号。


## Schema 分母覆盖率（2026-12-14 新增，官方 schema 派生）

内部调研建议用官方
schema 做字段库存分母。本轮落地：`scripts/derive_from_schema.py`
从 schema URL/文件提取字段清单（path、类型、enum、required；解析
`$ref` 含嵌套 JSON-pointer、`allOf/anyOf/oneOf`、数组折叠为 `[]`、
map 折叠为 `.*`，同路径变体合并、enum 取并集、required 为任一变体
必填），再与我们的字段清单做 diff 输出缺口报告。
**许可**：sing-box 核心 GPL-3.0、mihomo 核心 GPL-3.0、
meta-json-schema 本身 MIT；schema 文件与上游代码一律不打包进本仓库，
只派生字段名/类型/enum/required 这类配置格式事实并注明来源。

来源：
- sing-box 官方：https://sing-box.sagernet.org/schema.json
  （Draft 2020-12，2026-12-14 抓取，488 KB）
- mihomo：https://raw.githubusercontent.com/dongchengjie/meta-json-schema/main/schemas/meta-json-schema.json
  （meta-json-schema，MIT，2026-12-14 抓取，470 KB；注意它比官方
  文档新旧混杂，如 `tls.custom-certifactes` 疑似上游拼写错误，
  我们同时收了正确拼写 `custom-certificates`，两者都标 unverified）

口径（与上文文档口径并列，不互相冒充）：
- **path-field** = 去重后的 (父路径, 字段) 对；同路径的变体对象
  （如所有 outbound 类型都在 `outbounds[]`）合并为一条。
- **leaf** = 不分上下文的不同字段名。我们的 sing-box 检查大多是
  上下文通用的（dial/TLS/transport 在每个上下文都跑），所以 leaf
  覆盖率是主要缺口指标；path-field 数字标注为「leaf 已知」，
  **不是**逐上下文语义覆盖率。
- sing-box「已知」= 本清单 md 字段 + checks/field_defs/
  community_checks 里引用的字段名 + `schema_fields` 注册表；
  mihomo「已知」= SPECS 字段 + TOP_LEVEL_KEYS + 段容器键 +
  `schema_fields` 注册表。

| 核心 | schema path-field | 不同 leaf | required path-field | enum path-field | 补前 leaf 覆盖 | 缺口 leaf | 补后 leaf 覆盖 | 补后 path-field leaf 已知 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| sing-box | 2995 | 624 | 74 | 393 | 352/624 = 56.4% | 272 | **624/624 = 100%** | 2995/2995 = 100% |
| mihomo | 1089 | 618 | 78 | 127 | 436/618 = 70.6% | 182 | **618/618 = 100%** | 1089/1089 = 100% |

补前 path-field leaf 已知：sing-box 2417/2995 = 80.7%，
mihomo 862/1089 = 79.2%。

### 缺口怎么补的

- **sing-box 272 个缺口 leaf**（多为文档爬取拿不到的深层字段：
  OpenVPN/OpenConnect/IKEv2/MASQUE endpoint、USB/IP 与 OOM-killer
  service、ACME DNS-01、certificate 顶层对象等）→
  `src/ai_proxy_doctor/schema_fields.py` 的 `SINGBOX_SCHEMA_FIELDS`
  数据驱动注册表（272 字段，其中 28 个带闭集 enum），
  `checks._check_schema_fields` 在已知顶层段内按字段名做类型/enum
  检查，**上限 WARN**（同名字段出现在 schema 未描述的上下文时
  绝不报 error）；自由格式 map（headers/hosts/predefined 等）
  不下钻。另补识别 endpoint 类型 `ikev2-client/ikev2-server`、
  service 类型 `oom-killer/usbip-client/usbip-server`。
- **mihomo 182 个缺口 leaf** → 上下文明确的 118 个进
  `mihomo_fields.SPECS`（新增 135 条 section.field 规格，含
  tun/listener 共用族重复计数：general 的 geosite-matcher/lgbm-*、
  `clash-for-android` 新段、dns 三字段、tun+listener
  auto-redirect/exclude-* 族、listener 专属 21 字段、proxy 通用
  23 字段、group smart/LightGBM 7 字段、AmneziaWG 29 字段、
  provider `override-expr` 与 `proxy-name[].pattern/target`
  必填、rule-provider `path-in-bundle`、sniffer
  `port-whitelist/sniffing` 与 `sniff.HTTP/TLS/QUIC`、tls
  `custom-certifactes`）；深层嵌套的 64 个（listener
  kcp-tun/reality-config/shadow-tls/tlsmirror-config、proxy
  tlsmirror-opts 等）进 `MIHOMO_SCHEMA_FIELDS` 注册表，
  `cores._mihomo_schema_fields` 只走 listeners/proxies/tuic-server
  子树，WARN 上限。仅 schema 证明、文档未验证的规格标
  `unverified=True`，检查封顶 INFO。
- **未知字段只 INFO、永不 error**（学 flutter_sing_box 对官方
  schema 严格模式的处理）：sing-box `config/unknown-top-level-key`
  由 warn 降为 info，与 mihomo `mihomo/unknown-top-level-key`
  （原本 info）一致；两者都有测试锁定
  （`tests/test_schema_derivation.py`）。未知类型值仍为 warn。
- required 口径说明：schema 的 required 多为变体条件必填
  （如某 outbound 类型的 `server`），已由原有语义检查覆盖；
  本轮新增的必填只有 mihomo `proxy-name[].pattern/target`。
  逐变体 required 机械派生未做，不冒充。

复现：
`python3 scripts/derive_from_schema.py --core sing-box https://sing-box.sagernet.org/schema.json`
（mihomo 同理换 URL 与 `--core mihomo`；`--format json|markdown`
输出缺口报告，`--emit-registry` 重新生成注册表字面量）。
验证（2026-12-14 本轮结束时）：全量 317 测试通过；
`examples/samples/` 23 个样本逐个运行 CLI 退出码均为 0（0 errors）；
未推送、未改版本号（仍 0.10.0）。

---

## 2026-12-15 复查：sing-box 官方 schema diff

重跑 `scripts/derive_from_schema.py --core sing-box
https://sing-box.sagernet.org/schema.json`：path-field 2995、
leaf 624、required 74、enum 393，与 2026-12-14 抓取**完全一致**，
gap 为空——schema 自上次抓取无新字段，清单无需增补。

但 leaf diff 看不见 enum 值漂移。本轮额外把 schema 全部 enum/
const 值与源码字符串字面量对比，发现两组合法值被误报，已修
（`tests/test_tier1_deepening.py` 锁定）：

- `strategy: "as_is"`（dns.strategy / DNS 规则 / resolve 动作 /
  domain_resolver / domain_strategy）：此前报
  `dial/domain-resolver-strategy-unknown` 与
  `route/resolve-strategy-unknown` **error** 及 dns warn——
  真误报。已加入全部 strategy 集合与中英文提示。
- uTLS `fingerprint` 的 `chrome_pq` / `chrome_pq_psk` /
  `chrome_psk` / `chrome_psk_shuffle` /
  `chrome_padding_psk_shuffle`：此前报
  `tls/utls-fingerprint-unknown` warn。已加入 `_UTLS` 集合。

其余不在源码字面量里的 schema enum 值（query_type/rcode 长表、
ACME provider `alidns`/`acmedns`/`dynamic`、key_type、endpoint
network `tcp4` 等、transport `udp_encapsulation` 等）经实测配置
验证不触发任何 error/warn（这些字段没有闭集 enum 检查或已由
schema_fields 注册表按名放行），不新增检查。

---

## sing-box（sing-box.sagernet.org）

- 文档页：配置索引、DNS rule/rule-action、endpoint 索引及
  openvpn-client/openvpn-server/openconnect、DNS server
  （openvpn/openconnect/ikev2/tailscale）、service 索引及
  ssm-api/ccm/ocm/hysteria-realm、hysteria2 入站/出站、changelog、
  migration 等。站点 JS 渲染，直接抓取只返回标题，证据为官方页
  搜索摘要 + sitemap 镜像
  （https://forgejo.acnas.net/libs/sing-box/raw/branch/docs/sitemap.xml，
  lastmod 2026-05-31，早于部分 1.14/1.15 页面）。因此分母是估算，
  不宣称 100%。
- 来源（节选）：
  - https://sing-box.sagernet.org/configuration/
  - https://sing-box.sagernet.org/configuration/dns/rule/
  - https://sing-box.sagernet.org/configuration/dns/rule_action/
  - https://sing-box.sagernet.org/configuration/endpoint/
  - https://sing-box.sagernet.org/configuration/endpoint/openvpn-client/
  - https://sing-box.sagernet.org/configuration/endpoint/openvpn-server/
  - https://sing-box.sagernet.org/configuration/endpoint/openconnect/
  - https://sing-box.sagernet.org/configuration/dns/server/openvpn/
  - https://sing-box.sagernet.org/configuration/dns/server/openconnect/
  - https://sing-box.sagernet.org/configuration/dns/server/ikev2/
  - https://sing-box.sagernet.org/configuration/dns/server/tailscale/
  - https://sing-box.sagernet.org/configuration/service/hysteria-realm/
  - https://sing-box.sagernet.org/configuration/service/ccm/
  - https://sing-box.sagernet.org/configuration/service/ocm/
  - https://sing-box.sagernet.org/configuration/inbound/hysteria2/
  - https://sing-box.sagernet.org/configuration/outbound/hysteria2/
  - https://sing-box.sagernet.org/changelog/
  - https://sing-box.sagernet.org/migration/

### 本轮已补

- 顶层 `$schema` 入清单 + 类型检查。
- DNS server 类型 `ikev2` 识别；`openvpn`/`openconnect`/`ikev2`
  服务器 `endpoint` 必填/未定义、`accept_default_resolvers`/
  `accept_search_domain` 布尔类型检查。
- DNS rule 动作 `evaluate`/`respond` 识别（此前会被误报未知动作）；
  `evaluate` 的 `server` 必填/未定义；`match_response` 无前置
  `evaluate`；`response_*` 无 `match_response`。
- Hysteria Realm service：`users` 必填、每用户 `name`/`token` 必填。
- hysteria2 入站/出站 `realm` 对象：`server_url`/`realm_id` 必填、
  `ip_version` 4|6、`stun_servers` host:port、出站 realm 与
  `server`/`server_port`/`server_ports` 冲突。
- OpenVPN endpoint 基础：`mode` 枚举、client `server` 必填；
  OpenConnect：`flavor` 枚举、`server` 必填且须 https。
- 清单新增覆盖行：`race`/`speculative`/`domain_label_count`/
  `search_domain_available`/`source_mac_address`/`source_hostname`/
  `dns_server_address`/`dns_search_domain`、hysteria2
  `bbr_profile`/`disable_chrome_parrot`/gecko 包大小/
  `hop_interval_max` 等。

### 剩余缺口

| 缺口 | 原因 | 来源 |
|---|---|---|
| `ccm`/`ocm` service 字段 | JS 渲染，摘要仅确认存在/用途，字段未提取 | https://sing-box.sagernet.org/configuration/service/ccm/ 、https://sing-box.sagernet.org/configuration/service/ocm/ |
| `masque-client`/`masque-server` endpoint 字段 | 同上 | https://sing-box.sagernet.org/configuration/endpoint/ |
| bridge/snell/tailcat/cloudflared 每字段 | 同上，仅识别类型 | https://sing-box.sagernet.org/configuration/ |
| USB/IP 与 OOM-killer service 语义（provider/devices 匹配、OOM 大小与间隔格式） | v0.53.0 已补 17 条语义检查（官方 1.14.10 内核 A/B），usbip-client 并入 dial/* 共用检查 | https://sing-box.sagernet.org/configuration/service/usbip-server/ 、https://sing-box.sagernet.org/configuration/service/usbip-client/ 、https://sing-box.sagernet.org/configuration/service/oom-killer/ |
| 类型注册表真值（已知类型集合 vs 官方稳定内核） | v0.54.0 全类型探测 1.14.10：dns/wireguard 出站已删除改 error、ssm-api 空 servers 崩溃改 error、非官方类型（observability service、rcode DNS）改 unknown warn、1.15 beta 类型（tailcat/ikev2/masque）加 beta-only info；v0.55.0 同法探测 mihomo 1.19.35 + Xray 26.11.9：pass/compatible 节点、ss 监听、type 大小写、h3/doq/doh/dot nameserver、Xray http/h2/quic 传输与 xtls security 均内核拒绝改 error，relay 组 warn 改 error，PROCESS-*-WILDCARD 规则与 splithttp 别名误报修复；v0.57.0 同法探测 Hysteria2 2.14.1 + TUIC 参考实现 1.0.0：12 条枚举/格式 warn 改 error（resolver/congestion/bbrProfile/sniGuard/acme/direct.mode/transport/bandwidth 格式、TUIC congestion/udp_relay_mode/log_level），direct.mode 大小写与 reno 忽略 bbrProfile 两条误报修复，realm.ipMode 与 TUIC 未知字段经实测保留 warn；v0.58.0 原生客户端规则类型注册表审计（无官方内核二进制，文档证据）：Surge/Stash 按官方规则类型索引、Loon/Shadowrocket 按宽松文档并集（grade B）新增 unknown-rule-type warn，Stash/Egern policy-undefined 接通（订阅节点/片段抑制）；v0.59.0 三大核心枚举严重度/大小写真值审计：sing-box dns.strategy/证书提供者/uTLS 指纹/log.level 大小写、mihomo ss cipher 大小写/组类型/DNS 服务器 scheme/default-nameserver 域名、Xray TLS 指纹/maskAddress 均内核拒绝改 error；sing-box tun stack/TUIC udp_relay_mode、mihomo dns-hijack、Xray loglevel/queryStrategy/routing domainStrategy/规则 network/VMess security/TLS 版本静默加载改 warn；log.level warning 与 Xray 指纹大小写误报修复；client-fingerprint/domainMatcher 静默忽略新增 warn，global-client-fingerprint 已移除改 warn；v0.60.0 同法探测 shadowsocks-rust 1.25.0 + V2Ray 5.53.0：ss mode/plugin_mode/locals protocol 大小写与集合外值、rust dns 裸域名、未知 protocol 与 routing rule type（Xray/V2Ray 均拒）改 error，httpupgrade 与已移除的 mtproto 新增 error，V2Ray 静默忽略的 VMess security/stream security/指纹/domainStrategy/REALITY/flow 改 warn（仅 V2Ray 引擎），ss table/cfb1/cfb8/camellia-ctr 等方法与 loglevel 大小写误报修复 | 官方 1.14.10 / mihomo 1.19.35 / Xray 26.11.9 / Hysteria2 2.14.1 / TUIC 1.0.0 / shadowsocks-rust 1.25.0 / V2Ray 5.53.0 内核 A/B |
| 外部挖掘（上游 issue 只读+本地复现） | v0.56.0 新一轮：tuic ech-opts 静默忽略、REALITY serverName 大小写逐字节匹配新增 warn；mihomo hosts 域名别名误报修复（内核实测链式别名可拨号）；已覆盖形状复验归档，内核内部/运行时问题不编码；v0.61.0 第二轮：Xray dns 字符串端口/MLKEM 密钥段截断/WireGuard remoteDNS 主机名/Vision testseed 零值/SS2022 chacha 多用户（均内核实测拒绝或崩溃）新增 error，SS2022 client 密钥长度接线修复，mihomo custom-certificates 拼写与 rule-set: 策略启动绕过新增 warn，sing-box ws Host 缺失补 info；v0.62.0 结清归档候选 Xray quicParams brutal 时效性（内核对照实测：force-brutal 缺正数 brutalUp 新增 error、枚举大小写/空串与带宽解析双向纠偏、downloadSettings quicParams 接线）；v0.63.0 结清归档候选 mihomo ip-version 预解析失效（内核对照实测 UDP 目标地址族：解析型 IP 规则先跑时 ipv6/ipv6-prefer 被静默绕过，新增 warn 并按可达性收窄）；v0.64.0 CIDR/IP 字面量真值审计（三核心官方内核对照实测掩码写法、/024、裸 IP、zone、mapped 前缀文法，严格字面量解析器按表面接线，修复 inet4_range mapped 误报） | 上游 issue 报告 + 官方内核 A/B（hosts 实测拨号） |
| OpenVPN/OpenConnect 深层字段剩余项（`push.dns_servers` 组内字段、OpenConnect `csd`/`tncc`、证书 pin 形状） | v0.52.0 已补 client/server/token/push 语义检查（官方 1.14.10 内核 A/B）；剩余子字段未逐项核实 | https://sing-box.sagernet.org/configuration/endpoint/openvpn-server/ 、https://sing-box.sagernet.org/configuration/endpoint/openconnect/ |
| `certificate` 顶层对象、`network_namespaces` 子字段 | 未提取 | https://sing-box.sagernet.org/configuration/ |
| DNS `hosts`/`dhcp`/`mdns` 子字段、predefined 载荷（`rcode` 不是官方 DNS server 类型，v0.54.0 kernel 探测確認，现报 unknown-type warn） | 形状未验证 | https://sing-box.sagernet.org/configuration/dns/rule_action/ |
| `race`/`speculative` 等已清单字段的语义检查 | 语义需结合规则顺序，暂只清单 | https://sing-box.sagernet.org/configuration/dns/rule/ |

---

## mihomo（wiki.metacubex.one）

- 文档页：按官方 Meta-Docs `mkdocs.yml` 导航枚举约 78 个配置页
  （general、DNS、sniff、inbound/port/TUN、listeners 各类型、
  proxies common/TLS/transport/dialer-proxy/各类型、proxy-providers、
  proxy-groups、rules、rule-providers、sub-rule、tunnels、NTP、
  experimental），示例/手册/API 页不计入分母。
- 已清单 673 个 section.field（其中 71 个标记 *unverified*，检查
   capped 在 info/warn）；生成检查 962 + 跨字段 186 = 1148 条新检查，
  加原有 15 条共 1163 条。
- 来源（节选）：
  - https://wiki.metacubex.one/en/example/conf/
  - https://wiki.metacubex.one/en/config/general/
  - https://wiki.metacubex.one/en/config/dns/
  - https://wiki.metacubex.one/en/config/inbound/
  - https://wiki.metacubex.one/en/config/inbound/tun/
  - https://wiki.metacubex.one/en/config/rules/
  - https://wiki.metacubex.one/en/config/proxies/
  - https://wiki.metacubex.one/en/config/proxies/tls/
  - https://wiki.metacubex.one/en/config/proxies/transport/
  - https://wiki.metacubex.one/en/config/proxies/masque/
  - https://wiki.metacubex.one/en/config/proxies/easytier/
  - https://wiki.metacubex.one/en/config/proxies/shadowquic/
  - https://wiki.metacubex.one/en/config/proxies/sudoku/
  - https://wiki.metacubex.one/en/config/proxies/trusttunnel/
  - https://wiki.metacubex.one/en/config/proxies/zerotier/
  - https://wiki.metacubex.one/en/config/proxies/tailscale/
  - https://wiki.metacubex.one/en/config/proxies/openvpn/
  - https://wiki.metacubex.one/en/config/proxies/wg/
  - https://wiki.metacubex.one/en/config/proxies/hysteria2/
  - https://wiki.metacubex.one/en/config/proxy-providers/
  - https://wiki.metacubex.one/en/config/inbound/listeners/hysteria2/
  - https://wiki.metacubex.one/en/config/inbound/listeners/sudoku/
  - https://wiki.metacubex.one/en/config/inbound/listeners/trusttunnel/
  - https://raw.githubusercontent.com/MetaCubeX/Meta-Docs/main/mkdocs.yml

### 本轮已补

- 新代理类型整套字段：masque、easytier、shadowquic、sudoku
  （含 httpmask）、trusttunnel、zerotier、tailscale、openvpn；
  并修复 easytier/zerotier/tailscale 被误报缺 `server`/`port`。
- 嵌套选项对象：http/h2/xhttp（含 reuse/download-settings）、
  mkcp、mekya、ech、shadow-tls、restls、jls、smux（含 brutal）、
  ip-stack、realm-opts、amnezia（仅 version，未验证）。
- DNS `fake-ip-range`（此前只有 v6）；TUN `route-address(-set)`/
  `route-exclude-address(-set)`、uid-range、mac、android-user；
  规则类型 `REMATCH-NAME`。
- provider `override`、快速入站 `inbound-tfo`/`inbound-mptcp`/
  `ss-config`/`vmess-config`/`tuic-server`、listener 通用字段
  （alpn/ech-key/client-auth/mux-option）与每类 listener 字段
  （hysteria2/sudoku/trusttunnel 较完整，其余部分未验证）。
- 8 条新跨字段检查：sudoku padding 顺序/custom-table 形状、
  trusttunnel 与 smux streams 冲突、openvpn 无鉴权/TLS 包裹冲突、
  masque h3-l4proxy+UDP、zerotier network ID 形状。

### 剩余缺口

| 缺口 | 原因 | 来源 |
|---|---|---|
| `tlsmirror-opts` 深层结构 | 已建模（v0.29.0，见下） | https://wiki.metacubex.one/en/config/proxies/tls/ |
| AmneziaWG 子字段 | 已核实（v0.29.0，见下） | https://wiki.metacubex.one/en/config/proxies/wg/ |
| 多数 listener 类型的完整字段（vmess/vless/trojan/anytls/mieru/shadowquic/tuic/ss/tun） | 部分未验证/不完整 | https://wiki.metacubex.one/en/config/inbound/ |
| 顶层 `hosts`、`sub-rules`、`rule-anchor` 字段级规格 | 有跨字段检查，无字段规格段 | https://wiki.metacubex.one/en/config/rules/ |
| provider content、group built-in 页字段 | 未逐字段提取 | https://wiki.metacubex.one/en/config/proxy-providers/ |
| restls carrier script 字段名、zerotier `orbit[]` 子字段、shadowquic `quic-versions` 逐项枚举 | 未捕获/只做列表类型 | https://wiki.metacubex.one/en/config/proxies/tls/ 、https://wiki.metacubex.one/en/config/proxies/zerotier/ 、https://wiki.metacubex.one/en/config/proxies/shadowquic/ |
| TUN `include-address-set` 与 `route-address-set` 别名关系 | 两者都已清单，别名状态未确认 | https://wiki.metacubex.one/en/config/inbound/tun/ |

---

## Xray（xtls.github.io）

- 文档页：https://xtls.github.io/llms-full.txt 全文 34,177 行，
  按 `url: /config/` 计数 66 个配置页（含 features 与 deprecated
  存根）。已清单 88 个上下文、505 个字段条目（328 个不同字段名）；
  350 个字段有规格检查（349 个不同代码），100 条跨字段检查，
  87 条未知字段 INFO 检查，加原有 16 条共 552 条 `xray/*` 代码。
- 来源：
  - https://xtls.github.io/en/config/
  - https://xtls.github.io/llms-full.txt

### 本轮已补

- `env`：非对象、值非字符串、写在 env 里无效的变量
  （`XRAY_JSON_STRICT`/`XRAY_LOCATION_CONFIG`/`GOGC` 等 7 个）。
- `geodata` + `assets[]`：cron 5 段、outbound tag 未定义、
  asset url 须 https 且 `.dat`/`.dat.gz`、file 须纯文件名。
- hysteria/masque/tun 入站 settings（含 users/clients 子上下文）、
  hysteria/masque 出站 settings。
- `hysteriaSettings` + masquerade 对象、`masqueSettings`、
  `finalmask` + 条目 + `quicParams` + `udpHop`、REALITY
  `limitFallbackUpload/Download` 对象。
- 散字段：burst `httpMethod`、tunnel `allowedNetwork`/`portMap`/
  `address`/`rewriteAddress`/`userLevel`、http/socks `users` 别名、
  shadowsocks `level`/`email`、mKCP `cwndMultiplier`/
  `maxSendingWindow`、xhttp placement/headers、sockopt
  `tcpFastOpen`/`v6only`/`V6Only`。
- 跨字段：masque 无 TLS、masque+mux、hysteria 协议/传输不匹配、
  finalmask 掩码类型未知（按 tcp/udp 方向分别校验）。
- `present.py` 运行时从目录补齐新代码的双语文本（setdefault，
  生成块优先），生成器未重跑也不会缺文案。

### 剩余缺口

| 缺口 | 原因 | 来源 |
|---|---|---|
| masque `warp` 对象内部 | 只做 dict 类型检查 | https://xtls.github.io/llms-full.txt |
| xhttp `xmux`/`downloadSettings` 内部 | 已建模（v0.28.0，见下） | https://xtls.github.io/en/config/transports/xhttp.html |
| sockopt `happyEyeballs`/`customSockopt` 内部 | 同上 | https://xtls.github.io/llms-full.txt |
| freedom `fragment`/`noise`/`firewall[]` 内部 | 同上 | https://xtls.github.io/llms-full.txt |
| `xdriveSettings` 内部 | 仅识别字段名 | https://xtls.github.io/llms-full.txt |

---

### 2026-12-15 finalmask 内部建模（v0.27.0）

官方 FinalMask 页逐掩码核实后补齐 settings 内部：19 个新上下文
（tcp/udp × 掩码类型 + 嵌套条目）、65 条字段形状检查、19 条
未知字段 INFO、10 条语义跨字段检查，注册表 3,051 -> 3,145
（Xray 563 -> 657）。文档未定值的字段（sudoku ascii/customTable、
realm ipMode）只做类型检查，不猜枚举；官方示例的空字符串/空列表
形态保持零误报（样本 `xray-finalmask.json` 零 findings）。
同轮修复：mKCP tti 误报范围（官方 xdns 指南推荐 TTI 200，核心
接受至 1000）、finalmask UDP 掩码存在时不再报 kcp 无 seed/header。

## Hysteria2（v2.hysteria.network / hy2.io）

- 文档页：Full Server Config、Full Client Config 全文已读；
  ACL/Mimic/Speed Test 等高级页定义的语法已包含在完整配置页中。
  已清单 127 行（分组行，展开更高），123 条检查代码。
- 来源：
  - https://www.hy2.io/docs/advanced/Full-Server-Config/
  - https://v2.hysteria.network/docs/advanced/Full-Client-Config

### 本轮已补

- 客户端 `realm.*` 行（此前只有服务端；客户端无
  `heartbeatInterval`）。
- `acl.rules[].outbound`/`match` 子字段行 +
  `hysteria2/acl-rule-outbound-undefined` 检查（出站既不是
  direct/reject 也不是已定义出站名）。

### 剩余缺口

- 完整配置页口径下基本无字段缺口；高级页（ACL 表达式语法、
  Mimic、Speed Test、端口跳跃、流量统计、masquerade、realm、
  ECH、gecko）的表达式级语法未逐项建模，只校验结构与关键值。
  来源：https://v2.hysteria.network/docs/advanced/Full-Client-Config

---

## TUIC（GitHub 参考实现文档）

- 文档页：参考实现 client/server README（经 docs.rs/lib.rs 镜像）
  + 安装器样本配置。已清单 37 行，其中 6 行标记未验证
  （fork/面板/mihomo 拼写，如 `restful_server`、`relay.sni`），
  66 条检查代码。fork 的 TOML/ACL/RESTful/ACME/QUIC 段不与官方
  参考实现混算。
- 来源：
  - https://docs.rs/crate/tuic-client/1.0.0-alpha0/source/README.md

### 本轮已补

- 无新增字段；本轮主要是口径澄清：官方参考字段与 fork/面板字段
  分开计数，未验证行只产生 info/warn。

### 剩余缺口

| 缺口 | 原因 | 来源 |
|---|---|---|
| 参考实现 server README 全文逐字段枚举 | 本轮未完整打开，分母为参考+安装器口径 | https://docs.rs/crate/tuic-client/1.0.0-alpha0/source/README.md |
| fork 字段（ACL/RESTful/ACME/QUIC 段） | 非官方参考实现，标记未验证 | 同上 |

---

## WireGuard（wireguard.com + man 页）

- 文档页：wireguard.com quickstart 口径窄于 `wg(8)`+`wg-quick(8)`；
  本矩阵用后者口径：Interface 12 字段（PrivateKey、ListenPort、
  FwMark、Address、DNS、MTU、Table、PreUp、PostUp、PreDown、
  PostDown、SaveConfig）+ Peer 5 字段（PublicKey、PresharedKey、
  AllowedIPs、Endpoint、PersistentKeepalive）= 17 字段，全部已
  清单且有检查（65 条代码）。清单文件里钩子 4 字段分组为 1 行，
  故行数 14、展开 17。GUI/客户端专有键不计入。
- 来源：
  - https://www.man7.org/linux/man-pages/man8/wg-quick.8.html
  - https://www.wireguard.com/quickstart/

### 剩余缺口

- 无（wg+wg-quick 口径 100%）。

---

## 本轮改动文件

- 代码：`src/ai_proxy_doctor/mihomo_fields.py`、`cores.py`（mihomo
  嵌套/listener/override/tuic-server 接线 + 8 条跨字段检查 +
  overlay 类型免 server/port）、`xray_checks.py`、`present.py`
  （Xray 新代码文案运行时注册）、`field_defs.py`、`checks.py`
  （sing-box）、`others_fields.py`（Hysteria2 ACL 出站检查）。
- 测试：`tests/test_mihomo_expansion.py`、`test_xray_checks.py`、
  `test_singbox_deep.py`、`test_others_expansion.py`。
- 文档：本文件 + 四份 `field-inventory-*.md` 计数/字段表更新。
- 未推送、未改版本号；样本保持 0 errors，全量 240 测试通过。

## 2026-12-15 Tier1 第二轮：上游最新版 diff

抓取日期 2026-12-15。核心最新版：Xray v26.11.9（2026-11-09）、
sing-box v1.14.9 稳定（2026-12-11）+ v1.15.0-beta.1（2026-12-12）、
mihomo v1.19.35（2026-12-12）、Hysteria2 app/v2.14.0
（2026-11-15，仓库已迁 HyNetworks/hysteria）。

- sing-box 官方 schema 重跑 diff：2995 path-field / 624 leaf /
  gap 0，与 2026-12-14 完全一致。1.15 beta 的 IKEv2
  client/server endpoint、IKEv2 DNS、MASQUE 新选项已在 schema
  内（字段层已知），本轮补合法样本
  `singbox-ikev2-masque-endpoints.json`；语义层新增
  1.14.9 的 App Store `tun.loopback_address` 拒绝检查
  （`client/ios-loopback-address`，warn：越狱/独立版可能允许）。
- mihomo schema（meta-json-schema）重跑 diff：1089 path-field /
  618 leaf / gap 0——但 schema 落后于核心：v1.19.35 的
  `dns.fake-ip-disable-mapping`（PR #3496）、gost-relay
  WebSocket（PR #3507，整个 `gost-relay` 类型此前未识别）、
  Snell v6 `mode`/`userkey` 版本门控（PR #3460）、v1.19.34
  Shadowsocks listener 多用户 `users` 均不在 schema 里，
  本轮按 PR diff + 官方 docs/config.yaml 补齐。教训：schema
  分母只能证明与 schema 一致，新字段要看 release notes/PR。
- Hysteria2 2.14.0 expr ACL（官方 ACL 文档页核实）：
  `acl.rules[].hijack`（IP only）、`{legacy}`/`{legacyFile}`
  混排条目、内置 `default` 出站、出站名大小写不敏感——
  后三者此前是 error 级误报，本轮修复并加 hijack 检查。
- Xray XDRIVE（v26.11.9 公开 beta，官方传输文档
  llms-full.txt 核实）：仅 VLESS、security none/tls、必须
  VLESS Encryption，三条跨字段 error 检查新增；
  `xdriveSettings` 内部字段官方文档未展开（仅 object），
  不猜测字段。fingerprint 集合与官方 TLS 文档逐项一致
  （Chrome 155+ 是默认指纹更新，配置值仍是 `chrome`）。
- 合法样本新增 4 个（0 errors 门禁）：mihomo gost-relay+Snell
  v6、Hysteria2 expr ACL、Xray XDRIVE、sing-box IKEv2/MASQUE。
  注册表本轮 +21（mihomo +16、Xray +3、Hysteria2 +1、
  client +1），实测总数 3,048（README 原标题 3,022 已落后于
  实测 3,027，本轮一并修正）。

### 2026-12-16 XHTTP extra/xmux/downloadSettings 内部建模（v0.28.0）

官方 XHTTP 页核实后补齐：现行形态 host/path/mode 在顶层、其余
全部在 `extra` 内，此前 extra 本身是未知字段、内部零检查。
新增 3 个上下文（xhttp-extra/xhttp-xmux/xhttp-download）、44 条
字段形状检查、3 条未知字段 INFO、6 条语义跨字段检查（xmux
maxConcurrency/maxConnections 冲突、xmux 部分设置失去轮换
默认值、extra 遮蔽平铺字段、download path 不一致、download
缺 network、client-only 选项写在入站）。平铺旧形态仍接受并
遍历。注册表 3,145 -> 3,197（Xray 657 -> 709）。删除旧
`xhttp-download-settings-mismatch`：它假设 downloadSettings
内嵌 streamSettings，与官方形态不符，且上下行入口不同是官方
明确允许的。样本 `xray-xhttp-extra.json` 零 findings。
剩余 Xray 缺口：masque warp 内部、sockopt
happyEyeballs/customSockopt 内部、freedom
fragment/noise/firewall 内部、xdriveSettings 内部。

### 2026-12-16 mihomo tlsmirror-opts 内部建模 + AmneziaWG 核实（v0.29.0）

官方 TLS 页核实后补齐 tlsmirror-opts：此前只有 dict 级规格。
新增 9 个上下文（opts/defer/padding/enrolment/generator/step/
step-wait/header/next-step）、37 条字段形状检查、6 条语义检查
（仅 VMess、需 tls: true、primary-key 必填且为 32 字节 base64、
explicit-nonce 密码套件为 uint16 编号、next-step goto-location
下标越界、载体请求头 value/values 并设歧义）。AmneziaWG 按官方
WireGuard 页核实：修正与文档矛盾的 schema 类型猜测（h1-h4 接受
单值或 v2+ 范围字符串、v3 计时字段接受 int 或 string，官方示例
不再触发类型检查）、解除 unverified 上限，新增版本门检查
（j1/j2/j3/itime 在 v2+ 已移除、header-protection/rekey/padding
需 v3，仅在 version 显式时判断）、jmin>jmax、header-protection-key
32 字节 base64。注册表 3,197 -> 3,243（mihomo 1,368 -> 1,414）。
样本 `mihomo-tlsmirror-amnezia.yaml` 零 tlsmirror/amnezia findings。
剩余 mihomo 缺口：listener 完整字段、hosts/sub-rules/rule-anchor
字段级规格、restls carrier script、zerotier orbit 子字段。

### 2026-12-17 Xray MASQUE/WARP 内部建模（v0.30.0）

官方 MASQUE 传输/入站/出站页与 WARP 页核实后补齐
`masqueSettings.warp` 内部：此前只有 dict 级规格。新增
`masque-warp` 上下文（3 条字段形状 + 未知字段 INFO）与 16 条
语义检查（协议/传输配对、path 模板变量仅 {target}/{ipproto}、
禁用请求头、host 写成 URL、warp 与 user/pass 冲突、P-256
privateKey 形状含 WireGuard 密钥误用专码、SPKI publicKey
形状及被 pin 覆盖时忽略、warp address /32+/128、WARP 边缘
拒绝 ECH、入站客户端专属字段被忽略、入站无 users 全 401、
user email 不分大小写重复、入站 address 前缀形状、HTTP/2 下
quicParams 无效）。入站 address 与出站 port 在 settings 存在
时改为必填（官方必填）。注册表 3,243 -> 3,263（Xray
709 -> 729）。样本 `xray-masque-warp.json` 零 findings。
剩余 Xray 缺口：sockopt happyEyeballs/customSockopt 内部、
freedom fragment/noise/firewall 内部、xdriveSettings 内部。


### 2026-12-18 真实发现语义检查（v0.31.0）

按 EVOLUTION 优先级（Tier 1 真漏报优先于字段建模队列），落地
真机发现 8 条新检查（FakeIP6 ULA 池 mihomo/sing-box、TUN inet6
系统检查提示、AAAA FakeIP 无捕获、log-level 压启动诊断、Vision
不拦 QUIC、Reality 跨核心兼容、respect-rules 隐式分流），并修复
`xray/routing-asis-ip-rules` 在 domainStrategy 未设（默认 AsIs）
时不触发的漏报。注册表 3,263 -> 3,271（mihomo 1,429 -> 1,436，
sing-box 455 -> 456）。STUN 解析循环与 fail-open 属运行时路径，
静态不可判定，只写指南不加检查。剩余字段建模缺口不变：Xray
sockopt happyEyeballs/customSockopt、freedom fragment/noise/
firewall、xdriveSettings 内部；mihomo listener 完整字段等。
