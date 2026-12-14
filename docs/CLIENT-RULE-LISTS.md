# 客户端远程规则清单与 DNS 泄漏（Surge / Loon / Shadowrocket / Stash / Egern）

原则（Chief 2026-12-15 立）：**引用链接先验内容**。远程清单返回
200 不够，必须下载数清规则类型。IP 规则会逼客户端为未命中域名做
本地解析（resolve-to-test），这次查询就是泄漏——除非每条 IP 规则
都带 `no-resolve`。各客户端语义不同，检查按各自情况扩展，不套
Quantumult X 模板。审计脚本：`scripts/audit_client_lists.py`
（QX 用 `scripts/audit_qx_lists.py`），计数注册表在
`src/ai_proxy_doctor/native_clients.py`，审计日期 2026-12-15。

## 各客户端语义对照（官方文档核实）

| | Surge | Loon | Shadowrocket | Stash | Egern |
|---|---|---|---|---|---|
| geosite | 无 | 无 | 无 | **有**（v2fly 数据，首次使用从 github.com 拉） | 无 |
| 远程集语法 | `RULE-SET,url,policy` / `DOMAIN-SET,url,policy` | `[Remote Rule]` URL + `policy=/tag=/enabled=` | `RULE-SET,url,policy` / `DOMAIN-SET,url,policy` | `rule-providers`（url/path/inline，behavior domain/ipcidr/classical） | `rule_set: {match: url, policy}` |
| no-resolve | 有，规则级+集级 | 有，规则级 | 有，规则级（集级未见文档） | 有，规则级+ipcidr 集级；classical 集级传播未验证 | `no_resolve` 在集文件内部，引用处管不了 |
| IP 规则无 no-resolve | 本地解析判断（官方文档明说） | 本地解析判断（官方文档明说） | 本地解析判断（手册明说） | 本地解析判断 | 推断同类（官方只说 true 时不触发） |
| 兜底 | `FINAL,Proxy,dns-failed` | `FINAL,Proxy` | `FINAL,PROXY` | `MATCH,Proxy` | `default: {policy: Proxy}` |
| DNS | `[General]` dns-server / encrypted-dns-server | doh/doq/doh3-server，分域名用 `[Host] server:` | dns-server（DoH 写这里，没有 doh-server 键），fallback 空=system | nameserver / nameserver-policy geosite / follow-rule，FakeIP 默认 | dns.bootstrap（明文）+ upstreams + forward 分流，无兜底落 bootstrap |
| FakeIP | VIF 内置，always-real-ip 豁免 | 内置，real-ip 豁免 | 内置，always-real-ip 豁免 | 默认 FakeIP，fake-ip-filter | 内置，real_ip_domains 豁免 |

来源：manual.nssurge.com（Surge）、nsloon.app + LoonManual（Loon）、
LOWERTOP Shadowrocket 手册/懒人配置（Shadowrocket 无官方配置站，
证据等级低于其他四家）、stash.wiki（Stash）、egernapp.com/docs +
doc.egernapp.com（Egern）。

## 清单内容审计要点（2026-12-15 下载计数）

- **Surge**：blackmatrix7 Surge 清单不拆分，IP 行 100% 带
  no-resolve，引用安全；但 **ChinaMaxNoIP 只有 137 条**，不是完整
  中国域名集（QX/Loon/SR 版是 11 万域名）。生成器改用 DOMAIN-SET
  引 Loon 格式域名主体（裸域名、点前缀=后缀，与 Surge DOMAIN-SET
  约定一致，110,104 条）。
- **Loon / Shadowrocket**：大清单拆两半——`X.list`（带类型）+
  `X_Domain.list`（裸域名主体），只订一半丢大部分域名，检查器报
  `split-list-half`。IP 行 100% 带 no-resolve；Shadowrocket 的
  `_Resolve` 版把 no-resolve 全部去掉（ChinaMax_Resolve 有 12,557
  条裸 IP 规则），检查器报 `sr/resolve-variant`。
- **Stash**：没有 blackmatrix7 Stash 目录，用 Clash 清单
  （release 分支，文件头 UPDATED 2024-02-03，已陈旧）。Classical
  版 IP 条目默认不带 no-resolve（ChinaMax_Classical 10,715 条），
  必须用 `_Classical_No_Resolve` 版或拆 domain+ipcidr。
  `ChinaMaxNoIP.yaml` 裸文件只有 28 条碎片，完整版是
  `_Classical.yaml` / `_Domain.yaml`（67,449 / 67,421 条，0 IP）。
- **Egern**：blackmatrix7/ACL4SSR 都没有原生 Egern 输出。
  Repcz/EgernRules 把 Surge 清单转 Egern YAML 且带顶层
  `no_resolve: true`（已计数 Google/Apple/China）；ACL4SSR
  ChinaDomain.list 被 Egern 官方示例引用（643 条，9 条 IP，
  文件内 no_resolve 无法离线核实）。远程集的 IP 行为仅凭配置
  不可验证，检查器给 info 提示，不假装验证过。

## 生成器

`generate --core surge|loon|shadowrocket|stash|egern`（vless/
vmess/trojan/ss，tcp/ws；其他协议/传输明确拒绝）。只引用已审计
清单：0 IP 或 IP 全带 no-resolve，拆分清单两半都引，Apple 用本地
后缀规则。生成后自验证 0 error 才输出。Stash 生成用原生 GEOSITE
（首次运行需 github.com 可达）；其余四家无 geosite，用域名清单
等价。Stash 配置与 mihomo 形状相同，自动检测会判 mihomo，审计
Stash 请加 `--core stash`。

## 未验证项

- Shadowrocket 语义来自社区手册（无官方配置文档），GEOIP
  no-resolve 等细节证据等级 B。
- Stash classical 集级 no-resolve 传播、未知键忽略还是报错，
  官方未说明，检查器按警告处理不按错误。
- Egern 远程集内部 no_resolve、FakeIP 池范围，官方未公布。
- 真机泄漏未测：静态检查+规则模拟不能替代真机 DNS 测试。
