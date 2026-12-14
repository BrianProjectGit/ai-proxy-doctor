# Quantumult X 没有 geosite：等价做法与 DNS 防泄漏

Quantumult X（QX）没有 geosite 规则类型。写 `geosite, cn, direct`
不会按你以为的方式工作。等价做法分两层：域名清单代替 geosite，
域名兜底规则堵住 IP 判断造成的 DNS 泄漏。

## 1. geosite 的等价物：[filter_remote] 域名清单

`[filter_remote]` 远程规则集加 `force-policy` 就是 geosite 的
等价物。常用映射（blackmatrix7 QuantumultX 格式 `.list`；清单内容由
blackmatrix7 维护，与 geosite 维护者不是同一方，所以是「等价」
不是「相同」）。**引用链接必须先验内容、不能只验可达**：下表
每份清单都下载计数过（2026-12-15，`scripts/audit_qx_lists.py`
可复跑），含 IP 规则的清单会重新打开第 2 节的泄漏机制。

| geosite | QX 清单 | 策略 | 规则数 | IP 规则数 | 生成器引用 |
|---|---|---|---|---|---|
| `geosite:cn` / `geosite:geolocation-cn` | ChinaMaxNoIP | direct | 110230 | **0** | ✅ |
| `geosite:microsoft` | Microsoft | direct | 712 | **0** | ✅（acl4ssr） |
| `geosite:geolocation-!cn` | Global | proxy | 36014 | 119 | ❌ 兜底下冗余 |
| `geosite:apple` | Apple | direct | 1880 | 13 | ❌ 改本地后缀 |
| `geosite:google` | Google | proxy | 711 | 5 | ❌ |
| `geosite:youtube` | YouTube | proxy | 196 | 3 | ❌ |
| `geosite:netflix` | Netflix | proxy | 1158 | 1119 | ❌ |
| `geosite:telegram` | Telegram | proxy | 40 | 15 | ❌ |
| `geosite:category-ads-all` | Advertising | reject | 291159 | 489 | ❌ |
| （对照）China / ChinaMax | — | direct | 3753 / 123114 | 21 / 12557 | ❌ 用 ChinaMaxNoIP |
| （对照）Proxy / Privacy | — | — | 7502 / 39936 | 100 / 11 | ❌ |

IP 规则 = ip-cidr + ip6-cidr + geoip + ip-asn。Global / Apple
没有 NoIP 变体（`Global_NoIP.list` / `Apple_NoIP.list` 实测
404）。替代方案也下载验过：Sukka `non_ip/global.conf` 确实
0 条 IP 规则，但它是 Surge 格式（DOMAIN-SUFFIX），QX 是否靠
opt-parser 正确转换没有官方保证；ACL4SSR ProxyGFWlist 含 84 条
IP 规则。结论：不需要替代清单——Global 在 `host-keyword, .,
proxy` 兜底下完全冗余（未知域名本来就走代理），Apple 用 8 条
本地 host-suffix（apple.com、icloud.com、cdn-apple.com、
aaplimg.com、mzstatic.com、apple-cloudkit.com、
icloud-content.com、apple-dns.net）代替。生成器因此只引用
验证为 0 条 IP 规则的清单；检查器对任何已知含 IP 规则的远程
清单报警（有兜底也报，因为远程 IP 规则是否在本地兜底之前被
求值没有官方文档保证）。

```ini
[filter_remote]
https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/QuantumultX/ChinaMaxNoIP/ChinaMaxNoIP.list, tag=CN, force-policy=direct, inserted-resource=true, enabled=true
FILTER_LAN, tag=LAN, force-policy=direct, inserted-resource=true, enabled=true
```

```ini
[filter_local]
host-suffix, apple.com, direct
host-suffix, icloud.com, direct
# …其余 Apple 后缀见上文，放在兜底之前
```

关键：只引用内容审计为 **0 条 IP 规则**的清单。China / ChinaMax
含 ip-cidr 规则（实测 21 / 12557 条），Global / Apple 也有 IP
尾巴（119 / 13 条）——本地兜底挡不挡得住远程清单的 IP 规则
没有官方保证，所以不是「靠兜底处理」，而是根本不引用。

没有域名清单对应的 geosite 类别，在 QX 里没有等价物，不要硬凑。

## 2. DNS 泄漏的真正来源：IP 判断要先解析

域名规则（host / host-suffix / 清单）按域名匹配，不需要解析。
但 `geoip, cn, direct`、`FILTER_REGION`、清单里的 ip-cidr 规则
按 IP 匹配：遇到不在域名规则里的未知域名，QX 必须先在本地把
域名解析成 IP 才能判断——这次本地查询就是泄漏，域名暴露给
本地解析器/运营商。

官方 sample.conf（crossutility/Quantumult-X）直接写了修法：
「You can add below host-keyword rule to skip the DNS query for
all the non-matched hosts」。在 `[filter_local]` 的 `final`
之前加域名兜底：

```ini
[filter_local]
host-keyword, ., proxy
final, proxy
```

**inserted-resource=true 不能省**（`qx/remote-not-inserted`）：
官方 sample.conf 在内置 FILTER_REGION/FILTER_LAN 行上写了
`inserted-resource=true`，但注释没有说明语义（证据等级 B）。
社区/审计报告称：未 inserted 的远程资源在本地规则之后求值，
或在「分流匹配优化」下同类规则输给本地 `host-keyword, .,`
兜底——ChinaMaxNoIP 里的直连域名会被代理兜底吞掉，分流
静默失效。官方文档未证实，所以检查器报 warn 不报 error；
生成器给每条 filter_remote 都加 inserted-resource=true。
局域网段交给 FILTER_LAN（同样 inserted），本地手写私网
ip-cidr 与它重复（`qx/filter-lan-redundant`），生成器不再
重复写。

未知域名直接走代理、跳过 IP 判断；IP 规则从此只分类纯 IP
请求。具体的域名直连/拒绝规则必须放在兜底**之前**，否则被
兜底遮住永远命中不了。

**代价说清楚**：未知域名一律走代理。国内小站不在清单里也会
走代理。所以域名清单要够全（ChinaMaxNoIP 覆盖已经很广）。
「防泄漏」和「完整分流」在 QX 上必须二选一，没有两全——想
要 geoip 兜底分流，就接受未知域名本地解析。

## 3. [dns] 配合

```ini
[general]
dns_exclusion_list = *.cmpassport.com, *.jegotrip.com.cn, *.icitymobile.mobi, id6.me
fallback_udp_policy = reject

[dns]
no-system
doh-server = https://223.5.5.5/dns-query, https://1.12.12.12/dns-query
server = /*.apple.com/system
server = /*.icloud.com/system
```

- `no-system`：不混入当前网络的系统 DNS。（设了 doh-server 时
  明文/系统服务器按官方示例会被忽略，但写上更明确。）
- **DoH 必须有引导（bootstrap）**（`qx/dns-bootstrap`）：
  no-system 下如果 DoH 全是域名形式（dns.alidns.com /
  doh.pub），解析 DoH 域名本身没有文档保证的路径，冷启动/
  切网可能死锁或回落明文系统 DNS。官方示例提醒：用
  no-system 时「至少加一个自定义 DNS 服务器如
  server=223.5.5.5」，并给出 IP 形式
  `doh-server = https://223.5.5.5/dns-query`。生成器用
  IP 形式 DoH（223.5.5.5 阿里 + 1.12.12.12 腾讯，端点
  2026-12-15 实测 200 且证书校验通过）；保留域名 DoH 时
  给每个 DoH 域名绑 `server = /dns.alidns.com/223.5.5.5`
  这类 IP 引导也算过关。
- 国内 DoH 解析直连域名，CDN 调度正确；DoH 地址必须写
  `doh-server=`，写成 `server=https://...` 是语法错误
  （`server=` 只接受 IP / IP:port / `/域名/IP`）。
- Apple 域名绑定 system，保推送/passkey。代价是这些查询走
  本地明文 DNS、运营商可见（`qx/apple-system-dns`）；国内
  DoH 通常也返回就近 CDN，去掉绑定是隐私/可靠性取舍，
  改完要验证推送。
- `dns_exclusion_list` 里的域名失去占位 IP（198.18.0.0/15）
  映射、在本地解析——只放银行/运营商认证这类需要真实 IP 的
  具体域名，绝不要写 `*.com` 这类通配。其余域名走占位 IP +
  远端解析，走代理的域名不在本机解析。
- `no-ipv6` 不是防泄漏必需项：它让 AAAA 查询失败，能防 IPv6
  绕过但也关掉 IPv6。有域名兜底时按需取舍——生成器默认
  **保留 IPv6**（不写 no-ipv6），检查器对写与不写都只报
  info 说明取舍（`qx/no-ipv6` / `qx/no-ipv6-absent`），
  不强制关 IPv6。双栈下若实测到 IPv6 绕过再加。
- `server_check_url` 用 https（生成器默认
  `https://cp.cloudflare.com/generate_204`）；http 测速走
  隧道内、本地看不到，但出口明文且周期性小包有模式
  （`qx/server-check-http`，官方示例本身用 http，故 info）。
- Reality 节点行不写 `tls-verification`：官方示例所有
  Reality 行都省略，校验由 reality-base64-pubkey 完成
  （`qx/reality-tls-verification` info）；普通 TLS 节点
  省略等于关校验，必须保留 true。
- **fallback_udp_policy 显式写 reject**
  （`qx/fallback-udp-direct` warn / `qx/fallback-udp-default`
  info，证据等级 B）：官方 sample.conf（v1.0.19+）写明节点
  无法转发的 UDP 默认 reject、绝不直连；设成 direct 会让
  STUN/WebRTC、QUIC、UDP DNS 走真实网络暴露真实 IP。生成器
  在 [general] 显式写 `fallback_udp_policy = reject`，不靠
  默认值——默认值或应用设置变了也不会静默泄漏。没写这行
  只报 info（靠默认），写 direct 报 warn。
- **IPv6 局域网直连**：生成器在 [filter_local] 兜底之前写
  `ip6-cidr, ::1/128, direct`、`ip6-cidr, fe80::/10, direct`、
  `ip6-cidr, fc00::/7, direct`（回环/链路本地/ULA），纯
  IPv6 的 LAN 流量不再落到 final, proxy。IPv6 本身保持
  启用，不写 no-ipv6。
- `udp-relay=true` 把 QUIC/STUN/语音游戏 UDP 封装进 TCP
  隧道：防 UDP 绕过，但 QUIC-over-TCP 可能队头阻塞
  （`qx/udp-relay-quic` info）。不需要 UDP 应用时改
  false，或用官方示例的 `udp_drop_list = QUIC, STUN`
  让浏览器回退 TCP 443。
- 远程清单从 raw.githubusercontent.com 的 master 拉取：
  冷启动/节点掉线时该域名常不可达，先开代理让清单缓存
  成功并确认日志无 404；高敏感场景锁定 commit hash、
  更新前重跑 `scripts/audit_qx_lists.py` 审计内容
  （`qx/remote-list-unpinned` info）。

## 4. 用 ai-proxy-doctor 检查和生成

```bash
# 检查现有 QX 配置（自动识别，也可 --core quantumultx）
ai-proxy-doctor --format agent --lang zh quantumultx.conf

# 从分享链接/订阅生成防泄漏 QX 配置（自验证 0 error 才输出）
ai-proxy-doctor generate --from "vless://..." --core quantumultx \
  --profile split --platform ios -o quantumultx.conf
```

检查覆盖：geosite 误写、geoip/FILTER_REGION 无兜底泄漏、含 IP
规则的远程清单、远程清单未 inserted-resource、DoH 无引导、
兜底遮住规则/兜底直连、final 缺失/直连、no-system 缺失、
DoH 语法错误、明文 DNS、dns_exclusion_list 过宽、策略未定义、
节点 tls-verification 关闭、fallback_udp_policy 直连 UDP 泄漏，
以及 IPv6/Apple-system/QUIC/
清单未锁定等取舍 info。生成器支持
vless/vmess/trojan/shadowsocks 节点（含 Reality）；hysteria2/
tuic 官方 sample 无此协议，生成器会明确拒绝。

## 5. 真机验证步骤

1. 导入配置，先开代理让 filter_remote 清单下载完成（日志里
   无 404）。
2. 打开 https://browserleaks.com/dns 做 DNS 泄漏测试：
   应只看到代理出口侧的解析器，不应出现本地运营商/国内
   解析器（直连域名用国内 DoH 是预期行为，测试用的随机域名
   属未知域名，应走代理在远端解析）。
3. 抽查分流：国内站点直连、境外站点走代理、Apple 服务
   正常、银行/运营商 App 登录正常（dns_exclusion_list）。
4. 若某国内小站走了代理：把它的域名加进 `[filter_local]`
   兜底之前的 host-suffix direct 规则，不要为它恢复 geoip。

## 6. Reality 目标站（dest/SNI）与 OPSEC

Reality 的隐蔽性一半在「偷站合理性」：审查方若对大流量加密
连接做 IP 与 SNI 的 ASN/归属交叉校验，一个云厂商 IP 长期
承载指向异网段站点的 TLS 握手是异常特征。选 dest 目标站
的原则（服务端 dest/serverNames 与客户端 obfs-host 同步改）：

- 与节点同 ASN、同地区（最好同云厂商同区域网段）托管；
- 支持 TLS 1.3 + HTTP/2 + X25519，证书链正常；
- 访问根路径不 301/302 跳转到别的域名；
- 是真实有流量的常规海外业务站，不是冷门小站。

OPSEC：节点 IP + 端口 + SNI 一旦在公开场合出现（提问、
截图、日志），指纹就不再隐蔽——脱敏 UUID/公钥/short-id
不够。要求高时换弹性 IP，至少换端口与伪装域名，并把新
组合只放在自己的配置里。Apple 全量直连同理是取舍：保
App Store/云同步体验，但 Apple 服务 SNI 暴露在本地网络，
境外特性（Private Relay 等）也走不了代理；按隐私优先级
决定是否精简 Apple 直连后缀。
