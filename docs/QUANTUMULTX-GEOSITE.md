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
https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/QuantumultX/ChinaMaxNoIP/ChinaMaxNoIP.list, tag=CN, force-policy=direct, enabled=true
FILTER_LAN, tag=LAN, force-policy=direct, enabled=true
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
ip-cidr, 10.0.0.0/8, direct
ip-cidr, 172.16.0.0/12, direct
ip-cidr, 192.168.0.0/16, direct
ip-cidr, 127.0.0.0/8, direct
host-keyword, ., proxy
final, proxy
```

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

[dns]
no-system
doh-server = https://dns.alidns.com/dns-query, https://doh.pub/dns-query
server = /*.apple.com/system
server = /*.icloud.com/system
```

- `no-system`：不混入当前网络的系统 DNS。（设了 doh-server 时
  明文/系统服务器按官方示例会被忽略，但写上更明确。）
- 国内 DoH 解析直连域名，CDN 调度正确；DoH 地址必须写
  `doh-server=`，写成 `server=https://...` 是语法错误
  （`server=` 只接受 IP / IP:port / `/域名/IP`）。
- Apple 域名绑定 system，保推送/passkey。
- `dns_exclusion_list` 里的域名失去占位 IP（198.18.0.0/15）
  映射、在本地解析——只放银行/运营商认证这类需要真实 IP 的
  具体域名，绝不要写 `*.com` 这类通配。其余域名走占位 IP +
  远端解析，走代理的域名不在本机解析。
- `no-ipv6` 不是防泄漏必需项：它让 AAAA 查询失败，能防 IPv6
  绕过但也关掉 IPv6。有域名兜底时按需取舍。

## 4. 用 ai-proxy-doctor 检查和生成

```bash
# 检查现有 QX 配置（自动识别，也可 --core quantumultx）
ai-proxy-doctor --format agent --lang zh quantumultx.conf

# 从分享链接/订阅生成防泄漏 QX 配置（自验证 0 error 才输出）
ai-proxy-doctor generate --from "vless://..." --core quantumultx \
  --profile split --platform ios -o quantumultx.conf
```

检查覆盖：geosite 误写、geoip/FILTER_REGION 无兜底泄漏、含 IP
规则的远程清单、兜底遮住规则/兜底直连、final 缺失/直连、
no-system 缺失、DoH 语法错误、明文 DNS、dns_exclusion_list
过宽、策略未定义、节点 tls-verification 关闭等。生成器支持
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
