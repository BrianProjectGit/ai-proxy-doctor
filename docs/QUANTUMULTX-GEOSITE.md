# Quantumult X 没有 geosite：等价做法与 DNS 防泄漏

Quantumult X（QX）没有 geosite 规则类型。写 `geosite, cn, direct`
不会按你以为的方式工作。等价做法分两层：域名清单代替 geosite，
域名兜底规则堵住 IP 判断造成的 DNS 泄漏。

## 1. geosite 的等价物：[filter_remote] 域名清单

`[filter_remote]` 远程规则集加 `force-policy` 就是 geosite 的
等价物。常用映射（blackmatrix7 QuantumultX 格式 `.list`，URL 已
逐个验证可达；清单内容由 blackmatrix7 维护，与 geosite 维护者
不是同一方，所以是「等价」不是「相同」）：

| geosite | QX 清单 | 策略 |
|---|---|---|
| `geosite:cn` / `geosite:geolocation-cn` | ChinaMaxNoIP | direct |
| `geosite:geolocation-!cn` | Global | proxy |
| `geosite:apple` | Apple | direct |
| `geosite:google` | Google | proxy |
| `geosite:youtube` | YouTube | proxy |
| `geosite:netflix` | Netflix | proxy |
| `geosite:telegram` | Telegram | proxy |
| `geosite:microsoft` | Microsoft | direct |
| `geosite:category-ads-all` | Advertising | reject |

```ini
[filter_remote]
https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/QuantumultX/Apple/Apple.list, tag=Apple, force-policy=direct, enabled=true
https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/QuantumultX/ChinaMaxNoIP/ChinaMaxNoIP.list, tag=CN, force-policy=direct, enabled=true
https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/QuantumultX/Global/Global.list, tag=Global, force-policy=proxy, enabled=true
FILTER_LAN, tag=LAN, force-policy=direct, enabled=true
```

关键：国内清单用 **NoIP 版**（ChinaMaxNoIP，纯域名，实测 0 条 IP
规则）。China / ChinaMax 含 ip-cidr 规则（实测 21 / 12557 条），
会触发下面的泄漏机制。Global / Apple 也带少量 IP 规则尾巴，
靠第 2 层的兜底规则处理。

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
