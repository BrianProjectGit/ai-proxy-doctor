# 防泄漏（Anti-Leak）

ai-proxy-doctor 的防泄漏检查回答一个问题：**这个配置的形态，是否允许流量
绕过你打算的路径**——DNS 查询、IPv6、UDP、直连规则、时间同步等。
检查代码以 `leak/` 为前缀（另有历史代码如 `dns/plaintext`、
`dns/client-subnet-*`、`fakeip/*` 同属这一类，子评分会一并计入）。

## 泄漏向量与检查

| 向量 | 典型形态 | 代表检查 |
|---|---|---|
| DNS 明文/直连 | 明文 UDP/TCP、DoH 直连、final 指向本地解析器、+local 绕路由 | `dns/plaintext-via-direct`、`leak/singbox-dns-final-local`、`leak/xray-dns-plus-local`、`leak/mihomo-fallback-plaintext` |
| DNS bootstrap | DoH 域名先被本地/明文解析、节点域名明文解析 | `leak/singbox-doh-bootstrap-local`、`leak/mihomo-proxy-server-nameserver-plaintext` |
| FakeIP 缺口 | 只覆盖 A 不覆盖 AAAA、HTTPS/SVCB 未拒绝、fake-ip-filter 过宽、未禁用 qtype 65 | `leak/singbox-fakeip-a-only`、`dns/https-svcb-not-rejected`、`leak/mihomo-no-disable-qtype-65`、`leak/mihomo-fake-ip-filter-broad` |
| ECS 位置泄漏 | client_subnet / ecs= / clientIp 把子网告诉上游 | `dns/client-subnet-*`、`leak/mihomo-ecs-param`、`leak/xray-dns-client-ip-ecs` |
| 缓存持久化 | store_dns / store-fake-ip 把域名映射落盘 | `leak/singbox-store-dns-privacy`、`leak/mihomo-store-fake-ip-privacy` |
| IPv6 泄漏 | TUN 无 IPv6 地址、AAAA 真实答案、直连优先 IPv6、Happy Eyeballs 抢跑 | `leak/singbox-tun-ipv4-only`、`leak/singbox-direct-ipv6-preference`、`wireguard/ipv6-leak` |
| UDP 泄漏 | QUIC 加密 SNI 绕域名规则、STUN/WebRTC 暴露真实网卡地址、SOCKS 禁 UDP 回落直连 | `leak/singbox-quic-not-blocked`、`leak/singbox-stun-not-blocked`、`leak/xray-socks-udp-disabled` |
| 过宽直连 | 0.0.0.0/0 直连、53 端口直连、整应用进程直连、TUN 排除大段公网 | `leak/*-direct-catchall*`、`leak/*-port-53-direct`、`leak/*-process-direct`、`leak/singbox-route-exclude-public` |
| 分流不一致 | 只按 GeoIP 分流无 GeoSite/DNS 分流、GEOIP 规则触发解析、DNS 与数据路径国家不一致 | `leak/singbox-geoip-only-split`、`leak/mihomo-geoip-direct-resolves`、`leak/wireguard-split-dns-full` |
| 旁路信号 | NTP 直连、Apple 直连取舍、嗅探改写目标、健康探测明文 | `leak/singbox-ntp-direct`、`leak/singbox-apple-direct-tradeoff`、`leak/xray-sniffing-rewrite-destination` |

## 严重度原则

- **error**：几乎必然泄漏或失效（样本语料零 error 是硬门）。
- **warn**：常见意图下泄漏（如 TUN 无 DNS 劫持、fallback 明文）。
- **info**：刻意取舍也成立的形态（Apple 直连保推送、QUIC 不拦截保性能、
  分流本身）。意图不可知时只提示，不判错。

## 静态能证明什么、不能证明什么

静态分析能证明：**配置允许泄漏**（路径存在）。它不能证明：
你的网络此刻真的在泄漏、运营商是否劫持、系统/浏览器是否绕过核心、
节点出口是否与本地同 NAT。要拿网络证据，用 `ai-proxy-doctor live`
（可选、需确认、披露在先）：权威域名 DNS 法是金标准，出口 IP 对比
与 FakeIP 抽查为辅。见 [LIVE-PRIVACY.md](LIVE-PRIVACY.md) 与
[live-verification.md](live-verification.md)。

## 防泄漏分（子评分）

输出含 `sub_scores.leak`（0–100，越高越安全）：与健康分同权重
（error −15 / warn −5 / info −1），但同一代码只扣一次，避免同一
错误重复出现把分数打零。它衡量的是**配置形态**，不是网络实测结果；
校准方法见 [ROADMAP-ROBUSTNESS.md](ROADMAP-ROBUSTNESS.md)。

## 生成器加固档案

- `--profile anti-leak`：分流 + 严格 DNS（FakeIP、HTTPS/SVCB 拒绝、
  mihomo disable-qtype-65）+ 拒绝 UDP 443/3478。
- `--profile robust`：全局代理 + 同上加固。
生成后自验证 0 error 才输出，子评分随报告给出。
