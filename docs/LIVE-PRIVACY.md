# Live 实测隐私说明

`ai-proxy-doctor live` 是**可选**的网络实测：默认静态审计永不碰网络；
live 运行前逐项披露将离开机器的内容，无 `--yes` 需人工确认，
非交互无 `--yes` 直接中止。本文档说明每个端点的运营方、发送内容、
运营方能看到什么，以及如何自托管替代。

## 端点清单

| 用途 | 默认端点 | 运营方 | 发送内容 | 运营方能看到 |
|---|---|---|---|---|
| 出口 IP（`--egress` 才启用） | `https://1.1.1.1/cdn-cgi/trace`，备用 `https://cloudflare.com/cdn-cgi/trace` | Cloudflare（大型网络运营商） | 一个 HTTPS GET，User-Agent `ai-proxy-doctor/<version> live-check`，无 cookie/认证 | 请求来源 IP（即要测的出口 IP）、时间、User-Agent。响应为极简 key=value（ip/loc 等） |
| DNS 受限对比参考解析器（配置无 DoH 且无 `--dns-test-domain` 时） | `https://cloudflare-dns.com/dns-query`、`https://dns.quad9.net/dns-query` | Cloudflare；Quad9（注重隐私的非营利组织） | DoH POST 查询抽查域名（默认 `en.wikipedia.org`）的 A 记录 | 查询域名、来源 IP、时间 |
| DNS 金标准（`--dns-test-domain`） | 你自己的权威服务器 | 你 | 两个随机子域名查询：一个经配置 DNS 路径、一个经系统解析器 | 只有你的权威日志能看到来源解析器 IP；ai-proxy-doctor 看不到日志、不猜测 |
| FakeIP 抽查 | 本地 DNS 入站（你的核心） | 你 | UDP DNS A 查询抽查域名：默认国内 `www.gov.cn`、国外 `en.wikipedia.org`（低追踪选择，可 `--cn-domain/--foreign-domain` 覆盖） | 核心按其规则查询上游时，上游解析器看到该域名 |
| 节点连通性 | 配置中的节点地址 | 节点运营方 | 裸 TCP 连接（TLS 节点加 ClientHello，含 SNI）；不发送任何凭证 | 来源 IP、时间、SNI |

隐私政策（运营方官网）：
- Cloudflare：https://www.cloudflare.com/privacypolicy/
- Quad9：https://www.quad9.net/privacy/policy/

选 Cloudflare trace 的理由：权威运营商、响应数据极简、无账号无
cookie、是浏览器/CDN 调试的常规端点。旧默认 ipify 降为文档中的
备选：需要时用 `--egress-url https://api.ipify.org?format=json`
显式指定，本工具默认不再联系它。

## 永不使用名单

以下第三方泄漏测试站**永不**作为默认或自动端点（它们会收集你的
IP、DNS 解析器、浏览器指纹，且结论不可复核）：

- dnsleaktest.com、browserleaks.com、ipleak.net、whoer.net、
  dnsleak.com、ipqualityscore 类评分站、各类「IP 检测」聚合站。

DNS 泄漏的金标准始终是**你自己域名的权威日志**；参考 DoH 对比
只是受限证据，报告中明确标注。

## 自托管出口端点

最私密的出口查询是问你自己的服务器。任何返回裸 IP 或
`{"ip": "..."}` 或 trace 式 `ip=...` 的 HTTPS 端点都可通过
`--egress-url` 指定，例如在自己的 VPS 上放一个极简页面：

```nginx
location /ip { return 200 "ip=$remote_addr\n"; }
```

然后 `ai-proxy-doctor live config --egress-url https://your.example/ip`。
此时只有你的服务器看到查询。注意端点 URL 不得含凭证。

直连出口/DoH 请求按 SSRF 策略 pin IP：域名只解析一次、每个地址
按显式公网策略校验、只连接已校验 IP（Host/TLS SNI 保持原域名，
无第二次解析可供 DNS rebinding 利用），重定向不跟随。私有/回环/
ULA 端点（如局域网 DoH、自托管局域网出口页）默认拒绝；确属你
控制的局域网端点时显式加 `--allow-private-endpoints`（披露中会
写明），链路本地/云元数据地址 opt-in 后仍拒绝。经本地代理的
出口请求由核心解析域名——那正是对比要测的路径。

## 反馈闭环

live 报告含 `feedback_suggestions`：每条 live 发现映射到
「本应拦住它的静态检查代码 + 生成器档案修复 + 应补的回归样本」。
实测发现静态漏检 → 新增/校准静态检查；实测通过而静态报警 →
校准严重度。方法与节奏见 [ROADMAP-ROBUSTNESS.md](ROADMAP-ROBUSTNESS.md)。
