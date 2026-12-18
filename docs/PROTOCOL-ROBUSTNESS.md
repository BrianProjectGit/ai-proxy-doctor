# 协议形态（Protocol Robustness）

ai-proxy-doctor 的协议形态检查回答：**这个节点的线缆形态有多容易被识别、
分类或主动探测**。检查代码以 `robust/` 为前缀。

## 分析模型（公开测量文献）

1. **被动流量分类**：明文 SNI 过滤、QUIC Initial 解密读 SNI、协议指纹、
   全加密流量启发式（USENIX Security 2023：裸 Shadowsocks/VMess 的
   熵外观本身就是检测面，换 AEAD 只解决重放探测）、TLS ClientHello
   指纹、TLS-in-TLS 包长序列分类（USENIX Security 2024：多路复用
   显著降低检出，随机填充单独作用有限）。
2. **主动探测**：对可疑 IP:端口构造握手，看服务端是否像代理一样响应。
   Reality / Hysteria2 masquerade / ShadowTLS 的设计目标就是让外部探测
   看到真站点；形态借用质量（dest 是否真站点、masquerade 是否静态字符串）
   直接决定成败。
3. **残余/IP 阻断**：与配置无关（IP 声誉、ASN、邻居），静态分析看不到，
   本工具不假装能测。
4. **流量分析**：包长、时序、Brutal 式不退让发送。配置只能提示
   「可能产生这种行为」。

## 检查面

| 面 | 代表检查 |
|---|---|
| 裸协议 | `robust/plain-vless-vmess-no-tls`、`robust/vmess-legacy-alterid`、`robust/vmess-security-none`、`robust/ss-non-aead-cipher`、`robust/ss-no-plugin-obfs`、`robust/wireguard-plain-fingerprint` |
| Reality 形态借用 | `robust/reality-dest-ip`、`robust/reality-dest-port-not-443`、`robust/reality-sni-mismatch`、`robust/reality-short-id-empty` |
| TLS 形态 | `robust/tls-min-version-old`、`robust/tls-weak-cipher-suites`、`robust/utls-fingerprint-unusual`、`robust/disable-sni`、`robust/alpn-transport-mismatch`、`robust/ech-query-plaintext-dns` |
| 传输形态 | `robust/ws-path-root`、`robust/grpc-service-name-default`、`robust/cdn-host-mismatch`、`robust/xray-kcp-no-header-obfs`、`robust/xray-quic-security-none`、`robust/multiplex-no-padding` |
| QUIC 类 | `robust/hysteria2-no-obfs`、`robust/hysteria2-no-masquerade`、`robust/hysteria2-masquerade-weak`、`robust/hysteria2-no-port-hopping`、`robust/hysteria2-brutal-fixed-bandwidth`、`robust/tuic-zero-rtt` |
| 凭证与端口 | `robust/trojan-weak-password`、`robust/unusual-port-tls`、`robust/wireguard-default-port`、`robust/wireguard-no-preshared-key`、`robust/shadowtls-old-version`、`robust/xray-fragment-weak-params` |

## 诚实边界

- 静态检查只能指出「配置形态与已知检测面重合」，**不能证明会被阻断，
  更不能证明不会被阻断**。网络策略是动态的：名单、阈值、IP 声誉都在变。
- uTLS 不是银弹：sing-box 官方文档标注 Not Recommended（多次被发现
  指纹漏洞，真浏览器是 BoringSSL/NSS，只抄 ClientHello 结构复制不了
  实现行为）。本工具只提示不寻常的指纹选择，不推荐迷信拟态。
- ECH 本身可被识别/丢弃；域名前置已被主流 CDN 关闭，SNI≠Host 现在
  多半是异常信号而非形态借用手段（`robust/cdn-host-mismatch`）。
- fragment 只对付明文包匹配类简单流量分类（sing-box/Xray 官方定位），
  不是协议形态主力；参数太弱时本工具提示无效。

## 协议形态分（子评分）

`sub_scores.robustness`（0–100，越高形态越接近常见流量）：同健康分权重、
同代码只扣一次。它是**形态评分**，不是「连通概率」。校准与前沿
跟踪见 [ROADMAP-ROBUSTNESS.md](ROADMAP-ROBUSTNESS.md)。

## 生成器

`--profile robust` 生成全局代理 + QUIC/STUN 拒绝 + 严格 DNS 的
配置并自验证；节点本身的协议形态（Reality/Hysteria2 等）由你的
节点链接决定，生成器不会把裸协议包装成安全协议——检测会如实报告。
