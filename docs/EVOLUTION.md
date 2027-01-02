# ai-proxy-doctor — evolution plan

> 状态（2027-01-02 v0.99.0 更新）：
> 实际版本 v0.99.0，1,510 测试，注册表 3,499。v0.99.0 做
> HTTP method 文法（三核心）：本机抓包实测 sing-box
> 1.14.10（http transport）与 mihomo 1.19.35（http-opts）
> 把非 token method（GE T、控制字符）原样写进请求行，
> Xray 26.11.9（xhttp uplinkHTTPMethod）与 mihomo
> （xhttp-opts uplink-http-method）能加载但上行请求不发出；
> 此前 doctor 静默放行，现为三个新 warn
> （transport/method-invalid、mihomo/proxy-http-method-invalid、
> xray/xhttp-uplink-method-invalid）。自定义/小写 token
> method 与留空默认值静默。v0.98.0 做
> HTTP header 名/值文法（三核心）：本机 ws 握手抓包实测
> sing-box 1.14.10 / mihomo 1.19.35 / Xray 26.11.9 都会
> 加载非 token 的 header 名（Bad Header）然后在握手里
> 悄悄丢掉，值里的 CR/LF 被改成空格，其他控制字符原样
> 发出；此前 doctor 静默放行，现为六个新 warn
> （transport/mihomo/xray 各 header-name-invalid +
> header-value-invalid，含 sing-box early_data_header_name）。
> 合法 token 名、tab/非 ASCII 值静默；header 值不回显。
> v0.97.0 做
> transport/DoH path 百分号转义文法：sing-box 1.14.10 内核
> 实测拒绝加载带无效转义（/ws%zz）的 ws/http/httpupgrade
> transport path 与 https DNS path，此前 doctor 静默放行，
> 现为新 error transport/path-escape-invalid +
> dns/https-path-escape-invalid；mihomo 1.19.35 与 Xray
> 26.11.9 照样加载同值，新 warn
> mihomo/proxy-path-escape-invalid +
> xray/path-escape-invalid。合法转义与 query string 静默。
> v0.96.3 修 Windows CI 最后一个失败（测试自身 O_BINARY），
> CI 12/13 绿、macOS 3.10 两次被取消，tag/PyPI 仍 hold。
> v0.96.2 修
> CI run 52442134312 的 Windows 3.12/3.13 失败（11/13 绿，
> macOS 全绿）：atomic_write 身份复检在 Windows 不再依赖
> 已弃用且随查询路径变化的 st_ctime_ns（刚替换的文件下次
> 写入误报变更）、模式应用永不用 3.13 Windows 新增的
> os.fchmod（只读备份模式经 fd 应用可破坏写入）、SARIF
> URI 中 rooted drive-relative 路径回退末级文件名（3.13
> ntpath.isabs 判非绝对曾泄漏机器路径）。CI 待重跑，未宣称
> 全绿；tag/PyPI 仍 hold。v0.96.1 修
> 三系统 CI 矩阵首跑（run #13）失败：atomic_write 二进制模式
> 打开（Windows 文本模式 LF/CRLF 翻译损坏字节、--fix=apply
> 误判并发修改）、--fix diff 头改稳定相对 a/<文件名>（macOS
> 长临时路径被凭据遮蔽误伤）、live 二进制信任检查改明确
> POSIX 路径语义；测试脚手架 POSIX 假设（WSL bash 桩、区域
> 编码、POSIX 环境）诚实守卫。CI 矩阵待推送后重跑，未宣称
> 全绿。v0.96.0 做
> Windows 兼容修复（三系统 CI 矩阵首跑 Windows 47 失败）：
> atomic_write 的 utime(fd)/fchmod 跨平台守卫、live 二进制
> 信任检查大小写不敏感、Action 脚本反斜杠路径与 python 回退、
> .gitattributes 锁定 LF；输出锁定 UTF-8/LF（重定向 SARIF
> 不再被区域编码损坏）、Windows 路径语法不再误报、intent
> BOM 兼容；测试套件 POSIX 假设逐项守卫。
> v0.95.0 做
> mihomo REALITY public-key/short-id 形状不合法改 error：
> mihomo 1.19.35 内核实测两种形状都让 mihomo 加载时拒绝
> 整个配置，新增 error 码 proxy-reality-public-key-invalid /
> proxy-reality-short-id-invalid 取代旧 warn 码（旧码弃用、
> 按稳定性冻结保留 severity、major 时移除），convert/
> generate 到 mihomo 拒绝这类节点。v0.94.0 做
> canary 凭据回显修复（F-24）：140 配置 x 14 输出面扫描发现
> 形状不合法的凭据值（mihomo uuid/WG 密钥/reality short-id、
> sing-box reality short_id、Xray reality publicKey/shortId、
> TUIC 用户 UUID 键与 PEM 当路径）原文回显进 finding 文本，
> --fix diff 漏带引号 JSON secret 与 QX reality 字段；全部改
> `<redacted, N chars>`，非凭据拼写（cipher 等）仍引用。
> 扫描另发现 convert/generate 向 mihomo 透传形状不合法的
> reality public-key/short-id——已由 v0.95.0 闭合（见上）。v0.93.0 为审计修复版
> （helium xhigh + 2026-12-25 三方审计仍成立项）：trust 诚实包、
> ci_formats bug 簇、self_validated_only、allow-breaking major 门。
> v0.92.0 做
> benchmark 内核二次评分（run_benchmark.py --kernel，各核心
> 自己的验证器重评记录配置，unavailable 不入分母）+ 反馈
> 闭环修复：二次评分第一次运行就抓到 doctor 放行、sing-box
> 1.14 内核拒绝的配置——旧式 DNS 服务器格式（address 无
> type）与旧式 dns.fakeip 块（1.12 过时、1.14 删除）此前
> 只报 info/完全不报，现为新 error
> dns/legacy-server-format-removed +
> dns/legacy-fakeip-options-removed（1.14.10 内核逐变体
> 实测：无 type 任何 address 形状、dns.fakeip 任何形状、
> typed+address 未知字段，[]/{} 解码省略合法）；旧 info/
> warn 码按稳定性冻结保留 severity 并继续发出。pilot 二次
> 评分：内核 bare 4/6、loop 4/6（QX unavailable），
> doctor-pass/kernel-fail loop 2->0（0.92 重评）。下一候选：
> benchmark 扩容（n>=30、自检对照臂）、v1.0 文档完整性、
> demand validation。v0.91.0 做
> stdlib 确定性全扫：判定不再依赖 Python 版本（3.10-3.13，
> 含 patch 级漂移实测：3fff::/20 分类、0.0.0.0/0 宽网段、
> ::ffff: reserved、b64 excess padding/内嵌 padding、JSON
> NaN/Infinity、Unicode 数字与正则 \d\s\w、urlsplit .port
> 拋錯、排序 tiebreak）。全部归一化为 determinism.py 显式
> 冻结表/文法（IP 分类、b64 tolerant/strict、strict JSON、
> ASCII digits），fetch 策略去掉 is_global backstop 改全显式
> （IPv6 限 2000::/3 + 2001::/23 例外表），静态扫描测试防
> 回归（hash()/set 迭代/locale/datetime/b64decode 直调全禁）。
> 扫描记录 docs/DETERMINISM.md，含刻意非确定性清单
> （secrets 生成、explain 指纹、live 实测）。v0.90.0 做
> SSRF/DNS rebinding 实测+修复（外部审计 F-05）：实测推翻审计
> 推断的一半——订阅拉取原本已 pin 已校验 IP（解析一次）；真缺陷
> 在 live 出口/DoH 按域名直连无解析校验、及 fec0::/10、
> 2001:20::/28、3fff::/20 等特殊网段漏过地址策略（ipaddress
> 分类跨 Python 版本漂移）。修复：显式 CIDR 策略统一三处直连、
> 处处 pin IP、重定向逐跳重校验（live 不跟随）、局域网显式
> opt-in（--allow-private-fetch/--allow-private-endpoints，
> 元数据/链路本地 opt-in 后仍拒绝）。下一候选：agent
> pass-rate benchmark 立项、v1.0 文档完整性。v0.89.0 做
> SARIF 定位/指纹稳定。v0.88.0 做
> 分发可信度（外部审计 2026-12-25 優先級 1+2）：CI 真实
> runner 自測 GitHub Action（uses: ./ 跑 good/bad/SARIF/
> 不存在路径）、trust hashes 覆盖 action.yml+scripts+
> agent-trust.json、文档数字测试守卫（注册表數/示例数/
> 14 引擎口径，修 bad warnings 20->21 與引擎清单漂移）、
> 安装文档改 PyPI 為主（v0.87.0 已发布）。下一候選：
> SARIF 修复（行号/指纹）、SSRF rebinding 实测、agent
> pass-rate benchmark 立项。v0.87.0 做
> HTTP Host 头文法审计（三核心 transport Host/host，
> 内核实测 load-lazy、sing-box 原样上线，警告不报错；
> 带端口/IP/下划线标签合法静默）。v0.86.0 做稳定性冻结
> 机器强制（v1.0 准则 1），v0.85.0/v0.84.0 做 agent 信任
> 清单与证据层。下一候选：v1.0 文档完整性（每条检查双语
> 文档+覆盖率报告+升级指南）、hosted checker/MCP 远程、
> live 实测反馈、客户端矩阵、生成器；下次元审查约
> v0.90。v0.83.0 做
> GitHub Action 包装（action.yml composite，输入只经 env 进
> shell、枚举白名单、路径单 argv 防注入；从 action 自身
> checkout 运行，版本即 pin 的 ref；fail-on never 只抑制
> 发现失败，读不了的配置永远失败），v1.0 分发准则可交付
> 部分完成（PyPI 等维护者账号，不阻塞）。（当时候选中的 ws Host 文法与稳定性冻结已于
> v0.87.0/v0.86.0 完成。）v0.82.0 做
> CI 输出格式（AI-first P4，v1.0 分发准则重新提升，取代
> v0.80.0 元审查的降级）：
> --format sarif 输出 SARIF 2.1.0（检查代码作稳定 ruleId、
> 规则描述去重、partialFingerprints 只由 code+path+序号
> 派生、不含可能引用配置值的消息文本、不冒称
> security-severity），--format github 输出 workflow
> command annotation（按 runner 转义规则，配置值不能注入
> 第二条命令）。读不了的配置维持退出码 2 且 SARIF 可解析
> （failed invocation）；--fix/--json 与 CI 格式冲突时明确
> 报错。格式规则按 GitHub 官方文档核实。v0.81.0 做
> TLS server_name/SNI 主机名文法审计（字面量轨轮换，跨三核心，
> 内核实测 sing-box 1.14.10 / mihomo 1.19.35 / Xray 26.11.9
> 加载 + 本机 TLS 服务器捕获 ClientHello SNI）：三核心都照样
> 加载任意字符串并原样当 SNI 发出（仅尾点被剥除、IP 字面量
> 不发 SNI），粘贴的网址/主机:端口/路径/通配符/空格/空标签/
> 下划线/超长标签/非 ASCII 名此前全部放行、实际对不上证书
> 或虚拟主机（新 warn tls/server-name-not-hostname、
> mihomo/proxy-sni-not-hostname、
> xray/tls-server-name-not-hostname，含 REALITY
> serverName/serverNames）。合法反例不报（普通 FQDN、大写、
> 单尾点、单标签、punycode）；sing-box IP 维持既有 warn 不
> 双报。外部候选复核：mihomo#3284 根因是 nftables 区间末
> 地址 255.255.255.255 令整批被丢，上游已修（sing-tun#37
> 合并），不编码检查；sing-box#4781 仍是启发式、误报风险
> 未消，继续归档待强证据。下一候选：live 实测反馈、客户端
> 矩阵、生成器、下一字面量族、rule-set/http_clients/
> certificate_providers 写错类型（小面）、1.15 稳定后
> ikev2/masque/tailcat 语义；下次元审查约 v0.90。v0.80.0 做
> sing-box endpoint/service 写错类型字段全集（内核实测
> 1.14.10 check，候选字段逐个在每个稳定 endpoint/service
> 类型上探测）：属于同段其他类型的字段（tailscale 上的
> private_key/peers/mtu、wireguard 上的 auth_key/server、
> openvpn-server 上的拨号字段、oom-killer 上的
> listen/secret/detour、usbip-client 上的 listen/provider
> 等）均为严格解码未知字段拒启动（新 error
> endpoint/field-wrong-type、service/field-wrong-type）。
> 此前全部放行。实测共享集不报（endpoint 的
> detour/udp_timeout 与监听/拨号选项子集、除 oom-killer
> 外所有 service 的监听选项）；openvpn-server 拨号字段
> 只报写错类型、不再误诊 dial/*。空列表/空对象省略可
> 加载；beta 类型（ikev2/masque endpoint、已移除 ccm/ocm
> service）与所有稳定类型都不认识的新文档字段名
> （remote_address/block_outside_dns/on_demand）排除不猜。
> 计划元审查（约每 10 版，本版同批）：①下方「Daily
> roadmap」表是 v0.4–v1.0 时代的历史记录，主题大多已以
> 不同版本落地，不再作选題依据——选題以本状态块的轨道/
> backlog 为准，表保留作历史。②AI-first P2（auto-fix）
> 与 P3（MCP）已落地，P4（SARIF/GitHub annotations/
> Action）与 P5（community rule packs）未落地且无使用
> 证据，降级到正确性轨道之后，不再与主题版竞争。③
> sing-box 写错边/写错类型家族至此收官（入站/出站、TLS、
> DNS 服务器、endpoint、service）；剩余同类小面是
> rule-set/http_clients/certificate_providers 写错类型，
> 列为候选但不连续做。下一候选：轮换轨道（外部挖掘
> 待强证据项 sing-box#4781/mihomo#3284、live 实测反馈、
> 客户端矩阵、生成器）、1.15 稳定后 ikev2/masque/tailcat
> 语义、下一字面量族；下次元审查约 v0.90。v0.79.0 做
> sing-box DNS 服务器写错类型字段全集（内核实测 1.14.10
> check，候选字段逐个在每个稳定 DNS 服务器类型上探测）：
> 属于其他类型的字段（local 等类型上的 server/server_port、
> 非 https/h3 的 path/headers、非 fakeip 的 inet*_range、
> hosts/fakeip/tailscale/resolved/openvpn/openconnect 上的
> 拨号字段等）与 strategy/timeout/client_subnet（DNS 规则
> route-options，任何服务器类型都没有）均为严格解码未知
> 字段拒启动（新 error dns/server-field-wrong-type）。此前
> 全部放行。同批修 dhcp 误报（dhcp 根本没有 server 字段，
> 正确配置此前被报缺地址）与 dns-deep 范例 client_subnet
> 位置（移至 dns 顶层，内核可加载）。空列表/空对象省略可
> 加载；ikev2 beta 排除不猜。计划调整：无（下一候选外部
> 挖掘待强证据项 sing-box#4781/mihomo#3284、1.15
> ikev2/masque/tailcat 语义、轮换轨道、下一字面量族；
> 约每 10 版元审查，下次约 v0.80）。v0.78.0 做
> sing-box 入站/出站写错边字段全集（内核实测 1.14.10 check，
> 候选字段逐个在每个入站/出站类型上探测）：出站字段写到入站
> （server/server_port、拨号字段、uuid/username/flow/
> packet_encoding/plugin 等凭据字段）与入站字段写到出站
> （listen/listen_port、udp_timeout、users、handshake、
> fallback、masquerade 等）均为严格解码未知字段拒启动
> （新 error inbound/field-wrong-side、
> outbound/field-wrong-side）。此前全部放行。实测例外不报
> （socks/http/mixed 入站 domain_resolver、shadowsocks/
> shadowtls 入站顶层 password、hysteria/hysteria2 入站
> up/down_mbps+obfs、tuic 入站 congestion_control 等、anytls
> 入站 padding_scheme、hysteria2 出站 brutal_debug/
> bbr_profile）；空列表/空对象省略可加载；未测类型（snell
> 入站、tailcat beta、已移除 dns/wireguard 出站）排除不猜。
> 计划调整：无（下一候选外部挖掘待强证据项
> sing-box#4781/mihomo#3284、1.15 ikev2/masque/tailcat 语义、
> 轮换轨道、下一字面量族；约每 10 版元审查，下次约 v0.80）。
> v0.77.0 做
> sing-box TLS 写错边字段全集（内核实测 1.14.10 check，全部
> 已记录 TLS 字段逐个双边探测）：仅客户端字段写到服务端
> （disable_sni/certificate_public_key_sha256/
> certificate_sha256/utls/fragment/record_fragment/engine）
> 与仅服务端字段写到客户端
> （client_certificate_public_key_sha256/
> client_certificate_sha256/client_authentication/
> certificate_provider/acme/certificate_authority）均为严格
> 解码未知字段拒启动（新 error tls/field-wrong-side），
> Reality 子字段同理（public_key 仅客户端，private_key/
> handshake/max_time_difference 仅服务端，新 error
> tls/reality-field-wrong-side）。此前全部放行或误诊（客户端
> certificate_provider 报未定义、服务端 pin 报长度错），
> 错边时子检查已静默。空列表/空对象被解码器省略可加载，
> false/null/"" 拒启动；v0.75/v0.76 的 ECH/key 写错边码同步
> 空值豁免。计划调整：无（下一候选外部挖掘待强证据项
> sing-box#4781/mihomo#3284、1.15 ikev2/masque/tailcat 语义、
> 轮换轨道、下一字面量族；约每 10 版元审查，下次约 v0.80）。
> v0.76.0 做
> TLS 证书/私钥 PEM 字面量文法审计（字面量轨延续，跨三核心，
> 内核实测 sing-box check 急切解析 + Xray/mihomo load-lazy
> 活握手）：sing-box 内联 certificate/key/client_certificate/
> client_key 无可用 PEM 块拒启动（新 error
> tls/certificate-not-pem、tls/key-not-pem），证书私钥算法族
> 不配对拒启动（tls/cert-key-type-mismatch），key 字段写错边
> 严格解码拒启动（tls/key-field-wrong-side）；Xray/mihomo
> load-lazy 降 warn（各三新码）。此前三核心任意字符串全部
> 放行。
> v0.75.0 做
> ECH config/key 字面量文法审计（字面量轨延续，跨三核心，内核
> 实测 sing-box/Xray/mihomo + load-lazy 面 start-or-refuse）：
> sing-box 客户端 ech.config/服务端 ech.key 必须是单个 PEM 块
> （ECH CONFIGS/ECH KEYS），裸 base64 拒启动（新 error
> tls/ech-config-not-pem、tls/ech-key-not-pem）；服务端 ECH 无
> key 拒启动（tls/ech-key-required）；写错边的字段严格解码拒
> 启动（tls/ech-field-wrong-side）；mihomo ech-opts.config 与
> Xray echServerKeys 只收裸 padded base64，PEM 拒启动（新
> error）；mihomo ech-key 与 Xray echConfigList 为 load-lazy
> 降 warn。此前三核心的信封互相粘贴全部放行。v0.74.0 做
> SS2022 PSK 字面量文法审计（字面量轨延续，跨五核心，内核
> 实测 sing-box/Xray/mihomo/shadowsocks-rust/V2Ray + live
> 握手）：Go 核心只收标准 padded base64（CR/LF 忽略、空格/
> URL 字母表/缺 padding 拒启动）；客户端 aes 冒号链任意段、
> chacha20 冒号链全拒；入站 users/clients 无服务端 PSK 拒
> 启动（新码 inbound/shadowsocks-2022-psk-required、
> xray/ss-2022-psk-required）、sing-box chacha+users 与
> managed+users 拒启动、入站超长密钥能加载但握手失败降
> warn；mihomo proxy 坏密钥 warn 升 error 且查全部链段、
> listener 无凭据 error/坏密钥 load-lazy warn；原生 SS 按
> rust 文法（padding 可选）；V2Ray 不认识 2022 方法新
> error。此前四引擎各用一套宽严不一的解码双向皆错。
> v0.73.0 做
> 32 字节密钥/cert pin 字面量文法审计（字面量轨延续，跨三核心，
> 内核实测）：Reality 密钥 sing-box/Xray privateKey 只收
> raw-url 43、Xray 客户端/mihomo raw 任一字母表；WireGuard
> sing-box/mihomo 只收 std-padded、Xray 出站宽松解码（形状
> warn 新码 xray/wg-key-shape）、入站 any32；cert pin 为
> Go []byte padded base64 任意长度（非 32 字节 warn 新码
> tls/certificate-pin-length）；sing-box WG peer 无
> public_key 能加载，error 降 warn；生成器把 padded/std
> pbk 归一化 raw-url。此前单一宽松解码器双向皆错。v0.72.0 做
> MAC/UUID 字面量文法审计（字面量轨延续，跨三核心，内核实测）：
> sing-box TUN MAC 加载解析（Go ParseMAC + 裸十六进制，
> 连字符/点分/EUI-64 合法、首尾空格拒绝启动），此前冒号-only
> 且 strip、双向皆错；route source_mac/wifi_bssid 与 mihomo
> TUN MAC 为 load-lazy（mihomo 此前未检查，新增两个 warn 码）。
> UUID 三方言：sing-box TUIC 加载解析（google/uuid：标准形/
> 裸 32 位/花括号/urn:uuid:）；Xray id 加载解析（1-30 字节
> 任意串 hash、31-36 字节须 32 位十六进制且连字符只在段
> 边界，此前放行至 64 字符 strip 后、漏报拒绝启动的配置）；
> load-lazy 面（sing-box VLESS/VMess、mihomo proxy uuid、
> Xray TUN guid）只认无歧义编码且不 strip。生成器接受并
> 规范化裸/花括号/urn UUID。计划调整：无（按既定字面量轨
> 候选推进，MAC/UUID load-lazy 面已清）。v0.71.0 做
> 正则字面量文法审计（字面量轨延续，跨三核心）：sing-box/Xray
> 用 Go RE2、mihomo 用 .NET 风格引擎，此前全部用 Python re
> 验证、双向皆错（RE2 拒绝的前瞻/反向引用/占有量词放行，
> RE2 合法的 \Q..\E、\p{...} 误报）；新增共享双方言验证器，
> 补 sing-box DNS domain_regex、process_path_regex、
> package_name_regex 与 inline rule-set 三个 error 码，
> mihomo/rule-regex-invalid 由 warn 升 error（加载即拒实测）。
> v0.70.0 做
> 外部挖掘 + mihomo 域名模式文法审计（字面量軌後輪換軌道）：
> 部分通配符 fake-ip-filter 條目令整個 mihomo 啟動失敗，
> 官方內核 1.19.35 對照實測同一驗證器覆蓋六表面
> （fake-ip-filter 非 rule 模式、兩個 nameserver-policy
> 鍵集、fallback-filter.domain、sniffer skip/force-domain），
> 新增六個 error 碼；hosts 鍵 load-lazy 不查。v0.69.0 做
> 字節大小字面量文法審計。v0.68.0 做
> 带宽字面量真值审计（字面量轨延续）：sing-box 1.14.10 /
> mihomo 1.19.35 官方内核对照实测。sing-box hysteria
> up/down 是整数+单位（十进制、后缀大小写敏感，100M/100 Mb/
> 100 Pbps 合法，100.5 Mbps/100 bps/前导空格加载即拒），
> 裸整数为 B/s，出站有效速度低于 16384 B/s 或为 0 内核
> 拒绝，此前双向皆错；入站带宽字段此前未查，新增
> inbound/hysteria-bandwidth-required、
> inbound/hysteria-bandwidth-invalid、
> inbound/hysteria2-bandwidth-invalid 三码。mihomo 带宽
> 加载惰性维持 warn，单位表补 p/e/KiB 形式。v0.67.0 做
> 端口/端口范围字面量真值审计（字面量轨延续）：sing-box
> 1.14.10 / Xray 26.11.9 / mihomo 1.19.35 官方内核对照
> 实测。sing-box port_range 开放端写法（:3000、4000:、:）
> 与 0 界此前误报，带空格范围与单端口 server_ports 此前
> 漏报（加载即拒）；DNS 规则端口字段此前未查，新增
> dns/port-invalid 与 dns/port-range-invalid 两码。Xray
> 前导零单端口加载即拒（范围界可前导零）、空逗号段合法，
> 此前双向皆错。mihomo 连字符两侧空格与空斜杠段合法，
> 此前误报。反转范围与 mihomo 0/>65535 为加载惰性、永不
> 命中，维持语义错误。v0.66.0 做
> 时长字面量真值审计（字面量轨延续）：sing-box 1.14.10 /
> Xray 26.11.9 官方内核对照实测，Go duration 文法（sing-box
> 另接受 d 单位含复合写法，Xray 不接受）；doctor 此前误报
> 内核合法的 .5s/5.s/+5s（Xray 另有 1m30s/1us/0），又漏报
> 内核拒绝的 30S/带空格/裸数字。共享严格解析器接线三处，
> 注册表不变。v0.65.0 补完
> v0.64.0 未测字面量面（官方内核对照实测）：mihomo 通用
> fmt=cidr 此前仍用 ipaddress，fallback-filter ipcidr、tun
> route-address/inet*-route(-exclude)/inet6-address、sniffer
> skip-*-address 的掩码//08/裸 IP/zone 写法静默放行、实际
> 加载即拒，现接严格文法；sing-box WG endpoint
> address/allowed_ips、tailscale advertise_routes 同理；
> mihomo WG ip 与 sing-box client_subnet 为裸 IP 或前缀
> （后者 zone 亦可）。inet4-address 与 WG allowed-ips 等
> 加载惰性面（-t 连垃圾值都接受、运行时未验证）维持宽松
> 意图检查不收紧。专有码字段的通用码双报已去重（通用码
> 保留注册）。字面量文法审计至此覆盖全部已测表面，后续
> 只在上游新版/新字段时重跑。v0.64.0 做
> CIDR/IP 字面量真值审计（防泄漏轨）：官方内核 sing-box
> 1.14.10 / mihomo 1.19.35 / Xray 26.11.9 占位符配置对照
> 实测，Python ipaddress 接受而 Go 解析器拒绝的字面量
> （掩码写法、/024 前导零、需前缀处的裸 IP、IPv6 zone、
> Xray mapped 前缀 >32）此前 doctor 静默放行、配置实际
> 起不来；新增共享严格字面量解析器按表面实测文法接线
> （route/DNS ip_cidr、fakeip 范围、tun 前缀、mihomo 规则/
> fake-ip-range(6)/route-exclude/lan-allowed/disallowed/
> skip-auth、Xray routing ip），并修复 sing-box inet4_range
> mapped 误报。Xray fakedns ipPool 惰性解析（-test 连垃圾
> 值都接受）只对齐文法、保留意图 error，运行时未验证。
> v0.63.0 结清
> 归档挖掘候选 mihomo ip-version 预解析失效：官方内核
> 1.19.35 对照实测（本地 DNS 双栈答案 + VLESS 出站记录
> XUDP 目标），ip-version ipv6/ipv6-prefer 的 UDP 域名目标
> 在 DOMAIN 规则或 no-resolve 下以 IPv6 发出，有解析型
> GEOIP/IP-CIDR 规则先跑时以 IPv4 发出——规则阶段预解析
> 结果被留作目标、出站跳过自身解析；dns.prefer-ipv6 与
> fake-ip 均不改变。新增 warn 并按可达性/udp 开关/模式
> 收窄防误报，见 CHANGELOG。剩余归档候选：sing-box QUIC
> reject 非 fail-closed、mihomo route-exclude 截断等，仍待
> 更强证据/平台信号。v0.62.0 结清
> 归档挖掘候选 Xray finalmask quicParams brutal 时效性：
> 官方内核 26.11.9 对照实测 brutal 本身可加载，真实缺陷在
> 周边——force-brutal 缺正数 brutalUp 加载即拒（新增 error，
> 含 downloadSettings）、congestion/bbrProfile 大小写与空串
> 误报、brutalUp/Down 带宽解析与内核不一致（kbps/裸数字
> 漏报、空串/tbps/.5 误报）、downloadSettings quicParams
> 从未进入字段检查，见 CHANGELOG。剩余归档候选仍待更强
> 证据/平台信号（sing-box QUIC reject 非 fail-closed、
> mihomo ip-version 预解析、route-exclude 截断等）。
> v0.61.0 完成
> 外部挖掘新批次（sing-box/mihomo/Xray/Hysteria2 近三月
> issue 只读扫描、与注册表及既往挖掘记录去重、占位符配置
> 本地官方内核复现）：Xray dns 字符串端口、MLKEM 密钥段
> 截断、WireGuard remoteDNS 主机名、Vision testseed 零值、
> SS2022 chacha 多用户与 client 密钥长度接线、mihomo
> custom-certificates 拼写静默忽略、rule-set: 节点域名策略
> 启动健康检查绕过、sing-box ws Host 缺失，7 个新代码 +
> 2 处既有代码修复，见 CHANGELOG。未编码候选（sniff 域名
> reject 对 QUIC 非 fail-closed、FakeIP+resolve 域名丢失、
> tcp-only final 与 h3、mihomo ip-version 预解析失效、
> route-exclude 截断、system nameserver+native、redir-host
> +ssh 等）已归档挖掘记录，待更强证据或平台信号。
> v0.60.0 完成
> Shadowsocks/V2Ray 枚举严重度/大小写真值审计
> （shadowsocks-rust 1.25.0 + V2Ray 5.53.0 官方二进制逐值
> 探测，release digest 已核；mtproto 已从当前 V2Ray 移除、
> httpupgrade 被拒、REALITY/flow 等静默忽略改 warn，
> 见 CHANGELOG）。计划元审查（约每 10 版，本次随 v0.60.0）：
> 枚举/类型真值审计已覆盖全部有官方二进制的引擎
> （sing-box/mihomo/Xray/Hysteria2/TUIC/Shadowsocks/V2Ray；
> WireGuard 与原生客户端无官方二进制、维持文档证据），
> 该轨道边际收益已耗尽，降为「上游新版时重跑」；下一优先
> 改为外部挖掘新批次与生成器+内核轮換（本轮生成器全矩阵
> 126 组合 + 9 種节点×3 核心已实测全过官方内核，无缺口，
> 故生成器轨道同样等新证据），sing-box 1.15 稳定后做
> ikev2/masque/tailcat 语义不变。
> 下一候选：归档候选的证据补强（见挖掘记录）；sing-box 1.15
> 稳定后 ikev2/masque/tailcat 语义。上游核实（官方
> 发布页）：sing-box 稳定 1.14.10、1.15 仍 beta（beta.3/4）；
> mihomo 1.19.35；Xray 26.11.9——与本地 A/B 内核一致，无新
> 稳定版，故本轮不刷新客户端 verified_up_to（无新版可刷，
> 硬刷即凑数）。v0.45–v0.53 回顾：intent 漂移误报修复、
> WebRTC 指南、Xray fragment/noises 与 sockopt 内部、mihomo
> listener 碰撞、OpenVPN/OpenConnect 与 USB/IP/OOM service
> 语义——收益主要来自「已识别类型/字段无语义检查」与「误报
> 修复」，不是新增覆盖面。轨道重排（证据驱动）：
> 1. **正确性审计升第一**：类型注册表、严重度校准、误报
>    挖掘——v0.54.0 全类型 kernel 探测即证明静默放行与
>    严重度低估仍存在，这类修复价值高于新检查数量。
> 2. **上游新版兼容**：等 sing-box 1.15 稳定后做 ikev2/
>    masque/tailcat 语义（现只有 beta-only info 标记）；
>    mihomo/Xray 有新版再 diff。
> 3. **外部挖掘**：队列已空，需新一轮挖掘才有候选；挖掘
>    本身不算版本，落地检查才算。
> 4. **防泄漏/协议形态/live/生成器**：边际收益递减中——
>    主要向量已覆盖，新版本须有实测或外部证据，不为凑
>    轨道轮换而加检查。客户端矩阵同理：无上游新版不刷。
> 退役候选：「WebRTC host 候选指南」（v0.48.0 已落地）、
> 「Xray masque/xhttp 内部」（xhttp 已深、masque 等上游
> 形态稳定）、「verified_up_to 定期刷新」（改为事件驱动）。
> 选题优先级不变：真实发现/误报修复 > 上游新版兼容 >
> intent 与生成闭环缺口 > COVERAGE 字段队列。
>
> **维护顺序（2026-12-15 维护者指令）**：9 个核心、42 个客户端
> 按使用量分层维护，顺序从最多人使用的开始——见
> [PRIORITY.md](PRIORITY.md)。每日进化选题先看 Tier 1
> （Xray/sing-box/mihomo/Hysteria2/QX 引擎 + 主流客户端）有无
> 上游新版/新字段/误报，有则优先；Tier 2 维持，Tier 3 只监控。
> 分层每季度重跑数据复核。
>
> **真实发现通道（2026-12-18 维护者指令）**：使用者亲身遇到/修改过
> 且与本项目相关的问题，必须变成验证检查+回归测试。排期上它属于
> Tier 1 语义缺口，优先于 COVERAGE 字段建模队列（真漏报 > 字段
> 形状补齐）；超出代理配置验证范围的家庭网络基础设施问题不硬塞，
> 单独积累、必要时另起项目。v0.31.0 即按此落地第一批。
>
> **Intent 分级生成（2026-12-18 维护者批准，下一生成器阶段）**：
> 背景——专业配置要求本身是 doctor 的资产（双栈 FakeIP 池不用
> fc00::/7、qtype 65、strict-route 等），普通人只会说「防泄漏、
> 国内直连」；doctor 的产品形态是把模糊意图翻译成专业规格再验证，
> 而不是要求用户会说专业 prompt。选择分三级：
> 1. **意图级**（问用户，答得上）：设备/平台、主要用途
>    （浏览/游戏/视频会议）、要不要国内直连、节点信息；
> 2. **规格级**（doctor 内部资产，不问）：FakeIP 池、qtype 65、
>    strict-route、DNS 分流方式——由意图经规则推导；
> 3. **trade-off 级**（问，但用后果语言不问机制）：如「Apple
>    服务走代理推送更稳、国内 Apple 服务变慢，要吗」。
> 原则：形态是 intent 结构化参数 + trade-off 问答，**不是 UI**
> （UI 等分发验证后再说）；凡关掉会泄漏的（如 UDP 经 TUN）不做
> 自由选项、只做警告确认、默认开；定位从验证器扩到也生成可以，
> 但**生成与验证保持证据独立**——检查项来自外部证据（官方文档/
> 实测/外部审计），不许因「generator 不会这样写」而删检查，生成
> 配置全量验证 0 error 才交付；映射用规则推导不用枚举模板，防
> 平台×用途×客户端组合爆炸与模板折叠（2026-12-18 Win/mac 字节
> 相同、TUN 缺失的教训，v0.32.0 已修生成端）。
> 排期：生成器现已有 --platform/--profile 原型参数，intent 层是
> 其上的映射设计，排在 Tier 1 真实发现与 COVERAGE 队列之后、
> 作为下一个生成器阶段整体做（intent 参数 schema → 规则映射 →
> trade-off 问答 → 生成后全量验证），不现在零散加参数，避免与
> 现有参数重叠、映射规则未经设计验证就落地。验收：意图组合
> （平台×用途）生成后 0 error、泄漏相关项默认开且关闭需警告
> 确认、trade-off 问题为后果语言、检查注册表不因生成端能力删减。

One version per day for 30 days, from v0.4.0 to v1.0.0. Each day has one
theme covering one area of sing-box, so that by v1.0.0 every part of a
config — DNS, FakeIP, routing, inbounds, outbounds, TLS, groups, Clash
mode, platform quirks, performance, security, migration — has dedicated
checks, and the tool itself has grown from a checker into a small platform
(explain, diff, auto-fix, reports, i18n, packaging, CI wrapper, rule packs).

Multi-core expansion (v0.6.0): renamed sing-box-doctor -> ai-proxy-doctor,
Xray + mihomo starter engines, core auto-detection; see
[MULTI-CORE-PLAN.md](MULTI-CORE-PLAN.md). Daily versions now interleave
three tracks: AI-first phases, multi-core depth (xray/mihomo check areas,
then Shadowsocks/V2Ray), the config generator
([GENERATOR-PLAN.md](GENERATOR-PLAN.md), next major phase after v0.7.0),
and sing-box themed days.

Already shipped: v0.1.0 (core DNS/FakeIP/route/exposure checks), v0.2.0
(deep outbound/route/DNS/inbound checks, health score, filters), v0.3.0
(Clash Mode cross-engine consistency, see
[clash-mode-design.md](clash-mode-design.md)), v0.4.0 (Day 1: DNS deep
II — rcode/dhcp/hosts, client_subnet, cache flags, rewrite_ttl; see
[dns-deep-design.md](dns-deep-design.md)), v0.4.1–v0.4.4 (hardening,
beginner output, full EN/简体中文), **v0.5.0 (AI-first P1)**, **v0.6.0 (multi-core: rename to ai-proxy-doctor, Xray + mihomo engines)**,
**v0.7.0 (Hysteria2 + TUIC + WireGuard engines, 215 checks total;
generator plan added)**. Next: config generator G1–G2
([GENERATOR-PLAN.md](GENERATOR-PLAN.md)), deepen xray/mihomo, then P2.

## AI-first phases (interleaved, take precedence)

Positioning changed at v0.5.0: primary user is the AI agent writing
configs, humans second. The themed check days below continue — coverage
is the foundation — but the AI-first phases from
[AI-FIRST-PLAN.md](AI-FIRST-PLAN.md) are pulled **earlier** and interleaved
instead of sitting at the end of the roadmap:

| Phase | What | Slots in |
| --- | --- | --- |
| P1 | Agent interface: AGENTS.md, SKILL.md, llms.txt, `--format agent` schema | **Done, v0.5.0** |
| P2 | Auto-fix loop: `--fix --dry-run` diff, `--fix --write` + backup + re-verify, `fixable` flags in agent output | Right after FakeIP deep (was Day 24) |
| P3 | MCP server (stdio, zero-dep JSON-RPC subset) + skill packaging | After P2, before outbound-protocol days |
| P4 | GitHub Action + `--format sarif` / `--format github` annotations | After P3 (was Day 28) |
| P5 | Community rule packs, subscription/airport configs, templates | Rule packs stay late; subscription day (19) unchanged |

Each phase has its own verification gate in AI-FIRST-PLAN.md, on top of
gate G below. If a phase and a themed day compete for the day's slot,
the phase wins.

## Operating rules (every day, no exceptions)

1. **Zero dependencies.** Pure Python 3.10+ standard library, forever.
   A check that needs a third-party package is redesigned or dropped.
2. **Backward-compatible codes.** Finding codes are a public API: never
   rename or remove one; severity changes are called out in the CHANGELOG.
   New checks get new codes.
3. **Verification gate before push.** Full test suite green, every example
   config run and eyeballed, `good-config.json` still 0 errors, README
   (both languages) and CHANGELOG updated in the same commit.
   **Never push untested code** — a missed day is better than a broken
   release; slip the schedule, don't slip the gate.
4. **One batch push per version.** All files for the day go up in a single
   commit/push, not file-by-file.
5. **One test per check, minimum.** Every new check ships with a test that
   trips it and, where sensible, a coherent-config test that stays quiet.
   False positives are bugs: a check that fires on a correct config gets
   fixed or downgraded the same day it is reported.
6. **Heuristic honesty.** Checks state what they assume (like the Clash
   Mode design doc). Where sing-box behaviour is platform- or
   version-dependent, the finding says so instead of asserting.
7. **Examples are documentation.** Each theme adds or extends an example
   config demonstrating both the mistake and the correct shape.

## Daily roadmap (historical, v0.4–v1.0 era)

> Meta-review 2026-12-22 (v0.80.0): this table is kept as
> history only. Most themes shipped under different version
> numbers; topic selection now follows the status block at the
> top of this file (tracks + backlog), not this table.

Gate shorthand: **G** = full test suite green + all examples run +
good-config 0 errors + both READMEs & CHANGELOG updated, then one batch
push. Theme-specific gate additions are listed per day.

| Day | Version | Theme | Deliverables | Verification gate |
| --- | --- | --- | --- | --- |
| 1 | v0.4.0 | DNS deep II | `rcode`/`dhcp`/`hosts` server checks; `client_subnet` leak note; `disable_cache`/`disable_expire` trade-offs; DNS rule `rewrite_ttl` sanity; `independent_cache` per-server overrides | G + DNS fixture configs (legacy + modern) |
| 2 | v0.5.0 | FakeIP deep | `store_fakeip` persistence; FakeIP range vs TUN `address` collision; FakeIP + Global/Direct interplay beyond v0.3; `inet4_range` size vs expected hosts; reverse-mapping + rule-set interplay | G + FakeIP-heavy example |
| 3 | v0.6.0 | Route & rule-sets deep | Logical-rule (`and`/`or`/`invert`) analysis; headless rule-set checks; binary vs source format; `rule_set_ip_cidr_match_source` misuse; dead rule-set definitions (defined, never referenced) | G + logical-rule fixtures |
| 4 | v0.7.0 | Inbounds: TUN | `stack` choice (system/gvisor/mixed) per platform; `endpoint_independent_nat`; `strict_route` per-OS; TUN address vs LAN/FakeIP overlap; `auto_route` + `auto_redirect` combos | G + per-OS TUN examples |
| 5 | v0.8.0 | Inbounds: proxy & redirect | mixed/http/socks auth strength; `tproxy`/`redirect` port & firewall pairing; inbound `sniff` settings; listen-address exposure matrix; `users` duplication | G + exposure matrix tests |
| 6 | v0.9.0 | Outbounds: VLESS/VMess | `flow` validity (Vision requirements); `packet_encoding`; VMess `alter_id` deprecation; `global_padding`; transport (`ws`/`grpc`/`httpupgrade`) header sanity | G + protocol fixtures |
| 7 | v0.10.0 | Outbounds: Trojan/SS/ShadowTLS/AnyTLS | Shadowsocks method strength (deprecated ciphers); plugin options; password length/entropy hints; ShadowTLS version/handshake; AnyTLS padding scheme | G + weak-crypto fixtures |
| 8 | v0.11.0 | Outbounds: Hysteria2/TUIC | Congestion-control settings; obfs password presence; UDP relay mode; `zero_rtt_handshake` replay note; bandwidth (`up_mbps`/`down_mbps`) absurd values | G + QUIC fixtures |
| 9 | v0.12.0 | Endpoints & special outbounds | WireGuard endpoint key format, `allowed_ips` breadth, MTU; SSH outbound host-key checking; deprecated `dns`/`block` outbound migration hints; `direct` detour chains | G + WireGuard example |
| 10 | v0.13.0 | TLS / Reality / uTLS | Reality `public_key`/`short_id` format; uTLS fingerprint values; ALPN mismatch per transport; ECH config presence; certificate pinning fields; `server_name` vs SNI-camouflage plausibility | G + Reality fixtures |
| 11 | v0.14.0 | Selector/urltest groups deep | `interrupt_exist_connections`; urltest `tolerance`/`idle_timeout`; selector default reachability; nested-group cycles; group with a single member; urltest URL choice (plain HTTP probe leak) | G + group-graph tests |
| 12 | v0.15.0 | Clash Mode/API II | `external_ui` exposure; secret strength; mode persistence via `cache_file`; dashboard CORS/`external_controller` TLS; clash_mode in DNS logical rules; mode-switch checklist doc | G + clash fixtures extended |
| 13 | v0.16.0 | Platform: iOS | `enforceRoutes` family (`includeAllNetworks`, `excludeLocalNetworks`); Network Extension memory hints; APNs/Apple-direct split guidance; on-demand rules note; FakeIP + iOS DNS interplay | G + iOS example config |
| 14 | v0.17.0 | Platform: Android | `package_name` rules; per-app proxy / always-on VPN notes; `override_android_vpn`; battery: urltest/sniff cost; Android DNS (Private DNS conflict) | G + Android example |
| 15 | v0.18.0 | Platform: desktop | macOS/Windows/Linux differences: `process_name`/`process_path`, `strict_route` firewall effects, service vs user mode, TUN driver notes, system-proxy leftover detection | G + desktop examples |
| 16 | v0.19.0 | Performance | MTU vs path; sniff timeout & `sniff_override_destination`; multiplex (`smux`/`h2mux`) padding & concurrency; `tcp_fast_open`/`udp_fragment`; urltest probe cost summary | G + perf fixtures |
| 17 | v0.20.0 | Security hardening | Secret-strength scoring; full listen-exposure audit table in output; rule-set/subscription URLs must be HTTPS; config-file permission guidance; `external_controller` + secret rotation note | G + exposure fixtures |
| 18 | v0.21.0 | Deprecation & migration | `--target-version` flag; version-aware checks (legacy DNS `address`, `geosite`/`geoip` fields, old sniff fields, `inet4_address`); migration hints with replacement snippets | G + old-version fixtures per era |
| 19 | v0.22.0 | Subscription/airport configs | Many-node hygiene: duplicate servers, dead-weight groups, converter artefacts (insecure defaults, plaintext DNS injected); name-based selector patterns; node-count vs urltest cost | G + synthetic airport fixture (fake nodes) |
| 20 | v0.23.0 | Multi-node & failover | Single-point-of-failure detection; urltest coverage of critical selectors; fallback ordering; detour-chain depth; Global-mode target resilience | G + failover fixtures |
| 21 | v0.24.0 | Observability & log | Log `output` file growth; level/timestamp guidance; what to enable when debugging DNS vs routing; cache-file stats hints; `--verbose` doctor self-diagnostics | G + log fixtures |
| 22 | v0.25.0 | Explain mode | `--explain <code>` prints rationale, example bad/good snippets, and doc link for every code; generated from a single registry so docs cannot drift from code | G + registry completeness test (every code explainable) |
| 23 | v0.26.0 | Config diff | `--diff old.json new.json`: findings added/fixed, score delta, mode-consistency delta; CI-friendly exit code on new errors | G + diff fixtures |
| 24 | v0.27.0 | Auto-fix (dry-run) | `--fix --dry-run` prints a unified-diff patch for safe mechanical fixes only (leading-dot suffix, missing `default_mode` casing, HTTPS/SVCB reject rule); never writes without explicit `--fix --write` + backup | G + patch golden tests; dry-run is default |
| 25 | v0.28.0 | HTML report | `--format html`: single self-contained file, score, findings grouped by area, no external assets; safe escaping of config-derived strings | G + HTML snapshot/escape tests |
| 26 | v0.29.0 | i18n messages | `--lang en|zh` for finding messages/hints; message catalog keyed by code; English remains canonical; untranslated codes fall back cleanly | G + catalog coverage test |
| 27 | v0.30.0 | PyPI packaging | Build sdist/wheel, `twine check`, pipx smoke test in clean venv; version single-sourcing; release checklist doc; first real PyPI publish | G + clean-venv install & run |
| 28 | v0.31.0 | GitHub Action wrapper | `action.yml` composite action; annotations output (`--format github`); SARIF output for code scanning; example workflow in README | G + action self-test workflow |
| 29 | v0.32.0 | Community rule packs | `--rules pack.json`: user-defined checks (path + condition + code/severity/message) with schema validation; example pack in repo; packs cannot execute code | G + pack schema/negative tests |
| 30 | v1.0.0 | Stabilisation | Code/severity freeze & semver promise; docs completeness pass (every check documented in both READMEs); coverage report; upgrade guide v0.x→1.0; announce | G + full examples audit; zero known false positives on example set |

## After v1.0.0

- Cadence drops to weekly: triage community-reported false positives
  first, then new sing-box release features within two weeks of upstream.
- Candidate themes: sing-box server-side config checks (inbound TLS,
  user management), config generation helpers (split-routing templates),
  editor integration (LSP-lite diagnostics), and a public gallery of
  anonymised real-world configs the doctor has caught leaks in.

## Definition of done (per day)

A day is done when: the version is bumped, the gate passed, the batch push
landed, and the CHANGELOG entry describes user-visible changes. If the
gate fails, the day's work stays local and the schedule slips — the plan
serves the quality bar, not the other way round.
