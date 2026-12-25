"""Anti-leak + protocol-robustness semantic checks (docs/ANTI-LEAK.md,
docs/PROTOCOL-ROBUSTNESS.md).

These checks look at *combinations* the field-level checks cannot see:
whether DNS/IPv6/UDP paths can escape the intended route, and whether
the wire shape of a node is easy to fingerprint or actively probe.
Severity policy: error only for near-certain leak/breakage, warn for
likely exposure, info for trade-offs a user may accept on purpose
(split routing, Apple direct, plain WireGuard).  Static analysis can
prove a config *allows* a leak; only live verification can prove one
happened.  Details must never contain secrets.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .determinism import is_ascii_digits, is_private_ip

# code -> (severity, title, zh_title, problem, zh_problem, fix, zh_fix, example)
DEFS: dict[str, tuple[str, str, str, str, str, str, str, str]] = {}


def _def(code, sev, title, ztitle, problem, zproblem, fix, zfix, example=""):
    DEFS[code] = (sev, title, ztitle, problem, zproblem, fix, zfix, example)


# --------------------------------------------------------------------------- #
# sing-box anti-leak
# --------------------------------------------------------------------------- #
_def("leak/singbox-tun-no-dns-hijack", "warn",
     "TUN mode but DNS is not hijacked into sing-box",
     "TUN 模式但 DNS 没有被劫持进 sing-box",
     "A TUN inbound takes over traffic, but no route rule hijacks DNS "
     "(action hijack-dns). Apps that use their own resolver or a "
     "hard-coded DNS server can send queries outside your DNS policy, "
     "leaking every domain you visit to that resolver.",
     "TUN 入站接管了流量，但没有 hijack-dns 路由规则。使用自带解析器"
     "或写死 DNS 服务器的应用可以绕过你的 DNS 策略，把访问的域名"
     "泄漏给那个解析器。",
     "Add sniff + hijack-dns rules at the top of route.rules.",
     "在 route.rules 最前面加 sniff + hijack-dns 规则。",
     '{ "action": "sniff" }\n{ "protocol": "dns", "action": "hijack-dns" }')
_def("leak/singbox-tun-ipv4-only", "warn",
     "TUN has no IPv6 address (IPv6 can bypass the tunnel)",
     "TUN 没有 IPv6 地址（IPv6 可能绕过隧道）",
     "The TUN inbound only defines an IPv4 address. On a network with "
     "native IPv6, IPv6 traffic may keep using the real interface and "
     "your real IPv6 address, bypassing split routing entirely.",
     "TUN 入站只定义了 IPv4 地址。在有原生 IPv6 的网络上，IPv6 流量"
     "可能继续走真实网卡和你的真实 IPv6 地址，完全绕过分流。",
     "Add an IPv6 TUN address (e.g. fdfe:dcba:9876::1/126) and a "
     "FakeIP inet6_range, or explicitly reject AAAA if you do not "
     "want IPv6 at all.",
     "给 TUN 加 IPv6 地址（如 fdfe:dcba:9876::1/126）和 FakeIP 的 "
     "inet6_range；若完全不用 IPv6，就明确拒绝 AAAA 查询。",
     '"address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"]')
_def("leak/singbox-route-exclude-public", "warn",
     "TUN excludes a large public range from the tunnel",
     "TUN 把一大段公网地址排除在隧道外",
     "route_exclude_address contains a broad public range. Everything "
     "in that range bypasses sing-box completely: no split routing, "
     "no DNS policy, real IP visible. Exclusions should be LAN/APNs "
     "sized, not internet sized.",
     "route_exclude_address 包含一大段公网范围。这一段的所有流量都"
     "完全绕过 sing-box：没有分流、没有 DNS 策略、真实 IP 可见。"
     "排除范围应该是局域网/APNs 量级，不是互联网量级。",
     "Narrow route_exclude_address to private/LAN ranges and specific "
     "service ranges (e.g. 17.0.0.0/8 for APNs).",
     "把 route_exclude_address 缩小到内网/局域网范围和具体服务范围"
     "（如 APNs 的 17.0.0.0/8）。",
     '"route_exclude_address": ["10.0.0.0/8", "192.168.0.0/16"]')
_def("leak/singbox-direct-catchall-rule", "warn",
     "A rule sends (almost) everything direct",
     "有一条规则把（几乎）所有流量直连",
     "A route rule matches 0.0.0.0/0 or ::/0 and sends it direct. "
     "Unless it sits after every proxy rule on purpose, this quietly "
     "turns the proxy off for most traffic while the config still "
     "looks like it proxies.",
     "一条路由规则匹配 0.0.0.0/0 或 ::/0 并直连。除非它故意放在所有"
     "代理规则之后，否则它会悄悄关掉大部分流量的代理，而配置看起来"
     "还在代理。",
     "Remove the catch-all direct rule, or narrow it to the ranges "
     "that really must go direct.",
     "删除这条全直连规则，或把它缩小到真正必须直连的范围。",
     '{ "ip_cidr": ["192.168.0.0/16"], "outbound": "direct" }')
_def("leak/singbox-quic-not-blocked", "info",
     "QUIC (UDP 443) is not blocked or handled explicitly",
     "QUIC（UDP 443）没有被明确拦截或处理",
     "With TUN, QUIC traffic enters the tunnel, but its SNI is "
     "encrypted, so domain rules cannot see where it goes; it is "
     "routed by IP only and can take a different path than the same "
     "site over TCP. Many hardened setups reject UDP 443 so browsers "
     "fall back to TCP where domain rules apply.",
     "有 TUN 时 QUIC 流量会进隧道，但它的 SNI 是加密的，域名规则看"
     "不到去向，只能按 IP 路由，可能和同一网站的 TCP 走不同路径。"
     "很多加固配置会拒绝 UDP 443，让浏览器回退到 TCP，域名规则才"
     "生效。",
     "Optionally add a reject rule for UDP port 443 (protocol quic) "
     "before other rules; keep it if you need QUIC performance.",
     "可选：在其他规则前加一条拒绝 UDP 443（protocol quic）的规则；"
     "若需要 QUIC 性能可以保留。",
     '{ "network": "udp", "port": 443, "action": "reject" }')
_def("leak/singbox-stun-not-blocked", "info",
     "STUN/WebRTC ports are not blocked (real IP can be revealed)",
     "STUN/WebRTC 端口没有拦截（真实 IP 可能暴露）",
     "WebRTC uses STUN (UDP 3478/5349) to discover the address other "
     "peers should connect to. If STUN answers with your real "
     "interface address, websites can learn it even while normal "
     "traffic is proxied. TUN usually captures it, but split/direct "
     "rules can let it out.",
     "WebRTC 用 STUN（UDP 3478/5349）探测对端应连接的地址。如果 "
     "STUN 回答的是你的真实网卡地址，网站就能知道它，哪怕普通流量"
     "走了代理。TUN 通常能捕获它，但分流/直连规则可能放它出去。",
     "Reject UDP 3478/5349, or make sure no direct rule can match "
     "STUN traffic; test with a WebRTC leak page you trust.",
     "拒绝 UDP 3478/5349，或确保没有直连规则能匹配 STUN 流量；"
     "用你信任的 WebRTC 泄漏页面实测。",
     '{ "network": "udp", "port": [3478, 5349], "action": "reject" }')
_def("leak/singbox-doh-bootstrap-local", "warn",
     "DoH server name is resolved by local/plaintext DNS first",
     "DoH 服务器域名先被本地/明文 DNS 解析",
     "An HTTPS DNS server is given by domain name, and the resolver "
     "used to bootstrap it (default_domain_resolver) is a local, "
     "DHCP or plaintext server. The very first lookup leaks to the "
     "local network and can be poisoned to point DoH at a fake "
     "server.",
     "HTTPS DNS 服务器用域名给出，而引导解析它的解析器"
     "（default_domain_resolver）是本地、DHCP 或明文服务器。第一次"
     "查询就泄漏给本地网络，还可能被污染，把 DoH 指向假服务器。",
     "Use an IP literal for the DoH server (e.g. 1.1.1.1) with "
     "tls.server_name set, or bootstrap via a trusted encrypted "
     "resolver.",
     "DoH 服务器用 IP 字面量（如 1.1.1.1）并设置 tls.server_name，"
     "或用可信的加密解析器引导。",
     '{ "type": "https", "tag": "dns-remote", "server": "1.1.1.1",\n'
     '  "detour": "proxy" }')
_def("leak/singbox-store-dns-privacy", "info",
     "DNS answers are persisted across restarts (store_dns)",
     "DNS 答案跨重启持久化（store_dns）",
     "cache_file.store_dns keeps resolved answers on disk across "
     "restarts and network changes. That is a browsing-history-like "
     "artifact on the device, and stale answers from another network "
     "can misroute or leak after you move.",
     "cache_file.store_dns 把解析答案存在磁盘上，跨重启、跨网络保留。"
     "这在设备上留下了类似浏览记录的东西，而且换网络后旧答案可能"
     "导致误路由或泄漏。",
     "Keep store_fakeip if you need stable FakeIP, but consider "
     "turning store_dns off unless you measured a benefit.",
     "需要稳定 FakeIP 可以保留 store_fakeip，但建议关掉 store_dns，"
     "除非你实测过它的好处。",
     '"cache_file": { "enabled": true, "store_fakeip": true }')
_def("leak/singbox-ntp-direct", "info",
     "NTP time sync goes direct",
     "NTP 时间同步走直连",
     "The built-in NTP client detours direct. Time servers see your "
     "real IP and query timing; on some networks NTP is also used "
     "for captive-portal detection. It is a small but real signal "
     "outside the proxy.",
     "内置 NTP 客户端走直连。时间服务器能看到你的真实 IP 和查询"
     "时机；有些网络还用 NTP 做强制门户探测。这是代理之外一个小"
     "但真实的信号。",
     "Detour NTP through the proxy, or disable it if the OS clock "
     "is already synced.",
     "让 NTP 经代理出站，或在系统时钟已同步时关掉它。",
     '"ntp": { "enabled": true, "server": "time.apple.com",\n'
     '  "detour": "proxy" }')
_def("leak/singbox-direct-ipv6-preference", "info",
     "Direct outbound prefers IPv6",
     "直连出口优先 IPv6",
     "The direct outbound is set to prefer or force IPv6. Direct "
     "traffic then exposes your real IPv6 address (often stable and "
     "identifying) even when IPv4 traffic is proxied or split.",
     "直连出口被设为优先或强制 IPv6。直连流量会暴露你的真实 IPv6 "
     "地址（通常稳定且可识别），哪怕 IPv4 流量走了代理或分流。",
     "Prefer IPv4 on the direct outbound unless you deliberately "
     "want native IPv6 direct.",
     "除非你故意要原生 IPv6 直连，否则直连出口优先 IPv4。",
     '{ "type": "direct", "tag": "direct",\n'
     '  "domain_resolver": { "server": "dns-local",\n'
     '    "strategy": "prefer_ipv4" } }')
_def("leak/singbox-dns-ipv6-strategy", "info",
     "DNS strategy prefers IPv6 answers",
     "DNS 策略优先 IPv6 答案",
     "dns.strategy prefers IPv6. Combined with split routing, apps "
     "may race AAAA answers over the real interface (Happy Eyeballs) "
     "before FakeIP/IPv4 rules apply.",
     "dns.strategy 优先 IPv6。配合分流时，应用可能用 Happy Eyeballs "
     "抢先走真实网卡的 AAAA 答案，赶在 FakeIP/IPv4 规则之前。",
     "Use prefer_ipv4 with FakeIP split routing, or make sure IPv6 "
     "is fully captured by TUN.",
     "FakeIP 分流时用 prefer_ipv4，或确保 IPv6 被 TUN 完全捕获。",
     '"strategy": "prefer_ipv4"')
_def("leak/singbox-apple-direct-tradeoff", "info",
     "Apple domains go direct (needed for push, visible to ISP)",
     "Apple 域名直连（推送需要，但运营商可见）",
     "Apple/iCloud suffixes are routed direct. That is usually "
     "required for APNs/passkey pushes to work, but the local "
     "network sees Apple service connections and timing from your "
     "real IP. This is a deliberate trade-off, not a bug.",
     "Apple/iCloud 后缀被直连。这通常是 APNs/通行密钥推送正常工作"
     "所必需的，但本地网络能看到来自你真实 IP 的 Apple 服务连接和"
     "时机。这是刻意的取舍，不是错误。",
     "Keep it if push reliability matters; narrow the suffix list "
     "to what you actually use.",
     "若推送可靠性重要就保留；把后缀列表缩小到你实际用到的。",
     '"domain_suffix": ["apple.com", "icloud.com"]')
_def("leak/singbox-tun-exclude-defeats-apple-proxy", "warn",
     "TUN exclusion contradicts the Apple proxy rule (intent conflict)",
     "TUN 排除与 Apple 代理规则互相矛盾（意图冲突）",
     "The TUN inbound excludes 17.0.0.0/8 (or a wider range covering "
     "it) at the IP layer, while a route rule sends apple.com/"
     "icloud.com (or geosite-apple) to a proxy outbound. Excluded "
     "traffic never enters the tunnel, so the proxy rule can never "
     "apply to Apple addresses in that range: those connections go "
     "direct with your real IP, whatever the rule says. This is a "
     "consistency check, not a recommendation to proxy Apple -- "
     "Apple direct is a sensible default for most setups. Either "
     "side may be the intended one; they just cannot both hold.",
     "TUN 入站在 IP 层排除了 17.0.0.0/8（或覆盖它的更宽范围），但"
     "路由规则又把 apple.com/icloud.com（或 geosite-apple）送到代理"
     "出口。被排除的流量根本不进隧道，代理规则对该范围内的 Apple "
     "地址永远不会生效：那些连接会带着真实 IP 直连，不管规则怎么写。"
     "这是意图一致性检查，不是推荐 Apple 走代理——对多数配置，Apple "
     "直连是合理默认。两边都可能是本意，只是不能同时成立。",
     "Make the two agree, either way: change the Apple rule to "
     "direct and keep the exclusion, or -- only if you deliberately "
     "proxy Apple (e.g. account region) -- remove 17.0.0.0/8 from "
     "route_exclude_address. Decide by your situation; neither "
     "direction is forced.",
     "让两者一致，任一方向都可以：把 Apple 规则改直连并保留排除；"
     "或——仅当你刻意让 Apple 走代理（如账号地区原因）——把 "
     "17.0.0.0/8 从 route_exclude_address 去掉。按你的情况决定，"
     "不强制任一方向。",
     '"route_exclude_address": ["10.0.0.0/8", "192.168.0.0/16"]\n'
     '{ "domain": ["cable.auth.com", "push.apple.com"],\n'
     '  "outbound": "direct" }\n'
     '{ "domain_suffix": ["apple.com", "icloud.com"],\n'
     '  "outbound": "proxy" }')
_def("leak/singbox-apple-auth-no-direct-exception", "info",
     "Optional: Apple proxied, cable.auth.com has no direct exception",
     "可选提示：Apple 走代理，cable.auth.com 没有直连例外",
     "Optional guidance, only relevant if you deliberately proxy "
     "Apple (e.g. account region); Apple direct is a sensible "
     "default and needs none of this. Apple/iCloud suffixes are "
     "proxied, but cable.auth.com is not "
     "routed direct before that rule (or is explicitly proxied). "
     "Evidence grade: observational, from device-tested split "
     "setups, not an Apple-documented guarantee -- in those setups "
     "Apple ID / passkey authentication prompts fail or stall when "
     "this host is proxied, while the rest of Apple works proxied. "
     "Decide by your situation: if sign-in prompts already work, "
     "ignore this; if they stall, the direct exception is the "
     "first thing to try.",
     "可选提示，仅当你刻意让 Apple 走代理（如账号地区原因）时相关；"
     "Apple 直连是合理默认，不需要这些。Apple/iCloud 后缀走代理，但 "
     "cable.auth.com 没有在该规则之前"
     "直连（或被明确代理）。证据等级：观察性结论，来自真机验证的分流"
     "配置，不是 Apple 官方文档保证——在那些配置里，这个域名走代理时"
     "Apple ID / 通行密钥认证弹窗会失败或卡住，而 Apple 其余服务走"
     "代理正常。按你的情况决定：登录弹窗一直正常就忽略；若弹窗卡住，"
     "直连例外是第一个值得试的调整。",
     "Optional: if auth prompts stall, try a direct rule for "
     "cable.auth.com before the Apple proxy rule. Not required if "
     "sign-in already works.",
     "可选：若认证弹窗卡住，可试在 Apple 代理规则之前加一条 "
     "cable.auth.com 直连规则。登录已正常则不需要。",
     '{ "domain": ["cable.auth.com"], "outbound": "direct" }\n'
     '{ "domain_suffix": ["apple.com", "icloud.com"],\n'
     '  "outbound": "proxy" }')
_def("leak/singbox-apple-cable-ua5v-not-proxy", "info",
     "Optional: Apple proxied but cable.ua5v.com does not",
     "可选提示：Apple 走代理，但 cable.ua5v.com 不走代理",
     "Optional guidance, only relevant if you deliberately proxy "
     "Apple (e.g. account region); Apple direct is a sensible "
     "default and needs none of this. Apple/iCloud suffixes are "
     "proxied, but cable.ua5v.com ends up "
     "direct. Evidence grade: observational, from the same "
     "device-tested split pattern as the cable.auth.com exception "
     "(auth direct, this host proxied, rest of Apple proxied), not "
     "an Apple-documented requirement. It is not covered by an "
     "apple.com suffix rule, so it silently follows the final "
     "outbound instead. Decide by your situation; nothing here is "
     "forced.",
     "可选提示，仅当你刻意让 Apple 走代理（如账号地区原因）时相关；"
     "Apple 直连是合理默认，不需要这些。Apple/iCloud 后缀走代理，但 "
     "cable.ua5v.com 最终直连。证据等级："
     "观察性结论，来自与 cable.auth.com 例外相同的真机验证分流模式"
     "（认证直连、这个域名走代理、Apple 其余走代理），不是 Apple "
     "官方文档要求。它不被 apple.com 后缀规则覆盖，所以会悄悄跟随"
     "默认出口。按你的情况决定，这里不强制任何做法。",
     "Optional: if you follow that split pattern, add a proxy "
     "rule for cable.ua5v.com before the Apple rule. Skip it if "
     "your current setup works.",
     "可选：若你采用那个分流模式，可在 Apple 规则之前加一条 "
     "cable.ua5v.com 代理规则。当前配置正常则跳过。",
     '{ "domain": ["cable.ua5v.com"], "outbound": "proxy" }\n'
     '{ "domain_suffix": ["apple.com", "icloud.com"],\n'
     '  "outbound": "proxy" }')
_def("leak/singbox-apple-push-proxy-risk", "info",
     "Optional: APNs (push.apple.com) is routed through the proxy",
     "可选提示：APNs（push.apple.com）被路由经代理",
     "Optional guidance, decide by your push needs and account "
     "region; Apple direct is a sensible default and needs none "
     "of this. push.apple.com effectively routes to a proxy "
     "outbound (an "
     "explicit push rule, or an apple.com/geosite-apple proxy rule "
     "with no earlier direct exception, and no 17.0.0.0/8 TUN "
     "exclusion bypassing it). Evidence grade: observational -- "
     "APNs is a long-lived connection (port 5223, 443 fallback) "
     "that commonly delays, drops or fails to re-register behind "
     "proxies, so notifications and passkey prompts arrive late or "
     "not at all. If notifications already arrive promptly, "
     "ignore this; if they lag, a direct push exception is the "
     "first thing to try. Nothing here is forced.",
     "可选提示，按你的推送需求和账号地区决定；Apple 直连是合理默认，"
     "不需要这些。push.apple.com 实际被路由到代理出口（明确的推送"
     "规则，或没有"
     "更早直连例外的 apple.com/geosite-apple 代理规则，且没有 "
     "17.0.0.0/8 TUN 排除让它绕过）。证据等级：观察性结论——APNs "
     "是长连接（5223 端口，443 回退），经代理时常见延迟、掉线或重新"
     "注册失败，通知和通行密钥弹窗会迟到或不到。若通知一直及时到达，"
     "忽略即可；若经常延迟，推送直连例外是第一个值得试的调整。"
     "这里不强制任何做法。",
     "Optional: if push lags, try routing push.apple.com direct "
     "before the Apple proxy rule. Not required if notifications "
     "already arrive promptly.",
     "可选：若推送延迟，可试在 Apple 代理规则之前把 "
     "push.apple.com 直连。通知已及时到达则不需要。",
     '{ "domain": ["push.apple.com", "cable.auth.com"],\n'
     '  "outbound": "direct" }\n'
     '{ "domain_suffix": ["apple.com", "icloud.com"],\n'
     '  "outbound": "proxy" }')
_def("leak/singbox-dns-bootstrap-resolver-unsafe", "warn",
     "Encrypted DNS hostname bootstrap resolver cannot/should not "
     "resolve it",
     "加密 DNS 域名引导解析器无法/不应解析它",
     "An encrypted DNS server is given by domain name, and the "
     "resolver meant to resolve that hostname first is unusable or "
     "unsafe: it points at itself (or a cycle of domain-named "
     "encrypted servers), at a fakeip/rcode/hosts server that "
     "cannot answer real names, or -- via a per-server "
     "domain_resolver -- at a local/plaintext server. The DoH/DoT "
     "hostname then deadlocks, falls back to the system resolver "
     "in plaintext, or is poisonable before encryption starts. "
     "(A missing resolver and a plaintext default_domain_resolver "
     "are reported by their own checks; this is the remaining "
     "gap.)",
     "加密 DNS 服务器用域名给出，而负责先解析该域名的解析器不可用或"
     "不安全：它指向自己（或一圈互相指向的域名型加密服务器）、指向"
     "无法回答真实域名的 fakeip/rcode/hosts 服务器，或经 per-server "
     "domain_resolver 指向本地/明文服务器。DoH/DoT 域名于是死锁、"
     "明文回落到系统解析器，或在加密开始前就可被污染。（完全没有"
     "解析器、以及明文 default_domain_resolver 已有各自的检查；这是"
     "剩下的缺口。）",
     "Use an IP literal for the encrypted DNS server with "
     "tls.server_name set, or point domain_resolver at an "
     "IP-addressed encrypted resolver that does not depend on "
     "this server.",
     "加密 DNS 服务器用 IP 字面量并设置 tls.server_name，或把 "
     "domain_resolver 指向一个用 IP 地址、且不依赖本服务器的加密"
     "解析器。",
     '{ "type": "https", "tag": "dns-remote", "server": "1.1.1.1",\n'
     '  "detour": "proxy",\n'
     '  "tls": { "enabled": true,\n'
     '           "server_name": "cloudflare-dns.com" } }')
_def("leak/singbox-process-direct", "info",
     "Whole apps are routed direct by process rule",
     "有应用被进程规则整包直连",
     "A process_name/process_path rule sends an entire app direct. "
     "Everything that app does -- including embedded web views, "
     "trackers and its own DNS -- bypasses the proxy, which is easy "
     "to forget later.",
     "一条 process_name/process_path 规则把整个应用直连。这个应用的"
     "一切流量——包括内嵌网页、追踪器和它自己的 DNS——都绕过代理，"
     "之后很容易忘记。",
     "Keep process-direct rules minimal and documented; prefer "
     "domain rules where possible.",
     "进程直连规则尽量少并记清楚；能用域名规则就用域名规则。",
     '{ "process_name": ["bank-app"], "outbound": "direct" }')
_def("leak/singbox-geoip-only-split", "info",
     "Split routing by GeoIP only, no GeoSite/DNS split",
     "只按 GeoIP 分流，没有 GeoSite/DNS 分流",
     "China traffic is split by geoip rules but there is no matching "
     "geosite/DNS split. Domains are resolved first (possibly by a "
     "foreign resolver, leaking the query), and CDN IPs often land "
     "in the wrong country bucket.",
     "国内流量按 geoip 规则分流，但没有配套的 geosite/DNS 分流。"
     "域名先被解析（可能经国外解析器，泄漏查询），而且 CDN 的 IP "
     "经常落进错误的国家桶。",
     "Pair geoip-cn direct with geosite-cn DNS + route rules so "
     "domains are classified before resolution.",
     "把 geoip-cn 直连和 geosite-cn 的 DNS+路由规则配对，让域名在"
     "解析前先分类。",
     '{ "rule_set": ["geosite-cn", "geoip-cn"], "outbound": "direct" }')
_def("leak/singbox-fakeip-a-only", "warn",
     "FakeIP rule only covers A queries, AAAA escapes",
     "FakeIP 规则只覆盖 A 查询，AAAA 会逃逸",
     "The FakeIP DNS rule matches query_type A but not AAAA. IPv6 "
     "lookups then fall through to a real resolver, returning real "
     "IPv6 addresses that bypass FakeIP routing.",
     "FakeIP 的 DNS 规则只匹配 A 查询，不匹配 AAAA。IPv6 查询会落到"
     "真实解析器，返回绕过 FakeIP 路由的真实 IPv6 地址。",
     "Match both A and AAAA in the FakeIP rule (and reject AAAA "
     "where you force IPv4).",
     "FakeIP 规则同时匹配 A 和 AAAA（强制 IPv4 处拒绝 AAAA）。",
     '{ "query_type": ["A", "AAAA"], "server": "dns-fakeip" }')
_def("leak/singbox-dns-final-local", "warn",
     "Default DNS is the local/system resolver",
     "默认 DNS 是本地/系统解析器",
     "dns.final points at a local/DHCP resolver. Any domain not "
     "matched by an earlier DNS rule is resolved by the local "
     "network in plaintext -- the classic DNS leak shape.",
     "dns.final 指向本地/DHCP 解析器。任何没被前面 DNS 规则匹配的"
     "域名都会被本地网络明文解析——这是经典的 DNS 泄漏形态。",
     "Make the final DNS server an encrypted resolver detoured "
     "through the proxy; use local only for LAN/CN rules.",
     "让默认 DNS 是经代理出站的加密解析器；本地解析只用于局域网/"
     "国内规则。",
     '"final": "dns-remote"')


# --------------------------------------------------------------------------- #
# mihomo anti-leak
# --------------------------------------------------------------------------- #
_def("leak/mihomo-dns-disabled-tun", "warn",
     "TUN on but built-in DNS off (system DNS decides)",
     "TUN 开着但内置 DNS 关着（由系统 DNS 决定）",
     "dns.enable is false while TUN is on. Mihomo then leaves DNS to "
     "the system resolver, which may query the ISP in plaintext "
     "outside your nameserver policy.",
     "TUN 开着但 dns.enable 为 false。mihomo 会把 DNS 交给系统解析器，"
     "它可能在你的 nameserver 策略之外明文查询运营商。",
     "Enable dns with fake-ip and a nameserver policy, and hijack "
     "DNS in TUN.",
     "开启 dns（fake-ip + nameserver 策略），并在 TUN 里劫持 DNS。",
     "dns:\n  enable: true\n  enhanced-mode: fake-ip")
_def("leak/mihomo-respect-rules-off-foreign-dns", "info",
     "Foreign DNS does not follow routing rules",
     "境外 DNS 不遵守路由规则",
     "respect-rules is off and the main nameserver is a foreign "
     "resolver without a #PROXY suffix. Queries to it leave directly: "
     "the resolver sees your real IP and the network sees you using "
     "a foreign resolver.",
     "respect-rules 关着，主 nameserver 是境外解析器且没有 #PROXY "
     "后缀。查询直连出去：解析器看到你的真实 IP，网络也看到你在用"
     "境外解析器。",
     "Add #PROXY to foreign nameservers, or enable respect-rules "
     "with proxy-server-nameserver set.",
     "给境外 nameserver 加 #PROXY，或开启 respect-rules 并设置 "
     "proxy-server-nameserver。",
     "nameserver:\n  - https://1.1.1.1/dns-query#PROXY")
_def("leak/mihomo-proxy-server-nameserver-plaintext", "warn",
     "Proxy node domains are resolved in plaintext",
     "代理节点域名被明文解析",
     "proxy-server-nameserver is a plaintext resolver. The local "
     "network sees exactly which node domains you resolve, and can "
     "poison the answer to point you at a fake node.",
     "proxy-server-nameserver 是明文解析器。本地网络能确切看到你解析"
     "了哪些节点域名，还能污染答案把你指向假节点。",
     "Use a DoH proxy-server-nameserver, or use node IPs directly.",
     "proxy-server-nameserver 用 DoH，或节点直接用 IP。",
     "proxy-server-nameserver:\n  - https://223.5.5.5/dns-query")
_def("leak/mihomo-dns-bootstrap-no-default-nameserver", "warn",
     "Encrypted DNS by domain but no default-nameserver bootstrap",
     "加密 DNS 用域名，但没有 default-nameserver 引导",
     "An encrypted nameserver (nameserver/fallback/proxy-server-"
     "nameserver/direct-nameserver or a policy entry) is given by "
     "domain name, but dns.default-nameserver is missing or empty. "
     "default-nameserver is the bootstrap path that resolves DNS "
     "server hostnames themselves; without it, that first lookup "
     "happens outside your DNS policy (system/plaintext fallback) "
     "or fails, and can be poisoned to point DoH at a fake "
     "server. A #PROXY fragment does not fix this: the hostname "
     "still has to be resolved before the proxy path exists.",
     "有加密 nameserver（nameserver/fallback/proxy-server-"
     "nameserver/direct-nameserver 或策略条目）用域名给出，但 "
     "dns.default-nameserver 缺失或为空。default-nameserver 是解析"
     "DNS 服务器域名本身的引导路径；没有它，第一次查询会发生在你的 "
     "DNS 策略之外（系统/明文回落）或直接失败，还可能被污染，把 "
     "DoH 指向假服务器。#PROXY 后缀修不了这个：代理路径存在之前，"
     "域名仍要先被解析。",
     "Add default-nameserver with IP-addressed servers (plain IP "
     "or encrypted-with-IP-host), or use IP literals in the "
     "encrypted nameserver URLs.",
     "加上 default-nameserver，用 IP 地址的服务器（明文 IP 或 IP "
     "主机的加密 DNS），或加密 nameserver URL 直接用 IP 字面量。",
     "dns:\n  default-nameserver:\n    - tls://223.5.5.5\n"
     "  nameserver:\n    - https://dns.google/dns-query#PROXY")
_def("leak/mihomo-direct-nameserver-system", "info",
     "Direct traffic uses the system resolver",
     "直连流量使用系统解析器",
     "direct-nameserver is 'system'. Direct domains are resolved by "
     "whatever the OS/ISP provides, in plaintext, outside your DNS "
     "policy. Fine for LAN names, leaky for everything else.",
     "direct-nameserver 是 system。直连域名由系统/运营商解析，明文且"
     "在你的 DNS 策略之外。局域网名字可以，其他就泄漏。",
     "Point direct-nameserver at a trusted DoH resolver.",
     "direct-nameserver 指向可信的 DoH 解析器。",
     "direct-nameserver:\n  - https://223.5.5.5/dns-query")
_def("leak/mihomo-fallback-plaintext", "warn",
     "Fallback DNS is plaintext",
     "Fallback DNS 是明文",
     "A fallback nameserver is plaintext UDP/TCP. Fallback is queried "
     "exactly for the domains that look polluted -- the ones you most "
     "want hidden -- and those queries go out in clear text.",
     "有 fallback nameserver 是明文 UDP/TCP。Fallback 恰恰在域名看似"
     "被污染时查询——那正是你最想隐藏的域名——而这些查询是明文出去的。",
     "Use DoH/DoT fallback resolvers, ideally via #PROXY.",
     "fallback 用 DoH/DoT 解析器，最好带 #PROXY。",
     "fallback:\n  - https://1.1.1.1/dns-query#PROXY")
_def("leak/mihomo-fallback-filter-geoip-off", "info",
     "Fallback filter does not check GeoIP",
     "Fallback 过滤不查 GeoIP",
     "fallback-filter.geoip is off, so polluted answers that resolve "
     "to local IPs may be accepted instead of switching to the "
     "trusted fallback result.",
     "fallback-filter.geoip 关着，解析到本地 IP 的污染答案可能被接受，"
     "而不是切换到可信的 fallback 结果。",
     "Enable fallback-filter geoip with geoip-code CN (for CN "
     "split setups).",
     "开启 fallback-filter 的 geoip，geoip-code 设 CN（国内分流场景）。",
     "fallback-filter:\n  geoip: true\n  geoip-code: CN")
_def("leak/mihomo-ecs-param", "warn",
     "ECS parameter sends your subnet with DNS queries",
     "ECS 参数把你的子网随 DNS 查询发出",
     "A nameserver carries an ecs= parameter (EDNS Client Subnet). "
     "It tells upstream authoritative servers roughly where you are; "
     "with ecs-override it can state a precise subnet.",
     "有 nameserver 带 ecs= 参数（EDNS 客户端子网）。它告诉上游权威"
     "服务器你大概在哪；带 ecs-override 时可以声明精确子网。",
     "Remove ecs= unless you deliberately trade location for CDN "
     "scheduling.",
     "除非你刻意用位置换 CDN 调度，否则去掉 ecs=。",
     "nameserver:\n  - https://1.1.1.1/dns-query#PROXY")
_def("leak/mihomo-no-disable-qtype-65", "info",
     "HTTPS/SVCB queries (type 65) are not disabled in FakeIP mode",
     "FakeIP 模式下没有禁用 HTTPS/SVCB 查询（65 型）",
     "In fake-ip mode, nameservers without disable-qtype-65 can "
     "return real HTTPS/SVCB records (real IPs, ECH configs) next to "
     "FakeIP answers, letting browsers connect around domain rules.",
     "fake-ip 模式下，没有 disable-qtype-65 的 nameserver 可能返回真实"
     "的 HTTPS/SVCB 记录（真实 IP、ECH 配置），与 FakeIP 答案并存，"
     "让浏览器绕过域名规则连接。",
     "Append &disable-qtype-65=true to nameserver URLs in fake-ip "
     "mode.",
     "fake-ip 模式下给 nameserver URL 加 &disable-qtype-65=true。",
     "- https://1.1.1.1/dns-query#PROXY&disable-qtype-65=true")
_def("leak/mihomo-qtype-param-bare", "warn",
     "disable-qtype parameter written without =true (treated as proxy name)",
     "disable-qtype 参数没写 =true（会被当成代理名）",
     "A nameserver fragment like #disable-qtype-65 without =true is "
     "parsed as a proxy/interface pin, not a parameter, so type-65 "
     "queries are still sent (externally measured 2026-12-18: bare "
     "form sent 5 type-65 queries, =true form sent 0).",
     "nameserver 片段写成 #disable-qtype-65 而没带 =true 时会被解析"
     "为代理/接口指定而非参数，65 型查询照常发出（2026-12-18 外部"
     "实测：裸写法发出 5 次，=true 写法 0 次）。",
     "Write #disable-qtype-65=true (or #PROXY&disable-qtype-65=true).",
     "写成 #disable-qtype-65=true（或 #PROXY&disable-qtype-65=true）。",
     "- https://1.1.1.1/dns-query#disable-qtype-65=true")
_def("leak/mihomo-fake-ip-filter-broad", "warn",
     "FakeIP exemption covers a whole TLD-sized suffix",
     "FakeIP 豁免覆盖了整个顶级域量级的后缀",
     "fake-ip-filter (blacklist mode) exempts a very broad suffix. "
     "Those domains get real IPs, domain rules stop applying, and "
     "IP rules can misroute them direct.",
     "fake-ip-filter（黑名单模式）豁免了非常宽的后缀。那些域名拿到"
     "真实 IP，域名规则失效，IP 规则可能把它们误判直连。",
     "Narrow fake-ip-filter to LAN/private/Apple-style suffixes.",
     "把 fake-ip-filter 缩小到局域网/内网/Apple 类后缀。",
     "fake-ip-filter:\n  - '*.lan'\n  - geosite:private")
_def("leak/mihomo-rule-direct-catchall", "warn",
     "A rule sends (almost) everything DIRECT",
     "有一条规则把（几乎）所有流量 DIRECT",
     "An IP-CIDR 0.0.0.0/0 or ::/0 rule targets DIRECT. Unless it is "
     "deliberately last, it quietly disables the proxy for most "
     "traffic.",
     "一条 IP-CIDR 0.0.0.0/0 或 ::/0 规则指向 DIRECT。除非它故意放"
     "最后，否则它会悄悄关掉大部分流量的代理。",
     "Remove or narrow the catch-all DIRECT rule; end with "
     "MATCH,PROXY for proxy-by-default.",
     "删除或缩小这条全 DIRECT 规则；默认代理就以 MATCH,PROXY 结尾。",
     "- MATCH,PROXY")
_def("leak/mihomo-geoip-direct-resolves", "info",
     "GEOIP direct rule triggers DNS resolution first",
     "GEOIP 直连规则会先触发 DNS 解析",
     "A GEOIP,...,DIRECT rule without no-resolve makes mihomo "
     "resolve domains to test the IP. That resolution can leak the "
     "query and misclassify CDN domains.",
     "一条没有 no-resolve 的 GEOIP,...,DIRECT 规则会让 mihomo 先解析"
     "域名来测 IP。解析可能泄漏查询，也会误判 CDN 域名。",
     "Add no-resolve to GEOIP rules and classify by GEOSITE first.",
     "给 GEOIP 规则加 no-resolve，先用 GEOSITE 分类。",
     "- GEOIP,CN,DIRECT,no-resolve")
_def("leak/mihomo-dst-port-53-direct", "warn",
     "DNS port traffic is routed DIRECT",
     "DNS 端口流量被路由 DIRECT",
     "A DST-PORT,53 rule targets DIRECT. Any app's DNS then leaves "
     "outside the core's resolver policy, in plaintext, to whatever "
     "server the app chose.",
     "一条 DST-PORT,53 规则指向 DIRECT。任何应用的 DNS 都会在核心"
     "解析策略之外明文出去，去应用自己选的服务器。",
     "Hijack DNS in TUN / route port 53 to the core resolver "
     "instead of DIRECT.",
     "在 TUN 里劫持 DNS，或把 53 端口路由到核心解析器，不要 DIRECT。",
     "tun:\n  dns-hijack: ['any:53']")
_def("leak/mihomo-process-direct", "info",
     "Whole apps are routed DIRECT by process rule",
     "有应用被进程规则整包 DIRECT",
     "A PROCESS-NAME/PROCESS-PATH rule sends an entire app DIRECT, "
     "including its embedded web views, trackers and own DNS.",
     "一条 PROCESS-NAME/PROCESS-PATH 规则把整个应用 DIRECT，包括"
     "内嵌网页、追踪器和它自己的 DNS。",
     "Keep process-direct rules minimal; prefer domain rules.",
     "进程直连规则尽量少；优先域名规则。",
     "- DOMAIN-SUFFIX,example.com,DIRECT")
_def("leak/mihomo-sniffer-override-destination", "info",
     "Sniffer rewrites destinations from SNI/Host",
     "嗅探器按 SNI/Host 改写目标",
     "sniffer.override-destination is on: the destination is "
     "replaced by the sniffed domain. That helps domain routing but "
     "means plaintext SNI/Host decides where traffic goes, and "
     "mismatches can misroute or leak.",
     "sniffer.override-destination 开着：目标被嗅探到的域名替换。这有"
     "助于域名路由，但意味着明文 SNI/Host 决定流量去向，不匹配时"
     "可能误路由或泄漏。",
     "Keep it only if you rely on it for IP-based apps; otherwise "
     "prefer FakeIP domain routing.",
     "只有依赖它处理纯 IP 应用时才保留；否则优先 FakeIP 域名路由。",
     "sniffer:\n  enable: true\n  override-destination: false")
_def("leak/mihomo-store-fake-ip-privacy", "info",
     "FakeIP mappings persist on disk (store-fake-ip)",
     "FakeIP 映射持久化在磁盘（store-fake-ip）",
     "profile.store-fake-ip keeps the domain<->FakeIP map across "
     "restarts: a browsing-history-like artifact on the device.",
     "profile.store-fake-ip 跨重启保留域名与 FakeIP 的映射：设备上"
     "留下了类似浏览记录的东西。",
     "Turn store-fake-ip off unless you need mapping stability.",
     "除非需要映射稳定，否则关掉 store-fake-ip。",
     "profile:\n  store-fake-ip: false")
_def("leak/mihomo-ntp-no-dialer-proxy", "info",
     "NTP sync does not go through a proxy",
     "NTP 同步不经代理",
     "ntp is enabled without dialer-proxy. Time servers see your "
     "real IP and sync timing outside the proxy.",
     "ntp 开着但没有 dialer-proxy。时间服务器在代理之外看到你的"
     "真实 IP 和同步时机。",
     "Set ntp.dialer-proxy to your proxy group, or disable ntp.",
     "把 ntp.dialer-proxy 设为代理组，或关掉 ntp。",
     "ntp:\n  enable: true\n  dialer-proxy: PROXY")
_def("leak/mihomo-quic-stun-not-blocked", "info",
     "QUIC/STUN are not blocked or handled explicitly",
     "QUIC/STUN 没有被明确拦截或处理",
     "No rule rejects UDP 443 (QUIC, encrypted SNI, IP-only routing) "
     "or UDP 3478 (STUN/WebRTC, can reveal the real interface "
     "address). With TUN they enter the tunnel, but split rules can "
     "still send them direct.",
     "没有规则拒绝 UDP 443（QUIC，SNI 加密，只能按 IP 路由）或 UDP "
     "3478（STUN/WebRTC，可能暴露真实网卡地址）。有 TUN 时它们进"
     "隧道，但分流规则仍可能把它们直连。",
     "Optionally add REJECT rules for UDP 443/3478 before MATCH.",
     "可选：在 MATCH 前加拒绝 UDP 443/3478 的规则。",
     "- AND,((NETWORK,UDP),(DST-PORT,443)),REJECT\n"
     "- AND,((NETWORK,UDP),(DST-PORT,3478)),REJECT")

# --------------------------------------------------------------------------- #
# Xray anti-leak
# --------------------------------------------------------------------------- #
_def("leak/xray-dns-plus-local", "warn",
     "DNS uses +local (bypasses routing, goes direct)",
     "DNS 使用 +local（绕过路由、直连）",
     "A DNS server address contains +local (https+local:// etc.). "
     "Xray documents this as dialing directly without routing -- in "
     "a client config your DNS queries bypass the proxy entirely.",
     "有 DNS 服务器地址带 +local（如 https+local://）。Xray 文档说明"
     "这是不经路由直接拨号——在客户端配置里，你的 DNS 查询完全绕过"
     "代理。",
     "Remove +local on clients; let DNS follow routing to the proxy "
     "outbound.",
     "客户端去掉 +local；让 DNS 按路由走代理出站。",
     '"servers": ["https://1.1.1.1/dns-query"]')
_def("leak/xray-dns-localhost", "warn",
     "DNS falls back to the system resolver (localhost)",
     "DNS 回落到系统解析器（localhost）",
     "dns.servers contains 'localhost', which Xray resolves via the "
     "system resolver -- outside its control, usually plaintext to "
     "the ISP.",
     "dns.servers 包含 localhost，Xray 会用系统解析器——不受它控制，"
     "通常是明文发给运营商。",
     "Replace localhost with an encrypted resolver routed via the "
     "proxy.",
     "把 localhost 换成经代理路由的加密解析器。",
     '"servers": ["https://1.1.1.1/dns-query"]')
_def("leak/xray-dns-client-ip-ecs", "info",
     "dns.clientIp sends your subnet as ECS",
     "dns.clientIp 把你的子网作为 ECS 发出",
     "dns.clientIp/clientIP is set: Xray attaches it as EDNS Client "
     "Subnet, telling resolvers roughly where the client is. Useful "
     "for CDN scheduling, a location signal otherwise.",
     "dns.clientIp/clientIP 已设置：Xray 把它作为 EDNS 客户端子网"
     "附上，告诉解析器客户端大概在哪。对 CDN 调度有用，否则是位置"
     "信号。",
     "Remove clientIp unless you deliberately want ECS scheduling "
     "(ideally with the proxy egress subnet, not your real one).",
     "除非刻意要 ECS 调度（且最好填代理出口子网而非真实子网），"
     "否则去掉 clientIp。",
     '"dns": { "servers": ["https://1.1.1.1/dns-query"] }')
_def("leak/xray-dns-serve-stale-forever", "info",
     "Stale DNS answers never expire (serveStale + TTL 0)",
     "过期 DNS 答案永不过期（serveStale + TTL 0）",
     "serveStale with serveExpiredTTL 0 keeps expired answers "
     "forever. Answers learned on another network (or poisoned) "
     "keep being reused, misrouting traffic long after you moved.",
     "serveStale 配 serveExpiredTTL 0 会永远保留过期答案。在别的网络"
     "学到的（或被污染的）答案会被一直复用，换网络后很久还误路由。",
     "Give serveExpiredTTL a bounded value.",
     "给 serveExpiredTTL 一个有界的值。",
     '"serveStale": true, "serveExpiredTTL": 86400')
_def("leak/xray-dns-query-strategy-ipv6", "info",
     "DNS query strategy forces IPv6",
     "DNS 查询策略强制 IPv6",
     "dns.queryStrategy forces IPv6 answers. If IPv6 is not fully "
     "captured by routing, apps race real IPv6 connections outside "
     "the proxy (Happy Eyeballs).",
     "dns.queryStrategy 强制 IPv6 答案。若 IPv6 没有被路由完全捕获，"
     "应用会用 Happy Eyeballs 抢先在代理外连真实 IPv6。",
     "Use UseIPv4/UseIP unless IPv6 routing is complete.",
     "除非 IPv6 路由完整，否则用 UseIPv4/UseIP。",
     '"queryStrategy": "UseIPv4"')
_def("leak/xray-sniffing-rewrite-destination", "info",
     "Sniffing rewrites destinations (routeOnly off)",
     "嗅探改写目标（routeOnly 关）",
     "Sniffing destOverride is on without routeOnly: the sniffed "
     "domain replaces the destination. Plaintext SNI/Host then "
     "decides routing and the final address, which can misroute "
     "when they disagree.",
     "嗅探 destOverride 开着但 routeOnly 关：嗅探到的域名替换目标。"
     "明文 SNI/Host 决定路由和最终地址，不一致时会误路由。",
     "Set sniffing.routeOnly true so sniffing only informs routing.",
     "把 sniffing.routeOnly 设为 true，让嗅探只影响路由判断。",
     '"sniffing": { "enabled": true,\n'
     '  "destOverride": ["http", "tls", "quic"], "routeOnly": true }')
_def("leak/xray-rule-direct-catchall", "warn",
     "A routing rule sends (almost) everything direct",
     "有一条路由规则把（几乎）所有流量直连",
     "A field rule matches 0.0.0.0/0 or ::/0 to the direct/freedom "
     "outbound. Unless deliberately last, it disables the proxy for "
     "most traffic.",
     "一条 field 规则把 0.0.0.0/0 或 ::/0 匹配到 direct/freedom "
     "出站。除非故意放最后，否则它关掉大部分流量的代理。",
     "Remove or narrow the catch-all direct rule.",
     "删除或缩小这条全直连规则。",
     '{ "type": "field", "ip": ["geoip:private"],\n'
     '  "outboundTag": "direct" }')
_def("leak/xray-rule-port53-direct", "warn",
     "DNS port traffic is routed direct",
     "DNS 端口流量被路由直连",
     "A routing rule sends port 53 to direct/freedom. App-chosen "
     "DNS then leaves in plaintext outside the core's DNS policy.",
     "一条路由规则把 53 端口送到 direct/freedom。应用自选的 DNS "
     "会在核心 DNS 策略之外明文出去。",
     "Route port 53 to the proxy or to Xray's DNS outbound.",
     "把 53 端口路由到代理或 Xray 的 DNS 出站。",
     '{ "type": "field", "port": 53, "outboundTag": "proxy" }')
_def("leak/xray-socks-udp-disabled", "info",
     "SOCKS inbound has UDP disabled (UDP may go direct)",
     "SOCKS 入站禁用了 UDP（UDP 可能直连）",
     "The socks inbound sets udp:false. Apps that need UDP (QUIC, "
     "WebRTC, games, DNS) may fall back to direct UDP outside the "
     "proxy, revealing the real IP.",
     "socks 入站设了 udp:false。需要 UDP 的应用（QUIC、WebRTC、"
     "游戏、DNS）可能回落到代理外的直连 UDP，暴露真实 IP。",
     "Enable UDP on the socks inbound and make sure the node "
     "supports UDP relay.",
     "开启 socks 入站的 UDP，并确保节点支持 UDP 中继。",
     '"settings": { "udp": true }')
_def("leak/xray-fakedns-ipv4-only", "info",
     "FakeDNS pool is IPv4-only",
     "FakeDNS 池只有 IPv4",
     "fakedns ipPool covers IPv4 only. AAAA answers are real IPv6 "
     "addresses that can bypass domain routing.",
     "fakedns 的 ipPool 只覆盖 IPv4。AAAA 答案是真实 IPv6 地址，"
     "可能绕过域名路由。",
     "Add an IPv6 FakeDNS pool or force UseIPv4 DNS strategy.",
     "加 IPv6 FakeDNS 池，或 DNS 策略强制 UseIPv4。",
     '"fakedns": [{ "ipPool": "198.18.0.0/15", "poolSize": 10000 },\n'
     '  { "ipPool": "fc00::/18", "poolSize": 10000 }]')
_def("leak/xray-observatory-plaintext-probe", "info",
     "Node health probes use plaintext HTTP",
     "节点健康探测使用明文 HTTP",
     "observatory/burstObservatory probeUrl is http://. Probe "
     "requests reveal node-testing patterns and timing in plaintext "
     "on the path they take.",
     "observatory/burstObservatory 的 probeUrl 是 http://。探测请求"
     "在所经路径上明文暴露测速模式和时机。",
     "Use an https probeUrl.",
     "probeUrl 用 https。",
     '"probeUrl": "https://www.google.com/generate_204"')

# --------------------------------------------------------------------------- #
# Hysteria2 / TUIC / WireGuard / Shadowsocks anti-leak
# --------------------------------------------------------------------------- #
_def("leak/hysteria2-socks5-udp-disabled", "info",
     "SOCKS5 listener disables UDP (UDP may go direct)",
     "SOCKS5 监听禁用了 UDP（UDP 可能直连）",
     "socks5.disableUDP is on. UDP-needing apps may fall back to "
     "direct UDP outside the tunnel, revealing the real IP.",
     "socks5.disableUDP 开着。需要 UDP 的应用可能回落到隧道外的"
     "直连 UDP，暴露真实 IP。",
     "Enable UDP relay if your apps need it.",
     "若应用需要，开启 UDP 中继。",
     "socks5:\n  listen: 127.0.0.1:1080\n  disableUDP: false")
_def("leak/hysteria2-tun-exclude-public", "warn",
     "TUN excludes a large public range from the tunnel",
     "TUN 把一大段公网地址排除在隧道外",
     "tun.route ipv4Exclude/ipv6Exclude contains a broad public "
     "range: that traffic bypasses the tunnel with the real IP "
     "visible.",
     "tun.route 的 ipv4Exclude/ipv6Exclude 包含一大段公网范围：那部分"
     "流量绕过隧道，真实 IP 可见。",
     "Narrow exclusions to LAN/private ranges.",
     "把排除范围缩小到局域网/内网。",
     "tun:\n  route:\n    ipv4Exclude: [192.168.0.0/16]")
_def("leak/tuic-udp-relay-quic", "info",
     "TUIC UDP relay over QUIC streams (head-of-line + fingerprint)",
     "TUIC UDP 经 QUIC 流中继（队头阻塞+指纹）",
     "udp_relay_mode quic carries UDP inside QUIC streams. It works, "
     "but packet sizes/timing look different from native UDP relay "
     "and can head-of-line block; native mode is the usual choice.",
     "udp_relay_mode 为 quic 时 UDP 装在 QUIC 流里。能用，但包大小/"
     "时机和原生 UDP 中继不同，还可能队头阻塞；通常选 native。",
     "Prefer udp_relay_mode native unless your network blocks it.",
     "除非网络阻断，否则优先 udp_relay_mode native。",
     '"udp_relay_mode": "native"')
_def("leak/wireguard-dns-public-plaintext", "info",
     "WireGuard DNS is a public plaintext resolver",
     "WireGuard DNS 是公共明文解析器",
     "Interface DNS points at a public resolver (e.g. 8.8.8.8). "
     "Inside a full tunnel the queries are encrypted to the server, "
     "but that resolver still sees every domain tied to the tunnel "
     "exit identity.",
     "Interface 的 DNS 指向公共解析器（如 8.8.8.8）。全隧道内查询"
     "到服务器是加密的，但那个解析器仍能看到与隧道出口身份绑定的"
     "每个域名。",
     "Use the tunnel provider's resolver or a DoH-capable local "
     "stub inside the tunnel.",
     "用隧道提供方的解析器，或隧道内的 DoH 本地 stub。",
     "DNS = 10.0.0.1")
_def("leak/wireguard-split-dns-full", "info",
     "Split tunnel but DNS forced through tunnel (or vice versa)",
     "分流隧道但 DNS 强制走隧道（或反之）",
     "AllowedIPs is split (not full tunnel) while DNS points inside "
     "the tunnel, or the reverse. Mismatched DNS/data paths are a "
     "classic leak/misroute shape: names resolve in one country, "
     "traffic exits in another.",
     "AllowedIPs 是分流（非全隧道）但 DNS 指向隧道内，或反之。DNS 与"
     "数据路径不一致是经典泄漏/误路由形态：域名在一个国家解析，"
     "流量从另一个国家出去。",
     "Align DNS with the tunnel scope you intend.",
     "让 DNS 与你想要的隧道范围一致。",
     "AllowedIPs = 0.0.0.0/0, ::/0\nDNS = 10.0.0.1")
_def("leak/shadowsocks-tcp-only-udp-leak", "info",
     "Shadowsocks mode is TCP-only (UDP may go direct)",
     "Shadowsocks 模式只有 TCP（UDP 可能直连）",
     "mode is tcp_only. UDP traffic (QUIC, WebRTC, DNS, games) is "
     "not relayed and may leave directly with the real IP.",
     "mode 是 tcp_only。UDP 流量（QUIC、WebRTC、DNS、游戏）不被中继，"
     "可能直连出去暴露真实 IP。",
     "Use tcp_and_udp if the server supports UDP relay.",
     "若服务器支持 UDP 中继，用 tcp_and_udp。",
     '"mode": "tcp_and_udp"')


# --------------------------------------------------------------------------- #
# Protocol-robustness: protocol detectability (all cores)
# --------------------------------------------------------------------------- #
_def("robust/plain-vless-vmess-no-tls", "warn",
     "VLESS/VMess without TLS or Reality (easy to fingerprint)",
     "VLESS/VMess 没有 TLS 或 Reality（易被指纹识别）",
     "This node speaks VLESS/VMess with no TLS/Reality layer. The "
     "protocol handshake has a distinctive shape that DPI systems "
     "fingerprint and block; VMess AEAD hides content, not the "
     "protocol's existence.",
     "这个节点用 VLESS/VMess 且没有 TLS/Reality 层。协议握手形态"
     "独特，流量分类系统能指纹识别并阻断；VMess AEAD 隐藏内容，不隐藏"
     "协议的存在。",
     "Put the node behind TLS/Reality (or a CDN-friendly transport "
     "like ws/grpc/xhttp over TLS).",
     "把节点放在 TLS/Reality 后面（或 ws/grpc/xhttp over TLS 这类"
     "CDN 友好传输）。",
     '"tls": { "enabled": true, "server_name": "www.example.com" }')
_def("robust/vmess-legacy-alterid", "warn",
     "VMess legacy alterId > 0 (old, fingerprintable, weaker)",
     "VMess 旧式 alterId > 0（老旧、易指纹、更弱）",
     "alterId above 0 selects legacy VMess (MD5-based auth, no AEAD "
     "header protection). It is both weaker and easier to fingerprint "
     "than VMess AEAD (alterId 0).",
     "alterId 大于 0 是旧式 VMess（MD5 认证、无 AEAD 头保护）。它比 "
     "VMess AEAD（alterId 0）更弱，也更容易被指纹识别。",
     "Set alterId 0 on client and server (VMess AEAD).",
     "客户端和服务端都把 alterId 设为 0（VMess AEAD）。",
     '"alter_id": 0')
_def("robust/vmess-security-none", "warn",
     "VMess security is 'none' (payload not encrypted)",
     "VMess security 是 none（载荷不加密）",
     "VMess security none disables payload encryption. Without an "
     "outer TLS layer, traffic content and destinations are visible "
     "and trivially classifiable.",
     "VMess security none 关闭载荷加密。没有外层 TLS 时，流量内容和"
     "去向可见且极易分类。",
     "Use security auto/aes-128-gcm/chacha20-poly1305, or wrap in "
     "TLS.",
     "security 用 auto/aes-128-gcm/chacha20-poly1305，或套 TLS。",
     '"security": "auto"')
_def("robust/ss-non-aead-cipher", "warn",
     "Shadowsocks cipher is not AEAD (detectable, malleable)",
     "Shadowsocks 加密不是 AEAD（可探测、可篡改）",
     "This Shadowsocks method is a legacy stream cipher (cfb/ctr/"
     "rc4/chacha20 without Poly1305). Non-AEAD Shadowsocks is "
     "actively probeable and has known fingerprinting attacks; "
     "AEAD or 2022-blake3 methods are the baseline.",
     "这个 Shadowsocks 方法是旧式流加密（cfb/ctr/rc4/无 Poly1305 的 "
     "chacha20）。非 AEAD 的 Shadowsocks 可被主动探测，且有已知指纹"
     "攻击；AEAD 或 2022-blake3 方法是底线。",
     "Switch to aes-256-gcm, chacha20-ietf-poly1305, or a "
     "2022-blake3 method on both ends.",
     "两端都换成 aes-256-gcm、chacha20-ietf-poly1305 或 2022-blake3 "
     "方法。",
     '"method": "2022-blake3-aes-256-gcm"')
_def("robust/ss-no-plugin-obfs", "info",
     "Plain Shadowsocks with no obfuscation plugin",
     "裸 Shadowsocks 没有混淆插件",
     "Shadowsocks without a plugin (obfs/v2ray-plugin) is random-"
     "looking bytes on a bare port. Modern DPI does not need to "
     "decrypt it: entropy + packet-size patterns + active probing "
     "identify it. A TLS-shaped plugin or a different protocol "
     "raises the bar.",
     "没有插件（obfs/v2ray-plugin）的 Shadowsocks 是裸端口上的随机"
     "字节。现代流量分类 不需要解密：熵+包大小模式+主动探测就能识别。"
     "TLS 形态的插件或换协议能提高门槛。",
     "Consider v2ray-plugin/obfs with TLS, or migrate to "
     "Reality/Hysteria2.",
     "考虑带 TLS 的 v2ray-plugin/obfs，或迁移到 Reality/Hysteria2。",
     '"plugin": "v2ray-plugin", "plugin_opts": "tls;host=example.com"')
_def("robust/trojan-weak-password", "warn",
     "Trojan password is short/weak (active-probing target)",
     "Trojan 密码短/弱（主动探测目标）",
     "Trojan's only credential is this password, and Trojan servers "
     "are actively probed: a weak password can be guessed online, "
     "turning your node into someone else's proxy.",
     "Trojan 唯一的凭证就是这个密码，而 Trojan 服务器会被主动探测："
     "弱密码可被在线猜测，把你的节点变成别人的代理。",
     "Use a long random password (16+ chars) unique to this node.",
     "用长随机密码（16 字符以上），且只用于这个节点。",
     '"password": "<long-random-password>"')
_def("robust/unusual-port-tls", "info",
     "TLS node on an unusual port",
     "TLS 节点在不常见端口",
     "This TLS/Reality node listens on a port that rarely carries "
     "HTTPS. Middleboxes and ISPs score 'TLS on a weird port to a "
     "residential/datacenter IP' as suspicious; 443 (and common "
     "alt-HTTPS ports) blend in best.",
     "这个 TLS/Reality 节点监听的端口很少跑 HTTPS。网络中间设备和运营商会"
     "把「怪端口上的 TLS 连到机房 IP」打高嫌疑分；443（及常见备用 "
     "HTTPS 端口）最能混入正常流量。",
     "Prefer port 443 for TLS/Reality nodes where possible.",
     "TLS/Reality 节点尽量用 443 端口。",
     '"server_port": 443')
_def("robust/reality-dest-ip", "warn",
     "Reality dest/handshake is an IP, not a real site name",
     "Reality dest/handshake 是 IP，不是真实站点名",
     "Reality camouflage works by borrowing a real site's TLS "
     "handshake. A dest given as a bare IP (or a name that does not "
     "match serverNames/SNI) breaks the camouflage and is easy to "
     "probe.",
     "Reality 靠借用真实站点的 TLS 握手。dest 写成裸 IP（或与 "
     "serverNames/SNI 不匹配的名字）会破坏形态借用，且易被探测。",
     "Use a real, reachable site name as dest/handshake server, "
     "matching serverNames, on port 443.",
     "dest/handshake 用真实可达的站点名，与 serverNames 匹配，端口 "
     "443。",
     '"dest": "www.example.com:443",\n'
     '"serverNames": ["www.example.com"]')
_def("robust/reality-dest-port-not-443", "info",
     "Reality dest port is not 443",
     "Reality dest 端口不是 443",
     "The Reality dest/handshake target is not on port 443. Real "
     "sites serve TLS on 443; a different port makes the borrowed "
     "handshake look staged under active probing.",
     "Reality dest/handshake 目标不在 443 端口。真实站点在 443 提供 "
     "TLS；不同端口会让借来的握手在主动探测下显得造假。",
     "Point dest at the site's 443 port.",
     "dest 指向该站点的 443 端口。",
     '"dest": "www.example.com:443"')
_def("robust/reality-short-id-empty", "info",
     "Reality shortId is empty/all-zero",
     "Reality shortId 为空/全零",
     "An empty or all-zero shortId is accepted by some servers but "
     "removes a layer of client authentication distinction and is a "
     "common scanner fingerprint for default setups.",
     "空或全零 shortId 有些服务端接受，但少了一层客户端认证区分，"
     "也是扫描器识别默认配置的常见指纹。",
     "Set a random shortId (hex, up to 16 chars) on server and "
     "clients.",
     "服务端和客户端都设随机 shortId（十六进制，最多 16 字符）。",
     '"short_id": "0123456789abcdef"')
_def("robust/reality-sni-mismatch", "warn",
     "Reality SNI does not match the camouflage site",
     "Reality SNI 与回落站点不匹配",
     "The client's TLS server_name/SNI is not the Reality dest site "
     "name. The handshake then asks for one site while borrowing "
     "another's certificate shape -- visible to DPI and active "
     "probing.",
     "客户端 TLS server_name/SNI 不是 Reality dest 站点名。握手时"
     "请求一个站点、借另一个的证书形态——DPI 和主动探测都看得见。",
     "Set SNI/server_name exactly to a dest serverName.",
     "SNI/server_name 精确设为 dest 的某个 serverName。",
     '"server_name": "www.example.com"')
_def("robust/utls-fingerprint-unusual", "info",
     "uTLS fingerprint is unusual (random/360/qq/unsafe)",
     "uTLS 指纹不常见（random/360/qq/unsafe）",
     "This uTLS fingerprint choice stands out: random/randomized "
     "never matches a real browser twice, 360/qq are rare outside "
     "their ecosystems, and 'unsafe' disables mimicry. Note sing-box "
     "docs also warn uTLS itself has had fingerprinting flaws; "
     "chrome/firefox are the least surprising choices.",
     "这个 uTLS 指纹选择很显眼：random/randomized 两次都不像真实"
     "浏览器，360/qq 在其生态外罕见，unsafe 关闭拟态。注意 sing-box "
     "文档也警告 uTLS 本身有过指纹缺陷；chrome/firefox 是最不显眼的"
     "选择。",
     "Use chrome (or firefox) fingerprint, matching your real "
     "browser where possible.",
     "用 chrome（或 firefox）指纹，尽量与你的真实浏览器一致。",
     '"utls": { "enabled": true, "fingerprint": "chrome" }')
_def("robust/tls-min-version-old", "warn",
     "TLS minimum version allows TLS 1.0/1.1",
     "TLS 最低版本允许 TLS 1.0/1.1",
     "min_version/minVersion allows TLS 1.0 or 1.1. Browsers dropped "
     "these years ago, so offering them is both weaker and a "
     "fingerprint that this is not a browser.",
     "min_version/minVersion 允许 TLS 1.0 或 1.1。浏览器多年前就弃用"
     "了，提供它们既更弱，又是指纹——说明这不是浏览器。",
     "Require TLS 1.2 minimum (1.3 where both ends support it).",
     "最低要求 TLS 1.2（两端支持时用 1.3）。",
     '"min_version": "1.2"')
_def("robust/tls-weak-cipher-suites", "warn",
     "Weak TLS cipher suites are configured",
     "配置了弱 TLS 密码套件",
     "cipher_suites includes RC4/3DES/DES/NULL/EXPORT or static-RSA "
     "suites. These are broken or downgradeable and no modern "
     "browser offers them -- a clear fingerprint.",
     "cipher_suites 包含 RC4/3DES/DES/NULL/EXPORT 或静态 RSA 套件。"
     "这些已破或可降级，现代浏览器都不提供——是明显指纹。",
     "Remove cipher_suites and let the TLS 1.3 defaults apply, or "
     "list only ECDHE+AEAD suites.",
     "去掉 cipher_suites 用 TLS 1.3 默认，或只列 ECDHE+AEAD 套件。",
     '"min_version": "1.3"')
_def("robust/alpn-transport-mismatch", "warn",
     "ALPN does not match the transport (grpc needs h2)",
     "ALPN 与传输不匹配（grpc 需要 h2）",
     "The ALPN list does not fit the transport: gRPC needs h2, "
     "WebSocket/httpupgrade usually negotiates http/1.1. A mismatch "
     "either breaks the connection or makes the handshake look "
     "hand-assembled.",
     "ALPN 列表与传输不符：gRPC 需要 h2，WebSocket/httpupgrade 通常"
     "协商 http/1.1。不匹配要么连不上，要么让握手看起来是手工拼的。",
     "Set alpn to match: grpc -> [h2], ws -> [http/1.1].",
     "ALPN 按传输设置：grpc 用 [h2]，ws 用 [http/1.1]。",
     '"alpn": ["h2"]')
_def("robust/ws-path-root", "info",
     "WebSocket path is '/' (default-looking)",
     "WebSocket 路径是 '/'（看起来像默认）",
     "The ws path is the root '/'. Scanners and middleboxes probe "
     "default paths first; a random-looking path is one more thing "
     "an active prober must guess.",
     "ws 路径是根 '/'。扫描器和流量分类设备先探测默认路径；随机-looking "
     "的路径让主动探测多猜一层。",
     "Use a long random ws path on server and clients.",
     "服务端和客户端都用长随机 ws 路径。",
     '"path": "/<random-path>"')
_def("robust/grpc-service-name-default", "info",
     "gRPC serviceName is empty/default-looking",
     "gRPC serviceName 为空/像默认",
     "The gRPC serviceName is empty or a guessable default. It is "
     "visible in the HTTP/2 path and is a known scanning target.",
     "gRPC serviceName 为空或可猜的默认值。它在 HTTP/2 路径里可见，"
     "是已知扫描目标。",
     "Set a random serviceName on both ends.",
     "两端都设随机 serviceName。",
     '"serviceName": "<random-name>"')
_def("robust/disable-sni", "info",
     "SNI is disabled (unusual handshake)",
     "SNI 被禁用（握手不寻常）",
     "disable_sni sends no server name. Almost all real HTTPS sends "
     "SNI, so its absence is itself a signal, and many CDNs/servers "
     "reject it.",
     "disable_sni 不发送服务器名。几乎所有真实 HTTPS 都发 SNI，没有"
     "它本身就是信号，很多 CDN/服务器也会拒绝。",
     "Send a plausible SNI (the real dest/site name) instead.",
     "改为发送合理的 SNI（真实 dest/站点名）。",
     '"server_name": "www.example.com"')
_def("robust/ech-query-plaintext-dns", "info",
     "ECH is on but its config is fetched via plaintext DNS",
     "ECH 开着但其配置经明文 DNS 获取",
     "ECH encrypts the ClientHello SNI, but the ECH config is "
     "fetched from DNS. If that lookup uses plaintext/local DNS, "
     "the network still learns which site's ECH you asked for.",
     "ECH 加密 ClientHello 的 SNI，但 ECH 配置从 DNS 获取。若那次查询"
     "用明文/本地 DNS，网络仍能知道你问了哪个站点的 ECH。",
     "Fetch ECH config via DoH through the proxy, or pin ech.config "
     "in the config.",
     "经代理用 DoH 获取 ECH 配置，或在配置里固定 ech.config。",
     '"ech": { "enabled": true, "config": ["<ech-config>"] }')
_def("robust/multiplex-no-padding", "info",
     "Multiplexing without padding (packet sizes leak patterns)",
     "多路复用没有填充（包大小泄漏模式）",
     "Multiplexing (mux/smux) is on without padding. Stream frame "
     "sizes then mirror application message sizes, which traffic "
     "analysis uses to classify protocols and sites.",
     "多路复用（mux/smux）开着但没有填充。流帧大小会映射应用消息"
     "大小，流量分析用它分类协议和站点。",
     "Enable mux padding where the core supports it, or accept the "
     "trade-off for performance.",
     "核心支持时开启 mux 填充，或接受性能取舍。",
     '"multiplex": { "enabled": true, "padding": true }')
_def("robust/shadowtls-old-version", "warn",
     "ShadowTLS version 1/2 (old, probeable)",
     "ShadowTLS 版本 1/2（老旧、可探测）",
     "ShadowTLS v1/v2 have known active-probing weaknesses; v3 "
     "fixed the handshake authentication. Old versions are both "
     "blockable and identifiable.",
     "ShadowTLS v1/v2 有已知主动探测弱点；v3 修复了握手认证。旧版本"
     "既可阻断也可识别。",
     "Use ShadowTLS version 3 on both ends.",
     "两端都用 ShadowTLS 版本 3。",
     '"version": 3')
_def("robust/hysteria2-no-obfs", "info",
     "Hysteria2 without obfuscation (QUIC shape visible)",
     "Hysteria2 没有混淆（QUIC 形态可见）",
     "Hysteria2 without obfs (salamander/gecko) looks like QUIC to "
     "a non-HTTP/3 endpoint. Networks that throttle or block "
     "unknown QUIC will catch it; obfs scrambles the packet shape.",
     "没有 obfs（salamander/gecko）的 Hysteria2 看起来像连到非 "
     "HTTP/3 端点的 QUIC。限速或阻断未知 QUIC 的网络会抓到它；obfs "
     "会打乱包形态。",
     "Enable obfs salamander with a strong password on both ends "
     "if your network targets QUIC.",
     "若你的网络针对 QUIC，两端开启 obfs salamander 并用强密码。",
     "obfs:\n  type: salamander\n  salamander:\n"
     "    password: <strong-password>")
_def("robust/hysteria2-no-masquerade", "info",
     "Hysteria2 server has no masquerade (probes see a dead end)",
     "Hysteria2 服务端没有回落响应（探测看到死胡同）",
     "Without masquerade, unauthenticated probes to this Hysteria2 "
     "server get nothing that looks like a real HTTPS site, which "
     "is itself a signal. Masquerade serves a plausible site to "
     "anyone without credentials.",
     "没有 masquerade 时，未认证探测这个 Hysteria2 服务器得不到像"
     "真实 HTTPS 站点的响应，这本身就是信号。Masquerade 会给无凭证"
     "者一个合理的站点。",
     "Configure masquerade (proxy to a real site, or file/string) "
     "on the server.",
     "在服务端配置 masquerade（代理到真实站点，或 file/string）。",
     "masquerade:\n  type: proxy\n  proxy:\n"
     "    url: https://www.example.com\n    rewriteHost: true")
_def("robust/hysteria2-masquerade-weak", "info",
     "Hysteria2 masquerade is a static string/file (thin cover)",
     "Hysteria2 回落响应是静态字符串/文件（掩护单薄）",
     "A string/file masquerade answers every probe with the same "
     "static content. Real sites have headers, TLS behavior and "
     "varied responses; a thin cover is easy to confirm as fake.",
     "string/file 回落对每次探测都回同一份静态内容。真实站点有响应头、"
     "TLS 行为和多变响应；单薄掩护很容易被确认是假的。",
     "Prefer masquerade type proxy to a real site you control or a "
     "plausible public site.",
     "优先 masquerade type proxy 到你控制的真实站点或合理的公共站点。",
     "masquerade:\n  type: proxy\n  proxy:\n"
     "    url: https://www.example.com")
_def("robust/hysteria2-no-port-hopping", "info",
     "Hysteria2 client does not use port hopping",
     "Hysteria2 客户端没有端口跳跃",
     "The client targets a single UDP port. Networks that throttle "
     "or block individual UDP flows can kill it; port hopping "
     "(server listen range + client ports) spreads the flow.",
     "客户端只连单个 UDP 端口。限速或阻断单个 UDP 流的网络能杀掉它；"
     "端口跳跃（服务端监听范围+客户端 ports）能分散流量。",
     "Configure a listen port range on the server and ports/"
     "hop-interval on the client.",
     "服务端配置监听端口范围，客户端配置 ports/hop-interval。",
     "server: example.com:20000-30000")
_def("robust/hysteria2-brutal-fixed-bandwidth", "info",
     "Fixed brutal bandwidth declared (traffic shape signal)",
     "声明了固定 brutal 带宽（流量形态信号）",
     "Declaring fixed up/down bandwidth makes Hysteria2 send at a "
     "constant aggressive rate (brutal congestion control). That "
     "shape is itself classifiable and can trigger UDP throttling.",
     "声明固定上下行带宽会让 Hysteria2 以恒定激进速率发送（brutal "
     "拥塞控制）。这种形态本身可分类，也可能触发 UDP 限速。",
     "Declare realistic bandwidth, or leave it unset for BBR.",
     "声明真实带宽，或不填用 BBR。",
     "bandwidth:\n  up: 50 mbps\n  down: 200 mbps")
_def("robust/tuic-zero-rtt", "info",
     "TUIC zero-RTT enabled (replay + fingerprint surface)",
     "TUIC zero-RTT 开启（重放+指纹面）",
     "Zero-RTT/reduce-rtt lets early data be replayed and changes "
     "the handshake shape. The latency gain is small; the replay "
     "and fingerprint cost is real.",
     "Zero-RTT/reduce-rtt 允许早期数据被重放，也改变握手形态。延迟"
     "收益小，重放和指纹成本真实存在。",
     "Disable zero-RTT unless latency is critical.",
     "除非延迟至关重要，否则关掉 zero-RTT。",
     '"zero_rtt_handshake": false')
_def("robust/wireguard-plain-fingerprint", "info",
     "Plain WireGuard is trivially fingerprinted",
     "裸 WireGuard 极易被指纹识别",
     "WireGuard's handshake has a fixed, well-known packet shape; "
     "middleboxes identify and block it by signature alone, no "
     "decryption needed. This is a protocol property, not a "
     "misconfiguration -- but know it before relying on WG in a "
     "restricted network.",
     "WireGuard 握手有固定、广为人知的包形态；流量分类设备仅凭签名就能"
     "识别阻断，无需解密。这是协议属性，不是配置错误——但在受限"
     "网络依赖 WG 前要知道。",
     "Wrap WireGuard (udp2raw/wstunnel/AmneziaWG-style obfuscation) "
     "or use Reality/Hysteria2 where fingerprinting matters.",
     "给 WireGuard 套混淆（udp2raw/wstunnel/AmneziaWG 式），或在"
     "指纹重要处用 Reality/Hysteria2。",
     "# wrap: udp2raw / wstunnel, or switch protocol")
_def("robust/wireguard-default-port", "info",
     "WireGuard endpoint uses default port 51820",
     "WireGuard 端点使用默认端口 51820",
     "Port 51820 is WireGuard's default and a first place scanners "
     "and middleboxes look. Changing it does not hide the handshake, "
     "but avoids the cheapest blocklists.",
     "51820 是 WireGuard 默认端口，扫描器和流量分类设备先看这里。换端口"
     "藏不住握手，但能避开最廉价的阻断名单。",
     "Use a non-default UDP port (e.g. 443/udp where allowed).",
     "用非默认 UDP 端口（如允许时 443/udp）。",
     "Endpoint = example.com:443")
_def("robust/wireguard-no-preshared-key", "info",
     "WireGuard peer has no PresharedKey",
     "WireGuard 对端没有 PresharedKey",
     "Without a PresharedKey, WireGuard relies only on Curve25519. "
     "A PSK adds a symmetric layer (post-quantum hedge) and makes "
     "captured handshakes harder to use later.",
     "没有 PresharedKey 时 WireGuard 只靠 Curve25519。PSK 增加对称"
     "层（后量子对冲），也让被捕获的握手更难日后利用。",
     "Generate a PresharedKey per peer (wg genpsk) and set it on "
     "both ends.",
     "每个对端生成 PresharedKey（wg genpsk），两端都设置。",
     "PresharedKey = <base64-key>")
_def("robust/xray-fragment-weak-params", "info",
     "Fragment parameters look ineffective",
     "Fragment 参数看起来无效",
     "Fragment length is large or interval is 0: the ClientHello "
     "may stay in one segment or be merged by the kernel, so SNI "
     "matching still works. Effective fragmentation uses small "
     "lengths and a real interval, with tcpNoDelay.",
     "Fragment length 太大或 interval 为 0：ClientHello 可能仍在一个"
     "段里或被内核合并，SNI 匹配照样生效。有效分片要用小 length、"
     "真实 interval，并开 tcpNoDelay。",
     "Use packets tlshello, length like 10-20, interval like 10-20, "
     "and sockopt tcpNoDelay true.",
     "packets 用 tlshello，length 如 10-20，interval 如 10-20，"
     "sockopt 开 tcpNoDelay。",
     '"fragment": { "packets": "tlshello", "length": "10-20",\n'
     '  "interval": "10-20" }')
_def("robust/xray-kcp-no-header-obfs", "info",
     "mKCP without header obfuscation",
     "mKCP 没有头部混淆",
     "KCP header type none leaves a recognizable UDP shape. "
     "Header obfuscation (srtp/utp/wechat-video etc.) plus a seed "
     "makes it look like other UDP media.",
     "KCP header type 为 none 会留下可识别的 UDP 形态。头部混淆"
     "（srtp/utp/wechat-video 等）加 seed 能让它像其他 UDP 媒体。",
     "Set kcpSettings header type and a random seed on both ends.",
     "两端都设 kcpSettings header type 和随机 seed。",
     '"kcpSettings": { "header": { "type": "srtp" },\n'
     '  "seed": "<random>" }')
_def("robust/xray-quic-security-none", "warn",
     "QUIC transport security is none",
     "QUIC 传输 security 是 none",
     "QUIC streamSettings security none removes the TLS layer QUIC "
     "normally carries. The flow is classifiable and content "
     "protection depends entirely on the inner protocol.",
     "QUIC streamSettings security 为 none 移除了 QUIC 通常携带的 "
     "TLS 层。流量可分类，内容保护完全靠内层协议。",
     "Use security tls with a real serverName for QUIC transport.",
     "QUIC 传输用 security tls 并设真实 serverName。",
     '"security": "tls", "tlsSettings":\n'
     '  { "serverName": "www.example.com" }')
_def("robust/cdn-host-mismatch", "info",
     "Transport Host does not match SNI (CDN-unfriendly)",
     "传输 Host 与 SNI 不匹配（对 CDN 不友好）",
     "The ws/http Host header differs from the TLS SNI, or is "
     "absent while the endpoint differs from the SNI (the default "
     "Host is not the SNI; some providers then answer 403). CDNs "
     "route by SNI+Host; a mismatch breaks CDN fronting and looks "
     "hand-assembled to DPI.",
     "ws/http 的 Host 头与 TLS SNI 不同，或在端点与 SNI 不同时"
     "根本没写 Host（默认 Host 不是 SNI，有些服务商会因此回 "
     "403）。CDN 按 SNI+Host 路由；不匹配会破坏 CDN 前置，"
     "也让 DPI 看出是手工拼的。",
     "Align Host, SNI and the CDN hostname.",
     "让 Host、SNI 和 CDN 主机名一致。",
     '"headers": { "Host": "www.example.com" }')
_def("robust/http-proxy-plaintext-node", "warn",
     "Node is a plaintext HTTP/SOCKS proxy to a public server",
     "节点是连到公共服务器的明文 HTTP/SOCKS 代理",
     "This node is plain http/socks to a remote server: credentials "
     "and destinations cross the network in clear text and are "
     "trivially blocked.",
     "这个节点是连到远程服务器的明文 http/socks：凭证和去向明文过"
     "网络，极易被阻断。",
     "Use an encrypted protocol (Reality/Hysteria2/Trojan) for "
     "remote nodes; keep plain socks/http for localhost only.",
     "远程节点用加密协议（Reality/Hysteria2/Trojan）；明文 socks/"
     "http 只用于本机。",
     '"type": "vless"  // with tls/reality')


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _dicts(v: Any) -> list[dict]:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _as_list(v: Any) -> list:
    if isinstance(v, list):
        return v
    return [] if v is None else [v]


def _d(v: Any) -> dict:
    return v if isinstance(v, dict) else {}


def _s(v: Any) -> str:
    return v.strip().lower() if isinstance(v, str) else ""


def _net(v: Any):
    try:
        return ipaddress.ip_network(str(v), strict=False)
    except (ValueError, TypeError):
        return None


_NON_PUBLIC_NETS = tuple(ipaddress.ip_network(c) for c in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "240.0.0.0/4", "255.255.255.255/32",
    "::/128", "::1/128", "64:ff9b::/96", "100::/64",
    "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8",
))


def _is_broad_public(v: Any) -> bool:
    net = _net(v)
    if net is None:
        return False
    # Explicit ranges, not net.is_private: its answer for broad
    # nets (0.0.0.0/1) differs across Python versions, and this
    # check must be deterministic.  A net counts as non-public
    # only when wholly inside a non-public range.
    if any(net.version == r.version and net.subnet_of(r)
           for r in _NON_PUBLIC_NETS):
        return False
    # APNs 17.0.0.0/8 style service ranges are legitimate exclusions.
    if net.version == 4 and net.prefixlen >= 8 and str(net.network_address).startswith("17."):
        return False
    return net.prefixlen <= 8 if net.version == 4 else net.prefixlen <= 16


def _is_ip(v: Any) -> bool:
    try:
        ipaddress.ip_address(str(v).strip("[]"))
        return True
    except (ValueError, TypeError):
        return False


_NON_AEAD_SS = ("rc4", "cfb", "ctr", "des", "bf-", "cast5", "idea",
                "seed", "salsa20", "chacha20-ietf", "aes-128-ctr",
                "aes-192-ctr", "aes-256-ctr", "camellia")


def _ss_non_aead(method: str) -> bool:
    m = method.lower()
    if not m or "2022" in m or "gcm" in m or "poly1305" in m:
        return False
    if m == "chacha20" or m == "chacha20-ietf":
        return True
    return any(k in m for k in _NON_AEAD_SS)


def _weak_password(pw: Any) -> bool:
    return isinstance(pw, str) and 0 < len(pw) < 12


def _unusual_tls_port(port: Any) -> bool:
    return (isinstance(port, int) and not isinstance(port, bool)
            and port not in (443, 8443, 2053, 2083, 2087, 2096, 80))


def _tls_old_min(v: Any) -> bool:
    return _s(v) in ("1.0", "1.1", "tls1.0", "tls1.1", "tlsv1", "tlsv1.1")


_WEAK_CIPHERS = ("rc4", "3des", "des-", "null", "export", "md5",
                 "tls_rsa_with", "rsa_with_rc4", "rsa_with_3des")


def _weak_ciphers(v: Any) -> bool:
    return any(any(k in _s(c) for k in _WEAK_CIPHERS) for c in _as_list(v))


_UNUSUAL_FP = {"random", "randomized", "360", "qq", "unsafe"}


def _check_tls_shape(out: list, tls: dict, path: str,
                     transport: str = "") -> None:
    if not tls:
        return
    if _tls_old_min(tls.get("min_version") or tls.get("minVersion")):
        out.append(("robust/tls-min-version-old", path, ""))
    if _weak_ciphers(tls.get("cipher_suites") or tls.get("cipherSuites")):
        out.append(("robust/tls-weak-cipher-suites", path, ""))
    utls = _d(tls.get("utls"))
    fp = _s(utls.get("fingerprint") or tls.get("fingerprint"))
    if fp in _UNUSUAL_FP:
        out.append(("robust/utls-fingerprint-unusual", path, fp))
    if tls.get("disable_sni") is True:
        out.append(("robust/disable-sni", path, ""))
    alpn = [_s(a) for a in _as_list(tls.get("alpn"))]
    if transport == "grpc" and alpn and "h2" not in alpn:
        out.append(("robust/alpn-transport-mismatch", path, "grpc"))
    if transport in ("ws", "websocket", "httpupgrade") and alpn == ["h2"]:
        out.append(("robust/alpn-transport-mismatch", path, transport))


def _check_reality_client(out: list, tls: dict, path: str) -> None:
    reality = _d(tls.get("reality"))
    if not reality.get("enabled"):
        return
    short_id = reality.get("short_id")
    if isinstance(short_id, str) and short_id.strip("0") == "":
        out.append(("robust/reality-short-id-empty", path, ""))


# --------------------------------------------------------------------------- #
# Apple split / TUN-exclude conflict (sing-box, first-match simulation)
# --------------------------------------------------------------------------- #
# Only ranges/domains with a verified service mapping are listed; a
# guessed range would make the conflict check false-positive-prone.
_APPLE_NET = ipaddress.ip_network("17.0.0.0/8")
_APPLE_SUFFIXES = ("apple.com", "icloud.com")
_PROXY_OUTBOUND_TYPES = {
    "vless", "vmess", "trojan", "shadowsocks", "shadowtls",
    "hysteria", "hysteria2", "tuic", "wireguard", "tailscale",
    "ssh", "socks", "http", "anytls", "tor",
}
# Rule fields that narrow a domain match in ways a static host
# simulation cannot guarantee; a rule carrying any of these is not
# treated as matching (conservative: no finding from a guess).
_NARROWING_RULE_KEYS = (
    "ip_cidr", "ip_is_private", "source_ip_cidr",
    "source_ip_is_private", "process_name", "process_path",
    "package_name", "user", "user_id", "clash_mode", "protocol",
    "ip_version", "source_port", "source_port_range", "port_range",
    "wifi_ssid", "wifi_bssid", "network_type",
    "network_is_expensive", "network_is_constrained",
    "rule_set_ip_cidr_match_source", "source_mac_address",
    "preferred_by", "auth_user",
)


def _tag_of(item: dict) -> str:
    tag = item.get("tag")
    return tag if isinstance(tag, str) else ""


def _outbound_class(tag: Any, by_tag: dict, seen: frozenset = frozenset()
                    ) -> str:
    """proxy / direct / block / unknown for an outbound tag.

    Determined from the outbounds (+endpoints) list, never from the
    tag name -- except an undefined literal "direct", whose intent
    is unambiguous (an undefined-outbound error fires elsewhere).
    A selector/urltest counts as proxy when any member is a proxy
    (proxy intent) and as direct only when every member is direct.
    """
    if not isinstance(tag, str) or not tag or tag in seen:
        return "unknown"
    ob = by_tag.get(tag)
    if ob is None:
        return "direct" if tag == "direct" else "unknown"
    typ = _s(ob.get("type"))
    if typ == "direct":
        return "direct"
    if typ in ("block", "dns"):
        return "block"
    if typ in _PROXY_OUTBOUND_TYPES:
        return "proxy"
    if typ in ("selector", "urltest"):
        members = [_outbound_class(m, by_tag, seen | {tag})
                   for m in _as_list(ob.get("outbounds"))]
        if "proxy" in members:
            return "proxy"
        if members and all(m == "direct" for m in members):
            return "direct"
    return "unknown"


def _is_apple_host(host: str) -> bool:
    return any(host == s or host.endswith("." + s)
               for s in _APPLE_SUFFIXES)


def _rule_set_is_apple(tag: Any, defs: dict) -> bool:
    if not isinstance(tag, str):
        return False
    low = tag.strip().lower()
    if low in ("geosite-apple", "geosite:apple"):
        return True
    definition = defs.get(tag) or {}
    for key in ("url", "path"):
        value = definition.get(key)
        if isinstance(value, str) and \
                "geosite-apple" in value.lower():
            return True
    return False


def _flatten_rules(rules: list, inherited: dict | None = None
                   ) -> list[dict]:
    """Flatten logical rules into matcher dicts with effective
    outbound/action. AND-of-OR and inverted rules become narrowed
    (never match in simulation)."""
    out: list[dict] = []
    inherited = inherited or {}
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        merged = dict(inherited)
        for key in ("outbound", "action", "network", "port"):
            if rule.get(key) is not None:
                merged[key] = rule.get(key)
        if rule.get("invert") is True:
            merged["narrowed"] = True
        if _s(rule.get("type")) == "logical":
            subs = [s for s in _as_list(rule.get("rules"))
                    if isinstance(s, dict)]
            if _s(rule.get("mode")) == "and" and subs and all(
                    _s(s.get("type")) != "logical" for s in subs):
                combined = dict(merged)
                for sub in subs:
                    if sub.get("invert") is True:
                        combined["narrowed"] = True
                    for key, value in sub.items():
                        if key in ("type", "mode", "rules", "invert"):
                            continue
                        if key in ("domain", "domain_suffix",
                                   "domain_keyword", "domain_regex",
                                   "rule_set"):
                            combined[key] = _as_list(
                                combined.get(key)) + _as_list(value)
                        elif combined.get(key) is None:
                            combined[key] = value
                out.append(combined)
            elif _s(rule.get("mode")) == "or":
                out.extend(_flatten_rules(subs, merged))
            else:
                merged["narrowed"] = True
                out.append(merged)
            continue
        for key, value in rule.items():
            if key not in merged:
                merged[key] = value
        out.append(merged)
    return out


def _rule_matches_host(rule: dict, host: str, port: int,
                       rs_defs: dict) -> tuple[bool, bool]:
    """(matches, explicit_apple_matcher) for a simulated host:port.

    Matcher groups present in one rule are ANDed (sing-box
    semantics); values inside a group are ORed. Unknown rule_sets
    and narrowing fields make the rule not match -- the simulation
    only claims what it can prove.
    """
    if rule.get("narrowed"):
        return False, False
    if any(rule.get(k) not in (None, [], False)
           for k in _NARROWING_RULE_KEYS):
        return False, False
    network = _s(rule.get("network"))
    if network and network != "tcp":
        return False, False
    ports = [p for p in _as_list(rule.get("port"))
             if isinstance(p, int) and not isinstance(p, bool)]
    if rule.get("port") is not None and port not in ports:
        return False, False
    groups = 0
    explicit_apple = False
    domains = [_s(d).rstrip(".") for d in _as_list(rule.get("domain"))]
    if domains:
        groups += 1
        if host not in domains:
            return False, False
        explicit_apple = explicit_apple or _is_apple_host(host)
    suffixes = [_s(s).lstrip(".").rstrip(".")
                for s in _as_list(rule.get("domain_suffix"))]
    if suffixes:
        groups += 1
        hit = [s for s in suffixes
               if host == s or host.endswith("." + s)]
        if not hit:
            return False, False
        explicit_apple = explicit_apple or any(
            s in _APPLE_SUFFIXES or _is_apple_host(s) for s in hit)
    keywords = [_s(k) for k in _as_list(rule.get("domain_keyword"))]
    if keywords:
        groups += 1
        if not any(k and k in host for k in keywords):
            return False, False
    regexes = [r for r in _as_list(rule.get("domain_regex"))
               if isinstance(r, str)]
    if regexes:
        groups += 1
        try:
            if not any(re.search(r, host) for r in regexes):
                return False, False
        except re.error:
            return False, False
    rule_sets = _as_list(rule.get("rule_set"))
    if rule_sets:
        groups += 1
        matched = False
        for tag in rule_sets:
            if _rule_set_is_apple(tag, rs_defs) and _is_apple_host(host):
                matched = True
                explicit_apple = True
                continue
            definition = rs_defs.get(tag) if isinstance(tag, str) \
                else None
            if definition and _s(definition.get("type")) == "inline":
                for sub in _flatten_rules(
                        _dicts(definition.get("rules"))):
                    sub_match, sub_apple = _rule_matches_host(
                        sub, host, port, rs_defs)
                    if sub_match:
                        matched = True
                        explicit_apple = explicit_apple or sub_apple
        if not matched:
            return False, False
    return groups > 0, explicit_apple


def _simulate_host(flat_rules: list, host: str, port: int,
                   rs_defs: dict, by_tag: dict,
                   final_tag: Any) -> tuple[str, bool]:
    """First-match (class, explicit_apple) for host:port, falling
    back to route.final (or the first outbound, sing-box default)."""
    for rule in flat_rules:
        matched, explicit = _rule_matches_host(
            rule, host, port, rs_defs)
        if not matched:
            continue
        action = _s(rule.get("action"))
        if action in ("reject", "block"):
            return "block", explicit
        if action in ("", "route") and rule.get("outbound"):
            return _outbound_class(rule.get("outbound"), by_tag), \
                explicit
    return _outbound_class(final_tag, by_tag), False


def _resolver_tag(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        server = value.get("server")
        return server if isinstance(server, str) else ""
    return ""


_ENCRYPTED_DNS_KINDS = ("https", "tls", "quic", "h3")


def _dns_kind_host(server: dict) -> tuple[str, str]:
    """(kind, host) for new-style type/server and legacy address."""
    kind = _s(server.get("type"))
    host = server.get("server")
    if kind:
        return kind, host.strip().lower() \
            if isinstance(host, str) else ""
    address = server.get("address")
    if isinstance(address, str) and "://" in address:
        scheme, rest = address.split("://", 1)
        host = rest.split("/", 1)[0].split("#", 1)[0]
        host = host.rsplit("@", 1)[-1].rsplit(":", 1)[0] \
            if not host.startswith("[") else host
        return scheme.strip().lower(), host.strip("[]").lower()
    if isinstance(address, str) and address:
        return "udp", address.strip().lower()
    return "", ""


# --------------------------------------------------------------------------- #
# sing-box
# --------------------------------------------------------------------------- #
def singbox_extra(cfg: dict) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    inbounds = _dicts(cfg.get("inbounds"))
    outbounds = _dicts(cfg.get("outbounds"))
    dns = _d(cfg.get("dns"))
    dns_servers = _dicts(dns.get("servers"))
    dns_rules = _dicts(dns.get("rules"))
    route = _d(cfg.get("route"))
    route_rules = _dicts(route.get("rules"))
    tun = next((i for i in inbounds if _s(i.get("type")) == "tun"), None)

    if tun is not None:
        if not any(_s(r.get("action")) == "hijack-dns" for r in route_rules):
            out.append(("leak/singbox-tun-no-dns-hijack", "route.rules", ""))
        addrs = [str(a) for a in _as_list(tun.get("address"))]
        if addrs and not any(":" in a for a in addrs):
            out.append(("leak/singbox-tun-ipv4-only", "inbounds", ""))
        for excl in _as_list(tun.get("route_exclude_address")):
            if _is_broad_public(excl):
                out.append(("leak/singbox-route-exclude-public",
                            "inbounds.route_exclude_address", str(excl)))
        def _rejects(ports: set, proto: str = "") -> bool:
            for r in route_rules:
                if _s(r.get("action")) not in ("reject", "block"):
                    continue
                if proto and _s(r.get("protocol")) == proto:
                    return True
                ps = {p for p in _as_list(r.get("port"))
                      if isinstance(p, int)}
                if ps & ports and _s(r.get("network")) in ("udp", ""):
                    return True
            return False
        if not _rejects({443}, "quic"):
            out.append(("leak/singbox-quic-not-blocked", "route.rules", ""))
        if not _rejects({3478, 5349}):
            out.append(("leak/singbox-stun-not-blocked", "route.rules", ""))

    for i, r in enumerate(route_rules):
        cidrs = [str(c) for c in _as_list(r.get("ip_cidr"))]
        if any(c in ("0.0.0.0/0", "::/0") for c in cidrs) and \
                _s(r.get("outbound")) == "direct":
            out.append(("leak/singbox-direct-catchall-rule",
                        f"route.rules[{i}]", ""))
        if (r.get("process_name") or r.get("process_path")) and \
                _s(r.get("outbound")) == "direct":
            out.append(("leak/singbox-process-direct",
                        f"route.rules[{i}]", ""))
        suffixes = [str(s).lower().rstrip(".")
                    for s in _as_list(r.get("domain_suffix"))]
        # Dot boundary required: "notapple.com" is not Apple, while
        # "apple.com" / ".apple.com" / "push.apple.com" are.
        if any(s in ("apple.com", "icloud.com")
               or s.endswith((".apple.com", ".icloud.com"))
               for s in suffixes) and _s(r.get("outbound")) == "direct":
            out.append(("leak/singbox-apple-direct-tradeoff",
                        f"route.rules[{i}]", ""))
            break

    # Apple split / TUN-exclude conflict: first-match simulation so
    # earlier direct exceptions, the final outbound and the TUN
    # exclusion itself all suppress findings they make moot. Only
    # fires on combinations (exclude+proxy rule, Apple-proxy
    # without its exceptions); either half alone is a legitimate
    # deliberate setup and stays silent.
    ob_by_tag = {_tag_of(ob): ob for ob in
                 outbounds + _dicts(cfg.get("endpoints"))
                 if _tag_of(ob)}
    rs_defs = {_tag_of(rs): rs
               for rs in _dicts(route.get("rule_set")) if _tag_of(rs)}
    flat_rules = _flatten_rules(route_rules)
    final_tag = route.get("final") or (
        _tag_of(outbounds[0]) if outbounds else "")
    apple_proxy = any(
        cls == "proxy" and explicit for cls, explicit in (
            _simulate_host(flat_rules, "www.apple.com", 443,
                           rs_defs, ob_by_tag, final_tag),
            _simulate_host(flat_rules, "www.icloud.com", 443,
                           rs_defs, ob_by_tag, final_tag)))
    tun_excludes_apple = False
    if tun is not None:
        for excl in _as_list(tun.get("route_exclude_address")):
            net = _net(excl)
            if net is not None and net.version == 4 and \
                    net.prefixlen <= _APPLE_NET.prefixlen and \
                    _APPLE_NET.network_address in net:
                tun_excludes_apple = True
                break
    if apple_proxy and tun_excludes_apple:
        out.append(("leak/singbox-tun-exclude-defeats-apple-proxy",
                    "inbounds.route_exclude_address", "17.0.0.0/8"))
    if apple_proxy:
        auth_class, _ = _simulate_host(
            flat_rules, "cable.auth.com", 443,
            rs_defs, ob_by_tag, final_tag)
        if auth_class != "direct":
            out.append((
                "leak/singbox-apple-auth-no-direct-exception",
                "route.rules",
                "cable.auth.com routes " + auth_class))
        ua5v_class, _ = _simulate_host(
            flat_rules, "cable.ua5v.com", 443,
            rs_defs, ob_by_tag, final_tag)
        if ua5v_class in ("direct", "block"):
            out.append(("leak/singbox-apple-cable-ua5v-not-proxy",
                        "route.rules",
                        "cable.ua5v.com routes " + ua5v_class))
    push_class, push_explicit = _simulate_host(
        flat_rules, "push.apple.com", 5223,
        rs_defs, ob_by_tag, final_tag)
    if push_class == "proxy" and push_explicit \
            and not tun_excludes_apple:
        out.append(("leak/singbox-apple-push-proxy-risk",
                    "route.rules", "push.apple.com:5223 routes proxy"))

    rule_sets = {str(rs.get("tag")) for rs in _dicts(route.get("rule_set"))}
    used_sets = set()
    for r in route_rules + dns_rules:
        used_sets.update(str(x) for x in _as_list(r.get("rule_set")))
    if any("geoip" in s for s in used_sets) and \
            not any("geosite" in s for s in used_sets):
        out.append(("leak/singbox-geoip-only-split", "route", ""))

    # DNS
    by_tag = {str(s.get("tag")): s for s in dns_servers if s.get("tag")}
    final = by_tag.get(str(dns.get("final") or ""))
    if final is not None and _s(final.get("type")) in ("local", "dhcp"):
        out.append(("leak/singbox-dns-final-local", "dns.final", ""))
    if _s(dns.get("strategy")) in ("prefer_ipv6", "ipv6_only"):
        out.append(("leak/singbox-dns-ipv6-strategy", "dns.strategy", ""))
    resolver = by_tag.get(str(route.get("default_domain_resolver") or ""))
    if resolver is not None and _s(resolver.get("type")) in (
            "local", "dhcp", "udp", "tcp"):
        for s in dns_servers:
            if _s(s.get("type")) in ("https", "tls", "quic", "h3") and \
                    s.get("server") and not _is_ip(s.get("server")):
                out.append(("leak/singbox-doh-bootstrap-local",
                            "route.default_domain_resolver", ""))
                break
    # Bootstrap gap not covered elsewhere: dns/server-bootstrap
    # (no resolver at all), leak/singbox-doh-bootstrap-local
    # (plaintext default_domain_resolver) and
    # dns/bootstrap-detour-loop (node domain via its own detour)
    # already fire for those shapes. What remains: a resolver is
    # named but cannot/should not resolve the encrypted server's
    # hostname -- self/cycle, fakeip/rcode/hosts-without-entry, or
    # a plaintext/local per-server domain_resolver.
    default_resolver = _resolver_tag(route.get("default_domain_resolver"))
    for i, server in enumerate(dns_servers):
        kind, host = _dns_kind_host(server)
        if kind not in _ENCRYPTED_DNS_KINDS or not host \
                or _is_ip(host) or host == "localhost":
            continue
        own = _resolver_tag(server.get("domain_resolver"))
        tag = own or default_resolver
        if not tag:
            continue            # dns/server-bootstrap covers it
        target = by_tag.get(tag)
        if target is None:
            continue            # undefined-resolver checks cover it
        detail = ""
        if tag == _tag_of(server):
            detail = "domain_resolver points at itself"
        else:
            t_kind, t_host = _dns_kind_host(target)
            if t_kind in ("fakeip", "rcode"):
                detail = f"resolver '{tag}' is {t_kind}"
            elif t_kind == "hosts" and not target.get("path"):
                predefined = target.get("predefined")
                keys = {_s(k).rstrip(".") for k in predefined} \
                    if isinstance(predefined, dict) else set()
                if host not in keys:
                    detail = f"resolver '{tag}' is hosts with no " \
                             f"entry for the server hostname"
            elif own and t_kind in ("local", "dhcp", "udp", "tcp"):
                detail = f"per-server domain_resolver '{tag}' is " \
                         f"{t_kind} (plaintext/local)"
            elif t_kind in _ENCRYPTED_DNS_KINDS and t_host \
                    and not _is_ip(t_host):
                # Cycle back to this server through domain-named
                # encrypted resolvers: deadlock. A cycle not
                # involving this server fires on its own members.
                seen = {_tag_of(server), tag}
                current = target
                for _ in range(len(dns_servers) + 1):
                    nxt = _resolver_tag(
                        current.get("domain_resolver")) \
                        or default_resolver
                    if not nxt:
                        break
                    if nxt == _tag_of(server):
                        detail = "resolver chain cycles back to " \
                                 "this server"
                        break
                    if nxt in seen:
                        break
                    seen.add(nxt)
                    nxt_server = by_tag.get(nxt)
                    if nxt_server is None:
                        break
                    n_kind, n_host = _dns_kind_host(nxt_server)
                    if n_kind not in _ENCRYPTED_DNS_KINDS \
                            or not n_host or _is_ip(n_host):
                        break
                    current = nxt_server
        if detail:
            detour = server.get("detour")
            if isinstance(detour, str) and detour:
                detail += f"; detour '{detour}'"
            out.append(("leak/singbox-dns-bootstrap-resolver-unsafe",
                        f"dns.servers[{i}]", detail))
    for i, r in enumerate(dns_rules):
        qtypes = {_s(q).upper() for q in _as_list(r.get("query_type"))}
        server = by_tag.get(str(r.get("server") or ""))
        if server is not None and _s(server.get("type")) == "fakeip" \
                and qtypes and "A" in qtypes and "AAAA" not in qtypes:
            out.append(("leak/singbox-fakeip-a-only",
                        f"dns.rules[{i}]", ""))

    cache = _d(_d(cfg.get("experimental")).get("cache_file"))
    if cache.get("store_dns") is True:
        out.append(("leak/singbox-store-dns-privacy",
                    "experimental.cache_file", ""))
    ntp = _d(cfg.get("ntp"))
    if ntp.get("enabled") and _s(ntp.get("detour")) == "direct":
        out.append(("leak/singbox-ntp-direct", "ntp", ""))

    for i, ob in enumerate(outbounds):
        path = f"outbounds[{i}]"
        typ = _s(ob.get("type"))
        tls = _d(ob.get("tls"))
        transport = _d(ob.get("transport"))
        ttype = _s(transport.get("type"))
        if typ == "direct":
            # domain_strategy is the deprecated spelling; the modern
            # form is domain_resolver.strategy, falling back to
            # route.default_domain_resolver.strategy.  Reading only
            # the deprecated field missed every current config.
            strategy = _s(ob.get("domain_strategy")) or _s(
                _d(ob.get("domain_resolver")).get("strategy"))
            if not strategy and not ob.get("domain_resolver"):
                strategy = _s(_d(route.get(
                    "default_domain_resolver")).get("strategy"))
            if strategy in ("prefer_ipv6", "ipv6_only"):
                out.append(("leak/singbox-direct-ipv6-preference",
                            path, ""))
        if typ in ("vless", "vmess") and ob.get("server") and \
                not tls.get("enabled"):
            out.append(("robust/plain-vless-vmess-no-tls", path, typ))
        if typ == "vmess":
            if isinstance(ob.get("alter_id"), int) and ob["alter_id"] > 0:
                out.append(("robust/vmess-legacy-alterid", path, ""))
            if _s(ob.get("security")) == "none" and not tls.get("enabled"):
                out.append(("robust/vmess-security-none", path, ""))
        if typ == "shadowsocks":
            if _ss_non_aead(str(ob.get("method") or "")):
                out.append(("robust/ss-non-aead-cipher", path,
                            str(ob.get("method"))))
            if not ob.get("plugin"):
                out.append(("robust/ss-no-plugin-obfs", path, ""))
        if typ == "trojan" and _weak_password(ob.get("password")):
            out.append(("robust/trojan-weak-password", path, ""))
        if typ == "shadowtls" and ob.get("version") in (1, 2):
            out.append(("robust/shadowtls-old-version", path, ""))
        if typ == "hysteria2" and not _d(ob.get("obfs")).get("type"):
            out.append(("robust/hysteria2-no-obfs", path, ""))
        if typ == "tuic" and ob.get("zero_rtt_handshake") is True:
            out.append(("robust/tuic-zero-rtt", path, ""))
        if typ in ("http", "socks") and ob.get("server") and not (
                _is_ip(ob.get("server")) and is_private_ip(
                    ipaddress.ip_address(str(ob.get("server"))))):
            out.append(("robust/http-proxy-plaintext-node", path, typ))
        if tls.get("enabled") and _unusual_tls_port(ob.get("server_port")):
            out.append(("robust/unusual-port-tls", path,
                        str(ob.get("server_port"))))
        _check_tls_shape(out, tls, path + ".tls", ttype)
        _check_reality_client(out, tls, path + ".tls")
        reality = _d(tls.get("reality"))
        if reality.get("enabled") and tls.get("server_name"):
            # client SNI is the camouflage name by construction; only
            # flag when it is an IP literal.
            if _is_ip(tls.get("server_name")):
                out.append(("robust/reality-sni-mismatch", path, ""))
        ech = _d(tls.get("ech"))
        if ech.get("enabled") and not ech.get("config") and \
                not ech.get("config_path"):
            out.append(("robust/ech-query-plaintext-dns", path, ""))
        mux = _d(ob.get("multiplex"))
        if mux.get("enabled") and mux.get("padding") is not True:
            out.append(("robust/multiplex-no-padding", path, ""))
        if ttype in ("ws", "httpupgrade"):
            if str(transport.get("path") or "/") == "/":
                out.append(("robust/ws-path-root", path, ""))
            host = _s(_d(transport.get("headers")).get("Host")
                      or _d(transport.get("headers")).get("host"))
            sni = _s(tls.get("server_name"))
            if host and sni and host != sni:
                out.append(("robust/cdn-host-mismatch", path, ""))
            elif not host and sni and tls.get("enabled") \
                    and _s(ob.get("server")) \
                    and _s(ob.get("server")) != sni \
                    and not _is_ip(ob.get("server")):
                # Absent Host: sing-box does not default it to the
                # SNI, and some providers route strictly on
                # Host == SNI and answer 403 (external report,
                # multi-node). Info only: many servers accept the
                # default Host.
                out.append(("robust/cdn-host-mismatch", path, ""))
        if ttype == "grpc" and not str(
                transport.get("service_name") or "").strip():
            out.append(("robust/grpc-service-name-default", path, ""))

    for i, ib in enumerate(inbounds):
        tls = _d(ib.get("tls"))
        reality = _d(tls.get("reality"))
        if reality.get("enabled"):
            handshake = _d(reality.get("handshake"))
            server = handshake.get("server")
            if server and _is_ip(server):
                out.append(("robust/reality-dest-ip", f"inbounds[{i}]", ""))
            port = handshake.get("server_port")
            if isinstance(port, int) and port != 443:
                out.append(("robust/reality-dest-port-not-443",
                            f"inbounds[{i}]", str(port)))
            sni = _s(tls.get("server_name"))
            if sni and server and not _is_ip(server) and \
                    sni != _s(server):
                out.append(("robust/reality-sni-mismatch",
                            f"inbounds[{i}]", ""))
    return out


# --------------------------------------------------------------------------- #
# mihomo
# --------------------------------------------------------------------------- #
def _ns_plaintext(entry: Any) -> bool:
    if not isinstance(entry, str):
        return False
    e = entry.split("#", 1)[0].strip().lower()
    if e in ("system",):
        return True
    if e.startswith(("https://", "tls://", "quic://", "h3://", "dhcp://")):
        return False
    return True  # bare IP / udp:// / tcp://


def _ns_foreign(entry: Any) -> bool:
    if not isinstance(entry, str):
        return False
    e = entry.lower()
    return any(k in e for k in ("1.1.1.1", "8.8.8.8", "8.8.4.4",
                                "9.9.9.9", "cloudflare", "dns.google",
                                "quad9", "dns.adguard"))


def mihomo_extra(cfg: dict) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    dns = _d(cfg.get("dns"))
    tun = _d(cfg.get("tun"))
    rules = [str(r) for r in _as_list(cfg.get("rules")) if isinstance(r, str)]

    if tun.get("enable") and dns.get("enable") is not True:
        out.append(("leak/mihomo-dns-disabled-tun", "dns", ""))
    nameservers = _as_list(dns.get("nameserver"))
    if dns.get("respect-rules") is not True:
        for ns in nameservers:
            if isinstance(ns, str) and _ns_foreign(ns) and \
                    "#proxy" not in ns.lower() and "#rules" not in ns.lower():
                out.append(("leak/mihomo-respect-rules-off-foreign-dns",
                            "dns.nameserver", ""))
                break
    for ns in _as_list(dns.get("proxy-server-nameserver")):
        if _ns_plaintext(ns):
            out.append(("leak/mihomo-proxy-server-nameserver-plaintext",
                        "dns.proxy-server-nameserver", ""))
            break
    # Bootstrap gap: mihomo/default-nameserver-not-ip covers a
    # present-but-domain default-nameserver; absent/empty with a
    # domain-named encrypted nameserver was silent. A hosts entry
    # for the hostname is a valid bootstrap and suppresses this.
    if dns.get("enable") is not False and \
            not _as_list(dns.get("default-nameserver")):
        hosts = cfg.get("hosts")
        host_keys = {_s(k).rstrip(".") for k in hosts} \
            if isinstance(hosts, dict) else set()
        entries: list = []
        for key in ("nameserver", "fallback",
                    "proxy-server-nameserver", "direct-nameserver"):
            entries.extend(_as_list(dns.get(key)))
        for key in ("nameserver-policy",
                    "proxy-server-nameserver-policy"):
            policy = dns.get(key)
            if isinstance(policy, dict):
                for value in policy.values():
                    entries.extend(_as_list(value))
        for entry in entries:
            if not isinstance(entry, str) or "://" not in entry:
                continue
            scheme, rest = entry.split("://", 1)
            if scheme.strip().lower() not in _ENCRYPTED_DNS_KINDS:
                continue
            host = rest.split("/", 1)[0].split("#", 1)[0] \
                .split("?", 1)[0].rsplit("@", 1)[-1]
            if host.startswith("["):
                host = host.split("]", 1)[0].strip("[]")
            elif ":" in host:
                host = host.rsplit(":", 1)[0]
            host = host.strip().lower().rstrip(".")
            if host and not _is_ip(host) and host != "localhost" \
                    and host not in host_keys:
                out.append((
                    "leak/mihomo-dns-bootstrap-no-default-nameserver",
                    "dns.default-nameserver", host))
                break
    if any(_s(ns) == "system" for ns in _as_list(dns.get("direct-nameserver"))):
        out.append(("leak/mihomo-direct-nameserver-system",
                    "dns.direct-nameserver", ""))
    if any(_ns_plaintext(ns) for ns in _as_list(dns.get("fallback"))):
        out.append(("leak/mihomo-fallback-plaintext", "dns.fallback", ""))
    ff = _d(dns.get("fallback-filter"))
    if dns.get("fallback") and ff.get("geoip") is False:
        out.append(("leak/mihomo-fallback-filter-geoip-off",
                    "dns.fallback-filter", ""))
    all_ns = nameservers + _as_list(dns.get("fallback"))
    for ns in all_ns:
        if isinstance(ns, str) and "ecs=" in ns.lower():
            out.append(("leak/mihomo-ecs-param", "dns.nameserver", ""))
            break
    if _s(dns.get("enhanced-mode")) == "fake-ip":
        for ns in nameservers:
            if isinstance(ns, str) and re.search(
                    r"#disable-(qtype-[0-9]+|ipv4|ipv6)(?:&|$)", ns.lower()):
                out.append(("leak/mihomo-qtype-param-bare",
                            "dns.nameserver", ""))
                break
        for ns in nameservers:
            if isinstance(ns, str) and ns.startswith("https://") and \
                    "disable-qtype-65" not in ns.lower():
                out.append(("leak/mihomo-no-disable-qtype-65",
                            "dns.nameserver", ""))
                break
        mode = _s(dns.get("fake-ip-filter-mode")) or "blacklist"
        if mode == "blacklist":
            for f in _as_list(dns.get("fake-ip-filter")):
                fs = str(f).strip().lower().rstrip(".")
                # "+.lan" / "*.lan" / ".lan" / "lan" / "+.lan." are
                # the same whitelist entry; ".com" is as broad as
                # "+.com".  Compare the bare label only.
                m = re.fullmatch(r"(?:\+\.|\*\.|\.)?([a-z]{2,})", fs)
                if m and m.group(1) not in (
                        "lan", "local", "localdomain", "home",
                        "internal", "arpa", "onion"):
                    out.append(("leak/mihomo-fake-ip-filter-broad",
                                "dns.fake-ip-filter", str(f)))
                    break
    for i, rule in enumerate(rules):
        parts = [p.strip() for p in rule.split(",")]
        upper = [p.upper() for p in parts]
        if len(parts) >= 3 and upper[0] in ("IP-CIDR", "IP-CIDR6") and \
                parts[1] in ("0.0.0.0/0", "::/0") and \
                upper[2] == "DIRECT":
            out.append(("leak/mihomo-rule-direct-catchall",
                        f"rules[{i}]", ""))
        if len(parts) >= 3 and upper[0] == "GEOIP" and \
                upper[2] == "DIRECT" and "no-resolve" not in rule.lower():
            out.append(("leak/mihomo-geoip-direct-resolves",
                        f"rules[{i}]", ""))
        if len(parts) >= 3 and upper[0] == "DST-PORT" and \
                parts[1] == "53" and upper[2] == "DIRECT":
            out.append(("leak/mihomo-dst-port-53-direct", f"rules[{i}]", ""))
        if len(parts) >= 3 and upper[0] in ("PROCESS-NAME", "PROCESS-PATH") \
                and upper[2] == "DIRECT":
            out.append(("leak/mihomo-process-direct", f"rules[{i}]", ""))
    sniffer = _d(cfg.get("sniffer"))
    if sniffer.get("override-destination") is True:
        out.append(("leak/mihomo-sniffer-override-destination",
                    "sniffer", ""))
    if _d(cfg.get("profile")).get("store-fake-ip") is True:
        out.append(("leak/mihomo-store-fake-ip-privacy", "profile", ""))
    ntp = _d(cfg.get("ntp"))
    if ntp.get("enable") and not ntp.get("dialer-proxy"):
        out.append(("leak/mihomo-ntp-no-dialer-proxy", "ntp", ""))
    if tun.get("enable"):
        joined = " ".join(rules).upper()
        if "443" not in joined or "3478" not in joined:
            out.append(("leak/mihomo-quic-stun-not-blocked", "rules", ""))

    for i, p in enumerate(_dicts(cfg.get("proxies"))):
        path = f"proxies[{i}]"
        typ = _s(p.get("type"))
        if typ in ("vless", "vmess") and p.get("server") and \
                p.get("tls") is not True and \
                not _d(p.get("reality-opts")):
            out.append(("robust/plain-vless-vmess-no-tls", path, typ))
        if typ == "vmess":
            if isinstance(p.get("alterId"), int) and p["alterId"] > 0:
                out.append(("robust/vmess-legacy-alterid", path, ""))
            if _s(p.get("cipher")) == "none" and p.get("tls") is not True:
                out.append(("robust/vmess-security-none", path, ""))
        if typ == "ss":
            if _ss_non_aead(str(p.get("cipher") or "")):
                out.append(("robust/ss-non-aead-cipher", path,
                            str(p.get("cipher"))))
            if not p.get("plugin"):
                out.append(("robust/ss-no-plugin-obfs", path, ""))
        if typ == "trojan" and _weak_password(p.get("password")):
            out.append(("robust/trojan-weak-password", path, ""))
        if typ == "hysteria2" and not p.get("obfs"):
            out.append(("robust/hysteria2-no-obfs", path, ""))
        if typ == "tuic" and p.get("reduce-rtt") is True:
            out.append(("robust/tuic-zero-rtt", path, ""))
        if typ == "wireguard":
            out.append(("robust/wireguard-plain-fingerprint", path, ""))
            if p.get("port") == 51820:
                out.append(("robust/wireguard-default-port", path, ""))
            if not p.get("pre-shared-key"):
                out.append(("robust/wireguard-no-preshared-key", path, ""))
        if typ in ("http", "socks5") and p.get("server") and \
                not (_is_ip(p.get("server")) and is_private_ip(
                    ipaddress.ip_address(str(p.get("server"))))):
            out.append(("robust/http-proxy-plaintext-node", path, typ))
        if p.get("tls") is True and _unusual_tls_port(p.get("port")):
            out.append(("robust/unusual-port-tls", path, str(p.get("port"))))
        fp = _s(p.get("client-fingerprint"))
        if fp in _UNUSUAL_FP:
            out.append(("robust/utls-fingerprint-unusual", path, fp))
        reality = _d(p.get("reality-opts"))
        if reality:
            sid = reality.get("short-id")
            if isinstance(sid, str) and sid.strip("0") == "":
                out.append(("robust/reality-short-id-empty", path, ""))
            sni = _s(p.get("servername") or p.get("sni"))
            if sni and _is_ip(sni):
                out.append(("robust/reality-sni-mismatch", path, ""))
        network = _s(p.get("network"))
        alpn = [_s(a) for a in _as_list(p.get("alpn"))]
        if network == "grpc" and alpn and "h2" not in alpn:
            out.append(("robust/alpn-transport-mismatch", path, "grpc"))
        if network in ("ws", "") and _d(p.get("ws-opts")):
            ws = _d(p.get("ws-opts"))
            if str(ws.get("path") or "/") == "/":
                out.append(("robust/ws-path-root", path, ""))
            host = _s(_d(ws.get("headers")).get("Host")
                      or _d(ws.get("headers")).get("host"))
            sni = _s(p.get("servername") or p.get("sni"))
            if host and sni and host != sni:
                out.append(("robust/cdn-host-mismatch", path, ""))
        if network == "grpc" and not str(
                _d(p.get("grpc-opts")).get("grpc-service-name") or "").strip():
            out.append(("robust/grpc-service-name-default", path, ""))
        smux = _d(p.get("smux"))
        if smux.get("enabled") and smux.get("padding") is not True:
            out.append(("robust/multiplex-no-padding", path, ""))
    return out


# --------------------------------------------------------------------------- #
# Xray / V2Ray
# --------------------------------------------------------------------------- #
def xray_extra(cfg: dict) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    dns = _d(cfg.get("dns"))
    for i, server in enumerate(_as_list(dns.get("servers"))):
        addr = server if isinstance(server, str) else \
            str(_d(server).get("address") or "")
        low = addr.lower()
        if "+local" in low:
            out.append(("leak/xray-dns-plus-local", f"dns.servers[{i}]", ""))
        if low == "localhost":
            out.append(("leak/xray-dns-localhost", f"dns.servers[{i}]", ""))
    if dns.get("clientIp") or dns.get("clientIP"):
        out.append(("leak/xray-dns-client-ip-ecs", "dns", ""))
    if dns.get("serveStale") is True and dns.get("serveExpiredTTL") == 0:
        out.append(("leak/xray-dns-serve-stale-forever", "dns", ""))
    if _s(dns.get("queryStrategy")) in ("useipv6", "forceipv6"):
        out.append(("leak/xray-dns-query-strategy-ipv6", "dns", ""))
    pools = _dicts(cfg.get("fakedns"))
    if pools and not any(":" in str(p.get("ipPool") or "") for p in pools):
        out.append(("leak/xray-fakedns-ipv4-only", "fakedns", ""))
    for key in ("observatory", "burstObservatory"):
        probe = str(_d(cfg.get(key)).get("probeUrl") or "")
        if probe.startswith("http://"):
            out.append(("leak/xray-observatory-plaintext-probe", key, ""))

    outbounds = _dicts(cfg.get("outbounds"))
    direct_tags = {str(o.get("tag")) for o in outbounds
                   if _s(o.get("protocol")) == "freedom"} | {"direct"}
    routing = _d(cfg.get("routing"))
    for i, rule in enumerate(_dicts(routing.get("rules"))):
        target = str(rule.get("outboundTag") or "")
        ips = [str(x) for x in _as_list(rule.get("ip"))]
        if target in direct_tags and any(
                x in ("0.0.0.0/0", "::/0") for x in ips):
            out.append(("leak/xray-rule-direct-catchall",
                        f"routing.rules[{i}]", ""))
        ports = str(rule.get("port") or "")
        if target in direct_tags and re.search(r"(^|,|-)53($|,|-)", ports):
            out.append(("leak/xray-rule-port53-direct",
                        f"routing.rules[{i}]", ""))

    for i, ib in enumerate(_dicts(cfg.get("inbounds"))):
        sniff = _d(ib.get("sniffing"))
        if sniff.get("enabled") and sniff.get("destOverride") and \
                sniff.get("routeOnly") is not True:
            out.append(("leak/xray-sniffing-rewrite-destination",
                        f"inbounds[{i}].sniffing", ""))
        if _s(ib.get("protocol")) == "socks" and \
                _d(ib.get("settings")).get("udp") is False:
            out.append(("leak/xray-socks-udp-disabled", f"inbounds[{i}]", ""))

    for i, ob in enumerate(outbounds):
        path = f"outbounds[{i}]"
        proto = _s(ob.get("protocol"))
        stream = _d(ob.get("streamSettings"))
        security = _s(stream.get("security"))
        network = _s(stream.get("network")) or "tcp"
        settings = _d(ob.get("settings"))
        if proto in ("vless", "vmess") and security in ("", "none") and \
                any(v.get("address") for v in _dicts(settings.get("vnext"))):
            out.append(("robust/plain-vless-vmess-no-tls", path, proto))
        if proto == "vmess":
            for vnext in _dicts(settings.get("vnext")):
                for user in _dicts(vnext.get("users")):
                    if isinstance(user.get("alterId"), int) and \
                            user["alterId"] > 0:
                        out.append(("robust/vmess-legacy-alterid", path, ""))
                    if _s(user.get("security")) == "none" and \
                            security in ("", "none"):
                        out.append(("robust/vmess-security-none", path, ""))
        if proto == "shadowsocks":
            for server in _dicts(settings.get("servers")):
                if _ss_non_aead(str(server.get("method") or "")):
                    out.append(("robust/ss-non-aead-cipher", path,
                                str(server.get("method"))))
        if proto == "trojan":
            for server in _dicts(settings.get("servers")):
                if _weak_password(server.get("password")):
                    out.append(("robust/trojan-weak-password", path, ""))
        if proto in ("http", "socks"):
            for server in _dicts(settings.get("servers")):
                addr = server.get("address")
                if addr and not (_is_ip(addr) and is_private_ip(
                        ipaddress.ip_address(str(addr)))):
                    out.append(("robust/http-proxy-plaintext-node",
                                path, proto))
        if proto == "wireguard":
            out.append(("robust/wireguard-plain-fingerprint", path, ""))
        if security == "reality":
            reality = _d(stream.get("realitySettings"))
            sid = reality.get("shortId")
            if isinstance(sid, str) and sid.strip("0") == "":
                out.append(("robust/reality-short-id-empty", path, ""))
            sni = _s(reality.get("serverName"))
            if sni and _is_ip(sni):
                out.append(("robust/reality-sni-mismatch", path, ""))
            fp = _s(reality.get("fingerprint"))
            if fp in _UNUSUAL_FP:
                out.append(("robust/utls-fingerprint-unusual", path, fp))
        tls = _d(stream.get("tlsSettings"))
        if tls:
            if _tls_old_min(tls.get("minVersion")):
                out.append(("robust/tls-min-version-old", path, ""))
            if _weak_ciphers(tls.get("cipherSuites")):
                out.append(("robust/tls-weak-cipher-suites", path, ""))
            fp = _s(tls.get("fingerprint"))
            if fp in _UNUSUAL_FP:
                out.append(("robust/utls-fingerprint-unusual", path, fp))
            alpn = [_s(a) for a in _as_list(tls.get("alpn"))]
            if network == "grpc" and alpn and "h2" not in alpn:
                out.append(("robust/alpn-transport-mismatch", path, "grpc"))
        if network == "ws":
            ws = _d(stream.get("wsSettings"))
            if str(ws.get("path") or "/") == "/":
                out.append(("robust/ws-path-root", path, ""))
            host = _s(_d(ws.get("headers")).get("Host")
                      or _d(ws.get("headers")).get("host"))
            sni = _s(tls.get("serverName")
                     or _d(stream.get("realitySettings")).get("serverName"))
            if host and sni and host != sni:
                out.append(("robust/cdn-host-mismatch", path, ""))
        if network == "grpc" and not str(
                _d(stream.get("grpcSettings")).get("serviceName")
                or "").strip():
            out.append(("robust/grpc-service-name-default", path, ""))
        if network == "kcp":
            kcp = _d(stream.get("kcpSettings"))
            # FinalMask UDP masks replace kcp header obfuscation.
            fm = _d(stream.get("finalmask"))
            has_udp_mask = bool(_dicts(fm.get("udp")))
            if not has_udp_mask and _s(
                    _d(kcp.get("header")).get("type")) in ("", "none"):
                out.append(("robust/xray-kcp-no-header-obfs", path, ""))
        if network == "quic" and security in ("", "none"):
            out.append(("robust/xray-quic-security-none", path, ""))
        fragment = _d(settings.get("fragment"))
        if fragment:
            length = str(fragment.get("length") or "")
            interval = str(fragment.get("interval") or "")
            nums = [int(n) for n in re.findall(r"[0-9]+", length)]
            if (nums and min(nums) > 100) or interval in ("0", "0-0"):
                out.append(("robust/xray-fragment-weak-params", path, ""))
        mux = _d(ob.get("mux"))
        if mux.get("enabled") and mux.get("padding") is not True:
            # Xray mux has no padding field in older versions; only
            # flag when the field exists and is off.
            if "padding" in mux:
                out.append(("robust/multiplex-no-padding", path, ""))
    # Server-side Reality dest checks (inbounds)
    for i, ib in enumerate(_dicts(cfg.get("inbounds"))):
        stream = _d(ib.get("streamSettings"))
        if _s(stream.get("security")) != "reality":
            continue
        reality = _d(stream.get("realitySettings"))
        dest = str(reality.get("dest") or "")
        if dest:
            host, _, port = dest.rpartition(":")
            if _is_ip(host or dest):
                out.append(("robust/reality-dest-ip", f"inbounds[{i}]", ""))
            if is_ascii_digits(port) and int(port) != 443:
                out.append(("robust/reality-dest-port-not-443",
                            f"inbounds[{i}]", port))
            names = [_s(n) for n in _as_list(reality.get("serverNames"))]
            if host and names and _s(host) not in names:
                out.append(("robust/reality-sni-mismatch",
                            f"inbounds[{i}]", ""))
    return out


# --------------------------------------------------------------------------- #
# Hysteria2 / TUIC / WireGuard / Shadowsocks
# --------------------------------------------------------------------------- #
def hy2_extra(cfg: dict, is_client: bool) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    if is_client:
        if not _d(cfg.get("obfs")).get("type"):
            out.append(("robust/hysteria2-no-obfs", "obfs", ""))
        server = str(cfg.get("server") or "")
        if server and not re.search(r":[0-9]+-[0-9]+", server) and \
                not cfg.get("ports"):
            out.append(("robust/hysteria2-no-port-hopping", "server", ""))
        socks5 = _d(cfg.get("socks5"))
        if socks5.get("disableUDP") is True:
            out.append(("leak/hysteria2-socks5-udp-disabled", "socks5", ""))
        route = _d(_d(cfg.get("tun")).get("route"))
        for key in ("ipv4Exclude", "ipv6Exclude"):
            for excl in _as_list(route.get(key)):
                if _is_broad_public(excl):
                    out.append(("leak/hysteria2-tun-exclude-public",
                                f"tun.route.{key}", str(excl)))
        bw = _d(cfg.get("bandwidth"))
        if bw.get("up") and bw.get("down"):
            out.append(("robust/hysteria2-brutal-fixed-bandwidth",
                        "bandwidth", ""))
    else:
        masq = _d(cfg.get("masquerade"))
        if not masq.get("type"):
            out.append(("robust/hysteria2-no-masquerade", "masquerade", ""))
        elif _s(masq.get("type")) in ("string", "file"):
            out.append(("robust/hysteria2-masquerade-weak",
                        "masquerade", str(masq.get("type"))))
        if not _d(cfg.get("obfs")).get("type"):
            out.append(("robust/hysteria2-no-obfs", "obfs", ""))
    return out


def tuic_extra(cfg: dict, is_client: bool) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    if cfg.get("zero_rtt_handshake") is True or \
            cfg.get("reduce_rtt") is True:
        out.append(("robust/tuic-zero-rtt", "zero_rtt_handshake", ""))
    if _s(cfg.get("udp_relay_mode")) == "quic":
        out.append(("leak/tuic-udp-relay-quic", "udp_relay_mode", ""))
    return out


def wg_extra(iface: dict, peers: list[dict]) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    out.append(("robust/wireguard-plain-fingerprint", "Interface", ""))
    dns = [str(x).strip() for x in str(iface.get("DNS") or "").split(",")
           if x.strip()]
    for entry in dns:
        if _is_ip(entry) and not is_private_ip(
                ipaddress.ip_address(entry)):
            out.append(("leak/wireguard-dns-public-plaintext", "DNS", entry))
            break
    for i, peer in enumerate(peers):
        endpoint = str(peer.get("Endpoint") or "")
        if endpoint.endswith(":51820"):
            out.append(("robust/wireguard-default-port",
                        f"Peer[{i}]", ""))
        if endpoint and not peer.get("PresharedKey"):
            out.append(("robust/wireguard-no-preshared-key",
                        f"Peer[{i}]", ""))
        allowed = [x.strip() for x in
                   str(peer.get("AllowedIPs") or "").split(",") if x.strip()]
        full = "0.0.0.0/0" in allowed
        if allowed and not full and dns:
            out.append(("leak/wireguard-split-dns-full", f"Peer[{i}]", ""))
    return out


def ss_extra(cfg: dict) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    servers = _dicts(cfg.get("servers")) or [cfg]
    for i, server in enumerate(servers):
        path = f"servers[{i}]" if cfg.get("servers") else ""
        method = str(server.get("method") or "")
        if _ss_non_aead(method):
            out.append(("robust/ss-non-aead-cipher", path, method))
        if not server.get("plugin"):
            out.append(("robust/ss-no-plugin-obfs", path, ""))
        if _s(server.get("mode") or cfg.get("mode")) == "tcp_only":
            out.append(("leak/shadowsocks-tcp-only-udp-leak", path, ""))
    return out


# --------------------------------------------------------------------------- #
# Sub-scores: leak resistance + robustness (additive)
# --------------------------------------------------------------------------- #
_LEAK_KEYWORDS = (
    "leak", "dns/", "fakeip", "ecs", "client-subnet", "hijack",
    "plaintext", "ipv6", "aaaa", "sni", "ech", "sniff", "direct",
    "exposure", "open-proxy", "allow-lan", "external-controller",
    "clash-api", "ntp", "store-dns", "store-fake", "webrtc", "stun",
    "quic-not-blocked", "bootstrap", "resolver", "nameserver",
    "fallback", "respect-rules", "process-direct", "geoip",
)
_ROBUST_KEYWORDS = (
    "robust", "reality", "utls", "fingerprint", "fragment", "obfs",
    "masquerade", "cipher", "aead", "vmess", "vless", "trojan",
    "shadowtls", "wireguard-plain", "port-hop", "brutal", "mux",
    "smux", "padding", "alpn", "disable-sni", "weak", "insecure",
    "skip-cert", "allowinsecure", "allow-insecure", "tls-",
    "transport/plaintext", "kcp", "zero-rtt", "spider", "short-id",
    "dest-", "flow", "vision", "ws-", "grpc", "xhttp", "cdn",
)


def classify(code: str) -> set[str]:
    """Which sub-score(s) a finding code counts against."""
    cats: set[str] = set()
    if code.startswith("leak/"):
        cats.add("leak")
    if code.startswith("robust/"):
        cats.add("robustness")
    low = code.lower()
    if any(k in low for k in _LEAK_KEYWORDS):
        cats.add("leak")
    if any(k in low for k in _ROBUST_KEYWORDS):
        cats.add("robustness")
    return cats


def sub_scores(findings) -> dict[str, int]:
    """Leak-resistance and robustness scores, 0-100 each.

    Same penalty weights as the health score (-15 error / -5 warn /
    -1 info) but counted once per code per category, so twenty
    copies of one mistake do not zero the sub-score.  Higher is
    safer.  These measure config shape only; they cannot prove a
    network will not leak or block (see docs/ANTI-LEAK.md).
    """
    weights = {"error": 15, "warn": 5, "info": 1}
    seen: set[tuple[str, str]] = set()
    penalty = {"leak": 0, "robustness": 0}
    for f in findings:
        sev = f.severity.value if hasattr(f.severity, "value") \
            else str(f.severity)
        for cat in classify(f.code):
            if (cat, f.code) in seen:
                continue
            seen.add((cat, f.code))
            penalty[cat] += weights.get(sev, 1)
    return {cat: max(0, 100 - p) for cat, p in penalty.items()}

# --------------------------------------------------------------------------- #
# Evidence grades (docs/ROADMAP-ROBUSTNESS.md): A measurement literature,
# B official documentation / documented core semantics, C community
# consensus or device observation, D inference.  Every hardening
# code carries a grade so output wording can be weighed against its
# evidence instead of treating all findings as equally proven
# (audit 2026-12-15: "evidence grades dropped").  Defaults: leak/*
# checks follow documented routing/DNS semantics (B); robust/*
# fingerprint claims are inference unless the protocol-robustness
# research (docs/internal research notes (not published)) graded them
# higher.  Overrides below are the exceptions; Apple split-routing
# guidance is observational (C), never official.
# --------------------------------------------------------------------------- #
_EVIDENCE_OVERRIDES: dict[str, str] = {
    # leak: observational / community (C)
    "leak/singbox-quic-not-blocked": "C",
    "leak/singbox-stun-not-blocked": "C",
    "leak/singbox-store-dns-privacy": "C",
    "leak/singbox-ntp-direct": "C",
    "leak/singbox-direct-ipv6-preference": "C",
    "leak/singbox-dns-ipv6-strategy": "C",
    "leak/singbox-apple-direct-tradeoff": "C",
    "leak/singbox-apple-auth-no-direct-exception": "C",
    "leak/singbox-apple-cable-ua5v-not-proxy": "C",
    "leak/singbox-apple-push-proxy-risk": "C",
    "leak/singbox-process-direct": "C",
    "leak/singbox-geoip-only-split": "C",
    "leak/mihomo-respect-rules-off-foreign-dns": "C",
    "leak/mihomo-direct-nameserver-system": "C",
    "leak/mihomo-fallback-filter-geoip-off": "C",
    "leak/mihomo-no-disable-qtype-65": "C",
    "leak/mihomo-qtype-param-bare": "B",
    "leak/mihomo-process-direct": "C",
    "leak/mihomo-store-fake-ip-privacy": "C",
    "leak/mihomo-ntp-no-dialer-proxy": "C",
    "leak/mihomo-quic-stun-not-blocked": "C",
    "leak/xray-dns-serve-stale-forever": "C",
    "leak/xray-dns-query-strategy-ipv6": "C",
    "leak/xray-socks-udp-disabled": "C",
    "leak/xray-observatory-plaintext-probe": "C",
    "leak/hysteria2-socks5-udp-disabled": "C",
    "leak/tuic-udp-relay-quic": "C",
    "leak/wireguard-dns-public-plaintext": "C",
    "leak/wireguard-split-dns-full": "C",
    "leak/shadowsocks-tcp-only-udp-leak": "C",
    # robust: measurement literature (A) per research doc
    "robust/plain-vless-vmess-no-tls": "A",
    "robust/ss-no-plugin-obfs": "A",
    "robust/wireguard-plain-fingerprint": "A",
    # robust: official documentation (B)
    "robust/vmess-legacy-alterid": "B",
    "robust/vmess-security-none": "B",
    "robust/ss-non-aead-cipher": "B",
    "robust/reality-sni-mismatch": "B",
    "robust/tls-min-version-old": "B",
    "robust/tls-weak-cipher-suites": "B",
    "robust/hysteria2-no-masquerade": "B",
    "robust/tuic-zero-rtt": "B",
    "robust/quic-security-none": "B",
    "robust/http-proxy-plaintext-node": "B",
    # robust: community consensus (C)
    "robust/trojan-weak-password": "C",
    "robust/unusual-port-tls": "C",
    "robust/reality-dest-ip": "C",
    "robust/reality-dest-port-not-443": "C",
    "robust/reality-short-id-empty": "C",
    "robust/utls-fingerprint-unusual": "C",
    "robust/alpn-transport-mismatch": "C",
    "robust/ws-path-root": "C",
    "robust/grpc-service-name-default": "C",
    "robust/disable-sni": "C",
    "robust/ech-query-plaintext-dns": "C",
    "robust/multiplex-no-padding": "C",
    "robust/shadowtls-old-version": "C",
    "robust/hysteria2-no-obfs": "C",
    "robust/hysteria2-masquerade-weak": "C",
    "robust/hysteria2-brutal-fixed-bandwidth": "C",
    "robust/xray-fragment-weak-params": "C",
    "robust/xray-kcp-no-header-obfs": "C",
    "robust/wireguard-default-port": "C",
}


def evidence_grade(code: str) -> str:
    """Evidence grade A-D for a hardening code, '' if not graded."""
    if code in _EVIDENCE_OVERRIDES:
        return _EVIDENCE_OVERRIDES[code]
    if code.startswith("leak/"):
        return "B"
    if code.startswith("robust/"):
        return "D"
    return ""


EVIDENCE_GRADES: dict[str, str] = {
    code: evidence_grade(code) for code in DEFS}
