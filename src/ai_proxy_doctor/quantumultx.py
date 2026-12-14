"""Quantumult X native config engine: geosite equivalence + DNS leak.

Quantumult X has no geosite. The equivalent is ``[filter_remote]``
domain rule lists (e.g. blackmatrix7 QuantumultX ``.list`` files)
bound with ``force-policy`` -- see docs/QUANTUMULTX-GEOSITE.md and
GEOSITE_QX_MAP below.

The DNS-leak mechanism this engine guards (official sample.conf,
crossutility/Quantumult-X): host rules match on the domain name, but
``geoip`` / ``ip-cidr`` / ``FILTER_REGION`` rules match on the IP, so
an unknown domain must be resolved locally before those rules can be
evaluated -- that local query is the leak. The official sample
documents the fix verbatim: "You can add below host-keyword rule to
skip the DNS query for all the non-matched hosts" --
``host-keyword, ., proxy`` before ``final``. Domains not in
``dns_exclusion_list`` get placeholder-IP (198.18.0.0/15) mapping and
resolve-on-remote, so proxied domains are never resolved locally.

Static only: filter_remote list contents are not fetched at check
time. Referenced lists are content-audited (downloaded and counted,
not just HEAD-checked) into QX_LIST_AUDIT below; re-audit with
scripts/audit_qx_lists.py. A list with IP rules is flagged even
when a local catch-all exists: whether QX evaluates remote IP rules
before the local catch-all (resolve-to-test) is not documented, so
the generator only references lists verified to have 0 IP rules.
"""

from __future__ import annotations

import re
from typing import Any

from .checks import Finding, Severity, _clean, _enrich

CORE = "quantumultx"

# geosite category -> (blackmatrix7 QuantumultX list name, policy).
# URLs verified HTTP 200 on 2026-12-15. This is equivalence, not
# identity: list contents are maintained by blackmatrix7, not by the
# geosite (v2fly/SagerNet) maintainers, and categories without a
# domain-list counterpart have no QX equivalent.
_BM7 = ("https://raw.githubusercontent.com/blackmatrix7/"
        "ios_rule_script/master/rule/QuantumultX")
GEOSITE_QX_MAP: dict[str, tuple[str, str]] = {
    "geosite:cn": ("ChinaMaxNoIP", "direct"),
    "geosite:geolocation-cn": ("ChinaMaxNoIP", "direct"),
    "geosite:geolocation-!cn": ("Global", "proxy"),
    "geosite:apple": ("Apple", "direct"),
    "geosite:google": ("Google", "proxy"),
    "geosite:youtube": ("YouTube", "proxy"),
    "geosite:netflix": ("Netflix", "proxy"),
    "geosite:telegram": ("Telegram", "proxy"),
    "geosite:microsoft": ("Microsoft", "direct"),
    "geosite:category-ads-all": ("Advertising", "reject"),
}


def qx_list_url(name: str) -> str:
    return f"{_BM7}/{name}/{name}.list"


# Content audit of every blackmatrix7 QuantumultX list this project
# references (generator, geosite map, examples, docs): downloaded and
# counted 2026-12-15 via scripts/audit_qx_lists.py. name ->
# (total rules, IP rules [ip-cidr/ip6-cidr/geoip/ip-asn], date).
# Only 0-IP lists may be referenced by the generator.
QX_LIST_AUDIT: dict[str, tuple[int, int, str]] = {
    "ChinaMaxNoIP": (110230, 0, "2026-12-15"),
    "Microsoft": (712, 0, "2026-12-15"),
    "Global": (36014, 119, "2026-12-15"),
    "Apple": (1880, 13, "2026-12-15"),
    "Google": (711, 5, "2026-12-15"),
    "YouTube": (196, 3, "2026-12-15"),
    "Netflix": (1158, 1119, "2026-12-15"),
    "Telegram": (40, 15, "2026-12-15"),
    "Advertising": (291159, 489, "2026-12-15"),
    "China": (3753, 21, "2026-12-15"),
    "ChinaMax": (123114, 12557, "2026-12-15"),
    "Proxy": (7502, 100, "2026-12-15"),
    "Privacy": (39936, 11, "2026-12-15"),
}
_IP_LISTS = {name.lower() for name, (_t, ip, _d)
             in QX_LIST_AUDIT.items() if ip > 0}
_NOIP_SUGGEST = {"china": "ChinaMaxNoIP", "chinamax": "ChinaMaxNoIP",
                 "global": "drop it (redundant under the proxy "
                           "catch-all)",
                 "apple": "local host-suffix rules"}

_SECTIONS = {"general", "dns", "policy", "server_remote",
             "server_local", "filter_remote", "filter_local",
             "rewrite_remote", "rewrite_local", "task_local",
             "http_backend", "mitm"}
_HOST_RULES = {"host", "host-suffix", "host-keyword", "host-wildcard",
               "user-agent"}
_IP_RULES = {"geoip", "ip-cidr", "ip6-cidr", "ip-asn"}
_KNOWN_RULES = _HOST_RULES | _IP_RULES | {"final"}
_BUILTIN_POLICIES = {"direct", "proxy", "reject", "reject-drop",
                     "reject-200", "reject-img", "reject-dict",
                     "reject-array", "pass"}

_SECTION_RE = re.compile(r"^\s*\[([A-Za-z_][\w-]*)\]\s*$")


def looks_like_quantumultx(text: str) -> bool:
    """QX markers: [filter_local]/[filter_remote]/[server_local], or
    [general] with dns_exclusion_list. Surge ([Proxy]/[Rule]) and
    WireGuard ([Interface]/[Peer]) do not match."""
    sections = set()
    for line in text.splitlines()[:400]:
        m = _SECTION_RE.match(line)
        if m:
            sections.add(m.group(1).lower())
    if sections & {"filter_local", "filter_remote", "server_local",
                   "server_remote"}:
        return True
    return "general" in sections and "dns_exclusion_list" in text


def _split_params(rest: str) -> tuple[list[str], dict[str, str]]:
    """Split 'a, b, key=value, flag' respecting simple commas."""
    parts = [p.strip() for p in rest.split(",")]
    positional, params = [], {}
    for part in parts:
        if not part:
            continue
        if "=" in part and not part.startswith(("http://", "https://")):
            key, _, value = part.partition("=")
            params[key.strip().lower()] = value.strip()
        else:
            positional.append(part)
    return positional, params


def parse_quantumultx(text: str) -> dict[str, Any]:
    """Parse QX .conf text into a structured dict. Never raises on
    malformed lines (they are recorded for the checker)."""
    sections: dict[str, list[dict[str, Any]]] = {}
    current: str | None = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith((";", "#", "//")):
            continue
        m = _SECTION_RE.match(line)
        if m:
            current = m.group(1).lower()
            sections.setdefault(current, [])
            continue
        if current is None:
            continue
        sections.setdefault(current, []).append(
            {"line": lineno, "raw": line})
    return {"_quantumultx": True, "sections": sections}


def _entries(cfg: dict, section: str) -> list[dict[str, Any]]:
    return cfg.get("sections", {}).get(section, [])


def _kv(entry: dict) -> tuple[str, str] | None:
    if "=" not in entry["raw"]:
        return None
    key, _, value = entry["raw"].partition("=")
    return key.strip().lower(), value.strip()


# --------------------------------------------------------------------------- #
# Check definitions: code -> (severity, title_en, title_zh, problem_en,
# problem_zh, fix_en, fix_zh, example). Registered into present.py.
# --------------------------------------------------------------------------- #

QX_CHECK_DEFS: dict[str, tuple] = {}


def _def(code, sev, ten, tzh, pen, pzh, fen, fzh, ex=""):
    QX_CHECK_DEFS[code] = (sev, ten, tzh, pen, pzh, fen, fzh, ex)


_def("qx/geoip-dns-leak", "warn",
     "geoip rule forces local DNS resolution (leak)",
     "geoip 规则会触发本地 DNS 解析（泄漏）",
     "Quantumult X has no geosite; a geoip/ip-asn rule matches on "
     "the IP, so every domain not matched by a host rule is resolved "
     "locally first to evaluate it. That local query reveals the "
     "domain to your local resolver/ISP. There is no domain "
     "catch-all (host-keyword, ., proxy) to skip it.",
     "Quantumult X 没有 geosite；geoip/ip-asn 规则按 IP 匹配，"
     "所以每个没被域名规则命中的域名都会先在本地解析出 IP 才能判断，"
     "这次本地查询会把域名暴露给本地解析器/运营商。配置里也没有域名"
     "兜底规则（host-keyword, ., proxy）来跳过这一步。",
     "Add 'host-keyword, ., proxy' in [filter_local] before final, "
     "and prefer domain lists (ChinaMaxNoIP) over geoip for split "
     "routing. Trade-off: unknown domains all go via proxy.",
     "在 [filter_local] 的 final 之前加 'host-keyword, ., proxy'，"
     "分流优先用域名清单（ChinaMaxNoIP）代替 geoip。代价：未知域名"
     "一律走代理。",
     "[filter_local]\nhost-keyword, ., proxy\nfinal, proxy")
_def("qx/filter-region-dns-leak", "warn",
     "FILTER_REGION forces local DNS resolution (leak)",
     "FILTER_REGION 会触发本地 DNS 解析（泄漏）",
     "FILTER_REGION is region/IP matching (the built-in equivalent "
     "of geoip, cn, direct): unknown domains are resolved locally "
     "to test them, leaking the query. No domain catch-all skips it.",
     "FILTER_REGION 是按地区/IP 匹配（相当于内置的 geoip, cn, "
     "direct）：未知域名会被本地解析来判断，查询因此泄漏。配置里"
     "也没有域名兜底规则跳过这一步。",
     "Replace FILTER_REGION with the ChinaMaxNoIP domain list "
     "(force-policy=direct) and add 'host-keyword, ., proxy' before "
     "final.",
     "用 ChinaMaxNoIP 域名清单（force-policy=direct）代替 "
     "FILTER_REGION，并在 final 之前加 'host-keyword, ., proxy'。",
     "[filter_remote]\n" + qx_list_url("ChinaMaxNoIP") +
     ", tag=CN, force-policy=direct, enabled=true")
_def("qx/ip-rules-with-catchall", "info",
     "IP rules only see pure-IP traffic (catch-all present)",
     "IP 规则只处理纯 IP 流量（已有域名兜底）",
     "A domain catch-all is present, so domains never reach the "
     "geoip/FILTER_REGION/IP-CIDR rules and are not resolved "
     "locally for them. Those rules now only classify pure-IP "
     "requests, which is the leak-free arrangement.",
     "已有域名兜底规则，域名不会走到 geoip/FILTER_REGION/IP-CIDR "
     "规则，也不会为它们在本地解析。这些规则现在只分类纯 IP 请求，"
     "这是不泄漏的排法。",
     "No change needed. Keep the catch-all before final.",
     "无需修改。保持兜底规则在 final 之前。")
_def("qx/remote-ip-rules", "warn",
     "Remote list contains IP rules (resolve-to-test leak)",
     "远程清单含 IP 规则（解析判断泄漏）",
     "This filter_remote list was content-audited and contains "
     "ip-cidr/ip6-cidr/geoip/ip-asn rules (count in detail). "
     "Unmatched domains may be resolved locally to test those IP "
     "rules; a local host-keyword catch-all is not documented to "
     "protect against remote-list IP rules, so this fires even "
     "with a catch-all. Only lists verified to have 0 IP rules "
     "(ChinaMaxNoIP, Microsoft) are safe references.",
     "这个 filter_remote 清单经内容审计含有 ip-cidr/ip6-cidr/"
     "geoip/ip-asn 规则（数量见 detail）。未命中的域名可能在本地"
     "解析来测试这些 IP 规则；本地 host-keyword 兜底是否能挡住"
     "远程清单的 IP 规则没有官方文档保证，所以有兜底也报警。"
     "只有验证为 0 条 IP 规则的清单（ChinaMaxNoIP、Microsoft）"
     "才是安全引用。",
     "Drop the list or replace it: China/ChinaMax -> ChinaMaxNoIP; "
     "Global is redundant under the proxy catch-all; Apple -> "
     "local host-suffix rules. Keep 'host-keyword, ., proxy' "
     "before final.",
     "删掉或替换：China/ChinaMax 换 ChinaMaxNoIP；Global 在代理"
     "兜底下冗余可删；Apple 改本地 host-suffix 规则。保留 final "
     "之前的 'host-keyword, ., proxy'。",
     qx_list_url("ChinaMaxNoIP") +
     ", tag=CN, force-policy=direct, enabled=true")
_def("qx/geosite-unsupported", "error",
     "geosite rule does not exist in Quantumult X",
     "Quantumult X 不支持 geosite 规则",
     "Quantumult X has no geosite rule type; this line will not do "
     "what it looks like. The equivalent is a [filter_remote] "
     "domain list bound with force-policy (geosite:cn -> "
     "ChinaMaxNoIP direct, geosite:geolocation-!cn -> Global proxy).",
     "Quantumult X 没有 geosite 规则类型，这一行不会按你以为的方式"
     "工作。等价做法是 [filter_remote] 域名清单加 force-policy"
     "（geosite:cn -> ChinaMaxNoIP 直连，geosite:geolocation-!cn "
     "-> Global 代理）。",
     "Delete the geosite line and add the equivalent filter_remote "
     "domain list (see docs/QUANTUMULTX-GEOSITE.md mapping table).",
     "删掉 geosite 行，改加等价的 filter_remote 域名清单（见 "
     "docs/QUANTUMULTX-GEOSITE.md 映射表）。",
     "[filter_remote]\n" + qx_list_url("ChinaMaxNoIP") +
     ", tag=CN, force-policy=direct, enabled=true")
_def("qx/unknown-rule-type", "warn",
     "Unknown filter rule type",
     "未知的分流规则类型",
     "This [filter_local] rule type is not one Quantumult X "
     "documents (host, host-suffix, host-keyword, host-wildcard, "
     "user-agent, ip-cidr, ip6-cidr, geoip, ip-asn, final); it is "
     "likely ignored, so traffic falls through to later rules.",
     "这个 [filter_local] 规则类型不在 Quantumult X 文档里"
     "（host、host-suffix、host-keyword、host-wildcard、"
     "user-agent、ip-cidr、ip6-cidr、geoip、ip-asn、final），"
     "很可能被忽略，流量会落到后面的规则。",
     "Rewrite it with a documented rule type, or delete it.",
     "改成文档里的规则类型，或删掉它。")
_def("qx/catchall-shadows-rules", "warn",
     "Domain catch-all shadows later host rules",
     "域名兜底规则遮住了后面的域名规则",
     "host-keyword, . matches every domain, so host rules after it "
     "in [filter_local] can never match. Specific direct/reject "
     "domain rules must come before the catch-all.",
     "host-keyword, . 匹配所有域名，它后面的 [filter_local] 域名"
     "规则永远命中不了。具体的直连/拒绝域名规则必须放在兜底之前。",
     "Move the catch-all to just before final, after all specific "
     "host rules.",
     "把兜底规则移到 final 正前方、所有具体域名规则之后。",
     "host-suffix, example.cn, direct\nhost-keyword, ., proxy\n"
     "final, proxy")
_def("qx/catchall-direct", "warn",
     "Unknown domains all go direct",
     "未知域名全部直连",
     "The domain catch-all sends every unmatched domain direct: "
     "no proxy protection for anything outside your lists, and "
     "those domains are resolved locally.",
     "域名兜底把所有未命中域名都直连：清单之外的域名没有任何代理"
     "保护，而且会在本地解析。",
     "Use 'host-keyword, ., proxy' unless direct-by-default is a "
     "deliberate choice with complete domain lists.",
     "除非你有意默认直连且域名清单完整，否则用 "
     "'host-keyword, ., proxy'。")
_def("qx/final-missing", "warn",
     "No final rule",
     "没有 final 规则",
     "[filter_local] has no final rule, so unmatched traffic has "
     "no explicit destination policy.",
     "[filter_local] 没有 final 规则，未命中流量没有明确的去向策略。",
     "Add 'final, proxy' (or your chosen policy) as the last "
     "[filter_local] line.",
     "在 [filter_local] 最后一行加 'final, proxy'（或你选的策略）。",
     "final, proxy")
_def("qx/final-direct", "warn",
     "Unmatched traffic goes direct",
     "未命中流量直连",
     "final, direct sends everything unmatched (including pure-IP "
     "requests) direct. With complete domain lists plus a proxy "
     "catch-all this only affects pure IPs; otherwise unknown "
     "domains bypass the proxy and resolve locally.",
     "final, direct 把所有未命中流量（包括纯 IP 请求）直连。域名"
     "清单完整且有代理兜底时它只影响纯 IP；否则未知域名会绕过代理"
     "并在本地解析。",
     "Use 'final, proxy' unless direct-by-default is deliberate.",
     "除非有意默认直连，否则用 'final, proxy'。")
_def("qx/no-system-missing", "warn",
     "System DNS is mixed in (no no-system)",
     "系统 DNS 被混入（没有 no-system）",
     "Without no-system, Quantumult X also uses the DNS servers "
     "from the current network, so queries can go to the local "
     "resolver you did not choose. (When doh-server/doq-server is "
     "set, plain/system servers are ignored per the official "
     "sample, so this only fires without encrypted DNS.)",
     "没有 no-system 时，Quantumult X 还会使用当前网络的 DNS "
     "服务器，查询可能发到你没选的本地解析器。（设置了 doh-server/"
     "doq-server 时，按官方示例明文/系统服务器会被忽略，所以这条"
     "只在没有加密 DNS 时触发。）",
     "Add 'no-system' to [dns] and keep at least one explicit "
     "server/doh-server.",
     "在 [dns] 加 'no-system'，并保留至少一个显式 server/"
     "doh-server。",
     "[dns]\nno-system\ndoh-server = https://dns.alidns.com/dns-query")
_def("qx/doh-syntax-error", "error",
     "DoH URL written as server= (illegal syntax)",
     "DoH 地址写成了 server=（语法错误）",
     "In [dns], server= only accepts an IP, IP:port, or "
     "/domain/IP form. A DoH URL must use doh-server=. As written "
     "this line is a syntax error and the config may fail to load.",
     "在 [dns] 里，server= 只接受 IP、IP:port 或 /域名/IP 形式。"
     "DoH 地址必须用 doh-server=。现在这样写是语法错误，配置可能"
     "加载失败。",
     "Change 'server = https://...' to 'doh-server = https://...'.",
     "把 'server = https://...' 改成 'doh-server = https://...'。",
     "doh-server = https://dns.alidns.com/dns-query")
_def("qx/doh-server-not-https", "warn",
     "doh-server value is not an https URL",
     "doh-server 的值不是 https 地址",
     "doh-server expects https:// DoH URLs (optionally "
     "/domain/https://... for per-domain binding). This value "
     "does not look like one and is likely ignored.",
     "doh-server 需要 https:// 的 DoH 地址（可写 "
     "/域名/https://... 做域名绑定）。这个值不像，很可能被忽略。",
     "Use a full https:// DoH URL.",
     "使用完整的 https:// DoH 地址。",
     "doh-server = https://dns.alidns.com/dns-query")
_def("qx/plaintext-dns", "warn",
     "Plaintext DNS servers only",
     "只有明文 DNS 服务器",
     "All configured DNS is plaintext UDP/TCP: anyone on the path "
     "sees the domains you resolve locally (direct domains). "
     "Proxied domains still resolve on the remote side via "
     "placeholder IP, but direct-domain queries are observable "
     "and poisonable.",
     "配置的 DNS 全是明文 UDP/TCP：路径上的人能看到你在本地解析的"
     "域名（直连域名）。走代理的域名仍靠占位 IP 在远端解析，但直连"
     "域名的查询可被观察和污染。",
     "Use doh-server with a domestic DoH (correct CDN scheduling "
     "for direct domains), e.g. AliDNS or DNSPod DoH.",
     "改用 doh-server 加国内 DoH（直连域名 CDN 调度正确），如阿里"
     "或腾讯 DoH。",
     "doh-server = https://dns.alidns.com/dns-query, "
     "https://doh.pub/dns-query")
_def("qx/dns-exclusion-overbroad", "warn",
     "dns_exclusion_list is overbroad",
     "dns_exclusion_list 过宽",
     "Domains in dns_exclusion_list lose placeholder-IP / "
     "resolve-on-remote and are resolved locally. A wildcard like "
     "*.com or * puts a huge set of domains back on local DNS, "
     "re-opening the leak the catch-all closed.",
     "dns_exclusion_list 里的域名会失去占位 IP / 远端解析，改在"
     "本地解析。*.com 或 * 这类通配会把大量域名放回本地 DNS，"
     "重新打开兜底规则关掉的泄漏。",
     "Keep only the specific domains that break with placeholder "
     "IP (banking/carrier auth domains from the official sample).",
     "只保留占位 IP 会出问题的具体域名（官方示例里的银行/运营商"
     "认证域名）。",
     "dns_exclusion_list = *.cmpassport.com, id6.me")
_def("qx/dns-exclusion-placeholder", "info",
     "dns_exclusion_list domains resolve locally",
     "dns_exclusion_list 域名在本地解析",
     "Listed domains skip placeholder-IP mapping and resolve "
     "locally (by design, for auth domains that need real IPs). "
     "Everything else gets placeholder IP + resolve-on-remote, so "
     "proxied domains are never resolved on this device.",
     "列出的域名跳过占位 IP 映射、在本地解析（这是设计如此，给"
     "需要真实 IP 的认证域名）。其余域名走占位 IP + 远端解析，"
     "走代理的域名不会在本机解析。",
     "No change needed if the list stays specific.",
     "清单保持具体就无需修改。")
_def("qx/no-domain-lists", "info",
     "No geosite-equivalent domain lists",
     "没有 geosite 等价域名清单",
     "No [filter_remote] domain list (e.g. ChinaMaxNoIP) "
     "is enabled, so split routing relies on geoip/FILTER_REGION "
     "or final alone. Domain lists are the geosite equivalent and "
     "avoid resolve-to-test leaks.",
     "没有启用 [filter_remote] 域名清单（如 ChinaMaxNoIP），"
     "分流只能靠 geoip/FILTER_REGION 或 final。域名清单"
     "是 geosite 的等价物，也能避免解析判断泄漏。",
     "Add the ChinaMaxNoIP (direct, verified 0 IP rules) "
     "filter_remote list plus the proxy catch-all; see "
     "docs/QUANTUMULTX-GEOSITE.md.",
     "加 ChinaMaxNoIP（直连，已验证 0 条 IP 规则）filter_remote "
     "清单加代理兜底；见 docs/QUANTUMULTX-GEOSITE.md。")
_def("qx/policy-undefined", "warn",
     "Rule points at an undefined policy",
     "规则指向未定义的策略",
     "This policy name is not a built-in (direct/proxy/reject), "
     "not defined in [policy], and not a server tag in "
     "[server_local]/[server_remote]. The rule cannot route as "
     "intended.",
     "这个策略名不是内置的（direct/proxy/reject），没在 [policy] "
     "定义，也不是 [server_local]/[server_remote] 的节点标签。"
     "这条规则无法按预期分流。",
     "Define the policy in [policy], fix the name, or use a "
     "built-in policy.",
     "在 [policy] 定义该策略、改对名字，或使用内置策略。")
_def("qx/no-servers", "warn",
     "No proxy servers defined",
     "没有定义代理节点",
     "Neither [server_local] nor [server_remote] defines a "
     "server, so proxy policies have nothing to route through.",
     "[server_local] 和 [server_remote] 都没有定义节点，代理策略"
     "无处可走。",
     "Add a node in [server_local] or a subscription in "
     "[server_remote].",
     "在 [server_local] 加节点，或在 [server_remote] 加订阅。")
_def("qx/tls-verification-off", "warn",
     "TLS certificate verification is off for a node",
     "节点关闭了 TLS 证书校验",
     "tls-verification=false disables the master certificate "
     "check for this server (official sample: omitted also means "
     "off for over-tls servers; set true, optionally with a "
     "pinned hash for self-signed certs).",
     "tls-verification=false 关闭了这个节点的证书总校验（官方示例："
     "over-tls 节点省略也等于关；应设 true，自签证书可配合固定哈希）。",
     "Set tls-verification=true (add tls-pubkey-sha256 for "
     "self-signed certificates instead of disabling checks).",
     "设 tls-verification=true（自签证书用 tls-pubkey-sha256 固定，"
     "不要关校验）。")
_def("qx/no-ipv6", "info",
     "no-ipv6 makes AAAA queries fail",
     "no-ipv6 会让 AAAA 查询失败",
     "no-ipv6 makes the tunnel DNS fail AAAA queries (official "
     "sample). That avoids IPv6 bypass but also disables IPv6 "
     "connectivity for proxied/direct domains alike; it is a "
     "trade-off, not a requirement for leak prevention when the "
     "domain catch-all is present.",
     "no-ipv6 会让隧道 DNS 让 AAAA 查询失败（官方示例）。这能避免"
     "IPv6 绕过，但也关掉了代理/直连域名的 IPv6 连接；有域名兜底"
     "时它不是防泄漏的必需项，只是一个取舍。",
     "Keep it only if IPv6 bypass is a real risk on your network "
     "and you do not need IPv6.",
     "只有当你的网络真有 IPv6 绕过风险且不需要 IPv6 时才保留。")


# --------------------------------------------------------------------------- #
# Audit
# --------------------------------------------------------------------------- #

def audit_quantumultx(config: Any) -> list[Finding]:
    if not isinstance(config, dict) or not config.get("_quantumultx"):
        config = parse_quantumultx(
            config if isinstance(config, str) else "")
    findings: list[Finding] = []

    def add(code: str, path: str, detail: str = "") -> None:
        sev, _ten, _tzh, pen, _pzh, fen, _fzh, _ex = QX_CHECK_DEFS[code]
        findings.append(Finding(
            Severity(sev), code, _clean(pen), _clean(path),
            _clean(fen), detail=detail))

    general = _entries(config, "general")
    dns = _entries(config, "dns")
    remote = _entries(config, "filter_remote")
    local = _entries(config, "filter_local")

    # --- filter_local structure ------------------------------------- #
    rules: list[tuple[str, str, str, int]] = []  # type, value, policy, line
    for entry in local:
        parts = [p.strip() for p in entry["raw"].split(",")]
        if not parts or not parts[0]:
            continue
        rtype = parts[0].lower()
        if rtype == "final":
            rules.append((rtype, "", parts[1] if len(parts) > 1 else "",
                          entry["line"]))
        elif len(parts) >= 3:
            rules.append((rtype, parts[1], parts[2], entry["line"]))
        else:
            rules.append((rtype, parts[1] if len(parts) > 1 else "",
                          "", entry["line"]))

    catchall_idx = [i for i, (t, v, _p, _l) in enumerate(rules)
                    if (t == "host-keyword" and v == ".")
                    or (t == "host-wildcard" and v in ("*", "*.*"))]
    has_catchall = bool(catchall_idx)
    catchall_policy = rules[catchall_idx[0]][2].lower() \
        if has_catchall else ""
    finals = [r for r in rules if r[0] == "final"]
    geoip_rules = [r for r in rules if r[0] in ("geoip", "ip-asn")]

    for rtype, _value, _policy, line in rules:
        if rtype.startswith("geosite"):
            add("qx/geosite-unsupported", "[filter_local]")
        elif rtype not in _KNOWN_RULES:
            add("qx/unknown-rule-type", "[filter_local]",
                detail=rtype)

    if geoip_rules and not has_catchall:
        add("qx/geoip-dns-leak",
            "[filter_local]")
    if has_catchall:
        first = catchall_idx[0]
        if any(t in _HOST_RULES and i > first
               for i, (t, _v, _p, _l) in enumerate(rules)):
            add("qx/catchall-shadows-rules",
                "[filter_local]")
        if catchall_policy == "direct":
            add("qx/catchall-direct",
                "[filter_local]")
    if not finals:
        add("qx/final-missing", "[filter_local]")
    elif finals[-1][2].lower() == "direct" and not has_catchall:
        add("qx/final-direct", "[filter_local]")

    # --- filter_remote ---------------------------------------------- #
    has_domain_list = False
    has_filter_region = False
    ip_list_names: list[tuple[str, int]] = []
    for entry in remote:
        raw = entry["raw"]
        positional, params = _split_params(raw)
        if params.get("enabled", "true").lower() == "false":
            continue
        head = positional[0] if positional else raw
        if head.upper() == "FILTER_REGION":
            has_filter_region = True
            continue
        if head.upper() == "FILTER_LAN":
            continue
        m = re.search(r"/QuantumultX/([^/]+)/", head)
        name = m.group(1) if m else ""
        if name:
            has_domain_list = True
            if name.lower() in _IP_LISTS:
                ip_list_names.append((name, entry["line"]))
        elif head.startswith(("http://", "https://")):
            has_domain_list = True

    if has_filter_region and not has_catchall:
        add("qx/filter-region-dns-leak", "[filter_remote] FILTER_REGION")
    seen_ip_lists: set[str] = set()
    for name, _line in ip_list_names:
        if name.lower() in seen_ip_lists:
            continue
        seen_ip_lists.add(name.lower())
        total, ip_count, audited = QX_LIST_AUDIT.get(
            name, (0, 0, ""))
        # Registry keys are canonical case; match case-insensitively.
        if not ip_count:
            for key, value in QX_LIST_AUDIT.items():
                if key.lower() == name.lower():
                    total, ip_count, audited = value
                    break
        suggest = _NOIP_SUGGEST.get(name.lower(), "")
        add("qx/remote-ip-rules", "[filter_remote]",
            detail=(f"{name} list: {ip_count} IP rules / {total} "
                    f"rules, content-audited {audited}"
                    + (f"; {suggest}" if suggest else "")))
    if has_catchall and (geoip_rules or has_filter_region):
        add("qx/ip-rules-with-catchall", "[filter_local]")
    if not has_domain_list:
        add("qx/no-domain-lists", "[filter_remote]")

    # --- dns --------------------------------------------------------- #
    dns_flags = {e["raw"].strip().lower() for e in dns
                 if "=" not in e["raw"]}
    has_doh = has_plain = False
    for entry in dns:
        kv = _kv(entry)
        if not kv:
            continue
        key, value = kv
        if key == "server" and value.lower().startswith(
                ("http://", "https://")):
            add("qx/doh-syntax-error", "[dns]")
        elif key in ("doh-server", "doq-server"):
            has_doh = True
            if key == "doh-server" and "https://" not in value:
                add("qx/doh-server-not-https",
                    "[dns]")
        elif key == "server":
            # /domain/system and /domain/IP bindings are not plain
            # global plaintext servers.
            if not value.startswith("/"):
                has_plain = True
    if "no-system" not in dns_flags and not has_doh:
        add("qx/no-system-missing", "[dns]")
    if has_plain and not has_doh:
        add("qx/plaintext-dns", "[dns]")
    if "no-ipv6" in dns_flags:
        add("qx/no-ipv6", "[dns]")

    # --- general / dns_exclusion_list -------------------------------- #
    for entry in general:
        kv = _kv(entry)
        if not kv or kv[0] != "dns_exclusion_list":
            continue
        items = [i.strip() for i in kv[1].split(",") if i.strip()]
        overbroad = [i for i in items
                     if i in ("*", "*.*")
                     or re.fullmatch(r"\*\.[a-z]{2,}", i.lower())]
        if overbroad:
            add("qx/dns-exclusion-overbroad",
                "[general]",
                detail=", ".join(overbroad))
        elif items:
            add("qx/dns-exclusion-placeholder",
                "[general]")

    # --- policies / servers ------------------------------------------ #
    defined: set[str] = set(_BUILTIN_POLICIES)
    for entry in _entries(config, "policy"):
        kv = _kv(entry)
        if kv:
            first = kv[1].split(",")[0].strip()
            if first:
                defined.add(first.lower())
    server_lines = (_entries(config, "server_local")
                    + _entries(config, "server_remote"))
    for entry in server_lines:
        _pos, params = _split_params(entry["raw"])
        if params.get("tag"):
            defined.add(params["tag"].lower())
        if params.get("tls-verification", "").lower() == "false":
            add("qx/tls-verification-off",
                "[server_local]")
    if not server_lines:
        add("qx/no-servers", "[server_local]")
    seen_undefined: set[str] = set()
    for _t, _v, policy, line in rules:
        name = policy.strip().lower()
        if name and name not in defined and name not in seen_undefined:
            seen_undefined.add(name)
            add("qx/policy-undefined", "[filter_local]",
                detail=policy)
    for entry in remote:
        _pos, params = _split_params(entry["raw"])
        policy = params.get("force-policy", "")
        if policy and policy.lower() not in defined \
                and policy.lower() not in seen_undefined:
            seen_undefined.add(policy.lower())
            add("qx/policy-undefined",
                "[filter_remote]", detail=policy)

    return _enrich(findings)
