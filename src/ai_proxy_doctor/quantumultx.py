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

import ipaddress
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

_SECTION_RE = re.compile(r"^[ \t\n\r\f\v]*\[([A-Za-z_][A-Za-z0-9_-]*)\][ \t\n\r\f\v]*$")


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
     ", tag=CN, force-policy=direct, "
     "inserted-resource=true, enabled=true")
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
     ", tag=CN, force-policy=direct, "
     "inserted-resource=true, enabled=true")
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
     ", tag=CN, force-policy=direct, "
     "inserted-resource=true, enabled=true")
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
     "[dns]\nno-system\ndoh-server = https://223.5.5.5/dns-query")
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
     "doh-server = https://223.5.5.5/dns-query, "
     "https://1.12.12.12/dns-query")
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
_def("qx/tls-verification-off", "error",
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
_def("qx/tls-verification-off-pinned", "warn",
     "TLS verification off, pin present but enforcement undocumented",
     "节点关闭了 TLS 校验，有固定哈希但是否仍生效无文档",
     "tls-verification=false with tls-pubkey-sha256 set. The "
     "official sample does not document whether the pin is still "
     "enforced when the master verification switch is off, so "
     "this cannot be graded as safely pinned.",
     "tls-verification=false，同时设了 tls-pubkey-sha256。官方示例"
     "没有说明总校验开关关掉时固定哈希是否仍生效，所以不能按"
     "安全固定来评级。",
     "Set tls-verification=true and keep tls-pubkey-sha256 for "
     "the self-signed certificate.",
     "设 tls-verification=true，并保留 tls-pubkey-sha256 固定"
     "自签证书。")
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


_def("qx/remote-not-inserted", "warn",
     "Remote list may lose to the local catch-all "
     "(no inserted-resource)",
     "远程清单可能被本地兜底抢先（没有 inserted-resource）",
     "This [filter_remote] line has no inserted-resource=true "
     "while [filter_local] has a domain catch-all "
     "(host-keyword, ., ...). Evidence grade B: the official "
     "sample.conf puts inserted-resource=true on its built-in "
     "FILTER_REGION/FILTER_LAN lines but does not document the "
     "semantics in comments; community/audit reports say "
     "non-inserted remote resources are evaluated after local "
     "rules (or lose same-type matches to the local catch-all "
     "under match optimization), so direct domains in the list "
     "can be swallowed by the proxy catch-all and split routing "
     "silently breaks. Not proven from official docs, hence "
     "warn, not error.",
     "这条 [filter_remote] 没有 inserted-resource=true，而 "
     "[filter_local] 有域名兜底（host-keyword, ., ...）。"
     "证据等级 B：官方 sample.conf 在内置 FILTER_REGION/"
     "FILTER_LAN 行上写了 inserted-resource=true，但注释里"
     "没有说明语义；社区/审计报告称未 inserted 的远程资源在"
     "本地规则之后求值（或在匹配优化下同类规则输给本地兜底），"
     "清单里的直连域名会被代理兜底吞掉，分流静默失效。官方"
     "文档未证实，所以是 warn 不是 error。",
     "Add inserted-resource=true to every enabled "
     "[filter_remote] line so remote domain lists are evaluated "
     "before the local catch-all.",
     "给每条启用的 [filter_remote] 加 inserted-resource=true，"
     "让远程域名清单在本地兜底之前求值。",
     qx_list_url("ChinaMaxNoIP") +
     ", tag=CN, force-policy=direct, inserted-resource=true, "
     "enabled=true")
_def("qx/dns-bootstrap", "warn",
     "no-system with domain-only DoH has no bootstrap",
     "no-system 加纯域名 DoH 没有引导解析",
     "no-system disables system DNS, but every encrypted DNS "
     "endpoint here is a hostname (no IP-form DoH/DoQ, no "
     "server=IP, no /domain/IP bootstrap binding). Resolving "
     "the DoH hostname itself then has no documented path: "
     "cold start / network switch can deadlock or fall back "
     "to plaintext system DNS. The official sample warns: "
     "with no-system 'you should at least add one customized "
     "DNS server like server=223.5.5.5', and shows IP-form "
     "doh-server = https://223.5.5.5/dns-query.",
     "no-system 关掉了系统 DNS，但这里每个加密 DNS 端点都是"
     "域名（没有 IP 形式 DoH/DoQ、没有 server=IP、没有 "
     "/域名/IP 引导绑定）。解析 DoH 域名本身就没有文档保证"
     "的路径：冷启动/切网可能死锁，或回落明文系统 DNS。"
     "官方示例提醒：用 no-system 时「至少加一个自定义 DNS "
     "服务器如 server=223.5.5.5」，并给出 IP 形式 "
     "doh-server = https://223.5.5.5/dns-query。",
     "Use IP-form DoH (https://223.5.5.5/dns-query, "
     "https://1.12.12.12/dns-query; endpoints verified "
     "2026-12-15), or bind each DoH hostname to an IP: "
     "server = /dns.alidns.com/223.5.5.5.",
     "改用 IP 形式 DoH（https://223.5.5.5/dns-query、"
     "https://1.12.12.12/dns-query；端点 2026-12-15 实测"
     "可用），或给每个 DoH 域名绑 IP 引导："
     "server = /dns.alidns.com/223.5.5.5。",
     "[dns]\nno-system\ndoh-server = https://223.5.5.5/dns-query, "
     "https://1.12.12.12/dns-query")
_def("qx/server-check-http", "info",
     "server_check_url is plaintext http",
     "server_check_url 是明文 http",
     "The latency check URL is http://. The check runs through "
     "the proxy, so the local network does not see it, but the "
     "node egress sends a plaintext request and periodic checks "
     "add a recognizable pattern. The official sample itself "
     "uses http, so this is info, not a leak error.",
     "延迟测试地址是 http://。测试走代理隧道，本地网络看不到，"
     "但节点出口发的是明文请求，周期性测试也有可识别的模式。"
     "官方示例本身也用 http，所以这是提示不是泄漏错误。",
     "Use https://cp.cloudflare.com/generate_204.",
     "改用 https://cp.cloudflare.com/generate_204。",
     "server_check_url = https://cp.cloudflare.com/generate_204")
_def("qx/reality-tls-verification", "info",
     "tls-verification on a Reality node is redundant",
     "Reality 节点上的 tls-verification 是冗余的",
     "This node enables Reality (reality-base64-pubkey replaces "
     "standard TLS, official sample) and also sets "
     "tls-verification. Every Reality example line in the "
     "official sample omits tls-verification; key checking is "
     "done by the Reality public key. Keeping it is not "
     "documented to break anything, but if a QX version shows "
     "handshake verification anomalies, remove it first.",
     "这个节点启用了 Reality（reality-base64-pubkey 替换标准 "
     "TLS，官方示例），同时又写了 tls-verification。官方示例"
     "所有 Reality 示例行都不写 tls-verification；校验由 "
     "Reality 公钥完成。保留它没有文档说会出问题，但某个 QX "
     "版本出现握手校验异常时，先删它。",
     "Drop tls-verification from Reality node lines (keep it "
     "on plain-TLS nodes, where omitted means off).",
     "Reality 节点行删掉 tls-verification（普通 TLS 节点保留，"
     "省略等于关校验）。")
_def("qx/no-ipv6-absent", "info",
     "No no-ipv6: AAAA/IPv6 trade-off",
     "没有 no-ipv6：AAAA/IPv6 取舍",
     "Without no-ipv6, AAAA queries are answered and IPv6 "
     "connectivity works; if the tunnel/server IPv6 handling "
     "is inconsistent, IPv6 can bypass or slow connections. "
     "With no-ipv6, AAAA fails and IPv6 is off entirely. "
     "Neither is required for leak prevention when the domain "
     "catch-all is present -- this is a trade-off to choose "
     "deliberately, not a default to force.",
     "没有 no-ipv6 时 AAAA 查询正常应答、IPv6 能用；若隧道/"
     "服务端 IPv6 处理不一致，IPv6 可能绕过或变慢。加 "
     "no-ipv6 则 AAAA 失败、IPv6 全关。有域名兜底时两者都"
     "不是防泄漏必需项——这是要主动选择的取舍，不是该强制"
     "的默认。",
     "Keep IPv6 if you use it and the node handles it; add "
     "no-ipv6 only if IPv6 bypass is observed on your network.",
     "用 IPv6 且节点处理正常就保留；只有实测到 IPv6 绕过时"
     "才加 no-ipv6。")
_def("qx/apple-system-dns", "info",
     "Apple/iCloud domains bound to plaintext system DNS",
     "Apple/iCloud 域名绑定明文系统 DNS",
     "server = /*.apple.com/system (and icloud) sends those "
     "queries to the local network's plaintext DNS: the ISP "
     "sees Apple-ecosystem lookups. The benefit is push/"
     "passkey reliability and local CDN scheduling. Domestic "
     "DoH usually returns nearby CDN answers too, so dropping "
     "the binding is a privacy/reliability trade-off, not a "
     "clear win either way.",
     "server = /*.apple.com/system（及 icloud）把这些查询发给"
     "本地网络的明文 DNS：运营商能看到 Apple 生态的解析。"
     "好处是推送/passkey 可靠和本地 CDN 调度。国内 DoH 通常"
     "也返回就近 CDN，所以去掉绑定是隐私与可靠性的取舍，"
     "没有一边倒的答案。",
     "Keep for push reliability, or drop the /system bindings "
     "to resolve Apple domains over encrypted domestic DoH "
     "and verify push still works.",
     "保推送就保留；重隐私就删掉 /system 绑定、让 Apple 域名"
     "走加密国内 DoH，并验证推送仍正常。")
_def("qx/udp-relay-quic", "info",
     "udp-relay=true tunnels QUIC over TCP",
     "udp-relay=true 把 QUIC 封装进 TCP",
     "This TCP-based node has udp-relay=true, so UDP (QUIC/"
     "HTTP3 on UDP 443, STUN, game/voice traffic) is carried "
     "through the tunnel. That prevents UDP bypass, but QUIC "
     "over a TCP tunnel can head-of-line block and look "
     "unusual. QX also has udp_drop_list (official sample: "
     "can contain STUN, QUIC) to fail UDP fast and fall back "
     "to TCP.",
     "这个基于 TCP 的节点开了 udp-relay=true，UDP（UDP 443 "
     "上的 QUIC/HTTP3、STUN、游戏/语音）会被隧道承载。这样"
     "能防 UDP 绕过，但 QUIC 走 TCP 隧道可能队头阻塞、流量"
     "形态异常。QX 也有 udp_drop_list（官方示例：可含 STUN、"
     "QUIC）让 UDP 快速失败回退 TCP。",
     "Keep udp-relay=true if you need voice/games/STUN; "
     "otherwise udp-relay=false or udp_drop_list = QUIC, "
     "STUN makes browsers fall back to TCP 443.",
     "需要语音/游戏/STUN 就保留 udp-relay=true；否则 "
     "udp-relay=false 或 udp_drop_list = QUIC, STUN 让浏览器"
     "回退 TCP 443。")
_def("qx/filter-lan-redundant", "info",
     "FILTER_LAN duplicates local private ip-cidr rules",
     "FILTER_LAN 与本地私网 ip-cidr 规则重复",
     "FILTER_LAN already covers LAN/private ranges, and "
     "[filter_local] also lists private ip-cidr direct rules. "
     "Harmless duplication, but two sources of truth drift; "
     "keep one. Local rules are the fallback if the built-in "
     "resource ever fails to load.",
     "FILTER_LAN 已覆盖局域网/私网段，[filter_local] 又列了"
     "私网 ip-cidr 直连规则。重复无害，但两处真相会漂移，"
     "保留一处即可。本地规则是内置资源加载失败时的兜底。",
     "Drop either FILTER_LAN or the local private ip-cidr "
     "lines.",
     "删掉 FILTER_LAN 或本地私网 ip-cidr 行，二选一。")
_def("qx/remote-list-unpinned", "info",
     "Remote list tracks a moving branch (cold-start risk)",
     "远程清单跟随移动分支（冷启动风险）",
     "This filter_remote list is fetched from "
     "raw.githubusercontent.com tracking master: that host is "
     "often unreachable without a working proxy (cold start / "
     "node down = stale or missing rules), and upstream "
     "changes flow in unreviewed. First enable with the proxy "
     "up so the list caches; high-sensitivity setups pin a "
     "commit hash and re-audit content before updating.",
     "这条 filter_remote 清单从 raw.githubusercontent.com "
     "的 master 分支拉取：该域名没有可用代理时常常不可达"
     "（冷启动/节点掉线 = 规则过期或缺失），上游变更也会"
     "未经审查直接流入。首次启用先开代理让清单缓存成功；"
     "高敏感场景锁定 commit hash，更新前重新审计内容。",
     "Verify the list cached successfully (QX log, no 404); "
     "optionally pin .../<commit>/... instead of /master/.",
     "确认清单已缓存成功（QX 日志无 404）；可选把 /master/ "
     "换成锁定 commit 的地址。")



_def("qx/fallback-udp-direct", "warn",
     "fallback_udp_policy = direct leaks UDP outside the tunnel",
     "fallback_udp_policy = direct 会让 UDP 绕过隧道直连泄漏",
     "fallback_udp_policy controls UDP the node cannot relay: "
     "the official sample.conf (v1.0.19+) documents the default "
     "as reject -- unrelayable UDP is refused, never sent "
     "direct. Setting direct sends that UDP (STUN/WebRTC, QUIC, "
     "DNS-over-UDP, game/voice) out on the real network, "
     "exposing the real IP and bypassing every proxy rule. "
     "Evidence grade B (official sample).",
     "fallback_udp_policy 控制节点无法转发的 UDP 去向：官方 "
     "sample.conf（v1.0.19+）写明默认是 reject——无法转发的 "
     "UDP 直接拒绝，绝不直连。设成 direct 会让这部分 UDP"
     "（STUN/WebRTC、QUIC、UDP DNS、游戏/语音）走真实网络"
     "出去，暴露真实 IP 并绕过所有代理规则。证据等级 B"
     "（官方示例）。",
     "Set 'fallback_udp_policy = reject' in [general] (or "
     "delete the line to use the documented default).",
     "在 [general] 设 'fallback_udp_policy = reject'"
     "（或删掉这行用文档记载的默认值）。",
     "[general]\nfallback_udp_policy = reject")
_def("qx/fallback-udp-default", "info",
     "fallback_udp_policy not written (relying on default reject)",
     "没有写 fallback_udp_policy（靠默认 reject）",
     "No fallback_udp_policy in [general]: UDP the node cannot "
     "relay is rejected only because the documented default is "
     "reject (official sample.conf, v1.0.19+; evidence grade "
     "B). Relying on the default means a changed default or "
     "app setting could silently turn unrelayable UDP direct "
     "and leak the real IP.",
     "[general] 没有 fallback_udp_policy：节点无法转发的 UDP "
     "之所以被拒绝，只是因为文档记载的默认值是 reject（官方 "
     "sample.conf，v1.0.19+；证据等级 B）。靠默认值意味着"
     "默认值或应用设置一变，无法转发的 UDP 可能静默变直连、"
     "泄漏真实 IP。",
     "Write it explicitly: 'fallback_udp_policy = reject' in "
     "[general], so the behaviour cannot drift with defaults.",
     "显式写明：在 [general] 加 'fallback_udp_policy = "
     "reject'，行为不随默认值漂移。",
     "[general]\nfallback_udp_policy = reject")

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
    has_filter_lan = False
    not_inserted: list[str] = []
    unpinned = False
    ip_list_names: list[tuple[str, int]] = []
    for entry in remote:
        raw = entry["raw"]
        positional, params = _split_params(raw)
        if params.get("enabled", "true").lower() == "false":
            continue
        head = positional[0] if positional else raw
        if params.get("inserted-resource", "").lower() != "true":
            not_inserted.append(params.get("tag") or head[:60])
        if "raw.githubusercontent.com" in head and "/master/" in head:
            unpinned = True
        if head.upper() == "FILTER_REGION":
            has_filter_region = True
            continue
        if head.upper() == "FILTER_LAN":
            has_filter_lan = True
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
    if has_catchall and not_inserted:
        add("qx/remote-not-inserted", "[filter_remote]",
            detail=", ".join(not_inserted))
    if unpinned:
        add("qx/remote-list-unpinned", "[filter_remote]")
    private_cidr = [r for r in rules if r[0] == "ip-cidr" and r[1]
                    .split("/")[0] in ("10.0.0.0", "172.16.0.0",
                                       "192.168.0.0", "127.0.0.0")]
    if has_filter_lan and private_cidr:
        add("qx/filter-lan-redundant", "[filter_remote] FILTER_LAN")

    # --- dns --------------------------------------------------------- #
    dns_flags = {e["raw"].strip().lower() for e in dns
                 if "=" not in e["raw"]}
    has_doh = has_plain = False
    ip_form_dns = False
    doh_hosts: set[str] = set()
    bootstrap_hosts: set[str] = set()
    apple_system = False

    def _is_ip(host: str) -> bool:
        try:
            ipaddress.ip_address(host.strip("[]"))
            return True
        except ValueError:
            return False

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
            for url in re.findall(r"(?:https|quic)://([^/, \t\n\r\f\v]+)",
                                  value):
                host = url.rsplit("@", 1)[-1].split(":")[0]
                if _is_ip(host):
                    ip_form_dns = True
                elif host:
                    doh_hosts.add(host.lower())
            # /domain/https://IP binding bootstraps that domain.
            for dom, host in re.findall(
                    r"/([^/ \t\n\r\f\v]+)/(?:https|quic)://([^/, \t\n\r\f\v]+)",
                    value):
                if _is_ip(host.split(":")[0]):
                    bootstrap_hosts.add(dom.lower().lstrip("*."))
        elif key == "server":
            # /domain/system and /domain/IP bindings are not plain
            # global plaintext servers.
            if not value.startswith("/"):
                has_plain = True
                if _is_ip(value.split(":")[0]):
                    ip_form_dns = True
            else:
                m = re.match(r"/([^/]+)/(.+)$", value)
                if m:
                    dom, target = m.group(1).lower(), m.group(2)
                    if target.lower() == "system" and (
                            "apple.com" in dom
                            or "icloud.com" in dom):
                        apple_system = True
                    elif _is_ip(target.split(":")[0]):
                        bootstrap_hosts.add(dom.lstrip("*."))
    if "no-system" not in dns_flags and not has_doh:
        add("qx/no-system-missing", "[dns]")
    if "no-system" in dns_flags and not ip_form_dns and not (
            doh_hosts and doh_hosts <= bootstrap_hosts):
        add("qx/dns-bootstrap", "[dns]",
            detail=", ".join(sorted(doh_hosts)) or "no IP-form DNS")
    if has_plain and not has_doh:
        add("qx/plaintext-dns", "[dns]")
    if "no-ipv6" in dns_flags:
        add("qx/no-ipv6", "[dns]")
    elif has_catchall:
        add("qx/no-ipv6-absent", "[dns]")
    if apple_system:
        add("qx/apple-system-dns", "[dns]")

    # --- general / dns_exclusion_list -------------------------------- #
    fallback_udp = None
    for entry in general:
        kv = _kv(entry)
        if kv and kv[0] == "fallback_udp_policy":
            fallback_udp = kv[1].strip().lower()
            continue
        if kv and kv[0] == "server_check_url" and \
                kv[1].lower().startswith("http://"):
            add("qx/server-check-http", "[general]")
            continue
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
    if fallback_udp == "direct":
        add("qx/fallback-udp-direct", "[general]")
    elif fallback_udp is None:
        add("qx/fallback-udp-default", "[general]")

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
            if params.get("tls-pubkey-sha256"):
                # Whether the pin is still enforced when the master
                # verification switch is off is not documented in
                # the official sample (evidence insufficient), so
                # this is warn, not the info a proven pin earns in
                # other cores (docs/STABILITY.md).
                add("qx/tls-verification-off-pinned",
                    "[server_local]")
            else:
                add("qx/tls-verification-off",
                    "[server_local]")
        if "reality-base64-pubkey" in params and \
                params.get("tls-verification", "").lower() \
                not in ("", "false"):
            add("qx/reality-tls-verification", "[server_local]")
        if params.get("udp-relay", "").lower() == "true" and (
                "reality-base64-pubkey" in params
                or params.get("obfs", "").lower()
                in ("over-tls", "wss")
                or params.get("over-tls", "").lower() == "true"):
            add("qx/udp-relay-quic", "[server_local]")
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
