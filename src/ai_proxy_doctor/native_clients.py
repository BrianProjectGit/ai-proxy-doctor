"""Native iOS client engines: Surge, Loon, Shadowrocket, Stash, Egern.

Tailored per client from official docs (researched 2026-12-15; see
docs/CLIENT-RULE-LISTS.md for sources and the per-client table).
The shared risk is the remote rule list: IP rules inside a list can
force local resolve-to-test DNS for unmatched domains. How that
plays out differs per client, and the checks encode the difference:

* Surge / Loon / Shadowrocket: no geosite. IP-CIDR/IP-CIDR6/GEOIP/
  IP-ASN rules without ``no-resolve`` resolve the domain locally
  first (official Surge/Loon docs; Shadowrocket manual). The
  blackmatrix7 lists for these clients put ``no-resolve`` on every
  IP line (content-audited below), so the plain lists are safe;
  Shadowrocket ``_Resolve`` variants strip it and are the leak.
  Loon/Shadowrocket big lists are split: ``X.list`` (typed rules)
  + ``X_Domain.list`` (bare domains) must be subscribed together.
  Surge lists are NOT split, and Surge ChinaMaxNoIP is a tiny
  137-rule fragment, not the full China domain set.
* Stash: geosite IS native (v2fly data fetched from github.com on
  first use). Classical rule-providers may carry IP entries;
  per-entry ``no-resolve`` is the documented-safe form, RULE-SET
  level propagation to classical sets is unverified. FakeIP is the
  default; mihomo keys (dns.enhanced-mode, tun.*) are unverified.
* Egern: no geosite. ``no_resolve`` lives inside the rule-set file
  (top-level), not on the referencing rule, so a remote set's IP
  behaviour cannot be verified from the profile alone. DNS split
  is dns.forward; no catch-all forward means plaintext bootstrap.

Static only: list contents are not fetched at check time. Counts
below are content audits (downloaded and counted 2026-12-15);
re-audit with scripts/audit_client_lists.py.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .checks import Finding, Severity, _clean, _enrich

CLIENT_CORES = ("surge", "loon", "shadowrocket", "stash", "egern")
INI_CLIENTS = ("surge", "loon", "shadowrocket")

_BM7 = "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule"

# name -> (total rules, IP rules, IP rules carrying no-resolve, date)
# Surge: rule/Surge/<Name>/<Name>.list (not split; every IP line
# carries no-resolve). ChinaMaxNoIP here is only 137 rules.
SURGE_LIST_AUDIT: dict[str, tuple[int, int, int, str]] = {
    "ChinaMaxNoIP": (137, 0, 0, "2026-12-15"),
    "Microsoft": (673, 0, 0, "2026-12-15"),
    "Global": (202, 119, 119, "2026-12-15"),
    "Apple": (56, 13, 13, "2026-12-15"),
    "Google": (703, 5, 5, "2026-12-15"),
    "YouTube": (190, 3, 3, "2026-12-15"),
    "Netflix": (1158, 1119, 1119, "2026-12-15"),
    "Telegram": (46, 15, 15, "2026-12-15"),
    "Advertising": (782, 489, 489, "2026-12-15"),
    "China": (63, 21, 21, "2026-12-15"),
    "Proxy": (134, 100, 100, "2026-12-15"),
    "Privacy": (20, 11, 11, "2026-12-15"),
}
# Loon/Shadowrocket: rule/<Client>/<Name>/<Name>.list typed part;
# split sets also have <Name>_Domain.list (bare domains).
# name -> (typed lines, IP rules, no-resolve IP rules, domain lines)
LOON_LIST_AUDIT: dict[str, tuple[int, int, int, int, str]] = {
    "ChinaMaxNoIP": (125, 0, 0, 110104, "2026-12-15"),
    "ChinaMax": (12686, 12557, 12557, 110427, "2026-12-15"),
    "China": (63, 21, 21, 3689, "2026-12-15"),
    "Global": (201, 119, 119, 35122, "2026-12-15"),
    "Proxy": (134, 100, 100, 6859, "2026-12-15"),
    "Apple": (43, 13, 13, 1559, "2026-12-15"),
    "Advertising": (781, 489, 489, 290392, "2026-12-15"),
    "Microsoft": (671, 0, 0, 0, "2026-12-15"),
    "Google": (698, 5, 5, 0, "2026-12-15"),
    "Telegram": (40, 15, 15, 0, "2026-12-15"),
    "Netflix": (1157, 1119, 1119, 0, "2026-12-15"),
    "YouTube": (190, 3, 3, 0, "2026-12-15"),
    "Direct": (232, 0, 0, 0, "2026-12-15"),
    "Lan": (142, 18, 18, 0, "2026-12-15"),
}
SHADOWROCKET_LIST_AUDIT: dict[str, tuple[int, int, int, int, str]] = {
    "ChinaMaxNoIP": (125, 0, 0, 110104, "2026-12-15"),
    "ChinaMax": (12686, 12557, 12557, 110427, "2026-12-15"),
    "China": (63, 21, 21, 3689, "2026-12-15"),
    "Global": (201, 119, 119, 35122, "2026-12-15"),
    "Apple": (43, 13, 13, 1559, "2026-12-15"),
    "AdvertisingLite": (376, 187, 187, 37692, "2026-12-15"),
    "Microsoft": (671, 0, 0, 0, "2026-12-15"),
    "Google": (698, 5, 5, 0, "2026-12-15"),
    "Telegram": (40, 15, 15, 0, "2026-12-15"),
    "Netflix": (1157, 1119, 1119, 0, "2026-12-15"),
    "YouTube": (190, 3, 3, 0, "2026-12-15"),
    "Direct": (232, 0, 0, 0, "2026-12-15"),
    "Lan": (142, 18, 18, 0, "2026-12-15"),
    "GitHub": (31, 0, 0, 0, "2026-12-15"),
    "ChinaIPs": (19619, 19619, 19619, 0, "2026-12-15"),
}
# Stash uses blackmatrix7 rule/Clash lists (no rule/Stash upstream;
# release branch, header UPDATED 2024-02-03 = stale).
# file stem -> (items, IP entries, per-entry no-resolve IP entries)
STASH_LIST_AUDIT: dict[str, tuple[int, int, int, str]] = {
    "ChinaMaxNoIP_Classical": (67449, 0, 0, "2026-12-15"),
    "ChinaMaxNoIP_Domain": (67421, 0, 0, "2026-12-15"),
    "ChinaMax_Classical": (78477, 10715, 0, "2026-12-15"),
    "ChinaMax_Classical_No_Resolve": (78477, 10715, 10715,
                                      "2026-12-15"),
    "China_Classical": (3724, 21, 0, "2026-12-15"),
    "Apple_Classical": (1589, 10, 0, "2026-12-15"),
    "Proxy_Classical": (6011, 97, 0, "2026-12-15"),
    "Global_Classical": (19677, 116, 0, "2026-12-15"),
    "Advertising_Classical": (131987, 428, 0, "2026-12-15"),
    "ChinaIPs_Classical": (106314, 106314, 0, "2026-12-15"),
}
# Egern: no blackmatrix7/ACL4SSR native output. Repcz/EgernRules
# converts blackmatrix7 Surge lists to Egern YAML with top-level
# no_resolve: true (counted: Google 698/5 IP, Apple 43/13,
# China 63/21). ACL4SSR Clash/ChinaDomain.list: 643 rules, 9 IP.
EGERN_LIST_AUDIT: dict[str, tuple[int, int, bool, str]] = {
    "Google": (698, 5, True, "2026-12-15"),
    "Apple": (43, 13, True, "2026-12-15"),
    "China": (63, 21, True, "2026-12-15"),
    "ChinaDomain": (643, 9, False, "2026-12-15"),
}
# Only the China URL is recorded in this repo (generator output);
# Google/Apple Repcz URLs were counted but not recorded, so the
# audit script flags them instead of guessing a URL pattern.
EGERN_LIST_URLS: dict[str, str] = {
    "China": ("https://raw.githubusercontent.com/Repcz/"
              "EgernRules/X/Rules/China/China.yaml"),
}


def client_list_url(client: str, name: str,
                    domain: bool = False,
                    resolve: bool = False) -> str:
    folder = {"surge": "Surge", "loon": "Loon",
              "shadowrocket": "Shadowrocket"}[client]
    suffix = "_Domain" if domain else "_Resolve" if resolve else ""
    return f"{_BM7}/{folder}/{name}/{name}{suffix}.list"


def stash_list_url(stem: str) -> str:
    folder = stem.split("_")[0]
    return ("https://raw.githubusercontent.com/blackmatrix7/"
            "ios_rule_script/release/rule/Clash/"
            f"{folder}/{stem}.yaml")


_SECTION_RE = re.compile(r"^[ \t\n\r\f\v]*\[([^\]]+)\][ \t\n\r\f\v]*$")
_IP_TYPES = {"IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN"}
_DOMAIN_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
                 "DOMAIN-WILDCARD", "USER-AGENT", "URL-REGEX"}


def parse_ini_client(text: str, client: str) -> dict[str, Any]:
    sections: dict[str, list[dict[str, Any]]] = {}
    current: str | None = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        m = _SECTION_RE.match(line)
        if m:
            current = m.group(1).strip().lower()
            sections.setdefault(current, [])
            continue
        if current is None:
            continue
        sections.setdefault(current, []).append(
            {"line": lineno, "raw": line})
    return {f"_{client}": True, "_client": client,
            "sections": sections, "_text": text}


def looks_like_ini_client(text: str) -> str | None:
    """Best-effort Surge/Loon/Shadowrocket discrimination.

    The three share INI shape; strong markers decide, otherwise
    None (caller falls through; --core forces the engine).
    """
    low = text.lower()
    sections = {m.group(1).strip().lower()
                for m in map(_SECTION_RE.match, text.splitlines()[:400])
                if m}
    if "filter_local" in sections or "filter_remote" in sections:
        return None  # Quantumult X
    if sections & {"remote rule", "remote proxy", "remote filter"}:
        return "loon"
    if "rule" not in sections:
        return None
    if any(k in low for k in ("fallback-dns-server",
                              "dns-direct-system",
                              "always-ip-address",
                              "udp-policy-not-supported")):
        return "shadowrocket"
    if any(k in low for k in ("encrypted-dns-server",
                              "always-real-ip", "doh-server",
                              "[ruleset", "pre-matching",
                              "tun-excluded-routes")):
        # tun-excluded-routes exists in both Surge and SR; only
        # count it with a Surge-only companion.
        if "encrypted-dns-server" in low or "always-real-ip" in low \
                or "[ruleset" in low or "doh-server" in low:
            return "surge"
    if "domain-set" in low or "rule-set" in low:
        # Both Surge and SR use these; SR configs usually carry
        # skip-proxy + FINAL,PROXY + PROXY policy vocabulary.
        if "final,proxy" in low.replace(" ", "") \
                or "skip-proxy" in low:
            return "shadowrocket"
        return "surge"
    return None


def looks_like_egern(config: Any) -> bool:
    if not isinstance(config, dict):
        return False
    if any(k in config for k in ("policy_groups", "real_ip_domains",
                                  "bypass_tunnel_proxy",
                                  "vif_only", "geoip_db_url")):
        return True
    rules = config.get("rules")
    if isinstance(rules, list) and rules and isinstance(rules[0], dict):
        keys = set()
        for r in rules[:20]:
            if isinstance(r, dict):
                keys |= set(r)
        return bool(keys & {"domain_suffix", "domain_keyword",
                            "rule_set", "default", "ip_cidr",
                            "geoip", "asn"})
    return False


# --------------------------------------------------------------------------- #
# Check definitions
# --------------------------------------------------------------------------- #

CLIENT_CHECK_DEFS: dict[str, tuple] = {}


def _def(code, sev, ten, tzh, pen, pzh, fen, fzh, ex=""):
    CLIENT_CHECK_DEFS[code] = (sev, ten, tzh, pen, pzh, fen, fzh, ex)


def _client_defs(prefix: str, name: str, geosite_native: bool,
                 catchall: str, final_name: str) -> None:
    if not geosite_native:
        _def(f"{prefix}/geosite-unsupported", "error",
             f"geosite rule does not exist in {name}",
             f"{name} 不支持 geosite 规则",
             f"{name} has no geosite rule type (verified against "
             "official docs/manual). The equivalent is a remote "
             "domain rule list; see docs/CLIENT-RULE-LISTS.md.",
             f"{name} 没有 geosite 规则类型（已对照官方文档核实）。"
             "等价做法是远程域名规则清单；见 "
             "docs/CLIENT-RULE-LISTS.md。",
             "Replace the GEOSITE line with a verified domain list "
             "reference for this client.",
             "把 GEOSITE 行换成本客户端已验证的域名清单引用。")
    _def(f"{prefix}/ip-rule-resolve-leak", "warn",
         "IP rule without no-resolve resolves domains locally",
         "IP 规则没有 no-resolve，会本地解析域名",
         f"In {name}, an IP-CIDR/GEOIP/IP-ASN rule without "
         "no-resolve makes unmatched domains resolve locally just "
         "to test the rule: the query leaks to the local resolver "
         "and can be poisoned, even when the final policy is a "
         "proxy that could resolve remotely.",
         f"在 {name} 里，没有 no-resolve 的 IP-CIDR/GEOIP/IP-ASN "
         "规则会让未命中域名先在本地解析、只为测试这条规则：查询"
         "泄漏给本地解析器且可被污染，哪怕最终策略是能远端解析的"
         "代理。",
         "Add no-resolve to IP rules (they then only match "
         "literal-IP traffic), and do split routing with domain "
         "lists first.",
         "给 IP 规则加 no-resolve（之后只匹配纯 IP 流量），分流"
         "先用域名清单完成。",
         "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve")
    _def(f"{prefix}/geoip-resolve-leak", "warn",
         "GEOIP fallback resolves every unmatched domain locally",
         "GEOIP 兜底会本地解析每个未命中域名",
         "GEOIP without no-resolve before the final rule is the "
         "classic pattern: every domain not in your lists is "
         "resolved locally to test its country. That is deliberate "
         "in many templates, but it exposes foreign domains to "
         "the local resolver.",
         "final 之前没有 no-resolve 的 GEOIP 是经典写法：每个不在"
         "清单里的域名都会本地解析来判断国家。很多模板有意这样写，"
         "但它会把国外域名暴露给本地解析器。",
         "Prefer a verified China domain list for DIRECT and let "
         "unknown domains fall to the proxy final; or add "
         "no-resolve and accept unlisted CN domains going proxy.",
         "优先用已验证的中国域名清单走直连，未知域名落到代理 "
         "final；或加 no-resolve，接受未收录的国内域名走代理。")
    _def(f"{prefix}/remote-ip-rules", "warn",
         "Remote list IP rules lack no-resolve (resolve-to-test)",
         "远程清单的 IP 规则缺 no-resolve（解析判断泄漏）",
         "This referenced list was content-audited: its IP rules "
         "do not all carry no-resolve, so unmatched domains may "
         "be resolved locally to test them (count in detail).",
         "这个引用的清单经内容审计：它的 IP 规则没有全部带 "
         "no-resolve，未命中域名可能在本地解析来测试它们"
         "（数量见 detail）。",
         "Use the plain (no-resolve) variant of the list, or a "
         "domain-only list verified to have 0 IP rules.",
         "使用带 no-resolve 的普通版清单，或验证为 0 条 IP 规则的"
         "纯域名清单。")
    _def(f"{prefix}/remote-list-http", "warn",
         "Remote rule list over plain http",
         "远程规则清单走明文 http",
         "A rule list fetched over http can be tampered with on "
         "the path, silently rewriting your split routing.",
         "通过 http 拉取的规则清单可在路径上被篡改，悄悄改掉你的"
         "分流。",
         "Use the https URL of the same list.",
         "改用同一清单的 https 地址。")
    _def(f"{prefix}/final-missing", "warn",
         f"No {final_name} catch-all rule",
         f"没有 {final_name} 兜底规则",
         f"Without {final_name}, unmatched traffic has no "
         "explicit destination policy (behaviour is undocumented "
         "or app-default).",
         f"没有 {final_name}，未命中流量没有明确去向（行为未见"
         "文档或取决于 App 默认）。",
         f"Add {catchall} as the last rule.",
         f"把 {catchall} 加为最后一条规则。",
         catchall)
    _def(f"{prefix}/final-direct", "warn",
         "Unmatched traffic goes direct",
         "未命中流量直连",
         "The catch-all sends everything unmatched direct: "
         "unknown foreign domains bypass the proxy and resolve "
         "locally.",
         "兜底把所有未命中流量直连：未知国外域名绕过代理并在本地"
         "解析。",
         "Use a proxy catch-all unless direct-by-default is "
         "deliberate with complete domain lists.",
         "除非有意默认直连且域名清单完整，否则兜底走代理。")
    _def(f"{prefix}/rules-after-final", "warn",
         "Rules after the catch-all are unreachable",
         "兜底之后的规则永远命中不了",
         "Rules below the catch-all never match (first match "
         "wins).",
         "兜底下面的规则永远命中不了（先命中者胜）。",
         "Move the catch-all to the very end.",
         "把兜底移到最后。")
    _def(f"{prefix}/policy-undefined", "warn",
         "Rule points at an undefined policy",
         "规则指向未定义的策略",
         "This policy is not a built-in, group, or defined "
         "node in the config (subscription node names cannot be "
         "verified offline).",
         "这个策略不是内置策略、策略组或配置里定义的节点"
         "（订阅节点名无法离线核实）。",
         "Define the group/node or fix the name.",
         "定义该策略组/节点或改对名字。")


_client_defs("surge", "Surge", False, "FINAL,Proxy", "FINAL")
_client_defs("loon", "Loon", False, "FINAL,Proxy", "FINAL")
_client_defs("sr", "Shadowrocket", False, "FINAL,PROXY", "FINAL")
_client_defs("stash", "Stash", True, "MATCH,Proxy", "MATCH")
_client_defs("egern", "Egern", False, "default: {policy: Proxy}",
             "default")

# Rule-type registry audit (v0.58.0): QX and mihomo already warn on
# unknown rule types; Surge/Loon/Shadowrocket/Stash silently passed
# typos and cross-client spellings (MATCH in an INI client, FINAL in
# Stash, DOMAIN-SUFIX anywhere). No official kernel binaries exist
# for these clients, so evidence is documentation only and severity
# stays warn: Surge/Stash sets are their official rule-type indexes
# (manual.nssurge.com/rules/overview, stash.wiki rule-types, checked
# 2026-12-21); Loon/Shadowrocket have no complete official index, so
# their sets are deliberately generous unions of documented types
# (grade B) -- only clear typos / foreign catch-alls trip them.
# Egern already warns via egern/foreign-key.
for _prefix, _name, _catchall in (
        ("surge", "Surge", "FINAL"), ("loon", "Loon", "FINAL"),
        ("sr", "Shadowrocket", "FINAL"), ("stash", "Stash", "MATCH")):
    _def(f"{_prefix}/unknown-rule-type", "warn",
         f"Rule type not documented for {_name}",
         f"规则类型不在 {_name} 文档里",
         f"This rule type is not in the {_name} documented rule-type "
         "set (documentation evidence only; no official kernel "
         "binary exists to probe). It is likely ignored or rejected "
         "on load, so traffic falls through to later rules -- a "
         "typo or another client's spelling (the catch-all here is "
         f"{_catchall}) silently changes split routing.",
         f"这个规则类型不在 {_name} 文档的规则类型集合里（只有文档"
         "证据；没有官方内核二进制可实测）。它很可能被忽略或加载时"
         "被拒，流量落到后面的规则——拼写错误或别的客户端的写法"
         f"（这里的兜底是 {_catchall}）会悄悄改变分流。",
         "Rewrite it with a documented rule type for this client, "
         "or delete it.",
         "改成本客户端文档里的规则类型，或删掉它。",
         "DOMAIN-SUFFIX,example.com,Proxy")
del _prefix, _name, _catchall

# Official Surge index (manual.nssurge.com/rules/overview).
_SURGE_RULE_TYPES = {
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
    "DOMAIN-SET", "IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN",
    "USER-AGENT", "URL-REGEX", "PROCESS-NAME", "DEST-PORT",
    "SRC-PORT", "IN-PORT", "SRC-IP", "DEVICE-NAME", "MAC-ADDRESS",
    "PROTOCOL", "HOSTNAME-TYPE", "SUBNET", "CELLULAR-RADIO",
    "CELLULAR-CARRIER", "AND", "OR", "NOT", "SCRIPT", "RULE-SET",
    "FINAL"}
# Loon/Shadowrocket: generous documented union (grade B). RULE-SET /
# DOMAIN-SET stay in the Loon set because loon/ruleset-in-rule
# already errors on them; double-flagging would be noise.
_INI_RULE_TYPES = _SURGE_RULE_TYPES | {
    "DOMAIN-REGEX", "PROCESS-PATH", "DST-PORT", "NETWORK", "SSID",
    "BSSID"}
# Official Stash index (stash.wiki/en/rules/rule-types).
_STASH_RULE_TYPES = {
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
    "DOMAIN-REGEX", "GEOIP", "IP-ASN", "IP-CIDR", "IP-CIDR6",
    "NETWORK", "PROTOCOL", "DST-PORT", "SRC-IP", "SRC-PORT",
    "RULE-SET", "GEOSITE", "PROCESS-NAME", "PROCESS-PATH", "SCRIPT",
    "AND", "OR", "NOT", "USER-AGENT", "URL-REGEX", "MATCH"}

# DNS bootstrap + remote-priority (generalised from the Quantumult X
# qx/dns-bootstrap / qx/remote-not-inserted lessons, 2026-12-15).
# Evidence is graded per client in the text: only Egern documents a
# bootstrap role in repo docs; Surge/Loon/Stash pairings come from
# the generator + key semantics, Shadowrocket from the community
# manual (grade B, no official config docs).
_def("surge/dns-bootstrap", "warn",
     "Domain-form encrypted DNS with no IP bootstrap server",
     "加密 DNS 全是域名形式，没有 IP 引导服务器",
     "Chicken-and-egg: to use encrypted-dns-server "
     "https://dns.alidns.com/... Surge must first resolve "
     "dns.alidns.com itself. Here every encrypted endpoint is a "
     "hostname and dns-server gives no IP-form server (absent, "
     "empty, or system only), so that first lookup has no "
     "documented path in repo docs (evidence grade B): cold "
     "start/network switch can stall, or fall back to plaintext "
     "system DNS. The generator pairs domain DoH with plain-IP "
     "dns-server for this reason.",
     "先有鸡还是先有蛋：要用 encrypted-dns-server "
     "https://dns.alidns.com/...，Surge 必须先解析 "
     "dns.alidns.com 本身。这里每个加密端点都是域名，"
     "dns-server 又没有 IP 形式服务器（没写、为空或只有 "
     "system），这第一次查询在仓库文档里没有保证的路径"
     "（证据等级 B）：冷启动/切网可能卡住，或回落明文系统 "
     "DNS。生成器把域名 DoH 和明文 IP dns-server 配对就是"
     "这个原因。",
     "Add IP-form dns-server (e.g. 223.5.5.5, 119.29.29.29) "
     "alongside the domain DoH, or use an IP-form encrypted "
     "endpoint (https://223.5.5.5/dns-query).",
     "在域名 DoH 旁加 IP 形式 dns-server（如 223.5.5.5、"
     "119.29.29.29），或改用 IP 形式加密端点"
     "（https://223.5.5.5/dns-query）。",
     "dns-server = 223.5.5.5, 119.29.29.29\n"
     "encrypted-dns-server = https://dns.alidns.com/dns-query")
_def("loon/dns-bootstrap", "warn",
     "Domain-form encrypted DNS with no IP bootstrap server",
     "加密 DNS 全是域名形式，没有 IP 引导服务器",
     "Chicken-and-egg: to use doh-server/doq-server/doh3-server "
     "with a hostname, Loon must first resolve that hostname. "
     "Here every encrypted endpoint is a hostname, dns-server "
     "gives no IP-form server (absent, empty, or system only), "
     "and no [Host] server: binding maps the DoH hostname to an "
     "IP, so that first lookup has no documented path in repo "
     "docs (evidence grade B): cold start/network switch can "
     "stall, or fall back to plaintext system DNS. Encrypted "
     "servers are preferred when both are set, so plain-IP "
     "dns-server alongside is a bootstrap, not a downgrade.",
     "先有鸡还是先有蛋：要用域名形式的 doh-server/doq-server/"
     "doh3-server，Loon 必须先解析那个域名。这里每个加密端点"
     "都是域名，dns-server 没有 IP 形式服务器（没写、为空或"
     "只有 system），[Host] 的 server: 绑定也没有把 DoH 域名"
     "绑到 IP，这第一次查询在仓库文档里没有保证的路径"
     "（证据等级 B）：冷启动/切网可能卡住，或回落明文系统 "
     "DNS。两者都设时加密优先，所以旁边的明文 IP dns-server "
     "是引导，不是降级。",
     "Add IP-form dns-server (e.g. 223.5.5.5,119.29.29.29), "
     "use an IP-form DoH endpoint, or bind the DoH hostname in "
     "[Host] to an IP server.",
     "加 IP 形式 dns-server（如 223.5.5.5,119.29.29.29），"
     "改用 IP 形式 DoH 端点，或在 [Host] 把 DoH 域名绑到 IP "
     "服务器。",
     "dns-server = 223.5.5.5,119.29.29.29\n"
     "doh-server = https://dns.alidns.com/dns-query")
_def("sr/dns-bootstrap", "warn",
     "Domain-only DoH in dns-server/fallback, no IP bootstrap",
     "dns-server/fallback 全是域名 DoH，没有 IP 引导",
     "Chicken-and-egg: Shadowrocket DoH lives in dns-server as "
     "an https URL, so dns.alidns.com must be resolved before "
     "the DoH can be used. Here dns-server and "
     "fallback-dns-server contain no IP-form server at all "
     "(fallback empty/system is plaintext system DNS, per the "
     "community manual; evidence grade B, Shadowrocket has no "
     "official config docs), so that first lookup can stall on "
     "cold start/network switch or leak to system DNS. This "
     "also fires on domain-DoH-only configs whose fallback is "
     "the same domain DoH: a second hostname is not a bootstrap.",
     "先有鸡还是先有蛋：Shadowrocket 的 DoH 写在 dns-server "
     "里用 https 地址，所以用 DoH 之前必须先解析 "
     "dns.alidns.com。这里 dns-server 和 fallback-dns-server "
     "没有任何 IP 形式服务器（fallback 为空/system 是明文"
     "系统 DNS，据社区手册；证据等级 B，Shadowrocket 没有"
     "官方配置文档），这第一次查询冷启动/切网可能卡住，或"
     "泄漏给系统 DNS。fallback 写同样的域名 DoH 也会报："
     "第二个域名不是引导。",
     "Use IP-form DoH in dns-server and fallback-dns-server "
     "(https://223.5.5.5/dns-query, https://1.12.12.12/"
     "dns-query; endpoints verified 2026-12-15 for QX).",
     "dns-server 和 fallback-dns-server 改用 IP 形式 DoH"
     "（https://223.5.5.5/dns-query、https://1.12.12.12/"
     "dns-query；端点 2026-12-15 为 QX 实测可用）。",
     "dns-server = https://223.5.5.5/dns-query,"
     "https://1.12.12.12/dns-query\n"
     "fallback-dns-server = https://223.5.5.5/dns-query")
_def("stash/dns-bootstrap", "warn",
     "Domain-form nameserver with no IP default-nameserver",
     "nameserver 全是域名形式，没有 IP default-nameserver",
     "Chicken-and-egg: a domain-form DoH nameserver hostname "
     "must be resolved before the DoH can be used. Here no "
     "nameserver/fallback entry is IP-form and "
     "default-nameserver gives no IP. default-nameserver "
     "must-be-IP bootstrap semantics are documented for mihomo, "
     "not verified for Stash in repo docs (evidence grade B); "
     "the generator pairs domain DoH with IP "
     "default-nameserver. Without it, cold start/network "
     "switch can stall or fall back to plaintext/system DNS.",
     "先有鸡还是先有蛋：域名形式 DoH nameserver 的主机名必须"
     "先解析才能用 DoH。这里 nameserver/fallback 没有 IP "
     "形式条目，default-nameserver 也没有 IP。"
     "default-nameserver 须为 IP 的引导语义是 mihomo 文档"
     "写的，Stash 在仓库文档里未验证（证据等级 B）；生成器"
     "把域名 DoH 和 IP default-nameserver 配对。没有它，冷"
     "启动/切网可能卡住，或回落明文/系统 DNS。",
     "Set dns.default-nameserver to plain IPs (223.5.5.5, "
     "119.29.29.29), or use an IP-form nameserver "
     "(https://223.5.5.5/dns-query).",
     "把 dns.default-nameserver 设成明文 IP（223.5.5.5、"
     "119.29.29.29），或改用 IP 形式 nameserver"
     "（https://223.5.5.5/dns-query）。",
     "dns:\n  nameserver: [https://dns.alidns.com/dns-query]\n"
     "  default-nameserver: [223.5.5.5, 119.29.29.29]")
_def("egern/dns-bootstrap", "warn",
     "Domain-form upstreams with no IP bootstrap server",
     "upstreams 全是域名形式，没有 IP bootstrap 服务器",
     "Egern dns.bootstrap is documented as the plain-UDP "
     "resolver for encrypted-DNS hostnames and the final "
     "fallback. Here every upstream is a hostname and "
     "bootstrap gives no IP (absent, empty, or system only), "
     "so resolving the DoH hostname itself falls to plaintext "
     "system DNS or stalls on cold start/network switch.",
     "Egern 的 dns.bootstrap 文档写明是解析加密 DNS 主机名"
     "的明文 UDP 解析器、也是最后兜底。这里每个 upstream "
     "都是域名，bootstrap 又没有 IP（没写、为空或只有 "
     "system），解析 DoH 域名本身就会落到明文系统 DNS，或"
     "在冷启动/切网时卡住。",
     "Put plain IPs in dns.bootstrap (223.5.5.5, "
     "119.29.29.29; not system), or use an IP-form upstream.",
     "在 dns.bootstrap 放明文 IP（223.5.5.5、119.29.29.29；"
     "不要 system），或改用 IP 形式 upstream。",
     "dns:\n  bootstrap: [223.5.5.5, 119.29.29.29]")
_def("surge/remote-shadowed-by-catchall", "warn",
     "Local domain catch-all shadows later remote lists",
     "本地域名兜底遮住后面的远程清单",
     "Surge [Rule] is one ordered list, first match wins "
     "(same semantics as rules-after-final). A "
     "DOMAIN-KEYWORD,. / DOMAIN-WILDCARD,* catch-all matches "
     "every domain, so a RULE-SET/DOMAIN-SET below it with a "
     "different policy can never decide anything: split "
     "routing silently collapses to the catch-all policy. "
     "This is the Surge analogue of QX inserted-resource, "
     "except here the order is explicit in the file.",
     "Surge [Rule] 是一张有序表，先命中者胜（和 "
     "rules-after-final 同一语义）。DOMAIN-KEYWORD,. / "
     "DOMAIN-WILDCARD,* 兜底匹配每个域名，它下面策略不同的 "
     "RULE-SET/DOMAIN-SET 永远决定不了任何事：分流悄悄塌成"
     "兜底策略。这是 QX inserted-resource 在 Surge 的对应"
     "问题，区别是这里顺序就写在文件里。",
     "Move remote RULE-SET/DOMAIN-SET lines above the local "
     "catch-all, or drop the catch-all and let FINAL decide "
     "unmatched domains.",
     "把远程 RULE-SET/DOMAIN-SET 行移到本地兜底之前，或删掉"
     "兜底、让 FINAL 决定未命中域名。")
_def("sr/remote-shadowed-by-catchall", "warn",
     "Local domain catch-all shadows later remote lists",
     "本地域名兜底遮住后面的远程清单",
     "Shadowrocket [Rule] is one ordered list, first match "
     "wins (community manual; evidence grade B). A "
     "DOMAIN-KEYWORD,. / DOMAIN-WILDCARD,* catch-all matches "
     "every domain, so a RULE-SET/DOMAIN-SET below it with a "
     "different policy can never decide anything: split "
     "routing silently collapses to the catch-all policy.",
     "Shadowrocket [Rule] 是一张有序表，先命中者胜（社区"
     "手册；证据等级 B）。DOMAIN-KEYWORD,. / "
     "DOMAIN-WILDCARD,* 兜底匹配每个域名，它下面策略不同的 "
     "RULE-SET/DOMAIN-SET 永远决定不了任何事：分流悄悄塌成"
     "兜底策略。",
     "Move remote RULE-SET/DOMAIN-SET lines above the local "
     "catch-all, or drop the catch-all and let FINAL decide "
     "unmatched domains.",
     "把远程 RULE-SET/DOMAIN-SET 行移到本地兜底之前，或删掉"
     "兜底、让 FINAL 决定未命中域名。")
_def("stash/remote-shadowed-by-catchall", "warn",
     "Local domain catch-all shadows later RULE-SET rules",
     "本地域名兜底遮住后面的 RULE-SET 规则",
     "Stash rules are one ordered list, first match wins "
     "(same semantics as rules-after-final). A "
     "DOMAIN-KEYWORD,. / DOMAIN-WILDCARD,* catch-all matches "
     "every domain, so a RULE-SET below it with a different "
     "policy can never decide anything: split routing "
     "silently collapses to the catch-all policy.",
     "Stash rules 是一张有序表，先命中者胜（和 "
     "rules-after-final 同一语义）。DOMAIN-KEYWORD,. / "
     "DOMAIN-WILDCARD,* 兜底匹配每个域名，它下面策略不同的 "
     "RULE-SET 永远决定不了任何事：分流悄悄塌成兜底策略。",
     "Move RULE-SET lines above the local catch-all, or drop "
     "the catch-all and let MATCH decide unmatched domains.",
     "把 RULE-SET 行移到本地兜底之前，或删掉兜底、让 MATCH "
     "决定未命中域名。")
_def("egern/remote-shadowed-by-catchall", "warn",
     "Local domain catch-all shadows later rule_set rules",
     "本地域名兜底遮住后面的 rule_set 规则",
     "Egern rules are one ordered list, first match wins "
     "(same semantics as rules-after-final; dns.forward is "
     "documented first-match too). A domain_keyword . / "
     "domain_wildcard * catch-all matches every domain, so a "
     "rule_set below it with a different policy can never "
     "decide anything: split routing silently collapses to "
     "the catch-all policy.",
     "Egern rules 是一张有序表，先命中者胜（和 "
     "rules-after-final 同一语义；dns.forward 文档也写先命中"
     "者胜）。domain_keyword . / domain_wildcard * 兜底匹配"
     "每个域名，它下面策略不同的 rule_set 永远决定不了任何"
     "事：分流悄悄塌成兜底策略。",
     "Move rule_set entries above the local catch-all, or "
     "drop the catch-all and let default decide unmatched "
     "domains.",
     "把 rule_set 条目移到本地兜底之前，或删掉兜底、让 "
     "default 决定未命中域名。")
_def("loon/remote-priority-unverifiable", "info",
     "Remote-vs-local priority unverifiable with a local catch-all",
     "有本地兜底时，远程与本地的优先级无法核实",
     "Loon remote lists live in [Remote Rule], separate from "
     "local [Rule], and repo docs do not state which is "
     "evaluated first against a local DOMAIN-KEYWORD,. / "
     "DOMAIN-WILDCARD,* catch-all. Unlike QX there is no "
     "documented inserted-resource equivalent to set, so this "
     "is an unverifiable note, not a warning: if local wins, "
     "the remote lists' different-policy domains are silently "
     "swallowed by the catch-all.",
     "Loon 远程清单放在 [Remote Rule]，和本地 [Rule] 分开，"
     "仓库文档没说它和本地 DOMAIN-KEYWORD,. / "
     "DOMAIN-WILDCARD,* 兜底谁先求值。不像 QX，这里没有文档"
     "记载的 inserted-resource 等价开关可设，所以这是无法"
     "核实的提示、不是警告：如果本地优先，远程清单里策略"
     "不同的域名会被兜底悄悄吞掉。",
     "Verify on device (check a domain only the remote list "
     "routes), or drop the local catch-all and let FINAL "
     "decide unmatched domains.",
     "真机验证（查一个只有远程清单会分流的域名），或删掉本地"
     "兜底、让 FINAL 决定未命中域名。")


# Surge-specific
_def("surge/remote-list-fragment", "warn",
     "Surge ChinaMaxNoIP is a fragment, not the China domain set",
     "Surge 版 ChinaMaxNoIP 只是碎片，不是完整中国域名集",
     "Content audit 2026-12-15: blackmatrix7 Surge "
     "ChinaMaxNoIP.list has 137 rules (0 IP), unlike the "
     "110k-domain Quantumult X/Loon/Shadowrocket sets. Using it "
     "as geosite:cn equivalent leaves most CN domains unmatched.",
     "内容审计 2026-12-15：blackmatrix7 Surge 版 "
     "ChinaMaxNoIP.list 只有 137 条规则（0 条 IP），和 QX/Loon/"
     "Shadowrocket 的 11 万域名集完全不是一回事。拿它当 "
     "geosite:cn 等价物，大部分国内域名会落空。",
     "Use DOMAIN-SET with a full domain list, or accept "
     "GEOIP,CN,DIRECT,no-resolve + FINAL,Proxy trade-off; see "
     "docs/CLIENT-RULE-LISTS.md.",
     "用 DOMAIN-SET 引完整域名清单，或接受 GEOIP,CN,DIRECT,"
     "no-resolve + FINAL,Proxy 的取舍；见 "
     "docs/CLIENT-RULE-LISTS.md。")
_def("surge/ruleset-lan-resolve", "warn",
     "RULE-SET,LAN without no-resolve triggers DNS",
     "RULE-SET,LAN 没有 no-resolve 会触发 DNS",
     "The built-in LAN set contains IP rules; without "
     "no-resolve on the RULE-SET line, domain requests resolve "
     "locally to test it (official docs).",
     "内置 LAN 集含 IP 规则；RULE-SET 行不加 no-resolve 时，"
     "域名请求会本地解析来测试它（官方文档）。",
     "Write RULE-SET,LAN,DIRECT,no-resolve.",
     "写成 RULE-SET,LAN,DIRECT,no-resolve。",
     "RULE-SET,LAN,DIRECT,no-resolve")
_def("surge/doh-legacy-key", "info",
     "doh-server is a legacy Surge key",
     "doh-server 是 Surge 的旧键名",
     "doh-server is accepted but rewritten to "
     "encrypted-dns-server on save (official docs).",
     "doh-server 能用，但保存时会被改写成 "
     "encrypted-dns-server（官方文档）。",
     "Use encrypted-dns-server with https/h3/quic/tls URLs.",
     "改用 encrypted-dns-server 加 https/h3/quic/tls 地址。",
     "encrypted-dns-server = https://dns.alidns.com/dns-query")
_def("surge/plaintext-dns", "warn",
     "Only plaintext/system DNS configured",
     "只有明文/系统 DNS",
     "dns-server is system or plain IPs with no "
     "encrypted-dns-server: local resolution (direct domains "
     "and any resolve-to-test) is observable and poisonable.",
     "dns-server 是 system 或明文 IP 且没有 "
     "encrypted-dns-server：本地解析（直连域名和任何解析判断）"
     "可被观察和污染。",
     "Add encrypted-dns-server with a domestic DoH for direct "
     "domains.",
     "加 encrypted-dns-server 国内 DoH 解析直连域名。",
     "encrypted-dns-server = https://dns.alidns.com/dns-query")
_def("surge/always-real-ip-overbroad", "warn",
     "always-real-ip is overbroad (fake-IP defeated)",
     "always-real-ip 过宽（FakeIP 失效）",
     "always-real-ip exempts domains from fake-IP and resolves "
     "them for real upstream. A wildcard covering everything "
     "defeats domain capture.",
     "always-real-ip 让域名绕过 FakeIP、真实向上游解析。覆盖"
     "一切的通配会让域名捕获失效。",
     "Keep only STUN/game/system domains that need real IPs.",
     "只保留需要真实 IP 的 STUN/游戏/系统域名。")
_def("surge/skip-proxy-not-direct", "info",
     "skip-proxy is not a DIRECT rule",
     "skip-proxy 不是直连规则",
     "skip-proxy only changes which interface handles traffic; "
     "official docs: it is not a way to keep requests off a "
     "proxy policy.",
     "skip-proxy 只改变由哪个接口处理流量；官方文档明确说它"
     "不是让请求绕开代理策略的办法。",
     "Use [Rule] DOMAIN-SUFFIX,...,DIRECT for direct routing.",
     "直连分流用 [Rule] 的 DOMAIN-SUFFIX,...,DIRECT。")
_def("surge/final-dns-failed-direct", "info",
     "FINAL,DIRECT,dns-failed does not help",
     "FINAL,DIRECT,dns-failed 没有用",
     "dns-failed only helps when the final policy can resolve "
     "remotely (a proxy). With DIRECT the request still fails.",
     "dns-failed 只在兜底策略能远端解析（代理）时有用。直连时"
     "请求照样失败。",
     "Use FINAL,Proxy,dns-failed, or add no-resolve to IP "
     "rules.",
     "用 FINAL,Proxy,dns-failed，或给 IP 规则加 no-resolve。")

# Loon-specific
_def("loon/split-list-half", "warn",
     "Split list subscribed half only (domain bulk missing)",
     "拆分清单只订了一半（域名主体缺失）",
     "blackmatrix7 Loon big sets split into X.list (typed "
     "rules) + X_Domain.list (bare domains, the bulk). "
     "Subscribing only one half silently drops most domains "
     "(counts in detail, audited 2026-12-15).",
     "blackmatrix7 Loon 大清单拆成 X.list（带类型规则）+ "
     "X_Domain.list（裸域名，主体）。只订一半会悄悄丢掉大部分"
     "域名（数量见 detail，2026-12-15 审计）。",
     "Subscribe both halves with the same policy.",
     "两半都订阅，策略相同。")
_def("loon/ruleset-in-rule", "error",
     "RULE-SET inside [Rule] is not Loon syntax",
     "[Rule] 里写 RULE-SET 不是 Loon 语法",
     "Loon remote sets live in [Remote Rule]; RULE-SET,url,"
     "policy inside [Rule] is Surge/Shadowrocket syntax and "
     "errors in Loon.",
     "Loon 的远程集放在 [Remote Rule]；[Rule] 里写 "
     "RULE-SET,url,policy 是 Surge/Shadowrocket 语法，Loon "
     "会报错。",
     "Move it to [Remote Rule] as: URL, policy=Proxy, "
     "tag=Name, enabled=true",
     "移到 [Remote Rule]：URL, policy=Proxy, tag=Name, "
     "enabled=true")
_def("loon/plaintext-dns", "warn",
     "Only system/plaintext DNS configured",
     "只有系统/明文 DNS",
     "dns-server is system/plain with no doh-server/doq-server/"
     "doh3-server: local resolution is observable/poisonable. "
     "Encrypted servers are preferred when both are set.",
     "dns-server 是 system/明文且没有 doh-server/doq-server/"
     "doh3-server：本地解析可被观察和污染。两者都设时加密优先。",
     "Add doh-server with a domestic DoH.",
     "加 doh-server 国内 DoH。",
     "doh-server = https://dns.alidns.com/dns-query")
_def("loon/real-ip-missing-apple", "warn",
     "real-ip missing Apple/iCloud system domains",
     "real-ip 缺 Apple/iCloud 系统域名",
     "Loon returns FakeIP by default; system domains caching "
     "fake IPs break after Loon closes. Official docs example: "
     "real-ip = *.apple.com,*.icloud.com.",
     "Loon 默认返回 FakeIP；系统域名缓存了假 IP 后，Loon 关闭"
     "就会出问题。官方文档示例：real-ip = *.apple.com,"
     "*.icloud.com。",
     "Add real-ip = *.apple.com, *.icloud.com to [General].",
     "在 [General] 加 real-ip = *.apple.com, *.icloud.com。",
     "real-ip = *.apple.com, *.icloud.com")
_def("loon/domain-dns-server-key", "error",
     "domain-dns-server does not exist in Loon",
     "Loon 没有 domain-dns-server 这个键",
     "Per-domain DNS in Loon is [Host] server: mapping, not a "
     "domain-dns-server key (verified: zero hits in official "
     "manual/docs).",
     "Loon 的分域名 DNS 用 [Host] 的 server: 映射，没有 "
     "domain-dns-server 键（已核实：官方手册/文档零命中）。",
     "Use [Host] entries like: *.apple.com = server:system",
     "改用 [Host] 条目，如：*.apple.com = server:system")

# Shadowrocket-specific
_def("sr/split-list-half", "warn",
     "Split list referenced half only (domain bulk missing)",
     "拆分清单只引了一半（域名主体缺失）",
     "blackmatrix7 Shadowrocket big sets split into X.list "
     "(RULE-SET) + X_Domain.list (DOMAIN-SET, the bulk). "
     "Referencing only one silently drops most domains "
     "(counts in detail, audited 2026-12-15).",
     "blackmatrix7 Shadowrocket 大清单拆成 X.list"
     "（RULE-SET）+ X_Domain.list（DOMAIN-SET，主体）。只引"
     "一半会悄悄丢掉大部分域名（数量见 detail，2026-12-15 "
     "审计）。",
     "Reference both: RULE-SET X.list and DOMAIN-SET "
     "X_Domain.list with the same policy.",
     "两个都引：RULE-SET X.list 和 DOMAIN-SET X_Domain.list，"
     "策略相同。")
_def("sr/resolve-variant", "warn",
     "_Resolve list variant strips no-resolve (leak)",
     "_Resolve 版清单去掉了 no-resolve（泄漏）",
     "The _Resolve variant is identical to the plain list "
     "except IP lines lack no-resolve: every domain reaching "
     "them resolves locally to test (count in detail).",
     "_Resolve 版和普通版唯一区别是 IP 行没有 no-resolve："
     "每个走到它的域名都会本地解析来测试（数量见 detail）。",
     "Use the plain .list variant (IP lines carry no-resolve).",
     "改用普通 .list 版（IP 行带 no-resolve）。")
_def("sr/doh-server-key", "error",
     "doh-server is not a Shadowrocket key",
     "doh-server 不是 Shadowrocket 的键",
     "doh-server is a Surge key; it does not exist in the "
     "Shadowrocket manual/lazy config. Shadowrocket DoH goes "
     "in dns-server as an https URL.",
     "doh-server 是 Surge 的键，Shadowrocket 手册/懒人配置里"
     "没有。Shadowrocket 的 DoH 写在 dns-server 里，用 https "
     "地址。",
     "Use dns-server = https://dns.alidns.com/dns-query",
     "改用 dns-server = https://dns.alidns.com/dns-query")
_def("sr/plaintext-dns", "warn",
     "dns-server is system/plaintext (or mixed with DoH)",
     "dns-server 是系统/明文（或与 DoH 混排）",
     "Shadowrocket queries dns-server entries in parallel, "
     "fastest wins: mixing plain/system with DoH lets plaintext "
     "win. dns-server only serves direct-class domains; proxy "
     "domains resolve at the server.",
     "Shadowrocket 并行查询 dns-server 各项、最快者胜：明文/"
     "system 与 DoH 混排时明文可能胜出。dns-server 只服务直连"
     "类域名，代理类域名在服务器端解析。",
     "Keep dns-server to domestic DoH only.",
     "dns-server 只保留国内 DoH。",
     "dns-server = https://dns.alidns.com/dns-query")
_def("sr/fallback-system-dns", "warn",
     "fallback-dns-server falls back to system DNS",
     "fallback-dns-server 会回落到系统 DNS",
     "fallback-dns-server empty or system means silent "
     "plaintext system-DNS fallback on failure or >2s delay "
     "(manual). Empty is not disabled.",
     "fallback-dns-server 为空或 system 意味着失败或延迟超 "
     "2 秒时悄悄回落明文系统 DNS（手册）。为空不等于禁用。",
     "Set fallback-dns-server to the same domestic DoH.",
     "把 fallback-dns-server 设成同样的国内 DoH。")
_def("sr/always-ip-address", "warn",
     "always-ip-address forces local resolution of everything",
     "always-ip-address 强制全部本地解析",
     "always-ip-address = true forces all domains to local "
     "DNS resolution, defeating remote resolution (manual "
     "warns of CDN breakage too).",
     "always-ip-address = true 强制所有域名本地 DNS 解析，"
     "远端解析失效（手册还警告 CDN 会出问题）。",
     "Remove always-ip-address or set it false.",
     "删掉 always-ip-address 或设为 false。")
_def("sr/dns-direct-system", "warn",
     "dns-direct-system bypasses your DNS settings",
     "dns-direct-system 绕过你的 DNS 设置",
     "dns-direct-system = true makes DIRECT domains use system "
     "DNS, defeating dns-server/direct-dns-server.",
     "dns-direct-system = true 让直连域名用系统 DNS，"
     "dns-server/direct-dns-server 设置失效。",
     "Remove it or set false unless system DNS is intended.",
     "删掉或设 false，除非有意用系统 DNS。")
_def("sr/deprecated-key", "info",
     "Deprecated/legacy Shadowrocket key",
     "已弃用/旧版 Shadowrocket 键",
     "This key is deprecated or renamed in current "
     "Shadowrocket (bypass-system deprecated, bypass-tun "
     "renamed tun-excluded-routes); copied configs keep it as "
     "dead weight, not protection.",
     "这个键在当前 Shadowrocket 已弃用或改名（bypass-system "
     "弃用，bypass-tun 改名 tun-excluded-routes）；抄来的配置"
     "留着它只是摆设，不是保护。",
     "Remove it; use tun-excluded-routes for TUN bypass ranges.",
     "删掉它；TUN 绕过范围用 tun-excluded-routes。")
_def("sr/skip-proxy-not-direct", "info",
     "skip-proxy is not DIRECT (and ignored in TUN mode)",
     "skip-proxy 不是直连（TUN 模式下还会被忽略）",
     "skip-proxy forces TUN-interface handling, not DIRECT "
     "policy, and is ignored entirely in TUN mode (manual). "
     "LAN escape is tun-excluded-routes.",
     "skip-proxy 是强制走 TUN 接口处理，不是 DIRECT 策略，"
     "TUN 模式下还完全被忽略（手册）。局域网逃逸靠 "
     "tun-excluded-routes。",
     "Use tun-excluded-routes for LAN ranges and [Rule] "
     "DIRECT rules for domains.",
     "局域网范围用 tun-excluded-routes，域名直连用 [Rule] "
     "DIRECT 规则。")
_def("sr/udp-direct-leak", "warn",
     "UDP falls back to DIRECT when policy lacks UDP",
     "策略不支持 UDP 时 UDP 回落直连",
     "udp-policy-not-supported-behaviour = DIRECT silently "
     "sends UDP direct when the matched policy cannot carry "
     "UDP: a leak path for QUIC/STUN.",
     "udp-policy-not-supported-behaviour = DIRECT 会在命中"
     "策略不支持 UDP 时悄悄把 UDP 直连：QUIC/STUN 泄漏路径。",
     "Set it to REJECT, or ensure proxy policies support UDP.",
     "设为 REJECT，或确保代理策略支持 UDP。")

# Stash-specific
_def("stash/geosite-bootstrap", "info",
     "GEOSITE data is fetched from github.com on first use",
     "GEOSITE 数据首次使用时从 github.com 拉取",
     "Stash supports GEOSITE natively, but the v2fly "
     "domain-list data is not bundled: first use loads it from "
     "github.com through the current config. If routing blocks "
     "github.com before first load, GEOSITE cannot initialise.",
     "Stash 原生支持 GEOSITE，但 v2fly 域名数据不内置：首次"
     "使用时经当前配置从 github.com 加载。如果分流在首次加载前"
     "挡住 github.com，GEOSITE 就初始化不了。",
     "Ensure github.com is reachable (proxy) on first run.",
     "确保首次运行时 github.com 可达（走代理）。")
_def("stash/classical-ip-no-resolve", "warn",
     "Classical set IP entries lack per-entry no-resolve",
     "Classical 集的 IP 条目缺逐条 no-resolve",
     "This classical rule-provider (content-audited counts in "
     "detail) carries IP-CIDR/GEOIP entries without per-entry "
     "no-resolve. Stash docs do not state that RULE-SET-level "
     "no-resolve propagates into classical sets, so domain "
     "targets may resolve locally during sequential matching.",
     "这个 classical rule-provider（审计数量见 detail）含没有"
     "逐条 no-resolve 的 IP-CIDR/GEOIP 条目。Stash 文档没说 "
     "RULE-SET 级 no-resolve 会传进 classical 集，域名目标可能"
     "在顺序匹配时本地解析。",
     "Use the _Classical_No_Resolve variant, or split into "
     "domain + ipcidr providers with RULE-SET,...,no-resolve.",
     "用 _Classical_No_Resolve 版，或拆成 domain + ipcidr "
     "provider 并写 RULE-SET,...,no-resolve。")
_def("stash/mihomo-ism", "warn",
     "mihomo-only key, unverified in Stash",
     "mihomo 专有键，Stash 未验证",
     "This key is mihomo syntax not present in official Stash "
     "docs (Stash is Clash-config-compatible, not mihomo). It "
     "may be ignored silently.",
     "这个键是 mihomo 语法，官方 Stash 文档里没有（Stash 是 "
     "Clash 配置兼容，不是 mihomo）。它可能被悄悄忽略。",
     "Remove it or use the Stash-documented equivalent "
     "(dns.follow-rule, app-level TUN settings).",
     "删掉它，或用 Stash 文档里的等价物（dns.follow-rule、"
     "App 级 TUN 设置）。")
_def("stash/plaintext-dns", "warn",
     "Plain UDP nameserver with follow-rule off",
     "明文 UDP nameserver 且 follow-rule 关闭",
     "Stash DNS queries go direct by default (follow-rule "
     "off): a plain-UDP nameserver is visible to the local "
     "network and poisonable.",
     "Stash 的 DNS 查询默认直连（follow-rule 关闭）：明文 UDP "
     "nameserver 对本地网络可见且可被污染。",
     "Use https/tls/quic nameservers, or enable follow-rule "
     "with proxy-server-nameserver set.",
     "用 https/tls/quic nameserver，或开启 follow-rule 并设 "
     "proxy-server-nameserver。")
_def("stash/fallback-filter-inert", "warn",
     "fallback-filter without fallback does nothing",
     "有 fallback-filter 没 fallback，等于没设",
     "fallback-filter only arbitrates between nameserver and "
     "fallback answers; without fallback it is inert.",
     "fallback-filter 只在 nameserver 和 fallback 答案之间"
     "仲裁；没有 fallback 它不起作用。",
     "Add fallback servers or remove fallback-filter.",
     "加 fallback 服务器或删掉 fallback-filter。")
_def("stash/process-name-ios", "info",
     "PROCESS-NAME rules are ignored on iOS",
     "PROCESS-NAME 规则在 iOS 上被忽略",
     "iOS Network Extension cannot see process names; Stash "
     "ignores PROCESS-NAME/PROCESS-PATH rules on iOS/tvOS.",
     "iOS 网络扩展看不到进程名；Stash 在 iOS/tvOS 上忽略 "
     "PROCESS-NAME/PROCESS-PATH 规则。",
     "Remove them for iOS profiles (they still work on macOS).",
     "iOS 配置里删掉它们（macOS 上仍有效）。")
_def("stash/provider-type-mihomo", "warn",
     "rule-provider type: http/file is mihomo syntax",
     "rule-provider 的 type: http/file 是 mihomo 语法",
     "Stash providers are url+interval (remote), path only "
     "(local), or type: inline. type: http/file is not in "
     "official Stash docs.",
     "Stash 的 provider 是 url+interval（远程）、只有 path"
     "（本地）或 type: inline。type: http/file 不在官方文档里。",
     "Drop type: and keep url/path, or use type: inline with "
     "payload.",
     "删掉 type: 保留 url/path，或用 type: inline 加 payload。")

# Egern-specific
_def("egern/remote-set-unverifiable", "info",
     "Remote rule_set no_resolve cannot be verified offline",
     "远程 rule_set 的 no_resolve 无法离线核实",
     "In Egern, no_resolve lives inside the rule-set file "
     "(top-level), not on the referencing rule. Whether this "
     "remote set's IP rules resolve-to-test cannot be verified "
     "from the profile alone.",
     "Egern 的 no_resolve 写在 rule-set 文件内部（顶层），不"
     "在引用规则上。这个远程集的 IP 规则是否解析判断，仅凭配置"
     "无法核实。",
     "Prefer sets audited to carry no_resolve: true (Repcz/"
     "EgernRules conversions do), or domain-only sets.",
     "优先用已审计带 no_resolve: true 的集（Repcz/EgernRules "
     "转换版有），或纯域名集。")
_def("egern/dns-no-catchall", "warn",
     "dns.forward has no catch-all (falls to bootstrap)",
     "dns.forward 没有兜底（落到 bootstrap 明文）",
     "Egern dns.forward is first-match; unmatched domains "
     "fall to bootstrap, which is plain UDP only and often "
     "system DNS. Without a wildcard forward to an encrypted "
     "upstream group, most lookups are plaintext.",
     "Egern 的 dns.forward 先命中者胜；未命中域名落到 "
     "bootstrap，它只有明文 UDP 且常是系统 DNS。没有通配兜底"
     "到加密上游组，大部分查询都是明文。",
     "Add a final forward: domain_wildcard * -> encrypted "
     "upstream group.",
     "加最后一条 forward：domain_wildcard * -> 加密上游组。",
     "dns:\n  forward:\n    - domain_wildcard: "
     "{match: \"*\", value: google}")
_def("egern/bootstrap-encrypted", "error",
     "bootstrap must be plain UDP, not DoH/DoT",
     "bootstrap 只能是明文 UDP，不能是 DoH/DoT",
     "Egern dns.bootstrap only supports plain UDP/53 (it "
     "resolves encrypted-DNS hostnames and is the final "
     "fallback, always direct). An https/tls/quic value there "
     "is unsupported.",
     "Egern 的 dns.bootstrap 只支持明文 UDP/53（它解析加密 "
     "DNS 的主机名、是最后兜底、永远直连）。在那里写 https/"
     "tls/quic 不受支持。",
     "Put plain IPs/system in bootstrap; encrypted servers go "
     "in dns.upstreams groups.",
     "bootstrap 放明文 IP/system；加密服务器放 dns.upstreams "
     "组里。")
_def("egern/foreign-key", "warn",
     "Foreign-core key, no-op in Egern",
     "其他核心的键，在 Egern 里无效",
     "This key belongs to mihomo/sing-box (tun, fake-ip, "
     "rule-providers, proxy-groups...). Egern uses "
     "policy_groups, rules with tagged types, real_ip_domains; "
     "the foreign key does nothing.",
     "这个键属于 mihomo/sing-box（tun、fake-ip、"
     "rule-providers、proxy-groups 等）。Egern 用 "
     "policy_groups、带类型标签的 rules、real_ip_domains；"
     "外来键不起作用。",
     "Remove it and use the Egern-documented equivalent.",
     "删掉它，用 Egern 文档里的等价物。")
_def("egern/include-dependency", "warn",
     "include_* set without include_all_networks",
     "设了 include_* 却没开 include_all_networks",
     "include_apns/include_cellular_services/"
     "include_local_networks each require "
     "include_all_networks; without it they are no-ops.",
     "include_apns/include_cellular_services/"
     "include_local_networks 都需要 include_all_networks；"
     "没开它们就是摆设。",
     "Set include_all_networks: true or remove the dependents.",
     "设 include_all_networks: true 或删掉从属项。")
_def("egern/proxy-nameservers-bypass", "info",
     "proxy_nameservers bypasses dns.forward split",
     "proxy_nameservers 绕过 dns.forward 分流",
     "When dns.proxy_nameservers is set, proxy DNS is forced "
     "there and dns.forward rules do not apply to it: split-DNS "
     "intent is defeated for proxy resolution.",
     "设了 dns.proxy_nameservers 后，代理 DNS 被强制走那里，"
     "dns.forward 规则对它不生效：代理解析的分流意图失效。",
     "Keep it only if forced proxy-DNS is intended.",
     "只有有意强制代理 DNS 时才保留。")


# --------------------------------------------------------------------------- #
# Shared INI-client audit (Surge / Loon / Shadowrocket)
# --------------------------------------------------------------------------- #

def _entries(cfg: dict, section: str) -> list[dict[str, Any]]:
    return cfg.get("sections", {}).get(section, [])


def _general_kv(cfg: dict) -> dict[str, str]:
    out: dict[str, str] = {}
    for entry in _entries(cfg, "general"):
        if "=" in entry["raw"]:
            key, _, value = entry["raw"].partition("=")
            out[key.strip().lower()] = value.strip()
    return out


def _parse_rule(raw: str) -> tuple[str, str, str, list[str]]:
    # Split on top-level commas only: logical rules nest sub-rules
    # in parentheses (AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT),
    # and a naive split reads a sub-rule fragment as the policy.
    parts, depth, buf = [], 0, ""
    for ch in raw:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            parts.append(buf.strip())
            buf = ""
        else:
            buf += ch
    parts.append(buf.strip())
    if not parts or not parts[0]:
        return "", "", "", []
    rtype = parts[0].upper()
    if rtype == "FINAL":
        return rtype, "", parts[1] if len(parts) > 1 else "", parts[2:]
    value = parts[1] if len(parts) > 1 else ""
    policy = parts[2] if len(parts) > 2 else ""
    return rtype, value, policy, parts[3:]


def _bm7_name(url: str, folder: str) -> tuple[str, bool, bool]:
    """(list name, is_domain_half, is_resolve_variant)"""
    m = re.search(rf"/{folder}/([^/]+)/([^/]+)\.list", url)
    if not m:
        return "", False, False
    name, stem = m.group(1), m.group(2)
    return name, stem.endswith("_Domain"), stem.endswith("_Resolve")


def _is_ip_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _split_servers(value: Any) -> list[str]:
    if isinstance(value, (list, tuple)):
        out: list[str] = []
        for item in value:
            out += _split_servers(item)
        return out
    if value is None:
        return []
    return [s.strip() for s in str(value).split(",") if s.strip()]


_ENCRYPTED_SCHEMES = ("https://", "h3://", "quic://", "tls://",
                      "doq://")


def _encrypted_hosts(values: Any) -> tuple[set[str], bool]:
    """(domain-form encrypted hosts, any IP-form encrypted)."""
    domains: set[str] = set()
    ip_form = False
    for server in _split_servers(values):
        low = server.lower()
        if not low.startswith(_ENCRYPTED_SCHEMES):
            continue
        host = re.sub(r"^[a-z0-9]+://", "", low)
        host = host.split("/")[0].split("#")[0]
        host = host.rsplit("@", 1)[-1]
        if host.startswith("["):
            host = host.split("]")[0] + "]"
        else:
            host = host.split(":")[0]
        if _is_ip_host(host):
            ip_form = True
        elif host:
            domains.add(host)
    return domains, ip_form


def _has_plain_ip(values: Any) -> bool:
    """Any bare IP[:port] entry (a usable bootstrap server)."""
    for server in _split_servers(values):
        if server.lower().startswith(_ENCRYPTED_SCHEMES):
            continue
        host = server.split("#")[0]
        if host.startswith("["):
            host = host.split("]")[0] + "]"
        elif host.count(":") == 1:
            host = host.split(":")[0]
        if _is_ip_host(host):
            return True
    return False


def _is_domain_catchall(rtype: str, value: str) -> bool:
    return (rtype == "DOMAIN-KEYWORD" and value == ".") or \
        (rtype == "DOMAIN-WILDCARD" and value == "*")


def audit_ini_client(config: Any, client: str) -> list[Finding]:
    if not isinstance(config, dict) or not config.get(f"_{client}"):
        config = parse_ini_client(
            config if isinstance(config, str) else "", client)
    prefix = {"surge": "surge", "loon": "loon",
              "shadowrocket": "sr"}[client]
    findings: list[Finding] = []

    def add(code: str, path: str, detail: str = "") -> None:
        sev, _t, _zt, pen, _zp, fen, _zf, _ex = \
            CLIENT_CHECK_DEFS[code]
        findings.append(Finding(Severity(sev), code, _clean(pen),
                                _clean(path), _clean(fen),
                                detail=detail))

    general = _general_kv(config)
    rules = [_parse_rule(e["raw"]) for e in _entries(config, "rule")]
    # Loon remote rules live in [Remote Rule]; Surge/SR in [Rule].
    # (url, policy, [Rule] index or None for Loon [Remote Rule])
    remote_refs: list[tuple[str, str, int | None]] = []
    if client == "loon":
        for entry in _entries(config, "remote rule"):
            parts = [p.strip() for p in entry["raw"].split(",")]
            if not parts:
                continue
            url = parts[0]
            policy = ""
            enabled = True
            for part in parts[1:]:
                if part.lower().startswith("policy="):
                    policy = part.split("=", 1)[1]
                elif part.lower().startswith("enabled="):
                    enabled = part.split("=", 1)[1].lower() != "false"
                elif "=" not in part and not policy:
                    policy = part
            if enabled and url.startswith(("http://", "https://")):
                remote_refs.append((url, policy, None))
    else:
        for idx, (rtype, value, policy, _opts) in enumerate(rules):
            if rtype in ("RULE-SET", "DOMAIN-SET") and \
                    value.startswith(("http://", "https://")):
                remote_refs.append((value, policy, idx))

    # --- rule-level -------------------------------------------------- #
    finals = [i for i, r in enumerate(rules) if r[0] == "FINAL"]
    for rtype, value, policy, opts in rules:
        low_opts = [o.lower() for o in opts]
        if rtype.startswith("GEOSITE") or value.lower().startswith(
                "geosite:"):
            add(f"{prefix}/geosite-unsupported", "[Rule]",
                detail=rtype)
        if client == "loon" and rtype in ("RULE-SET", "DOMAIN-SET"):
            add("loon/ruleset-in-rule", "[Rule]", detail=value)
        known = _SURGE_RULE_TYPES if client == "surge" \
            else _INI_RULE_TYPES
        if rtype and rtype not in known \
                and not rtype.startswith("GEOSITE"):
            add(f"{prefix}/unknown-rule-type", "[Rule]",
                detail=rtype)
        if rtype in _IP_TYPES and "no-resolve" not in low_opts:
            if rtype == "GEOIP":
                add(f"{prefix}/geoip-resolve-leak", "[Rule]",
                    detail=f"GEOIP,{value},{policy}")
            else:
                add(f"{prefix}/ip-rule-resolve-leak", "[Rule]",
                    detail=f"{rtype},{value},{policy}")
        if client == "surge" and rtype == "RULE-SET" \
                and value.upper() == "LAN" \
                and "no-resolve" not in low_opts:
            add("surge/ruleset-lan-resolve", "[Rule]")
    if not finals:
        add(f"{prefix}/final-missing", "[Rule]")
    else:
        last = finals[-1]
        if last < len(rules) - 1:
            add(f"{prefix}/rules-after-final", "[Rule]")
        if rules[last][2].upper() == "DIRECT":
            add(f"{prefix}/final-direct", "[Rule]")

    # --- remote lists ------------------------------------------------ #
    audit = {"surge": SURGE_LIST_AUDIT, "loon": LOON_LIST_AUDIT,
             "shadowrocket": SHADOWROCKET_LIST_AUDIT}[client]
    folder = {"surge": "Surge", "loon": "Loon",
              "shadowrocket": "Shadowrocket"}[client]
    seen: dict[str, set[bool]] = {}
    for url, _policy, _idx in remote_refs:
        if url.startswith("http://"):
            add(f"{prefix}/remote-list-http", "[Rule]", detail=url)
        name, is_domain, is_resolve = _bm7_name(url, folder)
        if not name:
            continue
        seen.setdefault(name, set()).add(is_domain)
        entry = audit.get(name)
        if client == "surge" and name == "ChinaMaxNoIP":
            add("surge/remote-list-fragment", "[Rule]",
                detail="ChinaMaxNoIP.list: 137 rules, 0 IP, "
                       "audited 2026-12-15")
        if client == "shadowrocket" and is_resolve and entry:
            add("sr/resolve-variant", "[Rule]",
                detail=f"{name}_Resolve.list: {entry[1]} IP rules "
                       f"without no-resolve, audited {entry[4]}")
        # Plain bm7 lists for these clients carry no-resolve on
        # every IP line (audited); only flag when audit shows a
        # gap. Surge line-level no-resolve also covers the set.
        if entry and not is_domain and not is_resolve:
            ip_rules, ip_noresolve = entry[1], entry[2]
            if ip_rules > ip_noresolve:
                add(f"{prefix}/remote-ip-rules", "[Rule]",
                    detail=f"{name}: {ip_rules - ip_noresolve} IP "
                           f"rules without no-resolve / {entry[0]} "
                           f"rules, audited {entry[3] if client == 'surge' else entry[4]}")
    if client in ("loon", "shadowrocket"):
        for name, halves in seen.items():
            entry = audit.get(name)
            if entry and entry[3] > 0 and len(halves) == 1:
                add(f"{prefix}/split-list-half", "[Rule]",
                    detail=f"{name}: typed {entry[0]} lines + "
                           f"domain {entry[3]} lines; only "
                           f"{'domain' if True in halves else 'typed'}"
                           f" half referenced, audited {entry[4]}")

    # --- remote vs local catch-all priority -------------------------- #
    catchalls = [(i, r[2]) for i, r in enumerate(rules)
                 if _is_domain_catchall(r[0], r[1])]
    if catchalls and remote_refs:
        if client == "loon":
            # Separate [Remote Rule] section: relative priority is
            # undocumented in repo docs -> info, never warn.
            shadowed = [url for url, policy, _i in remote_refs
                        if any(policy.lower() != cp.lower()
                               for _ci, cp in catchalls)]
            if shadowed:
                add("loon/remote-priority-unverifiable", "[Rule]",
                    detail="local catch-all vs [Remote Rule]: "
                           + ", ".join(shadowed[:3]))
        else:
            shadowed = [url for url, policy, idx in remote_refs
                        if idx is not None and any(
                            ci < idx
                            and policy.lower() != cp.lower()
                            for ci, cp in catchalls)]
            if shadowed:
                add(f"{prefix}/remote-shadowed-by-catchall",
                    "[Rule]",
                    detail="shadowed remote list(s): "
                           + ", ".join(shadowed[:3]))

    # --- DNS / general ----------------------------------------------- #
    if client == "surge":
        if "doh-server" in general:
            add("surge/doh-legacy-key", "[General]")
        dns_server = general.get("dns-server", "")
        if not general.get("encrypted-dns-server") \
                and not general.get("doh-server"):
            add("surge/plaintext-dns", "[General]",
                detail=dns_server or "unset")
        hosts, ip_form = _encrypted_hosts(
            [general.get("encrypted-dns-server", ""),
             general.get("doh-server", "")])
        if hosts and not ip_form \
                and not _has_plain_ip(dns_server):
            add("surge/dns-bootstrap", "[General]",
                detail=", ".join(sorted(hosts))
                       + f"; dns-server={dns_server or 'unset'}")
        real_ip = general.get("always-real-ip", "")
        if real_ip in ("*", "*.*"):
            add("surge/always-real-ip-overbroad", "[General]",
                detail=real_ip)
        if "skip-proxy" in general:
            add("surge/skip-proxy-not-direct", "[General]")
        for i in finals:
            if rules[i][2].upper() == "DIRECT" and \
                    "dns-failed" in [o.lower() for o in rules[i][3]]:
                add("surge/final-dns-failed-direct", "[Rule]")
    elif client == "loon":
        if "domain-dns-server" in general:
            add("loon/domain-dns-server-key", "[General]")
        if not any(k in general for k in
                   ("doh-server", "doq-server", "doh3-server")):
            add("loon/plaintext-dns", "[General]",
                detail=general.get("dns-server", "unset"))
        hosts, ip_form = _encrypted_hosts(
            [general.get(k, "") for k in
             ("doh-server", "doq-server", "doh3-server")])
        if hosts and not ip_form:
            bound: set[str] = set()
            for entry in _entries(config, "host"):
                m = re.match(r"([^=]+)=[ \t\n\r\f\v]*server:(.+)$",
                             entry["raw"].strip())
                if m and _is_ip_host(m.group(2).strip()
                                     .split(":")[0]):
                    bound.add(m.group(1).strip().lower())
            hosts = {h for h in hosts if h not in bound and not any(
                b.startswith("*.") and h.endswith(b[1:])
                for b in bound)}
            if hosts and not _has_plain_ip(
                    general.get("dns-server", "")):
                add("loon/dns-bootstrap", "[General]",
                    detail=", ".join(sorted(hosts))
                           + "; dns-server="
                           + (general.get("dns-server") or "unset"))
        real_ip = general.get("real-ip",
                              general.get("always-real-ip", ""))
        if "apple.com" not in real_ip:
            add("loon/real-ip-missing-apple", "[General]")
    else:  # shadowrocket
        if "doh-server" in general:
            add("sr/doh-server-key", "[General]")
        dns_server = general.get("dns-server", "")
        servers = [s.strip() for s in dns_server.split(",")
                   if s.strip()]
        encrypted = [s for s in servers
                     if s.startswith(("https://", "h3://",
                                      "quic://", "tls://"))]
        if not servers or len(encrypted) < len(servers):
            add("sr/plaintext-dns", "[General]",
                detail=dns_server or "unset")
        fallback = general.get("fallback-dns-server")
        hosts, ip_form = _encrypted_hosts(
            [dns_server, fallback or ""])
        if hosts and not ip_form and not _has_plain_ip(
                [dns_server, fallback or ""]):
            add("sr/dns-bootstrap", "[General]",
                detail=", ".join(sorted(hosts))
                       + "; fallback-dns-server="
                       + (fallback if fallback is not None
                          else "unset"))
        if fallback is not None and fallback.strip().lower() \
                in ("", "system"):
            add("sr/fallback-system-dns", "[General]")
        if general.get("always-ip-address", "").lower() == "true":
            add("sr/always-ip-address", "[General]")
        if general.get("dns-direct-system", "").lower() == "true":
            add("sr/dns-direct-system", "[General]")
        for key in ("bypass-system", "bypass-tun"):
            if key in general:
                add("sr/deprecated-key", "[General]", detail=key)
        if "skip-proxy" in general:
            add("sr/skip-proxy-not-direct", "[General]")
        if general.get("udp-policy-not-supported-behaviour",
                       "").upper() == "DIRECT":
            add("sr/udp-direct-leak", "[General]")

    # --- policies ------------------------------------------------------ #
    defined = {"direct", "reject", "reject-drop", "reject-no-drop",
               "reject-200", "reject-img", "reject-dict",
               "reject-array", "reject-tinygif", "reject-video",
               "proxy", "tailscale", "pass"}
    for section in ("proxy", "proxy group"):
        for entry in _entries(config, section):
            if "=" in entry["raw"]:
                defined.add(entry["raw"].split("=", 1)[0]
                            .strip().lower())
    seen_undefined: set[str] = set()
    policies = [r[2] for r in rules if r[2]] + \
        [p for _u, p, _i in remote_refs if p]
    for policy in policies:
        if policy.lower() not in defined \
                and policy.lower() not in seen_undefined:
            seen_undefined.add(policy.lower())
            add(f"{prefix}/policy-undefined", "[Rule]",
                detail=policy)
    return _enrich(findings)


# --------------------------------------------------------------------------- #
# Stash (YAML, Clash-like but not mihomo)
# --------------------------------------------------------------------------- #

_STASH_MIHOMO_ISMS = ("geox-url", "geodata-mode", "geo-auto-update",
                     "tun", "external-controller", "mixed-port")


def audit_stash(config: Any) -> list[Finding]:
    cfg = config if isinstance(config, dict) else {}
    findings: list[Finding] = []

    def add(code: str, path: str, detail: str = "") -> None:
        sev, _t, _zt, pen, _zp, fen, _zf, _ex = \
            CLIENT_CHECK_DEFS[code]
        findings.append(Finding(Severity(sev), code, _clean(pen),
                                _clean(path), _clean(fen),
                                detail=detail))

    for key in _STASH_MIHOMO_ISMS:
        if key in cfg:
            add("stash/mihomo-ism", key, detail=key)
    dns = cfg.get("dns") if isinstance(cfg.get("dns"), dict) else {}
    for key in ("enable", "enhanced-mode", "use-hosts",
                "respect-rules", "fake-ip-filter-mode"):
        if key in dns:
            add("stash/mihomo-ism", f"dns.{key}", detail=f"dns.{key}")

    rules = cfg.get("rules") if isinstance(cfg.get("rules"), list) \
        else []
    providers = cfg.get("rule-providers") \
        if isinstance(cfg.get("rule-providers"), dict) else {}
    match_idx = [i for i, r in enumerate(rules)
                 if isinstance(r, str)
                 and r.upper().startswith("MATCH,")]
    has_geosite = False
    for i, rule in enumerate(rules):
        if not isinstance(rule, str):
            continue
        parts = [p.strip() for p in rule.split(",")]
        rtype = parts[0].upper() if parts else ""
        opts = [p.lower() for p in parts[3:]]
        if rtype == "GEOSITE":
            has_geosite = True
        if rtype and rtype not in _STASH_RULE_TYPES:
            add("stash/unknown-rule-type", f"rules[{i}]",
                detail=rtype)
        if rtype in _IP_TYPES and "no-resolve" not in opts:
            if rtype == "GEOIP":
                add("stash/geoip-resolve-leak", f"rules[{i}]",
                    detail=rule)
            else:
                add("stash/ip-rule-resolve-leak", f"rules[{i}]",
                    detail=rule)
        if rtype in ("PROCESS-NAME", "PROCESS-PATH"):
            add("stash/process-name-ios", f"rules[{i}]", detail=rule)
        if rtype == "RULE-SET" and len(parts) >= 2:
            prov = providers.get(parts[1])
            if isinstance(prov, dict):
                url = str(prov.get("url", ""))
                if url.startswith("http://"):
                    add("stash/remote-list-http",
                        f"rule-providers.{parts[1]}", detail=url)
                m = re.search(r"/Clash/([^/]+)/([^/]+)\.yaml", url)
                if m:
                    stem = m.group(2)
                    entry = STASH_LIST_AUDIT.get(stem)
                    if entry and entry[1] > entry[2]:
                        add("stash/classical-ip-no-resolve",
                            f"rule-providers.{parts[1]}",
                            detail=f"{stem}: {entry[1]} IP entries, "
                                   f"{entry[2]} with no-resolve / "
                                   f"{entry[0]} items, audited "
                                   f"{entry[3]} (list vintage "
                                   "2024-02-03)")
    if has_geosite or "geosite:" in str(dns.get("nameserver-policy",
                                                "")):
        add("stash/geosite-bootstrap", "rules")
    if not match_idx:
        add("stash/final-missing", "rules")
    else:
        last = match_idx[-1]
        if last < len(rules) - 1:
            add("stash/rules-after-final", "rules")
        if str(rules[last]).split(",")[-1].strip().upper() \
                == "DIRECT":
            add("stash/final-direct", "rules")

    for name, prov in providers.items():
        if isinstance(prov, dict) and str(prov.get("type", "")) \
                .lower() in ("http", "file"):
            add("stash/provider-type-mihomo",
                f"rule-providers.{name}",
                detail=f"type: {prov.get('type')}")

    # Local catch-all before RULE-SET: same ordered list, the
    # remote set can never decide (MATCH-before-remote is already
    # rules-after-final; do not duplicate it).
    catchall_idx = [(i, str(r).split(",")[2].strip())
                    for i, r in enumerate(rules)
                    if isinstance(r, str)
                    and len(str(r).split(",")) >= 3
                    and _is_domain_catchall(
                        str(r).split(",")[0].strip().upper(),
                        str(r).split(",")[1].strip())]
    if catchall_idx:
        shadowed = []
        for i, rule in enumerate(rules):
            if not isinstance(rule, str):
                continue
            parts = [x.strip() for x in rule.split(",")]
            if parts and parts[0].upper() == "RULE-SET" \
                    and len(parts) >= 3 and any(
                        ci < i and parts[2].lower() != cp.lower()
                        for ci, cp in catchall_idx):
                shadowed.append(rule)
        if shadowed:
            add("stash/remote-shadowed-by-catchall", "rules",
                detail="shadowed: " + "; ".join(shadowed[:3]))

    policy_values: list[Any] = []
    ns_policy = dns.get("nameserver-policy")
    if isinstance(ns_policy, dict):
        policy_values = list(ns_policy.values())
    hosts, ip_form = _encrypted_hosts(
        [dns.get("nameserver"), dns.get("fallback"),
         policy_values])
    if hosts and not ip_form and not _has_plain_ip(
            [dns.get("nameserver"), dns.get("fallback"),
             dns.get("default-nameserver")]):
        add("stash/dns-bootstrap", "dns.nameserver",
            detail=", ".join(sorted(hosts))
                   + "; default-nameserver="
                   + str(dns.get("default-nameserver") or "unset"))

    nameservers = dns.get("nameserver") or []
    if isinstance(nameservers, str):
        nameservers = [nameservers]
    plain = [str(s) for s in nameservers
             if not str(s).startswith(("https://", "tls://",
                                       "quic://", "doq://"))]
    if plain and not dns.get("follow-rule"):
        add("stash/plaintext-dns", "dns.nameserver",
            detail=", ".join(plain[:3]))
    if dns.get("fallback-filter") and not dns.get("fallback"):
        add("stash/fallback-filter-inert", "dns.fallback-filter")

    # stash/policy-undefined was defined but never emitted. Only
    # judge complete configs (proxies/groups present) with no
    # proxy-providers: provider node names cannot be verified
    # offline, and fragments must not warn.
    defined = {"direct", "reject", "reject-drop", "reject-no-drop",
               "reject-tinygif", "pass"}
    for section in ("proxies", "proxy-groups"):
        entries = cfg.get(section)
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, dict) and entry.get("name"):
                    defined.add(str(entry["name"]).lower())
    if len(defined) > 6 and not cfg.get("proxy-providers"):
        seen_undefined: set[str] = set()
        for i, rule in enumerate(rules):
            if not isinstance(rule, str):
                continue
            rtype, value, policy, _opts = _parse_rule(rule)
            if rtype == "MATCH":
                policy = value
            if policy and policy.lower() not in defined \
                    and policy.lower() not in seen_undefined:
                seen_undefined.add(policy.lower())
                add("stash/policy-undefined", f"rules[{i}]",
                    detail=policy)
    return _enrich(findings)


# --------------------------------------------------------------------------- #
# Egern (YAML tagged-union)
# --------------------------------------------------------------------------- #

_EGERN_FOREIGN = ("tun", "rule-providers", "proxy-groups",
                  "proxy-providers", "mixed-port",
                  "external-controller", "geodata-mode")
_EGERN_IP_TYPES = {"geoip", "ip_cidr", "ip_cidr6", "asn"}
_EGERN_RULE_TYPES = _EGERN_IP_TYPES | {
    "domain", "domain_suffix", "domain_keyword", "domain_regex",
    "domain_wildcard", "url_regex", "user_agent", "dest_port",
    "protocol", "ssid", "bssid", "cellular", "rule_set", "and",
    "or", "not", "default"}


def _tagged(item: Any) -> tuple[str, dict]:
    if isinstance(item, dict) and len(item) == 1:
        key = next(iter(item))
        value = item[key]
        return str(key), value if isinstance(value, dict) else {}
    return "", {}


def audit_egern(config: Any) -> list[Finding]:
    cfg = config if isinstance(config, dict) else {}
    findings: list[Finding] = []

    def add(code: str, path: str, detail: str = "") -> None:
        sev, _t, _zt, pen, _zp, fen, _zf, _ex = \
            CLIENT_CHECK_DEFS[code]
        findings.append(Finding(Severity(sev), code, _clean(pen),
                                _clean(path), _clean(fen),
                                detail=detail))

    for key in _EGERN_FOREIGN:
        if key in cfg:
            add("egern/foreign-key", key, detail=key)
    dns = cfg.get("dns") if isinstance(cfg.get("dns"), dict) else {}
    for key in ("fake-ip-range", "fake-ip-filter", "enhanced-mode",
                "nameserver", "fallback"):
        if key in dns:
            add("egern/foreign-key", f"dns.{key}", detail=f"dns.{key}")

    rules = cfg.get("rules") if isinstance(cfg.get("rules"), list) \
        else []
    defaults = []
    for i, item in enumerate(rules):
        rtype, body = _tagged(item)
        if not rtype:
            continue
        if rtype not in _EGERN_RULE_TYPES:
            if "geosite" in rtype:
                add("egern/geosite-unsupported", f"rules[{i}]",
                    detail=rtype)
            else:
                add("egern/foreign-key", f"rules[{i}]", detail=rtype)
            continue
        if rtype == "default":
            defaults.append(i)
            if str(body.get("policy", "")).upper() == "DIRECT":
                add("egern/final-direct", f"rules[{i}]")
        if rtype in _EGERN_IP_TYPES and not body.get("no_resolve"):
            if rtype == "geoip":
                add("egern/geoip-resolve-leak", f"rules[{i}]",
                    detail=f"geoip {body.get('match', '')}")
            else:
                add("egern/ip-rule-resolve-leak", f"rules[{i}]",
                    detail=f"{rtype} {body.get('match', '')}")
        if rtype == "rule_set":
            url = str(body.get("match", ""))
            if url.startswith("http://"):
                add("egern/remote-list-http", f"rules[{i}]",
                    detail=url)
            elif url.startswith("https://"):
                add("egern/remote-set-unverifiable", f"rules[{i}]",
                    detail=url)
    catchalls = [(i, str(_tagged(item)[1].get("policy", "")))
                 for i, item in enumerate(rules)
                 if (_tagged(item)[0] == "domain_keyword"
                     and str(_tagged(item)[1].get("match", ""))
                     == ".")
                 or (_tagged(item)[0] == "domain_wildcard"
                     and str(_tagged(item)[1].get("match", ""))
                     == "*")]
    if catchalls:
        shadowed = []
        for i, item in enumerate(rules):
            rtype, body = _tagged(item)
            if rtype == "rule_set" and any(
                    ci < i
                    and str(body.get("policy", "")).lower()
                    != cp.lower()
                    for ci, cp in catchalls):
                shadowed.append(str(body.get("match", "")))
        if shadowed:
            add("egern/remote-shadowed-by-catchall", "rules",
                detail="shadowed remote set(s): "
                       + ", ".join(shadowed[:3]))
    if not defaults:
        add("egern/final-missing", "rules")
    elif defaults[-1] < len(rules) - 1:
        add("egern/rules-after-final", "rules")

    bootstrap = dns.get("bootstrap") or []
    if isinstance(bootstrap, str):
        bootstrap = [bootstrap]
    for server in bootstrap:
        if str(server).startswith(("https://", "tls://", "quic://",
                                   "h3://", "doq://")):
            add("egern/bootstrap-encrypted", "dns.bootstrap",
                detail=str(server))
    upstreams = dns.get("upstreams") \
        if isinstance(dns.get("upstreams"), dict) else {}
    hosts, ip_form = _encrypted_hosts(list(upstreams.values()))
    bootstrap_encrypted = any(
        str(sv).startswith(_ENCRYPTED_SCHEMES) for sv in bootstrap)
    if hosts and not ip_form and not bootstrap_encrypted \
            and not _has_plain_ip(bootstrap):
        add("egern/dns-bootstrap", "dns.bootstrap",
            detail=", ".join(sorted(hosts))
                   + "; bootstrap="
                   + (", ".join(str(b) for b in bootstrap)
                      or "unset"))
    forward = dns.get("forward") if isinstance(dns.get("forward"),
                                               list) else []
    has_catchall = False
    for item in forward:
        ftype, body = _tagged(item)
        if str(body.get("match", "")) in ("*", ".*") or \
                ftype in ("domain_wildcard", "wildcard") and \
                str(body.get("match", "")) == "*":
            has_catchall = True
    if forward and not has_catchall:
        add("egern/dns-no-catchall", "dns.forward")
    if dns.get("proxy_nameservers"):
        add("egern/proxy-nameservers-bypass", "dns.proxy_nameservers")
    if not cfg.get("include_all_networks"):
        for key in ("include_apns", "include_cellular_services",
                    "include_local_networks"):
            if cfg.get(key):
                add("egern/include-dependency", key, detail=key)

    # egern/policy-undefined was defined but never emitted. Same
    # guards as Stash: only complete configs, and an external
    # policy group (subscription nodes) suppresses the check.
    defined = {"direct", "reject"}
    has_external = False
    for section in ("proxies", "policy_groups"):
        entries = cfg.get(section)
        if isinstance(entries, list):
            for entry in entries:
                tag, body = _tagged(entry)
                if tag == "external":
                    has_external = True
                if body.get("name"):
                    defined.add(str(body["name"]).lower())
    if len(defined) > 2 and not has_external:
        seen_undefined: set[str] = set()
        for i, item in enumerate(rules):
            _rtype, body = _tagged(item)
            policy = str(body.get("policy", ""))
            if policy and policy.lower() not in defined \
                    and policy.lower() not in seen_undefined:
                seen_undefined.add(policy.lower())
                add("egern/policy-undefined", f"rules[{i}]",
                    detail=policy)
    return _enrich(findings)


def audit_client(config: Any, client: str) -> list[Finding]:
    if client in INI_CLIENTS:
        return audit_ini_client(config, client)
    if client == "stash":
        return audit_stash(config)
    if client == "egern":
        return audit_egern(config)
    raise ValueError(f"unknown client core: {client!r}")
