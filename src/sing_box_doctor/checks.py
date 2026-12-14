"""Static audit checks for sing-box JSON configurations.

The auditor is deliberately heuristic: it never connects to the network and
never rewrites the config. It looks for the classes of mistakes that most
often cause DNS leaks or broken split routing in hand-written configs:

* plaintext DNS, or encrypted DNS sent down the wrong path (detour)
* FakeIP missing next to TUN, or FakeIP ranges colliding with the LAN
* HTTPS/SVCB and AAAA queries escaping the intended DNS policy
* dangling references (outbounds, DNS servers, rule-sets, detours)
* management / inbound surfaces exposed on 0.0.0.0 without authentication
* risky platform flags (enforceRoutes) and missing cache persistence

Both the modern sing-box DNS server format (``{"type": "https", ...}``) and
the legacy format (``{"address": "https://...", "detour": ...}``) are
understood.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable


class Severity(str, Enum):
    ERROR = "error"
    WARN = "warn"
    INFO = "info"


@dataclass(frozen=True)
class Finding:
    severity: Severity
    code: str
    message: str
    path: str = ""
    hint: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "severity": self.severity.value,
            "code": self.code,
            "message": self.message,
            "path": self.path,
            "hint": self.hint,
        }


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

PRIVATE_V4 = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
]
PRIVATE_V6 = [ipaddress.ip_network("fc00::/7"), ipaddress.ip_network("fe80::/10")]

ENCRYPTED_DNS_TYPES = {"https", "tls", "quic", "h3"}
PLAINTEXT_DNS_TYPES = {"udp", "tcp"}


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if value is None:
        return []
    return [value]


def _dicts(value: Any) -> list[dict[str, Any]]:
    return [item for item in _as_list(value) if isinstance(item, dict)]


def _tags(items: Iterable[dict[str, Any]]) -> list[str]:
    return [str(i["tag"]) for i in items if i.get("tag")]


def _walk(obj: Any, path: str = "") -> Iterable[tuple[str, Any]]:
    """Yield (path, value) for every node in a nested structure."""
    yield path, obj
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield from _walk(value, f"{path}.{key}" if path else str(key))
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            yield from _walk(value, f"{path}[{index}]")


def _dns_server_kind(server: dict[str, Any]) -> str:
    """Normalise modern and legacy DNS server definitions to a kind string."""
    stype = str(server.get("type", "")).lower()
    if stype:
        return stype
    address = str(server.get("address", "")).lower()
    if address.startswith(("https://", "h3://")):
        return "https"
    if address.startswith("tls://"):
        return "tls"
    if address.startswith("quic://"):
        return "quic"
    if address.startswith("tcp://"):
        return "tcp"
    if address.startswith("udp://"):
        return "udp"
    if address in {"local", "localhost"}:
        return "local"
    if address == "fakeip":
        return "fakeip"
    if address.startswith("rcode://"):
        return "rcode"
    if address.startswith("dhcp://"):
        return "dhcp"
    # Bare IP / hostname in legacy format means plaintext UDP DNS.
    return "udp" if address else "unknown"


def _rule_query_types(rule: dict[str, Any]) -> set[str]:
    return {str(q).upper() for q in _as_list(rule.get("query_type"))}


def _is_reject(rule: dict[str, Any]) -> bool:
    return str(rule.get("action", "")).lower() in {"reject", "block"} or (
        str(rule.get("server", "")).lower() == "block"
    )


# --------------------------------------------------------------------------- #
# The audit
# --------------------------------------------------------------------------- #


@dataclass
class _Context:
    config: dict[str, Any]
    findings: list[Finding] = field(default_factory=list)

    def add(
        self,
        severity: Severity,
        code: str,
        message: str,
        path: str = "",
        hint: str = "",
    ) -> None:
        self.findings.append(Finding(severity, code, message, path, hint))


def audit_config(config: Any) -> list[Finding]:
    """Audit a parsed sing-box config and return a list of findings."""
    ctx = _Context(config if isinstance(config, dict) else {})
    if not isinstance(config, dict):
        ctx.add(
            Severity.ERROR,
            "config/not-object",
            "Top-level config is not a JSON object.",
            hint="sing-box expects a single JSON object at the top level.",
        )
        return ctx.findings

    cfg = ctx.config
    inbounds = _dicts(cfg.get("inbounds"))
    outbounds = _dicts(cfg.get("outbounds"))
    endpoints = _dicts(cfg.get("endpoints"))
    dns = cfg.get("dns") if isinstance(cfg.get("dns"), dict) else {}
    dns_servers = _dicts(dns.get("servers"))
    dns_rules = _dicts(dns.get("rules"))
    route = cfg.get("route") if isinstance(cfg.get("route"), dict) else {}
    route_rules = _dicts(route.get("rules"))
    rule_sets = _dicts(route.get("rule_set"))

    outbound_tags = set(_tags(outbounds)) | set(_tags(endpoints))
    dns_tags = set(_tags(dns_servers))
    rule_set_tags = set(_tags(rule_sets))

    _check_duplicate_tags(ctx, "inbounds", inbounds)
    _check_duplicate_tags(ctx, "outbounds", outbounds)
    _check_duplicate_tags(ctx, "dns.servers", dns_servers)
    _check_duplicate_tags(ctx, "route.rule_set", rule_sets)

    _check_dns_servers(ctx, dns_servers, outbound_tags)
    _check_dns_policy(ctx, dns, dns_servers, dns_rules, dns_tags)
    _check_fakeip(ctx, inbounds, dns_servers, dns_rules)
    _check_route(ctx, route, route_rules, outbound_tags, rule_set_tags)
    _check_dns_references(ctx, dns_rules, dns_tags, rule_set_tags)
    _check_exposure(ctx, cfg, inbounds)
    _check_platform_flags(ctx, cfg, inbounds)
    _check_outbound_safety(ctx, outbounds)
    _check_outbounds_v2(ctx, cfg, outbounds, route, dns)
    _check_route_v2(ctx, route, route_rules, rule_sets, outbound_tags)
    _check_dns_v2(ctx, dns, dns_servers, dns_rules, outbound_tags)
    _check_dns_deep(ctx, dns, dns_servers, dns_rules, route)
    _check_inbounds_v2(ctx, inbounds)
    _check_experimental_log(ctx, cfg)
    _check_secrets(ctx, cfg)
    _check_clash_mode(ctx, cfg, route_rules, dns_rules, outbounds, endpoints, dns_servers)

    order = {Severity.ERROR: 0, Severity.WARN: 1, Severity.INFO: 2}
    return sorted(ctx.findings, key=lambda f: (order[f.severity], f.code, f.path))


# --------------------------------------------------------------------------- #
# Individual check groups
# --------------------------------------------------------------------------- #


def _check_duplicate_tags(
    ctx: _Context, section: str, items: list[dict[str, Any]]
) -> None:
    seen: dict[str, int] = {}
    for index, item in enumerate(items):
        tag = item.get("tag")
        if not tag:
            continue
        if tag in seen:
            ctx.add(
                Severity.ERROR,
                "tags/duplicate",
                f"Duplicate tag '{tag}' in {section} "
                f"(first at index {seen[tag]}, again at index {index}).",
                path=f"{section}[{index}]",
                hint="Tags must be unique within a section; references become ambiguous.",
            )
        else:
            seen[tag] = index


def _check_dns_servers(
    ctx: _Context,
    servers: list[dict[str, Any]],
    outbound_tags: set[str],
) -> None:
    if not servers:
        ctx.add(
            Severity.WARN,
            "dns/no-servers",
            "No DNS servers defined; sing-box will fall back to system DNS.",
            path="dns.servers",
            hint="Define explicit encrypted DNS servers so resolution cannot leak to the ISP resolver.",
        )
        return

    for index, server in enumerate(servers):
        path = f"dns.servers[{index}]"
        tag = server.get("tag", f"#{index}")
        kind = _dns_server_kind(server)
        detour = server.get("detour")

        if kind in PLAINTEXT_DNS_TYPES:
            ctx.add(
                Severity.ERROR,
                "dns/plaintext",
                f"DNS server '{tag}' uses plaintext {kind.upper()} DNS; "
                "queries are visible to the network and easy to hijack.",
                path=path,
                hint="Use DoH (type https), DoT (type tls) or DoQ (type quic) instead.",
            )
        elif kind == "local":
            ctx.add(
                Severity.WARN,
                "dns/local-resolver",
                f"DNS server '{tag}' uses the local/system resolver, which "
                "usually means the ISP resolver and a DNS leak.",
                path=path,
                hint="Only route trusted/local domains to the local resolver.",
            )
        elif kind == "unknown":
            ctx.add(
                Severity.WARN,
                "dns/unknown-server",
                f"DNS server '{tag}' has no recognisable type or address.",
                path=path,
            )

        if detour is not None:
            if str(detour) not in outbound_tags:
                ctx.add(
                    Severity.ERROR,
                    "dns/detour-undefined",
                    f"DNS server '{tag}' detours via undefined outbound '{detour}'.",
                    path=path,
                    hint="Check the detour tag against your outbounds.",
                )
            elif kind in ENCRYPTED_DNS_TYPES and str(detour) == "direct":
                ctx.add(
                    Severity.INFO,
                    "dns/encrypted-via-direct",
                    f"Encrypted DNS server '{tag}' is detoured via 'direct'; "
                    "queries are encrypted, but the resolver still sees your real IP.",
                    path=path,
                    hint="Fine for domestic resolvers; detour foreign resolvers via the proxy.",
                )
            elif kind in PLAINTEXT_DNS_TYPES and str(detour) == "direct":
                ctx.add(
                    Severity.ERROR,
                    "dns/plaintext-via-direct",
                    f"Plaintext DNS server '{tag}' goes out via 'direct': "
                    "classic DNS leak.",
                    path=path,
                )


def _check_dns_policy(
    ctx: _Context,
    dns: dict[str, Any],
    servers: list[dict[str, Any]],
    rules: list[dict[str, Any]],
    dns_tags: set[str],
) -> None:
    if not dns.get("final") and servers:
        ctx.add(
            Severity.INFO,
            "dns/no-final",
            "dns.final is not set; the first server becomes the default.",
            path="dns.final",
            hint="Set dns.final explicitly so the default path is a decision, not an accident.",
        )
    final = dns.get("final")
    if final and str(final) not in dns_tags:
        ctx.add(
            Severity.ERROR,
            "dns/final-undefined",
            f"dns.final references undefined DNS server '{final}'.",
            path="dns.final",
        )

    # HTTPS / SVCB: browsers use these for ECH and service discovery. If they
    # are answered by a normal resolver they can bypass FakeIP routing.
    https_handled = any(
        _rule_query_types(rule) & {"HTTPS", "SVCB"} and _is_reject(rule)
        for rule in rules
    )
    if not https_handled:
        ctx.add(
            Severity.WARN,
            "dns/https-svcb-not-rejected",
            "No DNS rule rejects HTTPS/SVCB queries; browsers may resolve "
            "ECH/SVCB records outside your FakeIP/split-routing policy.",
            path="dns.rules",
            hint='Add {"query_type": ["HTTPS", "SVCB"], "action": "reject"} near the top of dns.rules.',
        )

    aaaa_handled = (
        any("AAAA" in _rule_query_types(rule) and _is_reject(rule) for rule in rules)
        or str(dns.get("strategy", "")).lower() == "ipv4_only"
    )
    if not aaaa_handled:
        ctx.add(
            Severity.INFO,
            "dns/aaaa-not-handled",
            "AAAA queries are not rejected and strategy is not ipv4_only; "
            "real IPv6 answers can bypass IPv4 FakeIP routing.",
            path="dns.rules",
            hint="Either reject AAAA for direct domains, use an IPv6 FakeIP range, or set strategy deliberately.",
        )


def _check_fakeip(
    ctx: _Context,
    inbounds: list[dict[str, Any]],
    servers: list[dict[str, Any]],
    dns_rules: list[dict[str, Any]],
) -> None:
    has_tun = any(str(i.get("type", "")).lower() == "tun" for i in inbounds)
    fakeip_servers = [s for s in servers if _dns_server_kind(s) == "fakeip"]

    if has_tun and not fakeip_servers:
        ctx.add(
            Severity.WARN,
            "fakeip/missing-with-tun",
            "TUN inbound present but no FakeIP DNS server; domain-based "
            "split routing will degrade to IP-based guessing.",
            path="dns.servers",
            hint='Add {"type": "fakeip", "inet4_range": "198.18.0.0/15"} and route A/AAAA to it.',
        )

    if fakeip_servers and not any(
        str(rule.get("server", "")) in {str(s.get("tag")) for s in fakeip_servers}
        for rule in dns_rules
    ):
        ctx.add(
            Severity.WARN,
            "fakeip/not-routed",
            "FakeIP server is defined but no DNS rule sends queries to it.",
            path="dns.rules",
        )

    for server in fakeip_servers:
        for key, private in (("inet4_range", PRIVATE_V4), ("inet6_range", PRIVATE_V6)):
            raw = server.get(key)
            if not raw:
                continue
            try:
                network = ipaddress.ip_network(str(raw), strict=False)
            except ValueError:
                ctx.add(
                    Severity.ERROR,
                    "fakeip/invalid-range",
                    f"FakeIP {key} '{raw}' is not a valid CIDR range.",
                    path="dns.servers",
                )
                continue
            for priv in private:
                if network.version == priv.version and network.overlaps(priv):
                    ctx.add(
                        Severity.ERROR,
                        "fakeip/overlaps-lan",
                        f"FakeIP {key} {network} overlaps private range {priv}; "
                        "real LAN hosts can be shadowed by fake addresses.",
                        path="dns.servers",
                        hint="Use 198.18.0.0/15 for IPv4 FakeIP; it is reserved for benchmarking and rarely used on LANs.",
                    )
                    break


def _check_route(
    ctx: _Context,
    route: dict[str, Any],
    rules: list[dict[str, Any]],
    outbound_tags: set[str],
    rule_set_tags: set[str],
) -> None:
    final = route.get("final")
    if not final:
        ctx.add(
            Severity.WARN,
            "route/no-final",
            "route.final is not set; unmatched traffic uses the first outbound.",
            path="route.final",
            hint="Set route.final explicitly (usually your proxy selector).",
        )
    elif str(final) not in outbound_tags:
        ctx.add(
            Severity.ERROR,
            "route/final-undefined",
            f"route.final references undefined outbound '{final}'.",
            path="route.final",
        )
    elif str(final) == "direct":
        ctx.add(
            Severity.WARN,
            "route/final-direct",
            "route.final is 'direct': anything your rules miss bypasses the proxy.",
            path="route.final",
            hint="For leak-safe split routing, default to the proxy and whitelist direct traffic.",
        )

    cn_direct = False
    for index, rule in enumerate(rules):
        path = f"route.rules[{index}]"
        outbound = rule.get("outbound")
        if outbound and str(outbound) not in outbound_tags:
            ctx.add(
                Severity.ERROR,
                "route/outbound-undefined",
                f"Route rule references undefined outbound '{outbound}'.",
                path=path,
            )
        for ref in _as_list(rule.get("rule_set")):
            if str(ref) not in rule_set_tags:
                ctx.add(
                    Severity.ERROR,
                    "route/rule-set-undefined",
                    f"Route rule references unknown rule-set '{ref}'.",
                    path=path,
                    hint="Define it under route.rule_set or fix the tag.",
                )
        if str(outbound) == "direct":
            geosite = {str(g).lower() for g in _as_list(rule.get("geosite"))}
            geoip = {str(g).lower() for g in _as_list(rule.get("geoip"))}
            suffixes = {str(s).lower() for s in _as_list(rule.get("domain_suffix"))}
            refs = {str(r).lower() for r in _as_list(rule.get("rule_set"))}
            if (
                "cn" in geosite
                or "cn" in geoip
                or ".cn" in suffixes
                or any("cn" in ref for ref in refs)
            ):
                cn_direct = True

    if rules and not cn_direct:
        ctx.add(
            Severity.INFO,
            "route/no-cn-direct",
            "No direct route for CN domains/IPs found; domestic traffic may "
            "hairpin through the proxy (slow, and some services block it).",
            path="route.rules",
            hint="Add a geosite:cn / geoip:cn rule-set rule pointing at 'direct' if you split-route.",
        )

    if route.get("auto_detect_interface") is False:
        ctx.add(
            Severity.INFO,
            "route/auto-detect-off",
            "route.auto_detect_interface is disabled; interface changes "
            "(Wi-Fi <-> cellular) may break the tunnel.",
            path="route.auto_detect_interface",
        )


def _check_dns_references(
    ctx: _Context,
    rules: list[dict[str, Any]],
    dns_tags: set[str],
    rule_set_tags: set[str],
) -> None:
    for index, rule in enumerate(rules):
        path = f"dns.rules[{index}]"
        server = rule.get("server")
        if server and str(server) not in dns_tags:
            ctx.add(
                Severity.ERROR,
                "dns/rule-server-undefined",
                f"DNS rule references undefined server '{server}'.",
                path=path,
            )
        for ref in _as_list(rule.get("rule_set")):
            if str(ref) not in rule_set_tags:
                ctx.add(
                    Severity.ERROR,
                    "dns/rule-set-undefined",
                    f"DNS rule references unknown rule-set '{ref}'.",
                    path=path,
                )


def _check_exposure(
    ctx: _Context, cfg: dict[str, Any], inbounds: list[dict[str, Any]]
) -> None:
    experimental = cfg.get("experimental") if isinstance(cfg.get("experimental"), dict) else {}
    clash = experimental.get("clash_api") if isinstance(experimental.get("clash_api"), dict) else {}
    controller = str(clash.get("external_controller", ""))
    if controller:
        host = controller.rsplit(":", 1)[0].strip("[]")
        if host in {"0.0.0.0", "::", ""}:
            if clash.get("secret"):
                ctx.add(
                    Severity.WARN,
                    "exposure/clash-api-public",
                    "clash_api external_controller is bound to all interfaces "
                    "(secret is set, but the API is still network-visible).",
                    path="experimental.clash_api.external_controller",
                    hint="Bind to 127.0.0.1 unless you really need remote control.",
                )
            else:
                ctx.add(
                    Severity.ERROR,
                    "exposure/clash-api-no-secret",
                    "clash_api external_controller is bound to all interfaces "
                    "with no secret: anyone on the network can control sing-box.",
                    path="experimental.clash_api.external_controller",
                    hint="Bind to 127.0.0.1 and/or set a strong secret.",
                )

    for index, inbound in enumerate(inbounds):
        itype = str(inbound.get("type", "")).lower()
        if itype not in {"mixed", "http", "socks"}:
            continue
        listen = str(inbound.get("listen", "127.0.0.1"))
        if listen in {"0.0.0.0", "::"} and not inbound.get("users"):
            ctx.add(
                Severity.WARN,
                "exposure/open-proxy-inbound",
                f"{itype} inbound '{inbound.get('tag', index)}' listens on "
                f"{listen} without authentication: an open proxy for your LAN.",
                path=f"inbounds[{index}]",
                hint="Bind to 127.0.0.1, or set users[] credentials if LAN sharing is intended.",
            )


def _check_platform_flags(
    ctx: _Context, cfg: dict[str, Any], inbounds: list[dict[str, Any]]
) -> None:
    for path, value in _walk(cfg):
        key = path.rsplit(".", 1)[-1].split("[")[0]
        if key in {"enforceRoutes", "enforce_routes"} and value is True:
            ctx.add(
                Severity.ERROR,
                "platform/enforce-routes",
                "enforceRoutes is enabled; on iOS this can break all "
                "connectivity with split-routing/FakeIP configs.",
                path=path,
                hint="Turn enforceRoutes off unless you have tested this exact config with it on.",
            )

    experimental = cfg.get("experimental") if isinstance(cfg.get("experimental"), dict) else {}
    cache = experimental.get("cache_file")
    if not isinstance(cache, dict) or not cache.get("enabled", True):
        ctx.add(
            Severity.INFO,
            "platform/no-cache-file",
            "experimental.cache_file is not enabled; FakeIP mappings and "
            "rule-set caches are lost on restart, causing a startup vacuum.",
            path="experimental.cache_file",
            hint='Enable {"enabled": true, "store_fakeip": true} for stable FakeIP behaviour.',
        )

    for index, inbound in enumerate(inbounds):
        if str(inbound.get("type", "")).lower() != "tun":
            continue
        if inbound.get("auto_route") is False:
            ctx.add(
                Severity.WARN,
                "tun/auto-route-off",
                "TUN inbound has auto_route disabled; traffic may not enter the tunnel at all.",
                path=f"inbounds[{index}]",
            )
        if inbound.get("strict_route") is False:
            ctx.add(
                Severity.INFO,
                "tun/strict-route-off",
                "TUN strict_route is off; some traffic may bypass the tunnel on Windows/Linux.",
                path=f"inbounds[{index}]",
            )


def _check_outbound_safety(ctx: _Context, outbounds: list[dict[str, Any]]) -> None:
    for index, outbound in enumerate(outbounds):
        tls = outbound.get("tls") if isinstance(outbound.get("tls"), dict) else {}
        if tls.get("insecure") is True:
            ctx.add(
                Severity.ERROR,
                "outbound/tls-insecure",
                f"Outbound '{outbound.get('tag', index)}' sets tls.insecure: "
                "certificate verification is off, enabling MITM.",
                path=f"outbounds[{index}].tls",
                hint="Remove insecure and fix the certificate/SNI instead.",
            )


# --------------------------------------------------------------------------- #
# v0.2 checks
# --------------------------------------------------------------------------- #

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_PROXY_TYPES = {
    "vless", "vmess", "trojan", "shadowsocks", "hysteria", "hysteria2",
    "tuic", "socks", "http", "ssh", "shadowtls", "anytls",
}
_TLS_TYPES = {"vless", "vmess", "trojan", "hysteria", "hysteria2", "tuic", "anytls"}
_DURATION_RE = re.compile(r"^(\d+(?:\.\d+)?)(ms|s|m|h|d)$")
_DURATION_MULT = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400}


def score_findings(findings: list[Finding]) -> int:
    """Health score 0-100: -15 per error, -5 per warning, -1 per info."""
    penalty = sum(
        {Severity.ERROR: 15, Severity.WARN: 5, Severity.INFO: 1}[f.severity]
        for f in findings
    )
    return max(0, 100 - penalty)


def _parse_duration(value: Any) -> float | None:
    """Parse sing-box durations ('30s', '1m', '24h') or plain seconds."""
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        match = _DURATION_RE.match(value.strip().lower())
        if match:
            return float(match.group(1)) * _DURATION_MULT[match.group(2)]
    return None


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _check_outbounds_v2(ctx, cfg, outbounds, route, dns) -> None:
    # dns.final alone does not resolve outbound server domains at bootstrap;
    # only an explicit domain_resolver does.
    has_resolver = bool(route.get("default_domain_resolver"))
    by_tag = {str(o["tag"]): o for o in outbounds if o.get("tag")}

    for index, outbound in enumerate(outbounds):
        path = f"outbounds[{index}]"
        otype = str(outbound.get("type", "")).lower()
        tag = outbound.get("tag", index)
        tls = outbound.get("tls") if isinstance(outbound.get("tls"), dict) else {}
        reality = tls.get("reality") if isinstance(tls.get("reality"), dict) else {}

        if reality.get("enabled") and not tls.get("server_name"):
            ctx.add(Severity.ERROR, "outbound/reality-no-server-name",
                    f"Outbound '{tag}' enables Reality but tls.server_name is empty; "
                    "the handshake has no camouflage SNI to present.",
                    path=f"{path}.tls.server_name",
                    hint="Set tls.server_name to the Reality dest site (e.g. www.example.com).")
        elif otype in _TLS_TYPES and tls.get("enabled") and not tls.get("server_name"):
            ctx.add(Severity.WARN, "outbound/tls-no-server-name",
                    f"Outbound '{tag}' enables TLS without tls.server_name; "
                    "sing-box falls back to the server address, which often mismatches the certificate.",
                    path=f"{path}.tls.server_name",
                    hint="Set tls.server_name explicitly to the certificate name.")

        if otype in {"vless", "vmess"}:
            uuid = outbound.get("uuid")
            if not uuid:
                ctx.add(Severity.ERROR, "outbound/uuid-missing",
                        f"Outbound '{tag}' ({otype}) has no uuid.",
                        path=f"{path}.uuid")
            elif not _UUID_RE.match(str(uuid)):
                ctx.add(Severity.ERROR, "outbound/uuid-malformed",
                        f"Outbound '{tag}' uuid '{uuid}' is not a valid UUID; "
                        "the server will reject the handshake.",
                        path=f"{path}.uuid",
                        hint="Copy the UUID from the server config exactly (8-4-4-4-12 hex).")

        server = outbound.get("server")
        if (otype in _PROXY_TYPES and isinstance(server, str) and server
                and not _is_ip(server) and server != "localhost"
                and not outbound.get("domain_resolver") and not has_resolver):
            ctx.add(Severity.WARN, "outbound/bootstrap-dns",
                    f"Outbound '{tag}' server is the domain '{server}' but no "
                    "domain_resolver / route.default_domain_resolver is set; "
                    "resolving it at startup can leak to the system resolver.",
                    path=f"{path}.server",
                    hint="Set route.default_domain_resolver to a trusted DNS server, "
                         "or use the server IP with tls.server_name for SNI.")

        if otype in {"selector", "urltest"}:
            members = _as_list(outbound.get("outbounds"))
            if not members:
                ctx.add(Severity.ERROR, "outbound/group-empty",
                        f"{otype} outbound '{tag}' has no member outbounds.",
                        path=f"{path}.outbounds")
            for member in members:
                if str(member) not in by_tag:
                    ctx.add(Severity.ERROR, "outbound/group-member-undefined",
                            f"{otype} '{tag}' references undefined outbound '{member}'.",
                            path=f"{path}.outbounds")
            default = outbound.get("default")
            if default and str(default) not in {str(m) for m in members}:
                ctx.add(Severity.WARN, "outbound/group-default-not-member",
                        f"Selector '{tag}' default '{default}' is not one of its members.",
                        path=f"{path}.default")
            if otype == "urltest":
                interval = _parse_duration(outbound.get("interval"))
                if outbound.get("interval") is None:
                    ctx.add(Severity.INFO, "outbound/urltest-no-interval",
                            f"urltest '{tag}' sets no interval; the 3m default applies.",
                            path=f"{path}.interval",
                            hint="Set interval explicitly so probe traffic is a decision.")
                elif interval is not None and interval < 30:
                    ctx.add(Severity.WARN, "outbound/urltest-interval-aggressive",
                            f"urltest '{tag}' probes every {outbound.get('interval')}; "
                            "sub-30s probing wastes traffic/battery and can look like scanning.",
                            path=f"{path}.interval",
                            hint="Use 1m-5m unless you really need fast failover.")

    # detour cycles
    for start in by_tag:
        seen, node = [], start
        while node in by_tag:
            if node in seen:
                ctx.add(Severity.ERROR, "outbound/detour-cycle",
                        f"Outbound detour cycle detected: {' -> '.join(seen + [node])}.",
                        path="outbounds",
                        hint="Break the cycle; detours must form a chain ending at a real outbound.")
                break
            seen.append(node)
            node = str(by_tag[node].get("detour") or "")
        # report each cycle once
        if seen and node in seen:
            break


_MATCH_FIELDS = {
    "inbound", "ip_version", "network", "auth_user", "protocol", "domain",
    "domain_suffix", "domain_keyword", "domain_regex", "source_ip_cidr",
    "source_ip_is_private", "ip_cidr", "ip_is_private", "source_port",
    "source_port_range", "port", "port_range", "process_name", "process_path",
    "package_name", "user", "user_id", "clash_mode", "rule_set",
    "rule_set_ip_cidr_match_source", "query_type", "geosite", "geoip",
}


def _is_catch_all(rule: dict) -> bool:
    if str(rule.get("type", "")).lower() == "logical":
        return False
    if _MATCH_FIELDS & set(rule.keys()):
        return False
    # Non-terminal actions (sniff, hijack-dns, resolve...) match everything
    # but let evaluation continue; only routing/reject decisions shadow
    # the rules below them.
    action = str(rule.get("action", "")).lower()
    return action in {"", "route", "reject", "block"}


def _check_route_v2(ctx, route, rules, rule_sets, outbound_tags) -> None:
    catch_all_at = None
    for index, rule in enumerate(rules):
        path = f"route.rules[{index}]"
        if catch_all_at is not None:
            ctx.add(Severity.WARN, "route/unreachable-rule",
                    f"Route rule {index} can never match: rule {catch_all_at} "
                    "above it already matches everything.",
                    path=path,
                    hint="Move specific rules above the catch-all, or delete this rule.")
        elif _is_catch_all(rule):
            catch_all_at = index

        for field_name in ("ip_cidr", "source_ip_cidr"):
            for cidr in _as_list(rule.get(field_name)):
                try:
                    ipaddress.ip_network(str(cidr), strict=False)
                except ValueError:
                    ctx.add(Severity.ERROR, "route/invalid-cidr",
                            f"Route rule {field_name} value '{cidr}' is not a valid CIDR.",
                            path=path)
        for suffix in _as_list(rule.get("domain_suffix")):
            if str(suffix).startswith("."):
                ctx.add(Severity.WARN, "route/domain-suffix-leading-dot",
                        f"domain_suffix '{suffix}' starts with a dot; sing-box "
                        "suffixes are written without it and may never match as intended.",
                        path=path,
                        hint=f"Use '{str(suffix).lstrip('.')}' instead.")
        if rule.get("process_name") or rule.get("process_path"):
            ctx.add(Severity.INFO, "route/process-rule-platform",
                    "process_name/process_path rules only work on desktop "
                    "platforms (Windows/macOS/Linux); they are ignored on iOS/Android.",
                    path=path)

    for index, rule_set in enumerate(rule_sets):
        path = f"route.rule_set[{index}]"
        tag = rule_set.get("tag", index)
        if str(rule_set.get("type", "")).lower() == "remote":
            if not rule_set.get("url"):
                ctx.add(Severity.ERROR, "route/rule-set-no-url",
                        f"Remote rule-set '{tag}' has no url.", path=path)
            detour = rule_set.get("download_detour")
            if not detour:
                ctx.add(Severity.WARN, "route/rule-set-no-download-detour",
                        f"Remote rule-set '{tag}' sets no download_detour; "
                        "the download follows route rules and may go direct or fail before the proxy is up.",
                        path=path,
                        hint="Set download_detour explicitly (proxy for foreign lists, direct for domestic mirrors).")
            elif str(detour) not in outbound_tags:
                ctx.add(Severity.ERROR, "route/rule-set-detour-undefined",
                        f"Rule-set '{tag}' download_detour '{detour}' is not a defined outbound.",
                        path=path)
            interval = _parse_duration(rule_set.get("update_interval"))
            if interval is not None and interval < 3600:
                ctx.add(Severity.WARN, "route/rule-set-update-too-frequent",
                        f"Rule-set '{tag}' updates every {rule_set.get('update_interval')}; "
                        "hourly-or-faster downloads waste traffic and can trigger rate limits.",
                        path=path,
                        hint="Daily (24h) is plenty for geosite/geoip lists.")


def _check_dns_v2(ctx, dns, servers, rules, outbound_tags) -> None:
    strategy = str(dns.get("strategy", "")).lower()
    if strategy and strategy not in {"prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"}:
        ctx.add(Severity.WARN, "dns/unknown-strategy",
                f"dns.strategy '{strategy}' is not a known value.",
                path="dns.strategy",
                hint="Use prefer_ipv4, prefer_ipv6, ipv4_only or ipv6_only.")

    fakeip = [s for s in servers if _dns_server_kind(s) == "fakeip"]
    for server in fakeip:
        has4, has6 = bool(server.get("inet4_range")), bool(server.get("inet6_range"))
        if has4 and not has6 and strategy != "ipv4_only":
            ctx.add(Severity.INFO, "fakeip/no-inet6-range",
                    "FakeIP has inet4_range but no inet6_range; AAAA answers "
                    "will be real addresses unless you reject AAAA.",
                    path="dns.servers",
                    hint='Add "inet6_range": "2001:2::/48" or reject AAAA deliberately.')
        if has6 and not has4 and strategy != "ipv6_only":
            ctx.add(Severity.WARN, "fakeip/no-inet4-range",
                    "FakeIP has inet6_range but no inet4_range; A queries cannot be faked.",
                    path="dns.servers",
                    hint='Add "inet4_range": "198.18.0.0/15".')
        if strategy == "ipv4_only" and has6:
            ctx.add(Severity.INFO, "dns/strategy-fakeip-mismatch",
                    "dns.strategy is ipv4_only but FakeIP defines inet6_range; "
                    "the IPv6 range will never be used.",
                    path="dns.strategy")

    if len(servers) > 1 and dns.get("independent_cache") is not True:
        ctx.add(Severity.INFO, "dns/no-independent-cache",
                "Multiple DNS servers share one cache; a domestic answer can "
                "be served for a query that should have gone to the foreign resolver.",
                path="dns.independent_cache",
                hint='Set "independent_cache": true when split DNS matters.')
    if fakeip and dns.get("reverse_mapping") is not True:
        ctx.add(Severity.INFO, "dns/no-reverse-mapping",
                "FakeIP is in use but dns.reverse_mapping is off; logs and "
                "rules that need the original domain for a fake IP cannot recover it.",
                path="dns.reverse_mapping",
                hint='Set "reverse_mapping": true alongside FakeIP.')

    for index, server in enumerate(servers):
        tag = server.get("tag")
        if tag and str(tag) in outbound_tags:
            ctx.add(Severity.INFO, "dns/tag-shadows-outbound",
                    f"DNS server tag '{tag}' is also an outbound tag; legal, "
                    "but detour/final references become easy to misread.",
                    path=f"dns.servers[{index}]")

    catch_all_at = None
    for index, rule in enumerate(rules):
        if catch_all_at is not None:
            ctx.add(Severity.WARN, "dns/unreachable-rule",
                    f"DNS rule {index} can never match: rule {catch_all_at} "
                    "above it already matches everything.",
                    path=f"dns.rules[{index}]")
        elif _is_catch_all(rule):
            catch_all_at = index
        for suffix in _as_list(rule.get("domain_suffix")):
            if str(suffix).startswith("."):
                ctx.add(Severity.WARN, "dns/domain-suffix-leading-dot",
                        f"DNS domain_suffix '{suffix}' starts with a dot; "
                        "sing-box suffixes are written without it.",
                        path=f"dns.rules[{index}]",
                        hint=f"Use '{str(suffix).lstrip('.')}' instead.")


def _check_inbounds_v2(ctx, inbounds) -> None:
    for index, inbound in enumerate(inbounds):
        path = f"inbounds[{index}]"
        itype = str(inbound.get("type", "")).lower()
        if itype == "tun":
            mtu = inbound.get("mtu")
            if isinstance(mtu, (int, float)) and (mtu < 576 or mtu > 9000):
                ctx.add(Severity.WARN, "tun/mtu-absurd",
                        f"TUN mtu is {mtu}; values below 576 break IPv4 and "
                        "above 9000 exceed jumbo frames on almost any path.",
                        path=f"{path}.mtu",
                        hint="Leave mtu unset, or use 1400-1500 for typical tunnels.")
            if not inbound.get("address") and not inbound.get("inet4_address") \
                    and not inbound.get("inet6_address"):
                ctx.add(Severity.WARN, "tun/no-address",
                        "TUN inbound sets no address; defaults vary by platform "
                        "and can collide with the LAN.",
                        path=path,
                        hint='Set "address": ["172.19.0.1/30"] (and a ULA /126 for IPv6).')
        if itype in {"tproxy", "redirect"}:
            ctx.add(Severity.INFO, "inbound/needs-firewall-rules",
                    f"{itype} inbound does nothing without matching "
                    "iptables/nftables rules redirecting traffic into it.",
                    path=path)
        if itype in {"mixed", "http", "socks"}:
            listen = str(inbound.get("listen", "127.0.0.1"))
            if listen not in {"127.0.0.1", "::1", "localhost", "0.0.0.0", "::"} \
                    and not inbound.get("users"):
                ctx.add(Severity.WARN, "exposure/lan-proxy-no-auth",
                        f"{itype} inbound listens on LAN address {listen} "
                        "without users[] authentication.",
                        path=path,
                        hint="Add users[] credentials or bind to 127.0.0.1.")


def _check_experimental_log(ctx, cfg) -> None:
    log = cfg.get("log") if isinstance(cfg.get("log"), dict) else {}
    level = str(log.get("level", "")).lower()
    if level in {"debug", "trace"}:
        ctx.add(Severity.WARN, "log/verbose-level",
                f"log.level is '{level}'; verbose logs record every domain "
                "you visit and grow fast in production.",
                path="log.level",
                hint="Use info or warn for daily use; debug only while troubleshooting.")
    if log.get("disabled") is True:
        ctx.add(Severity.INFO, "log/disabled",
                "Logging is disabled; when routing breaks you will have no evidence.",
                path="log.disabled")

    experimental = cfg.get("experimental") if isinstance(cfg.get("experimental"), dict) else {}
    cache = experimental.get("cache_file") if isinstance(experimental.get("cache_file"), dict) else {}
    cache_path = str(cache.get("path", ""))
    if cache_path.startswith(("/tmp/", "/var/tmp/")):
        ctx.add(Severity.WARN, "platform/cache-in-temp",
                f"cache_file path '{cache_path}' is in a temp directory; "
                "FakeIP mappings vanish on reboot/cleanup.",
                path="experimental.cache_file.path")
    clash = experimental.get("clash_api") if isinstance(experimental.get("clash_api"), dict) else {}
    if str(clash.get("default_mode", "")).lower() == "global":
        ctx.add(Severity.WARN, "exposure/clash-default-global",
                "clash_api default_mode is Global; split routing is bypassed "
                "until someone switches back to Rule.",
                path="experimental.clash_api.default_mode",
                hint="Default to Rule; Global should be a deliberate, temporary choice.")


_SECRET_KEYS = {"password", "private_key", "secret", "token", "psk", "pre_shared_key"}


def _check_secrets(ctx, cfg) -> None:
    seen_paths: set[str] = set()
    for path, value in _walk(cfg):
        key = path.rsplit(".", 1)[-1].split("[")[0].lower()
        if key in {"allow_insecure", "skip-cert-verify", "skip_cert_verify"} and value is True:
            ctx.add(Severity.ERROR, "outbound/tls-insecure",
                    f"{key} is enabled at {path}; certificate verification is off.",
                    path=path)
        if key not in _SECRET_KEYS or not isinstance(value, str) or not value:
            continue
        if key == "private_key":
            ctx.add(Severity.WARN, "security/private-key-in-config",
                    "A private_key is present in this config; client configs "
                    "should normally hold only public keys. Never share this file.",
                    path=path)
        elif path not in seen_paths:
            seen_paths.add(path)
            ctx.add(Severity.INFO, "security/plaintext-secret",
                    f"Plaintext {key} at {path}; treat this config file as a "
                    "credential and do not share or commit it.",
                    path=path)


# --------------------------------------------------------------------------- #
# v0.3 checks: Clash Mode cross-engine consistency
# --------------------------------------------------------------------------- #
#
# Clash Mode is a mode switch over two independent rule engines: route rules
# and DNS rules. ``default_mode`` only picks the initial mode; the effect
# comes from ``clash_mode`` match items in both engines. A mode is coherent
# only if both engines agree in that mode, so these checks collect every
# mode mentioned by either engine (generically, including custom modes and
# clash_mode items nested in logical rules) and verify pair consistency.
# "Rule" is the fallthrough mode in both engines, so a missing explicit
# Rule rule on one side is normal and is not flagged as a pair mismatch.

_KNOWN_MODES = {"rule", "global", "direct"}
_GROUP_TYPES = {"selector", "urltest"}
_BROAD_MATCH_FIELDS = {
    "geosite", "geoip", "domain", "domain_suffix", "domain_keyword",
    "domain_regex", "rule_set", "ip_cidr",
}


def _collect_clash_rules(rules, base_path):
    """Yield (index, path, rule, raw_mode) for every clash_mode item.

    Recurses into logical rules; the outbound/server target is read from
    the top-level rule that contains the match item.
    """
    found = []
    for index, rule in enumerate(rules):
        path = f"{base_path}[{index}]"
        stack = [rule]
        while stack:
            node = stack.pop()
            for raw in _as_list(node.get("clash_mode")):
                if isinstance(raw, str) and raw.strip():
                    found.append((index, path, rule, raw))
            stack.extend(_dicts(node.get("rules")))
    return found


def _outbound_class(tag, by_tag):
    """Classify an outbound tag as 'direct', 'proxy', 'other' or 'unknown'."""
    if not tag:
        return "unknown"
    outbound = by_tag.get(str(tag))
    if outbound is None:
        return "direct" if str(tag) == "direct" else "unknown"
    otype = str(outbound.get("type", "")).lower()
    if otype == "direct" or str(tag) == "direct":
        return "direct"
    if otype in _PROXY_TYPES or otype in _GROUP_TYPES or otype in {
        "wireguard", "endpoint", "tor",
    }:
        return "proxy"
    return "other"  # block / reject / dns outbounds: neither direction


def _dns_server_class(server, outbound_by_tag):
    """Classify a DNS server's egress: 'direct', 'proxy', 'fakeip', 'other'."""
    if server is None:
        return "unknown"
    kind = _dns_server_kind(server)
    if kind == "fakeip":
        return "fakeip"
    if kind in PLAINTEXT_DNS_TYPES or kind in {"local", "dhcp"}:
        return "direct"
    detour = server.get("detour")
    if detour:
        cls = _outbound_class(detour, outbound_by_tag)
        return cls if cls in {"direct", "proxy"} else "other"
    return "other"  # encrypted, no detour: follows routing, ambiguous


def _check_clash_mode(ctx, cfg, route_rules, dns_rules, outbounds, endpoints, dns_servers):
    experimental = cfg.get("experimental") if isinstance(cfg.get("experimental"), dict) else {}
    clash = experimental.get("clash_api") if isinstance(experimental.get("clash_api"), dict) else {}
    default_mode = clash.get("default_mode")
    default_raw = str(default_mode) if isinstance(default_mode, str) and default_mode.strip() else ""
    default_norm = default_raw.strip().lower()

    route_items = _collect_clash_rules(route_rules, "route.rules")
    dns_items = _collect_clash_rules(dns_rules, "dns.rules")

    outbound_by_tag = {
        str(o["tag"]): o for o in list(outbounds) + list(endpoints) if o.get("tag")
    }
    dns_by_tag = {str(s["tag"]): s for s in dns_servers if s.get("tag")}

    # mode (normalized) -> {"raws": set, "route": [items], "dns": [items]}
    modes: dict[str, dict[str, Any]] = {}
    for side, items in (("route", route_items), ("dns", dns_items)):
        for item in items:
            norm = item[3].strip().lower()
            entry = modes.setdefault(norm, {"raws": set(), "route": [], "dns": []})
            entry["raws"].add(item[3])
            entry[side].append(item)

    # 12. default-direct (default-global is exposure/clash-default-global)
    if default_norm == "direct":
        ctx.add(Severity.INFO, "clash/default-direct",
                "clash_api default_mode is Direct; the proxy is bypassed "
                "until someone switches back to Rule.",
                path="experimental.clash_api.default_mode",
                hint="Default to Rule; Direct should be a deliberate, temporary choice.")

    # 1. default-mode-no-rules
    if default_raw and not modes:
        ctx.add(Severity.WARN, "clash/default-mode-no-rules",
                f"clash_api default_mode is '{default_raw}' but no route or DNS "
                "rule contains a clash_mode item; the mode switch does nothing.",
                path="experimental.clash_api.default_mode",
                hint="Add clash_mode rules to both route.rules and dns.rules, "
                     "or remove default_mode.")

    # 2. mode-name-case
    for norm, entry in sorted(modes.items()):
        if len(entry["raws"]) > 1:
            ctx.add(Severity.WARN, "clash/mode-name-case",
                    f"Mode '{norm}' is written with mixed casing "
                    f"({', '.join(sorted(entry['raws']))}); sing-box matches the "
                    "configured string, so some rules may never fire.",
                    path="route.rules",
                    hint="Use one casing everywhere, e.g. Rule / Global / Direct.")
    if default_raw and default_norm in modes and default_raw not in modes[default_norm]["raws"]:
        ctx.add(Severity.WARN, "clash/mode-name-case",
                f"default_mode '{default_raw}' casing differs from the clash_mode "
                f"rule values ({', '.join(sorted(modes[default_norm]['raws']))}); "
                "the initial mode may not match any rule.",
                path="experimental.clash_api.default_mode",
                hint="Match default_mode casing to the clash_mode rule values exactly.")

    # 13. api-no-controller
    if modes and not clash.get("external_controller"):
        ctx.add(Severity.INFO, "clash/api-no-controller",
                "clash_mode rules exist but experimental.clash_api has no "
                "external_controller; the mode cannot be switched from a dashboard.",
                path="experimental.clash_api.external_controller",
                hint="Set external_controller (127.0.0.1:9090) if you switch modes "
                     "from a dashboard; some clients switch in-app instead.")

    for norm, entry in sorted(modes.items()):
        label = sorted(entry["raws"])[0]
        has_route, has_dns = bool(entry["route"]), bool(entry["dns"])

        # 14. unknown-mode
        if norm not in _KNOWN_MODES:
            missing = ""
            if has_route and not has_dns:
                missing = " It has route rules but no matching DNS rule."
            elif has_dns and not has_route:
                missing = " It has DNS rules but no matching route rule."
            ctx.add(Severity.INFO, "clash/unknown-mode",
                    f"Custom clash mode '{label}' is not Rule/Global/Direct; "
                    f"it needs matching route and DNS rules to be coherent.{missing}",
                    path=entry["route"][0][1] if has_route else entry["dns"][0][1],
                    hint="Give every custom mode a route rule and a DNS rule "
                         "that agree on direction (proxy vs direct).")

        # 3/4. route mode without matching DNS mode (Rule = fallthrough)
        if has_route and not has_dns and norm == "global":
            ctx.add(Severity.WARN, "clash/global-route-no-dns",
                    "Route rules switch Global mode to the proxy but DNS has no "
                    "clash_mode=Global rule; in Global mode traffic goes via the "
                    "proxy while DNS still follows Rule-mode split resolution.",
                    path=entry["route"][0][1],
                    hint="Add a dns.rules entry with clash_mode Global pointing at "
                         "your proxied/remote resolver (or FakeIP).")
        if has_route and not has_dns and norm == "direct":
            ctx.add(Severity.WARN, "clash/direct-route-no-dns",
                    "Route rules switch Direct mode to direct but DNS has no "
                    "clash_mode=Direct rule; traffic goes direct while DNS still "
                    "uses the proxy resolver (slow, geo-mismatched answers; "
                    "with FakeIP, direct connections to fake IPs fail).",
                    path=entry["route"][0][1],
                    hint="Add a dns.rules entry with clash_mode Direct pointing at "
                         "your domestic/direct resolver, bypassing FakeIP.")

        # 5. DNS mode without matching route mode (Rule = fallthrough)
        if has_dns and not has_route and norm != "rule":
            ctx.add(Severity.WARN, "clash/dns-mode-no-route",
                    f"DNS rules switch mode '{label}' but route rules have no "
                    f"clash_mode={label} rule; DNS and traffic will disagree "
                    "in that mode.",
                    path=entry["dns"][0][1],
                    hint=f"Add a route.rules entry with clash_mode {label} whose "
                         "outbound direction matches the DNS server detour.")

        # 8/9. route direction errors
        for _index, path, rule, _raw in entry["route"]:
            cls = _outbound_class(rule.get("outbound"), outbound_by_tag)
            if norm == "global" and cls == "direct":
                ctx.add(Severity.ERROR, "clash/global-route-direct",
                        "Global mode route rule points at a direct outbound; "
                        "'Global' traffic bypasses the proxy.",
                        path=path,
                        hint="Point clash_mode=Global at your proxy selector.")
            if norm == "direct" and cls == "proxy":
                ctx.add(Severity.ERROR, "clash/direct-route-proxy",
                        f"Direct mode route rule points at '{rule.get('outbound')}', "
                        "a proxy/group outbound; 'Direct' traffic still goes via proxy.",
                        path=path,
                        hint="Point clash_mode=Direct at the direct outbound.")

        # 6/7. DNS direction errors
        for _index, path, rule, _raw in entry["dns"]:
            server = dns_by_tag.get(str(rule.get("server", "")))
            cls = _dns_server_class(server, outbound_by_tag)
            if norm == "direct" and cls == "proxy":
                ctx.add(Severity.ERROR, "clash/direct-dns-via-proxy",
                        f"Direct mode DNS rule uses server '{rule.get('server')}', "
                        "which is detoured via a proxy outbound; that contradicts Direct.",
                        path=path,
                        hint="Point clash_mode=Direct DNS at a direct-detoured "
                             "domestic resolver.")
            if norm == "global" and cls == "direct":
                ctx.add(Severity.ERROR, "clash/global-dns-via-direct",
                        f"Global mode DNS rule uses server '{rule.get('server')}', "
                        "which is plaintext or detoured direct; DNS leaks outside "
                        "the proxy in Global mode.",
                        path=path,
                        hint="Point clash_mode=Global DNS at an encrypted resolver "
                             "detoured via the proxy, or at FakeIP.")

    # 10. mode-rule-shadowed / mode-rule-late (top-level route rules)
    catch_all_at = None
    broad_at = None
    for index, rule in enumerate(route_rules):
        if _as_list(rule.get("clash_mode")):
            if catch_all_at is not None:
                ctx.add(Severity.WARN, "clash/mode-rule-shadowed",
                        f"clash_mode route rule {index} sits after catch-all rule "
                        f"{catch_all_at}, which matches everything first; the mode "
                        "switch is ineffective.",
                        path=f"route.rules[{index}]",
                        hint="Move clash_mode rules above the catch-all, near the "
                             "top of route.rules.")
            elif broad_at is not None:
                ctx.add(Severity.INFO, "clash/mode-rule-late",
                        f"clash_mode route rule {index} sits after broad rule "
                        f"{broad_at} (domain/IP/rule-set match); that traffic is "
                        "decided before the mode switch is consulted.",
                        path=f"route.rules[{index}]",
                        hint="Put clash_mode rules before geosite/geoip/domain "
                             "split rules so Global/Direct actually take over.")
        if catch_all_at is None and _is_catch_all(rule):
            catch_all_at = index
        if broad_at is None and not _as_list(rule.get("clash_mode")) \
                and _BROAD_MATCH_FIELDS & set(rule.keys()):
            broad_at = index

    # 11. fakeip-direct-conflict
    has_fakeip = any(_dns_server_kind(s) == "fakeip" for s in dns_servers)
    direct_entry = modes.get("direct")
    if has_fakeip and direct_entry and direct_entry["route"]:
        bypasses = any(
            _dns_server_class(dns_by_tag.get(str(rule.get("server", ""))), outbound_by_tag)
            not in {"fakeip", "unknown"}
            for _i, _p, rule, _r in direct_entry["dns"]
        )
        if not bypasses:
            ctx.add(Severity.WARN, "clash/fakeip-direct-conflict",
                    "FakeIP is enabled and Direct mode routes traffic direct, "
                    "but no clash_mode=Direct DNS rule bypasses FakeIP; apps "
                    "receive fake IPs and Direct sends them out the real "
                    "interface, which cannot work.",
                    path=direct_entry["route"][0][1],
                    hint="Add a dns.rules entry with clash_mode Direct pointing "
                         "at a real (non-FakeIP) direct resolver, before the "
                         "FakeIP catch-all rule.")


# --------------------------------------------------------------------------- #
# v0.4 checks: DNS deep II (rcode/dhcp/hosts, ECS, cache flags, rewrite_ttl)
# Design: docs/dns-deep-design.md
# --------------------------------------------------------------------------- #

_RCODE_VALUES = {
    "success", "format_error", "server_failure", "name_error",
    "not_implemented", "refused",
    "noerror", "formerr", "servfail", "nxdomain", "notimp",
}
_STRATEGIES = {"prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"}


def _rcode_value(server: dict[str, Any]) -> str:
    raw = server.get("rcode")
    if raw:
        return str(raw).strip().lower()
    address = str(server.get("address", "")).lower()
    if address.startswith("rcode://"):
        return address[len("rcode://"):].strip().strip("/")
    return ""


def _check_client_subnet(ctx, value, path) -> None:
    if value is None or value == "":
        return
    text = str(value).strip()
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        ctx.add(Severity.ERROR, "dns/client-subnet-invalid",
                f"client_subnet '{text}' is not a valid IP address or prefix.",
                path=path,
                hint='Use a prefix such as "1.2.3.0/24", or remove client_subnet.')
        return
    if network.prefixlen == network.max_prefixlen:
        ctx.add(Severity.WARN, "dns/client-subnet-too-specific",
                f"client_subnet '{text}' is a single address; EDNS Client "
                "Subnet will disclose that exact IP to every resolver/CDN.",
                path=path,
                hint="Widen it (e.g. /24 for IPv4, /48 for IPv6) or remove it; "
                     "ECS is for CDN localisation, not identification.")
    elif network.is_private or network.is_reserved or network.is_loopback:
        ctx.add(Severity.WARN, "dns/client-subnet-private",
                f"client_subnet '{text}' is private/reserved space; it leaks "
                "your LAN addressing and cannot help CDN localisation.",
                path=path,
                hint="Use a public prefix near your egress, or remove client_subnet.")
    else:
        ctx.add(Severity.INFO, "dns/client-subnet-present",
                f"client_subnet '{text}' is sent as EDNS Client Subnet; the "
                "resolver and authoritative servers see this subnet on every query.",
                path=path,
                hint="Fine when CDN localisation matters more than hiding the subnet.")


def _check_dns_deep(ctx, dns, servers, rules, route) -> None:
    by_tag = {str(s["tag"]): s for s in servers if s.get("tag")}
    final = str(dns.get("final") or "")
    final_kind = _dns_server_kind(by_tag[final]) if final in by_tag else ""

    # -- cache flags ----------------------------------------------------- #
    if dns.get("disable_cache") is True:
        ctx.add(Severity.WARN, "dns/disable-cache",
                "dns.disable_cache is on; every query goes to the network, "
                "which is slower and exposes query timing/volume.",
                path="dns.disable_cache",
                hint="Leave caching on unless debugging; use per-rule disable_cache sparingly.")
    if dns.get("disable_expire") is True:
        ctx.add(Severity.WARN, "dns/disable-expire",
                "dns.disable_expire is on; cached answers never expire, so "
                "CDN failover and address changes are never picked up.",
                path="dns.disable_expire",
                hint="Turn it off; stale-forever answers also make poisoned entries permanent.")
    if dns.get("disable_cache") is True and dns.get("disable_expire") is True:
        ctx.add(Severity.INFO, "dns/cache-flags-conflict",
                "disable_cache and disable_expire are both set; with no cache, "
                "disable_expire has nothing to act on.",
                path="dns",
                hint="Keep at most one of the two flags.")
    if dns.get("independent_cache") is True and len(servers) <= 1:
        ctx.add(Severity.INFO, "dns/independent-cache-single-server",
                "independent_cache is on but there is at most one DNS server; "
                "there is no second cache to isolate from.",
                path="dns.independent_cache")
    capacity = dns.get("cache_capacity")
    if capacity is not None:
        if not isinstance(capacity, int) or isinstance(capacity, bool) or capacity <= 0:
            ctx.add(Severity.ERROR, "dns/cache-capacity-invalid",
                    f"dns.cache_capacity '{capacity}' is not a positive integer.",
                    path="dns.cache_capacity")
        elif capacity < 128:
            ctx.add(Severity.WARN, "dns/cache-capacity-tiny",
                    f"dns.cache_capacity is {capacity}; the LRU cache will "
                    "thrash and most lookups will miss.",
                    path="dns.cache_capacity",
                    hint="Use at least a few thousand, or leave it unset.")
        elif capacity > 1_000_000:
            ctx.add(Severity.INFO, "dns/cache-capacity-huge",
                    f"dns.cache_capacity is {capacity}; each entry costs memory, "
                    "which matters on iOS Network Extension limits.",
                    path="dns.cache_capacity")

    _check_client_subnet(ctx, dns.get("client_subnet"), "dns.client_subnet")

    # -- final pointing at a special-purpose server ---------------------- #
    if final_kind == "rcode":
        ctx.add(Severity.WARN, "dns/rcode-as-final",
                f"dns.final '{final}' is an rcode server; every unmatched "
                "query is answered with that response code and nothing resolves.",
                path="dns.final",
                hint="Point dns.final at a real resolver; use rcode only in blocking rules.")
    elif final_kind == "dhcp":
        ctx.add(Severity.WARN, "dns/dhcp-as-final",
                f"dns.final '{final}' is a dhcp server; unmatched queries go "
                "to the ISP/LAN resolver in plaintext.",
                path="dns.final",
                hint="Point dns.final at an encrypted resolver.")
    elif final_kind in {"fakeip", "hosts", "local"}:
        ctx.add(Severity.WARN, "dns/final-special-server",
                f"dns.final '{final}' is a {final_kind} server, which cannot "
                "answer general queries (non-A/AAAA, unknown names).",
                path="dns.final",
                hint="Point dns.final at a real encrypted resolver and route "
                     f"only the intended queries to '{final}'.")

    # -- per-server ------------------------------------------------------- #
    has_resolver = bool(route.get("default_domain_resolver"))
    for index, server in enumerate(servers):
        path = f"dns.servers[{index}]"
        tag = server.get("tag", f"#{index}")
        kind = _dns_server_kind(server)

        if "independent_cache" in server:
            ctx.add(Severity.INFO, "dns/independent-cache-misplaced",
                    f"DNS server '{tag}' sets independent_cache; in sing-box "
                    "this is a dns-level option, so a per-server value is "
                    "likely ignored (and the option is deprecated upstream).",
                    path=f"{path}.independent_cache",
                    hint='Move it to the top level: "dns": {"independent_cache": true}.')
        _check_client_subnet(ctx, server.get("client_subnet"), f"{path}.client_subnet")

        port = server.get("server_port")
        if port is not None and (not isinstance(port, int) or isinstance(port, bool)
                                 or not 1 <= port <= 65535):
            ctx.add(Severity.ERROR, "dns/server-port-invalid",
                    f"DNS server '{tag}' server_port '{port}' is outside 1-65535.",
                    path=f"{path}.server_port")

        if kind == "rcode":
            value = _rcode_value(server)
            if value and value not in _RCODE_VALUES:
                ctx.add(Severity.ERROR, "dns/rcode-invalid",
                        f"DNS server '{tag}' rcode '{value}' is not a known "
                        "response code; sing-box will reject or misread it.",
                        path=path,
                        hint="Use refused / name_error / server_failure / success "
                             "(legacy) or REFUSED / NXDOMAIN / SERVFAIL / NOERROR.")
            if server.get("detour"):
                ctx.add(Severity.INFO, "dns/rcode-detour-useless",
                        f"rcode server '{tag}' sets a detour, but it answers "
                        "locally and never touches the network.",
                        path=f"{path}.detour",
                        hint="Remove the detour.")
        elif kind == "dhcp":
            ctx.add(Severity.WARN, "dns/dhcp-leak",
                    f"DNS server '{tag}' uses DHCP-provided resolvers: plaintext "
                    "queries to whatever the LAN/ISP hands out, changing per network.",
                    path=path,
                    hint="Only route trusted local names there; never use it for "
                         "general or foreign resolution.")
        elif kind == "hosts":
            predefined = server.get("predefined")
            if not server.get("path") and not predefined:
                ctx.add(Severity.WARN, "dns/hosts-empty",
                        f"hosts server '{tag}' has neither path nor predefined "
                        "entries; it can only answer nothing.",
                        path=path,
                        hint='Add "predefined": {"localhost": ["127.0.0.1"]} or a hosts file path.')
            if isinstance(predefined, dict):
                for name, addrs in predefined.items():
                    for addr in _as_list(addrs):
                        if not _is_ip(str(addr)):
                            ctx.add(Severity.ERROR, "dns/hosts-invalid-address",
                                    f"hosts predefined '{name}' -> '{addr}' is "
                                    "not an IP address.",
                                    path=f"{path}.predefined",
                                    hint="Predefined values must be literal IPs.")
            if server.get("detour"):
                ctx.add(Severity.INFO, "dns/rcode-detour-useless",
                        f"hosts server '{tag}' sets a detour, but it answers "
                        "locally and never touches the network.",
                        path=f"{path}.detour",
                        hint="Remove the detour.")

        # Encrypted DNS named by domain needs a bootstrap resolver.
        host = server.get("server")
        if (kind in ENCRYPTED_DNS_TYPES and isinstance(host, str) and host
                and not _is_ip(host) and host != "localhost"
                and not server.get("domain_resolver") and not has_resolver):
            ctx.add(Severity.WARN, "dns/server-bootstrap",
                    f"Encrypted DNS server '{tag}' is named by domain '{host}' "
                    "but no domain_resolver / route.default_domain_resolver "
                    "resolves it; bootstrap can leak to the system resolver.",
                    path=f"{path}.server",
                    hint="Use the resolver IP, or set a domain_resolver for it.")

    # -- per-rule ---------------------------------------------------------- #
    fakeip_tags = {str(s.get("tag")) for s in servers if _dns_server_kind(s) == "fakeip"}
    for index, rule in enumerate(rules):
        path = f"dns.rules[{index}]"
        if "independent_cache" in rule:
            ctx.add(Severity.INFO, "dns/independent-cache-misplaced",
                    "A DNS rule sets independent_cache; in sing-box this is a "
                    "dns-level option, so a per-rule value is likely ignored.",
                    path=f"{path}.independent_cache")
        _check_client_subnet(ctx, rule.get("client_subnet"), f"{path}.client_subnet")

        strategy = str(rule.get("strategy", "")).lower()
        if strategy and strategy not in _STRATEGIES:
            ctx.add(Severity.WARN, "dns/rule-strategy-unknown",
                    f"DNS rule strategy '{strategy}' is not a known value.",
                    path=f"{path}.strategy",
                    hint="Use prefer_ipv4, prefer_ipv6, ipv4_only or ipv6_only.")

        ttl = rule.get("rewrite_ttl")
        if ttl is not None:
            if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl < 0 or ttl > 86400:
                ctx.add(Severity.ERROR, "dns/rewrite-ttl-invalid",
                        f"DNS rule rewrite_ttl '{ttl}' is not an integer in 0-86400.",
                        path=f"{path}.rewrite_ttl")
            elif ttl == 0:
                ctx.add(Severity.WARN, "dns/rewrite-ttl-zero",
                        "DNS rule rewrite_ttl is 0; clients never cache the "
                        "answer and re-query constantly.",
                        path=f"{path}.rewrite_ttl",
                        hint="Use a small TTL such as 1 for FakeIP rules instead of 0.")
            elif ttl > 3600:
                ctx.add(Severity.WARN, "dns/rewrite-ttl-too-large",
                        f"DNS rule rewrite_ttl is {ttl}s (>1h); clients keep "
                        "stale answers across network/mode changes.",
                        path=f"{path}.rewrite_ttl",
                        hint="Keep rewritten TTLs short (seconds to a few minutes).")
            if _is_reject(rule):
                ctx.add(Severity.INFO, "dns/rewrite-ttl-on-reject",
                        "DNS rule sets rewrite_ttl on a reject action; there "
                        "is no answer whose TTL could be rewritten.",
                        path=f"{path}.rewrite_ttl")
        if str(rule.get("server", "")) in fakeip_tags:
            if ttl is None or (isinstance(ttl, int) and not isinstance(ttl, bool) and ttl > 60):
                ctx.add(Severity.INFO, "dns/fakeip-ttl-long",
                        "FakeIP DNS rule has no short rewrite_ttl; clients may "
                        "cache fake addresses across mode/network switches.",
                        path=path,
                        hint='Add "rewrite_ttl": 1 to the FakeIP rule.')
