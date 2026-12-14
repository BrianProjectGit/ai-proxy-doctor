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
