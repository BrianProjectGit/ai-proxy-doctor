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
    title: str = ""
    example: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "severity": self.severity.value,
            "code": self.code,
            "title": self.title or self.code,
            "message": self.message,
            "path": self.path,
            "hint": self.hint,
            "example": self.example,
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


def _scalar_str(value: Any) -> str | None:
    """String form of a tag-like scalar, or None for containers/bools/null.

    Malformed configs may put lists/dicts where a tag belongs; those must
    never reach a set/dict key (unhashable) or be treated as a real tag.
    """
    if isinstance(value, str):
        return value or None
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return str(value)
    return None


def _tags(items: Iterable[dict[str, Any]]) -> list[str]:
    return [t for i in items if (t := _scalar_str(i.get("tag"))) is not None]


def _by_tag(items: Iterable[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for item in items:
        tag = _scalar_str(item.get("tag"))
        if tag is not None and tag not in out:
            out[tag] = item
    return out


def _clean(text: Any) -> str:
    """Make arbitrary config-derived text safe to print/encode.

    JSON can carry lone surrogates (\\ud800) which crash UTF-8 output.
    """
    return str(text).encode("utf-8", "backslashreplace").decode("utf-8")


_WALK_MAX_DEPTH = 64
_WALK_MAX_NODES = 200_000


def _walk(obj: Any, path: str = "") -> Iterable[tuple[str, Any]]:
    """Yield (path, value) for every node, iteratively and bounded.

    Recursion would blow the stack on deeply nested (or cyclic, when the
    library API is fed Python objects) configs; depth/node caps keep a
    pathological config from hanging the audit. Real configs nest <10 deep.
    """
    stack: list[tuple[str, Any, int]] = [(path, obj, 0)]
    seen = 0
    while stack:
        node_path, node, depth = stack.pop()
        seen += 1
        if seen > _WALK_MAX_NODES:
            return
        yield node_path, node
        if depth >= _WALK_MAX_DEPTH:
            continue
        if isinstance(node, dict):
            for key, value in reversed(list(node.items())):
                child = f"{node_path}.{key}" if node_path else str(key)
                stack.append((child, value, depth + 1))
        elif isinstance(node, list):
            for index in range(len(node) - 1, -1, -1):
                stack.append((f"{node_path}[{index}]", node[index], depth + 1))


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


_MAX_FINDINGS = 2000


@dataclass
class _Context:
    config: dict[str, Any]
    findings: list[Finding] = field(default_factory=list)
    _truncated: bool = False

    def add(
        self,
        severity: Severity,
        code: str,
        message: str,
        path: str = "",
        hint: str = "",
    ) -> None:
        if len(self.findings) >= _MAX_FINDINGS:
            if not self._truncated:
                self._truncated = True
                self.findings.append(Finding(
                    Severity.INFO, "config/findings-truncated",
                    f"More than {_MAX_FINDINGS} findings; the rest were "
                    "omitted. Fix the reported issues and re-run."))
            return
        self.findings.append(Finding(
            severity, code, _clean(message), _clean(path), _clean(hint)))


def _enrich(findings: list[Finding]) -> list[Finding]:
    """Attach plain-language title + fix example from present.py."""
    from dataclasses import replace

    from .present import EXAMPLES, FIXES, TITLES

    return [
        replace(f, title=f.title or TITLES.get(f.code, f.code),
                hint=f.hint or FIXES.get(f.code, ""),
                example=f.example or EXAMPLES.get(f.code, ""))
        for f in findings
    ]


def audit_config(config: Any, core: str = "auto") -> list[Finding]:
    """Audit a parsed config for the given core (auto-detect by default).

    core: "auto" | "sing-box" | "mihomo" | "xray" | "hysteria2" | "tuic" |
    "wireguard". Unknown values raise
    ValueError. sing-box remains the default for ambiguous configs.
    """
    if core not in ("auto", "sing-box", "mihomo", "xray", "hysteria2",
                    "tuic", "wireguard"):
        raise ValueError(f"unknown core: {core!r}")
    if core == "auto":
        from .cores import detect_core
        core = detect_core(config)
    if core == "xray":
        from .cores import audit_xray
        return audit_xray(config)
    if core == "mihomo":
        from .cores import audit_mihomo
        return audit_mihomo(config)
    if core == "hysteria2":
        from .cores import audit_hysteria2
        return audit_hysteria2(config)
    if core == "tuic":
        from .cores import audit_tuic
        return audit_tuic(config)
    if core == "wireguard":
        from .cores import audit_wireguard
        return audit_wireguard(config)
    ctx = _Context(config if isinstance(config, dict) else {})
    if not isinstance(config, dict):
        ctx.add(
            Severity.ERROR,
            "config/not-object",
            "Top-level config is not a JSON object.",
            hint="sing-box expects a single JSON object at the top level.",
        )
        return _enrich(ctx.findings)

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

    # Each group is isolated: a shape one group cannot handle must degrade
    # to a visible finding, never abort the whole audit with a traceback.
    groups = [
        lambda: _check_duplicate_tags(ctx, "inbounds", inbounds),
        lambda: _check_duplicate_tags(ctx, "outbounds", outbounds),
        lambda: _check_duplicate_tags(ctx, "dns.servers", dns_servers),
        lambda: _check_duplicate_tags(ctx, "route.rule_set", rule_sets),
        lambda: _check_dns_servers(ctx, dns_servers, outbound_tags, inbounds),
        lambda: _check_dns_policy(ctx, dns, dns_servers, dns_rules, dns_tags),
        lambda: _check_fakeip(ctx, inbounds, dns_servers, dns_rules, dns),
        lambda: _check_route(ctx, route, route_rules, outbound_tags, rule_set_tags),
        lambda: _check_dns_references(ctx, dns_rules, dns_tags, rule_set_tags),
        lambda: _check_exposure(ctx, cfg, inbounds),
        lambda: _check_platform_flags(ctx, cfg, inbounds),
        lambda: _check_outbound_safety(ctx, outbounds),
        lambda: _check_outbounds_v2(ctx, cfg, outbounds, endpoints, route, dns),
        lambda: _check_route_v2(ctx, route, route_rules, rule_sets, outbound_tags),
        lambda: _check_dns_v2(ctx, dns, dns_servers, dns_rules, outbound_tags),
        lambda: _check_dns_deep(ctx, dns, dns_servers, dns_rules, route),
        lambda: _check_inbounds_v2(ctx, inbounds),
        lambda: _check_experimental_log(ctx, cfg),
        lambda: _check_secrets(ctx, cfg),
        lambda: _check_clash_mode(ctx, cfg, route_rules, dns_rules,
                                  outbounds, endpoints, dns_servers, dns, route),
    ]
    for group in groups:
        try:
            group()
        except Exception as exc:  # noqa: BLE001 - crash-proofing boundary
            ctx.add(
                Severity.ERROR,
                "config/check-failed",
                f"A check group could not process part of this config "
                f"({type(exc).__name__}); that section is likely malformed "
                "and was skipped.",
                hint="Validate the config with `sing-box check`; "
                     "please report this as a proxy-doctor bug.",
            )

    order = {Severity.ERROR: 0, Severity.WARN: 1, Severity.INFO: 2}
    return _enrich(sorted(ctx.findings, key=lambda f: (order[f.severity], f.code, f.path)))


# --------------------------------------------------------------------------- #
# Individual check groups
# --------------------------------------------------------------------------- #


def _check_duplicate_tags(
    ctx: _Context, section: str, items: list[dict[str, Any]]
) -> None:
    seen: dict[str, int] = {}
    for index, item in enumerate(items):
        tag = _scalar_str(item.get("tag"))
        if tag is None:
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


def _server_host(server: dict[str, Any]) -> str:
    host = server.get("server")
    if isinstance(host, str) and host:
        return host
    address = str(server.get("address", ""))
    for prefix in ("udp://", "tcp://", "tls://", "https://", "quic://", "h3://"):
        if address.lower().startswith(prefix):
            rest = address[len(prefix):]
            return rest.split("/")[0].rsplit(":", 1)[0].strip("[]")
    return address.strip("[]")


def _is_private_host(host: str) -> bool:
    if host in {"localhost", ""}:
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host.endswith((".local", ".lan", ".home", ".internal"))
    return ip.is_private or ip.is_loopback or ip.is_link_local


def _check_dns_servers(
    ctx: _Context,
    servers: list[dict[str, Any]],
    outbound_tags: set[str],
    inbounds: list[dict[str, Any]] | None = None,
) -> None:
    if not servers:
        # A server-side or minimal config legitimately omits DNS; only a
        # client capturing traffic (tun/mixed) risks a silent ISP fallback.
        capturing = any(
            str(i.get("type", "")).lower() in {"tun", "mixed"}
            for i in (inbounds or [])
        )
        ctx.add(
            Severity.WARN if capturing else Severity.INFO,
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

        private_host = _is_private_host(_server_host(server))
        if kind in PLAINTEXT_DNS_TYPES:
            # Plaintext inside the proxy tunnel, or to a loopback/LAN stub
            # resolver, is a legitimate pattern; plaintext to a public
            # resolver on the direct path is the leak.
            if private_host:
                severity = Severity.INFO
            elif detour is not None and str(detour) != "direct":
                severity = Severity.INFO
            elif detour is not None:  # explicit direct to a public resolver
                severity = Severity.ERROR
            else:  # follows routing; may or may not enter the tunnel
                severity = Severity.WARN
            ctx.add(
                severity,
                "dns/plaintext",
                f"DNS server '{tag}' uses plaintext {kind.upper()} DNS; "
                "on the direct path queries are visible to the network "
                "and easy to hijack (inside the proxy tunnel or to a "
                "local stub resolver this is fine).",
                path=path,
                hint="Use DoH (type https), DoT (type tls) or DoQ (type quic), "
                     "or detour this server via the proxy.",
            )
        elif kind == "local":
            # Defining a local resolver is normal (local names, captive
            # portals); it only leaks if general queries are routed to it,
            # which dns/final-special-server and rule checks cover.
            ctx.add(
                Severity.INFO,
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
            elif kind in PLAINTEXT_DNS_TYPES and str(detour) == "direct" \
                    and not private_host:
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
    has_fakeip = any(_dns_server_kind(sv) == "fakeip" for sv in servers)
    https_handled = any(
        _rule_query_types(rule) & {"HTTPS", "SVCB"} and _is_reject(rule)
        for rule in rules
    )
    # Without FakeIP, HTTPS/SVCB answers from the chosen resolver are the
    # intended behaviour, not a bypass.
    if has_fakeip and not https_handled:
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
    fakeip_v6 = any(
        _dns_server_kind(sv) == "fakeip" and sv.get("inet6_range")
        for sv in servers
    )
    if has_fakeip and not fakeip_v6 and not aaaa_handled:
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
    dns: dict[str, Any] | None = None,
) -> None:
    has_tun = any(str(i.get("type", "")).lower() == "tun" for i in inbounds)
    fakeip_servers = [s for s in servers if _dns_server_kind(s) == "fakeip"]

    if has_tun and not fakeip_servers:
        # Real-IP TUN is a legitimate design; this is a trade-off note.
        ctx.add(
            Severity.INFO,
            "fakeip/missing-with-tun",
            "TUN inbound present but no FakeIP DNS server; domain-based "
            "split routing will degrade to IP-based guessing.",
            path="dns.servers",
            hint='Add {"type": "fakeip", "inet4_range": "198.18.0.0/15"} and route A/AAAA to it.',
        )

    fakeip_tags = {t for s in fakeip_servers
                   if (t := _scalar_str(s.get("tag"))) is not None}
    routed = _scalar_str((dns or {}).get("final")) in fakeip_tags
    if not routed:
        stack = list(dns_rules)
        budget = 10_000
        while stack and budget > 0:
            budget -= 1
            node = stack.pop()
            if _scalar_str(node.get("server")) in fakeip_tags:
                routed = True
                break
            stack.extend(_dicts(node.get("rules")))
    if fakeip_servers and not routed:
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
        # Documented default: the first outbound. Explicit is clearer,
        # but relying on the default is not a defect.
        ctx.add(
            Severity.INFO,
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
        # Direct-default with a proxy whitelist is a legitimate split.
        ctx.add(
            Severity.INFO,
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

    mentions_cn = any(
        "cn" in {str(g).lower() for g in _as_list(r.get("geosite"))}
        or "cn" in {str(g).lower() for g in _as_list(r.get("geoip"))}
        or any("cn" in str(ref).lower() for ref in _as_list(r.get("rule_set")))
        for r in rules
    )
    if rules and mentions_cn and not cn_direct:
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
            # A legitimate iOS option (kill-switch-like route scoping);
            # it only breaks configs that were tuned without it.
            ctx.add(
                Severity.WARN,
                "platform/enforce-routes",
                "enforceRoutes is enabled; on iOS this changes route "
                "scoping and can break split-routing/FakeIP configs that "
                "were tuned with it off.",
                path=path,
                hint="Turn enforceRoutes off unless you have tested this exact config with it on.",
            )

    experimental = cfg.get("experimental") if isinstance(cfg.get("experimental"), dict) else {}
    cache = experimental.get("cache_file")
    dns_cfg = cfg.get("dns") if isinstance(cfg.get("dns"), dict) else {}
    has_fakeip = any(
        _dns_server_kind(sv) == "fakeip" for sv in _dicts(dns_cfg.get("servers"))
    )
    if has_fakeip and (not isinstance(cache, dict) or not cache.get("enabled", True)):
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
            # Manual routing / platform-provided routes are legitimate.
            ctx.add(
                Severity.INFO,
                "tun/auto-route-off",
                "TUN inbound has auto_route disabled; make sure routes "
                "into the tunnel are provided manually or by the platform.",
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
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        result = float(value)
        return result if result == result else None  # NaN guard
    if isinstance(value, str):
        match = _DURATION_RE.match(value.strip().lower())
        if match:
            try:
                return float(match.group(1)) * _DURATION_MULT[match.group(2)]
            except (ValueError, OverflowError):
                return float("inf")
    return None


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _check_outbounds_v2(ctx, cfg, outbounds, endpoints, route, dns) -> None:
    # dns.final alone does not resolve outbound server domains at bootstrap;
    # only an explicit domain_resolver does.
    has_resolver = bool(route.get("default_domain_resolver"))
    # Group members / detours may legitimately reference endpoints
    # (e.g. a WireGuard endpoint), not only outbounds.
    by_tag = _by_tag(list(outbounds) + list(endpoints))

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
        elif otype in _TLS_TYPES and tls.get("enabled") and not tls.get("server_name") \
                and _is_ip(str(outbound.get("server", ""))):
            # With a domain server address the SNI fallback is correct;
            # only an IP server leaves the certificate name ambiguous.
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


# Every documented match item (route + DNS rules, incl. newer fields).
# Missing one here would misread a scoped rule as a catch-all and flag
# every rule below it as unreachable.
_MATCH_FIELDS = {
    "inbound", "ip_version", "network", "auth_user", "auth", "protocol",
    "domain", "domain_suffix", "domain_keyword", "domain_regex",
    "domain_label_count", "source_geoip", "source_ip_cidr",
    "source_ip_is_private", "ip_cidr", "ip_is_private", "ip_accept_any",
    "source_port", "source_port_range", "port", "port_range",
    "process_name", "process_path", "process_path_regex", "package_name",
    "package_name_regex", "user", "user_id", "clash_mode", "rule_set",
    "rule_set_ip_cidr_match_source", "query_type", "geosite", "geoip",
    "network_type", "network_is_expensive", "network_is_constrained",
    "wifi_ssid", "wifi_bssid", "default_interface_address", "preferred_by",
    "dns_server_address", "dns_search_domain", "search_domain_available",
    "source_mac_address", "source_hostname", "match_response",
    "response_rcode", "response_answer", "response_ns", "response_extra",
    "outbound",  # DNS-rule outbound match item (not a target there)
}
# Note: "outbound" is a match field only in DNS rules; route rules use it
# as the target. _is_catch_all handles that distinction via `dns` flag.


_TERMINAL_ACTIONS = {
    "", "route", "reject", "block", "bypass", "hijack-dns",
    "predefined", "respond",
}
# Non-terminal: sniff, resolve, route-options, evaluate.


def _is_catch_all(rule: dict, dns: bool = False) -> bool:
    if str(rule.get("type", "")).lower() == "logical":
        return False
    if rule.get("invert") is True:
        return False  # inverted empty match matches nothing, not all
    fields = _MATCH_FIELDS if dns else _MATCH_FIELDS - {"outbound"}
    if fields & set(rule.keys()):
        return False
    # Final actions (route/reject/hijack-dns/bypass, DNS predefined/
    # respond) shadow rules below; non-final actions let evaluation
    # continue. Docs: configuration/route/rule_action, dns/rule_action.
    action = str(rule.get("action", "")).lower()
    return action in _TERMINAL_ACTIONS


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
        # domain_suffix ".cn" is the documented official style; no check.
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
                # Download follows route rules by design; often intended.
                ctx.add(Severity.INFO, "route/rule-set-no-download-detour",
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
                ctx.add(Severity.INFO, "route/rule-set-update-too-frequent",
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
            # inet4_range may fall back to a default; unverified upstream.
            ctx.add(Severity.INFO, "fakeip/no-inet4-range",
                    "FakeIP has inet6_range but no inet4_range; A queries cannot be faked.",
                    path="dns.servers",
                    hint='Add "inet4_range": "198.18.0.0/15".')
        if strategy == "ipv4_only" and has6:
            ctx.add(Severity.INFO, "dns/strategy-fakeip-mismatch",
                    "dns.strategy is ipv4_only but FakeIP defines inet6_range; "
                    "the IPv6 range will never be used.",
                    path="dns.strategy")

    # independent_cache is deprecated since sing-box 1.14 (cache always
    # keys by transport); recommending it would be wrong. No check.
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
        elif _is_catch_all(rule, dns=True):
            catch_all_at = index
        # domain_suffix ".cn" is the documented official style; no check.


def _check_inbounds_v2(ctx, inbounds) -> None:
    for index, inbound in enumerate(inbounds):
        path = f"inbounds[{index}]"
        itype = str(inbound.get("type", "")).lower()
        if itype == "tun":
            mtu = inbound.get("mtu")
            # mtu 0/unset = platform auto (e.g. 4064 on Apple NE).
            if isinstance(mtu, (int, float)) and not isinstance(mtu, bool) \
                    and mtu == mtu and (0 < mtu < 576 or mtu > 65535):
                ctx.add(Severity.WARN, "tun/mtu-absurd",
                        f"TUN mtu is {mtu}; values below 576 break IPv4 and "
                        "above 65535 exceed the IP packet size limit.",
                        path=f"{path}.mtu",
                        hint="Leave mtu unset, or use 1400-1500 for typical tunnels.")
            if not inbound.get("address") and not inbound.get("inet4_address") \
                    and not inbound.get("inet6_address"):
                # Graphical clients / platform interfaces supply addresses.
                ctx.add(Severity.INFO, "tun/no-address",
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
            # WireGuard endpoints and Reality servers legitimately hold
            # private keys; the point is only: never share this file.
            ctx.add(Severity.INFO, "security/private-key-in-config",
                    "A private_key is present in this config (normal for "
                    "WireGuard/Reality); treat the file as a credential "
                    "and never share or commit it.",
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
        stack: list[tuple[dict, int]] = [(rule, 0)]
        budget = 10_000
        while stack and budget > 0:
            budget -= 1
            node, depth = stack.pop()
            for raw in _as_list(node.get("clash_mode")):
                if isinstance(raw, str) and raw.strip():
                    found.append((index, path, rule, raw))
            if depth < 64:
                stack.extend((child, depth + 1)
                             for child in _dicts(node.get("rules")))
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


def _check_clash_mode(ctx, cfg, route_rules, dns_rules, outbounds, endpoints, dns_servers, dns=None, route=None):
    experimental = cfg.get("experimental") if isinstance(cfg.get("experimental"), dict) else {}
    clash = experimental.get("clash_api") if isinstance(experimental.get("clash_api"), dict) else {}
    default_mode = clash.get("default_mode")
    default_raw = str(default_mode) if isinstance(default_mode, str) and default_mode.strip() else ""
    default_norm = default_raw.strip().lower()

    route_items = _collect_clash_rules(route_rules, "route.rules")
    dns_items = _collect_clash_rules(dns_rules, "dns.rules")

    outbound_by_tag = _by_tag(list(outbounds) + list(endpoints))
    dns_by_tag = _by_tag(dns_servers)
    dns = dns or {}
    route = route or {}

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

    # 1. default-mode-no-rules. default_mode "Rule" with no clash_mode
    # rules is the normal dashboard/selector-only setup (official docs:
    # default_mode has no direct effect), so only flag modes that were
    # clearly meant to change routing.
    if default_raw and default_norm != "rule" and not modes:
        ctx.add(Severity.WARN, "clash/default-mode-no-rules",
                f"clash_api default_mode is '{default_raw}' but no route or DNS "
                "rule contains a clash_mode item; the mode switch does nothing.",
                path="experimental.clash_api.default_mode",
                hint="Add clash_mode rules to both route.rules and dns.rules, "
                     "or remove default_mode.")

    # 2. mode-name-case
    for norm, entry in sorted(modes.items()):
        if len(entry["raws"]) > 1:
            ctx.add(Severity.INFO, "clash/mode-name-case",
                    f"Mode '{norm}' is written with mixed casing "
                    f"({', '.join(sorted(entry['raws']))}); sing-box matches the "
                    "configured string, so some rules may never fire.",
                    path="route.rules",
                    hint="Use one casing everywhere, e.g. Rule / Global / Direct.")
    if default_raw and default_norm in modes and default_raw not in modes[default_norm]["raws"]:
        ctx.add(Severity.INFO, "clash/mode-name-case",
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

        # Finals can already give a mode coherent DNS/routing without an
        # explicit clash_mode rule on the other engine.
        final_server = dns_by_tag.get(_scalar_str(dns.get("final")) or "")
        final_dns_class = _dns_server_class(final_server, outbound_by_tag)
        final_route_class = _outbound_class(route.get("final"), outbound_by_tag)
        dns_split = any(
            (_MATCH_FIELDS - {"clash_mode"}) & set(r.keys()) for r in dns_rules
        )
        route_split = any(
            (_MATCH_FIELDS - {"clash_mode", "outbound"}) & set(r.keys())
            for r in route_rules
        )

        # 3/4. route mode without matching DNS mode (Rule = fallthrough)
        if has_route and not has_dns and norm == "global" and (
                dns_split or final_dns_class not in {"proxy", "fakeip"}):
            ctx.add(Severity.WARN, "clash/global-route-no-dns",
                    "Route rules switch Global mode to the proxy but DNS has no "
                    "clash_mode=Global rule; in Global mode traffic goes via the "
                    "proxy while DNS still follows Rule-mode split resolution.",
                    path=entry["route"][0][1],
                    hint="Add a dns.rules entry with clash_mode Global pointing at "
                         "your proxied/remote resolver (or FakeIP).")
        if has_route and not has_dns and norm == "direct" and (
                dns_split or final_dns_class != "direct"):
            ctx.add(Severity.WARN, "clash/direct-route-no-dns",
                    "Route rules switch Direct mode to direct but DNS has no "
                    "clash_mode=Direct rule; traffic goes direct while DNS still "
                    "uses the proxy resolver (slow, geo-mismatched answers; "
                    "with FakeIP, direct connections to fake IPs fail).",
                    path=entry["route"][0][1],
                    hint="Add a dns.rules entry with clash_mode Direct pointing at "
                         "your domestic/direct resolver, bypassing FakeIP.")

        # 5. DNS mode without matching route mode (Rule = fallthrough)
        route_already = not route_split and (
            (norm == "global" and final_route_class == "proxy")
            or (norm == "direct" and final_route_class == "direct")
        )
        if has_dns and not has_route and norm != "rule" and not route_already:
            ctx.add(Severity.WARN, "clash/dns-mode-no-route",
                    f"DNS rules switch mode '{label}' but route rules have no "
                    f"clash_mode={label} rule; DNS and traffic will disagree "
                    "in that mode.",
                    path=entry["dns"][0][1],
                    hint=f"Add a route.rules entry with clash_mode {label} whose "
                         "outbound direction matches the DNS server detour.")

        # 8/9. route direction errors. A selector/urltest target is only
        # a warning: its current selection may already be direct/proxy.
        for _index, path, rule, _raw in entry["route"]:
            cls = _outbound_class(rule.get("outbound"), outbound_by_tag)
            target = outbound_by_tag.get(_scalar_str(rule.get("outbound")) or "", {})
            is_group = str(target.get("type", "")).lower() in _GROUP_TYPES
            if norm == "global" and cls == "direct":
                ctx.add(Severity.ERROR, "clash/global-route-direct",
                        "Global mode route rule points at a direct outbound; "
                        "'Global' traffic bypasses the proxy.",
                        path=path,
                        hint="Point clash_mode=Global at your proxy selector.")
            if norm == "direct" and cls == "proxy":
                ctx.add(Severity.WARN if is_group else Severity.ERROR,
                        "clash/direct-route-proxy",
                        f"Direct mode route rule points at '{rule.get('outbound')}', "
                        "a proxy/group outbound; 'Direct' traffic still goes via proxy "
                        "unless that group currently selects direct.",
                        path=path,
                        hint="Point clash_mode=Direct at the direct outbound.")

        # 6/7. DNS direction errors
        for _index, path, rule, _raw in entry["dns"]:
            server = dns_by_tag.get(str(rule.get("server", "")))
            cls = _dns_server_class(server, outbound_by_tag)
            detour_target = outbound_by_tag.get(
                _scalar_str((server or {}).get("detour")) or "", {})
            detour_is_group = str(detour_target.get("type", "")).lower() in _GROUP_TYPES
            if norm == "direct" and cls == "proxy":
                ctx.add(Severity.WARN if detour_is_group else Severity.ERROR,
                        "clash/direct-dns-via-proxy",
                        f"Direct mode DNS rule uses server '{rule.get('server')}', "
                        "which is detoured via a proxy outbound; that contradicts Direct.",
                        path=path,
                        hint="Point clash_mode=Direct DNS at a direct-detoured "
                             "domestic resolver.")
            if norm == "global" and cls == "direct":
                # Encrypted-but-direct (DoH via direct) only exposes the
                # query to the chosen resolver; plaintext/local leaks.
                kind = _dns_server_kind(server) if server else ""
                ctx.add(Severity.WARN if kind in ENCRYPTED_DNS_TYPES else Severity.ERROR,
                        "clash/global-dns-via-direct",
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
        pure_clash = bool(_as_list(rule.get("clash_mode"))) and not (
            (_MATCH_FIELDS - {"clash_mode", "outbound"}) & set(rule.keys())
        )
        if pure_clash:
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
    by_tag = _by_tag(servers)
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
    capacity = dns.get("cache_capacity")
    if capacity is not None:
        if not isinstance(capacity, int) or isinstance(capacity, bool) or capacity <= 0:
            ctx.add(Severity.ERROR, "dns/cache-capacity-invalid",
                    f"dns.cache_capacity '{capacity}' is not a positive integer.",
                    path="dns.cache_capacity")
        elif capacity < 1024:
            # Official docs: values below 1024 are ignored.
            ctx.add(Severity.WARN, "dns/cache-capacity-tiny",
                    f"dns.cache_capacity is {capacity}; values below 1024 "
                    "are ignored by sing-box, so this setting does nothing.",
                    path="dns.cache_capacity",
                    hint="Use at least 1024, or leave it unset.")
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
        # dns.final=fakeip is a deliberate pattern in some configs.
        ctx.add(Severity.INFO if final_kind == "fakeip" else Severity.WARN,
                "dns/final-special-server",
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
                    "this was a dns-level option (deprecated since 1.14, "
                    "cache is always per-transport now), so a per-server "
                    "value is ignored. Remove it.",
                    path=f"{path}.independent_cache")
        _check_client_subnet(ctx, server.get("client_subnet"), f"{path}.client_subnet")

        port = server.get("server_port")
        if port is not None and (not isinstance(port, int) or isinstance(port, bool)
                                 or not 1 <= port <= 65535):
            ctx.add(Severity.ERROR, "dns/server-port-invalid",
                    f"DNS server '{tag}' server_port '{port}' is outside 1-65535.",
                    path=f"{path}.server_port")

        if kind == "rcode":
            value = _rcode_value(server)
            numeric = value.isdigit() and 0 <= int(value) <= 15
            if value and value not in _RCODE_VALUES and not numeric:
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
            # Defining it for local names is legitimate; final/catch-all
            # use is covered by dns/dhcp-as-final.
            ctx.add(Severity.INFO, "dns/dhcp-leak",
                    f"DNS server '{tag}' uses DHCP-provided resolvers: plaintext "
                    "queries to whatever the LAN/ISP hands out, changing per network.",
                    path=path,
                    hint="Only route trusted local names there; never use it for "
                         "general or foreign resolution.")
        elif kind == "hosts":
            predefined = server.get("predefined")
            if not server.get("path") and not predefined:
                ctx.add(Severity.INFO, "dns/hosts-empty",
                        f"hosts server '{tag}' has neither path nor predefined "
                        "entries; it falls back to the system hosts file.",
                        path=path,
                        hint='Add "predefined" entries or a hosts file path '
                             "if that fallback is not intended.")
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
    fakeip_tags = {t for s in servers if _dns_server_kind(s) == "fakeip"
                   and (t := _scalar_str(s.get("tag"))) is not None}
    for index, rule in enumerate(rules):
        path = f"dns.rules[{index}]"
        if "independent_cache" in rule:
            ctx.add(Severity.INFO, "dns/independent-cache-misplaced",
                    "A DNS rule sets independent_cache; it was a dns-level "
                    "option (deprecated since 1.14), so a per-rule value "
                    "is ignored. Remove it.",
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
            if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl < 0:
                ctx.add(Severity.ERROR, "dns/rewrite-ttl-invalid",
                        f"DNS rule rewrite_ttl '{ttl}' is not a non-negative integer.",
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
