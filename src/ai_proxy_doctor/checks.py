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

from .cidr_literal import is_mapped, parse_prefix_literal
from .determinism import (is_absolute_path as _is_absolute_path,
                          is_ascii_digits, is_link_local_ip,
                          is_loopback_ip, is_temp_path,
                          is_private_ip, is_private_net,
                          is_reserved_net, is_loopback_net)
from .duration_literal import parse_duration_literal
from .key32_literal import parse_key32, parse_pin
from .regex_literal import regex_error


class Severity(str, Enum):
    ERROR = "error"
    WARN = "warn"
    INFO = "info"


# C0/C1 controls (incl. CR: terminal line-overwrite), bidi overrides
# and zero-width chars (visual spoofing in findings/disclosure).
_CONTROL_RE = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e"
    r"\u2066-\u2069\ufeff]")
_URL_CRED_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/@ \t\n\r\f\v'\"]+@")
_URL_QUERY_RE = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^ \t\n\r\f\v'\"]*?)\?[^ \t\n\r\f\v'\"]*")
_SECRET_KV_RE = re.compile(
    r"(?i)([\"']?\b(?:password|passwd|secret|token|private[_-]?key|"
    r"public[_-]?key|preshared[_-]?key|pre-shared-key|short[_-]?id|"
    r"pubkey|shortid|uuid|psk)[\"']?[ \t\n\r\f\v]*[:=]"
    r"[ \t\n\r\f\v]*[\"']?)[^ \t\n\r\f\v,;'\"]+")
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z ]*-----(?s:.*?)(?:-----END [A-Z ]*-----|$)")
_LONG_B64_RE = re.compile(r"\b[A-Za-z0-9+/_-]{43,}={0,2}\b")


def redacted_value(value: Any) -> str:
    """Placeholder for a credential-typed value in finding text.

    The value itself never echoes -- an invalid-shaped credential
    field is exactly where a swapped-field paste puts a real
    secret -- but its length still helps the user spot truncation.
    """
    return f"<redacted, {len(str(value))} chars>"


def sanitize_text(text: Any, *, limit: int = 1500,
                  redact_secrets: bool = True) -> str:
    """Make config-derived text safe for terminal/log/agent output.

    Strips C0/C1 control characters (terminal escape injection from a
    malicious tag/name), redacts URL credentials/query strings and
    secret-typed key=value echoes, and caps length so a megabyte
    malformed value cannot amplify into logs (audit 2026-12-15 H3).
    """
    out = str(text).encode("utf-8", "backslashreplace").decode("utf-8")
    out = _CONTROL_RE.sub("", out)
    if redact_secrets:
        if "://" in out:
            out = _URL_CRED_RE.sub(r"\1<redacted>@", out)
            out = _URL_QUERY_RE.sub(r"\1?<query redacted>", out)
        if "-----BEGIN" in out:
            out = _PEM_RE.sub("<PEM block redacted>", out)
        lowered = out.lower()
        if any(k in lowered for k in ("password", "passwd", "secret",
                                       "token", "private", "public",
                                       "preshared", "pre-shared",
                                       "short", "pubkey", "uuid", "psk")):
            out = _SECRET_KV_RE.sub(r"\1<redacted>", out)
        if len(out) >= 43:
            out = _LONG_B64_RE.sub("<long value redacted>", out)
    if len(out) > limit:
        out = out[:limit] + f"... [truncated, {len(out)} chars total]"
    return out


@dataclass(frozen=True)
class Finding:
    severity: Severity
    code: str
    message: str
    path: str = ""
    hint: str = ""
    title: str = ""
    example: str = ""
    detail: str = ""
    params: tuple[tuple[str, str], ...] = ()
    # Evidence grade A-D for hardening (leak/robust) findings,
    # '' when the check is not evidence-graded.  Additive output
    # field; see hardening.evidence_grade.
    evidence_grade: str = ""

    def __post_init__(self) -> None:
        # Every finding is output-bound: sanitize centrally so no
        # emit site can leak secrets or terminal escapes by echoing
        # config values. Examples are registry text (placeholders),
        # so only control characters are stripped there.
        object.__setattr__(self, "message", sanitize_text(self.message))
        object.__setattr__(self, "hint", sanitize_text(self.hint))
        object.__setattr__(self, "path",
                           sanitize_text(self.path, limit=500))
        object.__setattr__(self, "title",
                           sanitize_text(self.title, limit=300))
        object.__setattr__(self, "example", sanitize_text(
            self.example, limit=2000, redact_secrets=False))
        object.__setattr__(self, "detail",
                           sanitize_text(self.detail, limit=300))
        object.__setattr__(self, "params", tuple(
            (str(k), sanitize_text(v, limit=200))
            for k, v in self.params))
        object.__setattr__(
            self, "evidence_grade",
            self.evidence_grade
            if self.evidence_grade in ("A", "B", "C", "D") else "")

    def to_dict(self) -> dict[str, str]:
        return {
            "severity": self.severity.value,
            "code": self.code,
            "title": self.title or self.code,
            "message": self.message,
            "path": self.path,
            "hint": self.hint,
            "example": self.example,
            "evidence_grade": self.evidence_grade,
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
    """Make arbitrary config-derived text safe to print/encode."""
    return sanitize_text(text)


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
        detail: str = "",
        params: dict | None = None,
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
            severity, code, _clean(message), _clean(path), _clean(hint),
            detail=detail,
            params=tuple((params or {}).items())))


def _enrich(findings: list[Finding]) -> list[Finding]:
    """Attach plain-language title + fix example from present.py."""
    from dataclasses import replace

    from .present import EVIDENCE_GRADES, EXAMPLES, FIXES, TITLES

    return [
        replace(f, title=f.title or TITLES.get(f.code, f.code),
                hint=f.hint or FIXES.get(f.code, ""),
                example=f.example or EXAMPLES.get(f.code, ""),
                evidence_grade=f.evidence_grade
                or EVIDENCE_GRADES.get(f.code, ""))
        for f in findings
    ]


def _audit_config_impl(config: Any, core: str = "auto") -> list[Finding]:
    """Audit a parsed config for the given core (auto-detect by default).

    core: "auto" | "sing-box" | "mihomo" | "xray" | "hysteria2" | "tuic" |
    "wireguard" | "shadowsocks" | "v2ray". Unknown values raise
    ValueError. sing-box remains the default for ambiguous configs.
    """
    if core not in ("auto", "sing-box", "mihomo", "xray", "hysteria2",
                    "tuic", "wireguard", "shadowsocks", "v2ray",
                    "quantumultx", "surge", "loon", "shadowrocket",
                    "stash", "egern"):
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
    if core == "shadowsocks":
        from .shadowsocks import audit_shadowsocks
        return audit_shadowsocks(config)
    if core == "v2ray":
        from .shadowsocks import audit_v2ray
        return audit_v2ray(config)
    if core == "quantumultx":
        from .quantumultx import audit_quantumultx
        return audit_quantumultx(config)
    if core in ("surge", "loon", "shadowrocket", "stash", "egern"):
        from .native_clients import audit_client
        return audit_client(config, core)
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
        lambda: _check_deep(ctx, cfg),
        lambda: _check_community(ctx, cfg),
        lambda: _check_hardening(ctx, cfg),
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
                     "please report this as a ai-proxy-doctor bug.",
            )

    order = {Severity.ERROR: 0, Severity.WARN: 1, Severity.INFO: 2}
    return _enrich(sorted(ctx.findings, key=lambda f: (order[f.severity], f.code, f.path,
                                  f.message)))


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
    # Hostnames are case-insensitive and may carry a trailing dot
    # ("Router.LAN." is the same LAN host as "router.lan").
    host = host.strip().lower().rstrip(".")
    if host in {"localhost", ""}:
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host.endswith((".local", ".lan", ".home", ".internal"))
    return is_private_ip(ip) or is_loopback_ip(ip) \
        or is_link_local_ip(ip)


# --------------------------------------------------------------------------- #
# Server-context detection (field finding 2026-12-18): a proxy *server*
# config (Reality inbound + freedom/direct egress) was audited with
# client-context checks -- "unmatched traffic goes direct", "no TUN
# inbound", "no DNS servers" -- all correct behaviour on a server.
# Detection is deliberately conservative: only strong server signals
# count (authenticated proxy inbound), and any TUN capture inbound
# means client/hybrid context, so real client warnings never suppress.
# --------------------------------------------------------------------------- #

_XRAY_SERVER_PROTOCOLS = {"vless", "vmess", "trojan", "shadowsocks"}
_SINGBOX_SERVER_TYPES = {"vless", "vmess", "trojan", "shadowsocks",
                         "hysteria", "hysteria2", "tuic", "naive",
                         "shadowtls", "anytls"}


def is_server_config(config: Any, core: str = "auto") -> bool:
    """True when the config is a proxy server, not a capturing client."""
    if not isinstance(config, dict):
        return False
    inbounds = _dicts(config.get("inbounds"))
    for ib in inbounds:
        kind = str(ib.get("type") or ib.get("protocol") or "").lower()
        if kind == "tun":
            return False  # traffic capture present: client/hybrid
    if core in ("auto", "xray", "v2ray"):
        for ib in inbounds:
            proto = str(ib.get("protocol", "")).lower()
            if proto not in _XRAY_SERVER_PROTOCOLS:
                continue
            settings = ib.get("settings") \
                if isinstance(ib.get("settings"), dict) else {}
            if _dicts(settings.get("clients")):
                return True
            if proto == "shadowsocks" and settings.get("method") \
                    and settings.get("password"):
                return True
            stream = ib.get("streamSettings") \
                if isinstance(ib.get("streamSettings"), dict) else {}
            reality = stream.get("realitySettings") \
                if isinstance(stream.get("realitySettings"), dict) else {}
            if any(k in reality for k in
                   ("dest", "target", "privateKey", "shortIds")):
                return True
            tls = stream.get("tlsSettings") \
                if isinstance(stream.get("tlsSettings"), dict) else {}
            if _dicts(tls.get("certificates")):
                return True
    if core in ("auto", "sing-box"):
        for ib in inbounds:
            kind = str(ib.get("type", "")).lower()
            if kind not in _SINGBOX_SERVER_TYPES:
                continue
            if _dicts(ib.get("users")):
                return True
            tls = ib.get("tls") if isinstance(ib.get("tls"), dict) else {}
            reality = tls.get("reality") \
                if isinstance(tls.get("reality"), dict) else {}
            if reality.get("private_key"):
                return True
    return False


_CN_TOKEN_RE = re.compile(r"(?<![a-z])cn(?![a-z])")


def _mentions_cn(ref: str) -> bool:
    """True for geosite-cn / geoip:cn / cn-direct tags.

    A bare substring test also matches "cname-rules", which is not
    a China rule-set and must not suppress the no-cn-direct info.
    """
    return bool(_CN_TOKEN_RE.search(ref.lower()))


def _check_dns_servers(
    ctx: _Context,
    servers: list[dict[str, Any]],
    outbound_tags: set[str],
    inbounds: list[dict[str, Any]] | None = None,
) -> None:
    if not servers:
        if is_server_config(ctx.config, "sing-box"):
            return  # server egress resolves via system DNS by design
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
    elif str(final) == "direct" and not is_server_config(
            ctx.config, "sing-box"):
        # Direct-default with a proxy whitelist is a legitimate split;
        # on a server, direct egress is the whole point.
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
                or "cn" in suffixes
                or any(_mentions_cn(ref) for ref in refs)
            ):
                cn_direct = True

    mentions_cn = any(
        "cn" in {str(g).lower() for g in _as_list(r.get("geosite"))}
        or "cn" in {str(g).lower() for g in _as_list(r.get("geoip"))}
        or any(_mentions_cn(str(ref))
               for ref in _as_list(r.get("rule_set")))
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
            # Severity policy (docs/STABILITY.md): client-side
            # certificate verification off with no compensating pin
            # is an error in every core; with a public-key pin the
            # MITM path is still blocked, so it is info.
            if tls.get("certificate_public_key_sha256"):
                ctx.add(
                    Severity.INFO,
                    "outbound/tls-insecure-pinned",
                    f"Outbound '{outbound.get('tag', index)}' sets "
                    "tls.insecure but pins the server public key "
                    "(certificate_public_key_sha256), which still "
                    "blocks MITM.",
                    path=f"outbounds[{index}].tls",
                    hint="Keep the pin accurate, or remove insecure "
                         "and use a verifiable certificate.",
                )
            else:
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


def _uuid_shape_ok(v):
    # kernel-measured (v0.72.0): sing-box VLESS/VMess uuid is
    # load-lazy; canonical/bare/braces/urn encodings accepted,
    # padding and other shapes reported (cannot match peer).
    from .mac_uuid_literal import parse_uuid_literal
    return parse_uuid_literal(v, "shape")


def _uuid_google_ok(v):
    # kernel-measured (sing-box 1.14.10, v0.72.0): TUIC uuid is
    # parsed at load (google/uuid grammar).
    from .mac_uuid_literal import parse_uuid_literal
    return parse_uuid_literal(v, "google")
_PROXY_TYPES = {
    "vless", "vmess", "trojan", "shadowsocks", "hysteria", "hysteria2",
    "tuic", "socks", "http", "ssh", "shadowtls", "anytls",
}
_TLS_TYPES = {"vless", "vmess", "trojan", "hysteria", "hysteria2", "tuic", "anytls"}


# REALITY MLKEM: Xray servers >= 26.9.8 reject ClientHellos without
# the X25519MLKEM768 share (measured locally 2026-12-18 against the
# official 26.11.9 kernel: no share -> handshake refused, with share
# -> accepted). Without a declared server version that is a warning;
# with one, it is deterministic and upgrades. The sing-box upstream
# case only upgrades to warn: patched forks exist and no config
# field controls it, so error would blame the config for the build.
_MLKEM_ERROR_CODES = frozenset({
    "mihomo/reality-mlkem-not-enabled",
    "mihomo/reality-mlkem-fingerprint",
    "xray/reality-mlkem-fingerprint",
})
_MLKEM_WARN_CODES = frozenset({"outbound/reality-mlkem-upstream"})
_MLKEM_REQUIRED_SINCE = (26, 9, 8)


def _version_tuple(version: str | None) -> tuple[int, ...] | None:
    if not version:
        return None
    try:
        return tuple(int(part) for part in str(version).split("."))
    except ValueError:
        return None


def _apply_server_version(findings: list[Finding],
                          server_version: str | None) -> list[Finding]:
    parsed = _version_tuple(server_version)
    if parsed is None or parsed < _MLKEM_REQUIRED_SINCE:
        return findings
    from dataclasses import replace
    out = []
    for f in findings:
        if f.code in _MLKEM_ERROR_CODES and f.severity is Severity.WARN:
            f = replace(
                f, severity=Severity.ERROR,
                message=f.message + f" Declared server version "
                f"{server_version} (>= 26.9.8) rejects this hello "
                f"deterministically, so this is an error, not a "
                f"warning.")
        elif f.code in _MLKEM_WARN_CODES and f.severity is Severity.INFO:
            f = replace(
                f, severity=Severity.WARN,
                message=f.message + f" Declared server version "
                f"{server_version} (>= 26.9.8) makes this the "
                f"likely connection failure, not a remote "
                f"possibility.")
        out.append(f)
    return out


def audit_config(config: Any, core: str = "auto",
                 server_version: str | None = None) -> list[Finding]:
    """Audit, de-duplicating exact duplicate findings (same code,
    path and message from overlapping check groups).

    ``server_version`` is a declared intent input (the server core
    version the config will connect to); it only ever upgrades
    version-conditional severities, never downgrades."""
    seen: set[tuple] = set()
    out: list[Finding] = []
    for finding in _apply_server_version(
            _audit_config_impl(config, core), server_version):
        key = (finding.code, finding.path, finding.message)
        if key not in seen:
            seen.add(key)
            out.append(finding)
    # Canonical order for every core (some engines return
    # generation order; server_version upgrades can also move a
    # finding across severity bands).  Message is the final
    # tiebreak so equal code+path findings cannot swap with
    # generation order.
    order = {Severity.ERROR: 0, Severity.WARN: 1, Severity.INFO: 2}
    out.sort(key=lambda f: (order[f.severity], f.code, f.path,
                            f.message))
    return out


def score_findings(findings: list[Finding]) -> int:
    """Health score 0-100.

    -15 per error; -5 per warning (max 3 counted per code, so one
    repeated issue cannot zero the score alone); -1 per info with
    total info penalty capped at 10 (info is advisory, not a tax
    per secret/node).
    """
    penalty = 0
    warn_by_code: dict[str, int] = {}
    info = 0
    for f in findings:
        if f.severity is Severity.ERROR:
            penalty += 15
        elif f.severity is Severity.WARN:
            warn_by_code[f.code] = warn_by_code.get(f.code, 0) + 1
            if warn_by_code[f.code] <= 3:
                penalty += 5
        else:
            info += 1
    penalty += min(info, 10)
    return max(0, 100 - penalty)


def _parse_duration(value: Any) -> float | None:
    """Parse a sing-box duration literal to seconds (v0.66.0).

    Kernel-measured grammar (sing-box 1.14.10): Go duration plus
    a ``d`` unit; bare numbers, uppercase units and surrounding
    spaces reject at load, so they parse to None here too.
    """
    return parse_duration_literal(value, allow_days=True)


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

        if reality.get("enabled"):
            # Evidence-graded info, not warn/error: upstream sing-box
            # strips the X25519MLKEM768 share (SagerNet/sing-box#4520),
            # Xray >= 26.9.8 servers reject hellos without it, but the
            # server version is unknown from the client config and some
            # forks patch this. Nothing in the config can change it.
            ctx.add(Severity.INFO, "outbound/reality-mlkem-upstream",
                    f"Outbound '{tag}' uses Reality: upstream sing-box "
                    "strips the X25519MLKEM768 key share from the "
                    "ClientHello, and Xray REALITY servers >= 26.9.8 "
                    "reject hellos without it ('reality verification "
                    "failed'). If this node stops connecting after a "
                    "server upgrade, that is the likely cause; patched "
                    "forks and older servers are unaffected.",
                    path=f"{path}.tls.reality",
                    hint="No config field fixes this in upstream sing-box; "
                         "use a build that sends X25519MLKEM768, an "
                         "Xray/mihomo client with MLKEM enabled, or keep "
                         "the server below 26.9.8.")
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
            elif not _uuid_shape_ok(uuid):
                ctx.add(Severity.ERROR, "outbound/uuid-malformed",
                        f"Outbound '{tag}' uuid is not a valid UUID "
                        f"({len(str(uuid))} chars); "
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
                # kernel-measured (1.14.10): bare IPs and IPv6 zones
                # load here, but netmask form and leading-zero
                # prefix bits are rejected at router init.
                if parse_prefix_literal(
                        cidr, allow_bare=True, allow_zone=True) is None:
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
            http_client = rule_set.get("http_client") or route.get("default_http_client")
            if detour and http_client:
                # Real-device verified (sing-box 1.14): startup fails with
                # "http_client is conflict with deprecated download_detour".
                ctx.add(Severity.ERROR, "route/rule-set-download-conflict",
                        f"Rule-set '{tag}' sets both http_client and the deprecated "
                        "download_detour; sing-box refuses to start "
                        "(http_client is conflict with deprecated download_detour field).",
                        path=path,
                        hint="Delete download_detour and keep http_client "
                             "(its detour field chooses the download outbound).")
            elif not detour and not http_client:
                # Download follows route rules by design; often intended.
                ctx.add(Severity.INFO, "route/rule-set-no-download-detour",
                        f"Remote rule-set '{tag}' sets no http_client or download_detour; "
                        "the download follows route rules and may go direct or fail before the proxy is up.",
                        path=path,
                        hint="Set http_client explicitly (preferred; its detour chooses proxy/direct). "
                             "download_detour is deprecated and conflicts with http_client.")
            elif detour and str(detour) not in outbound_tags:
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
    strategy_raw = str(dns.get("strategy", ""))
    strategy = strategy_raw.lower()
    if strategy_raw and strategy_raw not in {"prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only", "as_is"}:
        # kernel-measured (1.14.10): unknown/case-variant strategy is
        # rejected at decode, not defaulted.
        ctx.add(Severity.ERROR, "dns/unknown-strategy",
                f"dns.strategy '{strategy}' is not a known value.",
                path="dns.strategy",
                hint="Use prefer_ipv4, prefer_ipv6, ipv4_only, ipv6_only or as_is.")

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
        for field_name in ("ip_cidr", "source_ip_cidr"):
            for cidr in _as_list(rule.get(field_name)):
                # kernel-measured (1.14.10): same literal grammar as
                # route ip_cidr; previously unvalidated here.
                if parse_prefix_literal(
                        cidr, allow_bare=True, allow_zone=True) is None:
                    _deep_add(ctx, "dns/invalid-cidr",
                              f"dns.rules[{index}].{field_name}",
                              value=cidr)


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
    if is_temp_path(cache_path):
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
_STRATEGIES = {"prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only", "as_is"}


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
    # kernel-measured (sing-box 1.14.10, v0.65.0): bare IP, strict
    # prefix and IPv6 zone load; netmask form and /08 do not.
    parsed = parse_prefix_literal(text, allow_bare=True,
                                  allow_zone=True)
    if parsed is None:
        ctx.add(Severity.ERROR, "dns/client-subnet-invalid",
                f"client_subnet '{text}' is not a valid IP address or prefix.",
                path=path,
                hint='Use a prefix such as "1.2.3.0/24", or remove client_subnet.')
        return
    network = parsed[0]
    if network.prefixlen == network.max_prefixlen:
        ctx.add(Severity.WARN, "dns/client-subnet-too-specific",
                f"client_subnet '{text}' is a single address; EDNS Client "
                "Subnet will disclose that exact IP to every resolver/CDN.",
                path=path,
                hint="Widen it (e.g. /24 for IPv4, /48 for IPv6) or remove it; "
                     "ECS is for CDN localisation, not identification.")
    elif is_private_net(network) or is_reserved_net(network) \
            or is_loopback_net(network):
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
            numeric = is_ascii_digits(value) and 0 <= int(value) <= 15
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
                    hint="Use prefer_ipv4, prefer_ipv6, ipv4_only, ipv6_only or as_is.")

        ttl = rule.get("rewrite_ttl")
        if ttl is not None:
            if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl < 0:
                ctx.add(Severity.ERROR, "dns/rewrite-ttl-invalid",
                        f"DNS rule rewrite_ttl '{ttl}' is not a non-negative integer.",
                        path=f"{path}.rewrite_ttl")
            elif ttl == 0 and str(rule.get("action", "")).lower() \
                    != "reject":
                ctx.add(Severity.WARN, "dns/rewrite-ttl-zero",
                        "DNS rule rewrite_ttl is 0; clients never cache the "
                        "answer and re-query constantly.",
                        path=f"{path}.rewrite_ttl",
                        hint="Use a small TTL such as 1 for FakeIP rules instead of 0.")
            elif ttl > 3600 and str(rule.get("action", "")).lower() \
                    != "reject":
                ctx.add(Severity.WARN, "dns/rewrite-ttl-too-large",
                        f"DNS rule rewrite_ttl is {ttl}s (>1h); clients keep "
                        "stale answers across network/mode changes.",
                        path=f"{path}.rewrite_ttl",
                        hint="Keep rewritten TTLs short (seconds to a few minutes).")
            if str(rule.get("action", "")).lower() == "reject":
                ctx.add(Severity.ERROR, "dns/rewrite-ttl-on-reject",
                        "DNS rule sets rewrite_ttl on a reject action; "
                        "rewrite_ttl belongs to route/route-options/"
                        "evaluate actions, and current sing-box strict "
                        "decoding rejects it here as an unknown field, "
                        "so the config does not start. Remove it.",
                        path=f"{path}.rewrite_ttl")
        if str(rule.get("server", "")) in fakeip_tags:
            if ttl is None or (isinstance(ttl, int) and not isinstance(ttl, bool) and ttl > 60):
                ctx.add(Severity.INFO, "dns/fakeip-ttl-long",
                        "FakeIP DNS rule has no short rewrite_ttl; clients may "
                        "cache fake addresses across mode/network switches.",
                        path=path,
                        hint='Add "rewrite_ttl": 1 to the FakeIP rule.')


# --------------------------------------------------------------------------- #
# Deep field checks (data-driven; definitions in field_defs.py)
# --------------------------------------------------------------------------- #
# Every code below is defined in field_defs.DEFS with severity + en/zh
# beginner text + example. This engine only decides whether a definition
# fires. Field facts come from the official sing-box configuration docs;
# see docs/field-inventory-singbox.md.



def _deep_add(ctx, code, path, value="", type_="", tag="", field=""):
    from .field_defs import BY_CODE

    d = BY_CODE[code]
    message = (d.problem.replace("{value}", _clean(value))
               .replace("{type}", _clean(type_))
               .replace("{tag}", _clean(tag))
               .replace("{field}", _clean(field)))
    ctx.add(Severity(d.severity), code, message, path=path, hint=d.fix,
            params={"value": str(value), "type": str(type_),
                    "tag": str(tag), "field": str(field)})


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


# Hysteria (v1) bandwidth literal, kernel-measured (sing-box
# 1.14.10): a bare JSON integer is bytes/sec; a string is an
# integer plus a unit. Units are decimal (K=1000 B/s, Kbps=125
# B/s, KiB=1024 B/s) and case-sensitive in the suffix: "Mbps"/
# "MBps"/"mb" load but "mbps"/"kBps" reject, as do decimals,
# signs, leading space and overflow past uint64. The outbound
# additionally refuses an effective speed below 16384 B/s
# ("invalid upload speed") and zero/absent ("missing"); the
# inbound has no minimum but still requires a non-zero speed.
_HY_BW_UNITS = {"B": 1, "b": 1, "Bps": 1}
for _i, _p in enumerate("KMGTPE"):
    _dec = 1000 ** (_i + 1)
    for _u in (_p, _p.lower(), _p + "B", _p + "b", _p.lower() + "b"):
        _HY_BW_UNITS[_u] = _dec
    _HY_BW_UNITS[_p + "bps"] = _dec // 8
    _HY_BW_UNITS[_p + "Bps"] = _dec
    for _u in (_p + "iB", _p + "ib", _p.lower() + "iB",
               _p.lower() + "ib", _p + "IB", _p.lower() + "IB"):
        _HY_BW_UNITS[_u] = 1024 ** (_i + 1)
_HY_BW_RE = re.compile(r"([0-9]+)[ \t\n\r\f\v]*([A-Za-z]+)[ \t\n\r\f\v]*")


def _hy_bandwidth_bps(v):
    """Hysteria v1 up/down value -> bytes/sec, or None if the
    kernel decoder would reject it."""
    if _is_int(v):
        return v
    if isinstance(v, str):
        m = _HY_BW_RE.fullmatch(v)
        if m and m.group(2) in _HY_BW_UNITS:
            bps = int(m.group(1)) * _HY_BW_UNITS[m.group(2)]
            if bps <= 2 ** 64 - 1:
                return bps
    return None


def _hy_bandwidth_check(ctx, item, p, required_code, invalid_code,
                        minimum):
    """Validate hysteria v1 up/down (+ up_mbps/down_mbps) pairs.

    Grammar/type errors always fire; magnitude is judged on the
    effective speed (either form may supply it, kernel-measured:
    up="0 Mbps" with up_mbps=100 loads, and vice versa).
    """
    missing = False
    for key, mbps_key in (("up", "up_mbps"), ("down", "down_mbps")):
        raw, mbps = item.get(key), item.get(mbps_key)
        candidates = []
        bad = False
        if raw is not None:
            bps = _hy_bandwidth_bps(raw)
            if bps is None:
                _deep_add(ctx, invalid_code, f"{p}.{key}", value=raw)
                bad = True
            else:
                candidates.append(bps)
        if mbps is not None:
            if not _is_int(mbps):
                _deep_add(ctx, invalid_code, f"{p}.{mbps_key}",
                          value=mbps)
                bad = True
            else:
                candidates.append(mbps * 125000)
        if bad:
            continue
        if not candidates:
            missing = True
        elif max(candidates) < minimum:
            _deep_add(ctx, invalid_code,
                      f"{p}.{key if raw is not None else mbps_key}",
                      value=raw if raw is not None else mbps)
    if missing:
        _deep_add(ctx, required_code, p)

def _port_ok(v):
    return _is_int(v) and 1 <= v <= 65535


def _rule_port_ok(v):
    # Kernel-measured (sing-box 1.14.10, v0.67.0): rule port /
    # source_port are uint16 lists; 0 loads, 65536 and string
    # entries reject at load.
    return _is_int(v) and 0 <= v <= 65535


def _port_range_ok(entry):
    """sing-box ``a:b`` port-range literal (v0.67.0).

    Kernel-measured (1.14.10 ``check``): either bound may be
    omitted (``:3000``, ``4000:``, bare ``:``), explicit 0 bounds
    and leading zeros load; spaces, ``+``, a missing colon,
    ``:100:200`` and bounds above 65535 reject at load.  A
    reversed range loads but matches nothing, so it stays
    invalid here as a semantic error.
    """
    if not isinstance(entry, str):
        return False
    m = re.fullmatch(r"([0-9]*):([0-9]*)", entry)
    if not m:
        return False
    lo = int(m.group(1)) if m.group(1) else 0
    hi = int(m.group(2)) if m.group(2) else 65535
    return lo <= hi <= 65535


def _dur(v):
    """sing-box duration literal -> seconds float|None (v0.66.0).

    Strict kernel-measured grammar via duration_literal: Go
    duration plus ``d``; ``.5s``/``5.s``/``+5s``/``1m30s`` parse,
    ``30S``/`` 30s ``/bare numbers do not.  Callers keep their
    own semantic range rules (``<= 0`` etc.).
    """
    return parse_duration_literal(v, allow_days=True)


def _cidr_ok(v):
    # kernel-measured (sing-box 1.14.10, v0.65.0): WireGuard
    # endpoint address/allowed_ips and Tailscale advertise_routes
    # take strict prefixes only.
    return parse_prefix_literal(v) is not None


def _mac_ok(v):
    # kernel-measured (sing-box 1.14.10, v0.72.0): TUN MAC lists
    # parse at load (Go net.ParseMAC + bare hex: colon/hyphen
    # 6/8 groups, dot 3/4 groups, bare 12/16 hex; whitespace
    # refuses the start). Route source_mac_address/wifi_bssid
    # are load-lazy; same grammar, malformed entries never match.
    from .mac_uuid_literal import parse_mac_literal
    return parse_mac_literal(v)


def _b64_32(v, dialect="raw-url"):
    # Kernel-measured key32 dialects (v0.73.0, key32_literal):
    # sing-box Reality keys are raw-url only, WireGuard keys are
    # std-padded only; neither strips whitespace.
    return parse_key32(v, dialect)


# Byte-size (MemoryBytes) literal, kernel-measured (sing-box
# 1.14.10, v0.69.0) on QUIC stream/connection receive windows and
# oom-killer memory_limit/safety_margin (same decoder): a bare JSON
# integer is a byte count (0 = default/unset, negatives load and
# wrap); a string is an integer plus a decimal unit, case-insensitive
# ("8MB", "8 MB", "8M", "1PB" load, trailing space loads).  Bare
# numeric strings, decimals, binary units (MiB), signs, a leading
# space and a numeric part past uint64 reject at decode; the
# multiplied result may overflow uint64 and still loads (wrap).
_MEMORY_BYTES_RE = re.compile(r"([0-9]+)[ \t\n\r\f\v]*([KMGTPE]?B?)[ \t\n\r\f\v]*", re.IGNORECASE)
_MEMORY_BYTES_MULT = {"": 1, "B": 1, "K": 1000, "KB": 1000,
                      "M": 1000 ** 2, "MB": 1000 ** 2,
                      "G": 1000 ** 3, "GB": 1000 ** 3,
                      "T": 1000 ** 4, "TB": 1000 ** 4,
                      "P": 1000 ** 5, "PB": 1000 ** 5,
                      "E": 1000 ** 6, "EB": 1000 ** 6}


def _memory_bytes(v):
    """Byte-size literal -> byte count, or None if the kernel
    decoder would reject it.  A negative integer loads (wrap), so
    it is returned as-is for the caller to judge semantically."""
    if _is_int(v):
        # Bare numbers past the int64 boundary reject at decode
        # (boundary measured: 9223372036854775295 loads, +1 rejects).
        return v if -2 ** 63 < v <= 9223372036854775295 else None
    if isinstance(v, str):
        m = _MEMORY_BYTES_RE.fullmatch(v)
        if m and m.group(2):
            number = int(m.group(1))
            if number <= 2 ** 64 - 1:
                return number * _MEMORY_BYTES_MULT[m.group(2).upper()]
    return None


def _headers_bad(v):
    return not isinstance(v, dict) or any(
        not isinstance(x, (str, int, float)) and not (
            isinstance(x, list)
            and all(isinstance(i, str) for i in x))
        for x in v.values())


_SS_METHODS = {
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305", "none", "aes-128-gcm", "aes-192-gcm",
    "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
}
_SS_LEGACY = {
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb",
    "aes-192-cfb", "aes-256-cfb", "rc4-md5", "chacha20-ietf", "xchacha20",
}
_TLS_REQUIRED_OUT = {"trojan", "anytls", "shadowtls", "hysteria",
                     "hysteria2", "tuic", "naive"}
_TLS_REQUIRED_IN = {"trojan", "anytls", "naive", "hysteria", "shadowtls",
                    "tuic", "hysteria2"}
_SERVER_OUT = {"socks", "http", "shadowsocks", "vmess", "trojan",
               "hysteria", "vless", "shadowtls", "tuic", "hysteria2",
               "anytls", "naive", "ssh", "wireguard"}
_PASSWORD_OUT = {"shadowsocks", "trojan", "anytls"}
_KNOWN_OUT = _SERVER_OUT | {"direct", "block", "dns", "tor", "selector",
                            "urltest", "bridge", "snell", "tailcat"}
_KNOWN_IN = {"direct", "mixed", "socks", "http", "shadowsocks", "vmess",
             "trojan", "naive", "hysteria", "shadowtls", "tuic",
             "hysteria2", "vless", "anytls", "tun", "tproxy", "redirect",
             "cloudflared", "snell", "tailcat"}
_KNOWN_DNS = {"udp", "tcp", "tls", "https", "quic", "h3", "local", "hosts",
              "fakeip", "dhcp", "mdns", "tailscale", "resolved",
              "openvpn", "openconnect", "ikev2"}
_KNOWN_ENDPOINT = {"wireguard", "tailscale", "openvpn-client",
                   "openvpn-server", "openconnect", "masque-client",
                   "masque-server", "ikev2-client", "ikev2-server"}
_KNOWN_SERVICE = {"api", "derp", "resolved", "ssm-api", "ccm", "ocm",
                  "hysteria-realm", "oom-killer",
                  "usbip-client", "usbip-server"}
# Types that exist only in the 1.15 beta line (official testing docs /
# schema): the current stable kernel (1.14.10, A/B-verified) rejects
# them as unknown, so flag them info instead of staying silent.
_BETA_ONLY_IN = {"tailcat"}
_BETA_ONLY_OUT = {"tailcat"}
_BETA_ONLY_ENDPOINT = {"ikev2-client", "ikev2-server",
                       "masque-client", "masque-server"}
_BETA_ONLY_DNS = {"ikev2"}
# Inbound/outbound wrong-side fields (v0.78.0, kernel-measured
# sing-box 1.14.10 `check`, every field probed on every type
# below): outbound-only fields on an inbound and inbound-only
# fields on an outbound are strict-decode unknown fields
# refusing the start.  Exceptions are measured, not assumed:
# domain_resolver exists on socks/http/mixed inbounds, a
# top-level password on shadowsocks/shadowtls inbounds,
# up/down_mbps+obfs on hysteria/hysteria2 inbounds,
# congestion_control/zero_rtt_handshake/heartbeat on tuic
# inbounds, padding_scheme on anytls inbounds, and
# brutal_debug/bbr_profile on hysteria2 outbounds too.
# Unmeasured types (snell inbound decode order masks the field
# error, tailcat is 1.15-beta, dns/wireguard outbounds are
# removed) are excluded rather than guessed.  An empty
# list/object value is elided by the decoder and loads.
_WRONG_SIDE_IN_TYPES = {"direct", "mixed", "socks", "http",
                        "shadowsocks", "vmess", "trojan", "naive",
                        "hysteria", "shadowtls", "tuic", "hysteria2",
                        "vless", "anytls", "tun", "tproxy",
                        "redirect", "cloudflared"}
_WRONG_SIDE_OUT_TYPES = {"direct", "block", "selector", "urltest",
                         "socks", "http", "shadowsocks", "vmess",
                         "trojan", "hysteria", "shadowtls", "vless",
                         "tuic", "hysteria2", "anytls", "tor", "ssh",
                         "naive", "bridge"}
_OUT_ONLY_FIELDS = ("server", "server_port", "server_ports",
                    "inet4_bind_address", "inet6_bind_address",
                    "bind_address_no_port", "connect_timeout",
                    "network_type", "fallback_network_type",
                    "fallback_delay", "network_strategy", "uuid",
                    "username", "flow", "packet_encoding",
                    "security", "alter_id", "plugin", "plugin_opts",
                    "global_padding", "authenticated_length",
                    "udp_relay_mode", "udp_over_stream",
                    "idle_session_check_interval",
                    "idle_session_timeout", "min_idle_session", "ssh")
_OUT_ONLY_EXCEPT = {  # field -> inbound types where it exists
    "domain_resolver": {"socks", "http", "mixed"},
    "password": {"shadowsocks", "shadowtls"},
    "up_mbps": {"hysteria", "hysteria2"},
    "down_mbps": {"hysteria", "hysteria2"},
    "obfs": {"hysteria", "hysteria2"},
    "congestion_control": {"tuic"},
    "zero_rtt_handshake": {"tuic"},
    "heartbeat": {"tuic"},
    "padding_scheme": {"anytls"},
}
_IN_ONLY_FIELDS = ("listen", "listen_port", "udp_timeout", "users",
                   "handshake", "fallback", "masquerade",
                   "ignore_client_bandwidth", "auth_timeout",
                   "strict_mode", "handshake_for_server_name")
_IN_ONLY_EXCEPT = {  # field -> outbound types where it exists
    "brutal_debug": {"hysteria2"},
    "bbr_profile": {"hysteria2"},
}


def _check_wrong_side(ctx, item, p, t, inbound):
    if inbound:
        if t not in _WRONG_SIDE_IN_TYPES:
            return
        fields, excepts, code = (_OUT_ONLY_FIELDS, _OUT_ONLY_EXCEPT,
                                 "inbound/field-wrong-side")
    else:
        if t not in _WRONG_SIDE_OUT_TYPES:
            return
        fields, excepts, code = (_IN_ONLY_FIELDS, _IN_ONLY_EXCEPT,
                                 "outbound/field-wrong-side")
    for field in fields + tuple(excepts):
        if field in item and t not in excepts.get(field, ()) \
                and _wrong_side_present(item[field]):
            _deep_add(ctx, code, f"{p}.{field}", field=field)


_TOP_KEYS = {"log", "dns", "ntp", "inbounds", "outbounds", "endpoints",
             "route", "experimental", "services", "certificate",
             "certificate_providers", "http_clients", "network_namespaces",
             "$schema"}


def _check_deep(ctx, cfg):
    inbounds = _dicts(cfg.get("inbounds"))
    outbounds = _dicts(cfg.get("outbounds"))
    endpoints = _dicts(cfg.get("endpoints"))
    services = _dicts(cfg.get("services"))
    dns = cfg.get("dns") if isinstance(cfg.get("dns"), dict) else {}
    route = cfg.get("route") if isinstance(cfg.get("route"), dict) else {}
    dns_servers = _dicts(dns.get("servers"))
    dns_rules = _dicts(dns.get("rules"))
    route_rules = _dicts(route.get("rules"))
    rule_sets = _dicts(route.get("rule_set"))
    http_clients = _dicts(cfg.get("http_clients"))
    cert_providers = _dicts(cfg.get("certificate_providers"))
    S = {
        "inbound_tags": set(_tags(inbounds)),
        "outbound_tags": set(_tags(outbounds)) | set(_tags(endpoints)),
        "dns_tags": set(_tags(dns_servers)),
        "rule_set_tags": set(_tags(rule_sets)),
        "http_client_tags": set(_tags(http_clients)),
        "cert_tags": set(_tags(cert_providers)),
        "endpoint_by_tag": _by_tag(endpoints),
        "inbound_by_tag": _by_tag(inbounds),
        "outbound_by_tag": _by_tag(list(outbounds) + list(endpoints)),
    }
    _deep_config_shape(ctx, cfg)
    for section, items in (("endpoints", endpoints), ("services", services),
                           ("http_clients", http_clients),
                           ("certificate_providers", cert_providers)):
        _check_duplicate_tags(ctx, section, items)
    _deep_outbounds(ctx, outbounds, S)
    _deep_inbounds(ctx, inbounds, S)
    _deep_tls_transport_mux(ctx, cfg, inbounds, outbounds, services,
                            dns_servers, http_clients, S)
    _deep_dial(ctx, cfg, outbounds, endpoints, dns_servers, http_clients, S,
               services)
    _deep_dns(ctx, cfg, dns, dns_servers, dns_rules, S)
    _deep_route(ctx, cfg, route, route_rules, rule_sets, S)
    _deep_endpoints_services(ctx, endpoints, services, S)
    _deep_experimental(ctx, cfg, dns_servers, S)
    _deep_unused(ctx, cfg, outbounds, dns_servers, rule_sets, route, dns, S)
    _check_schema_fields(ctx, cfg)


def _deep_config_shape(ctx, cfg):
    schema = cfg.get("$schema")
    if schema is not None and not isinstance(schema, str):
        _deep_add(ctx, "config/schema-not-string", "$schema",
                  value=schema)
    for key in cfg:
        if key not in _TOP_KEYS:
            _deep_add(ctx, "config/unknown-top-level-key", str(key), value=key)
    for section in ("inbounds", "outbounds", "endpoints", "services",
                    "http_clients", "certificate_providers"):
        value = cfg.get(section)
        if value is not None and not isinstance(value, list):
            _deep_add(ctx, "config/section-not-list", section, value=section)
        elif isinstance(value, list):
            for i, item in enumerate(value):
                if not isinstance(item, dict):
                    _deep_add(ctx, "config/item-not-object",
                              f"{section}[{i}]", value=section)
    for section in ("log", "dns", "ntp", "route", "experimental"):
        value = cfg.get(section)
        if value is not None and not isinstance(value, dict):
            _deep_add(ctx, "config/section-not-object", section, value=section)
    dns = cfg.get("dns") if isinstance(cfg.get("dns"), dict) else {}
    route = cfg.get("route") if isinstance(cfg.get("route"), dict) else {}
    for name, value in (("dns.servers", dns.get("servers")),
                        ("dns.rules", dns.get("rules")),
                        ("route.rules", route.get("rules")),
                        ("route.rule_set", route.get("rule_set"))):
        if value is not None and not isinstance(value, list):
            _deep_add(ctx, "config/section-not-list", name, value=name)
        elif isinstance(value, list):
            for i, item in enumerate(value):
                if not isinstance(item, dict):
                    _deep_add(ctx, "config/item-not-object", f"{name}[{i}]",
                              value=name)



# Free-form maps whose keys are user data, not sing-box field names:
# never descend into them for schema field matching.
_SCHEMA_SKIP_SUBTREE = {"headers", "extra_headers", "hosts", "predefined",
                        "metadata", "client_metadata", "form_entries",
                        "dhcp_options"}


def _schema_type_ok(types, value, field):
    if value is None:
        return True
    for t in types:
        if t == "boolean" and isinstance(value, bool):
            return True
        if t == "integer" and _is_int(value):
            return True
        if t == "number" and isinstance(value, (int, float)) \
                and not isinstance(value, bool):
            return True
        if t == "string" and isinstance(value, str):
            return True
        if t == "array" and isinstance(value, list):
            return True
        if t == "object" and isinstance(value, dict):
            return True
    # Duration-typed fields are schema strings, but sing-box also
    # accepts plain seconds as a number in several of them.
    if types == ("string",) and _is_int(value) and any(
            hint in field for hint in ("interval", "timeout", "lifetime",
                                       "delay", "ttl", "window")):
        return True
    return False


def _check_schema_fields(ctx, cfg):
    """Type/enum checks for schema-derived deep fields (WARN-capped).

    Field specs come from schema_fields.SINGBOX_SCHEMA_FIELDS, derived
    from the official sing-box schema.json denominator (see
    docs/COVERAGE.md).  Matching is by field name inside known
    top-level sections only; unknown top-level subtrees are skipped
    (unknown fields are INFO-only, never errors).
    """
    from .schema_fields import SINGBOX_KNOWN_KEYS, SINGBOX_SCHEMA_FIELDS

    unknown = [0]

    def visit(node, path, free_form_keys=False):
        if isinstance(node, dict):
            for key, value in node.items():
                if not isinstance(key, str):
                    continue
                child = f"{path}.{key}" if path else key
                if path and not free_form_keys \
                        and key not in SINGBOX_KNOWN_KEYS \
                        and unknown[0] < 20:
                    unknown[0] += 1
                    _deep_add(ctx, "config/unknown-nested-key", child,
                              value=key)
                spec = SINGBOX_SCHEMA_FIELDS.get(key)
                if spec is not None and value is not None:
                    types, enum = spec
                    if types and not _schema_type_ok(types, value, key):
                        _deep_add(ctx, "schema/field-type-invalid", child,
                                  value=type(value).__name__,
                                  type_="/".join(types), field=key)
                    elif enum and isinstance(value, (str, int)) \
                            and not isinstance(value, bool) \
                            and str(value) != "" \
                            and str(value) not in enum:
                        _deep_add(ctx, "schema/field-enum-unknown", child,
                                  value=value, type_=", ".join(enum),
                                  field=key)
                if key not in _SCHEMA_SKIP_SUBTREE:
                    # Free-form child keys (user data, not field
                    # names): ssm-api "servers" is a path -> inbound
                    # map (dict form; dns/openvpn "servers" is a
                    # list), and dns01_challenge keys are specific
                    # to the chosen DNS provider.  Their values are
                    # still type-checked below the map.
                    child_free = isinstance(value, dict) and (
                        key == "dns01_challenge"
                        or (key == "servers" and path.startswith(
                            "services")))
                    visit(value, child, free_form_keys=child_free)
        elif isinstance(node, list):
            for i, item in enumerate(node):
                visit(item, f"{path}[{i}]")

    for key, value in cfg.items():
        if key in _TOP_KEYS:
            visit({key: value}, "")

def _tls_enabled(item):
    tls = item.get("tls")
    return isinstance(tls, dict) and tls.get("enabled") is True


def _deep_realm(ctx, item, p, outbound):
    """Hysteria2 realm object (docs: inbound/outbound hysteria2)."""
    realm = item.get("realm")
    if not isinstance(realm, dict):
        return
    if not realm.get("server_url"):
        _deep_add(ctx, "realm/server-url-required",
                  f"{p}.realm.server_url")
    if not realm.get("realm_id"):
        _deep_add(ctx, "realm/realm-id-required", f"{p}.realm.realm_id")
    ipv = realm.get("ip_version")
    if ipv is not None and ipv not in (4, 6):
        _deep_add(ctx, "realm/ip-version-invalid",
                  f"{p}.realm.ip_version", value=ipv)
    for entry in _as_list(realm.get("stun_servers")):
        host, sep, port = str(entry).rpartition(":")
        if not sep or not host.strip("[]") or not is_ascii_digits(port) \
                or not 1 <= int(port) <= 65535:
            _deep_add(ctx, "realm/stun-servers-invalid",
                      f"{p}.realm.stun_servers", value=entry)
    if outbound and (item.get("server")
                     or item.get("server_port") is not None
                     or item.get("server_ports")):
        _deep_add(ctx, "realm/conflicts-with-server", f"{p}.realm")


def _deep_outbounds(ctx, outbounds, S):
    for i, ob in enumerate(outbounds):
        p = f"outbounds[{i}]"
        t = str(ob.get("type", "")).lower()
        if t and t not in _KNOWN_OUT:
            _deep_add(ctx, "outbound/unknown-type", f"{p}.type", value=t)
        if t in _BETA_ONLY_OUT:
            _deep_add(ctx, "outbound/beta-only-type", f"{p}.type", value=t)
        _check_wrong_side(ctx, ob, p, t, inbound=False)
        if t == "hysteria2":
            _deep_realm(ctx, ob, p, outbound=True)
        if t in _SERVER_OUT:
            if not ob.get("server"):
                # hysteria2 realm mode has no server (docs: conflicts)
                if not (t == "hysteria2" and isinstance(ob.get("realm"), dict)):
                    _deep_add(ctx, "outbound/server-required", f"{p}.server")
            if ob.get("server_port") is None:
                if t != "ssh" and not ob.get("server_ports") and not (
                        t == "hysteria2" and isinstance(ob.get("realm"), dict)):
                    _deep_add(ctx, "outbound/server-port-required",
                              f"{p}.server_port")
            elif not _port_ok(ob.get("server_port")):
                _deep_add(ctx, "outbound/server-port-invalid",
                          f"{p}.server_port", value=ob.get("server_port"))
        if t in _PASSWORD_OUT and not ob.get("password"):
            _deep_add(ctx, "outbound/password-required", f"{p}.password")
        if t == "shadowtls" and _is_int(ob.get("version")) \
                and ob["version"] in (2, 3) and not ob.get("password"):
            _deep_add(ctx, "outbound/password-required", f"{p}.password")
        network = ob.get("network")
        if network and str(network).lower() not in ("tcp", "udp"):
            _deep_add(ctx, "outbound/network-unknown", f"{p}.network",
                      value=network)
        if t in _TLS_REQUIRED_OUT and not _tls_enabled(ob):
            _deep_add(ctx, "outbound/tls-required", f"{p}.tls", type_=t)
        if t == "tuic":
            uuid = ob.get("uuid")
            if not uuid:
                ctx.add(Severity.ERROR, "outbound/uuid-missing",
                        f"TUIC outbound '{ob.get('tag', i)}' has no uuid.",
                        path=f"{p}.uuid")
            elif not _uuid_google_ok(uuid):
                ctx.add(Severity.ERROR, "outbound/uuid-malformed",
                        "TUIC outbound uuid is not a valid UUID; "
                        "sing-box parses it at load and refuses "
                        "to start.",
                        path=f"{p}.uuid")
        # shadowsocks
        if t == "shadowsocks":
            method = str(ob.get("method", "")).lower()
            if not method:
                _deep_add(ctx, "outbound/shadowsocks-method-required",
                          f"{p}.method")
            elif method == "none":
                _deep_add(ctx, "outbound/shadowsocks-method-none",
                          f"{p}.method", value=method)
            elif method in _SS_LEGACY:
                _deep_add(ctx, "outbound/shadowsocks-method-legacy",
                          f"{p}.method", value=method)
            elif method not in _SS_METHODS:
                _deep_add(ctx, "outbound/shadowsocks-method-unknown",
                          f"{p}.method", value=method)
            plugin = ob.get("plugin")
            if plugin and str(plugin) not in ("obfs-local", "v2ray-plugin"):
                _deep_add(ctx, "outbound/shadowsocks-plugin-unknown",
                          f"{p}.plugin", value=plugin)
            if ob.get("plugin_opts") and not plugin:
                _deep_add(ctx, "outbound/plugin-opts-without-plugin",
                          f"{p}.plugin_opts")
        if t == "vmess":
            sec = str(ob.get("security", "")).lower()
            if sec and sec not in ("auto", "none", "zero", "aes-128-gcm",
                                   "chacha20-poly1305", "aes-128-ctr"):
                _deep_add(ctx, "outbound/vmess-security-unknown",
                          f"{p}.security", value=sec)
            elif sec in ("none", "zero"):
                _deep_add(ctx, "outbound/vmess-security-none",
                          f"{p}.security", value=sec)
            if _is_int(ob.get("alter_id")) and ob["alter_id"] > 0:
                _deep_add(ctx, "outbound/vmess-alter-id-legacy",
                          f"{p}.alter_id", value=ob["alter_id"])
        if t == "vless":
            flow = ob.get("flow")
            if flow and str(flow) != "xtls-rprx-vision":
                _deep_add(ctx, "outbound/vless-flow-unknown", f"{p}.flow",
                          value=flow)
            if flow == "xtls-rprx-vision":
                if not _tls_enabled(ob):
                    _deep_add(ctx, "outbound/vless-flow-without-tls",
                              f"{p}.flow")
                if isinstance(ob.get("transport"), dict) \
                        and ob["transport"].get("type"):
                    _deep_add(ctx, "outbound/vless-flow-with-transport",
                              f"{p}.transport")
        if t in ("vless", "vmess"):
            pe = ob.get("packet_encoding")
            if pe and str(pe) not in ("packetaddr", "xudp"):
                _deep_add(ctx, "outbound/packet-encoding-unknown",
                          f"{p}.packet_encoding", value=pe)
        if t == "socks":
            version = ob.get("version")
            if version is not None and str(version) not in ("4", "4a", "5"):
                _deep_add(ctx, "outbound/socks-version-unknown",
                          f"{p}.version", value=version)
        if t in ("socks", "http", "naive"):
            if bool(ob.get("username")) != bool(ob.get("password")):
                _deep_add(ctx, "outbound/auth-incomplete", p)
        if t == "http":
            path = ob.get("path")
            if path and not str(path).startswith("/"):
                _deep_add(ctx, "outbound/http-path-invalid", f"{p}.path",
                          value=path)
            version = ob.get("version")
            if version is not None and version not in (0, 1, 2, 3):
                _deep_add(ctx, "outbound/http-version-unknown",
                          f"{p}.version", value=version)
        if t == "hysteria":
            _hy_bandwidth_check(
                ctx, ob, p, "outbound/hysteria-bandwidth-required",
                "outbound/hysteria-bandwidth-invalid", 16384)
            if ob.get("auth") and ob.get("auth_str"):
                _deep_add(ctx, "outbound/hysteria-auth-conflict", p)
            if ob.get("recv_window") or ob.get("recv_window_conn"):
                _deep_add(ctx, "outbound/hysteria-recv-window-deprecated", p)
            if ob.get("disable_mtu_discovery"):
                _deep_add(ctx, "outbound/hysteria-mtu-discovery-deprecated", p)
        if t == "hysteria2":
            obfs = ob.get("obfs") if isinstance(ob.get("obfs"), dict) else {}
            if obfs.get("type") and str(obfs["type"]) not in (
                    "salamander", "gecko"):
                _deep_add(ctx, "outbound/hysteria2-obfs-type-unknown",
                          f"{p}.obfs.type", value=obfs["type"])
            if obfs.get("type") and not obfs.get("password"):
                _deep_add(ctx, "outbound/hysteria2-obfs-password-required",
                          f"{p}.obfs.password")
            up, down = ob.get("up_mbps"), ob.get("down_mbps")
            for key, v in (("up_mbps", up), ("down_mbps", down)):
                if v is not None and (not _is_int(v) or v < 0):
                    _deep_add(ctx, "outbound/hysteria2-bandwidth-invalid",
                              f"{p}.{key}", value=v)
            if bool(up) != bool(down):
                _deep_add(ctx, "outbound/hysteria2-bandwidth-one-sided", p)
        if t in ("hysteria", "hysteria2"):
            ports = ob.get("server_ports")
            if ports:
                for entry in _as_list(ports):
                    # Kernel-measured (1.14.10): entries must be
                    # range form; a single "1000" rejects at load.
                    if not _port_range_ok(entry):
                        _deep_add(ctx, "outbound/server-ports-invalid",
                                  f"{p}.server_ports", value=entry)
                if ob.get("server_port") is not None:
                    _deep_add(ctx, "outbound/server-port-and-ports", p)
            hop = ob.get("hop_interval")
            if hop is not None:
                if _dur(hop) is None or _dur(hop) <= 0:
                    _deep_add(ctx, "outbound/hop-interval-invalid",
                              f"{p}.hop_interval", value=hop)
                elif not ports:
                    _deep_add(ctx, "outbound/hop-interval-without-ports",
                              f"{p}.hop_interval")
        if t == "tuic":
            cc = ob.get("congestion_control")
            if cc and str(cc) not in ("cubic", "new_reno", "bbr"):
                _deep_add(ctx, "outbound/tuic-congestion-unknown",
                          f"{p}.congestion_control", value=cc)
            mode = ob.get("udp_relay_mode")
            if mode and str(mode) not in ("native", "quic"):
                _deep_add(ctx, "outbound/tuic-udp-relay-mode-unknown",
                          f"{p}.udp_relay_mode", value=mode)
            if ob.get("udp_over_stream") and mode:
                _deep_add(ctx, "outbound/tuic-udp-over-stream-conflict", p)
            if ob.get("zero_rtt_handshake") is True:
                _deep_add(ctx, "outbound/tuic-zero-rtt",
                          f"{p}.zero_rtt_handshake")
            hb = ob.get("heartbeat")
            if hb is not None and (_dur(hb) is None or _dur(hb) <= 0):
                _deep_add(ctx, "outbound/tuic-heartbeat-invalid",
                          f"{p}.heartbeat", value=hb)
        if t == "shadowtls":
            version = ob.get("version")
            if version is not None and version not in (1, 2, 3):
                _deep_add(ctx, "outbound/shadowtls-version-unknown",
                          f"{p}.version", value=version)
            if (version is None or version == 1) and ob.get("password"):
                _deep_add(ctx, "outbound/shadowtls-v1-password",
                          f"{p}.password")
        if t == "ssh":
            if not ob.get("host_key"):
                _deep_add(ctx, "outbound/ssh-host-key-missing", f"{p}.host_key")
            if ob.get("private_key") and ob.get("private_key_path"):
                _deep_add(ctx, "outbound/ssh-key-conflict", p)
        if t == "tor" and not ob.get("data_directory"):
            _deep_add(ctx, "outbound/tor-data-directory-missing", p)
        if t == "direct":
            addr, port = ob.get("override_address"), ob.get("override_port")
            if (addr and not _is_ip(str(addr))) or (
                    port is not None and not _port_ok(port)):
                _deep_add(ctx, "outbound/direct-override-invalid", p,
                          value=addr or port)
        if t == "wireguard":
            _deep_add(ctx, "outbound/wireguard-outbound-deprecated", p)
        if t == "block":
            _deep_add(ctx, "outbound/block-dns-outbound-deprecated", p)
        if t == "dns":
            # Removed in sing-box 1.13.0: the stable kernel rejects the
            # config at startup (A/B-verified on 1.14.10), unlike block
            # which still loads.
            _deep_add(ctx, "outbound/dns-outbound-removed", p)
        if t == "naive":
            cc = ob.get("quic_congestion_control")
            if cc and str(cc) not in ("bbr", "bbr2", "cubic", "reno"):
                _deep_add(ctx, "outbound/naive-quic-congestion-unknown",
                          f"{p}.quic_congestion_control", value=cc)
            ic = ob.get("insecure_concurrency")
            if _is_int(ic) and ic > 0:
                _deep_add(ctx, "outbound/naive-insecure-concurrency",
                          f"{p}.insecure_concurrency", value=ic)
        if t in ("selector", "urltest"):
            members = [str(m) for m in _as_list(ob.get("outbounds"))]
            if len(members) == 1:
                _deep_add(ctx, "outbound/group-single-member", p)
            tag = _scalar_str(ob.get("tag"))
            if tag and tag in members:
                _deep_add(ctx, "outbound/group-self-reference", p)
        if t == "urltest":
            url = ob.get("url")
            if url and not str(url).startswith(("http://", "https://")):
                _deep_add(ctx, "outbound/urltest-url-invalid", f"{p}.url",
                          value=url)
            tol = ob.get("tolerance")
            if tol is not None and (not _is_int(tol) or tol < 0):
                _deep_add(ctx, "outbound/urltest-tolerance-invalid",
                          f"{p}.tolerance", value=tol)
            for key in ("interval", "idle_timeout"):
                v = ob.get(key)
                if v is not None and (_dur(v) is None or _dur(v) <= 0):
                    _deep_add(ctx, "outbound/urltest-interval-invalid",
                              f"{p}.{key}", value=v)
    # group cycles (selector/urltest referencing each other)
    groups = {_scalar_str(o.get("tag")): [str(m) for m in _as_list(
        o.get("outbounds"))] for o in outbounds
        if str(o.get("type", "")).lower() in ("selector", "urltest")
        and _scalar_str(o.get("tag"))}
    for start in groups:
        stack, seen = list(groups[start]), set()
        while stack:
            node = stack.pop()
            if node == start and start not in groups.get(start, []):
                _deep_add(ctx, "outbound/group-cycle", "outbounds")
                return
            if node in seen:
                continue
            seen.add(node)
            stack.extend(groups.get(node, []))


_USER_IN = {"mixed", "socks", "http", "shadowsocks", "vmess", "trojan",
            "naive", "shadowtls", "tuic", "hysteria", "hysteria2",
            "vless", "anytls"}


def _deep_inbounds(ctx, inbounds, S):
    seen_ports = {}
    for i, ib in enumerate(inbounds):
        p = f"inbounds[{i}]"
        t = str(ib.get("type", "")).lower()
        if t and t not in _KNOWN_IN:
            _deep_add(ctx, "inbound/unknown-type", f"{p}.type", value=t)
        if t in _BETA_ONLY_IN:
            _deep_add(ctx, "inbound/beta-only-type", f"{p}.type", value=t)
        _check_wrong_side(ctx, ib, p, t, inbound=True)
        if t == "hysteria2":
            _deep_realm(ctx, ib, p, outbound=False)
        if t != "tun":
            port = ib.get("listen_port")
            if port is not None and not _port_ok(port):
                _deep_add(ctx, "inbound/listen-port-invalid",
                          f"{p}.listen_port", value=port)
            if port is None and t in _KNOWN_IN:
                _deep_add(ctx, "inbound/listen-port-missing",
                          f"{p}.listen_port")
            listen = _scalar_str(ib.get("listen"))
            if listen and not _is_ip(listen):
                _deep_add(ctx, "inbound/listen-address-invalid",
                          f"{p}.listen", value=listen)
            if _port_ok(port):
                key = (listen or "::", port)
                if key in seen_ports:
                    _deep_add(ctx, "inbound/listen-port-conflict", p)
                seen_ports[key] = i
        if t in _TLS_REQUIRED_IN and not _tls_enabled(ib):
            _deep_add(ctx, "inbound/tls-required", f"{p}.tls", type_=t)
        # users
        users = _dicts(ib.get("users"))
        if t in _USER_IN and ib.get("users") is not None and not users:
            _deep_add(ctx, "inbound/users-empty", f"{p}.users")
        names = []
        for j, user in enumerate(users):
            up = f"{p}.users[{j}]"
            name = _scalar_str(user.get("name") or user.get("username"))
            if name:
                if name in names:
                    _deep_add(ctx, "inbound/duplicate-username", up,
                              value=name)
                names.append(name)
            uuid = user.get("uuid")
            if t in ("vmess", "vless", "tuic"):
                uuid_ok = (_uuid_google_ok if t == "tuic"
                           else _uuid_shape_ok)
                if uuid and not uuid_ok(uuid):
                    _deep_add(ctx, "inbound/user-uuid-malformed",
                              f"{up}.uuid", value=uuid)
                elif not uuid:
                    _deep_add(ctx, "inbound/user-credential-missing", up)
            elif t in ("trojan", "anytls", "shadowtls", "hysteria2"):
                if not user.get("password"):
                    _deep_add(ctx, "inbound/user-credential-missing", up)
            elif t == "hysteria":
                if not (user.get("auth") or user.get("auth_str")):
                    _deep_add(ctx, "inbound/user-credential-missing", up)
            elif t == "shadowsocks":
                if not user.get("password"):
                    _deep_add(ctx, "inbound/user-credential-missing", up)
            elif t in ("mixed", "socks", "http", "naive"):
                if bool(user.get("username")) != bool(user.get("password")):
                    _deep_add(ctx, "inbound/user-credential-missing", up)
        if t == "shadowsocks":
            method = str(ib.get("method", "")).lower()
            if not method:
                _deep_add(ctx, "inbound/shadowsocks-method-required",
                          f"{p}.method")
            if not users and not ib.get("password"):
                _deep_add(ctx, "inbound/shadowsocks-no-password",
                          f"{p}.password")
            if ib.get("managed") is True and method not in (
                    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"):
                _deep_add(ctx, "inbound/managed-method",
                          f"{p}.method", value=method)
        if t == "direct":
            addr, port = ib.get("override_address"), ib.get("override_port")
            if (addr and not _is_ip(str(addr))) or (
                    port is not None and not _port_ok(port)):
                _deep_add(ctx, "inbound/direct-override-invalid", p,
                          value=addr or port)
            network = ib.get("network")
            if network and str(network).lower() not in ("tcp", "udp"):
                _deep_add(ctx, "inbound/network-unknown", f"{p}.network",
                          value=network)
        if t in ("mixed", "socks", "http") and ib.get("set_system_proxy"):
            _deep_add(ctx, "inbound/set-system-proxy", f"{p}.set_system_proxy")
        if t == "tun":
            stack = ib.get("stack")
            if stack and str(stack) not in ("system", "gvisor", "mixed"):
                _deep_add(ctx, "inbound/tun-stack-unknown", f"{p}.stack",
                          value=stack)
            for key, code in (("address", "inbound/tun-address-invalid"),
                              ("route_address",
                               "inbound/tun-route-address-invalid"),
                              ("route_exclude_address",
                               "inbound/tun-route-exclude-invalid")):
                for entry in _as_list(ib.get(key)):
                    # kernel-measured (1.14.10): netip.Prefix decode
                    # rejects bare IPs and netmask form here.
                    if parse_prefix_literal(entry) is None:
                        _deep_add(ctx, code, f"{p}.{key}", value=entry)
            for entry in _as_list(ib.get("loopback_address")):
                if not _is_ip(str(entry)):
                    _deep_add(ctx, "inbound/tun-loopback-invalid",
                              f"{p}.loopback_address", value=entry)
            if ib.get("strict_route") and not ib.get("auto_route"):
                _deep_add(ctx, "inbound/tun-strict-without-auto-route", p)
            if (ib.get("route_address") or ib.get("route_exclude_address")) \
                    and not ib.get("auto_route"):
                _deep_add(ctx, "inbound/tun-route-address-without-auto-route",
                          p)
            if ib.get("inet4_address") or ib.get("inet6_address"):
                _deep_add(ctx, "inbound/tun-inet-address-deprecated", p)
            for key in ("include_mac_address", "exclude_mac_address"):
                for entry in _as_list(ib.get(key)):
                    if not _mac_ok(entry):
                        _deep_add(ctx, "inbound/tun-mac-invalid",
                                  f"{p}.{key}", value=entry)
        if t == "shadowtls":
            hs = ib.get("handshake") if isinstance(
                ib.get("handshake"), dict) else {}
            if not hs.get("server"):
                _deep_add(ctx, "inbound/shadowtls-handshake-missing",
                          f"{p}.handshake")
            elif hs.get("server_port") is not None and not _port_ok(
                    hs.get("server_port")):
                _deep_add(ctx, "inbound/shadowtls-handshake-missing",
                          f"{p}.handshake.server_port",
                          value=hs.get("server_port"))
            if not ib.get("detour"):
                _deep_add(ctx, "inbound/shadowtls-detour-missing",
                          f"{p}.detour")
        if t == "hysteria":
            _hy_bandwidth_check(
                ctx, ib, p, "inbound/hysteria-bandwidth-required",
                "inbound/hysteria-bandwidth-invalid", 1)
        if t == "hysteria2":
            for key in ("up_mbps", "down_mbps"):
                v = ib.get(key)
                if v is not None and (not _is_int(v) or v < 0):
                    _deep_add(ctx, "inbound/hysteria2-bandwidth-invalid",
                              f"{p}.{key}", value=v)
            obfs = ib.get("obfs") if isinstance(ib.get("obfs"), dict) else {}
            if obfs.get("type") and str(obfs["type"]) not in (
                    "salamander", "gecko"):
                _deep_add(ctx, "inbound/hysteria2-obfs-type-unknown",
                          f"{p}.obfs.type", value=obfs["type"])
            if obfs.get("type") and not obfs.get("password"):
                _deep_add(ctx, "inbound/hysteria2-obfs-password-required",
                          f"{p}.obfs.password")
            masq = ib.get("masquerade")
            if masq and not str(masq).startswith(("http://", "https://")):
                _deep_add(ctx, "inbound/hysteria2-masquerade-invalid",
                          f"{p}.masquerade", value=masq)
        if t == "anytls":
            for line in _as_list(ib.get("padding_scheme")):
                if not re.fullmatch(
                        r"(stop=[0-9]+|[0-9]+=[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*)",
                        str(line).strip()):
                    _deep_add(ctx, "inbound/anytls-padding-scheme-invalid",
                              f"{p}.padding_scheme", value=line)
        if t == "tuic":
            cc = ib.get("congestion_control")
            if cc and str(cc) not in ("cubic", "new_reno", "bbr"):
                _deep_add(ctx, "inbound/tuic-congestion-unknown",
                          f"{p}.congestion_control", value=cc)
            if ib.get("zero_rtt_handshake") is True:
                _deep_add(ctx, "inbound/tuic-zero-rtt",
                          f"{p}.zero_rtt_handshake")
            at = ib.get("auth_timeout")
            if at is not None and (_dur(at) is None or _dur(at) <= 0):
                _deep_add(ctx, "inbound/auth-timeout-invalid",
                          f"{p}.auth_timeout", value=at)
        if t == "naive":
            cc = ib.get("quic_congestion_control")
            if cc and str(cc) not in ("bbr", "bbr2", "cubic", "reno"):
                _deep_add(ctx, "inbound/naive-quic-congestion-unknown",
                          f"{p}.quic_congestion_control", value=cc)
        # listen fields (all inbounds)
        for key in ("sniff", "sniff_override_destination", "sniff_timeout",
                    "domain_strategy", "udp_disable_domain_unmapping"):
            if key in ib:
                _deep_add(ctx, "inbound/legacy-sniff-fields", f"{p}.{key}",
                          value=key)
        detour = _scalar_str(ib.get("detour"))
        if detour and detour not in S["inbound_tags"]:
            _deep_add(ctx, "inbound/detour-undefined", f"{p}.detour",
                      value=detour)
        ut = ib.get("udp_timeout")
        if ut is not None and (_dur(ut) is None or _dur(ut) <= 0):
            _deep_add(ctx, "inbound/udp-timeout-invalid", f"{p}.udp_timeout",
                      value=ut)
        if ib.get("disable_tcp_keep_alive") and (
                ib.get("tcp_keep_alive") or ib.get("tcp_keep_alive_interval")):
            _deep_add(ctx, "inbound/tcp-keep-alive-conflict", p)
        for key in ("tcp_keep_alive", "tcp_keep_alive_interval"):
            v = ib.get(key)
            if v is not None and (_dur(v) is None or _dur(v) <= 0):
                _deep_add(ctx, "inbound/tcp-keep-alive-invalid",
                          f"{p}.{key}", value=v)


_CIPHERS = {
    "TLS_RSA_WITH_RC4_128_SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    "TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_AES_256_CBC_SHA",
    "TLS_RSA_WITH_AES_128_CBC_SHA256", "TLS_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
    "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
}
_CURVES = {"P256", "P384", "P521", "X25519"}
# Includes the chrome_* post-quantum/PSK variants from the
# official sing-box schema fingerprint enum (verified 2026-12-15
# against https://sing-box.sagernet.org/schema.json).
_UTLS = {"chrome", "firefox", "edge", "safari", "360", "qq", "ios",
         "android", "random", "randomized", "chrome_pq",
         "chrome_pq_psk", "chrome_psk", "chrome_psk_shuffle",
         "chrome_padding_psk_shuffle"}
_TLS_VERSIONS = {"1.0": 10, "1.1": 11, "1.2": 12, "1.3": 13}


# TLS fields that exist on one side only (v0.77.0, kernel-measured
# sing-box 1.14.10 `check`, placeholder configs, every documented
# TLS field probed on both sides): strict decoding refuses the
# start on the wrong side, even when TLS is disabled -- except an
# empty list/object value, which the decoder elides (measured:
# utls {}, certificate_public_key_sha256 [] load; false/null/""
# refuse).  key/key_path and client_key/client_key_path keep
# their v0.76.0 code; ech/reality subfields have their own.
_TLS_CLIENT_ONLY = ("disable_sni", "certificate_public_key_sha256",
                    "certificate_sha256", "utls", "fragment",
                    "record_fragment", "engine")
_TLS_SERVER_ONLY = ("client_certificate_public_key_sha256",
                    "client_certificate_sha256",
                    "client_authentication", "certificate_provider",
                    "acme", "certificate_authority")
_REALITY_CLIENT_ONLY = ("public_key",)
_REALITY_SERVER_ONLY = ("private_key", "handshake",
                        "max_time_difference")


def _wrong_side_present(value):
    return value != [] and value != {}


def _deep_tls(ctx, tls, p, is_server, S):
    if not isinstance(tls, dict) or not tls:
        return
    if tls.get("enabled") is not True and any(
            k in tls for k in ("server_name", "insecure", "alpn",
                               "certificate", "certificate_path", "reality",
                               "utls", "ech", "min_version", "max_version")):
        _deep_add(ctx, "tls/disabled-with-fields", p)
    for field in (_TLS_CLIENT_ONLY if is_server
                  else _TLS_SERVER_ONLY):
        if field in tls and _wrong_side_present(tls[field]):
            _deep_add(ctx, "tls/field-wrong-side", f"{p}.{field}",
                      field=field)
    for key, code in (("min_version", "tls/min-version-unknown"),
                      ("max_version", "tls/max-version-unknown")):
        v = tls.get(key)
        if v and str(v) not in _TLS_VERSIONS:
            _deep_add(ctx, code, f"{p}.{key}", value=v)
    lo = _TLS_VERSIONS.get(str(tls.get("min_version", "")))
    hi = _TLS_VERSIONS.get(str(tls.get("max_version", "")))
    if lo and hi and lo > hi:
        _deep_add(ctx, "tls/version-range-inverted", p)
    if (lo and lo < 12) or (hi and hi < 12):
        _deep_add(ctx, "tls/old-version", p,
                  value=tls.get("min_version") or tls.get("max_version"))
    for suite in _as_list(tls.get("cipher_suites")):
        if str(suite) not in _CIPHERS:
            _deep_add(ctx, "tls/cipher-suite-unknown", f"{p}.cipher_suites",
                      value=suite)
    for curve in _as_list(tls.get("curve_preferences")):
        if str(curve) not in _CURVES:
            _deep_add(ctx, "tls/curve-preference-unknown",
                      f"{p}.curve_preferences", value=curve)
    alpn = [str(a) for a in _as_list(tls.get("alpn"))]
    if len(alpn) != len(set(alpn)):
        _deep_add(ctx, "tls/alpn-duplicate", f"{p}.alpn")
    if any(not a.strip() for a in alpn):
        _deep_add(ctx, "tls/alpn-empty", f"{p}.alpn")
    if not is_server and tls.get("disable_sni") and tls.get("server_name"):
        _deep_add(ctx, "tls/disable-sni-with-server-name", p)
    if tls.get("server_name") and _is_ip(str(tls["server_name"])):
        _deep_add(ctx, "tls/server-name-is-ip", f"{p}.server_name",
                  value=tls["server_name"])
    elif tls.get("server_name"):
        # SNI hostname grammar, kernel-measured (v0.81.0, see
        # sni_literal.py): load-lazy, sent verbatim on the wire.
        from .sni_literal import is_sni_hostname
        if not is_sni_hostname(tls["server_name"]):
            _deep_add(ctx, "tls/server-name-not-hostname",
                      f"{p}.server_name", value=tls["server_name"])
    if tls.get("certificate") and tls.get("certificate_path"):
        _deep_add(ctx, "tls/certificate-conflict", p)
    if tls.get("key") and tls.get("key_path"):
        _deep_add(ctx, "tls/key-conflict", p)
    if tls.get("client_certificate") and tls.get("client_certificate_path"):
        _deep_add(ctx, "tls/client-cert-conflict", p)
    has_cert = tls.get("certificate") not in (None, []) \
        or bool(tls.get("certificate_path"))
    has_key = tls.get("key") not in (None, []) \
        or bool(tls.get("key_path"))
    if is_server and tls.get("enabled") is True and has_cert and not has_key:
        _deep_add(ctx, "tls/cert-without-key", p)
    if is_server and tls.get("enabled") is True and has_key and not has_cert:
        _deep_add(ctx, "tls/key-without-cert", p)
    if (tls.get("client_certificate") or tls.get("client_certificate_path")) \
            and not (tls.get("client_key") or tls.get("client_key_path")):
        _deep_add(ctx, "tls/client-cert-without-key", p)
    # Certificate/key PEM literal grammar, kernel-measured
    # (v0.76.0, see pem_literal.py): sing-box parses eagerly
    # and refuses the start on unusable PEM; key fields on the
    # wrong side are strict-decode unknown fields.
    from .pem_literal import (certificate_ok, key_ok,
                              pair_type_mismatch)
    for field in (("client_key", "client_key_path") if is_server
                  else ("key", "key_path")):
        if field in tls and _wrong_side_present(tls[field]):
            _deep_add(ctx, "tls/key-field-wrong-side",
                      f"{p}.{field}", field=field)
    if tls.get("enabled") is True:
        def _present(v):
            return v is not None and v != []
        cert_v, key_v = tls.get("certificate"), tls.get("key")
        if is_server and _present(cert_v) \
                and not certificate_ok(cert_v):
            _deep_add(ctx, "tls/certificate-not-pem",
                      f"{p}.certificate")
        if not is_server and cert_v not in (None, "", []) \
                and not certificate_ok(cert_v, pool=True):
            _deep_add(ctx, "tls/certificate-not-pem",
                      f"{p}.certificate")
        if is_server and _present(key_v) and not key_ok(key_v):
            _deep_add(ctx, "tls/key-not-pem", f"{p}.key")
        if is_server and _present(cert_v) and _present(key_v) \
                and pair_type_mismatch(cert_v, key_v):
            _deep_add(ctx, "tls/cert-key-type-mismatch", p)
        cc_v = tls.get("client_certificate")
        if cc_v not in (None, "", []) and not certificate_ok(
                cc_v, pool=is_server):
            _deep_add(ctx, "tls/certificate-not-pem",
                      f"{p}.client_certificate")
        if not is_server:
            ck_v = tls.get("client_key")
            if _present(ck_v) and not key_ok(ck_v):
                _deep_add(ctx, "tls/key-not-pem",
                          f"{p}.client_key")
            if _present(cc_v) and _present(ck_v) \
                    and pair_type_mismatch(cc_v, ck_v):
                _deep_add(ctx, "tls/cert-key-type-mismatch", p)
    utls = tls.get("utls") if isinstance(tls.get("utls"), dict) \
        and not is_server else {}
    if utls.get("fingerprint") and str(utls["fingerprint"]) \
            not in _UTLS:
        _deep_add(ctx, "tls/utls-fingerprint-unknown", f"{p}.utls.fingerprint",
                  value=utls["fingerprint"])
    if utls.get("fingerprint") and utls.get("enabled") is not True:
        _deep_add(ctx, "tls/utls-fingerprint-without-enabled", f"{p}.utls")
    ech = tls.get("ech") if isinstance(tls.get("ech"), dict) else {}
    if ech:
        # ECH literal grammar, kernel-measured (v0.75.0, see
        # ech_literal.py): client config / server key are PEM
        # blocks; the bare-base64 envelope other cores use
        # refuses the start.  Wrong-side fields are unknown
        # fields under strict decoding (refused even disabled);
        # the literal is only parsed when tls+ech are enabled.
        from .ech_literal import pem_block_ok
        wrong_side = (("config", "config_path", "query_server_name")
                      if is_server else ("key", "key_path"))
        for field in wrong_side:
            if field in ech and _wrong_side_present(ech[field]):
                _deep_add(ctx, "tls/ech-field-wrong-side",
                          f"{p}.ech.{field}", field=field)
        active = tls.get("enabled") is True \
            and ech.get("enabled") is True
        if is_server:
            if active and "key" not in ech and "key_path" not in ech:
                _deep_add(ctx, "tls/ech-key-required", f"{p}.ech")
            if active and "key" in ech and not pem_block_ok(
                    ech.get("key"), "ECH KEYS"):
                _deep_add(ctx, "tls/ech-key-not-pem", f"{p}.ech.key")
        else:
            config = ech.get("config")
            empty = config in (None, "", []) or (
                isinstance(config, list)
                and all(item == "" for item in config))
            if active and not empty \
                    and not pem_block_ok(config, "ECH CONFIGS"):
                _deep_add(ctx, "tls/ech-config-not-pem",
                          f"{p}.ech.config")
            if ech.get("enabled") is True and not (
                    "config" in ech or ech.get("config_path")
                    or ech.get("query_server_name")):
                _deep_add(ctx, "tls/ech-no-config", f"{p}.ech")
        if "config" in ech and ech.get("config_path"):
            _deep_add(ctx, "tls/ech-config-conflict", f"{p}.ech")
        if "key" in ech and ech.get("key_path"):
            _deep_add(ctx, "tls/ech-key-conflict", f"{p}.ech")
    reality = tls.get("reality") if isinstance(tls.get("reality"), dict) else {}
    for field in (_REALITY_CLIENT_ONLY if is_server
                  else _REALITY_SERVER_ONLY):
        if field in reality and _wrong_side_present(reality[field]):
            _deep_add(ctx, "tls/reality-field-wrong-side",
                      f"{p}.reality.{field}", field=field)
    if reality.get("enabled") is True:
        if is_server:
            hs = reality.get("handshake") if isinstance(
                reality.get("handshake"), dict) else {}
            if not hs.get("server"):
                _deep_add(ctx, "tls/reality-handshake-missing",
                          f"{p}.reality.handshake")
            elif hs.get("server_port") is not None and not _port_ok(
                    hs.get("server_port")):
                _deep_add(ctx, "tls/reality-handshake-port-invalid",
                          f"{p}.reality.handshake.server_port",
                          value=hs.get("server_port"))
            if not reality.get("private_key"):
                _deep_add(ctx, "tls/reality-private-key-required",
                          f"{p}.reality.private_key")
            elif not _b64_32(reality["private_key"]):
                _deep_add(ctx, "tls/reality-private-key-malformed",
                          f"{p}.reality.private_key")
            if not reality.get("short_id"):
                _deep_add(ctx, "tls/reality-no-short-id",
                          f"{p}.reality.short_id")
        else:
            if not reality.get("public_key"):
                _deep_add(ctx, "tls/reality-public-key-required",
                          f"{p}.reality.public_key")
            elif not _b64_32(reality["public_key"]):
                _deep_add(ctx, "tls/reality-public-key-malformed",
                          f"{p}.reality.public_key")
        for sid in _as_list(reality.get("short_id")):
            if not re.fullmatch(r"[0-9a-fA-F]{0,16}", str(sid)) \
                    or len(str(sid)) % 2:
                _deep_add(ctx, "tls/reality-short-id-malformed",
                          f"{p}.reality.short_id",
                          value=redacted_value(sid))
        mtd = reality.get("max_time_difference")
        if mtd is not None and (_dur(mtd) is None or _dur(mtd) < 0):
            _deep_add(ctx, "tls/reality-max-time-difference-invalid",
                      f"{p}.reality.max_time_difference", value=mtd)
    acme = tls.get("acme") if isinstance(tls.get("acme"), dict) else {}
    if acme and is_server:
        _deep_add(ctx, "tls/acme-inline-deprecated", f"{p}.acme")
    provider = _scalar_str(tls.get("certificate_provider"))
    if is_server and provider and provider not in S["cert_tags"]:
        _deep_add(ctx, "tls/certificate-provider-undefined",
                  f"{p}.certificate_provider", value=provider)
    engine = tls.get("engine")
    if not is_server and engine \
            and str(engine) not in ("go", "apple", "windows"):
        _deep_add(ctx, "tls/engine-unknown", f"{p}.engine", value=engine)
    if not is_server and tls.get("fragment") and tls.get("record_fragment"):
        _deep_add(ctx, "tls/fragment-conflict", p)
    ht = tls.get("handshake_timeout")
    if ht is not None and (_dur(ht) is None or _dur(ht) <= 0):
        _deep_add(ctx, "tls/handshake-timeout-invalid",
                  f"{p}.handshake_timeout", value=ht)
    for key in (() if is_server
                else ("certificate_public_key_sha256",)):
        for pin in _as_list(tls.get(key)):
            # Kernel-measured (v0.73.0): pins decode as Go []byte
            # JSON (padded base64, any length); raw 43-char form
            # refuses the start, non-32-byte pins never match.
            pin_len = parse_pin(pin)
            if pin_len is None:
                _deep_add(ctx, "tls/certificate-pin-malformed",
                          f"{p}.{key}", value=pin)
            elif pin_len != 32:
                _deep_add(ctx, "tls/certificate-pin-length",
                          f"{p}.{key}", value=pin)


_TRANSPORT_TYPES = {"http", "ws", "quic", "grpc", "httpupgrade"}
_TRANSPORT_OUT = {"vmess", "vless", "trojan", "anytls", "shadowsocks"}


def _deep_transport(ctx, ob, p):
    t = str(ob.get("type", "")).lower()
    tr = ob.get("transport")
    if not isinstance(tr, dict) or not tr.get("type"):
        return
    tt = str(tr["type"]).lower()
    tp = f"{p}.transport"
    if tt not in _TRANSPORT_TYPES:
        _deep_add(ctx, "transport/type-unknown", f"{tp}.type", value=tt)
    if t not in _TRANSPORT_OUT:
        _deep_add(ctx, "transport/incompatible-outbound", tp, type_=t)
    path = tr.get("path")
    if path and not str(path).startswith("/"):
        _deep_add(ctx, "transport/path-invalid", f"{tp}.path", value=path)
    # Percent-escape grammar, kernel-measured (v0.97.0, see
    # path_literal.py): sing-box refuses to load ws/http/
    # httpupgrade paths with an invalid URL escape.
    from .path_literal import has_bad_percent_escape
    if tt in ("ws", "http", "httpupgrade") \
            and has_bad_percent_escape(path):
        _deep_add(ctx, "transport/path-escape-invalid",
                  f"{tp}.path", value=path)
    if tr.get("headers") is not None and _headers_bad(tr["headers"]):
        _deep_add(ctx, "transport/headers-invalid", f"{tp}.headers")
    # Host header grammar, kernel-measured (v0.87.0, see
    # host_literal.py): load-lazy, sent verbatim on the wire.
    from .host_literal import is_http_host
    # Header name/value grammar, kernel-measured (v0.98.0,
    # see header_literal.py): a non-token name is silently
    # dropped from the handshake, CR/LF in a value is
    # rewritten to spaces, other controls go out verbatim.
    from .header_literal import (is_valid_header_name,
                                 is_valid_header_value)
    headers = tr.get("headers")
    if isinstance(headers, dict):
        for key, val in headers.items():
            if not is_valid_header_name(key):
                _deep_add(ctx, "transport/header-name-invalid",
                          f"{tp}.headers", value=key)
            for item in _as_list(val):
                if isinstance(item, str) \
                        and not is_valid_header_value(item):
                    _deep_add(ctx,
                              "transport/header-value-invalid",
                              f"{tp}.headers.{key}", value=key)
            if str(key).lower() != "host":
                continue
            for item in _as_list(val):
                if isinstance(item, str) and item \
                        and not is_http_host(item):
                    _deep_add(ctx, "transport/host-not-hostname",
                              f"{tp}.headers.{key}", value=item)
    for item in _as_list(tr.get("host")):
        if isinstance(item, str) and item and not is_http_host(item):
            _deep_add(ctx, "transport/host-not-hostname",
                      f"{tp}.host", value=item)
    if tt == "ws":
        med = tr.get("max_early_data")
        if med is not None and (not _is_int(med) or med < 0):
            _deep_add(ctx, "transport/ws-early-data-invalid",
                      f"{tp}.max_early_data", value=med)
        edhn = tr.get("early_data_header_name")
        if isinstance(edhn, str) and edhn \
                and not is_valid_header_name(edhn):
            _deep_add(ctx, "transport/header-name-invalid",
                      f"{tp}.early_data_header_name", value=edhn)
        if edhn and not med:
            _deep_add(ctx, "transport/ws-early-data-header-without-data",
                      f"{tp}.early_data_header_name")
    if tt == "http":
        # HTTP method grammar, kernel-measured (v0.99.0,
        # see header_literal.py): sing-box sends a
        # non-token method verbatim in the request line.
        from .header_literal import is_valid_http_method
        method = tr.get("method")
        if isinstance(method, str) and method \
                and not is_valid_http_method(method):
            _deep_add(ctx, "transport/method-invalid",
                      f"{tp}.method", value=method)
    if tt in ("http", "grpc"):
        for key in ("idle_timeout", "ping_timeout"):
            v = tr.get(key)
            if v is not None and (_dur(v) is None or _dur(v) <= 0):
                _deep_add(ctx, "transport/timeout-invalid", f"{tp}.{key}",
                          value=v)
    if tt == "quic" and not _tls_enabled(ob):
        _deep_add(ctx, "transport/quic-without-tls", tp)
    if tt in ("ws", "httpupgrade", "grpc") and not _tls_enabled(ob):
        _deep_add(ctx, "transport/plaintext", tp)


def _deep_multiplex(ctx, item, p):
    mux = item.get("multiplex")
    if isinstance(mux, dict) and mux:
        mp = f"{p}.multiplex"
        proto = mux.get("protocol")
        if proto and str(proto) not in ("smux", "yamux", "h2mux"):
            _deep_add(ctx, "multiplex/protocol-unknown", f"{mp}.protocol",
                      value=proto)
        for key in ("max_connections", "min_streams", "max_streams"):
            v = mux.get(key)
            if v is not None and (not _is_int(v) or v <= 0):
                _deep_add(ctx, "multiplex/streams-invalid", f"{mp}.{key}",
                          value=v)
        if mux.get("max_streams") and (mux.get("max_connections")
                                       or mux.get("min_streams")):
            _deep_add(ctx, "multiplex/max-streams-conflict", mp)
        if mux.get("enabled") is not True and any(
                k in mux for k in ("protocol", "max_connections",
                                   "min_streams", "max_streams", "padding",
                                   "brutal")):
            _deep_add(ctx, "multiplex/disabled-with-fields", mp)
        brutal = mux.get("brutal") if isinstance(
            mux.get("brutal"), dict) else {}
        if brutal.get("enabled") is True:
            for key in ("up_mbps", "down_mbps"):
                v = brutal.get(key)
                if v is not None and (not _is_int(v) or v <= 0):
                    _deep_add(ctx, "multiplex/brutal-bandwidth-invalid",
                              f"{mp}.brutal.{key}", value=v)
    uot = item.get("udp_over_tcp")
    if uot is True:
        uot = {}
    if isinstance(uot, dict) and uot.get("enabled") is True:
        version = uot.get("version")
        if version is not None and version not in (1, 2):
            _deep_add(ctx, "udp-over-tcp/version-invalid",
                      f"{p}.udp_over_tcp.version", value=version)
        if isinstance(mux, dict) and mux.get("enabled") is True:
            _deep_add(ctx, "multiplex/udp-over-tcp-conflict", p)


def _deep_quic(ctx, item, p):
    for key in ("idle_timeout", "keep_alive_period"):
        v = item.get(key)
        if v is not None and (_dur(v) is None or _dur(v) <= 0):
            _deep_add(ctx, "quic/idle-timeout-invalid", f"{p}.{key}",
                      value=v)
    for key in ("stream_receive_window", "connection_receive_window"):
        v = item.get(key)
        # 0 means the kernel default; a negative loads (wrap) but
        # stays a semantic error.
        size = _memory_bytes(v) if v is not None else None
        if v is not None and (size is None or size < 0):
            _deep_add(ctx, "quic/window-invalid", f"{p}.{key}", value=v)
    v = item.get("max_concurrent_streams")
    if v is not None and (not _is_int(v) or v <= 0):
        _deep_add(ctx, "quic/max-streams-invalid",
                  f"{p}.max_concurrent_streams", value=v)
    v = item.get("initial_packet_size")
    if v is not None and (not _is_int(v) or not 1200 <= v <= 1452):
        _deep_add(ctx, "quic/initial-packet-size-invalid",
                  f"{p}.initial_packet_size", value=v)
    t = str(item.get("type", "")).lower()
    if t in ("hysteria2", "tuic", "naive"):
        tls = item.get("tls") if isinstance(item.get("tls"), dict) else {}
        alpn = [str(a) for a in _as_list(tls.get("alpn"))]
        if alpn and "h3" not in alpn:
            _deep_add(ctx, "quic/alpn-no-h3", f"{p}.tls.alpn")


def _deep_tls_transport_mux(ctx, cfg, inbounds, outbounds, services,
                            dns_servers, http_clients, S):
    for i, ob in enumerate(outbounds):
        p = f"outbounds[{i}]"
        _deep_tls(ctx, ob.get("tls"), f"{p}.tls", False, S)
        _deep_transport(ctx, ob, p)
        _deep_multiplex(ctx, ob, p)
        _deep_quic(ctx, ob, p)
    for i, ib in enumerate(inbounds):
        p = f"inbounds[{i}]"
        _deep_tls(ctx, ib.get("tls"), f"{p}.tls", True, S)
        _deep_transport(ctx, ib, p)
        _deep_multiplex(ctx, ib, p)
        _deep_quic(ctx, ib, p)
        tls = ib.get("tls") if isinstance(ib.get("tls"), dict) else {}
        if tls.get("insecure") is True:
            # Server-side insecure has different (weaker) semantics
            # than client-side verification-off, and its own code:
            # one code, one severity (docs/STABILITY.md).
            ctx.add(Severity.WARN, "inbound/tls-insecure",
                    f"Inbound '{ib.get('tag', i)}' has tls.insecure: true.",
                    path=f"{p}.tls.insecure")
    for section, items, is_server in (("services", services, True),
                                      ("dns.servers", dns_servers, False),
                                      ("http_clients", http_clients, False)):
        for i, item in enumerate(items):
            p = f"{section}[{i}]"
            _deep_tls(ctx, item.get("tls"), f"{p}.tls", is_server, S)
            tls = item.get("tls") if isinstance(item.get("tls"), dict) else {}
            if tls.get("insecure") is True:
                if is_server:
                    ctx.add(Severity.WARN, "inbound/tls-insecure",
                            f"{section}[{i}] has tls.insecure: true.",
                            path=f"{p}.tls.insecure")
                elif tls.get("certificate_public_key_sha256"):
                    ctx.add(Severity.INFO, "outbound/tls-insecure-pinned",
                            f"{section}[{i}] has tls.insecure: true "
                            "but pins the server public key.",
                            path=f"{p}.tls.insecure")
                else:
                    # DNS/http clients verify the upstream exactly
                    # like an outbound: same code, same error.
                    ctx.add(Severity.ERROR, "outbound/tls-insecure",
                            f"{section}[{i}] has tls.insecure: true: "
                            "certificate verification is off, "
                            "enabling MITM.",
                            path=f"{p}.tls.insecure")


_STRATEGIES = {"prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only", "as_is"}


def _deep_dial_one(ctx, item, p, S, own_tag=None,
                   check_detour=True):
    detour = _scalar_str(item.get("detour"))
    if detour and check_detour:
        if own_tag and detour == own_tag:
            _deep_add(ctx, "dial/detour-self", f"{p}.detour", value=detour)
        elif detour not in S["outbound_tags"]:
            _deep_add(ctx, "dial/detour-undefined", f"{p}.detour",
                      value=detour)
    for key in ("inet4_bind_address", "inet6_bind_address"):
        v = item.get(key)
        if v and not _is_ip(str(v)):
            _deep_add(ctx, "dial/bind-address-invalid", f"{p}.{key}",
                      value=v)
    mark = item.get("routing_mark")
    if mark is not None and (not _is_int(mark) or mark < 0):
        _deep_add(ctx, "dial/routing-mark-invalid", f"{p}.routing_mark",
                  value=mark)
    ct = item.get("connect_timeout")
    if ct is not None:
        if _dur(ct) is None or _dur(ct) <= 0:
            _deep_add(ctx, "dial/connect-timeout-invalid",
                      f"{p}.connect_timeout", value=ct)
        elif _dur(ct) > 300:
            _deep_add(ctx, "dial/connect-timeout-absurd",
                      f"{p}.connect_timeout", value=ct)
    ds = item.get("domain_strategy")
    if ds:
        if str(ds) not in _STRATEGIES:
            _deep_add(ctx, "dial/domain-strategy-unknown",
                      f"{p}.domain_strategy", value=ds)
        else:
            _deep_add(ctx, "dial/domain-strategy-deprecated",
                      f"{p}.domain_strategy", value=ds)
    resolver = item.get("domain_resolver")
    if isinstance(resolver, str) and resolver \
            and resolver not in S["dns_tags"]:
        _deep_add(ctx, "dial/domain-resolver-undefined",
                  f"{p}.domain_resolver", value=resolver)
    elif isinstance(resolver, dict):
        server = _scalar_str(resolver.get("server"))
        if server and server not in S["dns_tags"]:
            _deep_add(ctx, "dial/domain-resolver-undefined",
                      f"{p}.domain_resolver.server", value=server)
        strat = resolver.get("strategy")
        if strat and str(strat) not in _STRATEGIES:
            _deep_add(ctx, "dial/domain-resolver-strategy-unknown",
                      f"{p}.domain_resolver.strategy", value=strat)
    ns = item.get("network_strategy")
    if ns and str(ns) not in ("default", "hybrid", "fallback"):
        _deep_add(ctx, "dial/network-strategy-unknown",
                  f"{p}.network_strategy", value=ns)
    for key in ("network_type", "fallback_network_type"):
        for entry in _as_list(item.get(key)):
            if str(entry) not in ("wifi", "cellular", "ethernet", "other"):
                _deep_add(ctx, "dial/network-type-unknown", f"{p}.{key}",
                          value=entry)
    fd = item.get("fallback_delay")
    if fd is not None and (_dur(fd) is None or _dur(fd) <= 0):
        _deep_add(ctx, "dial/fallback-delay-invalid", f"{p}.fallback_delay",
                  value=fd)
    if item.get("bind_address_no_port") and not (
            item.get("inet4_bind_address")
            or item.get("inet6_bind_address")):
        _deep_add(ctx, "dial/bind-address-no-port-without-bind",
                  f"{p}.bind_address_no_port")
    if item.get("tcp_fast_open") and item.get("tcp_multi_path"):
        _deep_add(ctx, "dial/tcp-fast-open-and-multi-path", p)


def _deep_dial(ctx, cfg, outbounds, endpoints, dns_servers, http_clients, S,
               services=()):
    for i, ob in enumerate(outbounds):
        _deep_dial_one(ctx, ob, f"outbounds[{i}]", S,
                       _scalar_str(ob.get("tag")))
    for i, ep in enumerate(endpoints):
        # openvpn-server only listens: its dial fields are
        # endpoint/field-wrong-type, not dial/* misdiagnoses.
        # The listen options (detour, routing_mark, tcp_fast_open)
        # still get their checks.
        if str(ep.get("type", "")).lower() == "openvpn-server":
            ep = {k: v for k, v in ep.items() if k not in (
                "domain_resolver", "connect_timeout",
                "network_strategy", "inet4_bind_address",
                "inet6_bind_address", "bind_address_no_port",
                "network_type", "fallback_network_type",
                "fallback_delay", "domain_strategy")}
        _deep_dial_one(ctx, ep, f"endpoints[{i}]", S,
                       _scalar_str(ep.get("tag")))
    for i, srv in enumerate(dns_servers):
        # hosts/fakeip/tailscale/resolved/openvpn/openconnect DNS
        # servers have no dialer (kernel-measured): their dial
        # fields are reported as dns/server-field-wrong-type, not
        # misdiagnosed here.  Unknown/beta types keep the checks.
        if str(srv.get("type", "")).lower() in (
                _DNS_SERVER_TYPES - _DNS_DIAL_TYPES):
            continue
        # dns/detour-undefined already covers DNS server detours
        _deep_dial_one(ctx, srv, f"dns.servers[{i}]", S,
                       check_detour=False)
    for i, client in enumerate(http_clients):
        p = f"http_clients[{i}]"
        _deep_dial_one(ctx, client, p, S)
        engine = client.get("engine")
        if engine and str(engine) not in ("go", "apple"):
            _deep_add(ctx, "http-client/engine-unknown", f"{p}.engine",
                      value=engine)
        version = client.get("version")
        if version is not None and version not in (0, 1, 2, 3):
            _deep_add(ctx, "http-client/version-unknown", f"{p}.version",
                      value=version)
        if client.get("headers") is not None and _headers_bad(
                client["headers"]):
            _deep_add(ctx, "http-client/headers-invalid", f"{p}.headers")
    for i, svc in enumerate(services):
        # usbip-client dials its server like an outbound (detour is
        # an outbound tag); other services have no dialer fields.
        if str(svc.get("type", "")).lower() == "usbip-client":
            _deep_dial_one(ctx, svc, f"services[{i}]", S,
                           _scalar_str(svc.get("tag")))
    # route rule route-options dial-ish fields handled in _deep_route


# dhcp is not an address type: a dhcp server takes no `server`
# field at all (kernel-measured 1.14.10; `server` on dhcp is a
# strict-decode unknown field, see _DNS_SERVER_FIELD_TYPES).
_DNS_ADDRESS_TYPES = {"udp", "tcp", "tls", "https", "quic", "h3"}

# DNS server fields by type (v0.79.0, kernel-measured sing-box
# 1.14.10 `check`, placeholder configs, every candidate field
# probed on every stable server type): a field belonging to
# another server type is a strict-decode unknown field refusing
# the start (new error dns/server-field-wrong-type).  The dial
# fields exist only on the address/local/dhcp/mdns types;
# hosts/fakeip/tailscale/resolved/openvpn/openconnect have no
# dialer.  strategy/timeout/client_subnet are DNS rule
# route-options, not server fields on any type.  An empty
# list/object value is elided by the decoder and loads;
# false/null/""/0 refuse.  ikev2 is 1.15-beta, excluded.
_DNS_DIAL_TYPES = {"udp", "tcp", "tls", "https", "quic", "h3",
                   "local", "dhcp", "mdns"}
_DNS_SERVER_FIELD_TYPES = {
    "server": {"udp", "tcp", "tls", "https", "quic", "h3"},
    "server_port": {"udp", "tcp", "tls", "https", "quic", "h3"},
    "path": {"https", "h3", "hosts"},
    "headers": {"https", "h3"},
    "tls": {"tls", "https", "quic", "h3"},
    "inet4_range": {"fakeip"},
    "inet6_range": {"fakeip"},
    "predefined": {"hosts"},
    "endpoint": {"tailscale", "openvpn", "openconnect"},
    "service": {"resolved"},
    "interface": {"dhcp", "mdns"},
    "accept_default_resolvers": {"tailscale", "resolved",
                                  "openvpn", "openconnect"},
    "accept_search_domain": {"tailscale", "openvpn", "openconnect"},
    "prefer_go": {"local", "dhcp", "mdns"},
    "strategy": set(),
    "timeout": set(),
    "client_subnet": set(),
    # Legacy `address` is an unknown field on every typed server
    # (removed in sing-box 1.14; kernel-measured 1.14.10, incl.
    # ""/null/false; []/{} elided by the decoder and load).
    "address": set(),
}
for _dial_field in ("detour", "domain_resolver", "bind_interface",
                    "inet4_bind_address", "inet6_bind_address",
                    "bind_address_no_port", "connect_timeout",
                    "tcp_fast_open", "tcp_multi_path", "udp_fragment",
                    "network_type", "fallback_network_type",
                    "fallback_delay", "network_strategy",
                    "domain_strategy", "routing_mark", "reuse_addr",
                    "disable_tcp_keep_alive", "tcp_keep_alive",
                    "tcp_keep_alive_interval"):
    _DNS_SERVER_FIELD_TYPES[_dial_field] = _DNS_DIAL_TYPES
_DNS_SERVER_TYPES = {"udp", "tcp", "tls", "https", "quic", "h3",
                     "local", "hosts", "fakeip", "dhcp", "mdns",
                     "tailscale", "resolved", "openvpn",
                     "openconnect"}
_QUERY_TYPES = {
    "A", "AAAA", "NS", "CNAME", "SOA", "PTR", "MX", "TXT", "SRV", "SVCB",
    "HTTPS", "ANY", "DNSKEY", "DS", "NAPTR", "SMIMEA", "SSHFP", "TLSA",
    "CAA", "CERT", "DNAME", "HINFO", "LOC", "NSEC", "RP", "SIG", "SPF",
    "SRV", "KEY", "OPENPGPKEY", "CSYNC", "ZONEMD", "URI", "EUI48", "EUI64",
}


def _deep_dns(ctx, cfg, dns, servers, rules, S):
    # Legacy dns.fakeip options: deprecated 1.12, removed 1.14.
    # Kernel-measured (sing-box 1.14.10 check): presence in any
    # shape -- object, {}, disabled, null, string, list -- is a
    # decode refusal, so key presence alone fires.
    if "fakeip" in dns:
        _deep_add(ctx, "dns/legacy-fakeip-options-removed",
                  "dns.fakeip")
    fakeip_v4 = fakeip_v6 = False
    for i, srv in enumerate(servers):
        p = f"dns.servers[{i}]"
        t = str(srv.get("type", "")).lower()
        if t and t not in _KNOWN_DNS:
            _deep_add(ctx, "dns/unknown-server-type", f"{p}.type", value=t)
        if t in _BETA_ONLY_DNS:
            _deep_add(ctx, "dns/beta-only-type", f"{p}.type", value=t)
        if t in _DNS_SERVER_TYPES:
            for field, types in _DNS_SERVER_FIELD_TYPES.items():
                if field in srv and t not in types \
                        and _wrong_side_present(srv[field]):
                    _deep_add(ctx, "dns/server-field-wrong-type",
                              f"{p}.{field}", field=field, value=t)
        if t in _DNS_ADDRESS_TYPES and not srv.get("server"):
            _deep_add(ctx, "dns/server-address-required", f"{p}.server")
        if t in ("https", "h3"):
            path = srv.get("path")
            if path and not str(path).startswith("/"):
                _deep_add(ctx, "dns/https-path-invalid", f"{p}.path",
                          value=path)
            from .path_literal import has_bad_percent_escape
            if has_bad_percent_escape(path):
                _deep_add(ctx, "dns/https-path-escape-invalid",
                          f"{p}.path", value=path)
            if srv.get("headers") is not None and _headers_bad(
                    srv["headers"]):
                _deep_add(ctx, "dns/headers-invalid", f"{p}.headers")
        strat = srv.get("strategy")
        if strat and str(strat) not in _STRATEGIES:
            _deep_add(ctx, "dns/server-strategy-unknown", f"{p}.strategy",
                      value=strat)
        # Legacy format: no type (missing/null/"").  Deprecated
        # in sing-box 1.12, removed in 1.14 -- kernel-measured
        # (1.14.10 check) refusal for every address shape,
        # including empty/missing/null address, so this fires on
        # the missing type alone.  The older info/warn codes
        # below keep their frozen severities alongside it.
        if srv.get("type") is None or srv.get("type") == "":
            _deep_add(ctx, "dns/legacy-server-format-removed", p,
                      value=srv.get("address") or "")
        if not t and srv.get("address"):
            addr = str(srv["address"])
            scheme = addr.split("://", 1)[0].lower() if "://" in addr else ""
            if scheme and scheme not in (
                    "udp", "tcp", "tls", "https", "quic", "h3", "local",
                    "dhcp", "fakeip", "rcode"):
                _deep_add(ctx, "dns/legacy-address-scheme-unknown", f"{p}.address",
                          value=addr)
            else:
                _deep_add(ctx, "dns/legacy-address-format", f"{p}.address",
                          value=addr)
        if t and srv.get("address"):
            _deep_add(ctx, "dns/type-and-address", p)
        if t == "fakeip":
            for key in ("inet4_range", "inet6_range"):
                v = srv.get(key)
                if not v:
                    continue
                if key == "inet4_range":
                    fakeip_v4 = True
                else:
                    fakeip_v6 = True
                # kernel-measured (1.14.10): strict prefix only --
                # bare IP, netmask form, leading-zero bits and IPv6
                # zones are rejected at decode; an IPv4-mapped
                # inet4_range loads (mapped counts as IPv4).
                parsed = parse_prefix_literal(v)
                if parsed is None:
                    _deep_add(ctx, "fakeip/range-invalid", f"{p}.{key}",
                              value=v)
                    continue
                net, addr = parsed
                family4 = net.version == 4 or is_mapped(addr)
                if (key == "inet4_range") != family4 and not (
                        key == "inet6_range" and is_mapped(addr)):
                    _deep_add(ctx, "fakeip/range-family-mismatch",
                              f"{p}.{key}", value=v)
                elif int(addr) & int(net.hostmask):
                    _deep_add(ctx, "fakeip/range-host-bits", f"{p}.{key}",
                              value=v)
                elif net.num_addresses < 256:
                    _deep_add(ctx, "fakeip/range-too-small", f"{p}.{key}",
                              value=v)
        if t in ("openvpn", "openconnect", "ikev2"):
            ep = _scalar_str(srv.get("endpoint"))
            if not ep:
                _deep_add(ctx, "dns/endpoint-server-endpoint-required",
                          f"{p}.endpoint")
            elif ep not in S["endpoint_by_tag"]:
                _deep_add(ctx,
                          "dns/endpoint-server-endpoint-undefined",
                          f"{p}.endpoint", value=ep)
            for key in ("accept_default_resolvers",
                        "accept_search_domain"):
                if srv.get(key) is not None and not isinstance(
                        srv[key], bool):
                    _deep_add(ctx, "dns/endpoint-server-accept-type",
                              f"{p}.{key}", value=srv[key])
        if t == "tailscale":
            ep = _scalar_str(srv.get("endpoint"))
            if not ep:
                _deep_add(ctx, "dns/tailscale-endpoint-required",
                          f"{p}.endpoint")
            elif ep not in S["endpoint_by_tag"]:
                _deep_add(ctx, "dns/tailscale-endpoint-undefined",
                          f"{p}.endpoint", value=ep)
        if t == "resolved":
            svc = _scalar_str(srv.get("service"))
            services = {str(s.get("tag")) for s in _dicts(cfg.get("services"))
                        if str(s.get("type", "")).lower() == "resolved"}
            if svc and svc not in services:
                _deep_add(ctx, "dns/resolved-service-undefined",
                          f"{p}.service", value=svc)
        timeout = srv.get("timeout")
        if timeout is not None and (_dur(timeout) is None
                                    or _dur(timeout) <= 0):
            _deep_add(ctx, "dns/timeout-invalid", f"{p}.timeout",
                      value=timeout)
    if dns.get("reverse_mapping") and not (fakeip_v4 or fakeip_v6):
        _deep_add(ctx, "dns/reverse-mapping-without-fakeip", "dns.reverse_mapping")
    if dns.get("independent_cache"):
        _deep_add(ctx, "dns/independent-cache-deprecated",
                  "dns.independent_cache")
    S["_dns_seen_evaluate"] = False
    S["_dns_evaluate_tags"] = set()
    # Legacy `strategy` (deprecated 1.14.0, removed 1.16.0) is rejected
    # at startup when combined with 1.14 DNS features (evaluate /
    # match_response / ip_version / query_type) anywhere in dns.rules
    # (official migration page; measured on sing-box 1.14.10 check).
    def _tree(items):
        for item in items:
            yield item
            yield from _tree(_dicts(item.get("rules")))

    has_new_dns = any(
        str(r.get("action", "")).lower() == "evaluate"
        or r.get("match_response") or "ip_version" in r
        or "query_type" in r
        for r in _tree(rules))
    if has_new_dns:
        for i, rule in enumerate(rules):
            if "strategy" in rule:
                _deep_add(ctx, "dns/strategy-legacy-incompatible",
                          f"dns.rules[{i}].strategy")
    for i, rule in enumerate(rules):
        _deep_dns_rule(ctx, rule, f"dns.rules[{i}]", S, 0)


# Action-specific field sets (official DNS/route rule-action pages;
# strict-decoding behaviour measured on sing-box 1.14.10: a field that
# belongs to another action is an unknown field and the config does
# not start, e.g. `server` on a reject DNS rule, `outbound` on a
# reject route rule). Empty lists are exempt: the 1.14.10 decoder
# accepts e.g. "ns": [] on a reject rule (measured), while "", false,
# 0 and null values of misplaced fields are still rejected.
_DNS_ROUTE_OPTION_FIELDS = {
    "strategy", "disable_cache", "disable_optimistic_cache",
    "rewrite_ttl", "timeout", "client_subnet", "remove_client_subnet",
}
DNS_ACTION_FIELDS = {
    "route": _DNS_ROUTE_OPTION_FIELDS | {"server", "speculative"},
    # `strategy` on evaluate is reported as legacy-incompatible
    # (evaluate itself triggers that check), not as misplaced.
    "evaluate": _DNS_ROUTE_OPTION_FIELDS | {"server", "tag",
                                            "speculative"},
    "respond": set(),
    "route-options": set(_DNS_ROUTE_OPTION_FIELDS),
    "reject": {"method", "no_drop"},
    "predefined": {"rcode", "answer", "ns", "extra"},
}
_DNS_ACTION_FIELD_UNIVERSE = set().union(*DNS_ACTION_FIELDS.values())

_ROUTE_OPTION_FIELDS = {
    "override_address", "override_port", "network_strategy",
    "fallback_delay", "udp_disable_domain_unmapping", "udp_connect",
    "udp_timeout", "tls_fragment", "tls_fragment_fallback_delay",
    "tls_record_fragment", "tls_spoof", "tls_spoof_method",
}
ROUTE_ACTION_FIELDS = {
    "route": _ROUTE_OPTION_FIELDS | {"outbound"},
    "bypass": _ROUTE_OPTION_FIELDS | {"outbound"},
    "reject": {"method", "no_drop"},
    "hijack-dns": set(),
    "route-options": set(_ROUTE_OPTION_FIELDS),
    "sniff": {"sniffer", "timeout"},
    "resolve": {"server", "strategy", "disable_cache",
                "disable_optimistic_cache", "rewrite_ttl", "timeout",
                "client_subnet"},
}
_ROUTE_ACTION_FIELD_UNIVERSE = set().union(
    *ROUTE_ACTION_FIELDS.values())


def _action_field_present(rule, field_name):
    return field_name in rule and rule[field_name] != []


def _deep_dns_rule(ctx, rule, p, S, depth):
    if depth > 8:
        return
    nested = depth > 0 and (
        "action" in rule or any(
            _action_field_present(rule, f)
            for f in _DNS_ACTION_FIELD_UNIVERSE))
    if nested:
        _deep_add(ctx, "dns/rule-action-in-nested-rule", p)
    action = "" if nested else str(rule.get("action", "")).lower()
    for entry in _as_list(rule.get("preferred_by")):
        if str(entry) not in S["dns_tags"]:
            _deep_add(ctx, "dns/rule-preferred-by-undefined",
                      f"{p}.preferred_by", value=entry)
    if action and action not in DNS_ACTION_FIELDS:
        _deep_add(ctx, "dns/rule-action-unknown", f"{p}.action",
                  value=action)
    elif not nested:
        effective = action or "route"
        for field_name in sorted(
                _DNS_ACTION_FIELD_UNIVERSE
                - DNS_ACTION_FIELDS[effective]):
            if not _action_field_present(rule, field_name):
                continue
            # Dedicated codes cover these two pairs; do not double.
            if effective == "reject" and field_name in (
                    "server", "rewrite_ttl"):
                continue
            _deep_add(ctx, "dns/rule-action-field-misplaced",
                      f"{p}.{field_name}", value=effective,
                      field=field_name)
        if rule.get("race") is True and (
                effective in ("evaluate", "route-options")
                or not rule.get("match_response")):
            _deep_add(ctx, "dns/race-invalid", f"{p}.race")
    if action == "route" and not rule.get("server"):
        _deep_add(ctx, "dns/rule-route-no-server", p)
    if action == "evaluate":
        server = _scalar_str(rule.get("server"))
        if not server:
            _deep_add(ctx, "dns/rule-evaluate-no-server", p)
        elif server not in S["dns_tags"]:
            _deep_add(ctx, "dns/rule-evaluate-server-undefined",
                      f"{p}.server", value=server)
        if depth == 0:
            S["_dns_seen_evaluate"] = True
            if rule.get("tag"):
                S.setdefault("_dns_evaluate_tags", set()).add(
                    str(rule["tag"]))
    if depth == 0 and rule.get("match_response"):
        match_tag = rule.get("match_response")
        if isinstance(match_tag, str):
            if match_tag not in S.get("_dns_evaluate_tags", set()):
                _deep_add(ctx, "dns/match-response-without-evaluate",
                          f"{p}.match_response", value=match_tag)
        elif not S.get("_dns_seen_evaluate"):
            _deep_add(ctx, "dns/match-response-without-evaluate",
                      f"{p}.match_response")
    if action == "respond" and depth == 0 \
            and not S.get("_dns_seen_evaluate") \
            and not rule.get("match_response"):
        _deep_add(ctx, "dns/respond-without-evaluate", p)
    if any(rule.get(k) is not None for k in (
            "response_rcode", "response_answer", "response_ns",
            "response_extra")) and not rule.get("match_response"):
        _deep_add(ctx, "dns/response-match-without-match-response", p)
    if action == "reject":
        method = rule.get("method")
        if method and str(method) not in ("default", "drop"):
            _deep_add(ctx, "dns/reject-method-unknown", f"{p}.method",
                      value=method)
        if _action_field_present(rule, "server"):
            _deep_add(ctx, "dns/rule-server-on-reject", f"{p}.server")
    for entry in _as_list(rule.get("query_type")):
        if _is_int(entry):
            if not 0 <= entry <= 65535:
                _deep_add(ctx, "dns/query-type-unknown",
                          f"{p}.query_type", value=entry)
        elif str(entry).upper() not in _QUERY_TYPES:
            _deep_add(ctx, "dns/query-type-unknown", f"{p}.query_type",
                      value=entry)
    ipv = rule.get("ip_version")
    if ipv is not None and ipv not in (4, 6):
        _deep_add(ctx, "dns/rule-ip-version-invalid", f"{p}.ip_version",
                  value=ipv)
    # DNS rules carry the same port fields as route rules;
    # kernel-measured grammar (1.14.10, v0.67.0).
    for key in ("port", "source_port"):
        for entry in _as_list(rule.get(key)):
            if not _rule_port_ok(entry):
                _deep_add(ctx, "dns/port-invalid", f"{p}.{key}",
                          value=entry)
    for key in ("port_range", "source_port_range"):
        for entry in _as_list(rule.get(key)):
            if not _port_range_ok(entry):
                _deep_add(ctx, "dns/port-range-invalid", f"{p}.{key}",
                          value=entry)
    for entry in _as_list(rule.get("domain_regex")):
        if regex_error(str(entry), "re2") is not None:
            _deep_add(ctx, "dns/domain-regex-invalid",
                      f"{p}.domain_regex", value=entry)
    # network is listable in sing-box (official route/DNS rule
    # structure shows "network": ["tcp", ...]); a list of valid
    # values is legal, only unknown entries error.
    for entry in _as_list(rule.get("network")):
        if str(entry).lower() not in ("tcp", "udp"):
            _deep_add(ctx, "dns/rule-network-unknown", f"{p}.network",
                      value=entry)
    for entry in _as_list(rule.get("inbound")):
        if str(entry) not in S["inbound_tags"]:
            _deep_add(ctx, "dns/rule-inbound-undefined", f"{p}.inbound",
                      value=entry)
    for entry in _as_list(rule.get("outbound")):
        if str(entry) not in S["outbound_tags"]:
            _deep_add(ctx, "dns/rule-outbound-undefined", f"{p}.outbound",
                      value=entry)
    if str(rule.get("type", "")).lower() == "logical":
        for j, sub in enumerate(_dicts(rule.get("rules"))):
            _deep_dns_rule(ctx, sub, f"{p}.rules[{j}]", S, depth + 1)


_PROTOCOLS = {"http", "tls", "quic", "dns", "stun", "bittorrent", "dtls",
              "ssh", "rdp", "ntp"}


def _deep_route_rule(ctx, rule, p, S, depth):
    if depth > 8:
        return
    nested = depth > 0 and (
        "action" in rule or any(
            _action_field_present(rule, f)
            for f in _ROUTE_ACTION_FIELD_UNIVERSE))
    if nested:
        _deep_add(ctx, "route/rule-action-in-nested-rule", p)
    action = "" if nested else str(rule.get("action", "")).lower()
    if action and action not in ROUTE_ACTION_FIELDS:
        _deep_add(ctx, "route/rule-action-unknown", f"{p}.action",
                  value=action)
    elif not nested:
        effective = action or "route"
        for field_name in sorted(
                _ROUTE_ACTION_FIELD_UNIVERSE
                - ROUTE_ACTION_FIELDS[effective]):
            if not _action_field_present(rule, field_name):
                continue
            # Dedicated code covers this pair; do not double-report.
            if effective == "hijack-dns" and field_name == "outbound":
                continue
            _deep_add(ctx, "route/rule-action-field-misplaced",
                      f"{p}.{field_name}", value=effective,
                      field=field_name)
    if action == "route" and not rule.get("outbound"):
        _deep_add(ctx, "route/rule-route-no-outbound", p)
    if action == "reject":
        method = rule.get("method")
        if method and str(method) not in ("default", "drop"):
            _deep_add(ctx, "route/reject-method-unknown", f"{p}.method",
                      value=method)
        if rule.get("no_drop") and str(method) == "drop":
            _deep_add(ctx, "route/reject-no-drop-conflict", p)
    if action == "sniff":
        for entry in _as_list(rule.get("sniffer")):
            if str(entry).lower() not in _PROTOCOLS:
                _deep_add(ctx, "route/sniffer-unknown", f"{p}.sniffer",
                          value=entry)
        timeout = rule.get("timeout")
        if timeout is not None:
            if _dur(timeout) is None or _dur(timeout) <= 0:
                _deep_add(ctx, "route/sniff-timeout-invalid",
                          f"{p}.timeout", value=timeout)
            elif _dur(timeout) > 10:
                _deep_add(ctx, "route/sniff-timeout-absurd",
                          f"{p}.timeout", value=timeout)
    if action == "resolve":
        server = _scalar_str(rule.get("server"))
        if server and server not in S["dns_tags"]:
            _deep_add(ctx, "route/resolve-server-undefined", f"{p}.server",
                      value=server)
        strat = rule.get("strategy")
        if strat and str(strat) not in _STRATEGIES:
            _deep_add(ctx, "route/resolve-strategy-unknown", f"{p}.strategy",
                      value=strat)
    if action == "hijack-dns" and _action_field_present(rule, "outbound"):
        _deep_add(ctx, "route/hijack-dns-with-outbound", f"{p}.outbound")
    port = rule.get("override_port")
    if port is not None and not _port_ok(port):
        _deep_add(ctx, "route/override-port-invalid", f"{p}.override_port",
                  value=port)
    addr = rule.get("override_address")
    if addr and not _is_ip(str(addr)):
        _deep_add(ctx, "route/override-address-invalid",
                  f"{p}.override_address", value=addr)
    ut = rule.get("udp_timeout")
    if ut is not None and (_dur(ut) is None or _dur(ut) <= 0):
        _deep_add(ctx, "route/udp-timeout-invalid", f"{p}.udp_timeout",
                  value=ut)
    if rule.get("tls_fragment") and rule.get("tls_record_fragment"):
        _deep_add(ctx, "route/tls-fragment-conflict", p)
    for entry in _as_list(rule.get("inbound")):
        if str(entry) not in S["inbound_tags"]:
            _deep_add(ctx, "route/rule-inbound-undefined", f"{p}.inbound",
                      value=entry)
    ipv = rule.get("ip_version")
    if ipv is not None and ipv not in (4, 6):
        _deep_add(ctx, "route/rule-ip-version-invalid", f"{p}.ip_version",
                  value=ipv)
    for entry in _as_list(rule.get("network")):
        if str(entry).lower() not in ("tcp", "udp", "icmp"):
            _deep_add(ctx, "route/rule-network-unknown",
                      f"{p}.network", value=entry)
    for entry in _as_list(rule.get("protocol")):
        if str(entry).lower() not in _PROTOCOLS:
            _deep_add(ctx, "route/rule-protocol-unknown", f"{p}.protocol",
                      value=entry)
    for key in ("domain", "domain_suffix"):
        for entry in _as_list(rule.get(key)):
            text = str(entry)
            if "://" in text or "/" in text or " " in text or not text:
                _deep_add(ctx, "route/domain-invalid", f"{p}.{key}",
                          value=entry)
    # Regex fields compile with Go RE2 in the kernel (measured
    # 1.14.10): lookahead/backreferences/possessive quantifiers
    # refuse the start, while \Q...\E and \p{...} load. Python
    # re diverged in both directions (v0.71.0).
    for key, code in (("domain_regex", "route/domain-regex-invalid"),
                      ("process_path_regex",
                       "route/process-path-regex-invalid"),
                      ("package_name_regex",
                       "route/package-name-regex-invalid")):
        for entry in _as_list(rule.get(key)):
            if regex_error(str(entry), "re2") is not None:
                _deep_add(ctx, code, f"{p}.{key}", value=entry)
    for key in ("geosite", "geoip"):
        if rule.get(key):
            _deep_add(ctx, "route/geosite-geoip-deprecated", f"{p}.{key}",
                      value=key)
    for key in ("port", "source_port"):
        for entry in _as_list(rule.get(key)):
            if not _rule_port_ok(entry):
                _deep_add(ctx, "route/port-invalid", f"{p}.{key}",
                          value=entry)
    for key in ("port_range", "source_port_range"):
        for entry in _as_list(rule.get(key)):
            if not _port_range_ok(entry):
                _deep_add(ctx, "route/port-range-invalid", f"{p}.{key}",
                          value=entry)
    for key in ("process_path", "process_path_regex"):
        for entry in _as_list(rule.get(key)):
            text = str(entry)
            if key == "process_path" and not _is_absolute_path(text):
                _deep_add(ctx, "route/process-path-not-absolute",
                          f"{p}.{key}", value=entry)
    if rule.get("package_name"):
        _deep_add(ctx, "route/package-rule-platform", f"{p}.package_name")
        for entry in _as_list(rule.get("package_name")):
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+",
                                str(entry)):
                _deep_add(ctx, "route/package-name-invalid", f"{p}.package_name",
                          value=entry)
    for entry in _as_list(rule.get("user_id")):
        if not _is_int(entry) or entry < 0:
            _deep_add(ctx, "route/user-id-invalid", f"{p}.user_id",
                      value=entry)
    if rule.get("user"):
        _deep_add(ctx, "route/user-rule-platform", f"{p}.user")
    for entry in _as_list(rule.get("network_type")):
        if str(entry) not in ("wifi", "cellular", "ethernet", "other"):
            _deep_add(ctx, "route/network-type-unknown", f"{p}.network_type",
                      value=entry)
    if rule.get("network_type") or rule.get("wifi_ssid") \
            or rule.get("wifi_bssid"):
        _deep_add(ctx, "route/network-type-platform", p)
    for entry in _as_list(rule.get("wifi_bssid")):
        if not _mac_ok(entry):
            _deep_add(ctx, "route/wifi-bssid-invalid", f"{p}.wifi_bssid",
                      value=entry)
    for entry in _as_list(rule.get("source_mac_address")):
        if not _mac_ok(entry):
            _deep_add(ctx, "route/source-mac-invalid",
                      f"{p}.source_mac_address", value=entry)
    if rule.get("rule_set") and (rule.get("ip_cidr")
                                 or rule.get("source_ip_cidr")) \
            and rule.get("rule_set_ip_cidr_match_source") is None:
        _deep_add(ctx, "route/rule-set-match-source-without-rule-set", p)
    if rule.get("invert") and not (_MATCH_FIELDS - {"outbound"}) & set(rule.keys()):
        _deep_add(ctx, "route/invert-catch-all", p)
    if str(rule.get("type", "")).lower() == "logical":
        mode = rule.get("mode")
        if mode and str(mode) not in ("and", "or"):
            _deep_add(ctx, "route/logical-mode-unknown", f"{p}.mode",
                      value=mode)
        subs = _dicts(rule.get("rules"))
        if not subs:
            _deep_add(ctx, "route/logical-rules-empty", f"{p}.rules")
        for j, sub in enumerate(subs):
            _deep_route_rule(ctx, sub, f"{p}.rules[{j}]", S, depth + 1)


def _deep_route(ctx, cfg, route, rules, rule_sets, S):
    for i, rule in enumerate(rules):
        _deep_route_rule(ctx, rule, f"route.rules[{i}]", S, 0)
    for i, rs in enumerate(rule_sets):
        p = f"route.rule_set[{i}]"
        t = str(rs.get("type", "")).lower()
        if t and t not in ("local", "remote", "inline"):
            _deep_add(ctx, "route/rule-set-type-unknown", f"{p}.type",
                      value=t)
        if not rs.get("tag"):
            _deep_add(ctx, "route/rule-set-tag-required", f"{p}.tag")
        fmt = rs.get("format")
        if fmt and str(fmt) not in ("source", "binary"):
            _deep_add(ctx, "route/rule-set-format-unknown", f"{p}.format",
                      value=fmt)
        if t == "local" and not rs.get("path"):
            _deep_add(ctx, "route/rule-set-local-path-required", f"{p}.path")
        if t == "remote":
            url = str(rs.get("url", ""))
            if url and not url.startswith("https://"):
                _deep_add(ctx, "route/rule-set-url-not-https", f"{p}.url",
                          value=url)
            if url and fmt == "binary" and url.split("?")[0].endswith(".json"):
                _deep_add(ctx, "route/rule-set-format-url-mismatch",
                          f"{p}.format", value=url)
            if url and fmt == "source" and url.split("?")[0].endswith(".srs"):
                _deep_add(ctx, "route/rule-set-format-url-mismatch",
                          f"{p}.format", value=url)
            interval = rs.get("update_interval")
            if interval is not None and (_dur(interval) is None
                                         or _dur(interval) <= 0):
                _deep_add(ctx, "route/rule-set-update-interval-invalid",
                          f"{p}.update_interval", value=interval)
            client = _scalar_str(rs.get("http_client"))
            if client and client not in S["http_client_tags"]:
                _deep_add(ctx, "route/rule-set-http-client-undefined",
                          f"{p}.http_client", value=client)
        if t == "inline" and not rs.get("rules"):
            _deep_add(ctx, "route/rule-set-inline-empty", f"{p}.rules")
        if t == "inline":
            # Headless rules compile their regex fields at load
            # too (measured 1.14.10); same codes as route rules.
            def _scan_inline(items, base, depth=0):
                if depth > 8:
                    return
                for j, item in enumerate(items):
                    ip = f"{base}[{j}]"
                    for key, code in (
                            ("domain_regex",
                             "route/domain-regex-invalid"),
                            ("process_path_regex",
                             "route/process-path-regex-invalid"),
                            ("package_name_regex",
                             "route/package-name-regex-invalid")):
                        for entry in _as_list(item.get(key)):
                            if regex_error(str(entry), "re2") \
                                    is not None:
                                _deep_add(ctx, code, f"{ip}.{key}",
                                          value=entry)
                    _scan_inline(_dicts(item.get("rules")),
                                 f"{ip}.rules", depth + 1)
            _scan_inline(_dicts(rs.get("rules")), f"{p}.rules")
    client = _scalar_str(route.get("default_http_client"))
    if client and client not in S["http_client_tags"]:
        _deep_add(ctx, "route/default-http-client-undefined",
                  "route.default_http_client", value=client)
    resolver = route.get("default_domain_resolver")
    if isinstance(resolver, str) and resolver \
            and resolver not in S["dns_tags"]:
        _deep_add(ctx, "route/default-domain-resolver-undefined",
                  "route.default_domain_resolver", value=resolver)
    elif isinstance(resolver, dict):
        server = _scalar_str(resolver.get("server"))
        if server and server not in S["dns_tags"]:
            _deep_add(ctx, "route/default-domain-resolver-undefined",
                      "route.default_domain_resolver.server", value=server)
    mark = route.get("default_mark")
    if mark is not None and (not _is_int(mark) or mark < 0):
        _deep_add(ctx, "route/default-mark-invalid", "route.default_mark",
                  value=mark)
    final = _scalar_str(route.get("final"))
    final_ob = S["outbound_by_tag"].get(final or "", {})
    if str(final_ob.get("type", "")).lower() == "block":
        _deep_add(ctx, "route/final-block", "route.final", value=final)


def _exposed(item):
    listen = _scalar_str(item.get("listen"))
    return listen in ("0.0.0.0", "::", "[::]", "*")


def _usbip_device_matches(ctx, svc, p, empty_code, empty_always):
    """Validate usbip devices[] matches; return the match list.

    Kernel-verified (1.14.10): a match needs a non-empty bus_id or
    serial, or a non-zero vendor_id/product_id (each a uint16).
    On the client an entirely empty {} entry loads (it imports
    every exported device), so it is only an error on the server;
    a client entry with fields present but all zero/empty is
    rejected on both.
    """
    matches = _dicts(svc.get("devices"))
    for j, match in enumerate(matches):
        for key in ("vendor_id", "product_id"):
            v = match.get(key)
            if v is not None and (not _is_int(v)
                                  or not 0 <= v <= 65535):
                _deep_add(ctx, "service/usbip-device-id-invalid",
                          f"{p}.devices[{j}].{key}", value=v)
        effective = (
            bool(_scalar_str(match.get("bus_id")))
            or bool(_scalar_str(match.get("serial")))
            or (_is_int(match.get("vendor_id"))
                and match["vendor_id"] > 0)
            or (_is_int(match.get("product_id"))
                and match["product_id"] > 0))
        if not effective and (empty_always or match):
            _deep_add(ctx, empty_code, f"{p}.devices[{j}]")
    return matches


# Endpoint/service fields by type (v0.80.0, kernel-measured
# sing-box 1.14.10 `check`, placeholder configs, every candidate
# field probed on every stable endpoint/service type): a field
# belonging to another type in the same section is a strict-decode
# unknown field refusing the start (new errors
# endpoint/field-wrong-type, service/field-wrong-type).  Measured
# shared sets stay silent: detour/udp_timeout and the listen/dial
# option subsets below exist on (almost) every endpoint, and the
# listen options on every service except oom-killer (usbip-client
# dials instead of listening).  An empty list/object value is
# elided by the decoder and loads; false/null/""/0 refuse.
# Beta types (ikev2/masque endpoints, removed ccm/ocm services)
# and fields unknown on every stable type (newer-docs names such
# as remote_address/block_outside_dns/on_demand) are excluded
# rather than guessed.
_ENDPOINT_TYPES = {"wireguard", "tailscale", "openvpn-client",
                   "openvpn-server", "openconnect"}
_ENDPOINT_FIELD_TYPES = {
    "address": {"wireguard", "openvpn-client", "openvpn-server"},
    "private_key": {"wireguard"},
    "peers": {"wireguard"},
    "listen_port": {"wireguard", "tailscale", "openvpn-server"},
    "mtu": {"wireguard", "openvpn-client", "openvpn-server",
            "openconnect"},
    "system": {"wireguard", "openvpn-client", "openvpn-server",
               "openconnect"},
    "name": {"wireguard", "openvpn-client", "openvpn-server",
             "openconnect"},
    "server": {"openvpn-client", "openconnect"},
    "server_port": {"openvpn-client"},
    "servers": {"openvpn-client"},
    "mode": {"openvpn-client", "openvpn-server"},
    "network": {"openvpn-client", "openvpn-server"},
    "data_ciphers": {"openvpn-client", "openvpn-server"},
    "topology": {"openvpn-client", "openvpn-server"},
    "cipher": {"openvpn-client", "openvpn-server"},
    "static_key_path": {"openvpn-client", "openvpn-server"},
    "key_direction": {"openvpn-client", "openvpn-server"},
    "peer_address": {"openvpn-client", "openvpn-server"},
    "peer_address_ipv6": {"openvpn-client", "openvpn-server"},
    "compression": {"openvpn-client"},
    "auth_retry": {"openvpn-client"},
    "listen": {"openvpn-server"},
    "users": {"openvpn-server"},
    "max_clients": {"openvpn-server"},
    "push": {"openvpn-server"},
    "remote": {"openvpn-server"},
    "remote_port": {"openvpn-server"},
    "username": {"openvpn-client", "openconnect"},
    "password": {"openvpn-client", "openconnect"},
    "tls": {"openvpn-client", "openvpn-server", "openconnect"},
    "flavor": {"openconnect"},
    "token": {"openconnect"},
    "reported_os": {"openconnect"},
    "auth_group": {"openconnect"},
    "user_agent": {"openconnect"},
}
for _ts_field in ("auth_key", "control_url", "ephemeral",
                  "hostname", "accept_routes", "exit_node",
                  "exit_node_allow_lan_access", "advertise_routes",
                  "advertise_exit_node", "advertise_tags",
                  "state_directory", "relay_server_port",
                  "relay_server_static_endpoints", "ssh_server",
                  "system_interface", "system_interface_name",
                  "system_interface_mtu", "taildrop_directory"):
    _ENDPOINT_FIELD_TYPES[_ts_field] = {"tailscale"}
# Dial fields exist on every endpoint except openvpn-server,
# which only listens (its bind/routing-mark/tcp options below
# are listen options and exist there too).
for _dial_field in ("domain_resolver", "connect_timeout",
                    "network_strategy", "inet4_bind_address",
                    "inet6_bind_address", "bind_address_no_port",
                    "network_type", "fallback_network_type",
                    "fallback_delay"):
    _ENDPOINT_FIELD_TYPES[_dial_field] = _ENDPOINT_TYPES - {
        "openvpn-server"}
_SERVICE_TYPES = {"api", "derp", "resolved", "ssm-api",
                  "hysteria-realm", "oom-killer", "usbip-client",
                  "usbip-server"}
_SERVICE_LISTEN_TYPES = {"api", "derp", "resolved", "ssm-api",
                         "hysteria-realm", "usbip-server"}
_SERVICE_FIELD_TYPES = {
    "listen": _SERVICE_LISTEN_TYPES,
    "listen_port": _SERVICE_LISTEN_TYPES,
    "udp_timeout": _SERVICE_LISTEN_TYPES,
    "tls": {"api", "derp", "ssm-api", "hysteria-realm"},
    "secret": {"api"},
    "access_control_allow_origin": {"api"},
    "access_control_allow_private_network": {"api"},
    "dashboard": {"api"},
    "servers": {"ssm-api"},
    "cache_path": {"ssm-api"},
    "users": {"hysteria-realm"},
    "idle_timeout": {"hysteria-realm"},
    "keep_alive_period": {"hysteria-realm"},
    "max_concurrent_streams": {"hysteria-realm"},
    "stream_receive_window": {"hysteria-realm"},
    "connection_receive_window": {"hysteria-realm"},
    "provider": {"usbip-server"},
    "devices": {"usbip-client", "usbip-server"},
    "server": {"usbip-client"},
    "server_port": {"usbip-client"},
    "memory_limit": {"oom-killer"},
    "safety_margin": {"oom-killer"},
    "min_interval": {"oom-killer"},
    "max_interval": {"oom-killer"},
}
for _derp_field in ("config_path", "verify_client_endpoint",
                    "verify_client_url", "home", "mesh_with",
                    "mesh_psk", "mesh_psk_file", "stun"):
    _SERVICE_FIELD_TYPES[_derp_field] = {"derp"}
# Listen/dial options exist on every service except oom-killer,
# which neither listens nor dials.
for _opt_field in ("detour", "bind_interface", "routing_mark",
                   "tcp_fast_open", "udp_fragment", "reuse_addr",
                   "netns", "tcp_multi_path",
                   "disable_tcp_keep_alive", "tcp_keep_alive",
                   "tcp_keep_alive_interval"):
    _SERVICE_FIELD_TYPES[_opt_field] = _SERVICE_TYPES - {
        "oom-killer"}
# Dial fields exist only on usbip-client, the one service that
# dials its server.
for _dial_field in ("domain_resolver", "connect_timeout",
                    "network_strategy", "inet4_bind_address",
                    "inet6_bind_address", "bind_address_no_port",
                    "network_type", "fallback_network_type",
                    "fallback_delay"):
    _SERVICE_FIELD_TYPES[_dial_field] = {"usbip-client"}


def _check_field_wrong_type(ctx, item, p, t, types, table, code):
    if t not in types:
        return
    for field, owners in table.items():
        if field in item and t not in owners \
                and _wrong_side_present(item[field]):
            _deep_add(ctx, code, f"{p}.{field}", field=field,
                      value=t)


def _deep_endpoints_services(ctx, endpoints, services, S):
    for i, ep in enumerate(endpoints):
        p = f"endpoints[{i}]"
        t = str(ep.get("type", "")).lower()
        _check_field_wrong_type(ctx, ep, p, t, _ENDPOINT_TYPES,
                                _ENDPOINT_FIELD_TYPES,
                                "endpoint/field-wrong-type")
        if t and t not in _KNOWN_ENDPOINT:
            _deep_add(ctx, "endpoint/unknown-type", f"{p}.type", value=t)
        if t in _BETA_ONLY_ENDPOINT:
            _deep_add(ctx, "endpoint/beta-only-type", f"{p}.type", value=t)
        if t == "wireguard":
            if not ep.get("address"):
                _deep_add(ctx, "endpoint/wireguard-address-required",
                          f"{p}.address")
            for entry in _as_list(ep.get("address")):
                if not _cidr_ok(entry):
                    _deep_add(ctx, "endpoint/wireguard-address-invalid",
                              f"{p}.address", value=entry)
            if not ep.get("private_key"):
                _deep_add(ctx, "endpoint/wireguard-private-key-required",
                          f"{p}.private_key")
            elif not _b64_32(ep["private_key"], "std-padded"):
                _deep_add(ctx, "endpoint/wireguard-key-malformed",
                          f"{p}.private_key")
            port = ep.get("listen_port")
            if port is not None and not _port_ok(port):
                _deep_add(ctx, "endpoint/wireguard-listen-port-invalid",
                          f"{p}.listen_port", value=port)
            if port is not None and ep.get("detour"):
                _deep_add(ctx, "endpoint/wireguard-listen-detour-conflict", p)
            mtu = ep.get("mtu")
            if mtu is not None and (not _is_int(mtu)
                                    or not 576 <= mtu <= 9000):
                _deep_add(ctx, "endpoint/wireguard-mtu-absurd", f"{p}.mtu",
                          value=mtu)
            peers = _dicts(ep.get("peers"))
            if not peers:
                _deep_add(ctx, "endpoint/wireguard-peers-empty", f"{p}.peers")
            for j, peer in enumerate(peers):
                pp = f"{p}.peers[{j}]"
                if not peer.get("public_key"):
                    _deep_add(ctx,
                              "endpoint/wireguard-peer-public-key-required",
                              f"{pp}.public_key")
                elif not _b64_32(peer["public_key"], "std-padded"):
                    _deep_add(ctx, "endpoint/wireguard-key-malformed",
                              f"{pp}.public_key")
                if peer.get("pre_shared_key") and not _b64_32(
                        peer["pre_shared_key"], "std-padded"):
                    _deep_add(ctx, "endpoint/wireguard-key-malformed",
                              f"{pp}.pre_shared_key")
                if not peer.get("allowed_ips"):
                    _deep_add(ctx,
                              "endpoint/wireguard-peer-allowed-ips-required",
                              f"{pp}.allowed_ips")
                for entry in _as_list(peer.get("allowed_ips")):
                    if not _cidr_ok(entry):
                        _deep_add(ctx,
                                  "endpoint/wireguard-allowed-ips-invalid",
                                  f"{pp}.allowed_ips", value=entry)
                pport = peer.get("port")
                if pport is not None and not _port_ok(pport):
                    _deep_add(ctx, "endpoint/wireguard-peer-port-invalid",
                              f"{pp}.port", value=pport)
                keep = peer.get("persistent_keepalive_interval")
                if keep is not None and (not _is_int(keep)
                                         or not 0 <= keep <= 65535):
                    _deep_add(ctx, "endpoint/wireguard-keepalive-invalid",
                              f"{pp}.persistent_keepalive_interval",
                              value=keep)
                reserved = peer.get("reserved")
                if reserved is not None:
                    vals = _as_list(reserved)
                    if len(vals) != 3 or any(
                            not _is_int(v) or not 0 <= v <= 255
                            for v in vals):
                        _deep_add(ctx, "endpoint/wireguard-reserved-invalid",
                                  f"{pp}.reserved", value=reserved)
        if t == "tailscale":
            if ep.get("auth_key"):
                _deep_add(ctx, "endpoint/tailscale-auth-key-plaintext",
                          f"{p}.auth_key")
            url = _scalar_str(ep.get("control_url"))
            if url and not url.startswith("https://"):
                _deep_add(ctx, "endpoint/tailscale-control-url-not-https",
                          f"{p}.control_url", value=url)
            host = ep.get("hostname")
            if host and not re.fullmatch(
                    r"[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?", str(host)):
                _deep_add(ctx, "endpoint/tailscale-hostname-invalid",
                          f"{p}.hostname", value=host)
            for entry in _as_list(ep.get("advertise_routes")):
                if not _cidr_ok(entry):
                    _deep_add(ctx,
                              "endpoint/tailscale-advertise-routes-invalid",
                              f"{p}.advertise_routes", value=entry)
            if not ep.get("state_directory") and not ep.get("ephemeral"):
                _deep_add(ctx, "endpoint/tailscale-state-directory-missing",
                          p)
            ut = ep.get("udp_timeout")
            if ut is not None and (_dur(ut) is None or _dur(ut) <= 0):
                _deep_add(ctx, "endpoint/tailscale-udp-timeout-invalid",
                          f"{p}.udp_timeout", value=ut)
            port = ep.get("listen_port")
            if port is not None and not _port_ok(port):
                _deep_add(ctx, "endpoint/tailscale-listen-port-invalid",
                          f"{p}.listen_port", value=port)
            ssh = ep.get("ssh_server") if isinstance(
                ep.get("ssh_server"), dict) else {}
            if ssh.get("enabled") is True:
                _deep_add(ctx, "endpoint/tailscale-ssh-server-enabled",
                          f"{p}.ssh_server")
            if ep.get("exit_node_allow_lan_access"):
                _deep_add(ctx, "endpoint/tailscale-exit-node-allow-lan", p)
        if t in ("openvpn-client", "openvpn-server"):
            _deep_openvpn(ctx, ep, p, t)
        if t == "openconnect":
            flavor = ep.get("flavor")
            if flavor and str(flavor) not in (
                    "anyconnect", "gp", "fortinet", "f5", "pulse",
                    "nc"):
                _deep_add(ctx, "endpoint/openconnect-flavor-unknown",
                          f"{p}.flavor", value=flavor)
            server = _scalar_str(ep.get("server"))
            if not server:
                _deep_add(ctx, "endpoint/openconnect-server-required",
                          f"{p}.server")
            else:
                # The https:// scheme is added when omitted (official
                # docs; kernel-verified), so only an explicit
                # non-HTTPS scheme is wrong.  User information,
                # queries and fragments are rejected at startup.
                scheme, sep, rest = server.partition("://")
                if sep and scheme.lower() != "https":
                    _deep_add(
                        ctx, "endpoint/openconnect-server-not-https",
                        f"{p}.server", value=server)
                authority = (rest if sep else server).split("/", 1)[0]
                if "@" in authority or "?" in server or "#" in server:
                    _deep_add(ctx, "endpoint/openconnect-server-url-parts",
                              f"{p}.server", value=server)
            token = ep.get("token")
            if isinstance(token, dict):
                tmode = token.get("mode")
                if not tmode:
                    _deep_add(ctx,
                              "endpoint/openconnect-token-mode-required",
                              f"{p}.token.mode")
                elif str(tmode) not in ("totp", "hotp", "stoken", "oidc"):
                    _deep_add(ctx,
                              "endpoint/openconnect-token-mode-unknown",
                              f"{p}.token.mode", value=tmode)
                if token.get("secret") and token.get("secret_path"):
                    _deep_add(ctx,
                              "endpoint/openconnect-token-secret-conflict",
                              f"{p}.token")
                elif not token.get("secret") \
                        and not token.get("secret_path"):
                    _deep_add(ctx,
                              "endpoint/openconnect-token-secret-required",
                              f"{p}.token.secret")
    for i, svc in enumerate(services):
        p = f"services[{i}]"
        t = str(svc.get("type", "")).lower()
        _check_field_wrong_type(ctx, svc, p, t, _SERVICE_TYPES,
                                _SERVICE_FIELD_TYPES,
                                "service/field-wrong-type")
        if t in ("ccm", "ocm"):
            # Removed in sing-box 1.14.10 (release notes; the kernel
            # rejects the config with an explicit removed message).
            _deep_add(ctx, "service/removed-type", f"{p}.type", value=t)
        elif t and t not in _KNOWN_SERVICE:
            _deep_add(ctx, "service/unknown-type", f"{p}.type", value=t)
        if t == "api":
            if _exposed(svc):
                _deep_add(ctx, "service/api-exposed", f"{p}.listen")
            if not svc.get("secret"):
                _deep_add(ctx, "service/api-no-secret", f"{p}.secret")
            origins = [str(o) for o in _as_list(
                svc.get("access_control_allow_origin"))]
            if "*" in origins:
                _deep_add(ctx, "service/api-cors-wildcard",
                          f"{p}.access_control_allow_origin")
            dash = svc.get("dashboard") if isinstance(
                svc.get("dashboard"), dict) else {}
            interval = dash.get("update_interval")
            if interval is not None and (_dur(interval) is None
                                         or _dur(interval) <= 0):
                _deep_add(ctx,
                          "service/api-dashboard-update-interval-invalid",
                          f"{p}.dashboard.update_interval", value=interval)
        if t == "derp":
            if not svc.get("config_path"):
                _deep_add(ctx, "service/derp-config-path-required",
                          f"{p}.config_path")
            verify_eps = [str(v) for v in _as_list(
                svc.get("verify_client_endpoint"))]
            for entry in verify_eps:
                if entry not in S["endpoint_by_tag"]:
                    _deep_add(ctx, "service/derp-verify-endpoint-undefined",
                              f"{p}.verify_client_endpoint", value=entry)
            verify_urls = [str(v) for v in _as_list(
                svc.get("verify_client_url"))]
            for entry in verify_urls:
                if not entry.startswith("https://"):
                    _deep_add(ctx, "service/derp-verify-url-not-https",
                              f"{p}.verify_client_url", value=entry)
            if not verify_eps and not verify_urls:
                _deep_add(ctx, "service/derp-no-verify", p)
            for j, peer in enumerate(_dicts(svc.get("mesh_with"))):
                if not peer.get("server") or peer.get("server_port") is None:
                    _deep_add(ctx, "service/derp-mesh-server-required",
                              f"{p}.mesh_with[{j}]")
            stun = svc.get("stun") if isinstance(svc.get("stun"), dict) else {}
            sport = stun.get("listen_port")
            if sport is not None and not _port_ok(sport):
                _deep_add(ctx, "service/derp-stun-port-invalid",
                          f"{p}.stun.listen_port", value=sport)
            if svc.get("mesh_psk") and svc.get("mesh_psk_file"):
                _deep_add(ctx, "service/derp-mesh-psk-conflict", p)
        if t == "ssm-api":
            if _exposed(svc):
                _deep_add(ctx, "service/ssm-api-exposed", f"{p}.listen")
            servers = svc.get("servers")
            if not isinstance(servers, dict) or not servers:
                _deep_add(ctx, "service/ssm-api-servers-empty",
                          f"{p}.servers")
            else:
                for _path, tag in servers.items():
                    inbound = S["inbound_by_tag"].get(str(tag))
                    if inbound is None:
                        _deep_add(ctx, "service/ssm-api-server-undefined",
                                  f"{p}.servers", value=tag)
                    elif inbound.get("managed") is not True:
                        _deep_add(ctx, "service/ssm-api-not-managed",
                                  f"{p}.servers", value=tag)
        if t == "resolved":
            _deep_add(ctx, "service/resolved-listen", p)
        if t == "hysteria-realm":
            users = _dicts(svc.get("users"))
            if not users:
                _deep_add(ctx, "service/hysteria-realm-users-required",
                          f"{p}.users")
            for j, user in enumerate(users):
                if not (user.get("name") or user.get("username")):
                    _deep_add(
                        ctx,
                        "service/hysteria-realm-user-name-required",
                        f"{p}.users[{j}].name")
                if not user.get("token"):
                    _deep_add(
                        ctx,
                        "service/hysteria-realm-user-token-required",
                        f"{p}.users[{j}].token")
        if t == "usbip-server":
            provider = svc.get("provider")
            if provider and str(provider) not in ("default", "dynamic"):
                _deep_add(ctx, "service/usbip-server-provider-unknown",
                          f"{p}.provider", value=provider)
            elif str(provider) == "dynamic":
                if svc.get("devices") is not None:
                    _deep_add(ctx, "service/usbip-server-dynamic-devices",
                              f"{p}.devices")
            elif not _dicts(svc.get("devices")):
                _deep_add(ctx, "service/usbip-server-devices-required",
                          f"{p}.devices")
            _usbip_device_matches(
                ctx, svc, p, "service/usbip-server-device-match-empty",
                empty_always=True)
            if _exposed(svc):
                _deep_add(ctx, "service/usbip-server-exposed",
                          f"{p}.listen")
            port = svc.get("listen_port")
            if port is not None and port != 0 and not _port_ok(port):
                _deep_add(ctx, "service/usbip-server-listen-port-invalid",
                          f"{p}.listen_port", value=port)
            detour = _scalar_str(svc.get("detour"))
            if detour and detour not in S["inbound_by_tag"]:
                _deep_add(ctx, "service/usbip-server-detour-undefined",
                          f"{p}.detour", value=detour)
        if t == "usbip-client":
            _usbip_device_matches(
                ctx, svc, p, "service/usbip-client-device-match-empty",
                empty_always=False)
            port = svc.get("server_port")
            if port is not None and port != 0 and not _port_ok(port):
                _deep_add(ctx, "service/usbip-client-server-port-invalid",
                          f"{p}.server_port", value=port)
        if t == "oom-killer":
            if any(str(other.get("type", "")).lower() == "oom-killer"
                   for other in services[:i]):
                _deep_add(ctx, "service/oom-killer-duplicate", p)
            limit = svc.get("memory_limit")
            limit_bytes = _memory_bytes(limit) if limit is not None else None
            if limit is not None and limit_bytes is None:
                _deep_add(ctx, "service/oom-killer-memory-limit-invalid",
                          f"{p}.memory_limit", value=limit)
            elif limit_bytes is not None and limit_bytes != 0 \
                    and limit_bytes < 1000 ** 2:
                _deep_add(ctx, "service/oom-killer-memory-limit-tiny",
                          f"{p}.memory_limit", value=limit)
            margin = svc.get("safety_margin")
            margin_bytes = _memory_bytes(margin) if margin is not None else None
            if margin is not None and margin_bytes is None:
                _deep_add(ctx, "service/oom-killer-safety-margin-invalid",
                          f"{p}.safety_margin", value=margin)
            if limit_bytes and margin_bytes is not None \
                    and margin_bytes >= limit_bytes > 0:
                _deep_add(ctx, "service/oom-killer-margin-exceeds-limit",
                          f"{p}.safety_margin", value=margin)
            intervals = {}
            for key in ("min_interval", "max_interval"):
                raw = svc.get(key)
                if raw is None:
                    continue
                # Durations must be strings; a bare number is
                # rejected by the kernel decoder, as are negatives.
                seconds = _dur(raw) if isinstance(raw, str) else None
                if seconds is None or seconds < 0:
                    _deep_add(ctx, "service/oom-killer-interval-invalid",
                              f"{p}.{key}", value=raw)
                elif seconds > 0:
                    intervals[key] = seconds
            if intervals.get("min_interval", 0) \
                    > intervals.get("max_interval", float("inf")):
                _deep_add(ctx, "service/oom-killer-interval-order",
                          f"{p}.min_interval",
                          value=svc.get("min_interval"))


def _prefix_family(value):
    """4/6 for a CIDR prefix string (the '/' is required), else None."""
    text = str(value)
    if "/" not in text:
        return None
    try:
        return ipaddress.ip_network(text, strict=False).version
    except ValueError:
        return None


def _deep_openvpn(ctx, ep, p, t):
    """OpenVPN client/server endpoint internals (v0.52.0).

    Semantics from the official openvpn-client/openvpn-server pages;
    every error shape was A/B-tested against the official sing-box
    1.14.10 kernel check (rejected at startup), warn shapes load but
    cannot work / are silently ignored.  Field-name drift across
    versions is accepted either way (remote/remote_address,
    compression/compress) so a newer valid config stays quiet.
    """
    client = t == "openvpn-client"
    mode = ep.get("mode")
    if mode and str(mode) not in ("tls", "static_key"):
        _deep_add(ctx, "endpoint/openvpn-mode-unknown",
                  f"{p}.mode", value=mode)
        mode = "unknown"  # skip mode-dependent checks, no cascade
    static = str(mode) == "static_key"
    network = ep.get("network")
    if network and str(network) not in ("udp", "tcp"):
        _deep_add(ctx, "endpoint/openvpn-network-unknown",
                  f"{p}.network", value=network)
    topology = ep.get("topology")
    if topology and str(topology) not in ("subnet", "p2p", "net30"):
        _deep_add(ctx, "endpoint/openvpn-topology-unknown",
                  f"{p}.topology", value=topology)
    for key in ("compression", "compress"):
        comp = ep.get(key)
        if comp and str(comp) not in (
                "none", "no", "lz4", "lz4-v2", "stub", "stub-v2",
                "disabled", "off"):
            _deep_add(ctx, "endpoint/openvpn-compression-unknown",
                      f"{p}.{key}", value=comp)
    addresses = _as_list(ep.get("address"))
    families = []
    for entry in addresses:
        family = _prefix_family(entry)
        if family is None:
            _deep_add(ctx, "endpoint/openvpn-address-invalid",
                      f"{p}.address", value=entry)
        else:
            families.append(family)
    tls = ep.get("tls") if isinstance(ep.get("tls"), dict) else None
    if static:
        if ep.get("static_key") and ep.get("static_key_path"):
            _deep_add(ctx, "endpoint/openvpn-static-key-conflict", p)
        elif not ep.get("static_key") and not ep.get("static_key_path"):
            _deep_add(ctx, "endpoint/openvpn-static-key-required",
                      f"{p}.static_key_path")
        direction = ep.get("key_direction")
        if direction and str(direction) not in ("server", "client"):
            _deep_add(ctx, "endpoint/openvpn-key-direction-unknown",
                      f"{p}.key_direction", value=direction)
        if tls:
            _deep_add(ctx, "endpoint/openvpn-tls-in-static-key",
                      f"{p}.tls")
    if client:
        if not ep.get("server") and not ep.get("servers"):
            _deep_add(ctx, "endpoint/openvpn-server-required",
                      f"{p}.server")
        if ep.get("server") and ep.get("servers"):
            _deep_add(ctx, "endpoint/openvpn-server-servers-conflict", p)
        if ep.get("server") and not _port_ok(ep.get("server_port")):
            _deep_add(ctx, "endpoint/openvpn-server-port-required",
                      f"{p}.server_port", value=ep.get("server_port"))
        for j, entry in enumerate(_dicts(ep.get("servers"))):
            if not entry.get("server") \
                    or not _port_ok(entry.get("server_port")):
                _deep_add(ctx, "endpoint/openvpn-servers-entry-invalid",
                          f"{p}.servers[{j}]")
            entry_network = entry.get("network")
            if entry_network and str(entry_network) not in ("udp", "tcp"):
                _deep_add(ctx, "endpoint/openvpn-network-unknown",
                          f"{p}.servers[{j}].network",
                          value=entry_network)
        auth_retry = ep.get("auth_retry")
        if auth_retry and str(auth_retry) not in (
                "none", "nointeract", "interact"):
            _deep_add(ctx, "endpoint/openvpn-auth-retry-unknown",
                      f"{p}.auth_retry", value=auth_retry)
        if static:
            if not addresses:
                _deep_add(ctx,
                          "endpoint/openvpn-static-address-required",
                          f"{p}.address")
            if 4 in families and not ep.get("peer_address"):
                _deep_add(
                    ctx, "endpoint/openvpn-static-peer-address-required",
                    f"{p}.peer_address")
            if 6 in families and not ep.get("peer_address_ipv6"):
                _deep_add(
                    ctx, "endpoint/openvpn-static-peer-address-required",
                    f"{p}.peer_address_ipv6")
            if ep.get("username") or ep.get("password"):
                _deep_add(
                    ctx, "endpoint/openvpn-static-username-unsupported", p)
        elif mode is None or str(mode) == "tls":
            if not tls:
                _deep_add(ctx, "endpoint/openvpn-tls-required",
                          f"{p}.tls")
            elif not any(tls.get(k) for k in (
                    "certificate", "certificate_path", "peer_fingerprint",
                    "certificate_authority", "certificate_authority_path",
                    "certificate_provider")):
                _deep_add(ctx, "endpoint/openvpn-tls-ca-required",
                          f"{p}.tls")
            if ep.get("cipher"):
                _deep_add(ctx, "endpoint/openvpn-cipher-in-tls-mode",
                          f"{p}.cipher", value=ep.get("cipher"))
            if bool(ep.get("username")) != bool(ep.get("password")):
                _deep_add(
                    ctx, "endpoint/openvpn-username-password-incomplete", p)
    else:
        if not addresses:
            _deep_add(ctx, "endpoint/openvpn-server-address-required",
                      f"{p}.address")
        if families.count(4) > 1 or families.count(6) > 1:
            _deep_add(ctx, "endpoint/openvpn-address-multiple-pools",
                      f"{p}.address")
        users = _dicts(ep.get("users"))
        push = ep.get("push") if isinstance(ep.get("push"), dict) else {}
        if static:
            if users:
                _deep_add(ctx, "endpoint/openvpn-users-in-static-key",
                          f"{p}.users")
            if push:
                _deep_add(ctx, "endpoint/openvpn-push-in-static-key",
                          f"{p}.push")
            if 4 in families and not ep.get("peer_address"):
                _deep_add(
                    ctx, "endpoint/openvpn-static-peer-address-required",
                    f"{p}.peer_address")
            if 6 in families and not ep.get("peer_address_ipv6"):
                _deep_add(
                    ctx, "endpoint/openvpn-static-peer-address-required",
                    f"{p}.peer_address_ipv6")
            if str(network or "udp") != "tcp" and (
                    not (ep.get("remote") or ep.get("remote_address"))
                    or not _port_ok(ep.get("remote_port"))):
                _deep_add(ctx, "endpoint/openvpn-static-remote-required",
                          f"{p}.remote")
            max_clients = ep.get("max_clients")
            if _is_int(max_clients) and max_clients > 1:
                _deep_add(ctx, "endpoint/openvpn-max-clients-static-key",
                          f"{p}.max_clients", value=max_clients)
        elif mode is None or str(mode) == "tls":
            tls = tls or {}
            if not tls.get("certificate_provider"):
                if not tls.get("certificate") \
                        and not tls.get("certificate_path"):
                    _deep_add(
                        ctx,
                        "endpoint/openvpn-server-tls-certificate-required",
                        f"{p}.tls.certificate_path")
                if not tls.get("key") and not tls.get("key_path"):
                    _deep_add(
                        ctx, "endpoint/openvpn-server-tls-key-required",
                        f"{p}.tls.key_path")
            if (tls.get("certificate") and tls.get("certificate_path")) \
                    or (tls.get("key") and tls.get("key_path")):
                _deep_add(
                    ctx, "endpoint/openvpn-server-tls-material-conflict",
                    f"{p}.tls")
            verify = tls.get("verify_client_certificate")
            if verify and str(verify) not in (
                    "require", "optional", "none"):
                _deep_add(
                    ctx,
                    "endpoint/openvpn-verify-client-certificate-unknown",
                    f"{p}.tls.verify_client_certificate", value=verify)
            for j, user in enumerate(users):
                if not user.get("username") or not user.get("password"):
                    _deep_add(
                        ctx,
                        "endpoint/openvpn-user-credentials-incomplete",
                        f"{p}.users[{j}]")
        for entry in _as_list(push.get("routes")):
            if _prefix_family(entry) is None:
                _deep_add(ctx, "endpoint/openvpn-push-routes-invalid",
                          f"{p}.push.routes", value=entry)
        for entry in _as_list(push.get("dns")):
            try:
                ipaddress.ip_address(str(entry))
            except ValueError:
                _deep_add(ctx, "endpoint/openvpn-push-dns-invalid",
                          f"{p}.push.dns", value=entry)


def _deep_experimental(ctx, cfg, dns_servers, S):
    exp = cfg.get("experimental") if isinstance(
        cfg.get("experimental"), dict) else {}
    cache = exp.get("cache_file") if isinstance(
        exp.get("cache_file"), dict) else {}
    has_fakeip = any(str(s.get("type", "")).lower() == "fakeip"
                     or "fakeip" in str(s.get("address", ""))
                     for s in dns_servers)
    if cache.get("store_fakeip") and not has_fakeip:
        _deep_add(ctx, "experimental/cache-store-fakeip-without-fakeip",
                  "experimental.cache_file.store_fakeip")
    if cache and cache.get("enabled") is not True and any(
            k in cache for k in ("path", "cache_id", "store_fakeip",
                                 "store_dns", "store_rdrc", "rdrc_timeout")):
        _deep_add(ctx, "experimental/cache-disabled-with-fields",
                  "experimental.cache_file")
    if cache.get("store_rdrc"):
        _deep_add(ctx, "experimental/cache-store-rdrc-deprecated",
                  "experimental.cache_file.store_rdrc")
    clash = exp.get("clash_api") if isinstance(
        exp.get("clash_api"), dict) else {}
    controller = clash.get("external_controller")
    if controller:
        host, _, port = str(controller).rpartition(":")
        if not host or not is_ascii_digits(port) or not 1 <= int(port) <= 65535:
            _deep_add(ctx, "experimental/clash-controller-invalid",
                      "experimental.clash_api.external_controller",
                      value=controller)
    secret = clash.get("secret")
    if secret and (len(str(secret)) < 8 or str(secret).lower() in (
            "password", "secret", "123456", "12345678", "changeme")):
        _deep_add(ctx, "experimental/clash-secret-weak",
                  "experimental.clash_api.secret")
    if clash.get("access_control_allow_private_network"):
        _deep_add(ctx, "experimental/clash-cors-private-network",
                  "experimental.clash_api.access_control_allow_private_network")
    ui_url = clash.get("external_ui_download_url")
    if ui_url and not str(ui_url).startswith("https://"):
        _deep_add(ctx, "experimental/clash-ui-download-not-https",
                  "experimental.clash_api.external_ui_download_url",
                  value=ui_url)
    if any(k in clash for k in ("store_mode", "store_selected",
                                "store_fakeip", "cache_file", "cache_id")):
        _deep_add(ctx, "experimental/clash-legacy-cache-fields",
                  "experimental.clash_api")
    v2ray = exp.get("v2ray_api") if isinstance(
        exp.get("v2ray_api"), dict) else {}
    listen = _scalar_str(v2ray.get("listen"))
    if listen and listen.rpartition(":")[0] in ("0.0.0.0", "::", "[::]"):
        _deep_add(ctx, "experimental/v2ray-api-exposed",
                  "experimental.v2ray_api.listen")
    stats = v2ray.get("stats") if isinstance(v2ray.get("stats"), dict) else {}
    for key, known in (("inbounds", S["inbound_tags"]),
                       ("outbounds", S["outbound_tags"])):
        for entry in _as_list(stats.get(key)):
            if str(entry) not in known:
                _deep_add(ctx, "experimental/v2ray-stats-ref-undefined",
                          f"experimental.v2ray_api.stats.{key}", value=entry)
    log = cfg.get("log") if isinstance(cfg.get("log"), dict) else {}
    level = log.get("level")
    if level and str(level) not in (
            "trace", "debug", "info", "warn", "warning", "error",
            "fatal", "panic"):
        _deep_add(ctx, "log/level-unknown", "log.level", value=level)
    output = _scalar_str(log.get("output"))
    if output and is_temp_path(output):
        _deep_add(ctx, "log/output-in-temp", "log.output", value=output)
    ntp = cfg.get("ntp") if isinstance(cfg.get("ntp"), dict) else {}
    if ntp.get("enabled") is True:
        if not ntp.get("server"):
            _deep_add(ctx, "ntp/server-required", "ntp.server")
        port = ntp.get("server_port")
        if port is not None and not _port_ok(port):
            _deep_add(ctx, "ntp/server-port-invalid", "ntp.server_port",
                      value=port)
        interval = ntp.get("interval")
        if interval is not None and (_dur(interval) is None
                                     or _dur(interval) <= 0):
            _deep_add(ctx, "ntp/interval-invalid", "ntp.interval",
                      value=interval)
        detour = _scalar_str(ntp.get("detour"))
        if detour and detour not in S["outbound_tags"]:
            _deep_add(ctx, "ntp/detour-undefined", "ntp.detour", value=detour)
        if ntp.get("write_to_system"):
            _deep_add(ctx, "ntp/write-to-system", "ntp.write_to_system")
    for i, prov in enumerate(_dicts(cfg.get("certificate_providers"))):
        p = f"certificate_providers[{i}]"
        t_raw = str(prov.get("type", ""))
        t = t_raw.lower()
        if t_raw and t_raw not in ("acme", "cloudflare-origin-ca",
                                   "tailscale"):
            _deep_add(ctx, "certificate/provider-type-unknown", f"{p}.type",
                      value=t_raw)
        if t == "acme":
            if not prov.get("domain"):
                _deep_add(ctx, "certificate/acme-domain-required",
                          f"{p}.domain")
            if not prov.get("email"):
                _deep_add(ctx, "certificate/acme-email-missing", f"{p}.email")
        if t == "cloudflare-origin-ca":
            if not prov.get("domain"):
                _deep_add(ctx, "certificate/cloudflare-domain-required",
                          f"{p}.domain")
            if prov.get("api_token") and prov.get("origin_ca_key"):
                _deep_add(ctx, "certificate/cloudflare-token-conflict", p)
            if not prov.get("api_token") and not prov.get("origin_ca_key"):
                _deep_add(ctx, "certificate/cloudflare-no-credential", p)
            rt = prov.get("request_type")
            if rt and str(rt) not in ("origin-rsa", "origin-ecc"):
                _deep_add(ctx, "certificate/cloudflare-request-type-unknown",
                          f"{p}.request_type", value=rt)
            validity = prov.get("requested_validity")
            if validity is not None and validity not in (
                    7, 30, 90, 365, 730, 1095, 5475):
                _deep_add(ctx, "certificate/cloudflare-validity-unknown",
                          f"{p}.requested_validity", value=validity)
        if t == "tailscale":
            ep = _scalar_str(prov.get("endpoint"))
            if ep and ep not in S["endpoint_by_tag"]:
                _deep_add(ctx, "certificate/tailscale-endpoint-undefined",
                          f"{p}.endpoint", value=ep)
        client = _scalar_str(prov.get("http_client"))
        if client and client not in S["http_client_tags"]:
            _deep_add(ctx, "certificate/http-client-undefined",
                      f"{p}.http_client", value=client)


def _referenced_tags(cfg):
    """All string values anywhere that could reference a tag."""
    refs = set()
    stack = [cfg]
    seen = set()
    budget = 200000
    while stack and budget > 0:
        budget -= 1
        node = stack.pop()
        if isinstance(node, (dict, list)):
            if id(node) in seen:  # cyclic library input must not hang
                continue
            seen.add(id(node))
        if isinstance(node, dict):
            for key, value in node.items():
                if key != "tag":
                    stack.append(value)
        elif isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, str):
            refs.add(node)
    return refs


def _deep_unused(ctx, cfg, outbounds, dns_servers, rule_sets, route, dns, S):
    refs = _referenced_tags(cfg)
    final = _scalar_str(route.get("final"))
    for i, ob in enumerate(outbounds):
        tag = _scalar_str(ob.get("tag"))
        t = str(ob.get("type", "")).lower()
        # servers legitimately have unused-looking outbounds; only flag
        # when the config routes at all
        if tag and tag not in refs and tag != final and route.get("rules"):
            _deep_add(ctx, "config/unused-outbound", f"outbounds[{i}]",
                      tag=tag)
    dns_final = _scalar_str(dns.get("final"))
    for i, srv in enumerate(dns_servers):
        tag = _scalar_str(srv.get("tag"))
        if tag and tag not in refs and tag != dns_final and dns.get("rules"):
            _deep_add(ctx, "config/unused-dns-server", f"dns.servers[{i}]",
                      tag=tag)
    for i, rs in enumerate(rule_sets):
        tag = _scalar_str(rs.get("tag"))
        if tag and tag not in refs:
            _deep_add(ctx, "config/unused-rule-set", f"route.rule_set[{i}]",
                      tag=tag)


def _check_community(ctx: _Context, cfg: dict[str, Any]) -> None:
    """Community-pitfall checks (community_checks.py)."""
    from .community_checks import DEFS, singbox_extra

    sev = {"error": Severity.ERROR, "warn": Severity.WARN,
           "info": Severity.INFO}
    for code, path, detail in singbox_extra(cfg):
        severity, _t, _zt, problem, _zp, fix, _zf, _ex = DEFS[code]
        message = problem + (f" ({detail})" if detail else "")
        ctx.add(sev[severity], code, message, path, fix)


def _check_hardening(ctx: _Context, cfg: dict[str, Any]) -> None:
    """Anti-leak / protocol-robustness checks (hardening.py)."""
    from .hardening import DEFS, singbox_extra

    sev = {"error": Severity.ERROR, "warn": Severity.WARN,
           "info": Severity.INFO}
    for code, path, detail in singbox_extra(cfg):
        severity, _t, _zt, problem, _zp, fix, _zf, _ex = DEFS[code]
        message = problem + (f" ({detail})" if detail else "")
        ctx.add(sev[severity], code, message, path, fix)
