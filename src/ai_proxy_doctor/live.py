"""Opt-in LIVE verification for proxy configs (``ai-proxy-doctor live``).

The static audit (the default command) is offline and deterministic:
it infers problems from config logic alone.  This module is the
opposite trade-off, and therefore strictly opt-in: it produces
*network evidence* -- does the core binary accept the config, is the
node reachable, what egress IP is seen direct vs through the local
proxy inbound, which resolver answers, does the local DNS inbound
really hand out FakeIP addresses.

Privacy contract
----------------
* Nothing here runs unless the user explicitly invokes the ``live``
  subcommand.  The static command never touches the network.
* Before any probe, a disclosure lists exactly what will leave the
  machine (destinations, query names, SNI, URLs with secret-looking
  parts redacted in the printout).  Without ``--yes`` the user must
  confirm at a prompt; non-interactive runs without ``--yes`` abort
  before any network activity.  ``--yes`` itself is only honoured on
  a TTY, or when the user has explicitly set
  ``AI_PROXY_DOCTOR_ALLOW_LIVE=1`` in the environment: an AI agent
  driving this tool non-interactively cannot self-authorise probes
  by adding a flag (audit 2026-12-15 H2).
* No credentials are ever sent: node probes are a bare TCP connect
  (plus a TLS ClientHello where the config uses TLS), local proxy
  inbounds that require auth are skipped rather than authenticated
  to, and config contents (UUIDs, passwords, keys) are never put on
  the wire by this tool.
* Direct egress/DoH fetches resolve the endpoint name once,
  validate every address against the shared fetch policy
  (``generate.fetch_ip_allowed``) and connect to a validated IP
  only -- never a second resolution a rebinding answer could
  exploit; Host/TLS SNI keep the original hostname and redirects
  are never followed.  Private/loopback/ULA endpoints need the
  explicit ``--allow-private-endpoints`` opt-in (a LAN endpoint
  the user controls); link-local/cloud-metadata/CGNAT and other
  special-purpose ranges stay refused even then.  Node probes and
  the local proxy/DNS inbounds are the disclosed purpose of live
  mode and are not subject to that policy; egress *via* the local
  proxy intentionally lets the core resolve the name.
* Egress-IP lookup only happens with ``--egress`` / ``--egress-url``.
  DNS leak testing never uses third-party leak-test sites; the
  authoritative-server method needs a domain the user controls
  (``--dns-test-domain``), otherwise only a clearly-labelled limited
  DoH-vs-system comparison is done.
* Every operation has a timeout; failures become findings, never
  crashes or hangs.

Zero dependencies: standard library only.  All network/subprocess
operations go through :class:`LiveDeps` so tests can inject fakes
and run with no network at all.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import ntpath
import posixpath
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlsplit

from . import __version__
from .checks import Finding, Severity, sanitize_text
from .determinism import is_ascii_digits, is_loopback_ip
from .generate import fetch_ip_allowed, is_local_fetch_name, \
    normalize_fetch_host, resolve_fetch_ips

#: Default egress endpoint, used ONLY when the user passes --egress
#: (or supplies their own with --egress-url).  Cloudflare's
#: /cdn-cgi/trace is operated by a major network operator, returns
#: minimal key=value data (ip/loc), needs no account/cookies, and is
#: the same endpoint browsers/CDN debugging already use.  See
#: docs/LIVE-PRIVACY.md for operator/privacy analysis and how to
#: self-host.  ipify is kept only as a documented alternative via
#: --egress-url, not a default.
DEFAULT_EGRESS_URL = "https://1.1.1.1/cdn-cgi/trace"
EGRESS_FALLBACK_URLS = ("https://cloudflare.com/cdn-cgi/trace",)

#: Reference DoH resolvers for the limited comparison when the config
#: has no DoH endpoint of its own: Cloudflare (cloudflare-dns.com)
#: and Quad9 (dns.quad9.net, privacy-focused nonprofit).  Disclosed
#: before any query; the authoritative user-domain method remains
#: the gold standard.  See docs/LIVE-PRIVACY.md.
REFERENCE_DOH_URLS = ("https://cloudflare-dns.com/dns-query",
                      "https://dns.quad9.net/dns-query")

#: Spot-check domains for the FakeIP/routing check and the limited
#: DoH-vs-system comparison.  Chosen for low tracking: a government
#: portal (CN) and Wikimedia (nonprofit, foreign).  Overridable via
#: --cn-domain/--foreign-domain; always disclosed first.
DEFAULT_CN_DOMAIN = "www.gov.cn"
DEFAULT_FOREIGN_DOMAIN = "en.wikipedia.org"

LIVE_SECTIONS = ("binary", "node", "egress", "dns", "fakeip")

_USER_AGENT = f"ai-proxy-doctor/{__version__} live-check"
_MAX_BODY = 128 * 1024
_MAX_BINARY_OUTPUT = 1500


# --------------------------------------------------------------------------- #
# Options / plan / report
# --------------------------------------------------------------------------- #

@dataclass
class LiveOptions:
    timeout: float = 5.0
    egress: bool = False
    egress_url: str | None = None
    dns_test_domain: str | None = None
    cn_domain: str = DEFAULT_CN_DOMAIN
    foreign_domain: str = DEFAULT_FOREIGN_DOMAIN
    lang: str = "en"
    yes: bool = False
    strict: bool = False
    max_nodes: int = 20
    skip: frozenset[str] = frozenset()
    core_binary: str | None = None
    # Explicit LAN opt-in for direct egress/DoH endpoints; see the
    # module docstring.  Never enables metadata/link-local targets.
    allow_private_endpoints: bool = False

    def validate(self) -> str | None:
        """Return an error message, or None if the options are usable."""
        if not (0.1 <= self.timeout <= 60):
            return "--timeout must be between 0.1 and 60 seconds"
        if not (1 <= self.max_nodes <= 100):
            return "--max-nodes must be between 1 and 100"
        unknown = set(self.skip) - set(LIVE_SECTIONS)
        if unknown:
            return (f"unknown --skip section(s): {', '.join(sorted(unknown))} "
                    f"(choose from {', '.join(LIVE_SECTIONS)})")
        for name, domain in (("--dns-test-domain", self.dns_test_domain),
                             ("--cn-domain", self.cn_domain),
                             ("--foreign-domain", self.foreign_domain)):
            if domain is not None and not _valid_domain(domain):
                return f"{name} {domain!r} is not a valid domain name"
        if self.egress_url is not None:
            err = _validate_egress_url(
                self.egress_url,
                allow_private=self.allow_private_endpoints)
            if err:
                return err
        return None

    @property
    def effective_egress_url(self) -> str | None:
        if self.egress_url:
            return self.egress_url
        if self.egress:
            return DEFAULT_EGRESS_URL
        return None


@dataclass
class Node:
    name: str
    host: str
    port: int
    transport: str = "tcp"          # "tcp" | "udp"
    tls: bool = False
    sni: str = ""
    path: str = ""

    def to_dict(self) -> dict[str, Any]:
        # Node fields are config-derived (untrusted): sanitize and
        # cap before they reach JSON/disclosure (audit H3).
        return {"name": sanitize_text(self.name, limit=200),
                "host": sanitize_text(self.host, limit=200),
                "port": self.port,
                "transport": self.transport, "tls": self.tls,
                "sni": sanitize_text(self.sni, limit=200) or None,
                "path": sanitize_text(self.path, limit=200)}


@dataclass
class LocalProxy:
    kind: str                       # "mixed" | "http" | "socks"
    host: str
    port: int
    auth_required: bool = False
    path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "host": self.host, "port": self.port,
                "auth_required": self.auth_required, "path": self.path}


@dataclass
class DnsInbound:
    host: str
    port: int
    path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"host": self.host, "port": self.port, "path": self.path}


@dataclass
class DohEndpoint:
    url: str                        # full URL (may carry a secret path)
    via_proxy_hint: bool = False    # config says detour/fragment via proxy
    path: str = ""

    @property
    def display(self) -> str:
        """Redacted form safe for output: scheme://host[:port] + path note."""
        try:
            parts = urlsplit(self.url)
        except ValueError:
            return "<invalid URL from config, redacted>"
        host = parts.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        shown_port = _safe_port(parts)
        port = f":{shown_port}" if shown_port else ""
        path = parts.path or "/dns-query"
        shown = path if path in ("/dns-query", "/") else "/<path from config, redacted>"
        query = "?<query from config, values redacted>" if parts.query else ""
        return f"{parts.scheme}://{host}{port}{shown}{query}"

    def to_dict(self) -> dict[str, Any]:
        return {"endpoint": self.display,
                "via_proxy_hint": self.via_proxy_hint, "path": self.path}


@dataclass
class LivePlan:
    core: str
    source: str
    config_path: str | None
    options: LiveOptions
    nodes: list[Node] = field(default_factory=list)
    invalid_nodes: list[str] = field(default_factory=list)
    nodes_truncated: int = 0
    local_proxy: LocalProxy | None = None
    dns_inbound: DnsInbound | None = None
    fake_ranges: list[str] = field(default_factory=list)
    doh_endpoints: list[DohEndpoint] = field(default_factory=list)
    #: {"config_path": qname, "system": qname} when --dns-test-domain.
    dns_test_names: dict[str, str] | None = None
    disclosure: list[str] = field(default_factory=list)


@dataclass
class LiveCheck:
    id: str
    status: str                     # pass | fail | warn | skip
    findings: list[Finding] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "status": self.status, "data": self.data,
                "findings": [f.to_dict() for f in self.findings]}


@dataclass
class LiveReport:
    core: str
    source: str
    disclosure: list[str]
    checks: list[LiveCheck]

    @property
    def findings(self) -> list[Finding]:
        return [f for c in self.checks for f in c.findings]

    @property
    def counts(self) -> dict[str, int]:
        out = {"errors": 0, "warnings": 0, "info": 0}
        for f in self.findings:
            out[{"error": "errors", "warn": "warnings",
                 "info": "info"}[f.severity.value]] += 1
        return out

    @property
    def ok(self) -> bool:
        return self.counts["errors"] == 0

    def to_dict(self, lang: str = "en") -> dict[str, Any]:
        counts = self.counts
        rank = {Severity.ERROR: 0, Severity.WARN: 1, Severity.INFO: 2}
        ordered = sorted(self.findings,
                         key=lambda f: (rank[f.severity], f.code,
                                        f.path, f.message))
        next_actions, seen = [], set()
        for f in ordered:
            if f.severity is Severity.INFO:
                continue
            key = (f.code, f.path)
            if key in seen:
                continue
            seen.add(key)
            next_actions.append({
                "priority": len(next_actions) + 1, "code": f.code,
                "severity": f.severity.value, "path": f.path,
                "action": f.hint or f.title,
            })
            if len(next_actions) >= 10:
                break
        return {
            "schema_version": "1.0",
            "mode": "live",
            "tool": {"name": "ai-proxy-doctor", "version": __version__},
            "core": self.core,
            "ok": self.ok,
            "source": self.source,
            "disclosure": self.disclosure,
            "summary": {**counts, "next_actions": next_actions,
                        "checks": {c.id: c.status for c in self.checks}},
            "checks": [c.to_dict() for c in self.checks],
            "findings": [f.to_dict() for f in self.findings],
            "feedback_suggestions": feedback_suggestions(self.findings),
        }


#: Feedback loop (docs/ROADMAP-ROBUSTNESS.md): each live finding maps to
#: the static check(s) that should have caught it, the generator
#: preset fix, and the regression sample to add.  Live evidence that
#: static analysis missed becomes a new/calibrated static check; a
#: live pass on a config static flagged calibrates severity down.
FEEDBACK_MAP: dict[str, dict[str, Any]] = {
    "live/egress-same": {
        "static_checks": ["route/final-direct",
                          "leak/singbox-direct-catchall-rule",
                          "leak/mihomo-rule-direct-catchall",
                          "leak/xray-rule-direct-catchall"],
        "generator_fix": "robust/anti-leak profiles route MATCH/final "
                         "to proxy; verify generated split rules",
        "regression_sample": "config whose final/MATCH is direct",
    },
    "live/dns-test-system-resolved": {
        "static_checks": ["leak/singbox-dns-final-local",
                          "leak/mihomo-dns-disabled-tun",
                          "dns/plaintext-via-direct"],
        "generator_fix": "hardened profiles keep final DNS on "
                         "encrypted proxy-detoured resolver",
        "regression_sample": "dns.final = local/dhcp resolver",
    },
    "live/dns-test-no-config-path": {
        "static_checks": ["leak/singbox-tun-no-dns-hijack"],
        "generator_fix": "generated TUN configs include hijack-dns / "
                         "dns-hijack any:53",
        "regression_sample": "TUN config without DNS hijack",
    },
    "live/fakeip-foreign-real": {
        "static_checks": ["leak/singbox-fakeip-a-only",
                          "dns/https-svcb-not-rejected",
                          "leak/mihomo-no-disable-qtype-65",
                          "leak/mihomo-fake-ip-filter-broad"],
        "generator_fix": "hardened profiles reject HTTPS/SVCB and set "
                         "disable-qtype-65 (mihomo)",
        "regression_sample": "FakeIP with broad fake-ip-filter",
    },
    "live/fakeip-cn-fake": {
        "static_checks": ["leak/singbox-geoip-only-split"],
        "generator_fix": "anti-leak profile pairs geosite-cn DNS "
                         "split with geoip-cn route split",
        "regression_sample": "split config missing geosite-cn DNS rule",
    },
    "live/node-tls-failed": {
        "static_checks": ["robust/reality-sni-mismatch",
                          "robust/alpn-transport-mismatch",
                          "robust/tls-min-version-old"],
        "generator_fix": "generator aligns SNI/Host/ALPN from node link",
        "regression_sample": "node with SNI != reality dest name",
    },
    "live/node-unreachable": {
        "static_checks": ["robust/unusual-port-tls",
                          "robust/plain-vless-vmess-no-tls",
                          "robust/wireguard-plain-fingerprint"],
        "generator_fix": "robust profile prefers 443/TLS-shaped nodes",
        "regression_sample": "plain protocol node on unusual port",
    },
    "live/dns-doh-failed": {
        "static_checks": ["leak/singbox-doh-bootstrap-local",
                          "leak/mihomo-proxy-server-nameserver-plaintext"],
        "generator_fix": "generated DoH uses IP literal + proxy detour",
        "regression_sample": "DoH by domain with local bootstrap",
    },
}


def feedback_suggestions(findings) -> list[dict[str, Any]]:
    """Map live findings to static-check/generator/regression actions."""
    out, seen = [], set()
    for f in findings:
        entry = FEEDBACK_MAP.get(f.code)
        if entry is None or f.code in seen:
            continue
        seen.add(f.code)
        out.append({"live_code": f.code, **entry})
    return out


class LiveProbeError(OSError):
    """A probe failure carrying partial evidence (e.g. TCP ok, TLS failed)."""

    def __init__(self, message: str, stage: str = "", data: dict | None = None):
        super().__init__(message)
        self.stage = stage
        self.data = data or {}


@dataclass
class LiveDeps:
    """Injectable side-effect operations; defaults are the real ones."""

    which: Callable[[str], str | None] = shutil.which
    run: Callable[..., Any] = subprocess.run
    probe_tcp: Callable[[Node, float], dict[str, Any]] | None = None
    # http_get/doh_query also receive allow_private=<bool> (the
    # explicit LAN-endpoint opt-in) as a keyword argument.
    http_get: Callable[..., tuple[int, bytes]] | None = None
    dns_udp: Callable[[str, int, str, float], dict[str, Any]] | None = None
    doh_query: Callable[..., dict[str, Any]] | None = None
    system_resolve: Callable[[str, float], list[str]] | None = None
    token: Callable[[], str] = lambda: secrets.token_hex(6)

    def __post_init__(self) -> None:
        if self.probe_tcp is None:
            self.probe_tcp = _probe_tcp
        if self.http_get is None:
            self.http_get = _http_get
        if self.dns_udp is None:
            self.dns_udp = _dns_udp
        if self.doh_query is None:
            self.doh_query = _doh_query
        if self.system_resolve is None:
            self.system_resolve = _system_resolve


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)"
    r"(\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$")


def _valid_domain(value: Any) -> bool:
    return isinstance(value, str) and bool(_DOMAIN_RE.match(value.strip()))


def _validate_egress_url(url: str, *,
                         allow_private: bool = False) -> str | None:
    """Plan-time egress URL check; no network activity here.

    IP literals and local names are judged immediately against the
    shared fetch policy.  A hostname is *not* resolved at plan time
    (that would be network before the disclosure/confirmation);
    resolution, validation and IP pinning happen in ``_http_raw``
    when the confirmed probe actually runs.
    """
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return "--egress-url must be an http(s) URL with a host"
    if parts.username or parts.password:
        return ("--egress-url must not contain credentials "
                "(user:password@); they would be sent to the endpoint")
    try:
        _ = parts.port
        host = normalize_fetch_host(parts.hostname)
    except (ValueError, UnicodeError):
        return "--egress-url has an invalid host or port"
    try:
        ipaddress.ip_address(host)
        is_literal = True
    except ValueError:
        is_literal = False
    if is_literal and not fetch_ip_allowed(
            host, allow_private=allow_private):
        return ("--egress-url host is a non-public IP literal; "
                "refusing to probe internal addresses"
                + ("" if allow_private else
                   " (for a LAN endpoint you control, add "
                   "--allow-private-endpoints)"))
    if is_local_fetch_name(host) and not allow_private:
        return ("--egress-url host must be a public endpoint "
                "(for a LAN endpoint you control, add "
                "--allow-private-endpoints)")
    return None


def _safe_port(parts) -> int | None:
    """parts.port, or None when the config URL's port is invalid
    (urlsplit's .port raises ValueError for out-of-range text)."""
    try:
        return parts.port
    except ValueError:
        return None


def _display_url(url: str) -> str:
    """URL with query values redacted, for disclosure/output."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "<invalid URL, redacted>"
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    shown_port = _safe_port(parts)
    port = f":{shown_port}" if shown_port else ""
    query = "?<query as provided, values redacted>" if parts.query else ""
    path = parts.path or "/"
    if path not in ("/", "/cdn-cgi/trace", "/dns-query"):
        path = "/<path as provided, redacted>"
    return f"{parts.scheme}://{host}{port}{path}{query}"


def _coerce_port(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        port = value
    elif isinstance(value, str) and is_ascii_digits(value.strip()):
        port = int(value.strip())
    else:
        return None
    return port if 1 <= port <= 65535 else None


def _split_host_port(value: Any, default_port: int | None = None
                     ) -> tuple[str, int] | None:
    """Parse 'host:port', '[v6]:port' or bare 'host' (+default_port)."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            return None
        host, rest = text[1:end], text[end + 1:]
        if rest.startswith(":"):
            port = _coerce_port(rest[1:])
            return (host, port) if port else None
        return (host, default_port) if default_port else None
    if text.count(":") == 1:
        host, _, port_text = text.partition(":")
        port = _coerce_port(port_text)
        return (host, port) if host and port else None
    if ":" in text:  # bare IPv6 without port
        return (text, default_port) if default_port else None
    return (text, default_port) if default_port else None


def _is_loopback_host(host: str) -> bool:
    if host.lower() in ("localhost", "::1"):
        return True
    try:
        return is_loopback_ip(ipaddress.ip_address(host))
    except ValueError:
        return False


def _connect_host(listen: Any) -> str:
    """Turn a listen/bind address into an address we can connect to."""
    host = str(listen).strip() if listen else "127.0.0.1"
    if host in ("", "0.0.0.0", "*", "::", "[::]"):
        return "127.0.0.1"
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host


def _as_list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _t(lang: str, en: str, zh: str) -> str:
    return zh if lang == "zh" else en


def _finding(lang: str, severity: Severity, code: str,
             title_en: str, title_zh: str,
             msg_en: str, msg_zh: str, path: str = "",
             hint_en: str = "", hint_zh: str = "") -> Finding:
    return Finding(severity=severity, code=code,
                   message=_t(lang, msg_en, msg_zh), path=path,
                   hint=_t(lang, hint_en, hint_zh),
                   title=_t(lang, title_en, title_zh))


_SECRET_PATTERNS = [
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<uuid redacted>"),
    (re.compile(r"(?i)(\"?(?:password|passwd|secret|private[_-]?key|"
                r"token|public[_-]?key|short[_-]?id|auth)\"?[ \t\n\r\f\v]*[:=][ \t\n\r\f\v]*)"
                r"(\"[^\"]*\"|'[^']*'|[^ \t\n\r\f\v]+)"),
     r"\1<redacted>"),
    (re.compile(r"(?i)(https?://)[^/@ \t\n\r\f\v]+@"), r"\1<redacted>@"),
    (re.compile(r"\b[A-Za-z0-9+/_-]{40,}={0,2}\b"),
     "<long value redacted>"),
]


def redact_output(text: str, limit: int = _MAX_BINARY_OUTPUT) -> str:
    """Redact secret-looking values from captured binary output."""
    out = text or ""
    for pattern, repl in _SECRET_PATTERNS:
        out = pattern.sub(repl, out)
    out = out.strip()
    if len(out) > limit:
        out = out[:limit] + f"\n... [truncated, {len(out)} chars total]"
    return out


def parse_egress_ip(body: bytes) -> str | None:
    """Extract an IP from an egress body (trace key=value, JSON, text)."""
    try:
        text = body.decode("utf-8", "replace").strip()
    except Exception:
        return None
    candidates: list[str] = []
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            for key in ("ip", "origin", "query", "address"):
                if isinstance(parsed.get(key), str):
                    candidates.append(parsed[key].split(",")[0].strip())
        elif isinstance(parsed, str):
            candidates.append(parsed.strip())
    except (ValueError, RecursionError):
        pass
    for line in text.splitlines():
        if line.startswith("ip="):
            candidates.append(line[3:].strip())
    candidates.append(text.split()[0] if text.split() else "")
    for cand in candidates:
        try:
            return str(ipaddress.ip_address(cand))
        except ValueError:
            continue
    return None


# --------------------------------------------------------------------------- #
# Extraction from parsed configs (no secrets are kept in the plan)
# --------------------------------------------------------------------------- #

_UDP_TYPES = {"hysteria", "hysteria2", "tuic", "wireguard"}
_SKIP_OUTBOUND_TYPES = {"direct", "block", "dns", "selector", "urltest",
                        "loadbalance", "fallback", "relay", "pass"}


def extract_nodes(config: Any, core: str) -> tuple[list[Node], list[str]]:
    """(nodes, invalid-node paths).  Credentials are never copied out."""
    nodes: list[Node] = []
    invalid: list[str] = []
    cfg = _as_dict(config)

    def add(name: Any, host: Any, port: Any, transport: str, tls: bool,
            sni: Any, path: str) -> None:
        p = _coerce_port(port)
        if not isinstance(host, str) or not host.strip() or p is None:
            invalid.append(path)
            return
        nodes.append(Node(name=str(name or host), host=host.strip(), port=p,
                          transport=transport, tls=bool(tls),
                          sni=str(sni or ""), path=path))

    if core in ("sing-box",):
        for i, ob in enumerate(_as_list(cfg.get("outbounds"))):
            ob = _as_dict(ob)
            typ = str(ob.get("type", "")).lower()
            if typ in _SKIP_OUTBOUND_TYPES or not typ:
                continue
            tls = _as_dict(ob.get("tls"))
            add(ob.get("tag"), ob.get("server"), ob.get("server_port"),
                "udp" if typ in _UDP_TYPES else "tcp",
                bool(tls.get("enabled")) or typ in ("trojan", "anytls"),
                tls.get("server_name"), f"outbounds[{i}]")
        for i, ep in enumerate(_as_list(cfg.get("endpoints"))):
            ep = _as_dict(ep)
            if str(ep.get("type", "")).lower() != "wireguard":
                continue
            for j, peer in enumerate(_as_list(ep.get("peers"))):
                peer = _as_dict(peer)
                add(ep.get("tag"), peer.get("address"), peer.get("port"),
                    "udp", False, "", f"endpoints[{i}].peers[{j}]")
    elif core in ("xray", "v2ray"):
        for i, ob in enumerate(_as_list(cfg.get("outbounds"))):
            ob = _as_dict(ob)
            proto = str(ob.get("protocol", "")).lower()
            if proto in ("freedom", "blackhole", "dns", "loopback", ""):
                continue
            stream = _as_dict(ob.get("streamSettings"))
            network = str(stream.get("network", "tcp")).lower()
            security = str(stream.get("security", "")).lower()
            tls_settings = _as_dict(stream.get("tlsSettings")
                                    or stream.get("realitySettings")
                                    or stream.get("xtlsSettings"))
            settings = _as_dict(ob.get("settings"))
            entries = (_as_list(settings.get("vnext"))
                       + _as_list(settings.get("servers")))
            if not entries and settings.get("address"):
                entries = [settings]
            for entry in entries:
                entry = _as_dict(entry)
                add(ob.get("tag"), entry.get("address"), entry.get("port"),
                    "udp" if network in ("kcp", "mkcp", "quic") else "tcp",
                    security in ("tls", "reality", "xtls"),
                    tls_settings.get("serverName"), f"outbounds[{i}]")
    elif core == "mihomo":
        for i, proxy in enumerate(_as_list(cfg.get("proxies"))):
            proxy = _as_dict(proxy)
            typ = str(proxy.get("type", "")).lower()
            if typ in ("direct", "reject", "pass", ""):
                continue
            # WireGuard proxies carry peers[] instead of server/port.
            peers = _as_list(proxy.get("peers"))
            if peers and not proxy.get("server"):
                for j, peer in enumerate(peers):
                    peer = _as_dict(peer)
                    add(proxy.get("name"), peer.get("server"),
                        peer.get("port"), "udp", False, "",
                        f"proxies[{i}].peers[{j}]")
                continue
            add(proxy.get("name"), proxy.get("server"), proxy.get("port"),
                "udp" if typ in _UDP_TYPES else "tcp",
                bool(proxy.get("tls")) or typ in ("trojan", "anytls"),
                proxy.get("sni") or proxy.get("servername"),
                f"proxies[{i}]")
    elif core == "hysteria2":
        # Client configs have `server: host:port`; server configs have
        # `listen:` and no node to probe.
        if isinstance(cfg.get("server"), str):
            parsed = _split_host_port(cfg["server"], 443)
            tls = _as_dict(cfg.get("tls"))
            if parsed:
                nodes.append(Node(name="hysteria2-server", host=parsed[0],
                                  port=parsed[1], transport="udp", tls=True,
                                  sni=str(tls.get("sni") or ""),
                                  path="server"))
            else:
                invalid.append("server")
    elif core == "tuic":
        relay = _as_dict(cfg.get("relay"))
        if relay.get("server"):
            parsed = _split_host_port(relay["server"], 443)
            if parsed:
                nodes.append(Node(name="tuic-relay", host=parsed[0],
                                  port=parsed[1], transport="udp", tls=True,
                                  sni=str(relay.get("server_name")
                                          or relay.get("sni") or ""),
                                  path="relay.server"))
            else:
                invalid.append("relay.server")
    elif core == "wireguard":
        for i, peer in enumerate(_as_list(cfg.get("Peer"))):
            peer = _as_dict(peer)
            endpoint = peer.get("Endpoint")
            if not endpoint:
                continue
            parsed = _split_host_port(endpoint)
            if parsed:
                nodes.append(Node(name=f"wireguard-peer-{i}", host=parsed[0],
                                  port=parsed[1], transport="udp",
                                  path=f"Peer[{i}].Endpoint"))
            else:
                invalid.append(f"Peer[{i}].Endpoint")
    elif core == "shadowsocks":
        entries = _as_list(cfg.get("servers")) or [cfg]
        for i, entry in enumerate(entries):
            entry = _as_dict(entry)
            if entry.get("server"):
                add(entry.get("remarks") or "shadowsocks",
                    entry.get("server"), entry.get("server_port"),
                    "tcp", False, "",
                    "server" if entries == [cfg] else f"servers[{i}]")
    return nodes, invalid


def extract_local_proxy(config: Any, core: str) -> LocalProxy | None:
    """First usable local mixed/http/socks inbound, if any."""
    cfg = _as_dict(config)
    candidates: list[LocalProxy] = []

    def add(kind: str, host: Any, port: Any, auth: bool, path: str) -> None:
        p = _coerce_port(port)
        connect = _connect_host(host)
        # Only probe loopback inbounds: a config naming a LAN/public
        # host must not turn live mode into a third-party prober.
        if p is not None and _is_loopback_host(connect):
            candidates.append(LocalProxy(kind=kind,
                                         host=connect, port=p,
                                         auth_required=bool(auth), path=path))

    if core == "sing-box":
        for i, ib in enumerate(_as_list(cfg.get("inbounds"))):
            ib = _as_dict(ib)
            typ = str(ib.get("type", "")).lower()
            if typ in ("mixed", "http", "socks"):
                add(typ, ib.get("listen"), ib.get("listen_port"),
                    bool(ib.get("users")), f"inbounds[{i}]")
    elif core in ("xray", "v2ray"):
        for i, ib in enumerate(_as_list(cfg.get("inbounds"))):
            ib = _as_dict(ib)
            proto = str(ib.get("protocol", "")).lower()
            if proto in ("socks", "http"):
                settings = _as_dict(ib.get("settings"))
                add(proto, ib.get("listen"), ib.get("port"),
                    bool(settings.get("accounts"))
                    or str(settings.get("auth", "")).lower() == "password",
                    f"inbounds[{i}]")
    elif core == "mihomo":
        auth = bool(cfg.get("authentication"))
        bind = cfg.get("bind-address")
        if cfg.get("mixed-port") is not None:
            add("mixed", bind, cfg.get("mixed-port"), auth, "mixed-port")
        if cfg.get("socks-port") is not None:
            add("socks", bind, cfg.get("socks-port"), auth, "socks-port")
        if cfg.get("port") is not None:
            add("http", bind, cfg.get("port"), auth, "port")
    elif core == "hysteria2":
        for kind, key in (("socks", "socks5"), ("http", "http")):
            section = _as_dict(cfg.get(key))
            parsed = _split_host_port(section.get("listen"))
            if parsed:
                add(kind, parsed[0], parsed[1],
                    bool(section.get("username") or section.get("password")),
                    f"{key}.listen")
    elif core == "tuic":
        local = _as_dict(cfg.get("local"))
        parsed = _split_host_port(local.get("server") or local.get("listen"))
        if parsed:
            add("socks", parsed[0], parsed[1], False, "local.server")
    elif core == "shadowsocks":
        locals_ = _as_list(cfg.get("locals"))
        if locals_:
            for i, entry in enumerate(locals_):
                entry = _as_dict(entry)
                proto = str(entry.get("protocol", "socks")).lower()
                add("http" if proto == "http" else "socks",
                    entry.get("local_address"), entry.get("local_port"),
                    False, f"locals[{i}]")
        elif cfg.get("local_port") is not None:
            add("socks", cfg.get("local_address"), cfg.get("local_port"),
                False, "local_port")
    # Prefer mixed (HTTP CONNECT works), then http, then socks;
    # prefer no-auth candidates over auth-required ones.
    rank = {"mixed": 0, "http": 1, "socks": 2}
    candidates.sort(key=lambda c: (c.auth_required, rank.get(c.kind, 3)))
    return candidates[0] if candidates else None


def extract_dns_inbound(config: Any, core: str) -> DnsInbound | None:
    cfg = _as_dict(config)
    if core == "sing-box":
        for i, ib in enumerate(_as_list(cfg.get("inbounds"))):
            ib = _as_dict(ib)
            if str(ib.get("type", "")).lower() == "dns":
                port = _coerce_port(ib.get("listen_port")) or 53
                host = _connect_host(ib.get("listen"))
                if _is_loopback_host(host):
                    return DnsInbound(host=host, port=port,
                                      path=f"inbounds[{i}]")
    elif core == "mihomo":
        dns = _as_dict(cfg.get("dns"))
        if dns.get("enable") is not False and dns.get("listen"):
            parsed = _split_host_port(dns["listen"], 53)
            if parsed and _is_loopback_host(_connect_host(parsed[0])):
                return DnsInbound(host=_connect_host(parsed[0]),
                                  port=parsed[1], path="dns.listen")
    return None


def extract_fake_ranges(config: Any, core: str) -> list[str]:
    cfg = _as_dict(config)
    ranges: list[str] = []
    if core == "sing-box":
        for server in _as_list(_as_dict(cfg.get("dns")).get("servers")):
            server = _as_dict(server)
            if str(server.get("type", "")).lower() == "fakeip":
                for key in ("inet4_range", "inet6_range"):
                    if isinstance(server.get(key), str):
                        ranges.append(server[key])
    elif core == "mihomo":
        dns = _as_dict(cfg.get("dns"))
        if str(dns.get("enhanced-mode", "")).lower() == "fake-ip":
            for key in ("fake-ip-range", "fake-ip-range6"):
                if isinstance(dns.get(key), str):
                    ranges.append(dns[key])
    valid = []
    for r in ranges:
        try:
            ipaddress.ip_network(r, strict=False)
            valid.append(r)
        except ValueError:
            continue
    return valid


def extract_doh_endpoints(config: Any, core: str) -> list[DohEndpoint]:
    cfg = _as_dict(config)
    out: list[DohEndpoint] = []
    seen: set[str] = set()

    def add(url: Any, via_proxy: bool, path: str) -> None:
        if not isinstance(url, str):
            return
        clean = url.split("#", 1)[0].strip()
        via_proxy = via_proxy or "#" in url
        try:
            parts = urlsplit(clean)
        except ValueError:
            return
        if parts.scheme != "https" or not parts.hostname:
            return
        if not parts.path or parts.path == "/":
            clean = clean.rstrip("/") + "/dns-query"
        if clean in seen:
            return
        seen.add(clean)
        out.append(DohEndpoint(url=clean, via_proxy_hint=via_proxy, path=path))

    if core == "sing-box":
        for i, server in enumerate(_as_list(_as_dict(cfg.get("dns")).get("servers"))):
            server = _as_dict(server)
            typ = str(server.get("type", "")).lower()
            detour = str(server.get("detour", "")).lower()
            via = bool(detour) and detour != "direct"
            if typ == "https" and server.get("server"):
                host = str(server["server"])
                port = _coerce_port(server.get("server_port"))
                path = str(server.get("path") or "/dns-query")
                if not path.startswith("/"):
                    path = "/" + path
                authority = f"[{host}]" if ":" in host else host
                if port and port != 443:
                    authority += f":{port}"
                add(f"https://{authority}{path}", via, f"dns.servers[{i}]")
            elif isinstance(server.get("address"), str) \
                    and server["address"].startswith("https://"):
                add(server["address"], via, f"dns.servers[{i}]")
    elif core in ("xray", "v2ray"):
        for i, server in enumerate(_as_list(_as_dict(cfg.get("dns")).get("servers"))):
            if isinstance(server, str):
                add(server, False, f"dns.servers[{i}]")
            elif isinstance(server, dict):
                add(server.get("address"), False, f"dns.servers[{i}]")
    elif core == "mihomo":
        dns = _as_dict(cfg.get("dns"))
        for key in ("nameserver", "fallback", "proxy-server-nameserver"):
            for i, server in enumerate(_as_list(dns.get(key))):
                if isinstance(server, str) and server.startswith("https://"):
                    add(server, False, f"dns.{key}[{i}]")
        policy = _as_dict(dns.get("nameserver-policy"))
        for key, value in policy.items():
            for i, server in enumerate(_as_list(value)):
                if isinstance(server, str) and server.startswith("https://"):
                    add(server, False, f"dns.nameserver-policy[{key}][{i}]")
    elif core == "hysteria2":
        resolver = _as_dict(cfg.get("resolver"))
        https = _as_dict(resolver.get("https"))
        if str(resolver.get("type", "")).lower() == "https" and https.get("addr"):
            parsed = _split_host_port(https["addr"], 443)
            sni = str(https.get("sni") or "")
            if parsed:
                host = sni or parsed[0]
                authority = f"[{host}]" if ":" in host else host
                if parsed[1] != 443:
                    authority += f":{parsed[1]}"
                add(f"https://{authority}/dns-query", False, "resolver.https")
    return out[:3]


# --------------------------------------------------------------------------- #
# Core binary validation
# --------------------------------------------------------------------------- #

#: core -> (candidate binary names, argv template with {bin}/{config},
#:           unsupported-reason or None)
#: Only validate-only invocations are listed.  Cores without one
#: (Hysteria2, TUIC, Shadowsocks: their binaries start a client/server)
#: are skipped with an explanation instead of being started.
_BINARY_SPECS: dict[str, tuple[list[str], list[str] | None]] = {
    "sing-box": (["sing-box"], ["{bin}", "check", "-c", "{config}"]),
    "xray": (["xray"], ["{bin}", "run", "-test", "-c", "{config}"]),
    "v2ray": (["v2ray"], ["{bin}", "test", "-c", "{config}"]),
    "mihomo": (["mihomo", "clash-meta", "clash"],
               ["{bin}", "-t", "-f", "{config}"]),
    # wg-quick strip parses the config and prints the stripped form
    # (which contains the private key: captured and discarded, never
    # shown).  It does not bring the interface up.
    "wireguard": (["wg-quick"], ["{bin}", "strip", "{config}"]),
    "hysteria2": (["hysteria", "hysteria2"], None),
    "tuic": (["tuic-client", "tuic-server", "tuic"], None),
    "shadowsocks": (["ss-local", "ssserver"], None),
}


def official_binary_validation(core: str, config_path: str,
                               binary: str | None = None,
                               timeout: float = 15.0,
                               which=shutil.which, run=None):
    """Run the official core's validate-only command, if available.

    Returns (status, detail): status is "pass", "fail" or "skipped".
    "skipped" (binary absent, or core has no validate-only mode) is
    never reported as a pass: generator self-check does not replace
    official validation, and absence of the binary proves nothing.
    """
    spec = _BINARY_SPECS.get(core)
    if spec is None or spec[1] is None:
        return "skipped", f"{core} has no validate-only mode"
    candidates = spec[0]
    chosen = binary
    if chosen is None:
        for name in candidates:
            chosen = which(name)
            if chosen:
                break
    if not chosen:
        return "skipped", ("official binary not found on PATH "
                           f"({' / '.join(candidates)}); "
                           "official validation NOT run")
    if binary is None and chosen and _binary_in_cwd(
            chosen, os.getcwd()):
        return "fail", ("official binary resolved inside the "
                        "current directory via PATH; refusing to "
                        "execute a possibly planted binary (use "
                        "--core-binary with an explicit path)")
    argv = _binary_argv(core, chosen, config_path) or []
    runner = run or subprocess.run
    try:
        proc = runner(argv, capture_output=True, text=True,
                      encoding="utf-8", errors="replace",
                      timeout=timeout, check=False,
                      stdin=subprocess.DEVNULL,
                      env=_binary_env())
    except subprocess.TimeoutExpired:
        return "fail", f"{' '.join(argv)} timed out after {timeout:g}s"
    except OSError as exc:
        return "fail", f"{' '.join(argv)} could not start: {exc}"
    out = "" if core == "wireguard" else redact_output(
        ((getattr(proc, "stdout", "") or "") + "\n" +
         (getattr(proc, "stderr", "") or "")).strip())[:500]
    if proc.returncode == 0:
        return "pass", f"{' '.join(argv)} exited 0"
    return "fail", f"{' '.join(argv)} exited {proc.returncode}: {out}"


def _binary_argv(core: str, binary: str, config_path: str) -> list[str] | None:
    spec = _BINARY_SPECS.get(core)
    if not spec or spec[1] is None:
        return None
    # wg-quick treats a bare name as an interface name; an absolute
    # path unambiguously means "this config file".
    shown_config = (os.path.abspath(config_path)
                    if core == "wireguard" else config_path)
    return [binary if a == "{bin}" else shown_config if a == "{config}"
            else a for a in spec[1]]


# --------------------------------------------------------------------------- #
# Plan + privacy disclosure
# --------------------------------------------------------------------------- #

def build_plan(config: Any, core: str, source: str,
               config_path: str | None, options: LiveOptions,
               deps: LiveDeps | None = None) -> LivePlan:
    deps = deps or LiveDeps()
    nodes, invalid = extract_nodes(config, core)
    truncated = max(0, len(nodes) - options.max_nodes)
    plan = LivePlan(
        core=core, source=source, config_path=config_path, options=options,
        nodes=nodes[:options.max_nodes], invalid_nodes=invalid,
        nodes_truncated=truncated,
        local_proxy=extract_local_proxy(config, core),
        dns_inbound=extract_dns_inbound(config, core),
        fake_ranges=extract_fake_ranges(config, core),
        doh_endpoints=extract_doh_endpoints(config, core),
    )
    if options.dns_test_domain and "dns" not in options.skip:
        domain = options.dns_test_domain.strip().rstrip(".")
        plan.dns_test_names = {
            "config_path": f"pd-{deps.token()}.{domain}",
            "system": f"pd-{deps.token()}.{domain}",
        }
    plan.disclosure = _build_disclosure(plan)
    return plan


def _build_disclosure(plan: LivePlan) -> list[str]:
    """Exactly what will leave the machine, in the chosen language."""
    lang = plan.options.lang
    o = plan.options
    lines: list[str] = []
    lines.append(_t(
        lang,
        "LIVE checks send only the few probes listed below -- "
        "nothing else. Each one names its destination, so you can "
        "judge every item before confirming:",
        "实时检查只发送下面列出的这几项探测，不发送其他任何东西。"
        "每一项都写明目的地，确认前你可以逐项判断："))
    lines.append(_t(
        lang,
        "What does NOT leave this machine: your config contents, "
        "UUIDs, passwords, keys, browsing history or files. No "
        "credentials are used (local proxy inbounds requiring auth "
        "are skipped), and no third-party leak-test site is "
        "contacted.",
        "不会离开这台机器的：你的配置内容、UUID、密码、密钥、"
        "浏览历史和文件。不会使用任何凭据（需要认证的本地代理"
        "入站会被跳过），也不会联系任何第三方泄漏测试网站。"))
    if o.allow_private_endpoints:
        lines.append(_t(
            lang,
            "- Private endpoints allowed (--allow-private-"
            "endpoints): direct egress/DoH fetches may connect to "
            "private/loopback/ULA addresses. Link-local and "
            "cloud-metadata addresses stay refused. Only use this "
            "for a LAN endpoint you control.",
            "- 已允许私有端点（--allow-private-endpoints）：直连"
            "出口/DoH 请求可以连接私有/回环/ULA 地址。链路本地与"
            "云元数据地址仍然拒绝。仅用于你控制的局域网端点。"))
    if "binary" not in o.skip:
        spec = _BINARY_SPECS.get(plan.core, ([], None))
        if plan.config_path is None:
            lines.append(_t(
                lang,
                "- Core binary validation: skipped (config from stdin; "
                "it is not written to a temp file).",
                "- 核心二进制验证：跳过（配置来自 stdin，不会写入临时文件）。"))
        elif spec[1] is None:
            lines.append(_t(
                lang,
                f"- Core binary validation: skipped ({plan.core} has no "
                "validate-only mode; its binary would start a "
                "client/server, so it is not run).",
                f"- 核心二进制验证：跳过（{plan.core} 没有只验证不运行的模式，"
                "运行其二进制会启动客户端/服务端，因此不运行）。"))
        else:
            chosen = o.core_binary or spec[0][0]
            argv = _binary_argv(plan.core, chosen, plan.config_path)
            which_en = (f"the binary you named with --core-binary "
                        f"({o.core_binary})" if o.core_binary else
                        f"the first of {' / '.join(spec[0])} found on PATH")
            which_zh = (f"你用 --core-binary 指定的二进制（{o.core_binary}）"
                        if o.core_binary else
                        f"PATH 中第一个找到的 {' / '.join(spec[0])}")
            lines.append(_t(
                lang,
                f"- Local only: run `{' '.join(argv or [])}` using "
                f"{which_en} (that binary is an external program; "
                "ai-proxy-doctor sends it nothing over the network, but "
                "cannot control what it itself does).",
                f"- 仅本地：使用{which_zh}运行 `{' '.join(argv or [])}`"
                "（该二进制是外部程序；ai-proxy-doctor 不向它发送任何网络"
                "数据，但无法控制它自身的行为）。"))
    if "node" not in o.skip:
        for node in plan.nodes:
            if node.transport == "udp":
                lines.append(_t(
                    lang,
                    f"- Node {node.name} ({node.host}:{node.port}, UDP): "
                    "no packet sent (TCP probe would be meaningless for "
                    "a UDP protocol); hostname is not resolved.",
                    f"- 节点 {node.name}（{node.host}:{node.port}，UDP）："
                    "不发送任何包（对 UDP 协议做 TCP 探测没有意义）；"
                    "也不会解析其域名。"))
            else:
                tls = ""
                if node.tls:
                    tls = _t(lang,
                             f", then a TLS ClientHello with SNI "
                             f"'{node.sni or node.host}' (certificate not "
                             "verified: reachability only, no auth, no "
                             "application data)",
                             f"，然后发送 SNI 为 '{node.sni or node.host}' 的 "
                             "TLS ClientHello（不验证证书：只测可达性，"
                             "不认证、不发送应用数据）")
                try:
                    ipaddress.ip_address(node.host)
                    lookup_en = lookup_zh = ""
                except ValueError:
                    lookup_en = (f"system-resolver lookup of "
                                 f"'{node.host}' (visible to your system "
                                 "resolver / network), ")
                    lookup_zh = (f"用系统解析器查询 '{node.host}'"
                                 "（系统解析器/网络可见），")
                lines.append(_t(
                    lang,
                    f"- Node {node.name}: {lookup_en}TCP connect to "
                    f"{node.host}:{node.port}{tls}.",
                    f"- 节点 {node.name}：{lookup_zh}TCP 连接 "
                    f"{node.host}:{node.port}{tls}。"))
        if not plan.nodes:
            lines.append(_t(lang, "- Node connectivity: no node found in "
                            "config; nothing sent.",
                            "- 节点连通性：配置中没有节点；不发送任何数据。"))
        if plan.nodes_truncated:
            lines.append(_t(
                lang,
                f"- {plan.nodes_truncated} further node(s) beyond "
                f"--max-nodes {o.max_nodes} will not be probed.",
                f"- 超出 --max-nodes {o.max_nodes} 的另外 "
                f"{plan.nodes_truncated} 个节点不会被探测。"))
    egress_url = o.effective_egress_url
    if egress_url and "egress" not in o.skip:
        lines.append(_t(
            lang,
            f"- Egress IP: HTTPS/HTTP GET {_display_url(egress_url)} "
            "directly (the endpoint sees your direct egress IP and "
            f"User-Agent '{_USER_AGENT}'; no cookies/auth). "
            + ("Default endpoint operator: Cloudflare; fallback "
               "cloudflare.com/cdn-cgi/trace. See docs/LIVE-PRIVACY.md."
               if not o.egress_url else
               "Custom endpoint supplied by you via --egress-url."),
            f"- 出口 IP：直连 GET {_display_url(egress_url)}"
            f"（该端点会看到你的直连出口 IP 和 User-Agent '{_USER_AGENT}'；"
            "无 cookie/认证）。"
            + ("默认端点运营方：Cloudflare；备用 "
               "cloudflare.com/cdn-cgi/trace。见 docs/LIVE-PRIVACY.md。"
               if not o.egress_url else
               "自定义端点由你通过 --egress-url 提供。")))
        proxy = plan.local_proxy
        if proxy and not proxy.auth_required:
            lines.append(_t(
                lang,
                f"- Egress IP again via local {proxy.kind} inbound "
                f"{proxy.host}:{proxy.port} (the proxy core and exit "
                "node see the destination; the endpoint sees the "
                "proxy egress IP).",
                f"- 再经本地 {proxy.kind} 入站 {proxy.host}:{proxy.port} "
                "请求同一出口端点（代理核心和出口节点会看到目标地址；"
                "端点看到的是代理出口 IP）。"))
        elif proxy:
            lines.append(_t(
                lang,
                f"- Egress via local proxy: skipped (inbound "
                f"{proxy.host}:{proxy.port} requires auth; credentials "
                "are not sent).",
                f"- 经本地代理查出口：跳过（入站 {proxy.host}:{proxy.port} "
                "需要认证；不会发送凭据）。"))
        else:
            lines.append(_t(
                lang,
                "- Egress via local proxy: no mixed/http/socks inbound "
                "in config, so only the direct result is fetched.",
                "- 经本地代理查出口：配置中没有 mixed/http/socks 入站，"
                "只查直连结果。"))
    elif "egress" not in o.skip:
        lines.append(_t(
            lang,
            "- Egress IP: not requested (pass --egress or "
            "--egress-url to enable); nothing sent.",
            "- 出口 IP：未请求（加 --egress 或 --egress-url 才启用）；"
            "不发送任何数据。"))
    if "dns" not in o.skip:
        if plan.dns_test_names:
            names = plan.dns_test_names
            if plan.dns_inbound:
                via = _t(lang,
                         f"UDP DNS query to local DNS inbound "
                         f"{plan.dns_inbound.host}:{plan.dns_inbound.port} "
                         "(the core then resolves per its rules)",
                         f"向本地 DNS 入站 {plan.dns_inbound.host}:"
                         f"{plan.dns_inbound.port} 发送 UDP DNS 查询"
                         "（核心随后按其规则解析）")
            elif plan.doh_endpoints:
                via = _t(lang,
                         f"DoH POST to {plan.doh_endpoints[0].display} "
                         "directly (note: this bypasses the core's detour "
                         "unless a TUN captures it)",
                         f"直连 DoH POST 到 {plan.doh_endpoints[0].display}"
                         "（注意：除非 TUN 捕获，否则绕过核心的 detour）")
            else:
                via = _t(lang, "no config DNS path available (no local "
                         "DNS inbound, no DoH endpoint); only the system "
                         "query is sent",
                         "无可用配置 DNS 路径（无本地 DNS 入站、无 DoH 端点）；"
                         "只发送系统查询")
            lines.append(_t(
                lang,
                f"- DNS leak test: query '{names['config_path']}' via "
                f"{via}; query '{names['system']}' via the system "
                "resolver. Your authoritative server for "
                f"{o.dns_test_domain} will see the source resolver IP "
                "for each name -- compare them in its logs. No "
                "third-party leak-test site is used.",
                f"- DNS 泄漏测试：经{via}查询 '{names['config_path']}'；"
                f"经系统解析器查询 '{names['system']}'。"
                f"{o.dns_test_domain} 的权威服务器会看到每个查询名的"
                "来源解析器 IP——请在其日志中对比。不使用任何第三方泄漏测试网站。"))
        else:
            if plan.doh_endpoints:
                eps = ", ".join(e.display for e in plan.doh_endpoints)
                lines.append(_t(
                    lang,
                    f"- DNS (limited, no --dns-test-domain): DoH POST "
                    f"query for '{o.foreign_domain}' (A) to {eps}, plus "
                    "the same name via the system resolver, and compare "
                    "answers. This cannot prove or rule out a leak "
                    "(CDN answers legitimately differ); for evidence "
                    "use --dns-test-domain with a domain you control.",
                    f"- DNS（受限模式，未提供 --dns-test-domain）：向 {eps} "
                    f"发送 DoH POST 查询 '{o.foreign_domain}'（A 记录），"
                    "并经系统解析器查询同一域名后对比结果。这不能证明或排除"
                    "泄漏（CDN 答案本就可以不同）；要拿证据请用你控制的域名"
                    "加 --dns-test-domain。"))
            else:
                lines.append(_t(
                    lang,
                    "- DNS (limited, no DoH in config): DoH POST query "
                    f"for '{o.foreign_domain}' (A) to reference resolvers "
                    "Cloudflare (cloudflare-dns.com) and Quad9 "
                    "(dns.quad9.net, privacy-focused nonprofit), plus "
                    "the system resolver, and compare answers. Limited "
                    "evidence only; see docs/LIVE-PRIVACY.md.",
                    "- DNS（受限模式，配置无 DoH）：向参考解析器 Cloudflare"
                    "（cloudflare-dns.com）和 Quad9（dns.quad9.net，注重"
                    f"隐私的非营利组织）发送 DoH POST 查询 "
                    f"'{o.foreign_domain}'（A 记录），并与系统解析器对比。"
                    "仅为有限证据；见 docs/LIVE-PRIVACY.md。"))
    if "fakeip" not in o.skip:
        if plan.dns_inbound:
            lines.append(_t(
                lang,
                f"- FakeIP spot check: UDP DNS A queries for "
                f"'{o.cn_domain}' and '{o.foreign_domain}' to local "
                f"DNS inbound {plan.dns_inbound.host}:"
                f"{plan.dns_inbound.port} (the core may then query its "
                "upstream resolvers per its rules, so these names may "
                "leave via the core's DNS path).",
                f"- FakeIP 抽查：向本地 DNS 入站 {plan.dns_inbound.host}:"
                f"{plan.dns_inbound.port} 发送 '{o.cn_domain}' 和 "
                f"'{o.foreign_domain}' 的 UDP DNS A 查询（核心可能按规则"
                "查询上游解析器，因此这些域名可能经核心的 DNS 路径离开）。"))
        else:
            lines.append(_t(
                lang,
                "- FakeIP spot check: no local DNS inbound in config; "
                "nothing sent.",
                "- FakeIP 抽查：配置中没有本地 DNS 入站；不发送任何数据。"))
    lines.append(_t(
        lang,
        f"Timeout per probe: {o.timeout:g}s. Failures are findings, "
        "not crashes.",
        f"每次探测超时：{o.timeout:g} 秒。失败会变成发现项，不会崩溃。"))
    # Disclosure interpolates config-derived names/hosts: sanitize
    # every line centrally (audit H3 live path).
    return [sanitize_text(line, limit=1000) for line in lines]


# --------------------------------------------------------------------------- #
# The five live checks
# --------------------------------------------------------------------------- #

def _status_of(findings: list[Finding], default: str = "pass") -> str:
    if any(f.severity is Severity.ERROR for f in findings):
        return "fail"
    if any(f.severity is Severity.WARN for f in findings):
        return "warn"
    return default


def _binary_env() -> dict:
    """Minimal environment for a core binary subprocess.

    Windows binaries commonly refuse to start without SystemRoot
    (and need TEMP/USERPROFILE for scratch/profile paths); POSIX
    needs only PATH/HOME.  Nothing else leaks into the child.
    """
    return {k: os.environ[k] for k in
            ("PATH", "HOME", "SystemRoot", "TEMP", "TMP",
             "USERPROFILE") if k in os.environ}

def _binary_in_cwd(binary: str, cwd: str,
                   windows: bool | None = None) -> bool:
    """True when a PATH-resolved binary sits in the current directory.

    A relative resolution is untrusted by construction.  On Windows
    the comparison must be case-insensitive and separator-tolerant:
    ``C:/Repo/sing-box.exe`` resolved from ``c:/repo`` is the
    same planted-executable risk, and an exact string compare would
    wave it through.
    """
    if windows is None:
        windows = os.name == "nt"
    if windows:
        if not ntpath.isabs(binary):
            return True
        return (ntpath.normcase(ntpath.dirname(
                    ntpath.abspath(binary)))
                == ntpath.normcase(ntpath.abspath(cwd)))
    # posixpath explicitly: os.path is ntpath on a Windows host,
    # where rooted POSIX forms gain the current drive and the
    # comparison stops meaning what it says.
    if not posixpath.isabs(binary):
        return True
    return (posixpath.dirname(posixpath.normpath(binary))
            == posixpath.normpath(cwd))


def _check_binary(plan: LivePlan, deps: LiveDeps) -> LiveCheck:
    lang, o = plan.options.lang, plan.options
    spec = _BINARY_SPECS.get(plan.core, ([], None))
    candidates, template = spec
    if plan.config_path is None:
        return LiveCheck("binary", "skip", [_finding(
            lang, Severity.INFO, "live/binary-skipped-stdin",
            "Core binary validation skipped (stdin config)",
            "跳过核心二进制验证（stdin 配置）",
            "The config came from stdin and is not written to a temp "
            "file, so the core binary cannot be pointed at it.",
            "配置来自 stdin，不会写入临时文件，因此无法让核心二进制读取它。",
            hint_en="Save the config to a file and re-run live checks "
                    "to include binary validation.",
            hint_zh="把配置保存为文件后重跑实时检查，即可包含二进制验证。")],
            {"reason": "stdin"})
    if template is None:
        return LiveCheck("binary", "skip", [_finding(
            lang, Severity.INFO, "live/binary-unsupported",
            f"No validate-only mode for {plan.core}",
            f"{plan.core} 没有只验证不运行的模式",
            f"{plan.core} binaries start a client/server instead of "
            "validating and exiting, so ai-proxy-doctor does not run one. "
            "Static checks plus the node/egress/DNS probes are the "
            "evidence available here.",
            f"{plan.core} 的二进制会启动客户端/服务端而不是验证后退出，"
            "因此 ai-proxy-doctor 不运行它。这里的证据来自静态检查和"
            "节点/出口/DNS 探测。",
            hint_en="Start the core yourself and use the egress/DNS "
                    "probes against its local inbound.",
            hint_zh="自行启动核心，再用出口/DNS 探测测其本地入站。")],
            {"reason": "no-validate-only-mode", "candidates": candidates})
    binary = None
    if o.core_binary:
        binary = o.core_binary if (os.path.sep in o.core_binary
                                   or deps.which(o.core_binary)) else None
        if binary is None:
            binary = o.core_binary  # let the run attempt report the error
    else:
        for name in candidates:
            binary = deps.which(name)
            if binary:
                break
    if not binary:
        return LiveCheck("binary", "skip", [_finding(
            lang, Severity.INFO, "live/binary-absent",
            "Core binary not on PATH; validation skipped",
            "PATH 中没有核心二进制；跳过验证",
            f"None of {' / '.join(candidates)} was found on PATH, so "
            "the core's own schema validation was not run. This is "
            "not a failure of the config.",
            f"PATH 中找不到 {' / '.join(candidates)}，因此没有运行核心"
            "自身的格式验证。这不代表配置有问题。",
            hint_en="Install the core or pass --core-binary PATH to "
                    "include this check.",
            hint_zh="安装核心或用 --core-binary PATH 指定路径以包含此检查。")],
            {"reason": "absent", "candidates": candidates})
    if not o.core_binary and binary and _binary_in_cwd(
            binary, os.getcwd()):
        return LiveCheck("binary", "warn", [_finding(
            lang, Severity.WARN, "live/binary-untrusted-path",
            "Core binary resolved inside the current directory; "
            "not executed",
            "核心二进制解析到当前目录内；未执行",
            "PATH resolved the core binary inside the current "
            "working directory, where a planted executable could "
            "sit in an untrusted repo. It was not run.",
            "PATH 把核心二进制解析到当前工作目录，那里可能有不可信"
            "仓库放置的可执行文件。未运行它。",
            hint_en="Install the core system-wide or pass "
                    "--core-binary with an explicit trusted path.",
            hint_zh="把核心装到系统路径，或用 --core-binary 指定"
                    "可信的明确路径。")],
            {"reason": "cwd-path", "binary": binary})
    argv = _binary_argv(plan.core, binary, plan.config_path) or []
    started = time.monotonic()
    try:
        proc = deps.run(argv, capture_output=True, text=True,
                        encoding="utf-8", errors="replace",
                        timeout=o.timeout,
                        check=False, stdin=subprocess.DEVNULL,
                        env=_binary_env())
    except subprocess.TimeoutExpired:
        return LiveCheck("binary", "fail", [_finding(
            lang, Severity.ERROR, "live/binary-timeout",
            "Core binary validation timed out",
            "核心二进制验证超时",
            f"`{' '.join(argv)}` did not finish within {o.timeout:g}s "
            "and was killed. A validate-only run should exit "
            "immediately; it may be waiting on network or input.",
            f"`{' '.join(argv)}` 在 {o.timeout:g} 秒内没有结束，已被终止。"
            "只验证的运行应立即退出；它可能在等待网络或输入。",
            hint_en="Run the command manually to see where it hangs.",
            hint_zh="手动运行该命令，看它卡在哪里。")],
            {"argv": argv, "timeout_s": o.timeout})
    except OSError as exc:
        return LiveCheck("binary", "warn", [_finding(
            lang, Severity.WARN, "live/binary-error",
            "Core binary could not be run",
            "无法运行核心二进制",
            f"`{' '.join(argv)}` failed to start: {exc}",
            f"`{' '.join(argv)}` 启动失败：{exc}",
            hint_en="Check the binary path and permissions.",
            hint_zh="检查二进制路径和权限。")],
            {"argv": argv, "error": str(exc)})
    elapsed_ms = round((time.monotonic() - started) * 1000, 1)
    stdout = (getattr(proc, "stdout", "") or "")[:65536]
    stderr = (getattr(proc, "stderr", "") or "")[:65536]
    if plan.core == "wireguard":
        # wg-quick strip prints the private key: discard stdout entirely.
        shown = redact_output(stderr)
        data: dict[str, Any] = {"argv": argv, "exit_code": proc.returncode,
                                "elapsed_ms": elapsed_ms,
                                "output": shown,
                                "stdout": "[discarded: wg-quick strip "
                                          "output contains the private key]"}
    else:
        shown = redact_output((stdout + "\n" + stderr).strip())
        data = {"argv": argv, "exit_code": proc.returncode,
                "elapsed_ms": elapsed_ms, "output": shown}
    if proc.returncode == 0:
        return LiveCheck("binary", "pass", [_finding(
            lang, Severity.INFO, "live/binary-ok",
            "Core binary accepts the config",
            "核心二进制接受该配置",
            f"`{' '.join(argv)}` exited 0 in {elapsed_ms:g} ms. "
            "That proves schema validity only; intent (leaks, "
            "routing) is what the static audit and probes cover.",
            f"`{' '.join(argv)}` 在 {elapsed_ms:g} 毫秒内以 0 退出。"
            "这只证明格式合法；意图（泄漏、分流）由静态审计和探测覆盖。")],
            data)
    first = shown.splitlines()[0] if shown else "(no output)"
    return LiveCheck("binary", "fail", [_finding(
        lang, Severity.ERROR, "live/binary-invalid",
        "Core binary rejects the config",
        "核心二进制拒绝该配置",
        f"`{' '.join(argv)}` exited {proc.returncode}: {first}",
        f"`{' '.join(argv)}` 以 {proc.returncode} 退出：{first}",
        hint_en="Fix what the core reports first (full redacted "
                "output is in the check data), then re-run static + live.",
        hint_zh="先修核心报告的问题（完整脱敏输出在检查数据中），"
                "再重跑静态和实时检查。")], data)


def _check_nodes(plan: LivePlan, deps: LiveDeps) -> LiveCheck:
    lang, o = plan.options.lang, plan.options
    findings: list[Finding] = []
    results: list[dict[str, Any]] = []
    for path in plan.invalid_nodes:
        findings.append(_finding(
            lang, Severity.WARN, "live/node-invalid",
            "Node entry has no usable host:port",
            "节点条目没有可用的 host:port",
            f"{path} has a missing/invalid server or port, so it "
            "cannot be probed (and the core likely cannot use it).",
            f"{path} 的服务器或端口缺失/无效，无法探测（核心多半也用不了）。",
            path=path,
            hint_en="Fix the server/port; the static audit flags the "
                    "same entry.",
            hint_zh="修复服务器/端口；静态审计也会标记同一条目。"))
    if plan.nodes_truncated:
        findings.append(_finding(
            lang, Severity.INFO, "live/node-truncated",
            "Some nodes were not probed (--max-nodes)",
            "部分节点未被探测（--max-nodes）",
            f"{plan.nodes_truncated} node(s) beyond --max-nodes "
            f"{o.max_nodes} were skipped to bound probe traffic.",
            f"超出 --max-nodes {o.max_nodes} 的 {plan.nodes_truncated} "
            "个节点被跳过，以限制探测流量。",
            hint_en="Raise --max-nodes if you want every node probed.",
            hint_zh="想探测每个节点就调高 --max-nodes。"))
    if not plan.nodes and not plan.invalid_nodes:
        findings.append(_finding(
            lang, Severity.INFO, "live/node-none",
            "No node to probe",
            "没有可探测的节点",
            "No outbound node with a server:port was found (server "
            "configs and direct-only configs have none).",
            "没有找到带 server:port 的出站节点（服务端配置和纯直连配置没有）。"))
        return LiveCheck("node", "skip", findings, {"nodes": []})
    for node in plan.nodes:
        entry = node.to_dict()
        if node.transport == "udp":
            entry["status"] = "skipped-udp"
            findings.append(_finding(
                lang, Severity.INFO, "live/node-udp-skipped",
                "UDP node not probed with TCP",
                "UDP 节点未用 TCP 探测",
                f"{node.name} ({node.host}:{node.port}) is UDP-based; "
                "a TCP connect would prove nothing and sending "
                "protocol bytes without credentials proves little "
                "more, so no packet was sent. Reachability evidence "
                "for UDP nodes comes from the egress/DNS probes with "
                "the core running.",
                f"{node.name}（{node.host}:{node.port}）基于 UDP；"
                "TCP 连接证明不了什么，无凭据发送协议字节也证明不了多少，"
                "因此没有发送任何包。UDP 节点的可达性证据来自核心运行时的"
                "出口/DNS 探测。",
                path=node.path))
            results.append(entry)
            continue
        try:
            probe = deps.probe_tcp(node, o.timeout)
        except LiveProbeError as exc:
            entry.update(exc.data)
            if exc.stage == "tls":
                entry["status"] = "tls-failed"
                findings.append(_finding(
                    lang, Severity.WARN, "live/node-tls-failed",
                    "Node TCP reachable but TLS handshake failed",
                    "节点 TCP 可达但 TLS 握手失败",
                    f"{node.name} ({node.host}:{node.port}): TCP "
                    f"connected in {exc.data.get('tcp_ms', '?')} ms but "
                    f"the TLS handshake (SNI '{node.sni or node.host}') "
                    f"failed: {exc}. For Reality/TLS nodes this can "
                    "mean a wrong SNI, a non-TLS service on the port, "
                    "or interference; it is not proof the node is down.",
                    f"{node.name}（{node.host}:{node.port}）：TCP 在 "
                    f"{exc.data.get('tcp_ms', '?')} 毫秒内连通，但 TLS "
                    f"握手（SNI '{node.sni or node.host}'）失败：{exc}。"
                    "对 Reality/TLS 节点，这可能意味着 SNI 错误、端口上"
                    "不是 TLS 服务或存在干扰；不能证明节点已宕机。",
                    path=node.path,
                    hint_en="Compare SNI/server_name with the server "
                            "config; try the core itself and read its log.",
                    hint_zh="对比 SNI/server_name 与服务端配置；"
                            "实际运行核心并看其日志。"))
            else:
                entry["status"] = "unreachable"
                entry["error"] = str(exc)
                findings.append(_node_unreachable(lang, node, str(exc)))
            results.append(entry)
            continue
        except (OSError, ssl.SSLError) as exc:
            entry["status"] = "unreachable"
            entry["error"] = str(exc)
            findings.append(_node_unreachable(lang, node, str(exc)))
            results.append(entry)
            continue
        entry.update(probe)
        entry["status"] = "ok"
        tls_note_en = (f", TLS {probe.get('tls_version', '')} handshake "
                       f"{probe.get('tls_ms', '?')} ms (certificate not "
                       "verified)") if node.tls else ""
        tls_note_zh = (f"，TLS {probe.get('tls_version', '')} 握手 "
                       f"{probe.get('tls_ms', '?')} 毫秒（未验证证书）"
                       ) if node.tls else ""
        findings.append(_finding(
            lang, Severity.INFO, "live/node-ok",
            "Node reachable",
            "节点可达",
            f"{node.name} ({node.host}:{node.port}): TCP connect "
            f"{probe.get('tcp_ms', '?')} ms{tls_note_en}. No "
            "credentials were sent, so this proves reachability, "
            "not that authentication will succeed.",
            f"{node.name}（{node.host}:{node.port}）：TCP 连接 "
            f"{probe.get('tcp_ms', '?')} 毫秒{tls_note_zh}。"
            "没有发送凭据，因此这只证明可达，不证明认证会成功。",
            path=node.path))
        results.append(entry)
    return LiveCheck("node", _status_of(findings), findings,
                     {"nodes": results})


def _node_unreachable(lang: str, node: Node, error: str) -> Finding:
    return _finding(
        lang, Severity.ERROR, "live/node-unreachable",
        "Node unreachable",
        "节点不可达",
        f"{node.name} ({node.host}:{node.port}): TCP connect "
        f"failed: {error}. The node may be down, the port blocked, "
        "or the hostname may not resolve from here.",
        f"{node.name}（{node.host}:{node.port}）：TCP 连接失败：{error}。"
        "节点可能已宕机、端口被封，或域名在此处无法解析。",
        path=node.path,
        hint_en="Check the server is running and the port is open; "
                "verify host/port against the provider's details.",
        hint_zh="确认服务器在运行且端口开放；核对 host/port 与服务商信息。")


def _check_egress(plan: LivePlan, deps: LiveDeps) -> LiveCheck:
    lang, o = plan.options.lang, plan.options
    url = o.effective_egress_url
    if not url:
        return LiveCheck("egress", "skip", [_finding(
            lang, Severity.INFO, "live/egress-skipped",
            "Egress IP check not requested",
            "未请求出口 IP 检查",
            "Egress lookup contacts an external endpoint, so it only "
            f"runs with --egress (default {DEFAULT_EGRESS_URL}) or "
            "--egress-url URL.",
            "出口查询会联系外部端点，因此只在加 --egress"
            f"（默认 {DEFAULT_EGRESS_URL}）或 --egress-url URL 时运行。")],
            {"reason": "not-requested"})
    findings: list[Finding] = []
    data: dict[str, Any] = {"url": _display_url(url)}

    def fetch(proxy: LocalProxy | None, label: str) -> str | None:
        urls = [url]
        if not o.egress_url:  # default endpoint: documented fallbacks
            urls += [u for u in EGRESS_FALLBACK_URLS if u != url]
        last_exc: Exception | None = None
        for attempt_url in urls:
            try:
                status, body = deps.http_get(
                    attempt_url, o.timeout, proxy,
                    allow_private=o.allow_private_endpoints)
            except (OSError, ssl.SSLError) as exc:
                last_exc = exc
                continue
            ip = parse_egress_ip(body) if status == 200 else None
            if ip is not None:
                data[label] = {"http_status": status, "ip": ip,
                               "url": _display_url(attempt_url)}
                return ip
            last_exc = ValueError(f"HTTP {status}, no IP in body")
        exc = last_exc or OSError("egress lookup failed")
        code = ("live/egress-proxy-failed" if proxy
                else "live/egress-direct-failed")
        findings.append(_finding(
            lang, Severity.WARN, code,
            f"Egress lookup {label} failed",
            f"出口查询（{label}）失败",
            f"GET {_display_url(url)} {label} failed: {exc}",
            f"GET {_display_url(url)}（{label}）失败：{exc}",
            hint_en=("Is the core running with this config and "
                     "the local inbound listening?" if proxy else
                     "Check direct connectivity and the endpoint URL."),
            hint_zh=("核心是否正以此配置运行、本地入站是否在监听？"
                     if proxy else "检查直连连通性和端点 URL。")))
        data[label] = {"error": str(exc)}
        return None

    direct_ip = fetch(None, "direct")
    proxy = plan.local_proxy
    proxy_ip: str | None = None
    if proxy is None:
        findings.append(_finding(
            lang, Severity.INFO, "live/egress-no-local-proxy",
            "No local proxy inbound to compare against",
            "没有可对比的本地代理入站",
            "The config has no mixed/http/socks inbound, so only the "
            "direct egress IP was fetched; there is nothing to "
            "compare it with.",
            "配置中没有 mixed/http/socks 入站，因此只查了直连出口 IP，"
            "无从对比。",
            hint_en="Add a local mixed inbound (or use TUN + a "
                    "system-wide check) to compare egress paths.",
            hint_zh="添加本地 mixed 入站（或用 TUN + 全局检查）来对比出口路径。"))
    elif proxy.auth_required:
        data["via_proxy"] = {"skipped": "auth-required",
                             "proxy": proxy.to_dict()}
        findings.append(_finding(
            lang, Severity.INFO, "live/egress-proxy-auth",
            "Local proxy inbound requires auth; skipped",
            "本地代理入站需要认证；已跳过",
            f"Inbound {proxy.host}:{proxy.port} requires "
            "authentication and ai-proxy-doctor does not send "
            "credentials, so the via-proxy egress was not fetched.",
            f"入站 {proxy.host}:{proxy.port} 需要认证，而 ai-proxy-doctor "
            "不发送凭据，因此没有查经代理的出口。",
            path=proxy.path))
    else:
        data["proxy"] = proxy.to_dict()
        proxy_ip = fetch(proxy, "via_proxy")
    if direct_ip and proxy_ip:
        if direct_ip == proxy_ip:
            findings.append(_finding(
                lang, Severity.WARN, "live/egress-same",
                "Direct and via-proxy egress IPs are identical",
                "直连与经代理的出口 IP 相同",
                f"Both paths egress as {direct_ip}. That usually "
                "means traffic through the local inbound is exiting "
                "directly (core not running, rule sends it direct, "
                "or the node exits from the same NAT) -- worth "
                "checking before trusting split routing.",
                f"两条路径的出口都是 {direct_ip}。这通常意味着经本地"
                "入站的流量实际直连出去了（核心没运行、规则走了直连，"
                "或节点出口与本地同一 NAT）——在信任分流前值得核查。",
                hint_en="Confirm the core is running this config and "
                        "the egress domain is routed to the proxy.",
                hint_zh="确认核心正运行此配置，且出口域名被路由到代理。"))
        else:
            findings.append(_finding(
                lang, Severity.INFO, "live/egress-ok",
                "Via-proxy egress differs from direct",
                "经代理出口与直连不同",
                f"Direct egress {direct_ip}, via-proxy egress "
                f"{proxy_ip}: the local inbound really exits "
                "elsewhere. (This proves the proxy path works for "
                "this endpoint, not that every rule is correct.)",
                f"直连出口 {direct_ip}，经代理出口 {proxy_ip}：本地入站"
                "确实从别处出去。（这证明代理路径对该端点有效，"
                "不证明每条规则都正确。）"))
    elif direct_ip and proxy is None:
        findings.append(_finding(
            lang, Severity.INFO, "live/egress-ok",
            "Direct egress IP fetched",
            "已查到直连出口 IP",
            f"Direct egress IP is {direct_ip} (no local proxy "
            "inbound to compare).",
            f"直连出口 IP 是 {direct_ip}（无本地代理入站可对比）。"))
    return LiveCheck("egress", _status_of(findings), findings, data)


def _answers_of(result: dict[str, Any]) -> list[str]:
    return [a["data"] for a in result.get("answers", [])
            if a.get("type") in ("A", "AAAA")]


def _check_dns(plan: LivePlan, deps: LiveDeps) -> LiveCheck:
    lang, o = plan.options.lang, plan.options
    findings: list[Finding] = []
    data: dict[str, Any] = {}
    if plan.dns_test_names:
        names = plan.dns_test_names
        data["test_domain"] = o.dns_test_domain
        data["query_names"] = names
        # Config path: local DNS inbound if present, else first DoH.
        config_result: dict[str, Any] | None = None
        if plan.dns_inbound:
            try:
                config_result = deps.dns_udp(plan.dns_inbound.host,
                                             plan.dns_inbound.port,
                                             names["config_path"], o.timeout)
                data["config_path"] = {"via": "local-dns-inbound",
                                       **config_result}
            except (OSError, ValueError) as exc:
                data["config_path"] = {"via": "local-dns-inbound",
                                       "error": str(exc)}
                findings.append(_finding(
                    lang, Severity.WARN, "live/dns-test-config-path-failed",
                    "Config DNS path did not answer the leak-test query",
                    "配置 DNS 路径没有回答泄漏测试查询",
                    f"Query '{names['config_path']}' to local DNS "
                    f"inbound {plan.dns_inbound.host}:"
                    f"{plan.dns_inbound.port} failed: {exc}. Is the "
                    "core running with this config?",
                    f"向本地 DNS 入站 {plan.dns_inbound.host}:"
                    f"{plan.dns_inbound.port} 查询 "
                    f"'{names['config_path']}' 失败：{exc}。"
                    "核心是否正以此配置运行？",
                    path=plan.dns_inbound.path,
                    hint_en="Start the core, then re-run; check the "
                            "authoritative logs for whichever name "
                            "did arrive.",
                    hint_zh="启动核心后重跑；查看权威日志中实际到达的查询名。"))
        elif plan.doh_endpoints:
            endpoint = plan.doh_endpoints[0]
            try:
                config_result = deps.doh_query(
                    endpoint.url, names["config_path"], o.timeout,
                    allow_private=o.allow_private_endpoints)
                data["config_path"] = {"via": "doh-direct",
                                       "endpoint": endpoint.display,
                                       **config_result}
                if endpoint.via_proxy_hint:
                    findings.append(_finding(
                        lang, Severity.INFO, "live/dns-test-doh-bypass",
                        "DoH query bypassed the core's detour",
                        "DoH 查询绕过了核心的 detour",
                        "The config sends this DoH server via the "
                        "proxy, but the live query went direct (no "
                        "local DNS inbound to ask), so its resolver "
                        "evidence describes a direct DoH query, not "
                        "the core's DNS path.",
                        "配置中该 DoH 服务器经代理出站，但实时查询是直连的"
                        "（没有本地 DNS 入站可问），因此其解析器证据描述的"
                        "是直连 DoH 查询，不是核心的 DNS 路径。",
                        path=endpoint.path))
            except (OSError, ValueError, ssl.SSLError) as exc:
                data["config_path"] = {"via": "doh-direct",
                                       "endpoint": endpoint.display,
                                       "error": str(exc)}
                findings.append(_finding(
                    lang, Severity.WARN, "live/dns-test-config-path-failed",
                    "Config DNS path did not answer the leak-test query",
                    "配置 DNS 路径没有回答泄漏测试查询",
                    f"DoH query '{names['config_path']}' to "
                    f"{endpoint.display} failed: {exc}.",
                    f"向 {endpoint.display} 的 DoH 查询 "
                    f"'{names['config_path']}' 失败：{exc}。",
                    path=endpoint.path))
        else:
            data["config_path"] = {"via": None}
            findings.append(_finding(
                lang, Severity.WARN, "live/dns-test-no-config-path",
                "No config DNS path to test",
                "没有可测试的配置 DNS 路径",
                "The config has neither a local DNS inbound nor a "
                "DoH endpoint, so only the system-resolver query "
                "was sent. Add a DNS inbound (sing-box) or "
                "dns.listen (mihomo) to test the core's own path.",
                "配置既没有本地 DNS 入站也没有 DoH 端点，因此只发送了"
                "系统解析器查询。添加 DNS 入站（sing-box）或 dns.listen"
                "（mihomo）即可测试核心自身的路径。",
                hint_en="Add a local DNS inbound, start the core, "
                        "and re-run with --dns-test-domain.",
                hint_zh="添加本地 DNS 入站，启动核心，再带 "
                        "--dns-test-domain 重跑。"))
        # System resolver path.
        system_ips: list[str] | None = None
        try:
            system_ips = deps.system_resolve(names["system"], o.timeout)
            data["system"] = {"answers": system_ips}
        except (OSError, TimeoutError) as exc:
            data["system"] = {"error": str(exc)}
        if system_ips:
            findings.append(_finding(
                lang, Severity.WARN, "live/dns-test-system-resolved",
                "Random leak-test name resolved via system resolver",
                "随机泄漏测试域名经系统解析器解析成功",
                f"'{names['system']}' unexpectedly resolved to "
                f"{', '.join(system_ips)}. A unique random subdomain "
                "should be NXDOMAIN unless your domain has a "
                "wildcard record or a resolver is synthesizing "
                "answers -- either way, check the authoritative logs "
                "before drawing conclusions.",
                f"'{names['system']}' 意外解析为 "
                f"{', '.join(system_ips)}。唯一随机子域名应为 NXDOMAIN，"
                "除非你的域名有泛解析记录或解析器在合成答案——"
                "无论哪种，先看权威日志再下结论。"))
        findings.append(_finding(
            lang, Severity.INFO, "live/dns-test-sent",
            "Leak-test queries sent; check authoritative logs",
            "泄漏测试查询已发送；请查看权威日志",
            f"Sent '{names['config_path']}' via the config DNS "
            f"path and '{names['system']}' via the system resolver. "
            "The evidence is in your authoritative server's logs: "
            "the source IP that asked for the config-path name is "
            "the resolver the core actually used; if it is your "
            "ISP/system resolver, DNS is leaking. ai-proxy-doctor "
            "cannot see those logs and does not guess.",
            f"已通过配置 DNS 路径发送 '{names['config_path']}'，"
            f"通过系统解析器发送 '{names['system']}'。证据在你的权威"
            "服务器日志中：查询配置路径域名的来源 IP 就是核心实际"
            "使用的解析器；若它是你的 ISP/系统解析器，说明 DNS 在泄漏。"
            "ai-proxy-doctor 看不到那些日志，也不会猜测。",
            hint_en="Compare the two source IPs in the authoritative "
                    "logs; they should differ, and the config-path "
                    "one should be your configured resolver's egress.",
            hint_zh="对比权威日志中两个来源 IP；它们应不同，且配置路径的"
                    "那个应是你所配置解析器的出口。"))
        return LiveCheck("dns", _status_of(findings), findings, data)

    # Limited mode: DoH endpoints in config vs system resolver.
    data["limited"] = True
    data["query_name"] = o.foreign_domain
    endpoints = plan.doh_endpoints or [
        DohEndpoint(url=u, via_proxy_hint=False, path="reference-doh")
        for u in REFERENCE_DOH_URLS]
    if not plan.doh_endpoints:
        data["reference_doh"] = list(REFERENCE_DOH_URLS)
        findings.append(_finding(
            lang, Severity.INFO, "live/dns-reference-doh",
            "No DoH in config; using Cloudflare/Quad9 reference DoH",
            "配置无 DoH；使用 Cloudflare/Quad9 参考 DoH",
            "Limited comparison only: reference resolvers are "
            "Cloudflare (cloudflare-dns.com) and Quad9 "
            "(dns.quad9.net, privacy-focused nonprofit), disclosed "
            "before the query. For real leak evidence use "
            "--dns-test-domain with a domain you control. No "
            "third-party leak-test site is ever used.",
            "仅为受限对比：参考解析器为 Cloudflare"
            "（cloudflare-dns.com）和 Quad9（dns.quad9.net，注重隐私的"
            "非营利组织），查询前已披露。要拿真实泄漏证据，请用你控制"
            "的域名加 --dns-test-domain。永不使用第三方泄漏测试网站。",
            hint_en="Pass --dns-test-domain for authoritative evidence.",
            hint_zh="加 --dns-test-domain 拿权威证据。"))
    try:
        system_ips = deps.system_resolve(o.foreign_domain, o.timeout)
        data["system"] = {"answers": system_ips}
    except (OSError, TimeoutError) as exc:
        system_ips = []
        data["system"] = {"error": str(exc)}
        findings.append(_finding(
            lang, Severity.WARN, "live/dns-system-failed",
            "System resolver query failed",
            "系统解析器查询失败",
            f"System resolver could not resolve "
            f"'{o.foreign_domain}': {exc}",
            f"系统解析器无法解析 '{o.foreign_domain}'：{exc}"))
    data["doh"] = []
    for endpoint in endpoints:
        entry: dict[str, Any] = {"endpoint": endpoint.display,
                                 "via_proxy_hint": endpoint.via_proxy_hint}
        try:
            result = deps.doh_query(
                endpoint.url, o.foreign_domain, o.timeout,
                allow_private=o.allow_private_endpoints)
        except (OSError, ValueError, ssl.SSLError) as exc:
            entry["error"] = str(exc)
            data["doh"].append(entry)
            findings.append(_finding(
                lang, Severity.WARN, "live/dns-doh-failed",
                "DoH endpoint did not answer",
                "DoH 端点没有回答",
                f"DoH query for '{o.foreign_domain}' to "
                f"{endpoint.display} failed: {exc}. The query went "
                "direct; if the config detours this server via the "
                "proxy, direct reachability may legitimately differ.",
                f"向 {endpoint.display} 的 DoH 查询 "
                f"'{o.foreign_domain}' 失败：{exc}。该查询是直连的；"
                "若配置中此服务器经代理出站，直连可达性本就可以不同。",
                path=endpoint.path,
                hint_en="Check the endpoint is reachable, or test "
                        "through the running core's DNS inbound.",
                hint_zh="确认端点可达，或通过运行中核心的 DNS 入站测试。"))
            continue
        answers = _answers_of(result)
        entry.update({"rcode": result.get("rcode"), "answers": answers})
        data["doh"].append(entry)
        overlap = sorted(set(answers) & set(system_ips))
        if answers and system_ips and overlap:
            findings.append(_finding(
                lang, Severity.INFO, "live/dns-answers-overlap",
                "DoH and system answers overlap (limited evidence)",
                "DoH 与系统解析答案有重叠（证据有限）",
                f"{endpoint.display} answered {', '.join(answers)} "
                f"for '{o.foreign_domain}'; the system resolver "
                f"answered {', '.join(system_ips)}. Overlap is "
                "expected for popular domains and proves nothing "
                "about leaks either way.",
                f"{endpoint.display} 对 '{o.foreign_domain}' 的答案是 "
                f"{', '.join(answers)}；系统解析器答案是 "
                f"{', '.join(system_ips)}。热门域名答案重叠很正常，"
                "不能证明或排除泄漏。",
                path=endpoint.path))
        elif answers and system_ips:
            findings.append(_finding(
                lang, Severity.INFO, "live/dns-answers-differ",
                "DoH and system answers differ (limited evidence)",
                "DoH 与系统解析答案不同（证据有限）",
                f"{endpoint.display} answered {', '.join(answers)} "
                f"for '{o.foreign_domain}'; the system resolver "
                f"answered {', '.join(system_ips)}. Different "
                "answers are normal (CDN/geo), and this direct DoH "
                "query bypasses the core's detour, so this is not "
                "leak evidence -- use --dns-test-domain for that.",
                f"{endpoint.display} 对 '{o.foreign_domain}' 的答案是 "
                f"{', '.join(answers)}；系统解析器答案是 "
                f"{', '.join(system_ips)}。答案不同很正常（CDN/地域），"
                "且此直连 DoH 查询绕过了核心的 detour，因此这不是泄漏"
                "证据——要证据请用 --dns-test-domain。",
                path=endpoint.path))
        else:
            findings.append(_finding(
                lang, Severity.INFO, "live/dns-doh-ok",
                "DoH endpoint answered",
                "DoH 端点已回答",
                f"{endpoint.display} answered rcode "
                f"{result.get('rcode')} with "
                f"{', '.join(answers) or 'no A/AAAA answers'} for "
                f"'{o.foreign_domain}' (direct query; limited "
                "evidence, see --dns-test-domain).",
                f"{endpoint.display} 对 '{o.foreign_domain}' 返回 "
                f"rcode {result.get('rcode')}，答案 "
                f"{', '.join(answers) or '无 A/AAAA 答案'}"
                "（直连查询；证据有限，见 --dns-test-domain）。",
                path=endpoint.path))
    return LiveCheck("dns", _status_of(findings), findings, data)


def _in_fake_range(ip_text: str, ranges: list[str]) -> bool:
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    for r in ranges:
        try:
            if ip in ipaddress.ip_network(r, strict=False):
                return True
        except ValueError:
            continue
    return False


def _check_fakeip(plan: LivePlan, deps: LiveDeps) -> LiveCheck:
    lang, o = plan.options.lang, plan.options
    if not plan.dns_inbound:
        return LiveCheck("fakeip", "skip", [_finding(
            lang, Severity.INFO, "live/fakeip-no-inbound",
            "No local DNS inbound; FakeIP spot check skipped",
            "无本地 DNS 入站；跳过 FakeIP 抽查",
            "FakeIP/routing can only be spot-checked by asking the "
            "running core's DNS inbound, and this config has none "
            "(sing-box: an inbound of type dns; mihomo: dns.listen).",
            "FakeIP/分流只能通过询问运行中核心的 DNS 入站来抽查，"
            "而此配置没有（sing-box：type 为 dns 的入站；"
            "mihomo：dns.listen）。",
            hint_en="Add a local DNS inbound and start the core to "
                    "enable this check.",
            hint_zh="添加本地 DNS 入站并启动核心即可启用此检查。")],
            {"reason": "no-dns-inbound", "fake_ranges": plan.fake_ranges})
    inbound = plan.dns_inbound
    findings: list[Finding] = []
    data: dict[str, Any] = {"dns_inbound": inbound.to_dict(),
                            "fake_ranges": plan.fake_ranges, "queries": {}}
    expectations = [
        ("cn", o.cn_domain, False),
        ("foreign", o.foreign_domain, True),
    ]
    for label, domain, expect_fake in expectations:
        try:
            result = deps.dns_udp(inbound.host, inbound.port, domain,
                                  o.timeout)
        except (OSError, ValueError) as exc:
            data["queries"][label] = {"domain": domain, "error": str(exc)}
            findings.append(_finding(
                lang, Severity.WARN, "live/fakeip-inbound-unreachable",
                "Local DNS inbound did not answer",
                "本地 DNS 入站没有回答",
                f"DNS query for '{domain}' to {inbound.host}:"
                f"{inbound.port} failed: {exc}. The core is probably "
                "not running with this config, so FakeIP/routing "
                "could not be verified live.",
                f"向 {inbound.host}:{inbound.port} 查询 '{domain}' "
                f"失败：{exc}。核心多半没有以此配置运行，"
                "因此无法实时验证 FakeIP/分流。",
                path=inbound.path,
                hint_en="Start the core with this config, then re-run.",
                hint_zh="以此配置启动核心后重跑。"))
            continue
        answers = _answers_of(result)
        fake = [a for a in answers if _in_fake_range(a, plan.fake_ranges)]
        data["queries"][label] = {"domain": domain,
                                  "rcode": result.get("rcode"),
                                  "answers": answers, "fake_answers": fake}
        if not answers:
            findings.append(_finding(
                lang, Severity.WARN, "live/fakeip-no-answer",
                "Local DNS inbound returned no address",
                "本地 DNS 入站没有返回地址",
                f"'{domain}' via {inbound.host}:{inbound.port} "
                f"returned rcode {result.get('rcode')} with no "
                "A/AAAA answer.",
                f"经 {inbound.host}:{inbound.port} 查询 '{domain}' "
                f"返回 rcode {result.get('rcode')}，无 A/AAAA 答案。",
                path=inbound.path))
            continue
        if not plan.fake_ranges:
            findings.append(_finding(
                lang, Severity.INFO, "live/fakeip-no-range",
                "Answers recorded; no FakeIP range in config",
                "已记录答案；配置中无 FakeIP 网段",
                f"'{domain}' answered {', '.join(answers)} via the "
                "local DNS inbound. The config declares no FakeIP "
                "range, so there is no fake/real expectation to "
                "check against.",
                f"'{domain}' 经本地 DNS 入站的答案是 "
                f"{', '.join(answers)}。配置未声明 FakeIP 网段，"
                "因此没有 fake/real 预期可核对。",
                path=inbound.path))
            continue
        if expect_fake and fake:
            findings.append(_finding(
                lang, Severity.INFO, "live/fakeip-ok",
                "Foreign domain got a FakeIP answer",
                "国外域名得到 FakeIP 答案",
                f"'{domain}' answered {', '.join(answers)}, inside "
                f"the configured FakeIP range "
                f"({', '.join(plan.fake_ranges)}): the running core "
                "really is handing out fake addresses for foreign "
                "domains.",
                f"'{domain}' 的答案是 {', '.join(answers)}，位于配置的 "
                f"FakeIP 网段（{', '.join(plan.fake_ranges)}）内："
                "运行中的核心确实在为国外域名发放 fake 地址。",
                path=inbound.path))
        elif expect_fake and not fake:
            findings.append(_finding(
                lang, Severity.WARN, "live/fakeip-foreign-real",
                "Foreign domain got a real IP, not FakeIP",
                "国外域名得到真实 IP，不是 FakeIP",
                f"'{domain}' answered {', '.join(answers)}, outside "
                f"the FakeIP range ({', '.join(plan.fake_ranges)}). "
                "It may be in a fake-ip-filter, matched by a direct "
                "DNS rule, or FakeIP may not be active in the "
                "running core.",
                f"'{domain}' 的答案是 {', '.join(answers)}，位于 FakeIP "
                f"网段（{', '.join(plan.fake_ranges)}）之外。"
                "它可能在 fake-ip-filter 中、被直连 DNS 规则命中，"
                "或运行中的核心未启用 FakeIP。",
                path=inbound.path,
                hint_en="Check fake-ip-filter / DNS rules for this "
                        "domain, or spot-check with --foreign-domain "
                        "set to a domain that should be proxied.",
                hint_zh="检查该域名的 fake-ip-filter / DNS 规则，"
                        "或把 --foreign-domain 换成应走代理的域名抽查。"))
        elif not expect_fake and fake:
            findings.append(_finding(
                lang, Severity.WARN, "live/fakeip-cn-fake",
                "CN domain got a FakeIP answer",
                "国内域名得到 FakeIP 答案",
                f"'{domain}' answered {', '.join(answers)}, inside "
                "the FakeIP range. In a CN-direct split setup CN "
                "domains usually get real answers; if your design "
                "fake-IPs everything, this is expected -- otherwise "
                "the CN DNS rule may not be matching.",
                f"'{domain}' 的答案是 {', '.join(answers)}，位于 FakeIP "
                "网段内。在国内直连分流中，国内域名通常得到真实答案；"
                "若你的设计是全部 FakeIP，这属预期——否则可能是国内 "
                "DNS 规则没有命中。",
                path=inbound.path,
                hint_en="Check the CN DNS rule / fake-ip-filter, or "
                        "ignore if all-fake is intentional.",
                hint_zh="检查国内 DNS 规则 / fake-ip-filter，"
                        "若全部 FakeIP 是有意设计可忽略。"))
        else:
            findings.append(_finding(
                lang, Severity.INFO, "live/fakeip-cn-real",
                "CN domain got a real IP answer",
                "国内域名得到真实 IP 答案",
                f"'{domain}' answered {', '.join(answers)}, outside "
                "the FakeIP range, as expected for CN-direct split "
                "routing.",
                f"'{domain}' 的答案是 {', '.join(answers)}，位于 FakeIP "
                "网段之外，符合国内直连分流的预期。",
                path=inbound.path))
    return LiveCheck("fakeip", _status_of(findings), findings, data)


_CHECK_FUNCS = {
    "binary": _check_binary,
    "node": _check_nodes,
    "egress": _check_egress,
    "dns": _check_dns,
    "fakeip": _check_fakeip,
}


def run_live(plan: LivePlan, deps: LiveDeps | None = None) -> LiveReport:
    """Run the planned live checks.  Failures become findings."""
    deps = deps or LiveDeps()
    lang = plan.options.lang
    checks: list[LiveCheck] = []
    for section in LIVE_SECTIONS:
        if section in plan.options.skip:
            checks.append(LiveCheck(section, "skip", [_finding(
                lang, Severity.INFO, f"live/{section}-skipped",
                f"{section} check skipped (--skip)",
                f"跳过 {section} 检查（--skip）",
                f"The {section} live check was skipped at the "
                "user's request; nothing was sent for it.",
                f"{section} 实时检查按用户要求跳过；未为它发送任何数据。")],
                {"reason": "skip-flag"}))
            continue
        try:
            checks.append(_CHECK_FUNCS[section](plan, deps))
        except Exception as exc:  # failures are findings, not crashes
            checks.append(LiveCheck(section, "fail", [_finding(
                lang, Severity.ERROR, "live/internal-error",
                "Live check failed unexpectedly",
                "实时检查意外失败",
                f"The {section} live check raised "
                f"{type(exc).__name__}: {exc}. This is a "
                "ai-proxy-doctor bug or an environment problem, not "
                "evidence about the config.",
                f"{section} 实时检查抛出 {type(exc).__name__}：{exc}。"
                "这是 ai-proxy-doctor 的 bug 或环境问题，"
                "不是关于配置的证据。")],
                {"error": f"{type(exc).__name__}: {exc}"}))
    return LiveReport(core=plan.core, source=plan.source,
                      disclosure=plan.disclosure, checks=checks)


# --------------------------------------------------------------------------- #
# Default network implementations (stdlib only, timeouts everywhere)
# --------------------------------------------------------------------------- #

def _probe_tcp(node: Node, timeout: float) -> dict[str, Any]:
    started = time.monotonic()
    try:
        sock = socket.create_connection((node.host, node.port),
                                        timeout=timeout)
    except OSError as exc:
        raise LiveProbeError(str(exc), stage="tcp") from exc
    tcp_ms = round((time.monotonic() - started) * 1000, 1)
    result: dict[str, Any] = {"tcp_ms": tcp_ms}
    try:
        peer = sock.getpeername()
        result["peer"] = f"{peer[0]}:{peer[1]}"
    except OSError:
        pass
    if not node.tls:
        sock.close()
        return result
    # Reachability only: certificate is deliberately NOT verified
    # (Reality/camouflage and self-signed nodes would fail verification
    # for reasons unrelated to reachability; tls.insecure and SNI
    # correctness are static-audit territory).  No application data.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    tls_started = time.monotonic()
    try:
        sock.settimeout(timeout)
        wrapped = context.wrap_socket(sock,
                                      server_hostname=node.sni or node.host)
    except (OSError, ssl.SSLError) as exc:
        try:
            sock.close()
        except OSError:
            pass
        raise LiveProbeError(str(exc), stage="tls",
                             data={"tcp_ms": tcp_ms}) from exc
    result["tls_ms"] = round((time.monotonic() - tls_started) * 1000, 1)
    try:
        result["tls_version"] = wrapped.version()
        cipher = wrapped.cipher()
        if cipher:
            result["tls_cipher"] = cipher[0]
    except (OSError, ssl.SSLError):
        pass
    wrapped.close()
    return result


class _BufferedSocket:
    """Socket wrapper with a leftover-bytes buffer (proxy CONNECT)."""

    def __init__(self, sock: Any, buffer: bytes = b""):
        self._sock = sock
        self._buffer = buffer

    def recv(self, size: int) -> bytes:
        if self._buffer:
            out, self._buffer = self._buffer[:size], self._buffer[size:]
            return out
        return self._sock.recv(size)

    def sendall(self, data: bytes) -> None:
        self._sock.sendall(data)

    def settimeout(self, timeout: float) -> None:
        self._sock.settimeout(timeout)

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

    def unwrap_raw(self) -> Any:
        """Raw socket for TLS wrapping; buffered bytes would be lost.

        Only called right after CONNECT where a well-behaved proxy
        sends nothing beyond the header terminator; any leftover is
        an error rather than silently dropped TLS bytes.
        """
        if self._buffer:
            raise LiveProbeError(
                "proxy sent unexpected bytes after CONNECT headers",
                stage="proxy")
        return self._sock


def _read_until(sock: Any, marker: bytes, limit: int,
                deadline: float) -> tuple[bytes, bytes]:
    data = b""
    while marker not in data:
        if len(data) > limit:
            raise LiveProbeError("response headers too large", stage="http")
        if time.monotonic() > deadline:
            raise TimeoutError("timed out reading response")
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    head, _, rest = data.partition(marker)
    return head, rest


def _connect_via_proxy(proxy: LocalProxy, host: str, port: int,
                       timeout: float) -> _BufferedSocket:
    raw = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    raw.settimeout(timeout)
    deadline = time.monotonic() + timeout
    try:
        if proxy.kind in ("mixed", "http"):
            authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            raw.sendall((f"CONNECT {authority} HTTP/1.1\r\n"
                         f"Host: {authority}\r\n"
                         f"User-Agent: {_USER_AGENT}\r\n"
                         "Proxy-Connection: close\r\n\r\n").encode())
            buffered = _BufferedSocket(raw)
            head, rest = _read_until(buffered, b"\r\n\r\n", 16384, deadline)
            status_line = head.split(b"\r\n", 1)[0].decode("latin-1")
            parts = status_line.split(" ", 2)
            if len(parts) < 2 or parts[1] != "200":
                raise LiveProbeError(
                    f"proxy CONNECT failed: {status_line}", stage="proxy")
            return _BufferedSocket(raw, rest)
        # SOCKS5, no-auth only (credentials are never sent).
        raw.sendall(b"\x05\x01\x00")
        greeting = _recv_exact(raw, 2, deadline)
        if greeting != b"\x05\x00":
            raise LiveProbeError(
                "SOCKS5 proxy requires auth or refused no-auth",
                stage="proxy")
        host_bytes = host.encode("idna")
        if len(host_bytes) > 255:
            raise LiveProbeError("target host too long for SOCKS5",
                                 stage="proxy")
        raw.sendall(b"\x05\x01\x00\x03" + bytes([len(host_bytes)])
                    + host_bytes + struct.pack("!H", port))
        reply = _recv_exact(raw, 4, deadline)
        if len(reply) < 4 or reply[1] != 0:
            code = reply[1] if len(reply) > 1 else "?"
            raise LiveProbeError(f"SOCKS5 connect failed (reply {code})",
                                 stage="proxy")
        atyp = reply[3]
        if atyp == 1:
            _recv_exact(raw, 4 + 2, deadline)
        elif atyp == 3:
            length = _recv_exact(raw, 1, deadline)[0]
            _recv_exact(raw, length + 2, deadline)
        elif atyp == 4:
            _recv_exact(raw, 16 + 2, deadline)
        else:
            raise LiveProbeError("SOCKS5 reply has unknown address type",
                                 stage="proxy")
        return _BufferedSocket(raw)
    except Exception:
        try:
            raw.close()
        except OSError:
            pass
        raise


def _recv_exact(sock: Any, size: int, deadline: float) -> bytes:
    data = b""
    while len(data) < size:
        if time.monotonic() > deadline:
            raise TimeoutError("timed out reading from proxy")
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise LiveProbeError("proxy closed the connection",
                                 stage="proxy")
        data += chunk
    return data


def _connect_direct_pinned(host: str, port: int, scheme: str,
                           timeout: float, *,
                           allow_private: bool = False,
                           resolver=None) -> _BufferedSocket:
    """Connect to a validated IP for ``host``; never re-resolve.

    The name is resolved once, every address must pass the shared
    fetch policy, and the socket goes to one of those addresses
    while TLS SNI/certificate verification keeps the original
    hostname.  Connecting by name would let a rebinding answer
    substitute a private/metadata address after validation.
    """
    if is_local_fetch_name(host) and not allow_private:
        raise LiveProbeError(
            "endpoint host is a local name; refusing to fetch it "
            "(SSRF guard; for a LAN endpoint you control, add "
            "--allow-private-endpoints)", stage="ssrf")
    try:
        ips = resolve_fetch_ips(host, port, resolver=resolver,
                                allow_private=allow_private)
    except ValueError as exc:
        raise LiveProbeError(
            f"endpoint {exc}"
            + ("" if allow_private else
               "; for a LAN endpoint you control, add "
               "--allow-private-endpoints"),
            stage="ssrf") from None
    last_error: Exception | None = None
    for ip in ips:
        raw = None
        try:
            raw = socket.create_connection((ip, port), timeout=timeout)
            raw.settimeout(timeout)
            if scheme == "https":
                context = ssl.create_default_context()
                wrapped = context.wrap_socket(raw,
                                              server_hostname=host)
                wrapped.settimeout(timeout)
                return _BufferedSocket(wrapped)
            return _BufferedSocket(raw)
        except (OSError, ssl.SSLError) as exc:
            last_error = exc
            if raw is not None:
                try:
                    raw.close()
                except OSError:
                    pass
    assert last_error is not None
    raise last_error


def _http_raw(url: str, method: str, body: bytes | None,
              headers: dict[str, str], timeout: float,
              proxy: LocalProxy | None, *,
              allow_private: bool = False,
              resolver=None) -> tuple[int, bytes]:
    """Minimal HTTP/1.1 client: direct, HTTP CONNECT, or SOCKS5.

    HTTPS certificates ARE verified here (egress/DoH endpoints are
    public services, unlike proxy nodes).  Direct connections are
    pinned to a validated IP (see ``_connect_direct_pinned``);
    through the user's local proxy the core resolves the name,
    which is the path egress-via-proxy exists to measure.
    Redirects are returned, never followed.
    """
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise LiveProbeError(f"unsupported URL: {_display_url(url)}",
                             stage="http")
    if parts.username or parts.password:
        raise LiveProbeError(
            "endpoint URL must not contain credentials", stage="http")
    try:
        host = normalize_fetch_host(parts.hostname)
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except (ValueError, UnicodeError):
        raise LiveProbeError(f"unsupported URL: {_display_url(url)}",
                             stage="http") from None
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    deadline = time.monotonic() + timeout
    if proxy is not None:
        buffered = _connect_via_proxy(proxy, host, port, timeout)
        if parts.scheme == "https":
            context = ssl.create_default_context()
            raw_sock = buffered.unwrap_raw()
            raw_sock.settimeout(timeout)
            wrapped = context.wrap_socket(raw_sock,
                                          server_hostname=host)
            wrapped.settimeout(timeout)
            buffered = _BufferedSocket(wrapped)
    else:
        buffered = _connect_direct_pinned(
            host, port, parts.scheme, timeout,
            allow_private=allow_private, resolver=resolver)
    sock: Any = buffered
    try:
        default_port = 443 if parts.scheme == "https" else 80
        authority = f"[{host}]" if ":" in host else host
        if port != default_port:
            authority += f":{port}"
        lines = [f"{method} {path} HTTP/1.1", f"Host: {authority}",
                 f"User-Agent: {_USER_AGENT}", "Connection: close",
                 "Accept: application/json, text/plain, */*"]
        for key, value in headers.items():
            lines.append(f"{key}: {value}")
        if body is not None:
            lines.append(f"Content-Length: {len(body)}")
        request = ("\r\n".join(lines) + "\r\n\r\n").encode()
        if body:
            request += body
        sock.sendall(request)
        head, rest = _read_until(sock, b"\r\n\r\n", 32768, deadline)
        status_line = head.split(b"\r\n", 1)[0].decode("latin-1")
        status_parts = status_line.split(" ", 2)
        try:
            status = int(status_parts[1])
        except (IndexError, ValueError) as exc:
            raise LiveProbeError(f"bad HTTP response: {status_line}",
                                 stage="http") from exc
        header_map: dict[str, str] = {}
        for line in head.split(b"\r\n")[1:]:
            if b":" in line:
                key, _, value = line.partition(b":")
                header_map[key.decode("latin-1").strip().lower()] = \
                    value.decode("latin-1").strip()
        body_bytes = rest
        content_length = header_map.get("content-length")
        while len(body_bytes) < _MAX_BODY:
            if content_length is not None:
                try:
                    if len(body_bytes) >= int(content_length):
                        break
                except ValueError:
                    pass
            if time.monotonic() > deadline:
                raise TimeoutError("timed out reading HTTP body")
            chunk = sock.recv(8192)
            if not chunk:
                break
            body_bytes += chunk
        if header_map.get("transfer-encoding", "").lower() == "chunked":
            body_bytes = _decode_chunked(body_bytes)
        elif content_length is not None:
            try:
                body_bytes = body_bytes[:int(content_length)]
            except ValueError:
                pass
        return status, body_bytes[:_MAX_BODY]
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _decode_chunked(data: bytes) -> bytes:
    out = b""
    pos = 0
    while pos < len(data):
        end = data.find(b"\r\n", pos)
        if end == -1:
            break
        try:
            size = int(data[pos:end].split(b";")[0].strip(), 16)
        except ValueError:
            break
        if size == 0:
            break
        out += data[end + 2:end + 2 + size]
        pos = end + 2 + size + 2
        if len(out) > _MAX_BODY:
            break
    return out


def _http_get(url: str, timeout: float,
              proxy: LocalProxy | None, *,
              allow_private: bool = False,
              resolver=None) -> tuple[int, bytes]:
    return _http_raw(url, "GET", None, {}, timeout, proxy,
                     allow_private=allow_private, resolver=resolver)


# --- DNS wire format ------------------------------------------------------- #

_QTYPE = {"A": 1, "AAAA": 28}
_TYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 28: "AAAA", 65: "HTTPS"}


def build_dns_query(name: str, qtype: str = "A",
                    qid: int | None = None) -> bytes:
    if qid is None:
        qid = secrets.randbelow(65536)
    flags = 0x0100  # recursion desired
    packet = struct.pack("!HHHHHH", qid, flags, 1, 0, 0, 0)
    for label in name.rstrip(".").split("."):
        encoded = label.encode("idna")
        if not (1 <= len(encoded) <= 63):
            raise ValueError(f"invalid DNS label in {name!r}")
        packet += bytes([len(encoded)]) + encoded
    packet += b"\x00" + struct.pack("!HH", _QTYPE[qtype], 1)
    return packet


def _read_dns_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    next_offset = offset
    seen = 0
    while True:
        if offset >= len(data):
            raise ValueError("truncated DNS name")
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("truncated DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                next_offset = offset + 2
            jumped = True
            offset = pointer
            seen += 1
            if seen > 20:
                raise ValueError("DNS compression loop")
            continue
        offset += 1
        if offset + length > len(data):
            raise ValueError("truncated DNS label")
        labels.append(data[offset:offset + length].decode("utf-8", "replace"))
        offset += length
    return ".".join(labels), (next_offset if jumped else offset)


def parse_dns_response(data: bytes) -> dict[str, Any]:
    if len(data) < 12:
        raise ValueError("DNS response too short")
    qid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    offset = 12
    questions: list[str] = []
    for _ in range(qd):
        _name, offset = _read_dns_name(data, offset)
        questions.append(_name.lower().rstrip("."))
        offset += 4
        if offset > len(data):
            raise ValueError("truncated DNS question")
    answers: list[dict[str, Any]] = []
    for _ in range(an):
        name, offset = _read_dns_name(data, offset)
        if offset + 10 > len(data):
            raise ValueError("truncated DNS answer")
        rtype, _rclass, ttl, rdlen = struct.unpack(
            "!HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlen]
        if len(rdata) < rdlen:
            raise ValueError("truncated DNS rdata")
        if rtype == 1 and rdlen == 4:
            value = str(ipaddress.IPv4Address(rdata))
        elif rtype == 28 and rdlen == 16:
            value = str(ipaddress.IPv6Address(rdata))
        elif rtype == 5:
            value, _ = _read_dns_name(data, offset)
        else:
            value = rdata.hex()
        answers.append({"name": name,
                        "type": _TYPE_NAMES.get(rtype, str(rtype)),
                        "ttl": ttl, "data": value})
        offset += rdlen
    return {"id": qid, "rcode": flags & 0x000F,
            "qr": bool(flags & 0x8000), "questions": questions,
            "truncated": bool(flags & 0x0200), "answers": answers}


def _dns_udp(host: str, port: int, name: str,
             timeout: float) -> dict[str, Any]:
    query = build_dns_query(name, "A")
    qid = struct.unpack("!H", query[:2])[0]
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        sock.sendto(query, (host, port))
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"no DNS answer from {host}:{port} within {timeout:g}s")
            sock.settimeout(remaining)
            data, addr = sock.recvfrom(4096)
            try:
                result = parse_dns_response(data)
            except ValueError:
                continue
            if (result["id"] == qid and result.get("qr")
                    and addr[1] == port
                    and name.lower().rstrip(".")
                    in result.get("questions", [])):
                return result
            # Stray/spoofed/mismatched packet: keep waiting.
    finally:
        sock.close()


def _doh_query(endpoint_url: str, name: str,
               timeout: float, *,
               allow_private: bool = False,
               resolver=None) -> dict[str, Any]:
    query = build_dns_query(name, "A")
    status, body = _http_raw(
        endpoint_url, "POST", query,
        {"Content-Type": "application/dns-message",
         "Accept": "application/dns-message"},
        timeout, None, allow_private=allow_private,
        resolver=resolver)
    if status != 200:
        raise LiveProbeError(f"DoH endpoint returned HTTP {status}",
                             stage="doh")
    return parse_dns_response(body)


def _system_resolve(name: str, timeout: float) -> list[str]:
    """Resolve via the system resolver with a bounded wait.

    getaddrinfo has no timeout parameter, so it runs on a daemon
    thread; on timeout the caller proceeds (the thread may linger
    until the OS resolver returns, but never blocks the report).
    """
    outcome: dict[str, Any] = {}

    def work() -> None:
        try:
            infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
            outcome["ips"] = sorted({info[4][0] for info in infos})
        except OSError as exc:
            outcome["error"] = exc

    thread = threading.Thread(target=work, daemon=True,
                              name="ai-proxy-doctor-system-resolve")
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise TimeoutError(
            f"system resolver did not answer within {timeout:g}s")
    if "error" in outcome:
        raise outcome["error"]
    return outcome.get("ips", [])


# --------------------------------------------------------------------------- #
# CLI: ai-proxy-doctor live config [options]
# --------------------------------------------------------------------------- #

def build_live_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-proxy-doctor live",
        description=(
            "Opt-in LIVE verification: network evidence, not config "
            "inference. Runs the core binary's validate-only mode if "
            "present, probes node reachability/latency (TCP + TLS "
            "handshake, no credentials), optionally compares egress "
            "IP direct vs via the local proxy inbound (--egress), "
            "tests DNS via your own authoritative domain "
            "(--dns-test-domain) or a limited DoH-vs-system "
            "comparison, and spot-checks FakeIP answers from the "
            "local DNS inbound. The few probes that will be sent, "
            "and what will not leave the machine, are printed first; --yes skips the confirmation prompt "
            "(agent mode). The static audit stays the default and "
            "never touches the network."))
    parser.add_argument("config", help="path to a proxy config, or - "
                        "for stdin (binary validation is then skipped)")
    parser.add_argument("--core", default="auto",
                        choices=["auto", "sing-box", "mihomo", "xray",
                                 "hysteria2", "tuic", "wireguard",
                                 "shadowsocks", "v2ray"],
                        help="which proxy core the config belongs to "
                             "(default auto)")
    parser.add_argument("--timeout", type=float, default=5.0,
                        metavar="SECONDS",
                        help="timeout per probe, 0.1-60 (default 5)")
    parser.add_argument("--egress", action="store_true",
                        help="fetch egress IP direct and via the "
                             f"local proxy inbound from the default "
                             f"endpoint {DEFAULT_EGRESS_URL}")
    parser.add_argument("--egress-url", metavar="URL",
                        help="fetch egress IP from this http(s) URL "
                             "instead (implies --egress; no credentials "
                             "in the URL)")
    parser.add_argument("--allow-private-endpoints",
                        action="store_true",
                        help="allow direct egress/DoH endpoints to "
                             "resolve to private/loopback/ULA "
                             "addresses (a LAN endpoint you control); "
                             "default refuses non-public targets as "
                             "an SSRF guard, and link-local/"
                             "cloud-metadata addresses stay refused "
                             "even with this flag")
    parser.add_argument("--dns-test-domain", metavar="DOMAIN",
                        help="domain you control: unique random "
                             "subdomains are queried via the config "
                             "DNS path and the system resolver; "
                             "compare source resolver IPs in your "
                             "authoritative logs")
    parser.add_argument("--cn-domain", default=DEFAULT_CN_DOMAIN,
                        metavar="DOMAIN",
                        help=f"CN domain for the FakeIP spot check "
                             f"(default {DEFAULT_CN_DOMAIN})")
    parser.add_argument("--foreign-domain",
                        default=DEFAULT_FOREIGN_DOMAIN, metavar="DOMAIN",
                        help=f"foreign domain for the FakeIP spot "
                             f"check and limited DNS comparison "
                             f"(default {DEFAULT_FOREIGN_DOMAIN})")
    parser.add_argument("--max-nodes", type=int, default=20, metavar="N",
                        help="probe at most N nodes (default 20)")
    parser.add_argument("--skip", metavar="SECTIONS",
                        help="comma-separated sections to skip: "
                             + ",".join(LIVE_SECTIONS))
    parser.add_argument("--core-binary", metavar="PATH",
                        help="path to the core binary for validation "
                             "(default: look on PATH)")
    parser.add_argument("--yes", action="store_true",
                        help="skip the confirmation prompt (TTY only, "
                             "or set AI_PROXY_DOCTOR_ALLOW_LIVE=1; the "
                             "disclosure is still printed; for agents "
                             "only after the user explicitly approved "
                             "network probes)")
    parser.add_argument("--strict", action="store_true",
                        help="treat warnings as failures (exit 1)")
    parser.add_argument("--format", choices=["text", "json", "agent"],
                        default="text",
                        help="text (human), json, or agent (stable "
                             "JSON schema with disclosure, checks, "
                             "findings, summary.next_actions)")
    parser.add_argument("--json", action="store_true",
                        help="alias for --format json")
    parser.add_argument("--lang", choices=["en", "zh", "auto"],
                        default="auto",
                        help="explanation language: en, zh "
                             "(Simplified Chinese), or auto")
    return parser


def _print_live_text(report: LiveReport, lang: str) -> None:
    icons = {Severity.ERROR: "✗", Severity.WARN: "⚠", Severity.INFO: "ℹ"}
    labels = {
        "en": {"where": "Where", "problem": "Problem", "fix": "Fix",
               "summary": "Summary", "errors": "error(s)",
               "warnings": "warning(s)", "info": "info"},
        "zh": {"where": "位置", "problem": "问题", "fix": "怎么改",
               "summary": "总结", "errors": "个错误",
               "warnings": "个警告", "info": "个提示"},
    }[lang]
    print(_t(lang, f"ai-proxy-doctor live: {report.source} [{report.core}]",
             f"ai-proxy-doctor 实时检查：{report.source} [{report.core}]"))
    for check in report.checks:
        print(f"[{check.id}] {check.status}")
        for finding in check.findings:
            print(f"  {icons[finding.severity]} "
                  f"{finding.severity.value.upper():5} "
                  f"{finding.title or finding.code}  ({finding.code})")
            if finding.path:
                print(f"    {labels['where']}: {finding.path}")
            print(f"    {labels['problem']}: {finding.message}")
            if finding.hint:
                print(f"    {labels['fix']}: {finding.hint}")
    counts = report.counts
    print(f"{labels['summary']}: {counts['errors']} {labels['errors']}, "
          f"{counts['warnings']} {labels['warnings']}, "
          f"{counts['info']} {labels['info']}")


def live_main(argv: list[str] | None = None,
              deps: LiveDeps | None = None,
              input_fn: Callable[[str], str] | None = None,
              isatty: Callable[[], bool] | None = None) -> int:
    """Entry point for `ai-proxy-doctor live ...`.

    Exit codes: 0 no errors (warnings allowed unless --strict),
    1 errors found, 2 unreadable config / bad options / consent
    not given (no network activity happened).
    """
    from .cli import _load_config, resolve_lang

    args = build_live_parser().parse_args(
        list(sys.argv[1:]) if argv is None else list(argv))
    lang = resolve_lang(args.lang)
    fmt = "json" if args.json else args.format
    skip = frozenset(s.strip() for s in (args.skip or "").split(",")
                     if s.strip())
    options = LiveOptions(
        timeout=args.timeout, egress=args.egress,
        egress_url=args.egress_url, dns_test_domain=args.dns_test_domain,
        cn_domain=args.cn_domain, foreign_domain=args.foreign_domain,
        lang=lang, yes=args.yes, strict=args.strict,
        max_nodes=args.max_nodes, skip=skip,
        core_binary=args.core_binary,
        allow_private_endpoints=args.allow_private_endpoints)
    error = options.validate()
    if error:
        print(f"ai-proxy-doctor live: {error}", file=sys.stderr)
        return 2
    config, load_error, core = _load_config(args.config, args.core)
    if load_error:
        if fmt in ("json", "agent"):
            print(json.dumps({
                "schema_version": "1.0", "mode": "live",
                "tool": {"name": "ai-proxy-doctor", "version": __version__},
                "core": core, "ok": False, "source": args.config,
                "error": load_error, "disclosure": [], "checks": [],
                "findings": [],
                "summary": {"errors": 0, "warnings": 0, "info": 0,
                            "next_actions": [], "checks": {}},
            }, ensure_ascii=False, indent=2))
        else:
            print(f"ai-proxy-doctor live: {load_error}", file=sys.stderr)
        return 2
    deps = deps or LiveDeps()
    config_path = None if args.config == "-" else args.config
    plan = build_plan(config, core, args.config, config_path, options, deps)

    # Privacy: disclosure BEFORE any probe.  In JSON/agent mode it
    # goes to stderr so stdout stays one parseable document; it is
    # also embedded in the JSON payload.
    disclosure_text = "\n".join(plan.disclosure)
    if fmt in ("json", "agent"):
        print(disclosure_text, file=sys.stderr)
    else:
        print(disclosure_text)
    tty = isatty() if isatty is not None else bool(
        getattr(sys.stdin, "isatty", lambda: False)())
    if options.yes and not tty and \
            os.environ.get("AI_PROXY_DOCTOR_ALLOW_LIVE") != "1":
        # An agent can add --yes; it cannot set the user's env or
        # fake a TTY.  Refuse before any probe, disclosure already
        # printed above.
        message = _t(
            lang,
            "Refused: --yes in a non-interactive session does not "
            "count as user consent. Run live in a terminal and "
            "confirm, or set AI_PROXY_DOCTOR_ALLOW_LIVE=1 yourself. "
            "No live probes were run.",
            "已拒绝：非交互会话中的 --yes 不算用户同意。请在终端中"
            "运行 live 并确认，或由你本人设置 "
            "AI_PROXY_DOCTOR_ALLOW_LIVE=1。没有运行任何实时探测。")
        if fmt in ("json", "agent"):
            print(json.dumps({
                "schema_version": "1.0", "mode": "live",
                "tool": {"name": "ai-proxy-doctor",
                         "version": __version__},
                "core": core, "ok": False, "source": args.config,
                "error": "consent-required: " + message,
                "disclosure": plan.disclosure, "checks": [],
                "findings": [],
                "summary": {"errors": 0, "warnings": 0, "info": 0,
                            "next_actions": [], "checks": {}},
            }, ensure_ascii=False, indent=2))
        else:
            print(message, file=sys.stderr)
        return 2
    if not options.yes:
        prompt = _t(lang, "Proceed with these live probes? [y/N] ",
                    "是否继续这些实时探测？[y/N] ")
        answer = ""
        if tty:
            try:
                answer = (input_fn or input)(prompt)
            except (EOFError, KeyboardInterrupt):
                answer = ""
        if answer.strip().lower() not in ("y", "yes"):
            message = _t(
                lang,
                "Aborted: no live probes were run. Re-run with --yes "
                "only if you approve the disclosure above.",
                "已中止：没有运行任何实时探测。仅当你同意以上披露时，"
                "才用 --yes 重跑。")
            if fmt in ("json", "agent"):
                print(json.dumps({
                    "schema_version": "1.0", "mode": "live",
                    "tool": {"name": "ai-proxy-doctor",
                             "version": __version__},
                    "core": core, "ok": False, "source": args.config,
                    "error": "consent-required: " + message,
                    "disclosure": plan.disclosure, "checks": [],
                    "findings": [],
                    "summary": {"errors": 0, "warnings": 0, "info": 0,
                                "next_actions": [], "checks": {}},
                }, ensure_ascii=False, indent=2))
            else:
                print(message, file=sys.stderr)
            return 2
    report = run_live(plan, deps)
    counts = report.counts
    failed = counts["errors"] > 0 or (options.strict
                                      and counts["warnings"] > 0)
    if fmt in ("json", "agent"):
        payload = report.to_dict(lang)
        payload["ok"] = not failed
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        _print_live_text(report, lang)
    return 1 if failed else 0
