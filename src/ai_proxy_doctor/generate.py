"""Config generator: share links / subscriptions -> verified configs.

The other half of ai-proxy-doctor (see docs/GENERATOR-PLAN.md): parse node
information (vless/vmess/trojan/ss/hysteria2/tuic share links, or a
subscription in base64-list / Clash YAML / sing-box JSON form), render a
deterministic template for sing-box, mihomo or Xray, then run the doctor
audit on the result in-process. A config is only emitted when the audit
reports 0 errors; otherwise generation fails loudly with the findings.

Secrets discipline: links and subscription URLs are credentials. Error
messages name the field and the problem, never the value. Nothing in this
module logs the input. Generated files are written mode 0600 by the CLI.

Generator v2 adds: an ACL4SSR-style profile (``acl4ssr``) for mihomo
and sing-box, Surge / Quantumult X / Loon node-line inputs (best
effort, see docs/generator-v2.md), full Clash YAML configs as node
sources, atomic output writes with a ``.bak`` backup, and server-side
generation (``generate-server``: sing-box/Xray Reality, Hysteria2)
with keys drawn from the ``secrets`` module.

Subscription fetching is the only network action and only happens when the
user explicitly passes an http(s) URL. It is SSRF-guarded: the hostname is
resolved once and every address must pass an explicit public-address
policy, the connection is pinned to a validated address (never a second
resolution; Host header and TLS SNI/certificate name keep the original
hostname), redirects are re-validated hop by hop, and the body is capped
at 2 MiB. Private/loopback/ULA subscription hosts are refused unless the
caller explicitly opts in with ``--allow-private-fetch`` (a LAN endpoint
the user controls); link-local/cloud-metadata/CGNAT and other
special-purpose ranges are refused even then.
"""

from __future__ import annotations

import argparse
import base64
import http.client
import ipaddress
import json
import os
import csv
import io
import re
import secrets
import socket
import ssl
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit

from .atomic_write import (atomic_write_text, same_path,
                           write_guide_text)
from .checks import Finding, Severity, audit_config, score_findings
from .determinism import (decode_b64_tolerant, is_ascii_digits,
                          loads_strict_json)

CORES = ("sing-box", "mihomo", "xray", "quantumultx", "surge",
         "loon", "shadowrocket", "stash", "egern")
PROFILES = ("split", "global", "minimal", "acl4ssr",
            "robust", "anti-leak")
# Hardened presets: robust = global proxy + QUIC/STUN reject +
# strict DNS; anti-leak = split routing with the same hardening.
HARDENED_PROFILES = ("robust", "anti-leak")
SERVER_CORES = ("sing-box", "xray", "hysteria2")
PLATFORMS = ("ios", "android", "desktop", "windows", "macos",
             "linux", "router")
# Builder-internal platform classes: desktop GUIs share the mixed
# inbound template; router shares the TUN template (dns-hijack).
_PLATFORM_CLASS = {"linux": "desktop", "router": "android"}
LINK_SCHEMES = ("vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic")

_MAX_LINK_LEN = 8192
_MAX_NODES = 1000
_MAX_INPUT_BYTES = 10 * 1024 * 1024      # local file / stdin
_MAX_FETCH_BYTES = 2 * 1024 * 1024       # subscription URL body
_FETCH_TIMEOUT = 10.0                    # per socket operation
_FETCH_DEADLINE = 20.0                   # whole fetch, all hops
_MAX_REDIRECTS = 5

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_TRANSPORTS = {"tcp", "ws", "grpc", "http", "httpupgrade", "xhttp"}


class GenerateError(ValueError):
    """Input or template problem. Message never contains secret values."""


class AuditFailed(GenerateError):
    """Generated config did not pass the doctor audit (generator bug)."""

    def __init__(self, findings: list[Finding]) -> None:
        self.findings = findings
        errors = [f for f in findings if f.severity is Severity.ERROR]
        detail = "; ".join(f"{f.code} at {f.path or '-'}" for f in errors[:10])
        super().__init__(
            f"generated config failed doctor audit with "
            f"{len(errors)} error(s): {detail}")


@dataclass
class Node:
    """Protocol-neutral node model parsed from a link or subscription."""
    protocol: str                       # vless|vmess|trojan|ss|hysteria2|tuic
    server: str
    port: int
    name: str = ""
    uuid: str = field(default="", repr=False)  # secret: never repr/log
    password: str = field(default="", repr=False)
    method: str = ""                    # ss cipher / vmess cipher in `cipher`
    cipher: str = ""                    # vmess security (auto/aes-128-gcm/...)
    alter_id: int = 0
    flow: str = ""
    security: str = "none"              # none|tls|reality
    sni: str = ""
    alpn: list[str] = field(default_factory=list)
    fingerprint: str = ""               # uTLS fingerprint (fp)
    reality_public_key: str = field(default="", repr=False)
    reality_short_id: str = field(default="", repr=False)
    reality_spider_x: str = ""
    reality_mlkem: bool = True  # Xray >=26.9.8 needs the MLKEM share
    transport: str = "tcp"              # tcp|ws|grpc|http|httpupgrade|xhttp
    host: str = ""                      # ws/http Host, grpc authority
    path: str = ""
    service_name: str = ""              # grpc
    header_type: str = ""               # tcp http camouflage etc.
    packet_encoding: str = ""
    obfs: str = ""                      # hysteria2 obfs type
    obfs_password: str = field(default="", repr=False)
    ports: str = ""                     # hysteria2 port hopping range(s)
    hop_interval: str = ""
    up: str = ""                        # hysteria2 bandwidth, e.g. "50 Mbps"
    down: str = ""
    congestion_control: str = ""        # tuic
    udp_relay_mode: str = ""            # tuic
    zero_rtt: bool = False              # tuic
    pin_sha256: str = field(default="", repr=False)  # hy2/tuic cert pin
    plugin: str = field(default="", repr=False)  # ss plugin (SIP002)
    insecure: bool = False              # link asked to skip cert verify


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _fail(kind: str, problem: str) -> GenerateError:
    return GenerateError(f"{kind} link: {problem}")


def _b64decode(text: str, kind: str, what: str) -> bytes:
    """Tolerant base64: urlsafe alphabet, missing padding, whitespace.

    Padding/alphabet normalisation is ours (determinism.py):
    b64decode's tolerance for excess padding and interior
    padding differs across Python versions.
    """
    raw = decode_b64_tolerant(re.sub(r"[ \t\n\r\f\v]+", "", text))
    if raw is None:
        raise _fail(kind, f"invalid base64 in {what}")
    return raw


def _b64text(text: str, kind: str, what: str) -> str:
    try:
        return _b64decode(text, kind, what).decode("utf-8")
    except UnicodeDecodeError:
        raise _fail(kind, f"{what} is not valid UTF-8") from None


def _bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _query(query_string: str) -> dict[str, str]:
    """Query params, keys lower-cased, values percent-decoded."""
    out: dict[str, str] = {}
    for key, value in parse_qsl(query_string, keep_blank_values=True):
        out[key.strip().lower()] = value
    return out


def _clean_name(raw: str) -> str:
    name = unquote(raw or "").strip()
    name = name.encode("utf-8", "backslashreplace").decode("utf-8")
    name = re.sub(r"[\x00-\x1f\x7f,]+", " ", name)
    name = re.sub(r"\s+", " ", name).strip()
    return name[:64].strip()


def _check_server(kind: str, server: str) -> str:
    server = (server or "").strip().strip("[]")
    if not server:
        raise _fail(kind, "missing server address")
    if any(ch.isspace() for ch in server) or "/" in server or "@" in server:
        raise _fail(kind, "invalid server address")
    return server


def _check_port(kind: str, value: Any, default: int | None = None) -> int:
    if value is None or value == "":
        if default is not None:
            return default
        raise _fail(kind, "missing port")
    if isinstance(value, bool):
        raise _fail(kind, "port is not a number")
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    # ASCII digits only: int() also accepts Unicode digits and
    # underscores ("4_43"), which no core accepts as a port.
    text = str(value).strip()
    if not is_ascii_digits(text):
        raise _fail(kind, "port is not a number")
    port = int(text, 10)
    if not 1 <= port <= 65535:
        raise _fail(kind, "port is outside 1-65535")
    return port


def _check_uuid(kind: str, value: str) -> str:
    value = (value or "").strip()
    if not value:
        raise _fail(kind, "missing uuid")
    # kernel-measured (v0.72.0): bare 32 hex, {braces} and
    # urn:uuid: encodings parse in the kernels; normalize them
    # to canonical instead of refusing the node.
    from .mac_uuid_literal import parse_uuid_literal
    if not parse_uuid_literal(value, "google"):
        raise _fail(kind, "uuid is not a valid UUID (8-4-4-4-12 hex)")
    import uuid as _uuid
    return str(_uuid.UUID(value))


def _split_host_port(kind: str, hostport: str,
                     default_port: int | None = None) -> tuple[str, int]:
    """Split host:port / [v6]:port. Raises GenerateError, never ValueError."""
    hostport = (hostport or "").strip()
    if hostport.startswith("["):
        end = hostport.find("]")
        if end == -1:
            raise _fail(kind, "invalid IPv6 server address")
        host, rest = hostport[1:end], hostport[end + 1:]
        if rest and not rest.startswith(":"):
            raise _fail(kind, "invalid server address")
        port_s = rest[1:] if rest else ""
    elif ":" in hostport:
        host, port_s = hostport.rsplit(":", 1)
    else:
        host, port_s = hostport, ""
    return _check_server(kind, unquote(host)), \
        _check_port(kind, port_s or None, default_port)


def _url_parts(kind: str, link: str):
    try:
        return urlsplit(link)
    except ValueError:
        raise _fail(kind, "malformed URL") from None


def _transport(kind: str, raw: str) -> str:
    value = (raw or "tcp").strip().lower()
    aliases = {"websocket": "ws", "h2": "http", "http2": "http",
               "raw": "tcp", "splithttp": "xhttp", "": "tcp"}
    value = aliases.get(value, value)
    if value not in _TRANSPORTS:
        raise _fail(kind, f"unsupported transport '{value}'")
    return value


def _apply_transport_params(node: Node, q: dict[str, str]) -> None:
    node.transport = _transport(node.protocol, q.get("type", "tcp"))
    node.host = q.get("host", "").strip()
    node.path = q.get("path", "").strip()
    node.service_name = (q.get("servicename") or q.get("service-name")
                         or q.get("grpc-service-name") or "").strip()
    if node.transport == "grpc" and not node.service_name and node.path:
        # Some generators put the gRPC service name in path=.
        node.service_name, node.path = node.path.strip("/"), ""
    node.header_type = q.get("headertype", "").strip().lower()
    if node.transport in ("ws", "http", "httpupgrade", "xhttp") \
            and not node.path:
        node.path = "/"


def _apply_tls_params(node: Node, q: dict[str, str]) -> None:
    node.sni = (q.get("sni") or q.get("peer") or q.get("servername")
                or "").strip()
    node.fingerprint = (q.get("fp") or q.get("fingerprint") or "").strip()
    alpn = q.get("alpn", "")
    if alpn:
        node.alpn = [a.strip() for a in alpn.split(",") if a.strip()]
    node.insecure = _bool(q.get("allowinsecure", "")) \
        or _bool(q.get("insecure", "")) \
        or _bool(q.get("skip-cert-verify", ""))
    node.pin_sha256 = (q.get("pinsha256") or q.get("pin-sha256")
                       or "").strip()


def _finish_tls_node(node: Node) -> Node:
    """Cross-field validation shared by the TLS-bearing protocols."""
    if node.security == "reality":
        # Kernel-measured (v0.73.0): links may carry padded or
        # standard-alphabet public keys; sing-box refuses both
        # at load, so normalize any 32-byte spelling to raw-url.
        from .key32_literal import normalize_reality_key
        normalized = normalize_reality_key(
            node.reality_public_key.strip())
        if normalized:
            node.reality_public_key = normalized
        if not node.reality_public_key:
            raise _fail(node.protocol,
                        "security=reality but no public key (pbk)")
        if not node.sni:
            raise _fail(node.protocol,
                        "security=reality but no SNI (sni); the Reality "
                        "dest name cannot be guessed")
    if node.security == "tls" and not node.sni:
        try:
            ipaddress.ip_address(node.server)
        except ValueError:
            node.sni = node.server   # standard SNI fallback: the hostname
    if node.flow and node.transport != "tcp":
        raise _fail(node.protocol,
                    "flow (Vision) requires the tcp transport")
    return node


def _hop_seconds(value: Any) -> str:
    """Canonical hop interval: whole seconds as digits ('' if unknown).

    sing-box writes "30s", mihomo writes 30, links write either; the
    unified model keeps digits so round-trips compare equal.
    """
    match = re.fullmatch(r"[ \t\n\r\f\v]*([0-9]+)[ \t\n\r\f\v]*s?[ \t\n\r\f\v]*", str(value or ""))
    return match.group(1) if match else str(value or "").strip()


# --------------------------------------------------------------------------- #
# Share-link parsers. Each returns a Node or raises GenerateError.
# Error messages name fields, never values (links are credentials).
# --------------------------------------------------------------------------- #

def _parse_vless(link: str) -> Node:
    parts = _url_parts("vless", link)
    q = _query(parts.query)
    server, port = _split_host_port("vless", parts.netloc.rsplit("@", 1)[-1],
                                    default_port=443)
    if "@" not in parts.netloc:
        raise _fail("vless", "missing uuid")
    node = Node("vless", server, port, name=_clean_name(parts.fragment),
                uuid=_check_uuid("vless", unquote(parts.username or "")))
    encryption = q.get("encryption", "none").strip().lower()
    if encryption not in ("", "none"):
        raise _fail("vless", f"unsupported encryption '{encryption}'")
    security = q.get("security", "").strip().lower()
    if not security:
        security = "reality" if q.get("pbk") else "none"
    if security not in ("none", "tls", "reality"):
        raise _fail("vless", f"unsupported security '{security}'")
    node.security = security
    node.flow = q.get("flow", "").strip()
    node.packet_encoding = q.get("packetencoding", "").strip()
    node.reality_public_key = q.get("pbk", "").strip()
    node.reality_short_id = q.get("sid", "").strip()
    node.reality_spider_x = q.get("spx", "").strip()
    _mlkem = q.get("support-x25519mlkem768", "").strip().lower()
    if _mlkem in ("true", "1"):
        node.reality_mlkem = True
    elif _mlkem in ("false", "0"):
        node.reality_mlkem = False
    _apply_tls_params(node, q)
    _apply_transport_params(node, q)
    return _finish_tls_node(node)


def _parse_vmess(link: str) -> Node:
    body = link[len("vmess://"):]
    # AEAD URI form: vmess://uuid@host:port?params#name
    if "@" in body.split("#", 1)[0].split("?", 1)[0]:
        parts = _url_parts("vmess", link)
        q = _query(parts.query)
        server, port = _split_host_port(
            "vmess", parts.netloc.rsplit("@", 1)[-1], default_port=443)
        node = Node("vmess", server, port,
                    name=_clean_name(parts.fragment),
                    uuid=_check_uuid("vmess", unquote(parts.username or "")),
                    cipher=(q.get("encryption") or "auto").strip())
        security = q.get("security", "").strip().lower()
        node.security = "tls" if security == "tls" else "none"
        if security not in ("", "none", "tls"):
            raise _fail("vmess", f"unsupported security '{security}'")
        _apply_tls_params(node, q)
        _apply_transport_params(node, q)
        return _finish_tls_node(node)
    # Classic form: vmess://base64(JSON)
    payload, _, fragment = body.partition("#")
    text = _b64text(payload.strip(), "vmess", "payload")
    try:
        data = loads_strict_json(text)
    except (json.JSONDecodeError, ValueError, RecursionError):
        raise _fail("vmess", "base64 payload is not valid JSON") from None
    if not isinstance(data, dict):
        raise _fail("vmess", "base64 payload is not a JSON object")
    def _s(key: str) -> str:
        value = data.get(key, "")
        return "" if value is None else str(value).strip()
    node = Node(
        "vmess",
        _check_server("vmess", _s("add")),
        _check_port("vmess", data.get("port")),
        name=_clean_name(_s("ps") or fragment),
        uuid=_check_uuid("vmess", _s("id")),
        cipher=_s("scy") or "auto",
        host=_s("host"), path=_s("path"), sni=_s("sni"),
        fingerprint=_s("fp"), header_type=_s("type").lower(),
    )
    try:
        node.alter_id = int(data.get("aid") or 0)
    except (TypeError, ValueError):
        raise _fail("vmess", "alterId (aid) is not a number") from None
    if node.alter_id < 0:
        raise _fail("vmess", "alterId (aid) is negative")
    node.transport = _transport("vmess", _s("net") or "tcp")
    if node.transport == "grpc":
        node.service_name = node.path.strip("/")
        node.path = ""
    elif node.transport in ("ws", "http", "httpupgrade", "xhttp") \
            and not node.path:
        node.path = "/"
    tls = _s("tls").lower()
    if tls in ("tls", "reality"):
        node.security = tls
    elif tls not in ("", "none"):
        raise _fail("vmess", f"unsupported tls value '{tls}'")
    if _s("alpn"):
        node.alpn = [a.strip() for a in _s("alpn").split(",") if a.strip()]
    node.insecure = _bool(data.get("allowInsecure", ""))
    return _finish_tls_node(node)


def _parse_trojan(link: str) -> Node:
    parts = _url_parts("trojan", link)
    q = _query(parts.query)
    if "@" not in parts.netloc:
        raise _fail("trojan", "missing password")
    server, port = _split_host_port("trojan", parts.netloc.rsplit("@", 1)[-1],
                                    default_port=443)
    # Password is the whole userinfo (may itself contain ':' encoded or not).
    password = unquote(parts.netloc.rsplit("@", 1)[0])
    if not password:
        raise _fail("trojan", "missing password")
    node = Node("trojan", server, port, name=_clean_name(parts.fragment),
                password=password, security="tls",
                flow=q.get("flow", "").strip())
    _apply_tls_params(node, q)
    _apply_transport_params(node, q)
    return _finish_tls_node(node)


_SS_METHOD_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$", re.I)


def _ss_node(method: str, password: str, hostport: str, plugin: str,
             name: str) -> Node:
    method = method.strip().lower()
    if not method or not _SS_METHOD_RE.match(method):
        raise _fail("ss", "missing or invalid cipher method")
    if not password:
        raise _fail("ss", "missing password")
    server, port = _split_host_port("ss", hostport)
    return Node("ss", server, port, name=name, password=password,
                method=method, plugin=plugin.strip())


def _parse_ss(link: str) -> Node:
    body = link[len("ss://"):]
    body, _, fragment = body.partition("#")
    body, _, query = body.partition("?")
    plugin = _query(query).get("plugin", "")
    name = _clean_name(fragment)
    body = body.strip()
    if "@" in body:
        body = body.rstrip("/")   # SIP002 trailing slash after host:port
        userinfo, hostport = body.rsplit("@", 1)
        if ":" in userinfo:
            # Plain SIP002 userinfo: method:password (percent-encoded).
            method, password = userinfo.split(":", 1)
            return _ss_node(unquote(method), unquote(password),
                            hostport, plugin, name)
        decoded = _b64text(userinfo, "ss", "userinfo")
        if ":" not in decoded:
            raise _fail("ss", "userinfo does not contain method:password")
        method, password = decoded.split(":", 1)
        return _ss_node(method, password, hostport, plugin, name)
    # Legacy: ss://base64(method:password@host:port)
    decoded = _b64text(body, "ss", "payload")
    if "@" not in decoded or ":" not in decoded.split("@", 1)[0]:
        raise _fail("ss", "legacy payload is not method:password@host:port")
    credentials, hostport = decoded.rsplit("@", 1)
    method, password = credentials.split(":", 1)
    return _ss_node(method, password, hostport, plugin, name)


def _parse_hysteria2(link: str) -> Node:
    kind = "hysteria2"
    parts = _url_parts(kind, link)
    q = _query(parts.query)
    if "@" not in parts.netloc:
        raise _fail(kind, "missing password")
    password = unquote(parts.netloc.rsplit("@", 1)[0])
    if not password:
        raise _fail(kind, "missing password")
    hostport = parts.netloc.rsplit("@", 1)[-1]
    ports = (q.get("mport") or q.get("ports") or "").strip()
    # Port-hopping form: host:20000-30000 or host:443,8443-9000
    match = re.match(r"^(\[[^\]]+\]|[^:]+):([0-9][0-9,\-]*)$", hostport)
    if match and ("-" in match.group(2) or "," in match.group(2)):
        ports = ports or match.group(2)
        first = re.split(r"[,\-]", match.group(2))[0]
        server = _check_server(kind, unquote(match.group(1)))
        port = _check_port(kind, first)
    else:
        server, port = _split_host_port(kind, hostport, default_port=443)
    if ports and not re.fullmatch(r"[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*",
                                  ports):
        raise _fail(kind, "invalid port-hopping range (mport)")
    node = Node(kind, server, port, name=_clean_name(parts.fragment),
                password=password, security="tls", ports=ports,
                obfs=q.get("obfs", "").strip().lower(),
                obfs_password=q.get("obfs-password", ""),
                hop_interval=(q.get("hop-interval")
                              or q.get("hop_interval") or "").strip(),
                up=(q.get("up") or q.get("upmbps") or "").strip(),
                down=(q.get("down") or q.get("downmbps") or "").strip())
    if node.obfs and node.obfs not in ("salamander", "gecko"):
        raise _fail(kind, f"unsupported obfs type '{node.obfs}'")
    if node.obfs and not node.obfs_password:
        raise _fail(kind, "obfs is set but obfs-password is missing")
    _apply_tls_params(node, q)
    if not node.alpn:
        node.alpn = ["h3"]
    return _finish_tls_node(node)


def _parse_tuic(link: str) -> Node:
    parts = _url_parts("tuic", link)
    q = _query(parts.query)
    if "@" not in parts.netloc:
        raise _fail("tuic", "missing uuid:password")
    userinfo = parts.netloc.rsplit("@", 1)[0]
    if ":" not in userinfo:
        raise _fail("tuic", "userinfo must be uuid:password")
    uuid_raw, password = userinfo.split(":", 1)
    password = unquote(password)
    if not password:
        raise _fail("tuic", "missing password")
    server, port = _split_host_port("tuic", parts.netloc.rsplit("@", 1)[-1],
                                    default_port=443)
    node = Node("tuic", server, port, name=_clean_name(parts.fragment),
                uuid=_check_uuid("tuic", unquote(uuid_raw)),
                password=password, security="tls",
                congestion_control=(q.get("congestion_control")
                                    or q.get("congestion-controller")
                                    or "bbr").strip().lower(),
                udp_relay_mode=(q.get("udp_relay_mode")
                                or q.get("udp-relay-mode")
                                or "native").strip().lower(),
                zero_rtt=_bool(q.get("reduce_rtt", ""))
                or _bool(q.get("zero_rtt_handshake", ""))
                or _bool(q.get("enable_0rtt", "")))
    if node.congestion_control not in ("cubic", "new_reno", "bbr"):
        raise _fail("tuic", "unsupported congestion_control "
                            f"'{node.congestion_control}'")
    if node.udp_relay_mode not in ("native", "quic"):
        raise _fail("tuic",
                    f"unsupported udp_relay_mode '{node.udp_relay_mode}'")
    _apply_tls_params(node, q)
    if _bool(q.get("disable_sni", "")):
        node.sni = ""
    if not node.alpn:
        node.alpn = ["h3"]
    return _finish_tls_node(node)


_PARSERS = {
    "vless": _parse_vless,
    "vmess": _parse_vmess,
    "trojan": _parse_trojan,
    "ss": _parse_ss,
    "hysteria2": _parse_hysteria2,
    "hy2": _parse_hysteria2,
    "tuic": _parse_tuic,
}


def parse_link(link: str) -> Node:
    """Parse one share link. Raises GenerateError; never crashes."""
    if not isinstance(link, str):
        raise GenerateError("share link must be text")
    link = link.strip()
    if not link:
        raise GenerateError("empty share link")
    if len(link) > _MAX_LINK_LEN:
        raise GenerateError("share link is too long")
    if any(ch.isspace() for ch in link) or \
            any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in link):
        raise GenerateError("share link contains whitespace or control "
                            "characters (percent-encode them)")
    scheme, sep, _ = link.partition("://")
    scheme = scheme.lower()
    if not sep or scheme not in _PARSERS:
        raise GenerateError(
            "unrecognised share link scheme (expected one of: "
            + ", ".join(sorted(set(LINK_SCHEMES))) + ")")
    try:
        return _PARSERS[scheme](scheme + "://" + link.split("://", 1)[1])
    except GenerateError:
        raise
    except Exception:  # noqa: BLE001 - fuzz-proofing boundary
        raise GenerateError(f"{scheme} link: could not be parsed") from None



# --------------------------------------------------------------------------- #
# Surge / Quantumult X / Loon node lines (best effort, documented in
# docs/generator-v2.md). These ecosystems have no single canonical
# grammar -- each client accepts slightly different keys -- so the
# parser accepts the union of the common spellings, maps what it
# understands onto the unified Node model, and refuses (by field name,
# never by value) what it cannot map safely. Unknown *keys* are
# ignored only when they are cosmetic (udp, tfo, test-url, ...);
# anything that would change the wire protocol must be understood.
# --------------------------------------------------------------------------- #

_NODE_LINE_TYPES = {
    "ss": "ss", "shadowsocks": "ss", "vmess": "vmess",
    "trojan": "trojan", "vless": "vless", "hysteria2": "hysteria2",
    "hy2": "hysteria2", "tuic": "tuic",
}
# Built-ins and policy groups found in full client configs: skipped,
# they are not nodes. Other known-but-unsupported proxy types error.
_NODE_LINE_SKIP = {"direct", "reject", "reject-drop", "reject-tinygif",
                   "select", "url-test", "urltest", "fallback",
                   "load-balance", "relay", "smart", "compatible"}
_NODE_LINE_UNSUPPORTED = {"socks5", "socks", "http", "https", "snell",
                          "wireguard", "anytls", "mieru", "ssh",
                          "hysteria", "tuic-v4", "shadow-tls",
                          "sudoku", "masque"}
# Cosmetic keys that do not change the wire protocol.
_NODE_LINE_COSMETIC = {
    "udp", "udp-relay", "tfo", "fast-open", "test-url", "test-timeout",
    "interval", "tolerance", "timeout", "hidden", "icon", "icon-url",
    "block-quic", "ecn", "ip-version", "interface", "dns-server",
    "underlying-proxy", "dialer-proxy", "aead", "vmess-aead",
    "reuse", "sni-strict", "tls13", "udp-port", "ip-mode",
    "geoip-maxmind-url", "max-connections", "tag", "remark",
    "download-bandwidth", "upload-bandwidth", "bandwidth",
    "port-hopping", "port-hopping-interval",
}


def _csv_split(kind: str, line: str) -> list[str]:
    try:
        rows = list(csv.reader(io.StringIO(line), skipinitialspace=True))
    except csv.Error:
        raise _fail(kind, "node line is not parseable CSV") from None
    return [cell.strip() for cell in rows[0]] if rows else []


def _split_params(tokens: list[str]) -> tuple[list[str], dict[str, str]]:
    """Split CSV tokens into positionals and key=value params."""
    positional: list[str] = []
    params: dict[str, str] = {}
    for token in tokens:
        match = re.match(r"^([A-Za-z][A-Za-z0-9_-]*)[ \t\n\r\f\v]*=[ \t\n\r\f\v]*(.*)$", token,
                         re.S)
        if match:
            params[match.group(1).strip().lower()] = \
                match.group(2).strip().strip('"').strip("'")
        else:
            positional.append(token.strip().strip('"'))
    return positional, params


def _p(params: dict[str, str], *keys: str, default: str = "") -> str:
    for key in keys:
        if params.get(key):
            return params[key]
    return default


def _p_bool(params: dict[str, str], *keys: str,
            default: bool = False) -> bool:
    for key in keys:
        if key in params:
            return _bool(params[key])
    return default


def _check_unknown_keys(kind: str, params: dict[str, str],
                        known: set[str]) -> None:
    unknown = sorted(set(params) - known - _NODE_LINE_COSMETIC)
    if unknown:
        raise _fail(kind, "unsupported node-line key(s): "
                    + ", ".join(unknown)
                    + " (refusing to guess wire semantics)")


def _apply_node_line_common(node: Node, params: dict[str, str]) -> None:
    node.sni = _p(params, "sni", "tls-host", "tls-name", "servername",
                  "server-name", "peer")
    node.fingerprint = _p(params, "client-fingerprint", "fingerprint",
                          "fp")
    alpn = _p(params, "alpn")
    if alpn:
        node.alpn = [a.strip() for a in alpn.split("|") if a.strip()] \
            if "|" in alpn else [a.strip() for a in alpn.split(",")
                                 if a.strip()]
    # skip-cert-verify=true and tls-verification=false both mean the
    # node asks to disable verification; generation refuses those.
    node.insecure = _p_bool(params, "skip-cert-verify", "insecure",
                            "allowinsecure") or (
        "tls-verification" in params
        and not _bool(params["tls-verification"]))
    node.pin_sha256 = _p(params, "pin-sha256", "pinsha256",
                         "server-cert-fingerprint-sha256")
    node.flow = _p(params, "flow", "vless-flow")
    node.reality_public_key = _p(params, "public-key", "pbk",
                                 "reality-public-key",
                                 "reality-base64-pubkey")
    node.reality_short_id = _p(params, "short-id", "sid",
                               "reality-short-id",
                               "reality-hex-shortid")
    if node.reality_public_key:
        node.security = "reality"
        if not node.sni:
            # QX Reality lines carry the dest name as obfs-host.
            node.sni = _p(params, "obfs-host")
    transport = _p(params, "transport", "network", "net").lower()
    if transport:
        node.transport = _transport(node.protocol, transport)
    if _p_bool(params, "ws") or _p(params, "obfs").lower() in ("ws", "wss"):
        node.transport = "ws"
    node.host = _p(params, "host", "ws-host", "obfs-host")
    node.path = _p(params, "path", "ws-path", "obfs-uri", "uri")
    headers = _p(params, "ws-headers", "headers")
    if headers:
        for part in re.split(r"[|;]", headers):
            if ":" in part:
                hname, hvalue = part.split(":", 1)
                if hname.strip().lower() == "host" and not node.host:
                    node.host = hvalue.strip()
    node.service_name = _p(params, "grpc-service-name", "service-name",
                           "servicename")
    if node.transport in ("ws", "http", "httpupgrade", "xhttp") \
            and not node.path:
        node.path = "/"


_KNOWN_NODE_KEYS = {
    "sni", "tls-host", "tls-name", "servername", "server-name", "peer",
    "client-fingerprint", "fingerprint", "fp", "alpn",
    "skip-cert-verify", "insecure", "allowinsecure", "tls-verification",
    "pin-sha256", "pinsha256", "server-cert-fingerprint-sha256", "flow",
    "vless-flow", "public-key", "pbk", "reality-public-key",
    "reality-base64-pubkey", "short-id", "sid", "reality-short-id",
    "reality-hex-shortid", "udp-relay", "fast-open", "tag", "remark",
    "aead", "tls13", "transport", "network", "net", "ws", "host",
    "ws-host", "obfs-host", "path", "ws-path", "obfs-uri", "uri",
    "ws-headers", "headers", "grpc-service-name", "service-name",
    "servicename", "password", "username", "uuid", "id", "method",
    "encrypt-method", "cipher", "tls", "over-tls", "obfs",
    "obfs-password", "ports", "mport", "hop-interval", "up", "down",
    "up-mbps", "down-mbps", "congestion-controller",
    "congestion-control", "udp-relay-mode", "reduce-rtt", "zero-rtt",
    "plugin", "plugin-opts", "packet-encoding", "alterid", "alter-id",
    "aid", "security", "encryption",
}


def _node_from_line_fields(kind: str, name: str, server: str, port: int,
                           positional: list[str],
                           params: dict[str, str]) -> Node:
    """Shared Surge/Loon/QX field mapping onto the unified Node."""
    _check_unknown_keys(kind, params, _KNOWN_NODE_KEYS)
    node = Node(kind, _check_server(kind, server), port,
                name=_clean_name(name))
    pos = list(positional)
    def take() -> str:
        return pos.pop(0) if pos else ""
    if kind == "ss":
        method = _p(params, "method", "encrypt-method", "cipher")
        password = _p(params, "password")
        if not method and pos:
            method = take()
        if not password and pos:
            password = take()
        node.method = method.strip().lower()
        node.password = password
        if not node.method or not _SS_METHOD_RE.match(node.method):
            raise _fail(kind, "missing or invalid cipher method")
        if not node.password:
            raise _fail(kind, "missing password")
        _apply_node_line_common(node, params)
        obfs = _p(params, "obfs").lower()
        if obfs in ("http", "tls"):
            node.plugin = f"obfs-local;obfs={obfs}"
            if node.host:
                node.plugin += f";obfs-host={node.host}"
        elif obfs in ("ws", "wss"):
            node.plugin = "v2ray-plugin;mode=websocket"
            if node.host:
                node.plugin += f";host={node.host}"
            if node.path and node.path != "/":
                node.plugin += f";path={node.path}"
            if obfs == "wss":
                node.plugin += ";tls"
            node.transport = "tcp"  # transport lives in the plugin
        elif obfs and obfs not in ("none", "tcp"):
            raise _fail(kind, f"unsupported obfs type '{obfs}'")
        plugin = _p(params, "plugin")
        if plugin and not node.plugin:
            node.plugin = plugin
            opts = _p(params, "plugin-opts")
            if opts:
                node.plugin += ";" + opts.replace(",", ";")
        node.security = "none"
        node.sni = ""
        return node
    if kind in ("vmess", "vless"):
        uuid = _p(params, "username", "uuid", "id", "password") or take()
        node.uuid = _check_uuid(kind, uuid)
        if kind == "vmess":
            node.cipher = _p(params, "encrypt-method", "method",
                             "cipher", "encryption", default="auto")
            try:
                node.alter_id = int(_p(params, "alterid", "alter-id",
                                       "aid", default="0") or 0)
            except ValueError:
                raise _fail(kind, "alterId is not a number") from None
        _apply_node_line_common(node, params)
        if node.security != "reality":
            tls_on = _p_bool(params, "tls", "over-tls") or \
                _p(params, "obfs").lower() in ("wss", "over-tls") or \
                _p(params, "security").lower() == "tls"
            node.security = "tls" if tls_on else "none"
        node.packet_encoding = _p(params, "packet-encoding")
        return _finish_tls_node(node)
    if kind == "trojan":
        node.password = _p(params, "password") or take()
        if not node.password:
            raise _fail(kind, "missing password")
        node.security = "tls"
        _apply_node_line_common(node, params)
        if node.reality_public_key:
            node.security = "reality"
        return _finish_tls_node(node)
    if kind == "hysteria2":
        node.password = _p(params, "password") or take()
        if not node.password:
            raise _fail(kind, "missing password")
        node.security = "tls"
        _apply_node_line_common(node, params)
        obfs = _p(params, "obfs").lower()
        if obfs and obfs not in ("none",):
            if obfs not in ("salamander", "gecko"):
                raise _fail(kind, f"unsupported obfs type '{obfs}'")
            node.obfs = obfs
            node.obfs_password = _p(params, "obfs-password")
            if not node.obfs_password:
                raise _fail(kind, "obfs is set but obfs-password "
                            "is missing")
        node.ports = _p(params, "ports", "mport",
                        "port-hopping").replace(";", ",")
        node.hop_interval = _p(params, "hop-interval",
                               "port-hopping-interval")
        node.up = _p(params, "up", "up-mbps", "upload-bandwidth")
        node.down = _p(params, "down", "down-mbps",
                       "download-bandwidth")
        if not node.alpn:
            node.alpn = ["h3"]
        return _finish_tls_node(node)
    if kind == "tuic":
        uuid = _p(params, "username", "uuid", "id")
        password = _p(params, "password")
        if not uuid and pos:
            uuid = take()
        if not password and pos:
            password = take()
        node.uuid = _check_uuid(kind, uuid)
        node.password = password
        if not node.password:
            raise _fail(kind, "missing password")
        node.security = "tls"
        _apply_node_line_common(node, params)
        node.congestion_control = _p(
            params, "congestion-controller", "congestion-control",
            default="bbr").lower()
        node.udp_relay_mode = _p(params, "udp-relay-mode",
                                 default="native").lower()
        node.zero_rtt = _p_bool(params, "reduce-rtt", "zero-rtt")
        if node.congestion_control not in ("cubic", "new_reno", "bbr"):
            raise _fail(kind, "unsupported congestion-controller "
                        f"'{node.congestion_control}'")
        if node.udp_relay_mode not in ("native", "quic"):
            raise _fail(kind, "unsupported udp-relay-mode "
                        f"'{node.udp_relay_mode}'")
        if not node.alpn:
            node.alpn = ["h3"]
        return _finish_tls_node(node)
    raise _fail(kind, "unsupported node type")  # pragma: no cover


def parse_node_line(line: str) -> Node | None:
    """Parse one Surge/Loon/Quantumult X node line.

    Returns None for built-ins and policy groups (direct/reject/
    select/url-test/...), raises GenerateError for anything else it
    cannot map. Formats (best effort, see docs/generator-v2.md):

    * Surge/Loon: ``Name = trojan, server, 443, password=..., sni=...``
      (Loon also uses positional credentials, e.g.
      ``Name = Shadowsocks, server, 443, aes-256-gcm, "password"``)
    * Quantumult X: ``trojan=server:443, password=..., tag=Name``
    """
    text = (line or "").strip()
    if not text or text.startswith(("#", ";", "//")):
        return None
    if len(text) > _MAX_LINK_LEN:
        raise GenerateError("node line is too long")
    # Quantumult X: proto=host:port, key=value, ..., tag=Name
    qx = re.match(r"^([A-Za-z][A-Za-z0-9_-]*)[ \t\n\r\f\v]*=[ \t\n\r\f\v]*([^,]+)(?:,(.*))?$",
                  text, re.S)
    if qx and qx.group(1).lower() in (
            set(_NODE_LINE_TYPES) | _NODE_LINE_UNSUPPORTED) \
            and ":" in qx.group(2):
        raw_type = qx.group(1).lower()
        if raw_type in _NODE_LINE_UNSUPPORTED:
            raise _fail(raw_type, "unsupported node type in node line")
        kind = _NODE_LINE_TYPES[raw_type]
        server, port = _split_host_port(kind, qx.group(2).strip())
        tokens = _csv_split(kind, qx.group(3) or "") \
            if qx.group(3) else []
        positional, params = _split_params(tokens)
        if positional:
            raise _fail(kind, "unexpected positional field in "
                        "Quantumult X node line")
        return _node_from_line_fields(
            kind, _p(params, "tag", "remark"), server, port, [], params)
    # Surge/Loon: Name = type, server, port, ...
    match = re.match(r"^([^=]+?)[ \t\n\r\f\v]*=[ \t\n\r\f\v]*([A-Za-z][A-Za-z0-9_-]*)[ \t\n\r\f\v]*"
                     r"(?:,(.*))?$", text, re.S)
    if not match:
        raise GenerateError("unrecognised node line (expected a share "
                            "link, Surge/Loon 'Name = type, server, "
                            "port, ...', or Quantumult X "
                            "'type=server:port, ...')")
    name, raw_type = match.group(1).strip(), match.group(2).lower()
    if raw_type in _NODE_LINE_SKIP:
        return None
    if raw_type in _NODE_LINE_UNSUPPORTED:
        raise _fail(raw_type, "unsupported node type in node line")
    if raw_type not in _NODE_LINE_TYPES:
        raise GenerateError(f"unrecognised node-line type '{raw_type}'")
    kind = _NODE_LINE_TYPES[raw_type]
    tokens = _csv_split(kind, match.group(3) or "") if match.group(3) \
        else []
    if len(tokens) < 2:
        raise _fail(kind, "node line needs at least server and port")
    server = tokens[0].strip().strip("[]")
    port = _check_port(kind, tokens[1])
    positional, params = _split_params(tokens[2:])
    return _node_from_line_fields(kind, name, server, port,
                                  positional, params)


def _looks_like_node_line(line: str) -> bool:
    text = line.strip()
    qx = re.match(r"^([A-Za-z][A-Za-z0-9_-]*)[ \t\n\r\f\v]*=[ \t\n\r\f\v]*[^,]*:[0-9]+(?:,|$)",
                  text)
    if qx and qx.group(1).lower() in (
            set(_NODE_LINE_TYPES) | _NODE_LINE_UNSUPPORTED):
        return True
    match = re.match(r"^[^=]+?=[ \t\n\r\f\v]*([A-Za-z][A-Za-z0-9_-]*)[ \t\n\r\f\v]*(?:,|$)",
                     text)
    return bool(match) and match.group(1).lower() in (
        set(_NODE_LINE_TYPES) | _NODE_LINE_SKIP
        | _NODE_LINE_UNSUPPORTED)


def _extract_proxy_section_lines(text: str) -> list[str] | None:
    """Lines under [Proxy] / [server_local] in a full client config.

    Returns None when the text has no section headers at all (a bare
    node list). When sections exist but none is a proxy section, the
    caller errors instead of guessing which lines are nodes.
    """
    lines = text.splitlines()
    if not any(re.match(r"^[ \t\n\r\f\v]*\[[^\]]+\][ \t\n\r\f\v]*$", ln) for ln in lines):
        return None
    out: list[str] = []
    in_proxy = False
    for raw in lines:
        header = re.match(r"^[ \t\n\r\f\v]*\[([^\]]+)\][ \t\n\r\f\v]*$", raw)
        if header:
            in_proxy = header.group(1).strip().lower() in (
                "proxy", "server_local")
            continue
        if in_proxy and raw.strip() \
                and not raw.strip().startswith(("#", ";", "//")):
            out.append(raw.strip())
    return out


# --------------------------------------------------------------------------- #
# Subscription inputs: base64 link list, Clash/mihomo YAML proxies,
# sing-box JSON outbounds. Only node information is taken; any routing or
# DNS rules in the subscription are ignored by design (templates own them).
# --------------------------------------------------------------------------- #

def _as_str(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _as_list_str(value: Any) -> list[str]:
    if isinstance(value, list):
        return [_as_str(v) for v in value if _as_str(v)]
    text = _as_str(value)
    return [a.strip() for a in text.split(",") if a.strip()] if text else []


def _node_from_clash(proxy: dict[str, Any]) -> Node | None:
    """Clash/mihomo proxy dict -> Node; None for non-proxy entries."""
    ptype = _as_str(proxy.get("type")).lower()
    aliases = {"ss": "ss", "shadowsocks": "ss", "hy2": "hysteria2"}
    ptype = aliases.get(ptype, ptype)
    if ptype not in ("vless", "vmess", "trojan", "ss", "hysteria2", "tuic"):
        return None
    kind = ptype
    port_value = proxy.get("port")
    if (port_value is None or port_value == "") and proxy.get("ports"):
        # Port-hopping-only hysteria2: first hopping port is the port.
        port_value = re.split(r"[,\-:]", _as_str(proxy.get("ports")))[0]
    node = Node(kind, _check_server(kind, _as_str(proxy.get("server"))),
                _check_port(kind, port_value),
                name=_clean_name(_as_str(proxy.get("name"))))
    node.transport = _transport(kind, _as_str(proxy.get("network")) or "tcp")
    node.sni = _as_str(proxy.get("servername") or proxy.get("sni"))
    node.alpn = _as_list_str(proxy.get("alpn"))
    node.fingerprint = _as_str(proxy.get("client-fingerprint"))
    node.insecure = _bool(proxy.get("skip-cert-verify", False))
    ws = proxy.get("ws-opts") if isinstance(proxy.get("ws-opts"), dict) else {}
    grpc = proxy.get("grpc-opts") \
        if isinstance(proxy.get("grpc-opts"), dict) else {}
    h2 = proxy.get("h2-opts") if isinstance(proxy.get("h2-opts"), dict) else {}
    xhttp = proxy.get("xhttp-opts") \
        if isinstance(proxy.get("xhttp-opts"), dict) else {}
    headers = ws.get("headers") if isinstance(ws.get("headers"), dict) else {}
    if _bool(ws.get("v2ray-http-upgrade", False)) \
            and node.transport == "ws":
        node.transport = "httpupgrade"
    node.path = _as_str(ws.get("path") or h2.get("path")
                        or xhttp.get("path"))
    node.host = _as_str(headers.get("Host") or headers.get("host")
                        or (_as_list_str(h2.get("host")) or [""])[0]
                        or xhttp.get("host"))
    node.service_name = _as_str(grpc.get("grpc-service-name"))
    if node.transport in ("ws", "http", "httpupgrade", "xhttp") \
            and not node.path:
        node.path = "/"
    reality = proxy.get("reality-opts") \
        if isinstance(proxy.get("reality-opts"), dict) else {}
    if ptype in ("vless", "vmess"):
        node.uuid = _check_uuid(kind, _as_str(proxy.get("uuid")))
    if ptype == "vless":
        node.flow = _as_str(proxy.get("flow"))
        node.packet_encoding = _as_str(proxy.get("packet-encoding"))
        if reality:
            node.security = "reality"
            node.reality_public_key = _as_str(reality.get("public-key"))
            node.reality_short_id = _as_str(reality.get("short-id"))
            if "support-x25519mlkem768" in reality:
                node.reality_mlkem = _bool(
                    reality.get("support-x25519mlkem768"))
        elif _bool(proxy.get("tls", False)):
            node.security = "tls"
    elif ptype == "vmess":
        node.packet_encoding = _as_str(proxy.get("packet-encoding"))
        node.cipher = _as_str(proxy.get("cipher")) or "auto"
        try:
            node.alter_id = int(proxy.get("alterId") or 0)
        except (TypeError, ValueError):
            raise _fail(kind, "alterId is not a number") from None
        node.security = "tls" if _bool(proxy.get("tls", False)) else "none"
    elif ptype == "trojan":
        node.password = _as_str(proxy.get("password"))
        if not node.password:
            raise _fail(kind, "missing password")
        node.security = "tls"
    elif ptype == "ss":
        node.method = _as_str(proxy.get("cipher")).lower()
        node.password = _as_str(proxy.get("password"))
        if not node.method or not _SS_METHOD_RE.match(node.method):
            raise _fail(kind, "missing or invalid cipher method")
        if not node.password:
            raise _fail(kind, "missing password")
        plugin = _as_str(proxy.get("plugin"))
        opts = proxy.get("plugin-opts") \
            if isinstance(proxy.get("plugin-opts"), dict) else {}
        if plugin == "obfs":
            node.plugin = "obfs-local;obfs=" + _as_str(opts.get("mode") or "http")
            if opts.get("host"):
                node.plugin += ";obfs-host=" + _as_str(opts.get("host"))
        elif plugin:
            node.plugin = plugin + "".join(
                f";{k}={_as_str(v)}" for k, v in opts.items())
    elif ptype == "hysteria2":
        node.password = _as_str(proxy.get("password"))
        if not node.password:
            raise _fail(kind, "missing password")
        node.security = "tls"
        node.obfs = _as_str(proxy.get("obfs")).lower()
        node.obfs_password = _as_str(proxy.get("obfs-password"))
        node.ports = _as_str(proxy.get("ports")).replace(":", "-")
        node.hop_interval = _hop_seconds(proxy.get("hop-interval"))
        node.up = _as_str(proxy.get("up"))
        node.down = _as_str(proxy.get("down"))
        node.pin_sha256 = _as_str(proxy.get("fingerprint")
                                  if proxy.get("fingerprint") else "")
        if not node.alpn:
            node.alpn = ["h3"]
    elif ptype == "tuic":
        node.uuid = _check_uuid(kind, _as_str(proxy.get("uuid")))
        node.password = _as_str(proxy.get("password"))
        if not node.password:
            raise _fail(kind, "missing password")
        node.security = "tls"
        node.congestion_control = _as_str(
            proxy.get("congestion-controller") or "bbr").lower()
        node.udp_relay_mode = _as_str(
            proxy.get("udp-relay-mode") or "native").lower()
        node.zero_rtt = _bool(proxy.get("reduce-rtt", False))
        if not node.alpn:
            node.alpn = ["h3"]
    return _finish_tls_node(node)


def _node_from_singbox(outbound: dict[str, Any]) -> Node | None:
    """sing-box outbound dict -> Node; None for groups/direct/block."""
    otype = _as_str(outbound.get("type")).lower()
    aliases = {"shadowsocks": "ss"}
    otype = aliases.get(otype, otype)
    if otype not in ("vless", "vmess", "trojan", "ss", "hysteria2", "tuic"):
        return None
    kind = otype
    port_value = outbound.get("server_port")
    if port_value is None or port_value == "":
        hopping = _as_list_str(outbound.get("server_ports"))
        if hopping:
            port_value = re.split(r"[,\-:]", hopping[0])[0]
    node = Node(kind, _check_server(kind, _as_str(outbound.get("server"))),
                _check_port(kind, port_value),
                name=_clean_name(_as_str(outbound.get("tag"))))
    tls = outbound.get("tls") if isinstance(outbound.get("tls"), dict) else {}
    reality = tls.get("reality") \
        if isinstance(tls.get("reality"), dict) else {}
    transport = outbound.get("transport") \
        if isinstance(outbound.get("transport"), dict) else {}
    node.transport = _transport(kind, _as_str(transport.get("type")) or "tcp")
    node.path = _as_str(transport.get("path"))
    node.service_name = _as_str(transport.get("service_name"))
    headers = transport.get("headers") \
        if isinstance(transport.get("headers"), dict) else {}
    node.host = _as_str(headers.get("Host") or headers.get("host")
                        or (_as_list_str(transport.get("host")) or [""])[0])
    if node.transport in ("ws", "http", "httpupgrade", "xhttp") \
            and not node.path:
        node.path = "/"
    node.sni = _as_str(tls.get("server_name"))
    node.alpn = _as_list_str(tls.get("alpn"))
    node.insecure = _bool(tls.get("insecure", False))
    utls = tls.get("utls") if isinstance(tls.get("utls"), dict) else {}
    node.fingerprint = _as_str(utls.get("fingerprint"))
    pins = _as_list_str(tls.get("certificate_public_key_sha256"))
    node.pin_sha256 = pins[0] if pins else ""
    if reality.get("enabled"):
        node.security = "reality"
        node.reality_public_key = _as_str(reality.get("public_key"))
        node.reality_short_id = _as_str(reality.get("short_id"))
    elif tls.get("enabled"):
        node.security = "tls"
    if otype in ("vless", "vmess", "tuic"):
        node.uuid = _check_uuid(kind, _as_str(outbound.get("uuid")))
    if otype == "vless":
        node.flow = _as_str(outbound.get("flow"))
        node.packet_encoding = _as_str(outbound.get("packet_encoding"))
    elif otype == "vmess":
        node.packet_encoding = _as_str(outbound.get("packet_encoding"))
        node.cipher = _as_str(outbound.get("security")) or "auto"
        try:
            node.alter_id = int(outbound.get("alter_id") or 0)
        except (TypeError, ValueError):
            raise _fail(kind, "alter_id is not a number") from None
    elif otype in ("trojan", "hysteria2", "tuic"):
        node.password = _as_str(outbound.get("password"))
        if not node.password:
            raise _fail(kind, "missing password")
        if otype in ("trojan", "hysteria2", "tuic") \
                and node.security == "none":
            node.security = "tls"
    elif otype == "ss":
        node.method = _as_str(outbound.get("method")).lower()
        node.password = _as_str(outbound.get("password"))
        if not node.method or not _SS_METHOD_RE.match(node.method):
            raise _fail(kind, "missing or invalid cipher method")
        if not node.password:
            raise _fail(kind, "missing password")
        plugin = _as_str(outbound.get("plugin"))
        if plugin:
            opts = _as_str(outbound.get("plugin_opts"))
            node.plugin = plugin + (";" + opts if opts else "")
    if otype == "hysteria2":
        obfs = outbound.get("obfs") \
            if isinstance(outbound.get("obfs"), dict) else {}
        node.obfs = _as_str(obfs.get("type")).lower()
        node.obfs_password = _as_str(obfs.get("password"))
        node.ports = ",".join(
            p.replace(":", "-")
            for p in _as_list_str(outbound.get("server_ports")))
        node.hop_interval = _hop_seconds(outbound.get("hop_interval"))
        node.up = _as_str(outbound.get("up_mbps"))
        node.down = _as_str(outbound.get("down_mbps"))
        if not node.alpn:
            node.alpn = ["h3"]
    if otype == "tuic":
        node.congestion_control = _as_str(
            outbound.get("congestion_control") or "bbr").lower()
        node.udp_relay_mode = _as_str(
            outbound.get("udp_relay_mode") or "native").lower()
        node.zero_rtt = _bool(outbound.get("zero_rtt_handshake", False))
        if not node.alpn:
            node.alpn = ["h3"]
    return _finish_tls_node(node)


def _nodes_from_xray(outbound: dict[str, Any]) -> list[Node]:
    """Xray outbound dict -> Nodes; [] for freedom/blackhole/dns/etc.

    One outbound can carry several vnext/servers entries (and several
    users per entry); each expands to its own Node, suffixed -2, -3...
    so no endpoint is silently dropped. Raises GenerateError for a
    recognised proxy protocol with malformed fields.
    """
    protocol = _as_str(outbound.get("protocol")).lower()
    aliases = {"shadowsocks": "ss"}
    protocol = aliases.get(protocol, protocol)
    if protocol not in ("vless", "vmess", "trojan", "ss"):
        return []
    kind = protocol
    settings = outbound.get("settings") \
        if isinstance(outbound.get("settings"), dict) else {}
    stream = outbound.get("streamSettings") \
        if isinstance(outbound.get("streamSettings"), dict) else {}
    base_name = _clean_name(_as_str(outbound.get("tag")))

    def _stream_fields(node: Node) -> Node:
        node.transport = _transport(
            kind, _as_str(stream.get("network")) or "tcp")
        security = _as_str(stream.get("security")).lower() or "none"
        if security == "xtls":      # legacy XTLS == TLS + flow today
            security = "tls"
        if security not in ("none", "tls", "reality"):
            raise _fail(kind, f"unsupported stream security '{security}'")
        if kind == "trojan" and security == "none":
            security = "tls"        # trojan implies TLS
        node.security = security
        tls = stream.get("tlsSettings") \
            if isinstance(stream.get("tlsSettings"), dict) else {}
        reality = stream.get("realitySettings") \
            if isinstance(stream.get("realitySettings"), dict) else {}
        if security == "tls":
            node.sni = _as_str(tls.get("serverName"))
            node.alpn = _as_list_str(tls.get("alpn"))
            node.fingerprint = _as_str(tls.get("fingerprint"))
            node.insecure = _bool(tls.get("allowInsecure", False))
            node.pin_sha256 = _as_str(
                tls.get("pinnedPeerCertSha256")
                or tls.get("pinSHA256"))
        elif security == "reality":
            node.sni = _as_str(reality.get("serverName"))
            node.fingerprint = _as_str(reality.get("fingerprint"))
            node.reality_public_key = _as_str(reality.get("publicKey"))
            node.reality_short_id = _as_str(reality.get("shortId"))
            node.reality_spider_x = _as_str(reality.get("spiderX"))
        ws = stream.get("wsSettings") \
            if isinstance(stream.get("wsSettings"), dict) else {}
        grpc = stream.get("grpcSettings") \
            if isinstance(stream.get("grpcSettings"), dict) else {}
        http = stream.get("httpSettings") \
            if isinstance(stream.get("httpSettings"), dict) else {}
        upgrade = stream.get("httpupgradeSettings") \
            if isinstance(stream.get("httpupgradeSettings"), dict) else {}
        xhttp = stream.get("xhttpSettings") \
            if isinstance(stream.get("xhttpSettings"), dict) else {}
        tcp = stream.get("tcpSettings") \
            if isinstance(stream.get("tcpSettings"), dict) else {}
        header = tcp.get("header") if isinstance(tcp.get("header"), dict) \
            else {}
        node.header_type = _as_str(header.get("type")).lower()
        if node.header_type == "none":
            node.header_type = ""
        headers = ws.get("headers") \
            if isinstance(ws.get("headers"), dict) else {}
        node.path = _as_str(ws.get("path") or http.get("path")
                            or upgrade.get("path") or xhttp.get("path"))
        node.host = _as_str(
            headers.get("Host") or headers.get("host")
            or (_as_list_str(http.get("host")) or [""])[0]
            or upgrade.get("host") or xhttp.get("host")
            or grpc.get("authority"))
        node.service_name = _as_str(grpc.get("serviceName"))
        if node.transport in ("ws", "http", "httpupgrade", "xhttp") \
                and not node.path:
            node.path = "/"
        return _finish_tls_node(node)

    entries: list[tuple[str, Any, dict[str, Any]]] = []
    if protocol in ("vless", "vmess"):
        for vnext in settings.get("vnext") or []:
            if not isinstance(vnext, dict):
                continue
            users = [u for u in vnext.get("users") or []
                     if isinstance(u, dict)] or [{}]
            for user in users:
                entries.append((_as_str(vnext.get("address")),
                                vnext.get("port"), user))
    else:
        for server in settings.get("servers") or []:
            if isinstance(server, dict):
                entries.append((_as_str(server.get("address")),
                                server.get("port"), server))
    if not entries:
        raise _fail(kind, "outbound has no vnext/servers entries")
    nodes: list[Node] = []
    for index, (address, port, entry) in enumerate(entries, 1):
        name = base_name if index == 1 or not base_name \
            else f"{base_name}-{index}"
        node = Node(kind, _check_server(kind, address),
                    _check_port(kind, port), name=name)
        if protocol in ("vless", "vmess"):
            node.uuid = _check_uuid(kind, _as_str(entry.get("id")))
        if protocol == "vless":
            encryption = _as_str(entry.get("encryption") or "none").lower()
            if encryption not in ("", "none"):
                raise _fail(kind,
                            f"unsupported encryption '{encryption}'")
            node.flow = _as_str(entry.get("flow"))
        elif protocol == "vmess":
            node.cipher = _as_str(entry.get("security")) or "auto"
            try:
                node.alter_id = int(entry.get("alterId") or 0)
            except (TypeError, ValueError):
                raise _fail(kind, "alterId is not a number") from None
        elif protocol == "trojan":
            node.password = _as_str(entry.get("password"))
            if not node.password:
                raise _fail(kind, "missing password")
            node.flow = _as_str(entry.get("flow"))
        elif protocol == "ss":
            node.method = _as_str(entry.get("method")).lower()
            node.password = _as_str(entry.get("password"))
            if not node.method or not _SS_METHOD_RE.match(node.method):
                raise _fail(kind, "missing or invalid cipher method")
            if not node.password:
                raise _fail(kind, "missing password")
        nodes.append(_stream_fields(node))
    return nodes



def _collect(nodes: list[Node | None], what: str) -> list[Node]:
    out = [n for n in nodes if n is not None]
    if not out:
        raise GenerateError(f"no usable proxy nodes found in {what}")
    if len(out) > _MAX_NODES:
        raise GenerateError(f"too many nodes in {what} (limit {_MAX_NODES})")
    return out


def _parse_link_lines(lines: list[str]) -> list[Node] | None:
    """Parse share links and/or Surge/QX/Loon node lines, mixed freely.

    Returns None when the text is not a node list at all (first
    content line is neither a link nor a node line), so the caller
    can try the base64-blob form. Built-in/group lines are skipped.
    """
    content = [ln.strip() for ln in lines
               if ln.strip()
               and not ln.strip().startswith(("#", ";", "//"))]
    if not content:
        return None
    if "://" not in content[0] and not _looks_like_node_line(content[0]):
        return None
    nodes: list[Node] = []
    for index, line in enumerate(content, 1):
        try:
            if "://" in line.split("=", 1)[0] or "://" in line[:16]:
                nodes.append(parse_link(line))
            else:
                node = parse_node_line(line)
                if node is not None:
                    nodes.append(node)
        except GenerateError as exc:
            raise GenerateError(f"line {index}: {exc}") from None
    return _collect(nodes, "node list")


def parse_subscription_text(text: str, _depth: int = 0) -> list[Node]:
    """Parse subscription content in any supported form.

    Accepts: a plain link list, Surge/Quantumult X/Loon node lines
    (bare, or a full client config's [Proxy] / [server_local]
    section), a base64-encoded link list, Clash/mihomo YAML (a bare
    proxies: list or a full config -- only proxies are taken, groups
    and rules are ignored), or sing-box JSON with outbounds.
    """
    if not isinstance(text, str):
        raise GenerateError("subscription content must be text")
    text = text.lstrip("﻿").strip()
    if not text:
        raise GenerateError("subscription content is empty")
    if len(text.encode("utf-8", "ignore")) > _MAX_INPUT_BYTES:
        raise GenerateError("subscription content is too large")
    try:
        return _parse_subscription_text(text, _depth)
    except GenerateError:
        raise
    except Exception:  # noqa: BLE001 - fuzz-proofing boundary
        raise GenerateError("subscription content could not be parsed") \
            from None


def _parse_subscription_text(text: str, depth: int) -> list[Node]:
    if text.startswith("{"):
        try:
            data = loads_strict_json(text)
        except (json.JSONDecodeError, ValueError, RecursionError):
            raise GenerateError("subscription JSON is invalid") from None
        if isinstance(data, dict) and isinstance(data.get("outbounds"), list):
            outbounds = [o for o in data["outbounds"]
                         if isinstance(o, dict)]
            if any(isinstance(o.get("protocol"), str) for o in outbounds):
                return _collect(
                    [node for o in outbounds
                     for node in _nodes_from_xray(o)],
                    "Xray JSON outbounds")
            return _collect(
                [_node_from_singbox(o) for o in outbounds],
                "sing-box JSON outbounds")
        if isinstance(data, dict) and isinstance(data.get("proxies"), list):
            return _collect(
                [_node_from_clash(p) for p in data["proxies"]
                 if isinstance(p, dict)], "Clash JSON proxies")
        raise GenerateError("subscription JSON has no outbounds/proxies list")
    # Full Surge/Loon/Quantumult X config: only the proxy section.
    section_lines = _extract_proxy_section_lines(text)
    if section_lines is not None:
        if not section_lines:
            raise GenerateError(
                "client config has no [Proxy] / [server_local] node "
                "lines to take nodes from")
        nodes = _parse_link_lines(section_lines)
        if nodes is None:  # pragma: no cover - section lines checked
            raise GenerateError("no usable proxy nodes in client config")
        return nodes
    # YAML subscription: a proxies: list, or a full Clash/mihomo
    # config (proxy-groups/rules/dns are ignored by design; only the
    # proxies are extracted). proxy-providers alone carry no inline
    # nodes -- fetching them would be another network action.
    if re.search(r"^proxies[ \t\n\r\f\v]*:", text, re.M):
        from .cores import parse_yaml_subset
        try:
            data = parse_yaml_subset(text)
        except (ValueError, RecursionError):
            raise GenerateError("subscription YAML is invalid") from None
        proxies = data.get("proxies") if isinstance(data, dict) else None
        if not isinstance(proxies, list) or not proxies:
            raise GenerateError("subscription YAML has no proxies list")
        return _collect(
            [_node_from_clash(p) for p in proxies if isinstance(p, dict)],
            "Clash YAML proxies")
    if re.search(r"^proxy-providers[ \t\n\r\f\v]*:", text, re.M):
        raise GenerateError(
            "Clash config has proxy-providers but no inline proxies; "
            "pass the provider subscription itself instead")
    nodes = _parse_link_lines(text.splitlines())
    if nodes is not None:
        return nodes
    # Base64 blob (the classic subscription encoding).
    if depth == 0 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", text.replace("\n", "")
                                   .replace("\r", "").replace(" ", "")):
        decoded = _b64text(text, "subscription", "content")
        return parse_subscription_text(decoded, _depth=depth + 1)
    raise GenerateError(
        "unrecognised subscription format (expected a share-link list, "
        "Surge/Quantumult X/Loon node lines, base64 link list, Clash "
        "YAML proxies, or sing-box JSON outbounds)")


# --------------------------------------------------------------------------- #
# Subscription URL fetching with SSRF guards
# --------------------------------------------------------------------------- #

Resolver = Callable[[str, int], list[str]]
# transport(url, validated_ips) -> (status, headers, body)
Transport = Callable[[str, list[str]], tuple[int, dict[str, str], bytes]]


def _default_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


# Explicit fetch-address policy, shared with live.py's direct
# egress/DoH fetches.  ``ipaddress`` classifications alone are not a
# policy: they drift between Python versions (measured: 3fff::/20 is
# "global" on 3.12, "private" on 3.10; fec0::/10 site-local and
# 2001:20::/28 ORCHIDv2 are "global" on both), so every special
# range that must never be fetched is named here and the answer is
# identical on Python 3.10-3.13.  No stdlib classification is
# consulted at all (v0.91.0 removed the is_global backstop, whose
# answer for unnamed ranges was itself version-dependent): IPv4
# is allowed unless named below, IPv6 only inside the global
# unicast block 2000::/3 and outside the named ranges.
_FETCH_DENY_ALWAYS = tuple(ipaddress.ip_network(net) for net in (
    # IPv4: "this host", CGNAT (incl. 100.100.100.200 metadata),
    # link-local (incl. 169.254.169.254 metadata), IETF protocol
    # assignments, documentation, benchmarking, reserved/broadcast,
    # multicast, deprecated 6to4 relay anycast.
    "0.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "192.0.0.0/24",
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
    "198.18.0.0/15", "240.0.0.0/4", "224.0.0.0/4", "192.88.99.0/24",
    # IPv6: unspecified, v4-mapped / NAT64 / 6to4 / Teredo (embedded
    # IPv4 must not smuggle a private target past the v4 rules),
    # discard-only, benchmarking, documentation (incl. 3fff::/20),
    # ORCHID, SRv6 SIDs, link-local, deprecated site-local,
    # multicast, and the ULA cloud-metadata address.
    "::/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48",
    "2002::/16", "2001::/32", "100::/64", "2001:2::/48",
    # The rest of the IETF special block 2001::/23 (the globally
    # reachable exceptions are named in _FETCH_GLOBAL_EXCEPTIONS).
    "2001::/23",
    "2001:db8::/32", "3fff::/20", "2001:10::/28", "2001:20::/28",
    "5f00::/16", "fe80::/10", "fec0::/10", "ff00::/8",
    "fd00:ec2::254/128",
))
# Reachable only with an explicit caller opt-in (LAN endpoint the
# user controls): RFC 1918, loopback, ULA.
_FETCH_PRIVATE_OPT_IN = tuple(ipaddress.ip_network(net) for net in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "fc00::/7", "::1/128",
))

# Globally reachable exceptions inside 2001::/23 (anycast/AS112/
# AMT/Drone-remote-id space): fetchable, as they were under the
# old is_global backstop.  2001:20::/28 ORCHIDv2 is *not* here:
# it stays deny-always above.
_FETCH_GLOBAL_EXCEPTIONS = tuple(ipaddress.ip_network(net) for net in (
    "2001:1::1/128", "2001:1::2/128", "2001:3::/32",
    "2001:4:112::/48", "2001:30::/28",
))
_FETCH_V6_GLOBAL = ipaddress.ip_network("2000::/3")

_LOCAL_FETCH_SUFFIXES = (".localhost", ".local", ".internal",
                         ".lan", ".home")


def _in_networks(ip: Any, networks: tuple) -> bool:
    return any(ip.version == net.version and ip in net
               for net in networks)


def fetch_ip_allowed(text: str, *, allow_private: bool = False) -> bool:
    """May a direct fetch connect to this address?

    Default: public addresses only.  ``allow_private`` additionally
    permits RFC1918/loopback/ULA (explicit LAN opt-in); the
    deny-always ranges above are refused either way.  Scoped
    (zone-id) addresses are refused: a zone can pin the connection
    to a LAN interface the address alone does not reveal.
    """
    if not isinstance(text, str) or "%" in text:
        return False
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    if _in_networks(ip, _FETCH_GLOBAL_EXCEPTIONS):
        return True
    if _in_networks(ip, _FETCH_DENY_ALWAYS):
        return False
    if _in_networks(ip, _FETCH_PRIVATE_OPT_IN):
        return bool(allow_private)
    # IPv6 outside 2000::/3 is not global unicast (reserved,
    # site-local, multicast, ...); the named ranges above cover
    # the special space inside the block.
    return ip.version == 4 or ip in _FETCH_V6_GLOBAL


def _is_public_ip(text: str) -> bool:
    return fetch_ip_allowed(text)


def is_local_fetch_name(host: str) -> bool:
    """Local-only hostname forms (localhost, mDNS, LAN suffixes)."""
    host = host.strip().lower().rstrip(".")
    return host == "localhost" or host.endswith(_LOCAL_FETCH_SUFFIXES)


def normalize_fetch_host(host: str) -> str:
    """Canonical host for resolution, Host header and TLS SNI.

    Lower-cased, trailing dot stripped, IDNA-encoded so the name on
    the wire and in the certificate check is the ASCII form.
    IP literals pass through unchanged.  Raises ValueError for
    empty or unencodable names.
    """
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("empty host")
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if "%" in host:
        raise ValueError("scoped host")
    return host.encode("idna").decode("ascii")


def resolve_fetch_ips(host: str, port: int, *,
                      resolver: Resolver | None = None,
                      allow_private: bool = False) -> list[str]:
    """Resolve ``host`` once and validate every address.

    Returns the validated addresses to pin the connection to; the
    caller must connect to one of these, never re-resolve the name
    (that second resolution is the DNS-rebinding hole).  One
    disallowed address in the answer refuses the whole hop.
    Raises ValueError with a host-free message on any refusal.
    """
    host = normalize_fetch_host(host)
    try:
        ipaddress.ip_address(host)
        ips = [host]
    except ValueError:
        try:
            ips = (resolver or _default_resolver)(host, port)
        except (OSError, UnicodeError):
            raise ValueError("host could not be resolved") from None
    if not ips:
        raise ValueError("host could not be resolved")
    for ip in ips:
        if not fetch_ip_allowed(ip, allow_private=allow_private):
            raise ValueError(
                "host resolves to a non-public address; "
                "refusing to fetch it (SSRF guard)")
    return list(ips)


def validate_fetch_url(url: str,
                       resolver: Resolver | None = None, *,
                       allow_private: bool = False) -> list[str]:
    """Validate a subscription URL and return its validated IPs.

    Raises GenerateError for non-http(s) schemes, embedded
    credentials, local hostnames (unless ``allow_private``), or any
    resolved address the fetch policy refuses. The URL itself (a
    credential) is never included in error messages.
    """
    try:
        parts = urlsplit(url)
    except ValueError:
        raise GenerateError("subscription URL is malformed") from None
    if parts.scheme.lower() not in ("http", "https"):
        raise GenerateError("subscription URL must use http or https")
    if parts.username or parts.password:
        raise GenerateError("subscription URL must not embed credentials")
    try:
        host = normalize_fetch_host(parts.hostname or "")
    except (ValueError, UnicodeError):
        raise GenerateError("subscription URL has no valid host") from None
    if is_local_fetch_name(host) and not allow_private:
        raise GenerateError(
            "subscription URL host is a local name; refusing to "
            "fetch it (SSRF guard); for a LAN subscription you "
            "control, re-run with --allow-private-fetch")
    try:
        port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    except ValueError:
        raise GenerateError("subscription URL has an invalid port") from None
    try:
        return resolve_fetch_ips(host, port, resolver=resolver,
                                 allow_private=allow_private)
    except ValueError as exc:
        hint = ""
        if not allow_private and "non-public" in str(exc):
            hint = ("; for a LAN subscription you control, re-run "
                    "with --allow-private-fetch")
        raise GenerateError(f"subscription URL {exc}{hint}") from None


def _pinned_transport(url: str, ips: list[str],
                      deadline: float | None = None, *,
                      allow_private: bool = False) -> tuple[int, dict, bytes]:
    """One HTTP(S) GET pinned to a validated IP.

    Connecting by hostname would re-resolve DNS and reopen the rebinding
    hole the validation just closed, so the socket goes to a validated
    address while the Host header and TLS SNI/certificate check keep the
    original hostname.  The addresses are re-checked against the fetch
    policy here as well, so no caller can hand this transport an
    unvalidated address.
    """
    if not ips or not all(
            fetch_ip_allowed(ip, allow_private=allow_private)
            for ip in ips):
        raise GenerateError(
            "subscription URL resolves to a non-public address; "
            "refusing to fetch it (SSRF guard)")
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    try:
        host = normalize_fetch_host(parts.hostname or "")
    except (ValueError, UnicodeError):
        raise GenerateError("subscription URL has no valid host") from None
    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError:
        raise GenerateError("subscription URL has an invalid port") \
            from None
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    host_header = f"[{host}]" if ":" in host else host
    if parts.port:
        host_header += f":{parts.port}"
    last_error: OSError | None = None
    for ip in ips:
        # Absolute deadline across connect/TLS/read: a slow-drip
        # server resetting the per-read socket timeout must not
        # hold the fetch past the whole-fetch budget (audit H4).
        remaining = _FETCH_TIMEOUT if deadline is None else \
            deadline - time.monotonic()
        if remaining <= 0:
            raise GenerateError("subscription fetch timed out")
        op_timeout = min(_FETCH_TIMEOUT, remaining)
        conn = None
        sock = None
        try:
            sock = socket.create_connection((ip, port),
                                            timeout=op_timeout)
            if scheme == "https":
                context = ssl.create_default_context()
                sock = context.wrap_socket(sock, server_hostname=host)
            conn = http.client.HTTPConnection(host, port,
                                              timeout=op_timeout)
            conn.sock = sock
            conn.putrequest("GET", target, skip_host=True,
                            skip_accept_encoding=True)
            conn.putheader("Host", host_header)
            conn.putheader("User-Agent", "ai-proxy-doctor")
            conn.putheader("Accept", "text/plain, application/json, "
                                     "application/yaml, */*;q=0.1")
            conn.putheader("Connection", "close")
            conn.endheaders()
            response = conn.getresponse()
            headers = {k.lower(): v for k, v in response.getheaders()}
            declared = headers.get("content-length", "")
            if is_ascii_digits(declared) and int(declared) > _MAX_FETCH_BYTES:
                raise GenerateError("subscription response is too large "
                                    f"(limit {_MAX_FETCH_BYTES // 1024} KiB)")
            chunks, total = [], 0
            while True:
                if deadline is not None:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise GenerateError(
                            "subscription fetch timed out")
                    try:
                        sock.settimeout(min(_FETCH_TIMEOUT, left))
                    except OSError:
                        pass
                chunk = response.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > _MAX_FETCH_BYTES:
                    raise GenerateError(
                        "subscription response is too large "
                        f"(limit {_MAX_FETCH_BYTES // 1024} KiB)")
                chunks.append(chunk)
            return response.status, headers, b"".join(chunks)
        except GenerateError:
            raise
        except (OSError, http.client.HTTPException) as exc:
            last_error = exc
        finally:
            if conn is not None:
                conn.close()
            elif sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    raise GenerateError("subscription fetch failed "
                        f"({type(last_error).__name__ if last_error else 'error'})")


_OK_CONTENT_TYPES = ("text/", "application/json", "application/yaml",
                     "application/x-yaml", "application/octet-stream")


def fetch_subscription(url: str, *, resolver: Resolver | None = None,
                       transport: Transport | None = None,
                       allow_private: bool = False) -> str:
    """Fetch subscription text with SSRF/size/timeout guards.

    Every redirect hop is resolved, validated and pinned before it
    is followed, so a public URL cannot bounce the fetch onto a
    private address, and DNS rebinding between validation and
    connect has no second resolution to exploit.  ``allow_private``
    is the explicit LAN opt-in (see ``fetch_ip_allowed``); metadata
    and link-local targets stay refused even then, on every hop.
    """
    deadline = time.monotonic() + _FETCH_DEADLINE
    current = url
    for _hop in range(_MAX_REDIRECTS + 1):
        if time.monotonic() > deadline:
            raise GenerateError("subscription fetch timed out")
        ips = validate_fetch_url(current, resolver,
                                 allow_private=allow_private)
        if transport is not None:
            status, headers, body = transport(current, ips)
        else:
            status, headers, body = _pinned_transport(
                current, ips, deadline=deadline,
                allow_private=allow_private)
        if status in (301, 302, 303, 307, 308):
            location = headers.get("location", "")
            if not location:
                raise GenerateError("subscription redirect has no Location")
            try:
                nxt = urljoin(current, location)
            except ValueError:
                raise GenerateError(
                    "subscription redirect Location is malformed"
                ) from None
            if urlsplit(current).scheme.lower() == "https" and \
                    urlsplit(nxt).scheme.lower() != "https":
                # Subscription URLs are credentials: never follow
                # a downgrade to plaintext (audit H4).
                raise GenerateError(
                    "subscription redirect downgrades https to "
                    "http; refusing to follow it")
            current = nxt
            continue
        if status != 200:
            raise GenerateError(f"subscription fetch returned HTTP {status}")
        if len(body) > _MAX_FETCH_BYTES:
            raise GenerateError("subscription response is too large "
                                f"(limit {_MAX_FETCH_BYTES // 1024} KiB)")
        content_type = headers.get("content-type", "").split(";")[0] \
            .strip().lower()
        if content_type and not content_type.startswith(_OK_CONTENT_TYPES):
            raise GenerateError("subscription response is not text "
                                f"(content-type {content_type})")
        try:
            return body.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise GenerateError("subscription response is not valid UTF-8") \
                from None
    raise GenerateError(f"subscription redirected more than "
                        f"{_MAX_REDIRECTS} times")


def load_nodes(source: str, *, stdin_text: str | None = None,
               fetcher: Callable[[str], str] | None = None,
               allow_private: bool = False) -> list[Node]:
    """Resolve --from: share link, http(s) URL, local file, or '-' stdin.

    ``allow_private`` only affects an http(s) subscription URL (the
    explicit LAN opt-in); an injected ``fetcher`` keeps its plain
    one-argument contract.
    """
    if source == "-":
        if stdin_text is None:
            buffer = getattr(sys.stdin, "buffer", None)
            raw = buffer.read(_MAX_INPUT_BYTES + 1) if buffer is not None \
                else sys.stdin.read(_MAX_INPUT_BYTES + 1).encode()
            if len(raw) > _MAX_INPUT_BYTES:
                raise GenerateError("stdin input is too large")
            try:
                stdin_text = raw.decode("utf-8-sig")
            except UnicodeDecodeError:
                raise GenerateError("stdin input is not valid UTF-8") \
                    from None
        return parse_subscription_text(stdin_text)
    if "\n" in source:
        return parse_subscription_text(source)
    scheme = source.split("://", 1)[0].lower() if "://" in source else ""
    if scheme in LINK_SCHEMES:
        return [parse_link(source)]
    if scheme in ("http", "https"):
        text = fetcher(source) if fetcher is not None else \
            fetch_subscription(source, allow_private=allow_private)
        return parse_subscription_text(text)
    if scheme:
        raise GenerateError(f"unsupported input scheme '{scheme}' "
                            "(expected a share link, http(s) subscription "
                            "URL, local file, or - for stdin)")
    path = Path(source)
    try:
        if path.is_file():
            if path.stat().st_size > _MAX_INPUT_BYTES:
                raise GenerateError("input file is too large")
            return parse_subscription_text(
                path.read_bytes().decode("utf-8-sig"))
    except UnicodeDecodeError:
        raise GenerateError("input file is not valid UTF-8") from None
    except OSError:
        raise GenerateError("input file could not be read") from None
    # Not a file: maybe a bare base64 blob or multi-line link list.
    if "\n" in source or re.fullmatch(r"[A-Za-z0-9+/=_-]+", source.strip()):
        return parse_subscription_text(source)
    raise GenerateError("input is not a recognised share link, "
                        "subscription URL, or readable file")


# --------------------------------------------------------------------------- #
# Minimal YAML emitter (mihomo output). Deterministic, quotes anything a
# YAML parser could misread. Round-trips through cores.parse_yaml_subset.
# --------------------------------------------------------------------------- #

_PLAIN_YAML_RE = re.compile(
    r"^[A-Za-z_一-鿿][A-Za-z0-9_.\-/+@一-鿿]*$")
_YAML_WORDS = {"true", "false", "null", "yes", "no", "on", "off", "~"}


def _yaml_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    text = str(value)
    if _PLAIN_YAML_RE.match(text) and text.lower() not in _YAML_WORDS:
        return text
    return json.dumps(text, ensure_ascii=False)


def dump_yaml(data: Any) -> str:
    lines: list[str] = []

    def emit(value: Any, indent: int) -> None:
        pad = "  " * indent
        if isinstance(value, dict):
            if not value:
                lines.append(pad + "{}")
            for key, item in value.items():
                if isinstance(item, (dict, list)) and item:
                    lines.append(f"{pad}{_yaml_scalar(key)}:")
                    emit(item, indent + 1)
                elif isinstance(item, list):
                    lines.append(f"{pad}{_yaml_scalar(key)}: []")
                elif isinstance(item, dict):
                    lines.append(f"{pad}{_yaml_scalar(key)}: {{}}")
                else:
                    lines.append(f"{pad}{_yaml_scalar(key)}: "
                                 f"{_yaml_scalar(item)}")
        elif isinstance(value, list):
            if not value:
                lines.append(pad + "[]")
            for item in value:
                if isinstance(item, dict) and item:
                    first = True
                    for key, sub in item.items():
                        prefix = f"{pad}- " if first else f"{pad}  "
                        first = False
                        if isinstance(sub, (dict, list)) and sub:
                            lines.append(f"{prefix}{_yaml_scalar(key)}:")
                            emit(sub, indent + 2)
                        elif isinstance(sub, list):
                            lines.append(f"{prefix}{_yaml_scalar(key)}: []")
                        elif isinstance(sub, dict):
                            lines.append(f"{prefix}{_yaml_scalar(key)}: {{}}")
                        else:
                            lines.append(f"{prefix}{_yaml_scalar(key)}: "
                                         f"{_yaml_scalar(sub)}")
                elif isinstance(item, list) and item:
                    lines.append(pad + "-")
                    emit(item, indent + 1)
                elif isinstance(item, dict):
                    lines.append(pad + "- {}")
                elif isinstance(item, list):
                    lines.append(pad + "- []")
                else:
                    lines.append(f"{pad}- {_yaml_scalar(item)}")
        else:
            lines.append(pad + _yaml_scalar(value))

    emit(data, 0)
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
# Template generation
# --------------------------------------------------------------------------- #

_RESERVED_NAMES = {"proxy", "direct", "block", "reject", "reject-drop",
                   "pass", "compatible", "global", "dns-out",
                   "节点选择", "自动选择", "故障转移", "广告拦截",
                   "应用净化", "苹果服务", "微软服务", "电报信息",
                   "国外媒体", "全球直连", "漏网之鱼"}
_XRAY_PROTOCOLS = {"vless", "vmess", "trojan", "ss"}


def _unique_names(nodes: list[Node]) -> list[str]:
    used: set[str] = set()
    names = []
    for index, node in enumerate(nodes, 1):
        base = node.name or f"node-{index}"
        name, suffix = base, 2
        while name.lower() in used or name.lower() in _RESERVED_NAMES:
            name = f"{base}-{suffix}"
            suffix += 1
        used.add(name.lower())
        names.append(name)
    return names


def _validate_nodes(nodes: list[Node], core: str) -> None:
    if not nodes:
        raise GenerateError("no nodes to generate from")
    if len(nodes) > _MAX_NODES:
        raise GenerateError(f"too many nodes (limit {_MAX_NODES})")
    for node in nodes:
        if node.insecure:
            raise GenerateError(
                f"{node.protocol} node asks to skip TLS certificate "
                "verification (insecure); refusing to generate a config "
                "that disables verification")
        if core == "quantumultx" and node.protocol not in _QX_PROTOCOLS:
            raise GenerateError(
                f"Quantumult X does not support {node.protocol} "
                "nodes (no hysteria2/tuic in the official sample); "
                "use --core sing-box or --core mihomo for this node")
        if core == "quantumultx" and node.transport not in ("tcp", "ws"):
            raise GenerateError(
                f"Quantumult X generation does not support the "
                f"{node.transport} transport; use --core sing-box, "
                "mihomo, or xray for this node")
        if core == "quantumultx" and node.plugin:
            raise GenerateError(
                "Quantumult X generation does not support shadowsocks "
                "plugins; use --core sing-box or --core mihomo")
        if core in ("surge", "loon", "shadowrocket", "stash",
                    "egern") and node.protocol not in _CLIENT_PROTOCOLS:
            raise GenerateError(
                f"{core} generation supports vless/vmess/trojan/ss "
                f"nodes, not {node.protocol}; use --core sing-box "
                "or --core mihomo for this node")
        if core in ("surge", "loon", "shadowrocket", "stash",
                    "egern") and node.transport not in ("tcp", "ws"):
            raise GenerateError(
                f"{core} generation does not support the "
                f"{node.transport} transport; use --core sing-box "
                "or --core mihomo for this node")
        if core == "xray" and node.protocol not in _XRAY_PROTOCOLS:
            raise GenerateError(
                f"Xray does not support {node.protocol} nodes; use "
                "--core sing-box or --core mihomo for this node")
        if core == "sing-box" and node.transport == "xhttp":
            raise GenerateError(
                "sing-box does not support the xhttp transport; use "
                "--core mihomo or --core xray for this node")
        if core == "xray" and node.plugin:
            raise GenerateError(
                "Xray does not support shadowsocks plugins; use "
                "--core sing-box or --core mihomo for this node")
        if node.protocol == "ss" and core != "xray" and (
                node.transport != "tcp" or node.security != "none"):
            raise GenerateError(
                f"{core} shadowsocks nodes cannot carry the "
                f"{node.transport}/{node.security} stream this node "
                "uses; use --core xray for this node")
        if node.protocol in ("hysteria2", "tuic") \
                and node.transport != "tcp":
            raise GenerateError(
                f"{node.protocol} is QUIC-based and cannot use the "
                f"{node.transport} transport")
        if node.protocol == "trojan" and node.flow and core != "xray":
            raise GenerateError(
                f"{core} trojan nodes cannot carry flow "
                f"'{node.flow}'; use --core xray for this node")
        if node.protocol == "ss" and node.plugin:
            plugin_name = node.plugin.split(";", 1)[0].strip().lower()
            if plugin_name not in ("obfs-local", "simple-obfs",
                                   "v2ray-plugin"):
                raise GenerateError(
                    f"unsupported shadowsocks plugin '{plugin_name}'")


_APPLE_SUFFIXES = ["apple.com", "icloud.com", "me.com", "mzstatic.com",
                   "apple-dns.net", "cdn-apple.com"]
_CN_RULE_SETS = [
    {"tag": "geosite-cn", "type": "remote", "format": "binary",
     "url": "https://cdn.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-cn.srs", "download_detour": "direct"},
    {"tag": "geoip-cn", "type": "remote", "format": "binary",
     "url": "https://cdn.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-cn.srs", "download_detour": "direct"},
]


def _singbox_tls(node: Node) -> dict[str, Any] | None:
    if node.security == "none":
        return None
    tls: dict[str, Any] = {"enabled": True}
    if node.sni:
        tls["server_name"] = node.sni
    if node.alpn:
        tls["alpn"] = list(node.alpn)
    if node.fingerprint:
        tls["utls"] = {"enabled": True, "fingerprint": node.fingerprint}
    if node.pin_sha256:
        tls["certificate_public_key_sha256"] = [node.pin_sha256]
    if node.security == "reality":
        tls["reality"] = {"enabled": True,
                          "public_key": node.reality_public_key,
                          "short_id": node.reality_short_id}
    return tls


def _singbox_transport(node: Node) -> dict[str, Any] | None:
    if node.transport == "tcp":
        return None
    if node.transport == "grpc":
        out: dict[str, Any] = {"type": "grpc"}
        if node.service_name:
            out["service_name"] = node.service_name
        return out
    if node.transport == "http":
        out = {"type": "http", "path": node.path or "/"}
        if node.host:
            out["host"] = [h.strip() for h in node.host.split(",")
                           if h.strip()]
        return out
    out = {"type": node.transport, "path": node.path or "/"}
    if node.host:
        out["headers"] = {"Host": node.host}
    return out


def _singbox_outbound(node: Node, tag: str) -> dict[str, Any]:
    out: dict[str, Any] = {"type": node.protocol, "tag": tag,
                           "server": node.server,
                           "server_port": node.port}
    if node.protocol == "ss":
        out["type"] = "shadowsocks"
        out["method"] = node.method
        out["password"] = node.password
        if node.plugin:
            name, _, opts = node.plugin.partition(";")
            out["plugin"] = name.strip()
            if opts:
                out["plugin_opts"] = opts
        return out
    if node.protocol in ("vless", "vmess", "tuic"):
        out["uuid"] = node.uuid
    if node.protocol == "vless":
        if node.flow:
            out["flow"] = node.flow
        if node.packet_encoding:
            out["packet_encoding"] = node.packet_encoding
    elif node.protocol == "vmess":
        out["security"] = node.cipher or "auto"
        out["alter_id"] = node.alter_id
        if node.packet_encoding:
            out["packet_encoding"] = node.packet_encoding
    elif node.protocol in ("trojan", "hysteria2", "tuic"):
        out["password"] = node.password
    if node.protocol == "hysteria2":
        if node.obfs:
            out["obfs"] = {"type": node.obfs,
                           "password": node.obfs_password}
        if node.ports:
            out["server_ports"] = [p.replace("-", ":")
                                   for p in node.ports.split(",")]
            if node.hop_interval:
                interval = _hop_seconds(node.hop_interval)
                out["hop_interval"] = interval if re.search(
                    r"[a-z]$", interval) else interval + "s"
        for key, value in (("up_mbps", node.up), ("down_mbps", node.down)):
            digits = re.match(r"[ \t\n\r\f\v]*([0-9]+)", value or "")
            if digits:
                out[key] = int(digits.group(1))
    if node.protocol == "tuic":
        out["congestion_control"] = node.congestion_control or "bbr"
        out["udp_relay_mode"] = node.udp_relay_mode or "native"
        if node.zero_rtt:
            out["zero_rtt_handshake"] = True
    tls = _singbox_tls(node)
    if tls:
        out["tls"] = tls
    transport = _singbox_transport(node)
    if transport:
        out["transport"] = transport
    return out


def _singbox_config(nodes: list[Node], names: list[str], profile: str,
                    platform: str, apple_direct: bool = True) -> dict[str, Any]:
    split = profile in ("split", "anti-leak")
    hardened = profile in HARDENED_PROFILES
    fakeip = profile in ("split", "global", "robust", "anti-leak")
    inbounds: list[dict[str, Any]] = []
    if profile == "minimal" or platform == "desktop":
        inbounds.append({"type": "mixed", "tag": "mixed-in",
                         "listen": "127.0.0.1", "listen_port": 2080})
    else:
        tun: dict[str, Any] = {
            "type": "tun", "tag": "tun-in",
            "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
            "auto_route": True, "stack": "mixed",
        }
        if platform in ("android", "windows"):
            # Windows: strict_route adds WFP rules blocking DNS leaks
            # from multihomed resolution (official sing-box TUN docs).
            tun["strict_route"] = True
        if platform in ("windows", "macos"):
            # Full capture plus a loopback mixed inbound for apps that
            # need an explicit proxy; TUN does the real work.
            inbounds.append({"type": "mixed", "tag": "mixed-in",
                             "listen": "127.0.0.1", "listen_port": 2080})
        # iOS: no enforceRoutes (breaks tuned split/FakeIP setups),
        # no strict_route (not an Apple platform option).
        inbounds.append(tun)
    dns_servers: list[dict[str, Any]] = [
        {"type": "https", "tag": "dns-remote", "server": "1.1.1.1",
         "detour": "proxy"},
        {"type": "https", "tag": "dns-local", "server": "223.5.5.5",
         "detour": "direct"},
    ]
    dns_rules: list[dict[str, Any]] = []
    if fakeip:
        dns_servers.append({"type": "fakeip", "tag": "dns-fakeip",
                            "inet4_range": "198.18.0.0/15",
                            "inet6_range": "2001:2::/48"})
        dns_rules.append({"query_type": ["HTTPS", "SVCB"],
                          "action": "reject"})
    if split:
        dns_rules.append({"rule_set": ["geosite-cn"],
                          "query_type": ["AAAA"], "action": "reject"})
        dns_rules.append({"rule_set": ["geosite-cn"],
                          "server": "dns-local"})
        if apple_direct:
            dns_rules.append({"domain_suffix": _APPLE_SUFFIXES,
                              "server": "dns-local"})
        dns_rules.append({"domain_suffix": [".local", ".lan", ".home"],
                          "server": "dns-local"})
    if fakeip:
        dns_rules.append({"query_type": ["A", "AAAA"],
                          "server": "dns-fakeip", "rewrite_ttl": 1})
    dns: dict[str, Any] = {
        "servers": dns_servers, "rules": dns_rules, "final": "dns-remote",
        "strategy": "prefer_ipv4",
    }
    if fakeip:
        dns["reverse_mapping"] = True
    outbounds: list[dict[str, Any]] = [
        {"type": "selector", "tag": "proxy", "outbounds": list(names),
         "default": names[0]},
    ]
    outbounds += [_singbox_outbound(n, t) for n, t in zip(nodes, names)]
    outbounds.append({"type": "direct", "tag": "direct"})
    route_rules: list[dict[str, Any]] = [
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
    ]
    if hardened:
        # QUIC hides SNI from domain rules; STUN can reveal the real
        # interface address. Reject both so browsers fall back to
        # TCP and WebRTC cannot leak (docs/ANTI-LEAK.md).
        route_rules.append({"network": "udp", "port": 443,
                            "action": "reject"})
        route_rules.append({"network": "udp", "port": [3478, 5349],
                            "action": "reject"})
    if split:
        route_rules.append({"ip_is_private": True, "outbound": "direct"})
        if apple_direct:
            route_rules.append({"domain_suffix": _APPLE_SUFFIXES,
                                "outbound": "direct"})
        route_rules.append({"rule_set": ["geosite-cn", "geoip-cn"],
                            "outbound": "direct"})
    route: dict[str, Any] = {
        "rules": route_rules, "final": "proxy",
        "auto_detect_interface": True,
        "default_domain_resolver": "dns-local",
    }
    if split:
        route["rule_set"] = [dict(rs) for rs in _CN_RULE_SETS]
    config: dict[str, Any] = {
        "log": {"level": "info", "timestamp": True},
        "dns": dns, "inbounds": inbounds, "outbounds": outbounds,
        "route": route,
    }
    # Explicit over client defaults: state cache behaviour in the
    # file so a client default change cannot silently alter it.
    config["experimental"] = {
        "cache_file": {"enabled": True, "store_fakeip": bool(fakeip),
                       "store_dns": True}}
    return config


def _mihomo_proxy(node: Node, name: str) -> dict[str, Any]:
    out: dict[str, Any] = {"name": name, "type": node.protocol,
                           "server": node.server, "port": node.port,
                           "udp": True}
    if node.protocol == "ss":
        out["cipher"] = node.method
        out["password"] = node.password
        if node.plugin:
            parts = node.plugin.split(";")
            plugin = parts[0].strip().lower()
            opts = dict(p.split("=", 1) for p in parts[1:] if "=" in p)
            if plugin in ("obfs-local", "simple-obfs"):
                out["plugin"] = "obfs"
                out["plugin-opts"] = {
                    "mode": opts.get("obfs", "http"),
                    **({"host": opts["obfs-host"]}
                       if opts.get("obfs-host") else {})}
            elif plugin == "v2ray-plugin":
                out["plugin"] = "v2ray-plugin"
                out["plugin-opts"] = {
                    "mode": opts.get("mode", "websocket"),
                    **({"host": opts["host"]} if opts.get("host") else {}),
                    **({"path": opts["path"]} if opts.get("path") else {}),
                    **({"tls": True}
                       if any(p.strip() == "tls" for p in parts[1:])
                       else {})}
        return out
    if node.protocol in ("vless", "vmess", "tuic"):
        out["uuid"] = node.uuid
    if node.protocol == "vmess":
        out["alterId"] = node.alter_id
        out["cipher"] = node.cipher or "auto"
        if node.packet_encoding:
            out["packet-encoding"] = node.packet_encoding
    if node.protocol in ("trojan", "hysteria2", "tuic"):
        out["password"] = node.password
    if node.protocol == "vless" and node.flow:
        out["flow"] = node.flow
    if node.protocol == "vless" and node.packet_encoding:
        out["packet-encoding"] = node.packet_encoding
    if node.protocol == "hysteria2":
        if node.obfs:
            out["obfs"] = node.obfs
            out["obfs-password"] = node.obfs_password
        if node.ports:
            out["ports"] = node.ports
            hop = _hop_seconds(node.hop_interval)
            if is_ascii_digits(hop):
                out["hop-interval"] = int(hop)
        if node.up:
            out["up"] = node.up if re.search(r"[a-zA-Z]", node.up) \
                else f"{node.up} Mbps"
        if node.down:
            out["down"] = node.down if re.search(r"[a-zA-Z]", node.down) \
                else f"{node.down} Mbps"
        if node.pin_sha256:
            out["fingerprint"] = node.pin_sha256
    if node.protocol == "tuic":
        out["congestion-controller"] = node.congestion_control or "bbr"
        out["udp-relay-mode"] = node.udp_relay_mode or "native"
        if node.zero_rtt:
            out["reduce-rtt"] = True
    # TLS / Reality
    if node.protocol in ("vless", "vmess"):
        if node.security in ("tls", "reality"):
            out["tls"] = True
        if node.sni:
            out["servername"] = node.sni
    elif node.sni:
        out["sni"] = node.sni
    if node.security == "reality":
        out["reality-opts"] = {"public-key": node.reality_public_key,
                               "short-id": node.reality_short_id,
                               "support-x25519mlkem768":
                                   bool(node.reality_mlkem)}
    if node.fingerprint:
        out["client-fingerprint"] = node.fingerprint
    elif node.security == "reality":
        # mihomo Reality needs a uTLS fingerprint to shape the handshake.
        out["client-fingerprint"] = "chrome"
    if node.alpn:
        out["alpn"] = list(node.alpn)
    # Transport
    if node.transport != "tcp":
        network = {"http": "h2"}.get(node.transport, node.transport)
        if node.transport == "httpupgrade":
            network = "ws"
        out["network"] = network
        if node.transport in ("ws", "httpupgrade"):
            ws_opts: dict[str, Any] = {"path": node.path or "/"}
            if node.host:
                ws_opts["headers"] = {"Host": node.host}
            if node.transport == "httpupgrade":
                ws_opts["v2ray-http-upgrade"] = True
            out["ws-opts"] = ws_opts
        elif node.transport == "grpc":
            out["grpc-opts"] = {"grpc-service-name": node.service_name}
        elif node.transport == "http":
            out["h2-opts"] = {"path": node.path or "/",
                              **({"host": [node.host]} if node.host
                                 else {})}
        elif node.transport == "xhttp":
            out["xhttp-opts"] = {"path": node.path or "/",
                                 **({"host": node.host} if node.host
                                    else {})}
    return out


def _mihomo_config(nodes: list[Node], names: list[str], profile: str,
                   platform: str, apple_direct: bool = True,
                   fail_closed: bool = True) -> dict[str, Any]:
    split = profile in ("split", "anti-leak")
    hardened = profile in HARDENED_PROFILES
    fakeip = profile in ("split", "global", "robust", "anti-leak")
    dns: dict[str, Any] = {
        "enable": True,
        "ipv6": True,
        "enhanced-mode": "fake-ip" if fakeip else "redir-host",
        "respect-rules": True,
        "default-nameserver": ["223.5.5.5", "119.29.29.29"],
        "proxy-server-nameserver": ["https://223.5.5.5/dns-query"],
        "direct-nameserver": ["https://223.5.5.5/dns-query"],
        "nameserver": ["https://1.1.1.1/dns-query#PROXY"
                       "&disable-qtype-65=true",
                       "https://8.8.8.8/dns-query#PROXY"
                       "&disable-qtype-65=true"],
    }
    if fakeip:
        dns["fake-ip-range"] = "198.18.0.1/16"
        # Benchmarking prefix, not fc00::/7: browsers treat ULA as
        # local and prompt/block (field finding 2026-12-18).
        dns["fake-ip-range6"] = "2001:2::1/64"
        dns["fake-ip-filter"] = ["*.lan", "*.local", "*.home",
                                 "geosite:private"]
        # Proxy server hostnames must resolve real: sniffer
        # override-destination (default true) can otherwise
        # re-resolve them to FakeIP and loop (mihomo#2740,
        # external mining 2026-12-18).
        for node in nodes:
            host = node.server.strip().lower()
            if host and not all(is_ascii_digits(c) or c in ".:"
                                for c in host):
                dns["fake-ip-filter"].append(host)
        if platform == "windows":
            # Windows NCSI needs real resolution or the tray shows
            # "no network" (external config audit 2026-12-18).
            dns["fake-ip-filter"] += ["+.msftconnecttest.com",
                                      "+.msftncsi.com"]
        if split:
            dns["fake-ip-filter"] += ["geosite:cn"] + (
                [f"+.{suffix}" for suffix in _APPLE_SUFFIXES]
                if apple_direct else [])
    if split:
        dns["nameserver-policy"] = {
            "geosite:cn": ["https://223.5.5.5/dns-query"],
            "geosite:private": ["https://223.5.5.5/dns-query"],
        }
    config: dict[str, Any] = {
        "mixed-port": 7890,
        "bind-address": "127.0.0.1",
        "allow-lan": False,
        "mode": "global" if profile == "global" else "rule",  # robust: rule+MATCH
        "log-level": "info",
        "ipv6": True,
        "unified-delay": True,
        "tcp-concurrent": True,
        "find-process-mode": "off",
        # First run must fetch geo data before rules work; GitHub
        # release downloads are unreliable on mainland networks, so
        # use the jsDelivr mirror from the official mihomo docs.
        "geo-auto-update": True,
        "geo-update-interval": 24,
        "geox-url": {
            "geoip": "https://testingcf.jsdelivr.net/gh/"
                     "MetaCubeX/meta-rules-dat@release/geoip.dat",
            "geosite": "https://testingcf.jsdelivr.net/gh/"
                       "MetaCubeX/meta-rules-dat@release/geosite.dat",
            "mmdb": "https://testingcf.jsdelivr.net/gh/"
                    "MetaCubeX/meta-rules-dat@release/country.mmdb",
        },
        "profile": {"store-selected": True, "store-fake-ip": True},
        "sniffer": {"enable": True,
                    "sniff": {"HTTP": {"ports": [80, 8080]},
                              "TLS": {"ports": [443, 8443]}},
                    "force-dns-mapping": True,
                    "parse-pure-ip": True},
        "dns": dns,
    }
    if profile != "minimal" and platform != "desktop":
        tun: dict[str, Any] = {
            "enable": True, "stack": "mixed", "auto-route": True,
            "auto-detect-interface": True,
            "dns-hijack": ["any:53", "tcp://any:53"],
            "inet6-address": ["2001:2:0:1::1/126"],
        }
        if platform in ("android", "windows"):
            # Windows: strict-route adds firewall rules against
            # multihomed DNS leaks (official mihomo TUN docs).
            tun["strict-route"] = True
        if platform == "macos":
            # macOS TUN devices must be named utun*.
            tun["device"] = "utun123"
        # iOS: no strict-route, no external-controller exposure.
        config["tun"] = tun
    config["proxies"] = [_mihomo_proxy(n, t) for n, t in zip(nodes, names)]
    members = list(names) + (["DIRECT"] if split
                             and not fail_closed else [])
    config["proxy-groups"] = [{"name": "PROXY", "type": "select",
                               "proxies": members}]
    reject_rules = (["AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
                     "AND,((NETWORK,UDP),(DST-PORT,3478)),REJECT"]
                    if hardened else [])
    if split:
        rules = reject_rules + ["GEOIP,private,DIRECT,no-resolve"]
        if apple_direct:
            rules += [f"DOMAIN-SUFFIX,{suffix},DIRECT"
                      for suffix in _APPLE_SUFFIXES]
        rules += ["GEOSITE,cn,DIRECT", "GEOIP,CN,DIRECT,no-resolve",
                  "MATCH,PROXY"]
    else:
        rules = reject_rules + ["MATCH,PROXY"]
    config["rules"] = rules
    return config



# --------------------------------------------------------------------------- #
# ACL4SSR-style profile. Group names follow the de-facto standard
# naming Chinese users already know from ACL4SSR/subconverter
# templates; the structure here is our own. Rule data is *linked*,
# never bundled (ACL4SSR is CC-BY-SA-4.0; this project is MIT):
# mihomo rule-providers point at the ACL4SSR lists via the jsDelivr
# mirror, sing-box rule-sets point at SagerNet's sing-geosite.
#
# sing-box deviations, by necessity: there is no fallback outbound
# (故障转移 is a urltest with a large tolerance, i.e. sticky rather
# than first-alive) and no block outbound in current sing-box
# (广告拦截/应用净化 are route/DNS reject rules, not selectors --
# delete those rules to stop blocking ads). mihomo gets the full
# group structure including 广告拦截/应用净化 selectors.
# --------------------------------------------------------------------------- #

ACL4SSR_GROUPS = ("节点选择", "自动选择", "故障转移", "广告拦截",
                  "应用净化", "苹果服务", "微软服务", "电报信息",
                  "国外媒体", "全球直连", "漏网之鱼")
_ACL4SSR_LISTS = ("LocalAreaNetwork", "BanAD", "BanProgramAD",
                  "ProxyMedia", "GoogleCN", "ProxyGFWlist",
                  "ChinaDomain")
_HEALTH_URL = "http://www.gstatic.com/generate_204"


def _singbox_acl4ssr_config(nodes: list[Node], names: list[str],
                            platform: str) -> dict[str, Any]:
    config = _singbox_config(nodes, names, "split", platform)
    # Remote DNS goes through the manual selector now, not "proxy".
    for server in config["dns"]["servers"]:
        if server.get("detour") == "proxy":
            server["detour"] = "节点选择"
    # Ads are rejected at DNS level too (before the FakeIP rule).
    config["dns"]["rules"].insert(
        1, {"rule_set": ["geosite-category-ads-all"],
            "action": "reject"})
    groups: list[dict[str, Any]] = [
        {"type": "selector", "tag": "节点选择",
         "outbounds": ["自动选择", "故障转移"] + list(names) + ["direct"],
         "default": "自动选择"},
        {"type": "urltest", "tag": "自动选择", "outbounds": list(names),
         "url": _HEALTH_URL, "interval": "5m", "tolerance": 50},
        # No fallback outbound in sing-box: a sticky urltest is the
        # closest approximation (switches only when clearly worse).
        {"type": "urltest", "tag": "故障转移", "outbounds": list(names),
         "url": _HEALTH_URL, "interval": "5m", "tolerance": 300},
        {"type": "selector", "tag": "苹果服务",
         "outbounds": ["direct", "节点选择"], "default": "direct"},
        {"type": "selector", "tag": "微软服务",
         "outbounds": ["direct", "节点选择"], "default": "direct"},
        {"type": "selector", "tag": "电报信息",
         "outbounds": ["节点选择", "direct"], "default": "节点选择"},
        {"type": "selector", "tag": "全球直连",
         "outbounds": ["direct", "节点选择"], "default": "direct"},
        {"type": "selector", "tag": "漏网之鱼",
         "outbounds": ["节点选择", "direct"], "default": "节点选择"},
    ]
    node_outbounds = [_singbox_outbound(n, t)
                      for n, t in zip(nodes, names)]
    config["outbounds"] = groups + node_outbounds + [
        {"type": "direct", "tag": "direct"}]
    config["route"]["rules"] = [
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
        {"ip_is_private": True, "outbound": "全球直连"},
        # 广告拦截: reject action (no block outbound in sing-box).
        {"rule_set": ["geosite-category-ads-all"], "action": "reject"},
        {"rule_set": ["geosite-apple"], "outbound": "苹果服务"},
        {"domain_suffix": _APPLE_SUFFIXES, "outbound": "苹果服务"},
        {"rule_set": ["geosite-microsoft"], "outbound": "微软服务"},
        {"rule_set": ["geosite-telegram"], "outbound": "电报信息"},
        {"rule_set": ["geosite-cn", "geoip-cn"], "outbound": "全球直连"},
    ]
    config["route"]["final"] = "漏网之鱼"
    extra_sets = []
    for tag, detour in (("geosite-category-ads-all", "节点选择"),
                        ("geosite-apple", "direct"),
                        ("geosite-microsoft", "direct"),
                        ("geosite-telegram", "节点选择")):
        extra_sets.append({
            "tag": tag, "type": "remote", "format": "binary",
            "url": "https://cdn.jsdelivr.net/gh/SagerNet/"
                   f"sing-geosite@rule-set/{tag}.srs",
            "download_detour": detour, "update_interval": "24h"})
    config["route"]["rule_set"] = \
        [dict(rs) for rs in _CN_RULE_SETS] + extra_sets
    return config


def _mihomo_acl4ssr_config(nodes: list[Node], names: list[str],
                           platform: str) -> dict[str, Any]:
    config = _mihomo_config(nodes, names, "split", platform)
    config["dns"]["nameserver"] = [
        "https://1.1.1.1/dns-query#节点选择&disable-qtype-65=true",
        "https://8.8.8.8/dns-query#节点选择&disable-qtype-65=true"]
    config["proxy-groups"] = [
        {"name": "节点选择", "type": "select",
         "proxies": ["自动选择", "故障转移"] + list(names) + ["DIRECT"]},
        {"name": "自动选择", "type": "url-test", "proxies": list(names),
         "url": _HEALTH_URL, "interval": 300, "tolerance": 50},
        {"name": "故障转移", "type": "fallback", "proxies": list(names),
         "url": _HEALTH_URL, "interval": 300},
        {"name": "广告拦截", "type": "select",
         "proxies": ["REJECT", "DIRECT"]},
        {"name": "应用净化", "type": "select",
         "proxies": ["REJECT", "DIRECT"]},
        {"name": "苹果服务", "type": "select",
         "proxies": ["DIRECT", "节点选择"]},
        {"name": "微软服务", "type": "select",
         "proxies": ["DIRECT", "节点选择"]},
        {"name": "电报信息", "type": "select",
         "proxies": ["节点选择", "DIRECT"]},
        {"name": "国外媒体", "type": "select",
         "proxies": ["节点选择", "DIRECT"]},
        {"name": "全球直连", "type": "select",
         "proxies": ["DIRECT", "节点选择"]},
        {"name": "漏网之鱼", "type": "select",
         "proxies": ["节点选择", "DIRECT"]},
    ]
    # Link-only rule data (CC-BY-SA upstream, not bundled), fetched
    # through the jsDelivr mirror for mainland reachability.
    config["rule-providers"] = {
        name: {
            "type": "http", "behavior": "classical", "format": "text",
            "interval": 86400,
            "url": "https://cdn.jsdelivr.net/gh/ACL4SSR/ACL4SSR"
                   f"@master/Clash/{name}.list",
            "path": f"./ruleset/{name}.list",
        } for name in _ACL4SSR_LISTS
    }
    config["rules"] = [
        "RULE-SET,LocalAreaNetwork,全球直连",
        "GEOIP,private,全球直连,no-resolve",
        "RULE-SET,BanAD,广告拦截",
        "RULE-SET,BanProgramAD,应用净化",
        "GEOSITE,apple,苹果服务",
        "GEOSITE,microsoft,微软服务",
        "GEOSITE,telegram,电报信息",
        "RULE-SET,ProxyMedia,国外媒体",
        "RULE-SET,GoogleCN,全球直连",
        "RULE-SET,ProxyGFWlist,节点选择",
        "RULE-SET,ChinaDomain,全球直连",
        "GEOIP,CN,全球直连,no-resolve",
        "MATCH,漏网之鱼",
    ]
    return config


def _xray_stream(node: Node) -> dict[str, Any]:
    stream: dict[str, Any] = {"network": node.transport}
    if node.transport == "ws":
        ws: dict[str, Any] = {"path": node.path or "/"}
        if node.host:
            ws["headers"] = {"Host": node.host}
        stream["wsSettings"] = ws
    elif node.transport == "grpc":
        grpc: dict[str, Any] = {"serviceName": node.service_name}
        if node.host:
            grpc["authority"] = node.host
        stream["grpcSettings"] = grpc
    elif node.transport == "http":
        http: dict[str, Any] = {"path": node.path or "/"}
        if node.host:
            http["host"] = [h.strip() for h in node.host.split(",")
                            if h.strip()]
        stream["httpSettings"] = http
    elif node.transport == "httpupgrade":
        upgrade: dict[str, Any] = {"path": node.path or "/"}
        if node.host:
            upgrade["host"] = node.host
        stream["httpupgradeSettings"] = upgrade
    elif node.transport == "xhttp":
        xhttp: dict[str, Any] = {"path": node.path or "/"}
        if node.host:
            xhttp["host"] = node.host
        stream["xhttpSettings"] = xhttp
    elif node.header_type == "http":
        stream["tcpSettings"] = {"header": {"type": "http"}}
    if node.security == "tls":
        stream["security"] = "tls"
        tls: dict[str, Any] = {}
        if node.sni:
            tls["serverName"] = node.sni
        if node.alpn:
            tls["alpn"] = list(node.alpn)
        if node.fingerprint:
            tls["fingerprint"] = node.fingerprint
        stream["tlsSettings"] = tls
    elif node.security == "reality":
        stream["security"] = "reality"
        reality: dict[str, Any] = {
            "serverName": node.sni,
            "publicKey": node.reality_public_key,
            "shortId": node.reality_short_id,
        }
        if node.fingerprint:
            reality["fingerprint"] = node.fingerprint
        if node.reality_spider_x:
            reality["spiderX"] = node.reality_spider_x
        stream["realitySettings"] = reality
    return stream


def _xray_outbound(node: Node, tag: str) -> dict[str, Any]:
    out: dict[str, Any] = {"tag": tag, "protocol": node.protocol}
    if node.protocol in ("vless", "vmess"):
        user: dict[str, Any] = {"id": node.uuid}
        if node.protocol == "vless":
            user["encryption"] = "none"
            if node.flow:
                user["flow"] = node.flow
        else:
            user["alterId"] = node.alter_id
            user["security"] = node.cipher or "auto"
        out["settings"] = {"vnext": [{"address": node.server,
                                      "port": node.port, "users": [user]}]}
    elif node.protocol == "trojan":
        server: dict[str, Any] = {"address": node.server,
                                  "port": node.port,
                                  "password": node.password}
        if node.flow:
            server["flow"] = node.flow
        out["settings"] = {"servers": [server]}
    elif node.protocol == "ss":
        out["protocol"] = "shadowsocks"
        out["settings"] = {"servers": [{"address": node.server,
                                        "port": node.port,
                                        "method": node.method,
                                        "password": node.password}]}
    out["streamSettings"] = _xray_stream(node)
    return out


def _xray_config(nodes: list[Node], names: list[str], profile: str,
                 platform: str, apple_direct: bool = True) -> dict[str, Any]:
    split = profile in ("split", "anti-leak")
    hardened = profile in HARDENED_PROFILES
    fakeip = profile in ("split", "global", "robust", "anti-leak")
    dest_override = ["http", "tls", "quic"] + (["fakedns"] if fakeip else [])
    inbounds = [{
        "tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1",
        "port": 10808, "settings": {"udp": True},
        "sniffing": {"enabled": True, "destOverride": dest_override,
                     "routeOnly": True},
    }]
    if platform == "desktop":
        inbounds.append({
            "tag": "http-in", "protocol": "http", "listen": "127.0.0.1",
            "port": 10809,
            "sniffing": {"enabled": True, "destOverride": dest_override,
                         "routeOnly": True},
        })
    # Xray has no TUN inbound of its own; mobile embeds use the socks
    # inbound behind the platform tunnel interface.
    # Keep the node's own name as its tag (conversion round-trips
    # names); _unique_names already kept it clear of direct/block.
    outbounds = [_xray_outbound(n, t) for n, t in zip(nodes, names)]
    outbounds.append({"tag": "direct", "protocol": "freedom"})
    outbounds.append({"tag": "block", "protocol": "blackhole"})
    if len(names) > 1:
        target = {"balancerTag": "balancer"}
        balancers = [{"tag": "balancer", "selector": list(names)}]
    else:
        target = {"outboundTag": names[0]}
        balancers = []
    rules: list[dict[str, Any]] = []
    if hardened:
        rules.append({"type": "field", "network": "udp", "port": 443,
                      "outboundTag": "block"})
        rules.append({"type": "field", "network": "udp",
                      "port": "3478,5349", "outboundTag": "block"})
    if split:
        rules.append({"type": "field", "ip": ["geoip:private"],
                      "outboundTag": "direct"})
        rules.append({"type": "field",
                      "domain": ["geosite:cn"] + (
                          ["geosite:apple"] if apple_direct else []),
                      "outboundTag": "direct"})
        rules.append({"type": "field", "ip": ["geoip:cn"],
                      "outboundTag": "direct"})
    rules.append({"type": "field", "network": "tcp,udp", **target})
    routing: dict[str, Any] = {
        "domainStrategy": "IPIfNonMatch" if split else "AsIs",
        "rules": rules,
    }
    if balancers:
        routing["balancers"] = balancers
    dns_servers: list[Any] = []
    if fakeip:
        dns_servers.append("fakedns")
    if split:
        dns_servers.append({
            "address": "https://223.5.5.5/dns-query",
            "domains": ["geosite:cn"] + (
                ["geosite:apple"] if apple_direct else []),
            "skipFallback": True,
        })
    dns_servers.append("https://1.1.1.1/dns-query")
    config: dict[str, Any] = {
        "log": {"loglevel": "warning", "access": "none",
                "error": "none", "dnsLog": False},
        "policy": {"levels": {"0": {"handshake": 4,
                                     "connIdle": 300,
                                     "uplinkOnly": 2,
                                     "downlinkOnly": 5}}},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": routing,
        "dns": {"servers": dns_servers, "queryStrategy": "UseIPv4"},
    }
    if fakeip:
        config["fakedns"] = [{"ipPool": "198.18.0.0/15", "poolSize": 10000}]
    return config


def _build_singbox(nodes, names, profile, platform, apple_direct=True):
    if profile == "acl4ssr":
        return _singbox_acl4ssr_config(nodes, names, platform)
    return _singbox_config(nodes, names, profile, platform, apple_direct)


def _build_mihomo(nodes, names, profile, platform, apple_direct=True,
                  fail_closed=True):
    if profile == "acl4ssr":
        return _mihomo_acl4ssr_config(nodes, names, platform)
    return _mihomo_config(nodes, names, profile, platform,
                          apple_direct, fail_closed)




# --------------------------------------------------------------------------- #
# Quantumult X generation: geosite-equivalent domain lists + catch-all.
# QX has no geosite; [filter_remote] domain lists bound with
# force-policy are the equivalent (docs/QUANTUMULTX-GEOSITE.md).
# The host-keyword catch-all before final is what prevents the
# geoip/FILTER_REGION resolve-to-test DNS leak (official sample).
# --------------------------------------------------------------------------- #

_QX_PROTOCOLS = {"vless", "vmess", "trojan", "ss"}


def _qx_server_line(node: Node, name: str) -> str:
    host = f"[{node.server}]" if ":" in node.server else node.server
    parts: list[str] = []
    if node.protocol == "ss":
        parts.append(f"shadowsocks={host}:{node.port}")
        parts.append(f"method={node.method}")
        parts.append(f"password={node.password}")
    elif node.protocol in ("vless", "vmess"):
        parts.append(f"{node.protocol}={host}:{node.port}")
        method = "none" if node.protocol == "vless" else \
            (node.cipher or "none")
        if method == "auto":
            method = "aes-128-gcm"
        parts.append(f"method={method}")
        parts.append(f"password={node.uuid}")
        if node.protocol == "vmess" and node.alter_id:
            parts.append("aead=false")
    elif node.protocol == "trojan":
        parts.append(f"trojan={host}:{node.port}")
        parts.append(f"password={node.password}")
    else:  # guarded by _validate_nodes
        raise GenerateError(f"Quantumult X does not support "
                            f"{node.protocol} nodes")
    if node.transport == "ws":
        parts.append("obfs=wss" if node.security in ("tls", "reality")
                     else "obfs=ws")
        if node.host or node.sni:
            parts.append(f"obfs-host={node.host or node.sni}")
        parts.append(f"obfs-uri={node.path or '/'}")
    elif node.security in ("tls", "reality") \
            and node.protocol != "ss":
        if node.protocol == "trojan":
            parts.append("over-tls=true")
            if node.sni:
                parts.append(f"tls-host={node.sni}")
        else:
            parts.append("obfs=over-tls")
            if node.sni:
                parts.append(f"obfs-host={node.sni}")
        if node.security != "reality":
            # Official Reality example lines omit tls-verification;
            # the Reality public key does the checking.
            parts.append("tls-verification=true")
    if node.security == "reality":
        parts.append(
            f"reality-base64-pubkey={node.reality_public_key}")
        if node.reality_short_id:
            parts.append(
                f"reality-hex-shortid={node.reality_short_id}")
        if node.flow:
            parts.append(f"vless-flow={node.flow}")
    parts.append("udp-relay=true")
    safe_name = name.replace(",", " ").strip() or "node"
    parts.append(f"tag={safe_name}")
    return ", ".join(parts)


def build_quantumultx_config(nodes: list[Node], names: list[str],
                             profile: str = "split",
                             apple_direct: bool = True) -> str:
    """Render a leak-free Quantumult X .conf (geosite equivalence)."""
    from .quantumultx import qx_list_url
    lines = [
        "# Generated by ai-proxy-doctor -- contains node secrets.",
        "# Quantumult X has no geosite: [filter_remote] domain lists",
        "# are the equivalent; host-keyword catch-all before final",
        "# prevents geoip/FILTER_REGION resolve-to-test DNS leaks.",
        "# See docs/QUANTUMULTX-GEOSITE.md.",
        "",
        "[general]",
        "dns_exclusion_list = *.cmpassport.com, *.jegotrip.com.cn, "
        "*.icitymobile.mobi, id6.me",
        "server_check_url = https://cp.cloudflare.com/generate_204",
        # UDP the node cannot relay is rejected, never sent direct
        # (official sample: default is reject since v1.0.19;
        # explicit so a changed default/setting cannot silently
        # leak UDP -- qx/fallback-udp-direct).
        "fallback_udp_policy = reject",
        # Hardened profiles also drop QUIC/STUN outright
        # (official sample key udp_drop_list).
        *(["udp_drop_list = QUIC, STUN"]
          if profile in HARDENED_PROFILES else []),
        "",
        "[dns]",
        "no-system",
        # IP-form DoH: no-system + domain-only DoH has no
        # bootstrap path for the DoH hostname itself (official
        # sample: at least one customized server like 223.5.5.5;
        # endpoints verified 2026-12-15).
        "doh-server = https://223.5.5.5/dns-query, "
        "https://1.12.12.12/dns-query",
        *(["server = /*.apple.com/system",
           "server = /*.icloud.com/system"]
          if apple_direct else []),
        "",
        "[policy]",
        "static = proxy, " + ", ".join(
            n.replace(",", " ") for n in names),
        "",
        "[server_local]",
    ]
    lines += [_qx_server_line(n, name)
              for n, name in zip(nodes, names)]
    # Only lists content-audited to 0 IP rules are referenced
    # (quantumultx.QX_LIST_AUDIT, scripts/audit_qx_lists.py).
    # Global (119 IP rules) is redundant under the proxy catch-all;
    # Apple (13) is replaced by local host-suffix rules below;
    # Advertising/Netflix/Telegram carry IP rules and are omitted.
    lines += ["", "[filter_remote]"]
    if profile in ("split", "anti-leak", "acl4ssr"):
        lines.append(
            f"{qx_list_url('ChinaMaxNoIP')}, tag=CN, "
            "force-policy=direct, inserted-resource=true, "
            "enabled=true")
        if profile == "acl4ssr":
            lines.append(
                f"{qx_list_url('Microsoft')}, tag=Microsoft, "
                "force-policy=direct, inserted-resource=true, "
                "enabled=true")
    lines += [
        "FILTER_LAN, tag=LAN, force-policy=direct, "
        "inserted-resource=true, enabled=true",
        "",
        "[filter_local]",
    ]
    if profile in ("split", "anti-leak", "acl4ssr") \
            and apple_direct:
        lines += [
            "# Apple direct via local suffixes (no remote list: "
            "the Apple list carries IP rules).",
            "host-suffix, apple.com, direct",
            "host-suffix, icloud.com, direct",
            "host-suffix, cdn-apple.com, direct",
            "host-suffix, aaplimg.com, direct",
            "host-suffix, mzstatic.com, direct",
            "host-suffix, apple-cloudkit.com, direct",
            "host-suffix, icloud-content.com, direct",
            "host-suffix, apple-dns.net, direct",
        ]
    lines += [
        "# IPv6 LAN direct (loopback/link-local/ULA): without these,",
        "# pure-IPv6 LAN traffic falls through to final, proxy.",
        "# IPv6 stays enabled.",
        "ip6-cidr, ::1/128, direct",
        "ip6-cidr, fe80::/10, direct",
        "ip6-cidr, fc00::/7, direct",
        "# LAN/private ranges: FILTER_LAN above (inserted-resource).",
        "# Skip DNS query for all non-matched hosts (official sample):",
        "# unknown domains go via proxy and resolve on the remote side.",
        "host-keyword, ., proxy",
        "final, proxy",
        "",
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Native iOS clients: Surge / Loon / Shadowrocket / Stash / Egern
# Tailored per client (docs/CLIENT-RULE-LISTS.md): only lists
# content-audited to 0 IP rules or all-no-resolve IP rules are
# referenced; split lists are referenced in both halves.
# --------------------------------------------------------------------------- #

_CLIENT_PROTOCOLS = {"vless", "vmess", "trojan", "ss"}
_APPLE_LOCAL = ["apple.com", "icloud.com", "cdn-apple.com",
                "aaplimg.com", "mzstatic.com", "apple-cloudkit.com",
                "icloud-content.com", "apple-dns.net"]


def _ini_node_line(node: Node, name: str, client: str) -> str:
    host = node.server
    safe = name.replace(",", " ").replace("=", " ").strip() or "node"
    if node.protocol == "ss":
        if client == "surge":
            return (f"{safe} = ss, {host}, {node.port}, "
                    f"encrypt-method={node.method}, "
                    f"password={node.password}")
        if client == "loon":
            return (f"{safe} = Shadowsocks,{host},{node.port},"
                    f"{node.method},\"{node.password}\"")
        return (f"{safe} = ss,{host},{node.port},"
                f"password={node.password},method={node.method}")
    if node.protocol == "trojan":
        if client == "surge":
            line = (f"{safe} = trojan, {host}, {node.port}, "
                    f"password={node.password}")
            if node.sni:
                line += f", sni={node.sni}"
            return line
        if client == "loon":
            line = f"{safe} = trojan,{host},{node.port},\"{node.password}\""
            if node.sni:
                line += f",sni={node.sni}"
            if node.security == "reality":
                line += f",public-key=\"{node.reality_public_key}\""
                if node.reality_short_id:
                    line += f",short-id={node.reality_short_id}"
            return line
        line = (f"{safe} = trojan,{host},{node.port},"
                f"password={node.password},tls=true")
        if node.sni:
            line += f",peer={node.sni}"
        return line
    # vless / vmess
    if client == "surge":
        line = (f"{safe} = {node.protocol}, {host}, {node.port}, "
                f"username={node.uuid}")
        if node.flow:
            line += f", flow={node.flow}"
        if node.transport == "ws":
            line += f", ws=true, ws-path={node.path or '/'}"
        if node.security == "reality":
            if node.sni:
                line += f", sni={node.sni}"
            line += (f", reality-public-key="
                     f"{node.reality_public_key}")
            if node.reality_short_id:
                line += f", reality-short-id={node.reality_short_id}"
        elif node.security == "tls":
            line += ", tls=true"
            if node.sni:
                line += f", sni={node.sni}"
        return line
    if client == "loon":
        line = (f"{safe} = {node.protocol},{host},{node.port},"
                f"\"{node.uuid}\"")
        if node.transport == "ws":
            line += f",transport=ws,path=\"{node.path or '/'}\""
            if node.host:
                line += f",host=\"{node.host}\""
        if node.security == "reality":
            line += f",public-key=\"{node.reality_public_key}\""
            if node.reality_short_id:
                line += f",short-id={node.reality_short_id}"
            if node.sni:
                line += f",sni={node.sni}"
        elif node.security == "tls":
            line += ",over-tls=true"
            if node.sni:
                line += f",sni={node.sni}"
        return line
    line = (f"{safe} = {node.protocol},{host},{node.port},"
            f"password={node.uuid}")
    if node.security in ("tls", "reality"):
        line += ",tls=true"
        if node.sni:
            line += f",peer={node.sni}"
    if node.transport == "ws":
        line += f",obfs=websocket,obfs-host={node.host or node.sni}" \
                f",obfs-uri={node.path or '/'}"
    return line


def build_surge_config(nodes, names, profile="split",
                       apple_direct=True) -> str:
    from .native_clients import client_list_url
    split = profile in ("split", "anti-leak", "acl4ssr")
    lines = [
        "# Generated by ai-proxy-doctor -- contains node secrets.",
        "# Surge has no geosite; DOMAIN-SET/RULE-SET domain lists",
        "# are the equivalent. IP rules carry no-resolve so",
        "# unmatched domains never resolve locally to test them.",
        "# See docs/CLIENT-RULE-LISTS.md.",
        "", "[General]",
        "dns-server = 223.5.5.5, 119.29.29.29",
        "encrypted-dns-server = https://dns.alidns.com/dns-query, "
        "https://doh.pub/dns-query",
        "always-real-ip = *.srv.nintendo.net, "
        "*.stun.playstation.net, xbox.*.microsoft.com, "
        "*.xboxlive.com",
        "", "[Proxy]",
    ]
    lines += [_ini_node_line(n, name, "surge")
              for n, name in zip(nodes, names)]
    lines += ["", "[Proxy Group]",
              "Proxy = select, " + ", ".join(
                  n.replace(",", " ") for n in names),
              "", "[Rule]"]
    if profile in HARDENED_PROFILES:
        # Surge manual: PROTOCOL matches QUIC/STUN specifically.
        lines += ["PROTOCOL,QUIC,REJECT",
                  "PROTOCOL,STUN,REJECT"]
    if split and apple_direct:
        lines += [f"DOMAIN-SUFFIX,{d},DIRECT"
                  for d in _APPLE_LOCAL]
        # Surge ChinaMaxNoIP is a 137-rule fragment (audited), so
        # CN direct uses the Loon/Shadowrocket-format domain bulk
        # via DOMAIN-SET (bare domains, leading dot = suffix).
        lines.append(
            "DOMAIN-SET,https://raw.githubusercontent.com/"
            "blackmatrix7/ios_rule_script/master/rule/Loon/"
            "ChinaMaxNoIP/ChinaMaxNoIP_Domain.list,DIRECT,"
            "update-interval=86400")
        lines.append(
            f"RULE-SET,{client_list_url('surge', 'Microsoft')},"
            "DIRECT,update-interval=86400")
    lines += [
        "RULE-SET,LAN,DIRECT,no-resolve",
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "FINAL,Proxy,dns-failed",
        "",
    ]
    return "\n".join(lines)


def build_loon_config(nodes, names, profile="split",
                      apple_direct=True) -> str:
    from .native_clients import client_list_url
    split = profile in ("split", "anti-leak", "acl4ssr")
    lines = [
        "# Generated by ai-proxy-doctor -- contains node secrets.",
        "# Loon has no geosite; [Remote Rule] domain lists are",
        "# the equivalent. Split lists are subscribed in both",
        "# halves; IP lines in them carry no-resolve.",
        "# See docs/CLIENT-RULE-LISTS.md.",
        "", "[General]",
        "dns-server = 223.5.5.5,119.29.29.29",
        "doh-server = https://dns.alidns.com/dns-query,"
        "https://doh.pub/dns-query",
        "real-ip = *.apple.com, *.icloud.com",
        "skip-proxy = 192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,"
        "localhost,*.local",
        "bypass-tun = 192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,"
        "localhost,*.local",
        "", "[Proxy]",
    ]
    lines += [_ini_node_line(n, name, "loon")
              for n, name in zip(nodes, names)]
    lines += ["", "[Proxy Group]",
              "Proxy = select," + ",".join(
                  n.replace(",", " ") for n in names),
              "", "[Remote Rule]"]
    if split:
        lines += [
            f"{client_list_url('loon', 'ChinaMaxNoIP')}, "
            "policy=DIRECT, tag=CN, enabled=true",
            f"{client_list_url('loon', 'ChinaMaxNoIP', True)}, "
            "policy=DIRECT, tag=CN-Domain, enabled=true",
            f"{client_list_url('loon', 'Microsoft')}, "
            "policy=DIRECT, tag=Microsoft, enabled=true",
        ]
    lines += ["", "[Rule]"]
    if profile in HARDENED_PROFILES:
        # Loon manual: PROTOCOL,QUIC/STUN are matchable types.
        lines += ["PROTOCOL,QUIC,REJECT",
                  "PROTOCOL,STUN,REJECT"]
    if split and apple_direct:
        lines += [f"DOMAIN-SUFFIX,{d},DIRECT"
                  for d in _APPLE_LOCAL]
    lines += [
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "FINAL,Proxy",
        "", "[Host]",
        *(["*.apple.com = server:system",
           "*.icloud.com = server:system"]
          if apple_direct else []),
        "",
    ]
    return "\n".join(lines)


def build_shadowrocket_config(nodes, names, profile="split",
                              apple_direct=True) -> str:
    from .native_clients import client_list_url
    split = profile in ("split", "anti-leak", "acl4ssr")
    lines = [
        "# Generated by ai-proxy-doctor -- contains node secrets.",
        "# Shadowrocket has no geosite; RULE-SET + DOMAIN-SET",
        "# domain lists are the equivalent (both halves of split",
        "# lists). Plain variants only: _Resolve strips",
        "# no-resolve and leaks. See docs/CLIENT-RULE-LISTS.md.",
        "", "[General]",
        "dns-server = https://223.5.5.5/dns-query,"
        "https://1.12.12.12/dns-query",
        "fallback-dns-server = https://223.5.5.5/dns-query",
        "hijack-dns = 8.8.8.8:53,8.8.4.4:53",
        "always-real-ip = *.lan,*.local,captive.apple.com",
        "tun-excluded-routes = 10.0.0.0/8,127.0.0.0/8,"
        "169.254.0.0/16,172.16.0.0/12,192.168.0.0/16,"
        "100.64.0.0/10,224.0.0.0/4,255.255.255.255/32",
        "", "[Proxy]",
    ]
    lines += [_ini_node_line(n, name, "shadowrocket")
              for n, name in zip(nodes, names)]
    lines += ["", "[Proxy Group]",
              "Proxy = select," + ",".join(
                  n.replace(",", " ") for n in names),
              "", "[Rule]"]
    if profile in HARDENED_PROFILES:
        lines += [
            "AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT",
            "AND,((PROTOCOL,UDP),(DEST-PORT,3478)),REJECT"]
    if split:
        if apple_direct:
            lines += [f"DOMAIN-SUFFIX,{d},DIRECT"
                      for d in _APPLE_LOCAL]
        lines += [
            f"RULE-SET,{client_list_url('shadowrocket', 'ChinaMaxNoIP')},DIRECT",
            f"DOMAIN-SET,{client_list_url('shadowrocket', 'ChinaMaxNoIP', True)},DIRECT",
            f"RULE-SET,{client_list_url('shadowrocket', 'Microsoft')},DIRECT",
        ]
    lines += [
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "FINAL,PROXY",
        "", "[Host]",
        *(["*.apple.com = server:system",
           "*.icloud.com = server:system"]
          if apple_direct else []),
        "localhost = 127.0.0.1",
        "",
    ]
    return "\n".join(lines)


def _stash_proxy(node: Node, name: str) -> dict[str, Any]:
    proxy: dict[str, Any] = {"name": name, "server": node.server,
                             "port": node.port, "udp": True}
    if node.protocol == "ss":
        proxy.update(type="ss", cipher=node.method,
                     password=node.password)
    elif node.protocol == "trojan":
        proxy.update(type="trojan", password=node.password)
        if node.sni:
            proxy["sni"] = node.sni
    elif node.protocol in ("vless", "vmess"):
        proxy.update(type=node.protocol, uuid=node.uuid)
        if node.protocol == "vmess":
            proxy["alterId"] = node.alter_id
            proxy["cipher"] = node.cipher or "auto"
        if node.flow:
            proxy["flow"] = node.flow
        if node.security in ("tls", "reality"):
            proxy["tls"] = True
            if node.sni:
                proxy["servername"] = node.sni
        if node.security == "reality":
            proxy["reality-opts"] = {
                "public-key": node.reality_public_key,
                "short-id": node.reality_short_id}
        if node.transport == "ws":
            proxy["network"] = "ws"
            proxy["ws-opts"] = {"path": node.path or "/"}
    return proxy


def build_stash_config(nodes, names, profile="split",
                       apple_direct=True) -> dict:
    split = profile in ("split", "anti-leak", "acl4ssr")
    cfg: dict[str, Any] = {
        "mode": "rule",
        "log-level": "info",
        "dns": {
            "nameserver": ["https://dns.alidns.com/dns-query",
                           "https://doh.pub/dns-query"],
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
            "fake-ip-range": "198.18.0.1/16",
            "fake-ip-filter": ["*.lan", "*.local",
                               "captive.apple.com"],
            "nameserver-policy": {
                "geosite:cn": "https://dns.alidns.com/dns-query"},
        },
        "proxies": [_stash_proxy(n, name)
                    for n, name in zip(nodes, names)],
        "proxy-groups": [{"name": "Proxy", "type": "select",
                          "proxies": list(names)}],
        "rules": [],
    }
    if profile in HARDENED_PROFILES:
        # Stash runs a Clash.Meta core: same logical-rule
        # shape as the mihomo template.
        cfg["rules"] += [
            "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
            "AND,((NETWORK,UDP),(DST-PORT,3478)),REJECT"]
    if split:
        if apple_direct:
            cfg["rules"] += [f"DOMAIN-SUFFIX,{d},DIRECT"
                             for d in _APPLE_LOCAL]
        cfg["rules"] += ["GEOSITE,cn,DIRECT",
                         "GEOIP,CN,DIRECT,no-resolve"]
    cfg["rules"] += [
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "MATCH,Proxy",
    ]
    return cfg


def build_egern_config(nodes, names, profile="split",
                       apple_direct=True) -> dict:
    split = profile in ("split", "anti-leak", "acl4ssr")
    proxies = []
    for node, name in zip(nodes, names):
        body: dict[str, Any] = {"name": name,
                                "server": node.server,
                                "port": node.port,
                                "udp_relay": True}
        if node.protocol == "ss":
            body.update(method=node.method,
                        password=node.password)
            proxies.append({"shadowsocks": body})
        elif node.protocol == "trojan":
            body["password"] = node.password
            if node.sni:
                body["sni"] = node.sni
            if node.security == "reality":
                body["reality"] = {
                    "public_key": node.reality_public_key,
                    "short_id": node.reality_short_id}
            proxies.append({"trojan": body})
        else:
            body["uuid"] = node.uuid
            if node.sni:
                body["sni"] = node.sni
            if node.security == "reality":
                body["reality"] = {
                    "public_key": node.reality_public_key,
                    "short_id": node.reality_short_id}
            proxies.append({node.protocol: body})
    rules: list[Any] = []
    if profile in HARDENED_PROFILES:
        # Egern docs: and:[protocol, dest_port] with REJECT.
        for port in ("443", "3478"):
            rules.append({"and": {"match": [
                {"protocol": {"match": "udp"}},
                {"dest_port": {"match": port}}],
                "policy": "REJECT"}})
    if split and apple_direct:
        rules += [{"domain_suffix": {"match": d,
                                     "policy": "DIRECT"}}
                  for d in _APPLE_LOCAL]
        # Egern has no geosite; Repcz/EgernRules China set is
        # audited (63 rules, 21 IP, no_resolve: true in file).
        # Domain bulk: ACL4SSR ChinaDomain classical list is
        # consumed by Egern rule_set (official example uses it
        # for DNS); audited 643 rules / 9 IP, no_resolve inside
        # file unverifiable -> checker info note stays honest.
        rules.append({"rule_set": {
            "match": "https://raw.githubusercontent.com/Repcz/"
                     "EgernRules/X/Rules/China/China.yaml",
            "policy": "DIRECT", "update_interval": 86400}})
    rules += [
        {"ip_cidr": {"match": cidr, "policy": "DIRECT",
                     "no_resolve": True}}
        for cidr in ("10.0.0.0/8", "172.16.0.0/12",
                     "192.168.0.0/16", "127.0.0.0/8")]
    rules.append({"default": {"policy": "Proxy"}})
    return {
        "ipv6": True,
        "real_ip_domains": ["*.lan", "*.local",
                            "*.push.apple.com"],
        "hijack_dns": ["*:53"],
        "dns": {
            "bootstrap": ["223.5.5.5", "119.29.29.29"],
            "upstreams": {
                "cn": ["https://dns.alidns.com/dns-query",
                       "https://doh.pub/dns-query"],
                "global": ["https://cloudflare-dns.com/dns-query",
                           "https://dns.google/dns-query"],
            },
            "forward": [
                {"domain_suffix": {"match": "cn", "value": "cn"}},
                {"domain_wildcard": {"match": "*",
                                     "value": "global"}},
            ],
        },
        "proxies": proxies,
        "policy_groups": [{"select": {
            "name": "Proxy", "policies": list(names)}}],
        "rules": rules,
    }


_BUILDERS = {"sing-box": _build_singbox, "mihomo": _build_mihomo,
             "xray": _xray_config}


def generate_config(nodes: list[Node], core: str = "sing-box",
                    profile: str = "split",
                    platform: str = "desktop",
                    apple_direct: bool = True,
                    fail_closed: bool = True) -> dict[str, Any]:
    """Build the config object for a core/profile/platform combination."""
    if core not in CORES:
        raise GenerateError(f"unknown core '{core}' "
                            f"(expected {', '.join(CORES)})")
    if profile not in PROFILES:
        raise GenerateError(f"unknown profile '{profile}' "
                            f"(expected {', '.join(PROFILES)})")
    if platform not in PLATFORMS:
        raise GenerateError(f"unknown platform '{platform}' "
                            f"(expected {', '.join(PLATFORMS)})")
    if profile == "acl4ssr" and core == "xray":
        raise GenerateError(
            "the acl4ssr profile targets mihomo/sing-box group "
            "structure; Xray has no proxy groups -- use --profile "
            "split for Xray")
    _validate_nodes(nodes, core)
    if core == "quantumultx":
        from .quantumultx import parse_quantumultx
        text = build_quantumultx_config(
            nodes, _unique_names(nodes), profile, apple_direct)
        config = parse_quantumultx(text)
        config["_text"] = text
        return config
    if core in ("surge", "loon", "shadowrocket"):
        from .native_clients import parse_ini_client
        builder = {"surge": build_surge_config,
                   "loon": build_loon_config,
                   "shadowrocket": build_shadowrocket_config}[core]
        text = builder(nodes, _unique_names(nodes), profile,
                       apple_direct)
        config = parse_ini_client(text, core)
        config["_text"] = text
        return config
    if core == "stash":
        return build_stash_config(nodes, _unique_names(nodes),
                                  profile, apple_direct)
    if core == "egern":
        return build_egern_config(nodes, _unique_names(nodes),
                                  profile, apple_direct)
    if core == "mihomo":
        return _build_mihomo(nodes, _unique_names(nodes), profile,
                             _PLATFORM_CLASS.get(platform, platform),
                             apple_direct, fail_closed)
    return _BUILDERS[core](nodes, _unique_names(nodes), profile,
                           _PLATFORM_CLASS.get(platform, platform),
                           apple_direct)


def render_config(config: dict[str, Any], core: str) -> str:
    if core in ("quantumultx", "surge", "loon", "shadowrocket"):
        return str(config.get("_text", ""))
    if core in ("mihomo", "hysteria2", "stash", "egern"):
        return dump_yaml(config)
    return json.dumps(config, ensure_ascii=False, indent=2,
                      sort_keys=True) + "\n"


def generate_and_verify(nodes: list[Node], core: str = "sing-box",
                        profile: str = "split",
                        platform: str = "desktop",
                        client: str | None = None,
                        apple_direct: bool = True,
                        fail_closed: bool = True,
                        server_version: str | None = None,
                        client_version: str | None = None
                        ) -> tuple[str, list[Finding]]:
    """Generate, audit with the doctor, and return (text, findings).

    Raises AuditFailed when the audit reports any error: a generated
    config that fails its own doctor is a generator bug and must never
    be emitted.
    """
    config = generate_config(nodes, core, profile, platform,
                             apple_direct, fail_closed)
    if core == "mihomo":
        # Audit the rendered YAML as parsed back, so emitter bugs are
        # caught by the same loop.
        from .cores import parse_yaml_subset
        try:
            parsed = parse_yaml_subset(render_config(config, core))
        except ValueError as exc:
            raise GenerateError(f"generated YAML did not re-parse: {exc}") \
                from None
        findings = audit_config(parsed, core=core,
                                server_version=server_version)
    else:
        findings = audit_config(config, core=core,
                                server_version=server_version)
    if client or platform not in ("desktop",):
        from .clients import audit_client
        findings = findings + audit_client(
            config, core,
            None if platform == "desktop" else platform, client,
            client_version)
    if any(f.severity is Severity.ERROR for f in findings):
        raise AuditFailed(findings)
    return render_config(config, core), findings



# --------------------------------------------------------------------------- #
# Server-side generation: sing-box / Xray Reality servers and a
# Hysteria2 server, from requirements rather than node links.
#
# Key material comes only from the ``secrets`` module (OS CSPRNG):
# Reality X25519 private keys, UUIDs, shortIds, passwords. Private
# keys and passwords live in the generated config (the deliverable,
# written 0600 atomically) and in an explicitly requested client
# link -- never in logs, summaries, error messages, or reprs.
# Store the generated server config like a credential: anyone with
# the Reality private key or Hysteria2 password can impersonate or
# use the server. Back it up somewhere safe; it cannot be recovered
# from the client link (the public key does not reveal the private).
# --------------------------------------------------------------------------- #

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)"
    r"(\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$")


def _x25519(scalar: bytes, u_coordinate: bytes) -> bytes:
    """X25519 (RFC 7748) with the standard scalar clamping.

    Pure Python so the generator stays zero-dependency; used once
    per server generation to derive the Reality public key, so the
    constant-time properties of a native implementation are not
    load-bearing here (no attacker-controlled inputs, no oracle).
    """
    p = 2 ** 255 - 19
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    n = int.from_bytes(k, "little")
    x1 = int.from_bytes(u_coordinate, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    a24 = 121665
    for t in range(254, -1, -1):
        bit = (n >> t) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = bit
        a = (x2 + z2) % p
        aa = a * a % p
        b = (x2 - z2) % p
        bb = b * b % p
        e = (aa - bb) % p
        c = (x3 + z3) % p
        d = (x3 - z3) % p
        da = d * a % p
        cb = c * b % p
        x3 = (da + cb) ** 2 % p
        z3 = x1 * (da - cb) ** 2 % p
        x2 = aa * bb % p
        z2 = e * (aa + a24 * e) % p
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    result = x2 * pow(z2, p - 2, p) % p
    return result.to_bytes(32, "little")


def _b64url_nopad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _generate_uuid() -> str:
    raw = bytearray(secrets.token_bytes(16))
    raw[6] = (raw[6] & 0x0F) | 0x40   # version 4
    raw[8] = (raw[8] & 0x3F) | 0x80   # variant 10xx
    hexed = raw.hex()
    return (f"{hexed[:8]}-{hexed[8:12]}-{hexed[12:16]}-"
            f"{hexed[16:20]}-{hexed[20:]}")


def reality_keypair() -> tuple[str, str]:
    """(private_key, public_key), base64url-unpadded, secrets-drawn."""
    private = secrets.token_bytes(32)
    public = _x25519(private, (9).to_bytes(32, "little"))
    return _b64url_nopad(private), _b64url_nopad(public)


@dataclass
class ServerResult:
    """Generated server config. Secret-bearing fields never repr."""
    core: str
    protocol: str
    text: str = field(repr=False)
    findings: list[Finding] = field(default_factory=list)
    client_link: str = field(default="", repr=False)
    warnings: tuple[str, ...] = ()


def _check_hostname(kind: str, value: str, what: str) -> str:
    value = (value or "").strip().rstrip(".")
    if not _HOSTNAME_RE.match(value):
        raise GenerateError(f"{kind} server: {what} must be a "
                            "hostname like www.example.com")
    return value.lower()


def _check_server_address(value: str) -> str:
    value = (value or "").strip().strip("[]")
    if not value or any(ch.isspace() for ch in value) \
            or "/" in value or "@" in value:
        raise GenerateError("server address must be a hostname or IP")
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        return _check_hostname("server", value, "server address")


def generate_server(core: str = "sing-box",
                    protocol: str | None = None, *,
                    port: int = 443, listen: str = "",
                    dest: str = "www.microsoft.com", users: int = 1,
                    flow: str = "xtls-rprx-vision",
                    domain: str = "", email: str = "",
                    cert: str = "", key: str = "", sni: str = "",
                    masquerade_url: str = "", obfs: str = "",
                    up_mbps: int = 0, down_mbps: int = 0,
                    server_address: str = "",
                    name: str = "ai-proxy-doctor-server") -> ServerResult:
    """Generate + doctor-verify a server config from requirements.

    Combos: sing-box/xray + reality (VLESS+Reality), hysteria2 +
    hysteria2. Raises GenerateError for bad requirements and
    AuditFailed if the result does not pass the doctor with
    0 errors. ``client_link`` is only populated when
    ``server_address`` (the server's public hostname/IP, which
    cannot be guessed) is given.
    """
    if core not in SERVER_CORES:
        raise GenerateError(f"unknown server core '{core}' "
                            f"(expected {', '.join(SERVER_CORES)})")
    protocol = (protocol or ("hysteria2" if core == "hysteria2"
                             else "reality")).lower()
    if core in ("sing-box", "xray") and protocol != "reality":
        raise GenerateError(f"{core} server generation supports "
                            "protocol=reality only")
    if core == "hysteria2" and protocol != "hysteria2":
        raise GenerateError("hysteria2 server generation supports "
                            "protocol=hysteria2 only")
    port = _check_port("server", port)
    if not isinstance(users, int) or isinstance(users, bool) \
            or not 1 <= users <= 100:
        raise GenerateError("users must be between 1 and 100")
    if listen and (any(ch.isspace() for ch in listen)
                   or "/" in listen):
        raise GenerateError("listen must be an IP/hostname to bind")
    address = _check_server_address(server_address) \
        if server_address else ""
    label = _clean_name(name) or "ai-proxy-doctor-server"
    warnings = [
        "generated config contains private key material / passwords: "
        "store it safely (mode 0600), back it up, never share it",
    ]
    if protocol == "reality":
        return _generate_reality_server(
            core, port, listen, dest, users, flow, address, label,
            warnings)
    return _generate_hysteria2_server(
        port, listen, users, domain, email, cert, key, sni,
        masquerade_url, obfs, up_mbps, down_mbps, address, label,
        warnings)


def _audit_server_text(text: str, core: str) -> list[Finding]:
    if core == "hysteria2":
        from .cores import parse_yaml_subset
        try:
            parsed = parse_yaml_subset(text)
        except ValueError as exc:
            raise GenerateError(
                f"generated YAML did not re-parse: {exc}") from None
        findings = audit_config(parsed, core=core)
    else:
        findings = audit_config(json.loads(text), core=core)
    if any(f.severity is Severity.ERROR for f in findings):
        raise AuditFailed(findings)
    return findings


def _generate_reality_server(core, port, listen, dest, users, flow,
                             address, label, warnings) -> ServerResult:
    dest = _check_hostname("reality", dest, "dest/SNI")
    if flow not in ("xtls-rprx-vision", ""):
        raise GenerateError("flow must be xtls-rprx-vision or empty")
    private_key, public_key = reality_keypair()
    short_id = secrets.token_hex(8)
    uuids = [_generate_uuid() for _ in range(users)]
    warnings.append(
        f"Reality dest/SNI is {dest}: pick a real, reachable site "
        "you do not control the blocking of; clients must use the "
        "same SNI")
    if core == "sing-box":
        user_list = []
        for index, uuid in enumerate(uuids, 1):
            entry: dict[str, Any] = {"name": f"user-{index}",
                                     "uuid": uuid}
            if flow:
                entry["flow"] = flow
            user_list.append(entry)
        config: dict[str, Any] = {
            "log": {"level": "info", "timestamp": True},
            "inbounds": [{
                "type": "vless", "tag": "vless-in",
                "listen": listen or "::", "listen_port": port,
                "users": user_list,
                "tls": {
                    "enabled": True, "server_name": dest,
                    "reality": {
                        "enabled": True,
                        "handshake": {"server": dest,
                                      "server_port": 443},
                        "private_key": private_key,
                        "short_id": [short_id],
                    },
                },
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {
                "rules": [{"ip_is_private": True, "action": "reject"}],
                "final": "direct",
            },
        }
    else:  # xray
        clients = []
        for index, uuid in enumerate(uuids, 1):
            entry = {"id": uuid, "email": f"user-{index}@localhost"}
            if flow:
                entry["flow"] = flow
            clients.append(entry)
        config = {
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "tag": "vless-in", "listen": listen or "0.0.0.0",
                "port": port, "protocol": "vless",
                "settings": {"clients": clients, "decryption": "none"},
                "streamSettings": {
                    "network": "tcp", "security": "reality",
                    "realitySettings": {
                        "show": False, "dest": f"{dest}:443",
                        "xver": 0, "serverNames": [dest],
                        "privateKey": private_key,
                        "shortIds": [short_id],
                    },
                },
                "sniffing": {"enabled": True,
                             "destOverride": ["http", "tls"],
                             "routeOnly": True},
            }],
            "outbounds": [
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"},
            ],
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": [
                    {"type": "field", "ip": ["geoip:private"],
                     "outboundTag": "block"},
                    {"type": "field", "network": "tcp,udp",
                     "outboundTag": "direct"},
                ],
            },
        }
    text = render_config(config, core)
    findings = _audit_server_text(text, core)
    client_link = ""
    if address:
        from urllib.parse import quote
        host = f"[{address}]" if ":" in address else address
        params = (f"security=reality&pbk={public_key}&sid={short_id}"
                  f"&sni={dest}&fp=chrome&type=tcp")
        if flow:
            params += f"&flow={flow}"
        client_link = (f"vless://{uuids[0]}@{host}:{port}?{params}"
                       f"#{quote(label)}")
        if users > 1:
            warnings.append("client link is for user-1 only; other "
                            "users' UUIDs are in the server config")
    return ServerResult(core, "reality", text, findings, client_link,
                        tuple(warnings))


def _generate_hysteria2_server(port, listen, users, domain, email,
                               cert, key, sni, masquerade_url, obfs,
                               up_mbps, down_mbps, address, label,
                               warnings) -> ServerResult:
    acme = bool(domain or email)
    tls_files = bool(cert or key)
    if acme == tls_files:
        raise GenerateError(
            "hysteria2 server needs exactly one TLS source: "
            "--domain + --email (ACME) or --cert + --key (files)")
    if acme and not (domain and email):
        raise GenerateError("ACME needs both --domain and --email")
    if tls_files and not (cert and key):
        raise GenerateError("TLS files need both --cert and --key")
    if domain:
        domain = _check_hostname("hysteria2", domain, "domain")
    if email and not re.match(r"^[^@ \t\n\r\f\v]+@[^@ \t\n\r\f\v]+$", email):
        raise GenerateError("email does not look like an email address")
    if obfs not in ("", "salamander", "gecko"):
        raise GenerateError("obfs must be salamander or gecko")
    for value, what in ((up_mbps, "up-mbps"), (down_mbps, "down-mbps")):
        if not isinstance(value, int) or isinstance(value, bool) \
                or not 0 <= value <= 100000:
            raise GenerateError(f"{what} must be 0-100000")
    passwords = [secrets.token_urlsafe(24) for _ in range(users)]
    obfs_password = secrets.token_urlsafe(18) if obfs else ""
    config: dict[str, Any] = {
        "listen": f"{listen}:{port}" if listen else f":{port}",
    }
    if acme:
        config["acme"] = {"domains": [domain], "email": email,
                          "ca": "letsencrypt", "type": "http"}
        warnings.append("ACME http challenge needs port 80 reachable "
                        "and the domain pointing at this server")
    else:
        config["tls"] = {"cert": cert, "key": key}
    if users == 1:
        config["auth"] = {"type": "password",
                          "password": passwords[0]}
        client_password = passwords[0]
    else:
        config["auth"] = {
            "type": "userpass",
            "userpass": {f"user-{i}": pw
                         for i, pw in enumerate(passwords, 1)}}
        client_password = f"user-1:{passwords[0]}"
        warnings.append("client link is for user-1 only; other "
                        "users' passwords are in the server config")
    if obfs:
        config["obfs"] = {"type": obfs, obfs: {"password": obfs_password}}
    if masquerade_url:
        parts = urlsplit(masquerade_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise GenerateError("masquerade URL must be http(s)://host")
        config["masquerade"] = {
            "type": "proxy", "proxy": {"url": masquerade_url,
                                       "rewriteHost": True},
            "listenHTTP": ":80", "listenHTTPS": ":443",
            "forceHTTPS": True,
        }
    else:
        warnings.append("no masquerade configured: unauthenticated "
                        "probes get no cover site (add "
                        "--masquerade-url to change that)")
    config["resolver"] = {
        "type": "https",
        "https": {"addr": "1.1.1.1:443", "sni": "cloudflare-dns.com",
                  "timeout": "4s"},
    }
    if up_mbps or down_mbps:
        config["bandwidth"] = {}
        if up_mbps:
            config["bandwidth"]["up"] = f"{up_mbps} mbps"
        if down_mbps:
            config["bandwidth"]["down"] = f"{down_mbps} mbps"
    config["udpIdleTimeout"] = "60s"
    text = dump_yaml(config)
    findings = _audit_server_text(text, "hysteria2")
    client_link = ""
    if address:
        from urllib.parse import quote
        client_sni = sni or domain or (
            address if _HOSTNAME_RE.match(address) else "")
        if not client_sni:
            raise GenerateError(
                "client link needs an SNI: pass --sni (or --domain) "
                "when the server address is an IP")
        host = f"[{address}]" if ":" in address else address
        params = f"sni={client_sni}"
        if obfs:
            params += f"&obfs={obfs}&obfs-password={obfs_password}"
        client_link = (f"hysteria2://{quote(client_password, safe='')}"
                       f"@{host}:{port}?{params}#{quote(label)}")
    return ServerResult("hysteria2", "hysteria2", text, findings,
                        client_link, tuple(warnings))


def build_generate_server_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-proxy-doctor generate-server",
        description="Generate a server config (sing-box/Xray Reality "
                    "or Hysteria2) with fresh keys from the secrets "
                    "module, verified by the doctor audit (0 errors "
                    "or nothing is emitted). The config contains "
                    "private keys/passwords: store it safely.")
    parser.add_argument("--core", choices=SERVER_CORES,
                        default="sing-box")
    parser.add_argument("--protocol", choices=("reality", "hysteria2"),
                        default=None,
                        help="default: reality for sing-box/xray, "
                             "hysteria2 for hysteria2")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--listen", default="",
                        help="bind address (default :: sing-box, "
                             "0.0.0.0 xray, all interfaces hysteria2)")
    parser.add_argument("--users", type=int, default=1)
    parser.add_argument("--dest", default="www.microsoft.com",
                        help="Reality dest/SNI hostname")
    parser.add_argument("--no-flow", action="store_true",
                        help="omit xtls-rprx-vision flow")
    parser.add_argument("--domain", default="",
                        help="hysteria2 ACME domain")
    parser.add_argument("--email", default="",
                        help="hysteria2 ACME email")
    parser.add_argument("--cert", default="",
                        help="hysteria2 TLS certificate file")
    parser.add_argument("--key", default="",
                        help="hysteria2 TLS private key file")
    parser.add_argument("--sni", default="",
                        help="hysteria2 client-link SNI")
    parser.add_argument("--masquerade-url", default="")
    parser.add_argument("--obfs", choices=("", "salamander", "gecko"),
                        default="")
    parser.add_argument("--up-mbps", type=int, default=0)
    parser.add_argument("--down-mbps", type=int, default=0)
    parser.add_argument("--server-address", default="",
                        help="public hostname/IP clients dial; "
                             "required for a client link")
    parser.add_argument("--name", default="ai-proxy-doctor-server",
                        help="client link remark")
    parser.add_argument("--client-link", action="store_true",
                        help="print the client share link to stdout "
                             "(contains credentials; requires -o and "
                             "--server-address)")
    parser.add_argument("--client-output", metavar="FILE",
                        help="write the client share link to FILE "
                             "(mode 0600, atomic, .bak kept)")
    parser.add_argument("--intent-server-version", default=None,
                        metavar="VER",
                        help="intent: declared server core version "
                             "(e.g. 26.11.9); version-conditional "
                             "checks become deterministic errors")
    parser.add_argument("--intent-platform", default=None,
                        metavar="PLATFORM",
                        help="intent: where it runs (ios/android/"
                             "windows/macos/linux/router)")
    parser.add_argument("--intent-client", default=None, metavar="NAME",
                        help="intent: client app; drives the "
                             "companion settings guide requirement")
    parser.add_argument("--intent-client-version", default=None,
                        metavar="VER",
                        help="intent: client version; warns when "
                             "newer than the verified knowledge base")
    parser.add_argument("--intent-file", default=None, metavar="FILE",
                        help="intent layer: versioned JSON intent "
                             "document (schema_version 1; unknown "
                             "fields are an error). Mutually exclusive "
                             "with the --intent-* flags")
    parser.add_argument("--intent-json", default=None, metavar="JSON",
                        help="intent layer: inline versioned JSON "
                             "intent document; mutually exclusive "
                             "with --intent-file and --intent-* flags")
    parser.add_argument("--client", default=None, metavar="NAME",
                        help="client app (sing-box-mt, clash-verge, "
                             "v2rayn, nekobox, hiddify, ...): "
                             "platform/client-aware audit + guide")
    parser.add_argument("--guide-output", metavar="FILE",
                        help="also write the companion app/OS setup "
                             "guide (checklist) to FILE")
    parser.add_argument("--lang", choices=["en", "zh", "auto"],
                        default="auto", help="guide language")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="write the server config to FILE "
                             "(mode 0600, atomic, .bak kept)")
    return parser


def generate_server_main(argv: list[str] | None = None) -> int:
    args = build_generate_server_parser().parse_args(argv)
    if args.client_link and not args.output:
        print("ai-proxy-doctor generate-server: --client-link needs -o "
              "so the config and the link do not mix on stdout",
              file=sys.stderr)
        return 2
    if (args.client_link or args.client_output) \
            and not args.server_address:
        print("ai-proxy-doctor generate-server: a client link needs "
              "--server-address (the public address clients dial)",
              file=sys.stderr)
        return 2
    if args.client_output and args.output and \
            same_path(args.client_output, args.output):
        print("ai-proxy-doctor generate-server: --client-output and -o "
              "must be different files", file=sys.stderr)
        return 2
    try:
        result = generate_server(
            args.core, args.protocol, port=args.port,
            listen=args.listen, dest=args.dest, users=args.users,
            flow="" if args.no_flow else "xtls-rprx-vision",
            domain=args.domain, email=args.email, cert=args.cert,
            key=args.key, sni=args.sni,
            masquerade_url=args.masquerade_url, obfs=args.obfs,
            up_mbps=args.up_mbps, down_mbps=args.down_mbps,
            server_address=args.server_address, name=args.name)
    except AuditFailed as exc:
        print(f"ai-proxy-doctor generate-server: {exc}", file=sys.stderr)
        return 1
    except GenerateError as exc:
        print(f"ai-proxy-doctor generate-server: {exc}", file=sys.stderr)
        return 2
    if args.guide_output:
        from .cli import resolve_lang
        from .clients import render_guide
        try:
            guide_cfg = json.loads(result.text)
        except (ValueError, TypeError):
            guide_cfg = None
        guide = render_guide(guide_cfg, result.core, None, args.client,
                             resolve_lang(args.lang),
                             source=args.output or "<generated server>")
        try:
            write_guide_text(args.guide_output, guide,
                             [args.output, args.client_output])
        except (ValueError, OSError) as exc:
            print(f"ai-proxy-doctor generate-server: {exc}",
                  file=sys.stderr)
            return 2
        print(f"ai-proxy-doctor generate-server: guide={args.guide_output}",
              file=sys.stderr)
    backup = None
    try:
        if args.output:
            backup = _write_output(args.output, result.text)
        if args.client_output:
            _write_output(args.client_output,
                          result.client_link + "\n")
    except OSError as exc:
        print(f"ai-proxy-doctor generate-server: cannot write output "
              f"({exc.strerror or exc})", file=sys.stderr)
        return 2
    if not args.output:
        sys.stdout.write(result.text)
    if args.client_link:
        print("ai-proxy-doctor generate-server: WARNING the client "
              "link below contains credentials; printing it puts "
              "them in terminal/agent logs. Prefer --client-output "
              "FILE (mode 0600) when an agent runs this.",
              file=sys.stderr)
        print(result.client_link)
    counts = {sev: sum(1 for f in result.findings if f.severity is sev)
              for sev in Severity}
    summary = (f"ai-proxy-doctor generate-server: core={result.core} "
               f"protocol={result.protocol} port={args.port} "
               f"users={args.users} "
               f"score={score_findings(result.findings)}/100 "
               f"errors=0 warnings={counts[Severity.WARN]} "
               f"info={counts[Severity.INFO]} "
               f"self_validated_only="
               f"{'false' if getattr(args, 'official_check', False) else 'true'}")
    if backup:
        summary += f" backup={backup}"
    if not args.output:
        summary += " (config on stdout contains private keys)"
    print(summary, file=sys.stderr)
    for warning in result.warnings:
        print(f"  warning: {warning}", file=sys.stderr)
    for finding in result.findings:
        if finding.severity is Severity.WARN:
            print(f"  warning {finding.code} at {finding.path or '-'}",
                  file=sys.stderr)
    return 0


# --------------------------------------------------------------------------- #
# CLI: ai-proxy-doctor generate --from <link|file|url|-> ...
# --------------------------------------------------------------------------- #

def build_generate_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-proxy-doctor generate",
        description="Generate a proxy config from a share link or "
                    "subscription and verify it with the doctor audit "
                    "(0 errors or nothing is emitted). The generated "
                    "config contains node secrets; treat it as a "
                    "credential.")
    parser.add_argument("--from", dest="source", required=True,
                        metavar="SOURCE",
                        help="share link (vless/vmess/trojan/ss/"
                             "hysteria2/tuic), http(s) subscription URL, "
                             "local file (base64 link list, Clash YAML "
                             "full config, sing-box JSON, Surge/"
                             "Quantumult X/Loon node lines), or - stdin")
    parser.add_argument("--allow-private-fetch", action="store_true",
                        help="allow the --from subscription URL to "
                             "resolve to a private/loopback/ULA "
                             "address (a LAN subscription server you "
                             "control); default refuses non-public "
                             "targets as an SSRF guard, and "
                             "link-local/cloud-metadata addresses "
                             "stay refused even with this flag")
    parser.add_argument("--core", choices=CORES, default="sing-box",
                        help="target core (default sing-box)")
    parser.add_argument("--profile", choices=PROFILES, default="split",
                        help="split: CN/Apple/LAN direct + foreign proxy "
                             "+ strict split DNS + FakeIP; global: "
                             "everything via proxy; minimal: local mixed/"
                             "socks inbound + proxy; acl4ssr: ACL4SSR-"
                             "style groups (节点选择/自动选择/故障转移/"
                             "广告拦截/漏网之鱼) + rule-providers, "
                             "mihomo/sing-box only (default split)")
    parser.add_argument("--platform", choices=PLATFORMS, default=None,
                        help="target platform (default desktop)")
    parser.add_argument("--intent-use", default=None,
                        choices=("general", "browsing", "gaming",
                                 "video-call"),
                        help="intent layer: main use; derives the "
                             "profile by rule (see docs/EVOLUTION.md "
                             "intent design). Any --intent-* flag "
                             "switches generation to intent mode and "
                             "--profile is derived, not taken")
    parser.add_argument("--intent-domestic-direct",
                        action=argparse.BooleanOptionalAction,
                        default=None,
                        help="intent: domestic sites direct "
                             "(--no-intent-domestic-direct = "
                             "everything via proxy)")
    parser.add_argument("--intent-apple-via-proxy",
                        action="store_true",
                        help="intent trade-off: Apple services via "
                             "proxy (push more reliable, domestic "
                             "Apple services slower)")
    parser.add_argument("--intent-allow-webrtc", action="store_true",
                        help="intent trade-off: allow WebRTC peer "
                             "discovery (calls/games connect; real "
                             "interface address can be exposed)")
    parser.add_argument("--intent-disable-leak-guards",
                        action="store_true",
                        help="intent: turn off QUIC/STUN rejection "
                             "(requires "
                             "--intent-acknowledge-leak-risk)")
    parser.add_argument("--intent-acknowledge-leak-risk",
                        action="store_true",
                        help="confirm you accept the leak consequence "
                             "of --intent-disable-leak-guards")
    parser.add_argument("--intent-server-version", default=None,
                        metavar="VER",
                        help="intent: declared server core version "
                             "(e.g. 26.11.9); version-conditional "
                             "checks become deterministic errors")
    parser.add_argument("--intent-platform", default=None,
                        metavar="PLATFORM",
                        help="intent: where it runs (ios/android/"
                             "windows/macos/linux/router)")
    parser.add_argument("--intent-client", default=None, metavar="NAME",
                        help="intent: client app; drives the "
                             "companion settings guide requirement")
    parser.add_argument("--intent-client-version", default=None,
                        metavar="VER",
                        help="intent: client version; warns when "
                             "newer than the verified knowledge base")
    parser.add_argument("--intent-file", default=None, metavar="FILE",
                        help="intent layer: versioned JSON intent "
                             "document (schema_version 1; unknown "
                             "fields are an error). Mutually exclusive "
                             "with the --intent-* flags")
    parser.add_argument("--intent-json", default=None, metavar="JSON",
                        help="intent layer: inline versioned JSON "
                             "intent document; mutually exclusive "
                             "with --intent-file and --intent-* flags")
    parser.add_argument("--intent-preset", default=None,
                        metavar="NAME",
                        help="intent layer: named preset "
                             "(domestic-split/global-privacy/"
                             "call-ready/gaming/apple-push); "
                             "explicit intent fields override it "
                             "with provenance recorded")
    parser.add_argument("--client", default=None, metavar="NAME",
                        help="client app (sing-box-mt, clash-verge, "
                             "v2rayn, nekobox, hiddify, ...): "
                             "platform/client-aware audit + guide")
    parser.add_argument("--guide-output", metavar="FILE",
                        help="also write the companion app/OS setup "
                             "guide (checklist) to FILE")
    parser.add_argument("--lang", choices=["en", "zh", "auto"],
                        default="auto", help="guide language")
    parser.add_argument("--official-check", action="store_true",
                        help="also run the official core binary's "
                             "validate-only command (sing-box check / "
                             "mihomo -t / xray run -test) when present; "
                             "reported as skipped, never as passed, "
                             "when the binary is absent")
    parser.add_argument("--core-binary", default=None, metavar="PATH",
                        help="official core binary path for "
                             "--official-check")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="write the config to FILE (mode 0600, "
                             "atomic rename, .bak of previous kept) "
                             "instead of stdout")
    return parser


def _write_output(path: str, text: str) -> str | None:
    """Render->check->atomic apply for generated configs.

    The text was already verified (0 doctor errors) before this is
    called. Writes via temp file + fsync + atomic rename, mode 0600,
    keeping a .bak of any previous file; a failure leaves the old
    file intact and no partial file behind. Returns backup path.
    """
    backup = atomic_write_text(path, text, mode=0o600, backup=True)
    return str(backup) if backup is not None else None


def _write_official_check_temp(text: str) -> str:
    """Write generated config to a temp file for official checks.

    Bytes, not text mode: locale encoding/CRLF translation on
    Windows would make the core validate different bytes than
    were generated (and a write failure must not leak the
    secret-bearing temp file).
    """
    import tempfile
    fd, tmp_path = tempfile.mkstemp(suffix=".conf")
    try:
        with os.fdopen(fd, "wb") as tmp:
            tmp.write(text.encode("utf-8"))
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return tmp_path


def generate_main(argv: list[str] | None = None) -> int:
    args = build_generate_parser().parse_args(argv)
    flag_mode = (args.intent_use is not None
                 or args.intent_domestic_direct is not None
                 or args.intent_apple_via_proxy
                 or args.intent_allow_webrtc
                 or args.intent_disable_leak_guards
                 or args.intent_acknowledge_leak_risk
                 or args.intent_server_version or args.intent_platform
                 or args.intent_client or args.intent_client_version)
    doc_mode = bool(args.intent_file or args.intent_json)
    if doc_mode and flag_mode:
        print("ai-proxy-doctor generate: --intent-file/--intent-json "
              "cannot be combined with --intent-* flags; declare "
              "the intent in exactly one place (a preset may "
              "combine with either)", file=sys.stderr)
        return 2
    if args.intent_file and args.intent_json:
        print("ai-proxy-doctor generate: --intent-file and "
              "--intent-json are mutually exclusive", file=sys.stderr)
        return 2
    intent_mode = flag_mode or doc_mode or bool(
        args.intent_preset)
    apple_direct = True
    plan = None
    intent_client_version = None
    if intent_mode:
        from .intent import INTENT_CORES, Intent, IntentError, \
            apply_preset, parse_intent, resolve_intent
        if args.core not in INTENT_CORES:
            print("ai-proxy-doctor generate: intent mode supports "
                  f"{', '.join(INTENT_CORES)} (got {args.core}); "
                  "check the core name", file=sys.stderr)
            return 2
        try:
            provenance = None
            preset_warnings = []
            if doc_mode:
                if args.intent_file:
                    raw = Path(args.intent_file).read_text(
                        encoding="utf-8-sig")
                else:
                    raw = args.intent_json
                explicit = loads_strict_json(raw)
                if args.intent_preset:
                    intent, provenance, preset_warnings = \
                        apply_preset(args.intent_preset, explicit)
                else:
                    intent = parse_intent(explicit)
            elif args.intent_preset and not flag_mode:
                intent, provenance, preset_warnings = apply_preset(
                    args.intent_preset)
            else:
                intent = Intent(
                    use=args.intent_use or "general",
                    domestic_direct=(
                        True if args.intent_domestic_direct is None
                        else args.intent_domestic_direct),
                    apple_via_proxy=args.intent_apple_via_proxy,
                    allow_webrtc=args.intent_allow_webrtc,
                    disable_leak_guards=args.intent_disable_leak_guards,
                    acknowledge_leak_risk=(
                        args.intent_acknowledge_leak_risk),
                    server_version=args.intent_server_version,
                    platform=args.intent_platform,
                    client=args.intent_client,
                    client_version=args.intent_client_version)
                if args.intent_preset:
                    explicit = {}
                    if args.intent_use is not None:
                        explicit["use"] = args.intent_use
                    if args.intent_domestic_direct is not None:
                        explicit["domestic_direct"] = \
                            args.intent_domestic_direct
                    if args.intent_apple_via_proxy:
                        explicit["apple_via_proxy"] = True
                    if args.intent_allow_webrtc:
                        explicit["allow_webrtc"] = True
                    if args.intent_disable_leak_guards:
                        explicit["disable_leak_guards"] = True
                    if args.intent_acknowledge_leak_risk:
                        explicit["acknowledge_leak_risk"] = True
                    if args.intent_server_version:
                        explicit["server_version"] = \
                            args.intent_server_version
                    if args.intent_platform:
                        explicit["platform"] = args.intent_platform
                    if args.intent_client:
                        explicit["client"] = args.intent_client
                    if args.intent_client_version:
                        explicit["client_version"] = \
                            args.intent_client_version
                    intent, provenance, preset_warnings = \
                        apply_preset(args.intent_preset, explicit)
            plan = resolve_intent(intent, provenance)
            if preset_warnings:
                from dataclasses import replace as _replace
                plan = _replace(
                    plan, warnings=tuple(preset_warnings)
                    + plan.warnings)
            intent_client_version = intent.client_version
        except (IntentError, ValueError, OSError) as exc:
            print(f"ai-proxy-doctor generate: bad intent: {exc}",
                  file=sys.stderr)
            return 2
        args.profile = plan.profile
        apple_direct = plan.apple_direct
        if plan.platform:
            if args.platform and args.platform != plan.platform:
                print("ai-proxy-doctor generate: --platform "
                      f"{args.platform} conflicts with intent "
                      f"platform {plan.platform}; declare it once",
                      file=sys.stderr)
                return 2
            args.platform = plan.platform
        if plan.client:
            if args.client and args.client != plan.client:
                print("ai-proxy-doctor generate: --client "
                      f"{args.client} conflicts with intent client "
                      f"{plan.client}; declare it once",
                      file=sys.stderr)
                return 2
            args.client = plan.client
        from .cli import resolve_lang
        for line in plan.summary_lines(resolve_lang(args.lang)):
            print(f"ai-proxy-doctor generate: {line}",
                  file=sys.stderr)
    if not args.platform:
        args.platform = "desktop"
    try:
        nodes = load_nodes(args.source,
                           allow_private=args.allow_private_fetch)
        text, findings = generate_and_verify(
            nodes, args.core, args.profile, args.platform,
            args.client, apple_direct,
            fail_closed=(plan.fail_closed if plan else False),
            server_version=(plan.server_version if plan else None),
            client_version=intent_client_version)
    except AuditFailed as exc:
        print(f"ai-proxy-doctor generate: {exc}", file=sys.stderr)
        for finding in exc.findings:
            if finding.severity is Severity.ERROR:
                print(f"  error {finding.code} at {finding.path or '-'}",
                      file=sys.stderr)
        return 1
    except GenerateError as exc:
        print(f"ai-proxy-doctor generate: {exc}", file=sys.stderr)
        return 2
    if args.guide_output:
        # Guide first: a bad guide target must fail before the secret
        # config is written or emitted (audit 2026-12-15 H1).
        from .cli import resolve_lang
        from .clients import render_guide
        guide = render_guide(
            generate_config(nodes, args.core, args.profile,
                            args.platform, apple_direct),
            args.core,
            None if args.platform == "desktop" else args.platform,
            args.client, resolve_lang(args.lang),
            source=args.output or "<generated>")
        source_file = args.source if args.source and \
            not args.source.startswith(("http://", "https://")) and \
            "://" not in args.source else None
        try:
            write_guide_text(args.guide_output, guide,
                             [args.output, source_file])
        except (ValueError, OSError) as exc:
            print(f"ai-proxy-doctor generate: {exc}", file=sys.stderr)
            return 2
        print(f"ai-proxy-doctor generate: guide={args.guide_output}",
              file=sys.stderr)
    backup = None
    if args.output:
        try:
            backup = _write_output(args.output, text)
        except OSError as exc:
            print(f"ai-proxy-doctor generate: cannot write output "
                  f"({exc.strerror or exc})", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(text)
    counts = {sev: sum(1 for f in findings if f.severity is sev)
              for sev in Severity}
    summary = (f"ai-proxy-doctor generate: core={args.core} "
               f"profile={args.profile} platform={args.platform} "
               f"nodes={len(nodes)} score={score_findings(findings)}/100 "
               f"errors=0 warnings={counts[Severity.WARN]} "
               f"info={counts[Severity.INFO]} "
               f"self_validated_only="
               f"{'false' if getattr(args, 'official_check', False) else 'true'}")
    if not args.output:
        summary += " (config on stdout contains secrets)"
    if backup:
        summary += f" backup={backup}"
    print(summary, file=sys.stderr)
    if args.official_check:
        from .live import official_binary_validation
        tmp_path = _write_official_check_temp(text)
        try:
            status, detail = official_binary_validation(
                args.core, tmp_path, binary=args.core_binary)
        finally:
            os.unlink(tmp_path)
        print(f"ai-proxy-doctor generate: official-check={status} "
              f"({detail})", file=sys.stderr)
        if status == "fail":
            return 1
    if plan is not None and plan.guide_required \
            and not args.guide_output:
        print("ai-proxy-doctor generate: companion app/OS settings "
              "guide required for this platform/client; re-run "
              "with --guide-output guide.md or run "
              f"`ai-proxy-doctor guide --platform "
              f"{plan.platform or args.platform}"
              + (f" --client {plan.client}" if plan.client else "")
              + " <config>`", file=sys.stderr)
    for finding in findings:
        if finding.severity is Severity.WARN:
            print(f"  warning {finding.code} at {finding.path or '-'}",
                  file=sys.stderr)
    return 0
