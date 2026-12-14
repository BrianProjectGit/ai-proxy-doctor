"""Config generator: share links / subscriptions -> verified configs.

The other half of proxy-doctor (see docs/GENERATOR-PLAN.md): parse node
information (vless/vmess/trojan/ss/hysteria2/tuic share links, or a
subscription in base64-list / Clash YAML / sing-box JSON form), render a
deterministic template for sing-box, mihomo or Xray, then run the doctor
audit on the result in-process. A config is only emitted when the audit
reports 0 errors; otherwise generation fails loudly with the findings.

Secrets discipline: links and subscription URLs are credentials. Error
messages name the field and the problem, never the value. Nothing in this
module logs the input. Generated files are written mode 0600 by the CLI.

Subscription fetching is the only network action and only happens when the
user explicitly passes an http(s) URL. It is SSRF-guarded: the hostname is
resolved and every address must be public, the connection is pinned to a
validated address (TLS still verifies the original hostname), redirects
are re-validated hop by hop, and the body is capped at 2 MiB.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit

from .checks import Finding, Severity, audit_config, score_findings

CORES = ("sing-box", "mihomo", "xray")
PROFILES = ("split", "global", "minimal")
PLATFORMS = ("ios", "android", "desktop")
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
    uuid: str = ""
    password: str = ""
    method: str = ""                    # ss cipher / vmess cipher in `cipher`
    cipher: str = ""                    # vmess security (auto/aes-128-gcm/...)
    alter_id: int = 0
    flow: str = ""
    security: str = "none"              # none|tls|reality
    sni: str = ""
    alpn: list[str] = field(default_factory=list)
    fingerprint: str = ""               # uTLS fingerprint (fp)
    reality_public_key: str = ""
    reality_short_id: str = ""
    reality_spider_x: str = ""
    transport: str = "tcp"              # tcp|ws|grpc|http|httpupgrade|xhttp
    host: str = ""                      # ws/http Host, grpc authority
    path: str = ""
    service_name: str = ""              # grpc
    header_type: str = ""               # tcp http camouflage etc.
    packet_encoding: str = ""
    obfs: str = ""                      # hysteria2 obfs type
    obfs_password: str = ""
    ports: str = ""                     # hysteria2 port hopping range(s)
    hop_interval: str = ""
    up: str = ""                        # hysteria2 bandwidth, e.g. "50 Mbps"
    down: str = ""
    congestion_control: str = ""        # tuic
    udp_relay_mode: str = ""            # tuic
    zero_rtt: bool = False              # tuic
    pin_sha256: str = ""                # hysteria2/tuic cert pin
    plugin: str = ""                    # ss plugin string (SIP002)
    insecure: bool = False              # link asked to skip cert verify


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _fail(kind: str, problem: str) -> GenerateError:
    return GenerateError(f"{kind} link: {problem}")


def _b64decode(text: str, kind: str, what: str) -> bytes:
    """Tolerant base64: urlsafe alphabet, missing padding, whitespace."""
    cleaned = re.sub(r"\s+", "", text)
    cleaned = cleaned.replace("-", "+").replace("_", "/")
    cleaned += "=" * (-len(cleaned) % 4)
    try:
        return base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError):
        raise _fail(kind, f"invalid base64 in {what}") from None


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
    try:
        port = int(str(value).strip(), 10)
    except ValueError:
        raise _fail(kind, "port is not a number") from None
    if not 1 <= port <= 65535:
        raise _fail(kind, "port is outside 1-65535")
    return port


def _check_uuid(kind: str, value: str) -> str:
    value = (value or "").strip()
    if not value:
        raise _fail(kind, "missing uuid")
    if not _UUID_RE.match(value):
        raise _fail(kind, "uuid is not a valid UUID (8-4-4-4-12 hex)")
    return value.lower()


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
        data = json.loads(text)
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
    node = Node(kind, _check_server(kind, _as_str(proxy.get("server"))),
                _check_port(kind, proxy.get("port")),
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
    headers = ws.get("headers") if isinstance(ws.get("headers"), dict) else {}
    node.path = _as_str(ws.get("path") or h2.get("path"))
    node.host = _as_str(headers.get("Host") or headers.get("host")
                        or (_as_list_str(h2.get("host")) or [""])[0])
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
        elif _bool(proxy.get("tls", False)):
            node.security = "tls"
    elif ptype == "vmess":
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
        node.ports = _as_str(proxy.get("ports"))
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
    node = Node(kind, _check_server(kind, _as_str(outbound.get("server"))),
                _check_port(kind, outbound.get("server_port")),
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
        node.ports = ",".join(_as_list_str(outbound.get("server_ports")))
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


def _collect(nodes: list[Node | None], what: str) -> list[Node]:
    out = [n for n in nodes if n is not None]
    if not out:
        raise GenerateError(f"no usable proxy nodes found in {what}")
    if len(out) > _MAX_NODES:
        raise GenerateError(f"too many nodes in {what} (limit {_MAX_NODES})")
    return out


def _parse_link_lines(lines: list[str]) -> list[Node] | None:
    """Parse every non-empty, non-comment line as a link; None if the
    text is not a link list at all (first content line has no scheme)."""
    content = [ln.strip() for ln in lines
               if ln.strip() and not ln.strip().startswith("#")]
    if not content:
        return None
    if "://" not in content[0]:
        return None
    nodes = []
    for index, line in enumerate(content, 1):
        try:
            nodes.append(parse_link(line))
        except GenerateError as exc:
            raise GenerateError(f"line {index}: {exc}") from None
    return _collect(nodes, "link list")


def parse_subscription_text(text: str, _depth: int = 0) -> list[Node]:
    """Parse subscription content in any supported form.

    Accepts: a plain link list, a base64-encoded link list, Clash/mihomo
    YAML with a proxies: list, or sing-box JSON with outbounds.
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
            data = json.loads(text)
        except (json.JSONDecodeError, ValueError, RecursionError):
            raise GenerateError("subscription JSON is invalid") from None
        if isinstance(data, dict) and isinstance(data.get("outbounds"), list):
            return _collect(
                [_node_from_singbox(o) for o in data["outbounds"]
                 if isinstance(o, dict)], "sing-box JSON outbounds")
        if isinstance(data, dict) and isinstance(data.get("proxies"), list):
            return _collect(
                [_node_from_clash(p) for p in data["proxies"]
                 if isinstance(p, dict)], "Clash JSON proxies")
        raise GenerateError("subscription JSON has no outbounds/proxies list")
    # YAML subscription: a proxies: list (possibly the whole document).
    if re.search(r"^proxies\s*:", text, re.M):
        from .cores import parse_yaml_subset
        try:
            data = parse_yaml_subset(text)
        except (ValueError, RecursionError):
            raise GenerateError("subscription YAML is invalid") from None
        proxies = data.get("proxies") if isinstance(data, dict) else None
        if not isinstance(proxies, list):
            raise GenerateError("subscription YAML has no proxies list")
        return _collect(
            [_node_from_clash(p) for p in proxies if isinstance(p, dict)],
            "Clash YAML proxies")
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
        "base64 link list, Clash YAML proxies, or sing-box JSON outbounds)")


# --------------------------------------------------------------------------- #
# Subscription URL fetching with SSRF guards
# --------------------------------------------------------------------------- #

Resolver = Callable[[str, int], list[str]]
# transport(url, validated_ips) -> (status, headers, body)
Transport = Callable[[str, list[str]], tuple[int, dict[str, str], bytes]]


def _default_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


def _is_public_ip(text: str) -> bool:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    return bool(ip.is_global) and not (
        ip.is_private or ip.is_loopback or ip.is_link_local
        or ip.is_multicast or ip.is_reserved or ip.is_unspecified)


def validate_fetch_url(url: str,
                       resolver: Resolver | None = None) -> list[str]:
    """Validate a subscription URL and return its public IPs.

    Raises GenerateError for non-http(s) schemes, embedded credentials,
    local hostnames, or any resolved address that is not public. The URL
    itself (a credential) is never included in error messages.
    """
    try:
        parts = urlsplit(url)
    except ValueError:
        raise GenerateError("subscription URL is malformed") from None
    if parts.scheme.lower() not in ("http", "https"):
        raise GenerateError("subscription URL must use http or https")
    if parts.username or parts.password:
        raise GenerateError("subscription URL must not embed credentials")
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise GenerateError("subscription URL has no host")
    if host == "localhost" or host.endswith((".localhost", ".local",
                                              ".internal", ".lan", ".home")):
        raise GenerateError("subscription URL host is a local name; "
                            "refusing to fetch it (SSRF guard)")
    try:
        port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    except ValueError:
        raise GenerateError("subscription URL has an invalid port") from None
    try:
        ipaddress.ip_address(host)
        ips = [host]
    except ValueError:
        try:
            ips = (resolver or _default_resolver)(host, port)
        except (OSError, UnicodeError):
            raise GenerateError("subscription URL host could not be "
                                "resolved") from None
    if not ips:
        raise GenerateError("subscription URL host could not be resolved")
    for ip in ips:
        if not _is_public_ip(ip):
            raise GenerateError(
                "subscription URL resolves to a non-public address; "
                "refusing to fetch it (SSRF guard)")
    return ips


def _pinned_transport(url: str, ips: list[str]) -> tuple[int, dict, bytes]:
    """One HTTP(S) GET pinned to a validated IP.

    Connecting by hostname would re-resolve DNS and reopen the rebinding
    hole the validation just closed, so the socket goes to a validated
    address while the Host header and TLS SNI/certificate check keep the
    original hostname.
    """
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = parts.hostname or ""
    port = parts.port or (443 if scheme == "https" else 80)
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    host_header = f"[{host}]" if ":" in host else host
    if parts.port:
        host_header += f":{parts.port}"
    last_error: OSError | None = None
    for ip in ips:
        conn = None
        try:
            sock = socket.create_connection((ip, port),
                                            timeout=_FETCH_TIMEOUT)
            if scheme == "https":
                context = ssl.create_default_context()
                sock = context.wrap_socket(sock, server_hostname=host)
            conn = http.client.HTTPConnection(host, port,
                                              timeout=_FETCH_TIMEOUT)
            conn.sock = sock
            conn.putrequest("GET", target, skip_host=True,
                            skip_accept_encoding=True)
            conn.putheader("Host", host_header)
            conn.putheader("User-Agent", "proxy-doctor")
            conn.putheader("Accept", "text/plain, application/json, "
                                     "application/yaml, */*;q=0.1")
            conn.putheader("Connection", "close")
            conn.endheaders()
            response = conn.getresponse()
            headers = {k.lower(): v for k, v in response.getheaders()}
            declared = headers.get("content-length", "")
            if declared.isdigit() and int(declared) > _MAX_FETCH_BYTES:
                raise GenerateError("subscription response is too large "
                                    f"(limit {_MAX_FETCH_BYTES // 1024} KiB)")
            chunks, total = [], 0
            while True:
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
    raise GenerateError("subscription fetch failed "
                        f"({type(last_error).__name__ if last_error else 'error'})")


_OK_CONTENT_TYPES = ("text/", "application/json", "application/yaml",
                     "application/x-yaml", "application/octet-stream")


def fetch_subscription(url: str, *, resolver: Resolver | None = None,
                       transport: Transport | None = None) -> str:
    """Fetch subscription text with SSRF/size/timeout guards.

    Every redirect hop is re-validated before it is followed, so a public
    URL cannot bounce the fetch onto a private address.
    """
    deadline = time.monotonic() + _FETCH_DEADLINE
    current = url
    for _hop in range(_MAX_REDIRECTS + 1):
        if time.monotonic() > deadline:
            raise GenerateError("subscription fetch timed out")
        ips = validate_fetch_url(current, resolver)
        status, headers, body = (transport or _pinned_transport)(current, ips)
        if status in (301, 302, 303, 307, 308):
            location = headers.get("location", "")
            if not location:
                raise GenerateError("subscription redirect has no Location")
            current = urljoin(current, location)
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
               fetcher: Callable[[str], str] | None = None) -> list[Node]:
    """Resolve --from: share link, http(s) URL, local file, or '-' stdin."""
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
        text = (fetcher or fetch_subscription)(source)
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

_PLAIN_YAML_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-/+@]*$")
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
                   "pass", "compatible", "global", "dns-out"}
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
     "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/"
            "rule-set/geosite-cn.srs", "download_detour": "direct"},
    {"tag": "geoip-cn", "type": "remote", "format": "binary",
     "url": "https://raw.githubusercontent.com/SagerNet/sing-geoip/"
            "rule-set/geoip-cn.srs", "download_detour": "direct"},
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
                interval = node.hop_interval
                out["hop_interval"] = interval if re.search(
                    r"[a-z]$", interval) else interval + "s"
        for key, value in (("up_mbps", node.up), ("down_mbps", node.down)):
            digits = re.match(r"\s*([0-9]+)", value or "")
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
                    platform: str) -> dict[str, Any]:
    split = profile == "split"
    fakeip = profile in ("split", "global")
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
        if platform == "android":
            tun["strict_route"] = True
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
        dns_rules.append({"domain_suffix": _APPLE_SUFFIXES,
                          "server": "dns-local"})
        dns_rules.append({"domain_suffix": [".local", ".lan", ".home"],
                          "server": "dns-local"})
    if fakeip:
        dns_rules.append({"query_type": ["A", "AAAA"],
                          "server": "dns-fakeip", "rewrite_ttl": 1})
    dns: dict[str, Any] = {
        "servers": dns_servers, "rules": dns_rules, "final": "dns-remote",
        "strategy": "prefer_ipv4", "independent_cache": True,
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
    if split:
        route_rules.append({"ip_is_private": True, "outbound": "direct"})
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
    if fakeip:
        # No clash_api on any platform: nothing to expose, and on iOS the
        # controller is a liability. cache_file keeps FakeIP stable.
        config["experimental"] = {
            "cache_file": {"enabled": True, "store_fakeip": True}}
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
                               "short-id": node.reality_short_id}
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
                   platform: str) -> dict[str, Any]:
    split = profile == "split"
    fakeip = profile in ("split", "global")
    dns: dict[str, Any] = {
        "enable": True,
        "ipv6": True,
        "enhanced-mode": "fake-ip" if fakeip else "redir-host",
        "respect-rules": True,
        "default-nameserver": ["223.5.5.5", "119.29.29.29"],
        "proxy-server-nameserver": ["https://223.5.5.5/dns-query"],
        "direct-nameserver": ["https://223.5.5.5/dns-query"],
        "nameserver": ["https://1.1.1.1/dns-query#PROXY"],
    }
    if fakeip:
        dns["fake-ip-range"] = "198.18.0.1/16"
        dns["fake-ip-filter"] = ["*.lan", "*.local", "*.home",
                                 "geosite:private"]
        if split:
            dns["fake-ip-filter"] += ["geosite:cn"] + \
                [f"+.{suffix}" for suffix in _APPLE_SUFFIXES]
    if split:
        dns["nameserver-policy"] = {
            "geosite:cn": ["https://223.5.5.5/dns-query"],
            "geosite:private": ["https://223.5.5.5/dns-query"],
        }
    config: dict[str, Any] = {
        "mixed-port": 7890,
        "bind-address": "127.0.0.1",
        "allow-lan": False,
        "mode": "global" if profile == "global" else "rule",
        "log-level": "info",
        "ipv6": True,
        "dns": dns,
    }
    if profile != "minimal" and platform != "desktop":
        tun: dict[str, Any] = {
            "enable": True, "stack": "mixed", "auto-route": True,
            "auto-detect-interface": True, "dns-hijack": ["any:53"],
        }
        if platform == "android":
            tun["strict-route"] = True
        # iOS: no strict-route, no external-controller exposure.
        config["tun"] = tun
    config["proxies"] = [_mihomo_proxy(n, t) for n, t in zip(nodes, names)]
    members = list(names) + (["DIRECT"] if split else [])
    config["proxy-groups"] = [{"name": "PROXY", "type": "select",
                               "proxies": members}]
    if split:
        rules = ["GEOIP,private,DIRECT,no-resolve"]
        rules += [f"DOMAIN-SUFFIX,{suffix},DIRECT"
                  for suffix in _APPLE_SUFFIXES]
        rules += ["GEOSITE,cn,DIRECT", "GEOIP,CN,DIRECT,no-resolve",
                  "MATCH,PROXY"]
    else:
        rules = ["MATCH,PROXY"]
    config["rules"] = rules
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
        out["settings"] = {"servers": [{"address": node.server,
                                        "port": node.port,
                                        "password": node.password}]}
    elif node.protocol == "ss":
        out["protocol"] = "shadowsocks"
        out["settings"] = {"servers": [{"address": node.server,
                                        "port": node.port,
                                        "method": node.method,
                                        "password": node.password}]}
    out["streamSettings"] = _xray_stream(node)
    return out


def _xray_config(nodes: list[Node], names: list[str], profile: str,
                 platform: str) -> dict[str, Any]:
    split = profile == "split"
    fakeip = profile in ("split", "global")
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
    # inbound behind the platform VPN tunnel.
    tags = names if len(names) > 1 else ["proxy"]
    outbounds = [_xray_outbound(n, t) for n, t in zip(nodes, tags)]
    outbounds.append({"tag": "direct", "protocol": "freedom"})
    outbounds.append({"tag": "block", "protocol": "blackhole"})
    if len(names) > 1:
        target = {"balancerTag": "balancer"}
        balancers = [{"tag": "balancer", "selector": list(names)}]
    else:
        target = {"outboundTag": "proxy"}
        balancers = []
    rules: list[dict[str, Any]] = []
    if split:
        rules.append({"type": "field", "ip": ["geoip:private"],
                      "outboundTag": "direct"})
        rules.append({"type": "field",
                      "domain": ["geosite:cn", "geosite:apple"],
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
            "domains": ["geosite:cn", "geosite:apple"],
            "skipFallback": True,
        })
    dns_servers.append("https://1.1.1.1/dns-query")
    config: dict[str, Any] = {
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": routing,
        "dns": {"servers": dns_servers, "queryStrategy": "UseIPv4"},
    }
    if fakeip:
        config["fakedns"] = [{"ipPool": "198.18.0.0/15", "poolSize": 10000}]
    return config


_BUILDERS = {"sing-box": _singbox_config, "mihomo": _mihomo_config,
             "xray": _xray_config}


def generate_config(nodes: list[Node], core: str = "sing-box",
                    profile: str = "split",
                    platform: str = "desktop") -> dict[str, Any]:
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
    _validate_nodes(nodes, core)
    return _BUILDERS[core](nodes, _unique_names(nodes), profile, platform)


def render_config(config: dict[str, Any], core: str) -> str:
    if core == "mihomo":
        return dump_yaml(config)
    return json.dumps(config, ensure_ascii=False, indent=2,
                      sort_keys=True) + "\n"


def generate_and_verify(nodes: list[Node], core: str = "sing-box",
                        profile: str = "split",
                        platform: str = "desktop") -> tuple[str, list[Finding]]:
    """Generate, audit with the doctor, and return (text, findings).

    Raises AuditFailed when the audit reports any error: a generated
    config that fails its own doctor is a generator bug and must never
    be emitted.
    """
    config = generate_config(nodes, core, profile, platform)
    if core == "mihomo":
        # Audit the rendered YAML as parsed back, so emitter bugs are
        # caught by the same loop.
        from .cores import parse_yaml_subset
        try:
            parsed = parse_yaml_subset(render_config(config, core))
        except ValueError as exc:
            raise GenerateError(f"generated YAML did not re-parse: {exc}") \
                from None
        findings = audit_config(parsed, core=core)
    else:
        findings = audit_config(config, core=core)
    if any(f.severity is Severity.ERROR for f in findings):
        raise AuditFailed(findings)
    return render_config(config, core), findings


# --------------------------------------------------------------------------- #
# CLI: proxy-doctor generate --from <link|file|url|-> ...
# --------------------------------------------------------------------------- #

def build_generate_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="proxy-doctor generate",
        description="Generate a proxy config from a share link or "
                    "subscription and verify it with the doctor audit "
                    "(0 errors or nothing is emitted). The generated "
                    "config contains node secrets; treat it as a "
                    "credential.")
    parser.add_argument("--from", dest="source", required=True,
                        metavar="SOURCE",
                        help="share link (vless/vmess/trojan/ss/"
                             "hysteria2/tuic), http(s) subscription URL, "
                             "local subscription file (base64 link list, "
                             "Clash YAML, sing-box JSON), or - for stdin")
    parser.add_argument("--core", choices=CORES, default="sing-box",
                        help="target core (default sing-box)")
    parser.add_argument("--profile", choices=PROFILES, default="split",
                        help="split: CN/Apple/LAN direct + foreign proxy "
                             "+ strict split DNS + FakeIP; global: "
                             "everything via proxy; minimal: local mixed/"
                             "socks inbound + proxy (default split)")
    parser.add_argument("--platform", choices=PLATFORMS, default="desktop",
                        help="target platform (default desktop)")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="write the config to FILE (mode 0600) "
                             "instead of stdout")
    return parser


def _write_output(path: str, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def generate_main(argv: list[str] | None = None) -> int:
    args = build_generate_parser().parse_args(argv)
    try:
        nodes = load_nodes(args.source)
        text, findings = generate_and_verify(nodes, args.core, args.profile,
                                             args.platform)
    except AuditFailed as exc:
        print(f"proxy-doctor generate: {exc}", file=sys.stderr)
        for finding in exc.findings:
            if finding.severity is Severity.ERROR:
                print(f"  error {finding.code} at {finding.path or '-'}",
                      file=sys.stderr)
        return 1
    except GenerateError as exc:
        print(f"proxy-doctor generate: {exc}", file=sys.stderr)
        return 2
    if args.output:
        try:
            _write_output(args.output, text)
        except OSError as exc:
            print(f"proxy-doctor generate: cannot write output "
                  f"({exc.strerror or exc})", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(text)
    counts = {sev: sum(1 for f in findings if f.severity is sev)
              for sev in Severity}
    summary = (f"proxy-doctor generate: core={args.core} "
               f"profile={args.profile} platform={args.platform} "
               f"nodes={len(nodes)} score={score_findings(findings)}/100 "
               f"errors=0 warnings={counts[Severity.WARN]} "
               f"info={counts[Severity.INFO]}")
    if not args.output:
        summary += " (config on stdout contains secrets)"
    print(summary, file=sys.stderr)
    for finding in findings:
        if finding.severity is Severity.WARN:
            print(f"  warning {finding.code} at {finding.path or '-'}",
                  file=sys.stderr)
    return 0
