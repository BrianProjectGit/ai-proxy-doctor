"""Multi-core support: core detection, Xray checks, mihomo checks.

proxy-doctor audits configs for several proxy cores with one engine per
core and a shared Finding/output layer:

* sing-box  -- checks.py (the original engine)
* xray      -- this module (JSON, like sing-box)
* mihomo    -- this module (YAML; Clash.Meta)
* hysteria2 -- this module (YAML; official client/server)
* tuic      -- this module (JSON; reference client/server shapes)
* wireguard -- this module (INI .conf; wg-quick)

Mihomo configs are YAML and proxy-doctor is zero-dependency, so this
module carries a deliberately small YAML subset parser: indentation
maps/lists, scalars, quoted strings, flow lists/maps, comments. It is
not a general YAML implementation (no anchors, tags, or multi-line
block scalar semantics beyond skipping them). It must never crash:
malformed input raises ValueError, which the CLI turns into exit 2.
The parser is fuzz-tested (tests/test_multicore.py).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .checks import Finding, Severity, _clean, _dicts, _enrich, _scalar_str

CORES = ("sing-box", "mihomo", "xray", "hysteria2", "tuic", "wireguard")


# --------------------------------------------------------------------------- #
# Detection
# --------------------------------------------------------------------------- #

def detect_core(config: Any) -> str:
    """Guess which core a parsed config belongs to.

    Order matters: mihomo markers first (unique keys), then Xray
    (`protocol` on inbounds/outbounds, `outboundTag` in routing rules),
    then sing-box as the default for anything else (back-compat: every
    config this tool audited before v0.6.0 was sing-box).
    """
    if not isinstance(config, dict):
        return "sing-box"
    if "_wireguard" in config or ("Interface" in config and "Peer" in config):
        return "wireguard"
    relay = config.get("relay")
    if isinstance(relay, dict) and any(
            k in relay for k in ("uuid", "udp_relay_mode",
                                 "congestion_control", "zero_rtt_handshake")):
        return "tuic"
    if isinstance(config.get("users"), dict) and any(
            k in config for k in ("certificate", "private_key",
                                  "congestion_control", "udp_relay_mode")) \
            and "outbounds" not in config and "inbounds" not in config:
        return "tuic"
    auth = config.get("auth")
    if isinstance(auth, dict) and str(auth.get("type", "")).lower() in (
            "password", "userpass", "http", "command") and any(
            k in config for k in ("listen", "masquerade", "trafficStats",
                                  "obfs", "acme", "ignoreClientBandwidth")):
        return "hysteria2"
    if isinstance(config.get("server"), str) and isinstance(auth, str) \
            and any(k in config for k in ("socks5", "bandwidth", "fastOpen",
                                          "lazy", "transport", "tls",
                                          "http", "quic", "congestion")) \
            and "proxies" not in config and "outbounds" not in config \
            and "inbounds" not in config:
        return "hysteria2"
    if any(k in config for k in ("masquerade", "trafficStats",
                                 "ignoreClientBandwidth")):
        return "hysteria2"
    if any(k in config for k in ("proxies", "proxy-groups", "mixed-port",
                                  "allow-lan", "external-controller",
                                  "proxy-providers", "rule-providers")):
        return "mihomo"
    # Parsed mihomo YAML without the unique keys: string rules and/or
    # Clash-style dns (enhanced-mode) are unambiguous markers.
    rules = config.get("rules")
    if isinstance(rules, list) and rules and all(
            isinstance(r, str) for r in rules):
        return "mihomo"
    dns = config.get("dns")
    if isinstance(dns, dict) and "enhanced-mode" in dns:
        return "mihomo"
    for section in ("inbounds", "outbounds"):
        for item in _dicts(config.get(section)):
            if isinstance(item.get("protocol"), str):
                return "xray"
    routing = config.get("routing")
    if isinstance(routing, dict):
        for rule in _dicts(routing.get("rules")):
            if "outboundTag" in rule or "balancerTag" in rule:
                return "xray"
    if isinstance(config.get("api"), dict) and _dicts(config.get("inbounds")):
        return "xray"
    return "sing-box"


_YAML_CORE_HINT = re.compile(
    r"^(proxies|proxy-groups|mixed-port|allow-lan|external-controller|"
    r"proxy-providers|rule-providers|tun|dns|rules)\s*:", re.M)


def looks_like_mihomo_yaml(text: str) -> bool:
    """Heuristic for unparsed text: top-level mihomo keys, not JSON."""
    stripped = text.lstrip("﻿ \t\r\n")
    if stripped.startswith("{"):
        return False
    return bool(_YAML_CORE_HINT.search(text))


_HY2_YAML_HINT = re.compile(
    r"^(masquerade|trafficStats|ignoreClientBandwidth|obfs|acme|listen|"
    r"bandwidth|socks5|fastOpen)\s*:", re.M)


def looks_like_hysteria2_yaml(text: str) -> bool:
    stripped = text.lstrip("﻿ \t\r\n")
    if stripped.startswith("{"):
        return False
    if _HY2_YAML_HINT.search(text):
        # mihomo also has bandwidth-like keys rarely; its unique keys win.
        return not _YAML_CORE_HINT.search(text)
    return bool(re.search(r"^auth\s*:\s*\n\s+type\s*:\s*"
                          r"(password|userpass|http|command)\s*$", text, re.M))


def looks_like_wireguard_ini(text: str) -> bool:
    return bool(re.search(r"^\s*\[Interface\]\s*$", text, re.M | re.I)) \
        and bool(re.search(r"^\s*(PrivateKey|Address|ListenPort)\s*=",
                           text, re.M | re.I))


# --------------------------------------------------------------------------- #
# Minimal YAML subset parser (mihomo configs)
# --------------------------------------------------------------------------- #

_MAX_YAML_LINES = 100_000
_MAX_YAML_DEPTH = 32


def _strip_comment(line: str) -> str:
    in_s = in_d = False
    for i, ch in enumerate(line):
        if in_s:
            if ch == "'":
                in_s = False
        elif in_d:
            if ch == '"':
                in_d = False
        elif ch == "'":
            in_s = True
        elif ch == '"':
            in_d = True
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
    return line.rstrip()


def _scalar(token: str) -> Any:
    token = token.strip()
    if token == "" or token in ("~", "null", "Null", "NULL"):
        return None
    if token in ("true", "True", "TRUE"):
        return True
    if token in ("false", "False", "FALSE"):
        return False
    if len(token) >= 2 and token[0] == token[-1] == '"':
        try:
            import json
            return json.loads(token)
        except Exception:
            return token[1:-1]
    if len(token) >= 2 and token[0] == token[-1] == "'":
        return token[1:-1].replace("''", "'")
    if token.startswith("[") and token.endswith("]"):
        inner = token[1:-1].strip()
        if not inner:
            return []
        return [_scalar(part) for part in _split_flow(inner)]
    if token.startswith("{") and token.endswith("}"):
        inner = token[1:-1].strip()
        out: dict[str, Any] = {}
        if inner:
            for part in _split_flow(inner):
                if ":" in part:
                    k, v = part.split(":", 1)
                    out[str(_scalar(k))] = _scalar(v)
        return out
    try:
        return int(token, 10)
    except ValueError:
        pass
    try:
        return float(token)
    except ValueError:
        return token


def _split_flow(inner: str) -> list[str]:
    parts, depth, in_s, in_d, cur = [], 0, False, False, []
    for ch in inner:
        if in_s:
            cur.append(ch)
            if ch == "'":
                in_s = False
        elif in_d:
            cur.append(ch)
            if ch == '"':
                in_d = False
        elif ch == "'":
            in_s = True
            cur.append(ch)
        elif ch == '"':
            in_d = True
            cur.append(ch)
        elif ch in "[{":
            depth += 1
            cur.append(ch)
        elif ch in "]}":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur))
    return parts


def parse_yaml_subset(text: str) -> Any:
    """Parse the YAML subset used by mihomo configs. Raises ValueError.

    Supports indentation maps/lists (including `- key: value` list items
    with following indented keys), scalars, flow collections, comments.
    Block scalars (| >) are read as opaque strings. Anchors/aliases and
    tags are treated as plain scalars rather than resolved.
    """
    if not isinstance(text, str):
        raise ValueError("YAML input must be text")
    lines: list[tuple[int, str]] = []
    raw_lines = text.splitlines()
    if len(raw_lines) > _MAX_YAML_LINES:
        raise ValueError("YAML input too large")
    for raw in raw_lines:
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raw = raw.expandtabs(2)
        stripped = _strip_comment(raw)
        if not stripped.strip() or stripped.strip() in ("---", "..."):
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        lines.append((indent, stripped.strip()))
    if not lines:
        return None
    pos = 0

    def parse_block(indent: int, depth: int) -> Any:
        nonlocal pos
        if depth > _MAX_YAML_DEPTH:
            raise ValueError("YAML nested too deeply")
        if pos >= len(lines):
            return None
        first_indent, first = lines[pos]
        if first_indent < indent:
            return None
        if first.startswith("- ") or first == "-":
            return parse_list(first_indent, depth)
        if _is_map_line(first):
            return parse_map(first_indent, depth)
        pos += 1
        return _scalar(first)

    def _is_map_line(s: str) -> bool:
        # key: value / key:  -- colon followed by space or end, key unquoted
        # or quoted; avoid treating URLs (a://b) as maps.
        if s.startswith(('"', "'")):
            quote = s[0]
            end = s.find(quote, 1)
            return end > 0 and s[end + 1:end + 2] == ":"
        idx = s.find(":")
        if idx <= 0:
            return False
        return idx == len(s) - 1 or s[idx + 1] == " "

    def split_key(s: str) -> tuple[str, str]:
        if s.startswith(('"', "'")):
            quote = s[0]
            end = s.find(quote, 1)
            return str(_scalar(s[:end + 1])), s[end + 2:].strip()
        idx = s.find(":")
        return s[:idx].strip(), s[idx + 1:].strip()

    def parse_map(indent: int, depth: int) -> dict[str, Any]:
        nonlocal pos
        out: dict[str, Any] = {}
        while pos < len(lines):
            ind, content = lines[pos]
            if ind != indent or content.startswith("- ") or content == "-":
                break
            if not _is_map_line(content):
                break
            key, rest = split_key(content)
            pos += 1
            if rest in ("|", ">", "|-", ">-", "|+", ">+"):
                # Block scalar: swallow following deeper-indented lines.
                block: list[str] = []
                while pos < len(lines) and lines[pos][0] > indent:
                    block.append(lines[pos][1])
                    pos += 1
                out[key] = "\n".join(block)
            elif rest:
                out[key] = _scalar(rest)
            elif pos < len(lines) and lines[pos][0] > indent:
                out[key] = parse_block(lines[pos][0], depth + 1)
            elif pos < len(lines) and lines[pos][0] == indent and (
                    lines[pos][1].startswith("- ") or lines[pos][1] == "-"):
                # YAML allows sequence items at the parent indent.
                out[key] = parse_list(indent, depth + 1)
            else:
                out[key] = None
        return out

    def parse_list(indent: int, depth: int) -> list[Any]:
        nonlocal pos
        out: list[Any] = []
        while pos < len(lines):
            ind, content = lines[pos]
            if ind != indent or not (content.startswith("- ") or content == "-"):
                break
            rest = content[1:].strip()
            item_indent = indent + 2
            pos += 1
            if not rest:
                if pos < len(lines) and lines[pos][0] > indent:
                    out.append(parse_block(lines[pos][0], depth + 1))
                else:
                    out.append(None)
            elif _is_map_line(rest):
                # `- key: value` plus following keys indented to item level.
                key, value = split_key(rest)
                item: dict[str, Any] = {}
                if value:
                    item[key] = _scalar(value)
                elif pos < len(lines) and lines[pos][0] > item_indent:
                    item[key] = parse_block(lines[pos][0], depth + 1)
                else:
                    item[key] = None
                if pos < len(lines) and lines[pos][0] >= item_indent \
                        and _is_map_line(lines[pos][1]) \
                        and not lines[pos][1].startswith("- "):
                    item.update(parse_map(lines[pos][0], depth + 1))
                out.append(item)
            else:
                out.append(_scalar(rest))
                # Swallow stray deeper lines belonging to this item.
                while pos < len(lines) and lines[pos][0] > indent:
                    pos += 1
        return out

    result = parse_block(lines[0][0], 0)
    return result


# --------------------------------------------------------------------------- #
# Shared helpers for the new engines
# --------------------------------------------------------------------------- #

class _Sink:
    def __init__(self) -> None:
        self.findings: list[Finding] = []

    def add(self, severity: Severity, code: str, message: str,
            path: str = "", hint: str = "") -> None:
        if len(self.findings) < 2000:
            self.findings.append(Finding(severity, code, _clean(message),
                                         _clean(path), _clean(hint)))


def _finish(sink: _Sink) -> list[Finding]:
    order = {Severity.ERROR: 0, Severity.WARN: 1, Severity.INFO: 2}
    return _enrich(sorted(sink.findings,
                          key=lambda f: (order[f.severity], f.code, f.path)))


def _is_public_listen(listen: Any) -> bool | None:
    """True public, False loopback/LAN-specific, None = omitted (default)."""
    if listen is None or listen == "":
        return None
    host = str(listen).strip().strip("[]")
    if host in ("0.0.0.0", "::", "*"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return not (ip.is_loopback or ip.is_private or ip.is_link_local)
    except ValueError:
        return host not in ("localhost",)


# --------------------------------------------------------------------------- #
# Xray engine
# --------------------------------------------------------------------------- #

def audit_xray(config: Any) -> list[Finding]:
    sink = _Sink()
    if not isinstance(config, dict):
        sink.add(Severity.ERROR, "config/not-object",
                 "Top-level config is not a JSON object.",
                 hint="Xray expects a single JSON object at the top level.")
        return _finish(sink)
    cfg = config
    inbounds = _dicts(cfg.get("inbounds"))
    outbounds = _dicts(cfg.get("outbounds"))
    try:
        _xray_inbounds(sink, cfg, inbounds)
        _xray_outbounds(sink, outbounds)
        _xray_routing(sink, cfg, outbounds)
        _xray_dns(sink, cfg)
        _xray_misc(sink, cfg)
    except Exception as exc:  # noqa: BLE001 - crash-proofing boundary
        sink.add(Severity.ERROR, "config/check-failed",
                 f"Part of this config could not be checked "
                 f"({type(exc).__name__}); that section was skipped.",
                 hint="Validate with `xray run -test`; please report this "
                      "as a proxy-doctor bug.")
    return _finish(sink)


def _xray_inbounds(sink: _Sink, cfg: dict, inbounds: list[dict]) -> None:
    seen_tags: dict[str, int] = {}
    has_api = isinstance(cfg.get("api"), dict)
    for i, ib in enumerate(inbounds):
        path = f"inbounds[{i}]"
        proto = str(ib.get("protocol", "")).lower()
        tag = _scalar_str(ib.get("tag"))
        if tag is not None:
            if tag in seen_tags:
                sink.add(Severity.ERROR, "xray/duplicate-tag",
                         f"Duplicate inbound tag '{tag}'.", path,
                         "Tags must be unique; routing refers to them by name.")
            seen_tags[tag] = i
        port = ib.get("port")
        if isinstance(port, int) and not (1 <= port <= 65535):
            sink.add(Severity.ERROR, "xray/inbound-port-invalid",
                     f"Inbound port {port} is outside 1-65535.", path,
                     "Use a port between 1 and 65535.")
        public = _is_public_listen(ib.get("listen"))
        settings = ib.get("settings") if isinstance(ib.get("settings"), dict) else {}
        if proto in ("socks", "http"):
            accounts = settings.get("accounts")
            no_auth = not accounts and str(settings.get("auth", "")).lower() != "password"
            if no_auth and public is True:
                sink.add(Severity.ERROR, "xray/open-proxy-inbound",
                         f"{proto} inbound listens on all interfaces with no "
                         "authentication: anyone who can reach it can use "
                         "your connection as an open proxy.", path,
                         "Bind listen to 127.0.0.1, or set accounts with a "
                         "strong password.")
            elif no_auth and public is None:
                sink.add(Severity.WARN, "xray/inbound-listen-default",
                         f"{proto} inbound has no listen address and no "
                         "authentication. Xray defaults to listening on all "
                         "interfaces, which can become an open proxy.", path,
                         "Set \"listen\": \"127.0.0.1\" unless you really mean "
                         "to share it, and add accounts if you do.")
        if has_api and (tag == "api" or proto == "dokodemo-door"):
            if public is not False:
                sink.add(Severity.ERROR, "xray/api-exposed",
                         "The Xray API inbound is reachable beyond this "
                         "device. The API can reconfigure the core and read "
                         "traffic statistics.", path,
                         "Bind the API inbound to 127.0.0.1 only.")
        sniffing = ib.get("sniffing")
        if isinstance(sniffing, dict) and sniffing.get("enabled"):
            override = [str(x).lower() for x in
                        (sniffing.get("destOverride") or [])] \
                if isinstance(sniffing.get("destOverride"), list) else []
            if override and not sniffing.get("routeOnly"):
                sink.add(Severity.INFO, "xray/sniffing-dest-override",
                         "Sniffing rewrites the destination from the "
                         "handshake (destOverride) and routeOnly is off, so "
                         "connections go to the sniffed name's resolved IP, "
                         "which can differ from the client's intent.", path,
                         "Set \"routeOnly\": true to sniff only for routing "
                         "decisions, unless you need the rewrite.")
        _xray_stream(sink, ib, path)


def _xray_stream(sink: _Sink, node: dict, path: str) -> None:
    stream = node.get("streamSettings")
    if not isinstance(stream, dict):
        return
    security = str(stream.get("security", "")).lower()
    if security == "reality":
        reality = stream.get("realitySettings")
        reality = reality if isinstance(reality, dict) else {}
        # Server side has dest/serverNames; client side has serverName.
        is_server = "dest" in reality or "serverNames" in reality \
            or "privateKey" in reality
        if is_server:
            if not reality.get("dest"):
                sink.add(Severity.ERROR, "xray/reality-no-dest",
                         "REALITY server has no dest: there is no real site "
                         "to borrow the handshake from, so camouflage fails.",
                         f"{path}.streamSettings.realitySettings",
                         "Set dest to a real TLS site, e.g. \"www.microsoft.com:443\".")
            names = reality.get("serverNames")
            if not (isinstance(names, list) and names):
                sink.add(Severity.ERROR, "xray/reality-no-server-names",
                         "REALITY server has no serverNames: clients cannot "
                         "present a matching SNI and will be rejected or "
                         "fall through to dest.", f"{path}.streamSettings.realitySettings",
                         "Set serverNames to the dest site's names, e.g. "
                         "[\"www.microsoft.com\"].")
            short_ids = reality.get("shortIds")
            if not (isinstance(short_ids, list) and any(short_ids)):
                sink.add(Severity.WARN, "xray/reality-no-short-ids",
                         "REALITY server has no shortIds; an empty shortId "
                         "is accepted from anyone who knows the public key.",
                         f"{path}.streamSettings.realitySettings",
                         "Generate at least one random shortId and give it "
                         "only to your clients.")
        elif not reality.get("serverName"):
            sink.add(Severity.WARN, "xray/reality-no-server-name",
                     "REALITY client has no serverName: the handshake has "
                     "no camouflage SNI to present.",
                     f"{path}.streamSettings.realitySettings",
                     "Set serverName to one of the server's serverNames.")
    if security == "tls":
        tls = stream.get("tlsSettings")
        if isinstance(tls, dict) and tls.get("allowInsecure"):
            sink.add(Severity.ERROR, "xray/tls-allow-insecure",
                     "allowInsecure is on: certificate verification is "
                     "disabled, so anyone on the path can impersonate the "
                     "server (MITM).", f"{path}.streamSettings.tlsSettings",
                     "Remove allowInsecure and fix the certificate/SNI "
                     "instead.")


def _xray_outbounds(sink: _Sink, outbounds: list[dict]) -> None:
    seen_tags: dict[str, int] = {}
    for i, ob in enumerate(outbounds):
        path = f"outbounds[{i}]"
        proto = str(ob.get("protocol", "")).lower()
        tag = _scalar_str(ob.get("tag"))
        if tag is not None:
            if tag in seen_tags:
                sink.add(Severity.ERROR, "xray/duplicate-tag",
                         f"Duplicate outbound tag '{tag}'.", path,
                         "Tags must be unique; routing refers to them by name.")
            seen_tags[tag] = i
        if proto == "freedom" and i == 0:
            sink.add(Severity.INFO, "xray/freedom-first-outbound",
                     "The first outbound is freedom (direct). Xray sends "
                     "traffic that matches no routing rule to the first "
                     "outbound, so unmatched traffic goes direct, outside "
                     "the proxy.", path,
                     "If that is not intended, put the proxy outbound "
                     "first or add a catch-all routing rule.")
        _xray_stream(sink, ob, path)


def _xray_routing(sink: _Sink, cfg: dict, outbounds: list[dict]) -> None:
    routing = cfg.get("routing")
    if not isinstance(routing, dict):
        return
    outbound_tags = {t for ob in outbounds
                     if (t := _scalar_str(ob.get("tag"))) is not None}
    balancers = {t for b in _dicts(routing.get("balancers"))
                 if (t := _scalar_str(b.get("tag"))) is not None}
    for i, rule in enumerate(_dicts(routing.get("rules"))):
        path = f"routing.rules[{i}]"
        target = _scalar_str(rule.get("outboundTag"))
        if target is not None and outbound_tags and target not in outbound_tags:
            sink.add(Severity.ERROR, "xray/routing-outbound-undefined",
                     f"Routing rule sends traffic to outboundTag '{target}', "
                     "which does not exist in outbounds.", path,
                     "Fix the tag, or add that outbound.")
        balancer = _scalar_str(rule.get("balancerTag"))
        if balancer is not None and balancer not in balancers:
            sink.add(Severity.ERROR, "xray/routing-balancer-undefined",
                     f"Routing rule uses balancerTag '{balancer}', which is "
                     "not defined in routing.balancers.", path,
                     "Define the balancer or fix the tag.")


def _xray_dns(sink: _Sink, cfg: dict) -> None:
    dns = cfg.get("dns")
    if not isinstance(dns, dict):
        return
    servers = dns.get("servers")
    if not isinstance(servers, list):
        return
    for i, server in enumerate(servers):
        address = server if isinstance(server, str) else \
            server.get("address") if isinstance(server, dict) else None
        if not isinstance(address, str) or not address:
            continue
        low = address.lower()
        if low.startswith(("https://", "tls://", "quic://", "h3://",
                           "localhost")):
            continue
        host = low.split(":")[0].strip("[]")
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_loopback or ip.is_private:
                continue
        except ValueError:
            pass
        sink.add(Severity.WARN, "xray/dns-plaintext",
                 f"DNS server '{address}' is plaintext: queries are "
                 "visible to the network and easy to hijack, unless this "
                 "server is only reached through the proxy outbound.",
                 f"dns.servers[{i}]",
                 "Use DoH (https://...) or DoT, or make sure queries to "
                 "it are routed through the proxy.")


def _xray_misc(sink: _Sink, cfg: dict) -> None:
    log = cfg.get("log")
    if isinstance(log, dict) and str(log.get("loglevel", "")).lower() == "debug":
        sink.add(Severity.WARN, "xray/log-debug",
                 "loglevel is debug: logs will contain connection details "
                 "and grow fast. Fine while troubleshooting, risky to "
                 "leave on.", "log.loglevel",
                 "Set loglevel to warning (or none) for daily use.")


# --------------------------------------------------------------------------- #
# Mihomo engine
# --------------------------------------------------------------------------- #

_BUILTIN_TARGETS = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE",
                    "GLOBAL"}


def audit_mihomo(config: Any) -> list[Finding]:
    sink = _Sink()
    if not isinstance(config, dict):
        sink.add(Severity.ERROR, "config/not-object",
                 "Top-level config is not a YAML mapping.",
                 hint="mihomo expects a mapping of keys at the top level.")
        return _finish(sink)
    cfg = config
    try:
        _mihomo_exposure(sink, cfg)
        _mihomo_dns(sink, cfg)
        _mihomo_groups_rules(sink, cfg)
        _mihomo_tun(sink, cfg)
    except Exception as exc:  # noqa: BLE001 - crash-proofing boundary
        sink.add(Severity.ERROR, "config/check-failed",
                 f"Part of this config could not be checked "
                 f"({type(exc).__name__}); that section was skipped.",
                 hint="Validate with `mihomo -t`; please report this as a "
                      "proxy-doctor bug.")
    return _finish(sink)


def _mihomo_exposure(sink: _Sink, cfg: dict) -> None:
    auth = cfg.get("authentication")
    has_auth = isinstance(auth, list) and len(auth) > 0
    if cfg.get("allow-lan") is True and not has_auth:
        sink.add(Severity.WARN, "mihomo/allow-lan-no-auth",
                 "allow-lan is on with no authentication: anyone on your "
                 "local network can use this proxy.", "allow-lan",
                 "Add authentication: [\"user:password\"], or turn "
                 "allow-lan off.")
    controller = cfg.get("external-controller")
    if isinstance(controller, str) and controller:
        host = controller.rsplit(":", 1)[0].strip("[]")
        if host in ("0.0.0.0", "::", "*") and not cfg.get("secret"):
            sink.add(Severity.ERROR, "mihomo/controller-public-no-secret",
                     "external-controller listens on all interfaces with no "
                     "secret: anyone on the network can control mihomo "
                     "(switch nodes, read connections).",
                     "external-controller",
                     "Bind it to 127.0.0.1, or set a strong secret.")
        elif host in ("0.0.0.0", "::", "*"):
            sink.add(Severity.INFO, "mihomo/controller-public",
                     "external-controller is reachable from the network "
                     "(protected by secret). Keep the secret strong and "
                     "private.", "external-controller",
                     "Prefer 127.0.0.1 unless you need remote control.")


def _mihomo_dns(sink: _Sink, cfg: dict) -> None:
    dns = cfg.get("dns")
    if not isinstance(dns, dict):
        return
    mode = str(dns.get("enhanced-mode", "")).lower()
    tun = cfg.get("tun") if isinstance(cfg.get("tun"), dict) else {}
    if dns.get("enable") is True and mode in ("", "normal") \
            and tun.get("enable") is True:
        sink.add(Severity.WARN, "mihomo/dns-normal-mode-tun",
                 "DNS enhanced-mode is normal while TUN is on: apps get "
                 "real IPs, so domain-based split routing cannot see the "
                 "names and rules misfire.", "dns.enhanced-mode",
                 "Use enhanced-mode: fake-ip (typical with TUN) or "
                 "redir-host, and keep fake-ip-range out of your LAN.")
    if mode == "fake-ip":
        rng = dns.get("fake-ip-range")
        if not rng:
            sink.add(Severity.INFO, "mihomo/fake-ip-no-range",
                     "fake-ip mode has no fake-ip-range; mihomo uses its "
                     "default 198.18.0.1/16, which is usually fine — just "
                     "make sure it does not collide with your LAN.",
                     "dns.fake-ip-range",
                     "Set fake-ip-range explicitly, e.g. 198.18.0.1/16.")
        elif isinstance(rng, str):
            try:
                net = ipaddress.ip_network(rng, strict=False)
                private = [ipaddress.ip_network(x) for x in
                           ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
                if any(net.overlaps(p) for p in private):
                    sink.add(Severity.ERROR, "mihomo/fake-ip-range-overlap",
                             f"fake-ip-range {rng} overlaps a private LAN "
                             "range: real LAN hosts can be shadowed by "
                             "fake addresses.", "dns.fake-ip-range",
                             "Use 198.18.0.1/16; it is reserved for "
                             "benchmarking and rarely used on LANs.")
            except ValueError:
                sink.add(Severity.ERROR, "mihomo/fake-ip-range-invalid",
                         f"fake-ip-range '{rng}' is not a valid CIDR range.",
                         "dns.fake-ip-range",
                         "Write it as network/prefix, e.g. 198.18.0.1/16.")
    # default-nameserver is the bootstrap resolver for DoH hostnames;
    # plaintext there is normal and required, so it is not flagged.
    for key in ("nameserver", "fallback"):
        servers = dns.get(key)
        if not isinstance(servers, list):
            continue
        for i, server in enumerate(servers):
            if not isinstance(server, str):
                continue
            low = server.lower()
            if low.startswith(("https://", "tls://", "quic://", "h3://",
                               "dhcp://", "system")) or "#" in server:
                continue  # encrypted, or pinned to a proxy via #fragment
            host = low.split(":")[0].strip("[]")
            try:
                ip = ipaddress.ip_address(host)
                if ip.is_loopback or ip.is_private:
                    continue
            except ValueError:
                pass
            sink.add(Severity.WARN, "mihomo/dns-plaintext",
                     f"DNS server '{server}' in {key} is plaintext: "
                     "queries are visible to the network unless they are "
                     "sent through a proxy (add #PROXY-NAME).",
                     f"dns.{key}[{i}]",
                     "Use https:// (DoH) or tls:// (DoT), or append "
                     "#<proxy group> to send it through the proxy.")


def _mihomo_groups_rules(sink: _Sink, cfg: dict) -> None:
    proxies = _dicts(cfg.get("proxies"))
    groups = _dicts(cfg.get("proxy-groups"))
    names: set[str] = set()
    for i, proxy in enumerate(proxies):
        name = _scalar_str(proxy.get("name"))
        if name is None:
            continue
        if name in names:
            sink.add(Severity.ERROR, "mihomo/duplicate-name",
                     f"Duplicate proxy name '{name}'.", f"proxies[{i}]",
                     "Names must be unique; rules and groups refer to them.")
        names.add(name)
    group_names: set[str] = set()
    for group in groups:
        name = _scalar_str(group.get("name"))
        if name is not None:
            group_names.add(name)
    known = names | group_names | _BUILTIN_TARGETS
    for i, group in enumerate(groups):
        members = group.get("proxies")
        path = f"proxy-groups[{i}]"
        if not isinstance(members, list) or not members:
            if not group.get("use"):
                sink.add(Severity.ERROR, "mihomo/group-empty",
                         f"Proxy group '{group.get('name')}' has no members "
                         "and no provider (use:), so it can never connect.",
                         path,
                         "Add proxy names under proxies:, or a provider "
                         "under use:.")
            continue
        for member in members:
            mname = _scalar_str(member)
            if mname is not None and mname not in known:
                sink.add(Severity.ERROR, "mihomo/group-member-undefined",
                         f"Proxy group '{group.get('name')}' lists "
                         f"'{mname}', which is not a defined proxy or group.",
                         path,
                         "Fix the name, or add that proxy.")
    rules = cfg.get("rules")
    if isinstance(rules, list) and rules:
        has_match = False
        for i, rule in enumerate(rules):
            if not isinstance(rule, str):
                continue
            parts = [p.strip() for p in rule.split(",")]
            if not parts:
                continue
            if parts[0].upper() == "MATCH":
                has_match = True
                target = parts[1] if len(parts) > 1 else ""
            elif len(parts) >= 3:
                target = parts[2]
            else:
                continue
            if target and target not in known:
                sink.add(Severity.ERROR, "mihomo/rule-target-undefined",
                         f"Rule sends traffic to '{target}', which is not a "
                         "defined proxy, group, DIRECT or REJECT.",
                         f"rules[{i}]",
                         "Fix the target name, or define that proxy/group.")
        if not has_match:
            sink.add(Severity.WARN, "mihomo/rules-no-match",
                     "Rules have no final MATCH rule: traffic that matches "
                     "nothing falls back to DIRECT, which can leak outside "
                     "the proxy.", "rules",
                     "End the rules with MATCH,<group> (or MATCH,DIRECT if "
                     "that is really intended).")


def _mihomo_tun(sink: _Sink, cfg: dict) -> None:
    tun = cfg.get("tun")
    if not isinstance(tun, dict):
        return
    if tun.get("enable") is True and tun.get("auto-route") is not True:
        sink.add(Severity.WARN, "mihomo/tun-no-auto-route",
                 "TUN is enabled but auto-route is off: traffic will not "
                 "enter the tunnel unless you added routes yourself.",
                 "tun.auto-route",
                 "Set auto-route: true, or confirm your manual routes.")
    if tun.get("enable") is True and tun.get("strict-route") is not True:
        sink.add(Severity.INFO, "mihomo/tun-no-strict-route",
                 "TUN strict-route is off: on some systems traffic can "
                 "escape the tunnel (DNS leaks in particular).",
                 "tun.strict-route",
                 "Set strict-route: true unless it breaks your network.")

# --------------------------------------------------------------------------- #
# Shared helpers for v0.7.0 engines
# --------------------------------------------------------------------------- #

import base64 as _base64
import uuid as _uuid


def _weak_secret(value: Any) -> bool:
    if not isinstance(value, str):
        return True
    v = value.strip()
    return len(v) < 8 or v.lower() in (
        "password", "123456", "12345678", "changeme", "your_password",
        "your-password", "example", "test", "secret")


def _host_port(value: Any) -> tuple[str, int | None]:
    """Split host:port / [v6]:port / :port / host:port-range. Never raises."""
    if value is None:
        return "", None
    s = str(value).strip()
    if s.startswith("[") and "]" in s:
        host, rest = s[1:s.index("]")], s[s.index("]") + 1:]
        port_s = rest[1:] if rest.startswith(":") else ""
    elif ":" in s:
        host, port_s = s.rsplit(":", 1)
    else:
        return s, None
    port_s = port_s.split("-")[0].strip()
    try:
        return host, int(port_s)
    except ValueError:
        return host, None


def _listen_public(value: Any) -> bool:
    host, _ = _host_port(value)
    if host in ("", "0.0.0.0", "::", "*"):
        return True
    return _is_public_listen(host) is True


def _valid_uuid(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        _uuid.UUID(value.strip())
        return True
    except (ValueError, AttributeError):
        return False


def _valid_wg_key(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    v = value.strip()
    if len(v) != 44 or not v.endswith("="):
        return False
    try:
        return len(_base64.b64decode(v, validate=True)) == 32
    except Exception:
        return False


# --------------------------------------------------------------------------- #
# Hysteria2 engine (official client/server YAML)
# Field names verified against hy2.io Full Server/Client Config docs
# (v2.hysteria.network): listen, tls{cert,key,sniGuard}, acme, obfs
# {type,salamander/gecko{password}}, bandwidth{up,down},
# ignoreClientBandwidth, congestion{type,bbrProfile}, auth
# {type,password,userpass,http{url,insecure},command}, resolver
# {type,udp/tcp/tls/https{addr,sni,insecure}}, sniff{enable,
# rewriteDomain,tcpPorts,udpPorts}, acl{rules/rulesFile/file/inline},
# outbounds[{name,type}], trafficStats{listen,secret},
# masquerade{type,file{dir},proxy{url,rewriteHost,insecure},
# string{content,statusCode}}; client: server, auth (string),
# tls{sni,insecure,pinSHA256}, socks5/http{listen,username,password}.
# --------------------------------------------------------------------------- #

_HY2_AUTH_TYPES = {"password", "userpass", "http", "command"}
_HY2_OBFS_TYPES = {"salamander", "gecko"}
_HY2_MASQ_TYPES = {"file", "proxy", "string"}
_BW_UNITS = {"b": 1, "bps": 1, "k": 10**3, "kb": 10**3, "kbps": 10**3,
             "m": 10**6, "mb": 10**6, "mbps": 10**6,
             "g": 10**9, "gb": 10**9, "gbps": 10**9,
             "t": 10**12, "tb": 10**12, "tbps": 10**12}


def _parse_bandwidth(value: Any) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if not isinstance(value, str):
        return None
    m = re.fullmatch(r"\s*([0-9]*\.?[0-9]+)\s*([a-zA-Z]*)\s*", value)
    if not m:
        return None
    unit = m.group(2).lower()
    if unit == "":
        return float(m.group(1))
    if unit not in _BW_UNITS:
        return None
    return float(m.group(1)) * _BW_UNITS[unit]


def audit_hysteria2(config: Any) -> list[Finding]:
    sink = _Sink()
    if not isinstance(config, dict):
        sink.add(Severity.ERROR, "config/not-object",
                 "Top-level config is not a YAML mapping.",
                 hint="Hysteria2 expects a mapping of keys at the top level.")
        return _finish(sink)
    cfg = config
    try:
        is_client = isinstance(cfg.get("server"), str) and \
            not isinstance(cfg.get("auth"), dict)
        if is_client:
            _hy2_client(sink, cfg)
        else:
            _hy2_server(sink, cfg)
        _hy2_common(sink, cfg)
    except Exception as exc:  # noqa: BLE001
        sink.add(Severity.ERROR, "config/check-failed",
                 f"Part of this config could not be checked "
                 f"({type(exc).__name__}); that section was skipped.",
                 hint="Validate with `hysteria server/client` config check; "
                      "please report this as a proxy-doctor bug.")
    return _finish(sink)


def _hy2_server(sink: _Sink, cfg: dict) -> None:
    listen = cfg.get("listen")
    if listen is not None:
        _, port = _host_port(listen)
        if port is not None and not (1 <= port <= 65535):
            sink.add(Severity.ERROR, "hysteria2/listen-port-invalid",
                     f"Listen port {port} is outside 1-65535.", "listen",
                     "Use a UDP port between 1 and 65535 (443 is typical).")
    tls = cfg.get("tls") if isinstance(cfg.get("tls"), dict) else None
    acme = cfg.get("acme") if isinstance(cfg.get("acme"), dict) else None
    if tls and acme:
        sink.add(Severity.ERROR, "hysteria2/tls-and-acme",
                 "Both tls and acme are set; Hysteria2 allows only one "
                 "certificate source.", "tls",
                 "Keep either tls (your own cert) or acme (automatic), "
                 "not both.")
    if not tls and not acme:
        sink.add(Severity.ERROR, "hysteria2/tls-missing",
                 "No tls and no acme section: the server has no "
                 "certificate, so clients cannot verify it and it cannot "
                 "masquerade as HTTP/3.", "tls",
                 "Add tls with cert+key, or acme with your domain.")
    elif tls and bool(tls.get("cert")) != bool(tls.get("key")):
        sink.add(Severity.ERROR, "hysteria2/tls-cert-key-incomplete",
                 "tls has only one of cert/key; both are required.",
                 "tls", "Set both tls.cert and tls.key.")
    auth = cfg.get("auth")
    if not isinstance(auth, dict) or not auth:
        sink.add(Severity.ERROR, "hysteria2/auth-missing",
                 "No auth section: anyone who finds this server can use "
                 "it as an open proxy.", "auth",
                 "Add auth with type password and a long random password.")
    else:
        atype = str(auth.get("type", "")).lower()
        if atype not in _HY2_AUTH_TYPES:
            sink.add(Severity.ERROR, "hysteria2/auth-type-unknown",
                     f"auth.type '{auth.get('type')}' is not one of "
                     "password/userpass/http/command.", "auth.type",
                     "Use password for a single shared password.")
        elif atype == "password" and _weak_secret(auth.get("password")):
            sink.add(Severity.WARN, "hysteria2/auth-weak",
                     "The auth password is missing, very short, or a "
                     "placeholder. It is the only credential protecting "
                     "this server.", "auth.password",
                     "Use a long random password (16+ characters).")
        elif atype == "userpass":
            users = auth.get("userpass")
            if not isinstance(users, dict) or not users:
                sink.add(Severity.ERROR, "hysteria2/auth-missing",
                         "auth.type is userpass but no users are defined.",
                         "auth.userpass",
                         "Add at least one username: password pair.")
            elif any(_weak_secret(v) for v in users.values()):
                sink.add(Severity.WARN, "hysteria2/auth-weak",
                         "At least one userpass password is very short or "
                         "a placeholder.", "auth.userpass",
                         "Give every user a long random password.")
        elif atype == "http":
            http = auth.get("http") if isinstance(auth.get("http"), dict) else {}
            if not http.get("url"):
                sink.add(Severity.ERROR, "hysteria2/auth-missing",
                         "auth.type is http but auth.http.url is missing.",
                         "auth.http.url", "Set the backend auth URL.")
            if http.get("insecure") is True:
                sink.add(Severity.WARN, "hysteria2/auth-http-insecure",
                         "auth.http.insecure disables TLS verification of "
                         "your auth backend, so credentials can be "
                         "intercepted on the way there.", "auth.http.insecure",
                         "Remove insecure and use a valid certificate.")
    masq = cfg.get("masquerade")
    if isinstance(masq, dict) and masq:
        mtype = str(masq.get("type", "")).lower()
        if mtype not in _HY2_MASQ_TYPES:
            sink.add(Severity.ERROR, "hysteria2/masquerade-type-unknown",
                     f"masquerade.type '{masq.get('type')}' is not one of "
                     "file/proxy/string.", "masquerade.type",
                     "Use proxy to mirror a real website (most convincing).")
        else:
            sub = masq.get(mtype) if isinstance(masq.get(mtype), dict) else {}
            needed = {"file": "dir", "proxy": "url", "string": "content"}[mtype]
            if not sub.get(needed):
                sink.add(Severity.ERROR, "hysteria2/masquerade-incomplete",
                         f"masquerade.type is {mtype} but "
                         f"masquerade.{mtype}.{needed} is missing, so "
                         "probers get an error instead of a believable site.",
                         f"masquerade.{mtype}",
                         f"Set masquerade.{mtype}.{needed}.")
            if mtype == "proxy" and sub.get("insecure") is True:
                sink.add(Severity.WARN, "hysteria2/masquerade-proxy-insecure",
                         "masquerade proxy insecure disables TLS verification "
                         "of the mirrored site.", "masquerade.proxy.insecure",
                         "Remove insecure unless the upstream cert is "
                         "self-signed on purpose.")
    stats = cfg.get("trafficStats")
    if isinstance(stats, dict) and stats.get("listen"):
        if _listen_public(stats.get("listen")) or not stats.get("secret"):
            sink.add(Severity.ERROR, "hysteria2/traffic-stats-exposed",
                     "trafficStats API is reachable beyond this device "
                     "and/or has no secret: anyone who can reach it can "
                     "see traffic stats and kick users.",
                     "trafficStats",
                     "Bind trafficStats.listen to 127.0.0.1 and set a "
                     "strong secret.")
    resolver = cfg.get("resolver")
    if isinstance(resolver, dict) and resolver:
        rtype = str(resolver.get("type", "")).lower()
        sub = resolver.get(rtype) if isinstance(resolver.get(rtype), dict) else {}
        if rtype in ("udp", "tcp"):
            host, _ = _host_port(sub.get("addr"))
            public = _is_public_listen(host) is True
            if public:
                sink.add(Severity.WARN, "hysteria2/resolver-plaintext",
                         f"Resolver type {rtype} to {sub.get('addr')} is "
                         "plaintext DNS: the server's lookups for client "
                         "destinations are visible and hijackable.",
                         "resolver",
                         "Use resolver type https or tls (DoH/DoT).")
        elif rtype in ("tls", "https") and sub.get("insecure") is True:
            sink.add(Severity.WARN, "hysteria2/resolver-insecure",
                     "Resolver insecure disables TLS verification of the "
                     "DNS server.", f"resolver.{rtype}.insecure",
                     "Remove insecure and set the correct sni.")
        elif rtype not in ("udp", "tcp", "tls", "https"):
            sink.add(Severity.WARN, "hysteria2/resolver-type-unknown",
                     f"resolver.type '{resolver.get('type')}' is not one "
                     "of udp/tcp/tls/https.", "resolver.type",
                     "Use https for encrypted DNS.")
    acl = cfg.get("acl")
    if isinstance(acl, dict) and acl:
        sources = [k for k in ("rules", "rulesFile", "file", "inline")
                   if acl.get(k)]
        if len(sources) > 1:
            sink.add(Severity.ERROR, "hysteria2/acl-multiple-sources",
                     f"acl sets {', '.join(sources)}; only one of "
                     "rules/rulesFile/file/inline may be used.", "acl",
                     "Keep one ACL source and delete the others.")
        outbound_names = {str(o.get("name")) for o in _dicts(cfg.get("outbounds"))
                          if o.get("name") is not None}
        targets = [(f"acl.rules[{i}]", _scalar_str(rule.get("outbound")))
                   for i, rule in enumerate(_dicts(acl.get("rules")))]
        inline = acl.get("inline")
        if isinstance(inline, list):
            for i, line in enumerate(inline):
                # Inline ACL syntax: outboundName(condition, ...) — the
                # leading identifier before "(" is the target outbound.
                m = re.match(r"\s*([A-Za-z0-9_-]+)\s*\(",
                             line if isinstance(line, str) else "")
                if m:
                    targets.append((f"acl.inline[{i}]", m.group(1)))
        for path, target in targets:
            if target and target not in outbound_names | {"direct", "reject"}:
                sink.add(Severity.ERROR, "hysteria2/acl-outbound-undefined",
                         f"ACL rule sends traffic to outbound '{target}', "
                         "which is not defined in outbounds.",
                         path,
                         "Define that outbound, or fix the name "
                         "(direct/reject are built in).")
    sniff = cfg.get("sniff")
    if isinstance(sniff, dict) and sniff.get("enable") is True \
            and sniff.get("rewriteDomain") is True:
        sink.add(Severity.INFO, "hysteria2/sniff-rewrite-domain",
                 "sniff.rewriteDomain rewrites requests that already carry "
                 "a domain name, based on DPI. It can change where "
                 "connections actually go.", "sniff.rewriteDomain",
                 "Leave rewriteDomain off unless ACL domain rules need it.")


def _hy2_client(sink: _Sink, cfg: dict) -> None:
    if not str(cfg.get("server", "")).strip():
        sink.add(Severity.ERROR, "hysteria2/client-no-server",
                 "Client config has no server address.", "server",
                 "Set server to your Hysteria2 server, e.g. example.com:443.")
    if _weak_secret(cfg.get("auth")):
        sink.add(Severity.WARN, "hysteria2/auth-weak",
                 "Client auth is missing, very short, or a placeholder; "
                 "it must match the server password exactly.", "auth",
                 "Copy the long random password from the server config.")
    tls = cfg.get("tls") if isinstance(cfg.get("tls"), dict) else {}
    if tls.get("insecure") is True:
        if tls.get("pinSHA256"):
            sink.add(Severity.INFO, "hysteria2/tls-insecure-pinned",
                     "tls.insecure is on but pinSHA256 pins the server "
                     "certificate fingerprint, which still blocks MITM. "
                     "Keep the pin updated when the cert changes.",
                     "tls.insecure",
                     "Prefer a real certificate; if self-signed, keep "
                     "pinSHA256 accurate.")
        else:
            sink.add(Severity.ERROR, "hysteria2/tls-insecure",
                     "tls.insecure disables certificate verification with "
                     "no pinSHA256: anyone on the path can impersonate "
                     "the server.", "tls.insecure",
                     "Remove insecure, or add pinSHA256 with the server "
                     "cert fingerprint.")
    for mode in ("socks5", "http"):
        sub = cfg.get(mode)
        if isinstance(sub, dict) and sub.get("listen"):
            if _listen_public(sub.get("listen")) and not (
                    sub.get("username") and sub.get("password")):
                sink.add(Severity.ERROR, "hysteria2/local-listen-exposed",
                         f"{mode} listens beyond this device with no "
                         "username/password: anyone on the network can "
                         "use your proxy.", f"{mode}.listen",
                         f"Bind {mode}.listen to 127.0.0.1, or set "
                         "username and password.")


def _hy2_common(sink: _Sink, cfg: dict) -> None:
    obfs = cfg.get("obfs")
    if isinstance(obfs, dict) and obfs:
        otype = str(obfs.get("type", "")).lower()
        if otype not in _HY2_OBFS_TYPES:
            sink.add(Severity.ERROR, "hysteria2/obfs-type-unknown",
                     f"obfs.type '{obfs.get('type')}' is not salamander "
                     "or gecko.", "obfs.type",
                     "Use salamander, or remove obfs entirely.")
        else:
            sub = obfs.get(otype) if isinstance(obfs.get(otype), dict) else {}
            if _weak_secret(sub.get("password")):
                sink.add(Severity.ERROR, "hysteria2/obfs-no-password",
                         f"obfs {otype} has no (or a placeholder) password; "
                         "client and server must share the same strong "
                         "obfs password or nothing connects.",
                         f"obfs.{otype}.password",
                         "Set a long random password, identical on both sides.")
            if otype == "gecko":
                lo, hi = sub.get("minPacketSize"), sub.get("maxPacketSize")
                if isinstance(lo, int) and isinstance(hi, int) and (
                        lo > hi or hi > 2048 or lo < 1):
                    sink.add(Severity.WARN, "hysteria2/obfs-gecko-packet-size",
                             "gecko packet sizes are inconsistent "
                             "(need 1 <= minPacketSize <= maxPacketSize "
                             "<= 2048).", "obfs.gecko",
                             "Use minPacketSize 512 and maxPacketSize 1200.")
        if isinstance(cfg.get("masquerade"), dict) and cfg.get("masquerade"):
            sink.add(Severity.INFO, "hysteria2/obfs-masquerade-conflict",
                     "Obfuscation is on and masquerade is set: with obfs "
                     "the port no longer speaks real QUIC/HTTP3, so the "
                     "masquerade site is unreachable and probers get "
                     "silence instead.", "masquerade",
                     "Use obfs OR masquerade, not both.")
    bandwidth = cfg.get("bandwidth")
    if isinstance(bandwidth, dict):
        for direction in ("up", "down"):
            if direction not in bandwidth:
                continue
            bps = _parse_bandwidth(bandwidth.get(direction))
            if bps is None:
                sink.add(Severity.WARN, "hysteria2/bandwidth-invalid",
                         f"bandwidth.{direction} "
                         f"'{bandwidth.get(direction)}' cannot be parsed "
                         "(use e.g. '100 mbps').", f"bandwidth.{direction}",
                         "Write it as a number plus unit: bps/kbps/mbps/gbps.")
            elif bps > 10 * 10**9:
                sink.add(Severity.WARN, "hysteria2/bandwidth-absurd",
                         f"bandwidth.{direction} is over 10 Gbps. Brutal "
                         "sends at the declared rate without backing off; "
                         "declaring more than the line supports causes "
                         "loss, instability and wasted data.",
                         f"bandwidth.{direction}",
                         "Declare at or below your real line speed.")
            elif 0 < bps < 10**5:
                sink.add(Severity.INFO, "hysteria2/bandwidth-tiny",
                         f"bandwidth.{direction} is under 100 kbps; Brutal "
                         "will cap this direction at that rate.",
                         f"bandwidth.{direction}",
                         "Check the unit — did you mean mbps?")
        if cfg.get("ignoreClientBandwidth") is True and (
                bandwidth.get("up") or bandwidth.get("down")):
            sink.add(Severity.INFO, "hysteria2/bandwidth-ignored",
                     "ignoreClientBandwidth is on, so Brutal is not used "
                     "and the server bandwidth limits have no effect "
                     "(they only apply to Brutal).", "ignoreClientBandwidth",
                     "Remove bandwidth, or turn ignoreClientBandwidth off "
                     "if you want Brutal with limits.")
    congestion = cfg.get("congestion")
    if isinstance(congestion, dict) and congestion.get("type"):
        if str(congestion["type"]).lower() not in ("bbr", "reno"):
            sink.add(Severity.WARN, "hysteria2/congestion-type-unknown",
                     f"congestion.type '{congestion['type']}' is not bbr "
                     "or reno.", "congestion.type",
                     "Use bbr (default) or reno.")
    quic = cfg.get("quic")
    if isinstance(quic, dict):
        for key in ("initStreamReceiveWindow", "maxStreamReceiveWindow",
                    "initConnReceiveWindow", "maxConnReceiveWindow"):
            value = quic.get(key)
            if isinstance(value, int) and (value < 65536 or value > 2**31):
                sink.add(Severity.WARN, "hysteria2/quic-window-absurd",
                         f"quic.{key}={value} is far outside sane range; "
                         "tiny windows throttle throughput, huge ones "
                         "waste memory. Defaults are 8MB/20MB.",
                         f"quic.{key}",
                         "Remove the quic section unless you measured a need.")
                break


# --------------------------------------------------------------------------- #
# TUIC engine (reference client/server JSON shapes)
# Client: {relay:{server,uuid,password,udp_relay_mode,
# congestion_control,alpn,zero_rtt_handshake,heartbeat,...},
# local:{server,...}}. Server: {server,users{uuid:password},
# certificate,private_key,congestion_control,alpn,zero_rtt_handshake,
# max_external_packet_size,...}. Congestion: cubic/new_reno/bbr
# (docs.rs tuic-client; mihomo TUIC page). udp_relay_mode: native/quic.
# --------------------------------------------------------------------------- #

_TUIC_CC = {"cubic", "new_reno", "bbr"}


def audit_tuic(config: Any) -> list[Finding]:
    sink = _Sink()
    if not isinstance(config, dict):
        sink.add(Severity.ERROR, "config/not-object",
                 "Top-level config is not a JSON object.",
                 hint="TUIC expects a single JSON object at the top level.")
        return _finish(sink)
    cfg = config
    try:
        relay = cfg.get("relay") if isinstance(cfg.get("relay"), dict) else None
        if relay is not None or "local" in cfg:
            _tuic_client(sink, cfg, relay or {})
        else:
            _tuic_server(sink, cfg)
    except Exception as exc:  # noqa: BLE001
        sink.add(Severity.ERROR, "config/check-failed",
                 f"Part of this config could not be checked "
                 f"({type(exc).__name__}); that section was skipped.",
                 hint="Validate against the TUIC client/server config "
                      "reference; please report this as a proxy-doctor bug.")
    return _finish(sink)


def _tuic_common(sink: _Sink, node: dict, base: str) -> None:
    cc = node.get("congestion_control", node.get("congestion-controller"))
    if cc is not None and str(cc).lower() not in _TUIC_CC:
        sink.add(Severity.WARN, "tuic/congestion-unknown",
                 f"congestion_control '{cc}' is not cubic, new_reno or "
                 "bbr; the core may reject it or fall back silently.",
                 f"{base}.congestion_control" if base else "congestion_control",
                 "Use bbr or cubic.")
    alpn = node.get("alpn")
    if alpn is None or alpn == []:
        sink.add(Severity.INFO, "tuic/alpn-missing",
                 "No alpn set. TUIC runs over HTTP/3-style QUIC; most "
                 "servers expect alpn [\"h3\"]. Empty means no ALPN is "
                 "offered, which some servers reject.",
                 f"{base}.alpn" if base else "alpn",
                 "Set alpn to [\"h3\"] unless your server says otherwise.")
    elif isinstance(alpn, list) and "h3" not in [str(a).lower() for a in alpn]:
        sink.add(Severity.WARN, "tuic/alpn-no-h3",
                 "alpn does not include h3; TUIC servers commonly require "
                 "HTTP/3 ALPN and may refuse the handshake.",
                 f"{base}.alpn" if base else "alpn",
                 "Add \"h3\" to alpn.")
    mode = node.get("udp_relay_mode", node.get("udp-relay-mode"))
    if mode is not None and str(mode).lower() not in ("native", "quic"):
        sink.add(Severity.WARN, "tuic/udp-relay-mode-unknown",
                 f"udp_relay_mode '{mode}' is not native or quic.",
                 f"{base}.udp_relay_mode" if base else "udp_relay_mode",
                 "Use native (faster) or quic (through strict middleboxes).")
    if node.get("zero_rtt_handshake") is True or node.get("reduce-rtt") is True:
        sink.add(Severity.WARN, "tuic/zero-rtt-replay",
                 "0-RTT handshake is on: it saves one round trip but early "
                 "data can be replayed by an attacker. TUIC docs "
                 "recommend leaving it off.",
                 f"{base}.zero_rtt_handshake" if base else "zero_rtt_handshake",
                 "Set zero_rtt_handshake to false.")
    heartbeat = node.get("heartbeat", node.get("heartbeat-interval"))
    if isinstance(heartbeat, (int, float)) and not isinstance(heartbeat, bool):
        # Reference client: seconds-ish duration; mihomo: milliseconds.
        if heartbeat <= 0 or heartbeat > 3600_000:
            sink.add(Severity.WARN, "tuic/heartbeat-absurd",
                     f"heartbeat {heartbeat} is outside any sane range; "
                     "too frequent wastes battery/data, too rare lets "
                     "NAT mappings die.", f"{base}.heartbeat" if base else "heartbeat",
                     "Use about 10s (reference client) / 10000 ms (mihomo).")
    for key in ("max_udp_relay_packet_size", "max-udp-relay-packet-size",
                "max_external_packet_size"):
        value = node.get(key)
        if isinstance(value, int) and not (512 <= value <= 65535):
            sink.add(Severity.WARN, "tuic/max-packet-absurd",
                     f"{key}={value} is outside 512-65535; typical values "
                     "are 1252-1500. Too small fragments everything, too "
                     "large invites drops.", f"{base}.{key}" if base else key,
                     "Use 1500, or 1252 on lossy/mobile networks.")
    if node.get("skip_cert_verify") is True or node.get("skip-cert-verify") is True \
            or node.get("insecure") is True:
        sink.add(Severity.ERROR, "tuic/tls-skip-verify",
                 "Certificate verification is skipped: anyone on the path "
                 "can impersonate the TUIC server (MITM).",
                 f"{base}.skip_cert_verify" if base else "skip_cert_verify",
                 "Remove skip_cert_verify and use a valid certificate.")


def _tuic_client(sink: _Sink, cfg: dict, relay: dict) -> None:
    if not str(relay.get("server", "")).strip():
        sink.add(Severity.ERROR, "tuic/server-missing",
                 "relay.server is missing: the client does not know where "
                 "the TUIC server is.", "relay.server",
                 "Set relay.server to host:port, e.g. example.com:443.")
    if relay.get("token") and (relay.get("uuid") or relay.get("password")):
        sink.add(Severity.WARN, "tuic/token-and-uuid",
                 "Both token (TUIC v4) and uuid/password (v5) are set; "
                 "they are mutually exclusive and the core may pick the "
                 "wrong one.", "relay",
                 "Keep only uuid+password for v5, or only token for v4.")
    if not relay.get("token"):
        if not relay.get("uuid"):
            sink.add(Severity.ERROR, "tuic/uuid-missing",
                     "relay.uuid is missing; TUIC v5 needs uuid+password.",
                     "relay.uuid", "Copy the UUID from the server users list.")
        elif not _valid_uuid(relay.get("uuid")):
            sink.add(Severity.ERROR, "tuic/uuid-malformed",
                     "relay.uuid is not a valid UUID; the server will "
                     "reject authentication.", "relay.uuid",
                     "Copy the UUID exactly from the server config.")
        if _weak_secret(relay.get("password")):
            sink.add(Severity.WARN, "tuic/password-weak",
                     "relay.password is missing, very short, or a "
                     "placeholder.", "relay.password",
                     "Use the long random password from the server config.")
    _tuic_common(sink, relay, "relay")
    local = cfg.get("local") if isinstance(cfg.get("local"), dict) else {}
    listen = local.get("server") or local.get("listen")
    if listen and _listen_public(listen) and not (
            local.get("username") and local.get("password")):
        sink.add(Severity.ERROR, "tuic/local-listen-exposed",
                 "Local SOCKS5 inbound listens beyond this device with no "
                 "username/password: anyone on the network can use your "
                 "proxy.", "local.server",
                 "Bind local.server to 127.0.0.1:1080, or set credentials.")


def _tuic_server(sink: _Sink, cfg: dict) -> None:
    listen = cfg.get("server") or cfg.get("listen")
    if listen:
        _, port = _host_port(listen)
        if port is not None and not (1 <= port <= 65535):
            sink.add(Severity.ERROR, "tuic/listen-port-invalid",
                     f"Listen port {port} is outside 1-65535.", "server",
                     "Use a UDP port between 1 and 65535 (443 is typical).")
    users = cfg.get("users")
    if not isinstance(users, dict) or not users:
        sink.add(Severity.ERROR, "tuic/users-empty",
                 "No users defined: nobody can authenticate (or worse, "
                 "the server may accept anyone depending on build).",
                 "users", "Add at least one \"uuid\": \"password\" entry.")
    else:
        for uuid_value, password in users.items():
            if not _valid_uuid(uuid_value):
                sink.add(Severity.ERROR, "tuic/uuid-malformed",
                         f"User key '{uuid_value}' is not a valid UUID.",
                         "users", "User keys must be UUIDs.")
            if _weak_secret(password):
                sink.add(Severity.WARN, "tuic/password-weak",
                         "A user password is very short or a placeholder.",
                         "users", "Give every user a long random password.")
    cert = cfg.get("certificate") or cfg.get("cert")
    key = cfg.get("private_key") or cfg.get("private-key") or cfg.get("key")
    tls = cfg.get("tls") if isinstance(cfg.get("tls"), dict) else {}
    cert = cert or tls.get("certificate")
    key = key or tls.get("private_key")
    if bool(cert) != bool(key):
        sink.add(Severity.ERROR, "tuic/cert-key-incomplete",
                 "Only one of certificate/private_key is set; both are "
                 "required for the TLS handshake.", "certificate",
                 "Set both certificate and private_key paths.")
    elif not cert and not tls.get("self_sign"):
        sink.add(Severity.WARN, "tuic/cert-missing",
                 "No certificate/private_key configured; TUIC needs a "
                 "TLS certificate clients can verify.",
                 "certificate",
                 "Point certificate/private_key at your cert files.")
    _tuic_common(sink, cfg, "")


# --------------------------------------------------------------------------- #
# WireGuard engine (wg-quick INI .conf)
# [Interface] PrivateKey/Address/DNS/MTU/ListenPort; [Peer] PublicKey/
# PresharedKey/AllowedIPs/Endpoint/PersistentKeepalive (wireguard.com
# quickstart + wg-quick man). Keys are 44-char base64 (32 bytes).
# --------------------------------------------------------------------------- #

_WG_CANON = {k.lower(): k for k in (
    "PrivateKey", "Address", "DNS", "MTU", "ListenPort", "FwMark", "Table",
    "PreUp", "PostUp", "PreDown", "PostDown", "SaveConfig", "PublicKey",
    "PresharedKey", "AllowedIPs", "Endpoint", "PersistentKeepalive")}


def parse_wireguard_ini(text: str) -> dict:
    """Parse wg-quick INI. Raises ValueError on malformed lines.

    Returns {"_wireguard": True, "Interface": {...}, "Peer": [{...}]}.
    Repeated keys (Address/AllowedIPs/DNS) accumulate comma-joined.
    """
    if not isinstance(text, str):
        raise ValueError("WireGuard input must be text")
    lines = text.splitlines()
    if len(lines) > 100_000:
        raise ValueError("WireGuard input too large")
    interface: dict[str, str] | None = None
    peers: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1].strip().lower()
            if name == "interface":
                if interface is not None:
                    raise ValueError("duplicate [Interface] section")
                interface = {}
                current = interface
            elif name == "peer":
                current = {}
                peers.append(current)
            else:
                raise ValueError(f"unknown section [{name}]")
            continue
        if current is None or "=" not in line:
            raise ValueError(f"malformed line: {line[:60]!r}")
        key, value = line.split("=", 1)
        key = _WG_CANON.get(key.strip().lower(), key.strip())
        value = value.strip()
        # Inline comments are not part of wg-quick values for our keys;
        # keep values verbatim except trailing comment on non-command keys.
        if key not in ("PreUp", "PostUp", "PreDown", "PostDown"):
            value = re.split(r"\s[#;]\s", value)[0].strip()
        if key in current and key in ("Address", "AllowedIPs", "DNS"):
            current[key] = current[key] + ", " + value
        else:
            current[key] = value
    if interface is None:
        raise ValueError("missing [Interface] section")
    return {"_wireguard": True, "Interface": interface, "Peer": peers}


def _wg_list(value: Any) -> list[str]:
    if not isinstance(value, str):
        return []
    return [p.strip() for p in value.split(",") if p.strip()]


def audit_wireguard(config: Any) -> list[Finding]:
    sink = _Sink()
    if not isinstance(config, dict):
        sink.add(Severity.ERROR, "config/not-object",
                 "WireGuard config could not be parsed as INI sections.",
                 hint="Expected [Interface] and [Peer] sections.")
        return _finish(sink)
    iface = config.get("Interface") if isinstance(
        config.get("Interface"), dict) else {}
    peers = config.get("Peer") if isinstance(config.get("Peer"), list) else []
    peers = [p for p in peers if isinstance(p, dict)]
    try:
        _wg_interface(sink, iface, peers)
        _wg_peers(sink, iface, peers)
    except Exception as exc:  # noqa: BLE001
        sink.add(Severity.ERROR, "config/check-failed",
                 f"Part of this config could not be checked "
                 f"({type(exc).__name__}); that section was skipped.",
                 hint="Validate with `wg-quick strip`; please report this "
                      "as a proxy-doctor bug.")
    return _finish(sink)


def _wg_interface(sink: _Sink, iface: dict, peers: list[dict]) -> None:
    if not iface:
        sink.add(Severity.ERROR, "wireguard/interface-missing",
                 "No [Interface] section: this device has no identity or "
                 "tunnel address.", "Interface",
                 "Add [Interface] with PrivateKey and Address.")
        return
    private = iface.get("PrivateKey")
    if not private:
        sink.add(Severity.ERROR, "wireguard/private-key-missing",
                 "[Interface] has no PrivateKey; WireGuard cannot "
                 "identify this device.", "Interface.PrivateKey",
                 "Generate one with `wg genkey` and keep it secret.")
    elif not _valid_wg_key(private):
        sink.add(Severity.ERROR, "wireguard/private-key-malformed",
                 "PrivateKey is not a valid WireGuard key (44-char "
                 "base64 encoding 32 bytes).", "Interface.PrivateKey",
                 "Regenerate with `wg genkey`; do not hand-edit keys.")
    addresses = _wg_list(iface.get("Address"))
    if not addresses:
        sink.add(Severity.WARN, "wireguard/address-missing",
                 "No Address in [Interface]: wg-quick needs a tunnel IP "
                 "for this device.", "Interface.Address",
                 "Add e.g. Address = 10.8.0.2/32 (and IPv6 if used).")
    for addr in addresses:
        try:
            ipaddress.ip_interface(addr)
        except ValueError:
            sink.add(Severity.ERROR, "wireguard/address-invalid",
                     f"Address '{addr}' is not a valid IP/prefix.",
                     "Interface.Address",
                     "Write it as IP/prefix, e.g. 10.8.0.2/32.")
    mtu = iface.get("MTU")
    if mtu is not None:
        try:
            mtu_i = int(str(mtu).strip())
            if mtu_i < 576 or mtu_i > 9000:
                sink.add(Severity.WARN, "wireguard/mtu-absurd",
                         f"MTU {mtu_i} is outside sane range; WireGuard "
                         "overhead is ~60-80 bytes, typical MTU is "
                         "1280-1420.", "Interface.MTU",
                         "Use 1420, or delete MTU to let wg-quick decide.")
        except ValueError:
            sink.add(Severity.WARN, "wireguard/mtu-absurd",
                     f"MTU '{mtu}' is not a number.", "Interface.MTU",
                     "Use 1420, or delete the MTU line.")
    listen_port = iface.get("ListenPort")
    if listen_port is not None:
        try:
            port_i = int(str(listen_port).strip())
            if not (1 <= port_i <= 65535):
                raise ValueError
        except ValueError:
            sink.add(Severity.ERROR, "wireguard/listen-port-invalid",
                     f"ListenPort '{listen_port}' is not a port in "
                     "1-65535.", "Interface.ListenPort",
                     "Use e.g. 51820, or delete it on clients.")
    # DNS handling depends on whether the tunnel is full-tunnel.
    all_allowed: list[ipaddress._BaseNetwork] = []
    for peer in peers:
        for item in _wg_list(peer.get("AllowedIPs")):
            try:
                all_allowed.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                pass
    full_v4 = any(n.version == 4 and n.prefixlen == 0 for n in all_allowed)
    dns_servers = _wg_list(iface.get("DNS"))
    if full_v4 and not dns_servers:
        sink.add(Severity.WARN, "wireguard/dns-missing-full-tunnel",
                 "Full tunnel (AllowedIPs 0.0.0.0/0) but no DNS in "
                 "[Interface]: queries may keep using the local network "
                 "resolver and leak.", "Interface.DNS",
                 "Add DNS = 1.1.1.1 (or your tunnel resolver).")
    for server in dns_servers:
        try:
            ip = ipaddress.ip_address(server)
        except ValueError:
            continue  # search domain, not a server
        if all_allowed and not any(ip in n for n in all_allowed
                                   if n.version == ip.version):
            sink.add(Severity.WARN, "wireguard/dns-outside-tunnel",
                     f"DNS server {server} is not inside any peer's "
                     "AllowedIPs, so queries to it bypass the tunnel "
                     "(plaintext DNS leak).", "Interface.DNS",
                     "Use a DNS server inside the tunnel ranges, or "
                     "widen AllowedIPs to include it.")


def _wg_peers(sink: _Sink, iface: dict, peers: list[dict]) -> None:
    if not peers:
        sink.add(Severity.ERROR, "wireguard/peer-missing",
                 "No [Peer] section: there is nobody to talk to.",
                 "Peer", "Add a [Peer] with PublicKey and AllowedIPs.")
        return
    seen_networks: list[tuple[int, ipaddress._BaseNetwork]] = []
    for i, peer in enumerate(peers):
        base = f"Peer[{i}]"
        public = peer.get("PublicKey")
        if not public:
            sink.add(Severity.ERROR, "wireguard/public-key-missing",
                     "Peer has no PublicKey; WireGuard cannot identify "
                     "the other side.", f"{base}.PublicKey",
                     "Paste the peer's public key (wg pubkey output).")
        elif not _valid_wg_key(public):
            sink.add(Severity.ERROR, "wireguard/public-key-malformed",
                     "PublicKey is not a valid WireGuard key (44-char "
                     "base64 encoding 32 bytes).", f"{base}.PublicKey",
                     "Copy it exactly from the peer; do not hand-edit.")
        psk = peer.get("PresharedKey")
        if psk and not _valid_wg_key(psk):
            sink.add(Severity.ERROR, "wireguard/preshared-key-malformed",
                     "PresharedKey is not a valid WireGuard key (44-char "
                     "base64). Both sides must use the identical key.",
                     f"{base}.PresharedKey",
                     "Generate with `wg genpsk` and share it securely.")
        allowed_raw = _wg_list(peer.get("AllowedIPs"))
        if not allowed_raw:
            sink.add(Severity.ERROR, "wireguard/allowed-ips-missing",
                     "Peer has no AllowedIPs: no traffic is routed to "
                     "this peer and nothing from it is accepted.",
                     f"{base}.AllowedIPs",
                     "Use 0.0.0.0/0, ::/0 for full tunnel, or the "
                     "peer's tunnel subnet for split tunnel.")
        networks: list[ipaddress._BaseNetwork] = []
        for item in allowed_raw:
            try:
                networks.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                sink.add(Severity.ERROR, "wireguard/allowed-ips-invalid",
                         f"AllowedIPs entry '{item}' is not a valid "
                         "IP range.", f"{base}.AllowedIPs",
                         "Write ranges as network/prefix, e.g. 10.8.0.0/24.")
        has_v4_full = any(n.version == 4 and n.prefixlen == 0 for n in networks)
        has_v6_full = any(n.version == 6 and n.prefixlen == 0 for n in networks)
        if has_v4_full and not has_v6_full:
            sink.add(Severity.WARN, "wireguard/ipv6-leak",
                     "AllowedIPs has 0.0.0.0/0 (all IPv4) but no ::/0: "
                     "IPv6 traffic bypasses the tunnel and leaks your "
                     "real address.", f"{base}.AllowedIPs",
                     "Add ::/0 for a real full tunnel.")
        if has_v6_full and not has_v4_full:
            sink.add(Severity.WARN, "wireguard/ipv4-leak",
                     "AllowedIPs has ::/0 (all IPv6) but no 0.0.0.0/0: "
                     "IPv4 traffic bypasses the tunnel.",
                     f"{base}.AllowedIPs",
                     "Add 0.0.0.0/0 for a real full tunnel.")
        for net in networks:
            for j, other in seen_networks:
                if net.version == other.version and net.overlaps(other):
                    sink.add(Severity.WARN, "wireguard/allowed-ips-overlap",
                             f"AllowedIPs {net} overlaps Peer[{j}]'s "
                             f"{other}: WireGuard cryptokey routing sends "
                             "matching traffic to only one peer, so the "
                             "other peer silently loses it.",
                             f"{base}.AllowedIPs",
                             "Give each peer disjoint AllowedIPs ranges.")
                    break
            seen_networks.append((i, net))
        endpoint = peer.get("Endpoint")
        if not endpoint:
            if not iface.get("ListenPort"):
                sink.add(Severity.WARN, "wireguard/endpoint-missing",
                         "Peer has no Endpoint and [Interface] has no "
                         "ListenPort: neither side can initiate, so the "
                         "tunnel will never connect.", f"{base}.Endpoint",
                         "Add Endpoint = host:port on the client side "
                         "(servers may omit it).")
        else:
            host, port = _host_port(endpoint)
            if not host or port is None or not (1 <= port <= 65535):
                sink.add(Severity.ERROR, "wireguard/endpoint-invalid",
                         f"Endpoint '{endpoint}' is not host:port with a "
                         "valid port.", f"{base}.Endpoint",
                         "Write it as example.com:51820 or [v6]:51820.")
        keepalive = peer.get("PersistentKeepalive")
        if keepalive is not None:
            try:
                ka = int(str(keepalive).strip())
                if ka < 0 or ka > 3600 or (0 < ka < 5):
                    sink.add(Severity.WARN, "wireguard/keepalive-absurd",
                             f"PersistentKeepalive {ka}s is unusual: "
                             "typical is 25s behind NAT, 0/off on servers. "
                             "Very small values waste battery/data.",
                             f"{base}.PersistentKeepalive",
                             "Use 25 on NATed clients, omit on servers.")
            except ValueError:
                sink.add(Severity.WARN, "wireguard/keepalive-absurd",
                         f"PersistentKeepalive '{keepalive}' is not a "
                         "number of seconds.", f"{base}.PersistentKeepalive",
                         "Use 25, or delete the line.")
