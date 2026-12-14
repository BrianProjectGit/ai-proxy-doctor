"""Multi-core support: core detection, Xray checks, mihomo checks.

proxy-doctor audits configs for several proxy cores with one engine per
core and a shared Finding/output layer:

* sing-box  -- checks.py (the original engine)
* xray      -- this module (JSON, like sing-box)
* mihomo    -- this module (YAML; Clash.Meta)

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

CORES = ("sing-box", "mihomo", "xray")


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
