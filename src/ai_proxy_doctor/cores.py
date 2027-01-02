"""Multi-core support: core detection, Xray checks, mihomo checks.

ai-proxy-doctor audits configs for several proxy cores with one engine per
core and a shared Finding/output layer:

* sing-box  -- checks.py (the original engine)
* xray      -- this module (JSON, like sing-box)
* mihomo    -- this module (YAML; Clash.Meta)
* hysteria2 -- this module (YAML; official client/server)
* tuic      -- this module (JSON; reference client/server shapes)
* wireguard -- this module (INI .conf; wg-quick)
* shadowsocks / v2ray -- shadowsocks.py (JSON)

Mihomo configs are YAML and ai-proxy-doctor is zero-dependency, so this
module carries a deliberately small YAML subset parser: indentation
maps/lists, scalars, quoted strings, flow lists/maps, comments,
block scalars, anchors/aliases/merge keys. It is not a general YAML
implementation: features it cannot read exactly as Go yaml.v3 would
(tags, explicit keys, multi-line plain/quoted/flow scalars, YAML 1.1
boolean words) raise ValueError instead of being silently misparsed
into a divergent view; see parse_yaml_subset. It must never crash:
malformed input raises ValueError, which the CLI turns into exit 2.
The parser is fuzz-tested (tests/test_multicore.py) and adversarially
tested against documented YAML behaviour (tests/test_yaml_strict.py).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .cidr_literal import is_mapped, parse_prefix_literal
from .determinism import (decode_b64_strict, is_ascii_digits,
                          is_link_local_ip,
                          is_loopback_ip, is_private_ip)
from .domain_pattern_literal import domain_pattern_error
from .regex_literal import regex_error
from .checks import (Finding, Severity, _clean, _dicts, _enrich,
                     _scalar_str, is_server_config, redacted_value)
from .mihomo_fields import (CHECK_DEFS, LISTENER_TYPES, PROXY_TYPES,
                            RULE_TYPES, SPECS, SS_CIPHERS,
                            SS_STREAM_CIPHERS, SSR_CIPHERS, TOP_LEVEL_KEYS)

CORES = ("sing-box", "mihomo", "xray", "hysteria2", "tuic", "wireguard",
         "shadowsocks", "v2ray", "quantumultx", "surge", "loon",
         "shadowrocket", "stash", "egern")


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
    if isinstance(config, dict) and config.get("_quantumultx"):
        return "quantumultx"
    if isinstance(config, dict) and config.get("_client") in (
            "surge", "loon", "shadowrocket"):
        return str(config["_client"])
    if isinstance(config, dict):
        from .native_clients import looks_like_egern
        if looks_like_egern(config):
            return "egern"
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
    from .shadowsocks import looks_like_shadowsocks, looks_like_v2ray
    if looks_like_shadowsocks(config):
        return "shadowsocks"
    for section in ("inbounds", "outbounds"):
        for item in _dicts(config.get(section)):
            if isinstance(item.get("protocol"), str):
                # Ambiguous VMess/VLESS shapes are Xray; only strong
                # V2Ray markers (mtproto, legacy detour/singular keys,
                # QUIC transport, alterId > 0) detect as v2ray.
                return "v2ray" if looks_like_v2ray(config) else "xray"
    if looks_like_v2ray(config):
        return "v2ray"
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
    r"proxy-providers|rule-providers|tun|dns|rules)[ \t\n\r\f\v]*:", re.M)


def looks_like_mihomo_yaml(text: str) -> bool:
    """Heuristic for unparsed text: top-level mihomo keys, not JSON."""
    stripped = text.lstrip("﻿ \t\r\n")
    if stripped.startswith("{"):
        return False
    return bool(_YAML_CORE_HINT.search(text))


_HY2_YAML_HINT = re.compile(
    r"^(masquerade|trafficStats|ignoreClientBandwidth|obfs|acme|listen|"
    r"bandwidth|socks5|fastOpen)[ \t\n\r\f\v]*:", re.M)


def looks_like_hysteria2_yaml(text: str) -> bool:
    stripped = text.lstrip("﻿ \t\r\n")
    if stripped.startswith("{"):
        return False
    if _HY2_YAML_HINT.search(text):
        # mihomo also has bandwidth-like keys rarely; its unique keys win.
        return not _YAML_CORE_HINT.search(text)
    return bool(re.search(r"^auth[ \t\n\r\f\v]*:[ \t\n\r\f\v]*\n[ \t\n\r\f\v]+type[ \t\n\r\f\v]*:[ \t\n\r\f\v]*"
                          r"(password|userpass|http|command)[ \t\n\r\f\v]*$", text, re.M))


def looks_like_wireguard_ini(text: str) -> bool:
    return bool(re.search(r"^[ \t\n\r\f\v]*\[Interface\][ \t\n\r\f\v]*$", text, re.M | re.I)) \
        and bool(re.search(r"^[ \t\n\r\f\v]*(PrivateKey|Address|ListenPort)[ \t\n\r\f\v]*=",
                           text, re.M | re.I))


# --------------------------------------------------------------------------- #
# Minimal YAML subset parser (mihomo configs)
# --------------------------------------------------------------------------- #

_MAX_YAML_LINES = 100_000
_MAX_YAML_DEPTH = 32
# Total nodes materialised by alias expansion. Without a size budget
# (not just an expansion count) nested anchors deep-copy exponentially
# (YAML bomb): 9 aliases per level, 7 levels, hangs the auditor.
_MAX_YAML_EXPANSION_NODES = 100_000


# A quote only opens a quoted scalar where a scalar can start: at the
# start of the (sub)line or after a mapping/flow indicator.  An
# apostrophe inside a plain scalar (``it's``, ``dogs'``) or a quote in
# the middle of one (``say "hi``) must not flip the scanner into
# quoted mode -- that was a silent divergence: the trailing comment
# was kept as part of the value (audit 2026-12-15, Task B).
_QUOTE_START_PREV = ":[{,-?"


def _quote_opens(line: str, i: int) -> bool:
    j = i - 1
    while j >= 0 and line[j] in " \t":
        j -= 1
    if j < 0:
        return True
    if line[j] not in _QUOTE_START_PREV:
        return False
    # ``-``/``?`` only introduce a scalar when followed by a space
    # (``- "x"``), not when glued to it (``-"x"`` is a plain scalar).
    if line[j] in "-?" and j + 1 < i and line[j + 1] not in " \t":
        return False
    return True


def _strip_comment(line: str) -> str:
    in_s = in_d = False
    i = 0
    while i < len(line):
        ch = line[i]
        if in_s:
            if ch == "'":
                if line[i + 1:i + 2] == "'":  # '' is an escaped quote
                    i += 2
                    continue
                in_s = False
        elif in_d:
            if ch == "\\":
                i += 2  # escaped char (incl. \") never closes
                continue
            if ch == '"':
                in_d = False
        elif ch in "'\"" and _quote_opens(line, i):
            if ch == "'":
                in_s = True
            else:
                in_d = True
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
        i += 1
    return line.rstrip()


_YAML_ESCAPES = {
    "0": "\0", "a": "\a", "b": "\b", "t": "\t", "\t": "\t",
    "n": "\n", "v": "\v", "f": "\f", "r": "\r", "e": "\x1b",
    " ": " ", '"': '"', "/": "/", "\\": "\\", "N": "\x85",
    "_": "\xa0", "L": "\u2028", "P": "\u2029",
}


def _parse_quoted(token: str) -> tuple[str, int]:
    """Parse a quoted scalar at token[0]; return (value, end_index).

    Raises ValueError on unterminated scalars and unknown escapes:
    the core rejects those too, so guessing a value would diverge.
    """
    quote = token[0]
    out: list[str] = []
    i = 1
    while i < len(token):
        ch = token[i]
        if quote == "'":
            if ch == "'":
                if token[i + 1:i + 2] == "'":
                    out.append("'")
                    i += 2
                    continue
                return "".join(out), i + 1
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            return "".join(out), i + 1
        if ch == "\\":
            esc = token[i + 1:i + 2]
            if esc in _YAML_ESCAPES:
                out.append(_YAML_ESCAPES[esc])
                i += 2
                continue
            if esc in ("x", "u", "U"):
                width = {"x": 2, "u": 4, "U": 8}[esc]
                digits = token[i + 2:i + 2 + width]
                if len(digits) != width or not all(
                        c in "0123456789abcdefABCDEF" for c in digits):
                    raise ValueError(
                        "invalid YAML escape sequence in "
                        "double-quoted scalar")
                out.append(chr(int(digits, 16)))
                i += 2 + width
                continue
            raise ValueError(
                "unsupported YAML escape sequence in "
                "double-quoted scalar; refusing to guess its value")
        out.append(ch)
        i += 1
    raise ValueError(
        "unterminated quoted YAML scalar (multi-line quoted scalars "
        "are not supported by the subset parser); refusing to audit "
        "a divergent view")


# YAML 1.1 boolean words.  Go yaml.v3 (mihomo/hysteria2) decodes
# these as booleans only into a typed bool field and as strings
# elsewhere, so a schema-less parser cannot know which the core saw:
# ``allow-lan: yes`` is true to the core, ``name: yes`` is "yes".
# Keeping them as strings silently missed security switches, and
# resolving them as booleans would corrupt string fields, so the
# subset parser rejects them explicitly (quote it, or use
# true/false).  Keys are not affected: mapping keys in the cores we
# audit are strings.
# Single-letter y/n are excluded: they are plausible node names
# (``name: n``) and yaml.v3's typed-bool acceptance of them is the
# documented residual divergence; a bool field set to y/n still
# surfaces as a type warning from the field checks.
_YAML_11_BOOLS = {
    "yes", "no", "on", "off",
    "Yes", "YES", "No", "NO", "On", "ON", "Off", "OFF",
}

_ANCHOR_NAME_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _validate_plain(token: str, *, flow: bool = False) -> None:
    """Reject plain scalars the core would reject (or read otherwise).

    Only the silent-divergence cases: indicator-led scalars that are
    not plain at all, ``: `` inside a block plain scalar (a second
    mapping value), and unterminated flow collections.
    """
    if not token:
        return
    first = token[0]
    if first in "@`":
        raise ValueError(
            f"YAML plain scalar may not start with {first!r} "
            "(reserved indicator); the core rejects this")
    if first in "&*":
        # Anchors/aliases are handled by callers; reaching here means
        # a malformed one (``& foo``, ``*foo bar``, ``&x.y`` -- Go's
        # scanner only allows [A-Za-z0-9_-] in anchor names).
        raise ValueError(
            "unsupported YAML anchor/alias form; anchor names must "
            "match [A-Za-z0-9_-]+ and stand alone as the value")
    if first in "|>" and not flow:
        raise ValueError(
            "unsupported YAML block scalar header; refusing to "
            "audit a divergent view")
    if token.startswith(("? ", ": ")) or token in ("?", ":"):
        raise ValueError(
            "unsupported YAML explicit key / mapping value "
            "indicator; refusing to audit a divergent view")
    if first in "[{":
        # A flow collection that does not close on this line is a
        # multi-line flow collection (or invalid): never a string.
        raise ValueError(
            "unterminated YAML flow collection (multi-line flow "
            "collections are not supported by the subset parser); "
            "refusing to audit a divergent view")
    if first == "%":
        raise ValueError(
            "YAML plain scalar may not start with '%' (directive "
            "indicator); quote the value if it is meant as text")
    if not flow and token.endswith(":"):
        raise ValueError(
            "invalid YAML plain scalar ending with ':'; quote "
            "the value if it is meant as text")
    if not flow and ": " in token:
        raise ValueError(
            "invalid YAML plain scalar containing ': ' (a second "
            "mapping value); quote the value if it is meant as text")


def _scalar(token: str, _depth: int = 0, _resolve_alias=None,
            _flow: bool = False) -> Any:
    token = token.strip()
    if token.startswith("!"):
        # Tags (!!str, !custom) change how the core reads the value;
        # silently keeping them as plain strings would diverge.
        raise ValueError(
            "YAML tags are not supported by the subset parser; "
            "refusing to audit a possibly divergent view")
    if _resolve_alias is not None and token.startswith("*") \
            and _ANCHOR_NAME_RE.match(token[1:]):
        resolved = _resolve_alias(token)
        if resolved is not _UNRESOLVED:
            return resolved
        # Unresolved alias: deliberate, documented leniency -- the
        # core would reject the file, but checks skip '*name' values
        # so the rest of the config can still be audited.
        return token
    if token == "" or token in ("~", "null", "Null", "NULL"):
        return None
    if token in ("true", "True", "TRUE"):
        return True
    if token in ("false", "False", "FALSE"):
        return False
    if token in _YAML_11_BOOLS:
        raise ValueError(
            f"ambiguous YAML 1.1 boolean {token!r}: Go yaml.v3 reads "
            "it as a boolean in a bool field and as text elsewhere, "
            "so the subset parser cannot tell which the core saw; "
            "write true/false, or quote it if it is text")
    if token[:1] in ("'", '"'):
        value, end = _parse_quoted(token)
        if token[end:].strip():
            raise ValueError(
                "invalid YAML: characters after a quoted scalar; "
                "the core rejects this")
        return value
    if token.startswith(("[", "{")) and token.endswith(("]", "}")) \
            and _flow_balanced(token):
        if _depth > _MAX_YAML_DEPTH:
            raise ValueError("YAML flow collection nested too deeply")
        # One linear scan: reject pathological nesting before the
        # recursive split rescans the token at every level.
        depth = peak = 0
        for ch in token:
            if ch in "[{":
                depth += 1
                peak = max(peak, depth)
            elif ch in "]}":
                depth -= 1
        if peak > _MAX_YAML_DEPTH:
            raise ValueError("YAML flow collection nested too deeply")
    if token.startswith("[") and token.endswith("]") \
            and _flow_balanced(token):
        inner = token[1:-1].strip()
        if not inner:
            return []
        parts = _split_flow(inner)
        if any(not part.strip() for part in parts):
            raise ValueError(
                "invalid YAML flow sequence with an empty entry; "
                "the core rejects this")
        if any(part.strip().startswith("&") for part in parts):
            raise ValueError(
                "unsupported YAML: anchor inside flow sequence; "
                "refusing to audit a divergent view")
        return [_flow_entry(part, _depth, _resolve_alias)
                for part in parts]
    if token.startswith("{") and token.endswith("}") \
            and _flow_balanced(token):
        inner = token[1:-1].strip()
        out: dict[str, Any] = {}
        if inner:
            for part in _split_flow(inner):
                part = part.strip()
                if not part:
                    raise ValueError(
                        "invalid YAML flow mapping with an empty "
                        "entry; the core rejects this")
                if part.startswith(("<<", "&", "?")) or \
                        ": &" in part or ": <<" in part:
                    raise ValueError(
                        "unsupported YAML: merge/anchor/explicit "
                        "key inside flow mapping; refusing to "
                        "audit a divergent view")
                key, value = _flow_pair(part, _depth, _resolve_alias)
                if key in out:
                    raise ValueError(
                        f"duplicate YAML key {key[:40]!r}")
                out[key] = value
        return out
    _validate_plain(token, flow=_flow)
    # YAML core-schema typing (Go yaml.v3 / mihomo): hex/binary/
    # 0o/legacy-octal ints, .inf/.nan; plain inf/nan stay strings.
    # Base-60 (1:20) and timestamps stay strings, matching yaml.v3
    # generic decoding (its README: no base-60 support).
    low = token.lower()
    if low in (".inf", "+.inf"):
        return float("inf")
    if low == "-.inf":
        return float("-inf")
    if low == ".nan":
        return float("nan")
    # Underscores are digit separators only *between* digits, and
    # digits are ASCII: "_100", "100_", "1__2", "+_1" and fullwidth
    # or Arabic-Indic digits are plain strings to Go yaml.v3 (a
    # node named "_100" must not become the integer 100).  Python's
    # int()/float() accept all of those, so gate on the token shape
    # first and only then strip separators.
    cleaned = token.replace("_", "")
    _d = r"[0-9](?:_?[0-9])*"
    try:
        if re.fullmatch(r"[-+]?0x[0-9a-fA-F](?:_?[0-9a-fA-F])*",
                        token):
            return int(cleaned, 16)
        if re.fullmatch(r"[-+]?0b[01](?:_?[01])*", token):
            return int(cleaned, 2)
        if re.fullmatch(r"[-+]?0o[0-7](?:_?[0-7])*", token):
            return int(cleaned, 8)
        if re.fullmatch(r"[-+]?0[0-7](?:_?[0-7])*", token):
            return int(cleaned, 8)
        if re.fullmatch(rf"[-+]?{_d}", token):
            return int(cleaned, 10)
    except ValueError:
        # Absurdly long digit strings exceed Python's int limit;
        # keep the token as text rather than crashing the audit.
        return token
    if re.fullmatch(
            rf"[-+]?(\.{_d}|{_d}(?:\.(?:{_d})?)?)"
            rf"([eE][-+]?{_d})?", token) and any(
            c in token for c in ".eE"):
        value = float(cleaned)
        if value in (float("inf"), float("-inf")):
            # Overflow: a hex token like a REALITY short-id
            # (12345678e9012345) resembles scientific notation.
            # Go yaml.v3 decoding into a string field (mihomo
            # short-id) keeps the original text, so return the
            # token as a string instead of crashing the audit;
            # type checks flag it where a number is required.
            return token
        return value
    return token


def _flow_balanced(token: str) -> bool:
    """True when the opening bracket closes exactly at the end."""
    depth = 0
    in_s = in_d = False
    i = 0
    while i < len(token):
        ch = token[i]
        if in_s:
            if ch == "'":
                if token[i + 1:i + 2] == "'":
                    i += 2
                    continue
                in_s = False
        elif in_d:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_d = False
        elif ch in "'\"" and _quote_opens(token, i):
            if ch == "'":
                in_s = True
            else:
                in_d = True
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
            if depth == 0:
                return i == len(token) - 1
            if depth < 0:
                return False
        i += 1
    return False


def _flow_pair(part: str, depth: int, resolve_alias) -> tuple[str, Any]:
    """One flow-mapping entry -> (key, value).

    ``{x}`` and ``{x:}`` map x to null; ``{x:1}`` is the plain
    scalar key ``x:1`` with a null value (a colon glued to plain
    text is part of the scalar in flow context); ``{"x":1}`` is a
    pair because a quoted key ends before the colon.  Dropping
    entries without ``': '`` silently lost keys (Task B).
    """
    if part[:1] in ("'", '"'):
        key, end = _parse_quoted(part)
        rest = part[end:].strip()
        if not rest:
            return key, None
        if rest.startswith(":"):
            return key, _scalar(rest[1:], depth + 1, resolve_alias,
                                _flow=True)
        raise ValueError(
            "invalid YAML flow mapping entry; the core rejects this")
    # Find a ': ' / trailing ':' separator outside nested flow/quotes.
    nest = 0
    in_s = in_d = False
    i = 0
    while i < len(part):
        ch = part[i]
        if in_s:
            if ch == "'":
                if part[i + 1:i + 2] == "'":
                    i += 2
                    continue
                in_s = False
        elif in_d:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_d = False
        elif ch in "'\"" and _quote_opens(part, i):
            if ch == "'":
                in_s = True
            else:
                in_d = True
        elif ch in "[{":
            nest += 1
        elif ch in "]}":
            nest -= 1
        elif ch == ":" and nest == 0 and (
                i == len(part) - 1 or part[i + 1] in " \t"):
            raw_key = part[:i].strip()
            if not raw_key:
                raise ValueError(
                    "invalid YAML flow mapping with an empty key; "
                    "the core rejects this")
            if raw_key[:1] in ("&", "*"):
                raise ValueError(
                    "unsupported YAML anchored/alias flow mapping "
                    "key; refusing to audit a divergent view")
            # Mapping keys in the audited cores are strings: keep
            # the plain token verbatim (``{yes: 1}`` key is "yes",
            # ``{true: 1}`` key is "true", not True).
            return raw_key, _scalar(part[i + 1:], depth + 1,
                                    resolve_alias, _flow=True)
        i += 1
    if not part:
        raise ValueError("invalid empty YAML flow mapping entry")
    if part[:1] in ("&", "*"):
        raise ValueError(
            "unsupported YAML anchored/alias flow mapping key; "
            "refusing to audit a divergent view")
    return part, None


def _flow_entry(part: str, depth: int, resolve_alias) -> Any:
    """One flow-sequence entry; ``[x: 1]`` is a one-pair mapping."""
    stripped = part.strip()
    if not stripped:
        return None  # [,] / [a,,b]: empty entry is null in YAML
    if stripped[:1] not in "[{'\"":
        # Plain entry containing ': ' at top level is a single-pair
        # mapping, not a string.
        nest = 0
        for i, ch in enumerate(stripped):
            if ch in "[{":
                nest += 1
            elif ch in "]}":
                nest -= 1
            elif ch == ":" and nest == 0 and (
                    i == len(stripped) - 1
                    or stripped[i + 1] in " \t"):
                key, value = _flow_pair(stripped, depth, resolve_alias)
                return {key: value}
    return _scalar(part, depth + 1, resolve_alias, _flow=True)


def _split_flow(inner: str) -> list[str]:
    parts, depth, in_s, in_d, cur = [], 0, False, False, []
    i = 0
    while i < len(inner):
        ch = inner[i]
        if in_s:
            cur.append(ch)
            if ch == "'":
                if inner[i + 1:i + 2] == "'":
                    cur.append("'")
                    i += 2
                    continue
                in_s = False
        elif in_d:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(inner):
                cur.append(inner[i + 1])
                i += 2
                continue
            if ch == '"':
                in_d = False
        elif ch in "'\"" and _quote_opens(inner, i):
            if ch == "'":
                in_s = True
            else:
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
        i += 1
    if cur:
        parts.append("".join(cur))
    return parts


# Block scalar header as a mapping/sequence value: ``key: |``,
# ``- >-``, ``key: &anchor |2+`` ...  Chomping (+/-) and the indent
# indicator (1-9) may appear in either order.
_BLOCK_HEADER_RE = re.compile(
    r"^(?:&([A-Za-z0-9_-]+)[ \t\n\r\f\v]+)?([|>])(?:([+-])([0-9])?|([0-9])([+-])?)?$")


def _block_header(rest: str):
    """(anchor, style, chomp, indent_digit) or None."""
    m = _BLOCK_HEADER_RE.match(rest.strip())
    if not m:
        return None
    anchor, style, chomp_a, digit_a, digit_b, chomp_b = m.groups()
    return (anchor, style, chomp_a or chomp_b or "",
            int(digit_a or digit_b) if (digit_a or digit_b) else None)


def _render_block_scalar(raw_lines: list[str], parent_indent: int,
                         style: str, chomp: str,
                         indent_digit: int | None,
                         final_break: bool = True) -> str:
    """Render block scalar content lines with YAML semantics.

    ``raw_lines`` are verbatim source lines (comments and blank
    lines are content here, unlike everywhere else).  The content
    indent comes from the first non-blank line, or from the explicit
    indent indicator relative to the parent node.  A non-blank line
    dedented below the content indent but still inside the parent is
    invalid YAML and raises instead of being silently re-indented.
    """
    first = next((ln for ln in raw_lines if ln.strip()), None)
    if first is None:
        # All-blank block: blank lines are leading/trailing empties;
        # only keep-chomping preserves them.
        return "\n" * len(raw_lines) if chomp == "+" else ""
    if indent_digit is not None:
        block_indent = parent_indent + indent_digit
    else:
        block_indent = len(first) - len(first.lstrip(" "))
    body: list[str] = []
    for ln in raw_lines:
        if not ln.strip():
            body.append("")
            continue
        indent = len(ln) - len(ln.lstrip(" "))
        if indent < block_indent:
            raise ValueError(
                "invalid YAML block scalar: line dedented below "
                "the block indent; the core rejects this")
        body.append(ln[block_indent:])
    # Trailing blank lines are subject to chomping, not content.
    trailing = 0
    while body and body[-1] == "":
        body.pop()
        trailing += 1
    if style == "|":
        text = "\n".join(body)
    else:  # folded: single newlines become spaces, blank lines and
        # more-indented lines keep their line breaks.
        out: list[str] = []
        for idx, ln in enumerate(body):
            if idx == 0:
                out.append(ln)
                continue
            prev = body[idx - 1]
            if ln and prev and not ln.startswith(" ") \
                    and not prev.startswith(" "):
                out.append(" " + ln)
            elif ln == "" and prev != "":
                # First blank line of a run is the paragraph break
                # itself; further blanks add one newline each.
                out.append("")
            else:
                out.append("\n" + ln)
        text = "".join(out)
    if chomp == "-":
        return text
    if chomp == "+":
        return text + ("\n" if final_break else "") \
            + "\n" * trailing
    return text + "\n" if body and final_break else text


_UNRESOLVED = object()


def _node_count(value: Any, cap: int) -> int:
    count, stack = 0, [value]
    while stack:
        count += 1
        if count > cap:
            return count
        item = stack.pop()
        if isinstance(item, str):
            count += len(item) // 64
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return count


def _find_key_colon(s: str) -> int | None:
    """Index of the mapping colon in a block line, or None.

    A plain key may contain colons not followed by a space
    (``a:b: 1`` is the key ``a:b``; ``http://x`` alone is a scalar).
    Flow collections are values, not map lines.
    """
    if s.startswith(("{", "[")):
        return None
    if s[:1] in ("'", '"'):
        try:
            _value, end = _parse_quoted(s)
        except ValueError:
            return None
        if end < len(s) and s[end] == ":" and (
                end == len(s) - 1 or s[end + 1] in " \t"):
            return end
        return None
    for i, ch in enumerate(s):
        if ch == ":" and (i == len(s) - 1 or s[i + 1] in " \t"):
            return i if i > 0 else None
    return None


def parse_yaml_subset(text: str) -> Any:
    """Parse the YAML subset used by mihomo configs. Raises ValueError.

    Supports indentation maps/lists (including `- key: value` list
    items with following indented keys), scalars, flow collections,
    comments, and block scalars (| > with chomping/indent
    indicators; comment and blank lines inside them are content).
    Anchors, aliases (block and flow) and merge keys (<<, map or
    sequence) are resolved under a total expansion-size budget;
    unresolved aliases stay as plain '*name' scalars so checks can
    skip them instead of guessing (the core would reject the file;
    this leniency is deliberate and documented).  Scalar typing
    follows Go yaml.v3 generic decoding, except YAML 1.1 boolean
    words (yes/no/on/off) which yaml.v3 resolves by target type
    and are therefore rejected as ambiguous.  Unsupported YAML
    features (tags, explicit keys, anchored/alias keys, multi-line
    plain/quoted/flow scalars, multiple documents, directives, tab
    indentation) raise ValueError rather than being silently
    misparsed into a view the core would not share.
    """
    if not isinstance(text, str):
        raise ValueError("YAML input must be text")
    if text.startswith("\ufeff"):
        text = text[1:]
    raw_lines = text.splitlines()
    if len(raw_lines) > _MAX_YAML_LINES:
        raise ValueError("YAML input too large")
    # (indent, content, raw_block_line) -- raw_block_line is set only
    # for verbatim block-scalar content lines.
    lines: list[tuple[int, str, str | None]] = []
    seen_content = False
    doc_ended = False
    block_parent: int | None = None
    for raw in raw_lines:
        if block_parent is not None:
            indent = len(raw) - len(raw.lstrip(" "))
            if not raw.strip() or indent > block_parent:
                lines.append((indent, "", raw))
                continue
            block_parent = None  # dedent ends the block scalar
        leading = raw[:len(raw) - len(raw.lstrip())]
        if "\t" in leading and raw.strip():
            raise ValueError(
                "YAML tab indentation is not allowed (the core "
                "rejects it); indent with spaces")
        stripped = _strip_comment(raw)
        content = stripped.strip()
        if content == "..." or content.startswith("... "):
            if content != "...":
                raise ValueError(
                    "multiple YAML documents: content after the "
                    "document-end marker; refusing to audit a "
                    "merged or truncated view")
            if doc_ended:
                raise ValueError(
                    "multiple YAML documents: refusing to audit a "
                    "merged or truncated view")
            doc_ended = True
            continue
        if content == "---" or content.startswith("--- "):
            if seen_content or doc_ended:
                raise ValueError(
                    "multiple YAML documents: only the first would "
                    "be read by the core; refusing to audit a merged "
                    "or truncated view")
            seen_content = True
            content = content[3:].strip()
            if not content:
                seen_content = False
                continue
            stripped = content
        if not content:
            continue
        if doc_ended:
            raise ValueError(
                "multiple YAML documents: content after the "
                "document-end marker; refusing to audit a merged "
                "or truncated view")
        if content.startswith(("%YAML", "%TAG")) and \
                len(stripped) - len(stripped.lstrip(" ")) == 0:
            raise ValueError(
                "unsupported YAML directive; Go yaml.v3 rejects "
                "%YAML directives, refusing to audit a divergent "
                "view")
        seen_content = True
        indent = len(stripped) - len(stripped.lstrip(" "))
        lines.append((indent, content, None))
        # Detect a block scalar header so following lines are kept
        # verbatim (comments/blanks are content, not syntax).
        parent = _block_parent_indent(content, indent)
        if parent is not None:
            block_parent = parent
    if not lines:
        return None
    eof_no_newline = bool(text) and not text.endswith(("\n", "\r"))
    pos = 0

    def parse_block(indent: int, depth: int) -> Any:
        nonlocal pos
        if depth > _MAX_YAML_DEPTH:
            raise ValueError("YAML nested too deeply")
        if pos >= len(lines):
            return None
        first_indent, first, raw_block = lines[pos]
        if raw_block is not None or first_indent < indent:
            return None
        if first.startswith("- ") or first == "-":
            return parse_list(first_indent, depth)
        if first.startswith("? "):
            raise ValueError(
                "unsupported YAML explicit key; refusing to audit "
                "a divergent view")
        if _is_map_line(first):
            return parse_map(first_indent, depth)
        pos += 1
        header = _block_header(first)
        if header is not None:
            return _value_after(first, first_indent, depth)
        return _scalar(first)

    def _is_map_line(s: str) -> bool:
        return _find_key_colon(s) is not None

    def split_key(s: str) -> tuple[str, str]:
        if s[:1] in ("&", "*") and _find_key_colon(s) is not None:
            raise ValueError(
                "unsupported YAML anchored/alias mapping key; "
                "refusing to audit a divergent view")
        idx = _find_key_colon(s)
        if idx is None:  # pragma: no cover - callers check first
            raise ValueError("invalid YAML mapping line")
        if s[:1] in ("'", '"'):
            key, _end = _parse_quoted(s)
            return key, s[idx + 1:].strip()
        return s[:idx].strip(), s[idx + 1:].strip()

    anchors: dict[str, Any] = {}
    _anchor_re = re.compile(r"^&([A-Za-z0-9_-]+)(?:[ \t\n\r\f\v]+(.*))?$", re.S)
    _alias_re = re.compile(r"^\*([A-Za-z0-9_-]+)$")

    alias_count = [0]
    expansion_nodes = [0]
    anchor_sizes: dict[str, int] = {}

    def _expand(name: str) -> Any:
        alias_count[0] += 1
        if alias_count[0] > 10000:
            raise ValueError("too many YAML alias expansions")
        # Charge by materialised size, not expansion count: nested
        # anchors otherwise deep-copy exponentially (YAML bomb).
        expansion_nodes[0] += anchor_sizes.get(name, 1)
        if expansion_nodes[0] > _MAX_YAML_EXPANSION_NODES:
            raise ValueError(
                "YAML alias expansion too large (possible anchor bomb); "
                "refusing to audit")
        value = anchors[name]
        if isinstance(value, (dict, list)):
            import copy
            return copy.deepcopy(value)
        return value

    def _resolve_alias(token: str) -> Any:
        m = _alias_re.match(token.strip())
        if m and m.group(1) in anchors:
            return _expand(m.group(1))
        return _UNRESOLVED

    def _resolve(token: str) -> Any:
        resolved = _resolve_alias(token)
        if resolved is not _UNRESOLVED:
            return resolved
        return _scalar(token, _resolve_alias=_resolve_alias)

    def _value_after(rest: str, indent: int, depth: int) -> Any:
        """Value for `key: <rest>` / `- <rest>`; handles anchors/aliases."""
        nonlocal pos
        if rest.startswith("!"):
            raise ValueError(
                "YAML tags are not supported by the subset parser; "
                "refusing to audit a possibly divergent view")
        header = _block_header(rest)
        anchor = None
        if header is not None:
            anchor, style, chomp, digit = header
            raw_block: list[str] = []
            while pos < len(lines) and lines[pos][2] is not None:
                raw_block.append(lines[pos][2])
                pos += 1
            value: Any = _render_block_scalar(
                raw_block, indent, style, chomp, digit,
                final_break=not (
                    eof_no_newline and pos >= len(lines)
                    and raw_block and raw_block[-1].strip()))
        else:
            m = _anchor_re.match(rest)
            if m:
                anchor, rest = m.group(1), (m.group(2) or "").strip()
                if rest.startswith("!"):
                    raise ValueError(
                        "YAML tags are not supported by the subset "
                        "parser; refusing to audit a possibly "
                        "divergent view")
            if rest:
                value = _resolve(rest)
            elif pos < len(lines) and lines[pos][2] is None \
                    and lines[pos][0] > indent:
                value = parse_block(lines[pos][0], depth + 1)
            elif pos < len(lines) and lines[pos][2] is None \
                    and lines[pos][0] == indent and (
                        lines[pos][1].startswith("- ")
                        or lines[pos][1] == "-"):
                value = parse_list(indent, depth + 1)
            else:
                value = None
        if anchor:
            if len(anchors) >= 10000 and anchor not in anchors:
                raise ValueError("too many YAML anchors")
            anchors[anchor] = value
            anchor_sizes[anchor] = _node_count(
                value, _MAX_YAML_EXPANSION_NODES + 1)
        return value

    def _merge_value(key: str, value: Any, quoted: bool,
                     out: dict, merges: list) -> bool:
        """Handle one map entry; True if it was a merge key."""
        if key != "<<" or quoted:
            if key in out:
                raise ValueError(f"duplicate YAML key {key[:40]!r}")
            out[key] = value
            return False
        if isinstance(value, dict):
            merges.append(value)
        elif isinstance(value, list) and all(
                isinstance(v, dict) for v in value):
            merges.extend(value)  # earlier maps win
        else:
            raise ValueError(
                "invalid YAML merge key: '<<' value must be a "
                "mapping or a sequence of mappings; the core "
                "rejects this")
        return True

    def parse_map(indent: int, depth: int) -> dict[str, Any]:
        nonlocal pos
        out: dict[str, Any] = {}
        merges: list[dict[str, Any]] = []
        while pos < len(lines):
            ind, content, raw_block = lines[pos]
            if raw_block is not None or ind != indent \
                    or content.startswith("- ") or content == "-":
                break
            if content.startswith("? "):
                raise ValueError(
                    "unsupported YAML explicit key; refusing to "
                    "audit a divergent view")
            if not _is_map_line(content):
                break
            key, rest = split_key(content)
            pos += 1
            value = _value_after(rest, indent, depth)
            _merge_value(key, value, content[:1] in ("'", '"'),
                         out, merges)
        for merge in merges:  # explicit keys win over merged ones
            for k, v in merge.items():
                out.setdefault(k, v)
        return out

    def parse_list(indent: int, depth: int) -> list[Any]:
        nonlocal pos
        out: list[Any] = []
        while pos < len(lines):
            ind, content, raw_block = lines[pos]
            if raw_block is not None or ind != indent or not (
                    content.startswith("- ") or content == "-"):
                break
            rest = content[1:].strip()
            item_indent = indent + 2
            pos += 1
            if not rest:
                if pos < len(lines) and lines[pos][2] is None \
                        and lines[pos][0] > indent:
                    out.append(parse_block(lines[pos][0], depth + 1))
                else:
                    out.append(None)
            elif _block_header(rest) is not None:
                out.append(_value_after(rest, indent, depth))
            elif _anchor_re.match(rest) or _alias_re.match(rest):
                if _alias_re.match(rest):
                    out.append(_resolve(rest))
                else:
                    out.append(_value_after(rest, indent, depth))
            elif _is_map_line(rest):
                # `- key: value` plus following keys indented to item level.
                key, value = split_key(rest)
                item: dict[str, Any] = {}
                merges: list[dict[str, Any]] = []
                first = _value_after(value, item_indent, depth)
                _merge_value(key, first, rest[:1] in ("'", '"'),
                             item, merges)
                if pos < len(lines) and lines[pos][2] is None \
                        and lines[pos][0] >= item_indent \
                        and _is_map_line(lines[pos][1]) \
                        and not lines[pos][1].startswith("- "):
                    rest_map = parse_map(lines[pos][0], depth + 1)
                    dup = set(item) & set(rest_map)
                    if dup:
                        raise ValueError(
                            f"duplicate YAML key {sorted(dup)[0][:40]!r}")
                    item.update(rest_map)
                for merge in merges:
                    for k, v in merge.items():
                        item.setdefault(k, v)
                out.append(item)
            else:
                out.append(_resolve(rest))
                if pos < len(lines) and lines[pos][0] > indent:
                    # Deeper lines after a scalar item are a folded
                    # plain scalar / nested structure the subset
                    # parser cannot place.  Swallowing them silently
                    # diverged from the core (audit H1 #1).
                    raise ValueError(
                        "unsupported YAML: indented continuation "
                        "after a scalar list item; refusing to "
                        "audit a truncated view")
        return out

    result = parse_block(lines[0][0], 0)
    if pos < len(lines):
        raise ValueError(
            f"unparsed trailing YAML ({len(lines) - pos} line(s) "
            "the subset parser could not place -- possibly a "
            "multi-line plain/quoted/flow scalar, which the subset "
            "parser does not support; refusing to audit a "
            "truncated view)")
    return result


def _block_parent_indent(content: str, indent: int) -> int | None:
    """Parent indent if this line opens a block scalar, else None.

    The parent is the mapping key's indent (``key: |``), the dash
    indent for a bare ``- |``, or the line indent for a bare ``|``.
    Content lines must be indented deeper than the parent.
    """
    s = content
    key_indent = indent
    while s.startswith("- "):
        rest = s[2:]
        if _block_header(rest.strip()) is not None:
            return key_indent  # dash indent
        key_indent += 2
        s = rest.lstrip(" ")
        key_indent += len(rest) - len(s)
    if _block_header(s) is not None:
        return indent
    idx = _find_key_colon(s)
    if idx is not None and _block_header(s[idx + 1:].strip()) is not None:
        return key_indent
    return None


# --------------------------------------------------------------------------- #
# Shared helpers for the new engines
# --------------------------------------------------------------------------- #

class _Sink:
    def __init__(self) -> None:
        self.findings: list[Finding] = []

    def add(self, severity: Severity, code: str, message: str,
            path: str = "", hint: str = "", detail: str = "",
            params: dict | None = None) -> None:
        if len(self.findings) < 2000:
            self.findings.append(Finding(
                severity, code, _clean(message), _clean(path),
                _clean(hint), detail=detail,
                params=tuple((params or {}).items())))


def _add_extra(sink: _Sink, extra) -> None:
    from .others_fields import DEFS
    sev = {"error": Severity.ERROR, "warn": Severity.WARN,
           "info": Severity.INFO}
    for code, path, detail in extra:
        severity, _t, _zt, problem, _zp, fix, _zf, _ex = DEFS[code]
        message = problem + (f" ({detail})" if detail else "")
        sink.add(sev[severity], code, message, path, fix, detail=detail)


def _add_community(sink: _Sink, extra) -> None:
    from .community_checks import DEFS
    sev = {"error": Severity.ERROR, "warn": Severity.WARN,
           "info": Severity.INFO}
    for code, path, detail in extra:
        severity, _t, _zt, problem, _zp, fix, _zf, _ex = DEFS[code]
        message = problem + (f" ({detail})" if detail else "")
        sink.add(sev[severity], code, message, path, fix, detail=detail)


def _add_hardening(sink: _Sink, extra) -> None:
    from .hardening import DEFS
    sev = {"error": Severity.ERROR, "warn": Severity.WARN,
           "info": Severity.INFO}
    for code, path, detail in extra:
        severity, _t, _zt, problem, _zp, fix, _zf, _ex = DEFS[code]
        message = problem + (f" ({detail})" if detail else "")
        sink.add(sev[severity], code, message, path, fix, detail=detail)


def _finish(sink: _Sink) -> list[Finding]:
    order = {Severity.ERROR: 0, Severity.WARN: 1, Severity.INFO: 2}
    return _enrich(sorted(sink.findings,
                          key=lambda f: (order[f.severity], f.code, f.path,
                                         f.message)))


def _is_public_listen(listen: Any) -> bool | None:
    """True public, False loopback/LAN-specific, None = omitted (default)."""
    if listen is None or listen == "":
        return None
    host = str(listen).strip().strip("[]")
    if host in ("0.0.0.0", "::", "*"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return not (is_loopback_ip(ip) or is_private_ip(ip)
                    or is_link_local_ip(ip))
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
        _xray_outbounds(sink, cfg, outbounds)
        _xray_routing(sink, cfg, outbounds)
        _xray_dns(sink, cfg)
        _xray_misc(sink, cfg)
        # Inventory-driven field checks + cross-field checks
        # (xray_checks.py); dedupe against the original checks above.
        from .xray_checks import audit_xray_extra
        seen = {(f.code, f.path) for f in sink.findings}
        for finding in audit_xray_extra(cfg, inbounds, outbounds):
            if (finding.code, finding.path) not in seen:
                seen.add((finding.code, finding.path))
                if len(sink.findings) < 2000:
                    sink.findings.append(finding)
        from .community_checks import xray_extra as _community_xray
        _add_community(sink, _community_xray(cfg))
        from .hardening import xray_extra as _hardening_xray
        _add_hardening(sink, _hardening_xray(cfg))
    except Exception as exc:  # noqa: BLE001 - crash-proofing boundary
        sink.add(Severity.ERROR, "config/check-failed",
                 f"Part of this config could not be checked "
                 f"({type(exc).__name__}); that section was skipped.",
                 hint="Validate with `xray run -test`; please report this "
                      "as a ai-proxy-doctor bug.")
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
        is_server = "dest" in reality or "target" in reality \
            or "serverNames" in reality or "privateKey" in reality
        if is_server:
            if not (reality.get("dest") or reality.get("target")):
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
        elif reality.get("fingerprint") and str(
                reality["fingerprint"]).lower() not in (
                "chrome", "firefox", "safari"):
            sink.add(Severity.WARN, "xray/reality-mlkem-fingerprint",
                     "REALITY fingerprint does not carry the "
                     "X25519MLKEM768 key share: Xray REALITY servers "
                     ">= 26.9.8 reject ClientHellos without it (before "
                     "X25519) and fall through to the camouflage site. "
                     "Xray's own chrome/firefox/safari presets carry "
                     "the share since 26.3.27; ios/edge/qq/etc. do not.",
                     f"{path}.streamSettings.realitySettings.fingerprint",
                     "Use fingerprint chrome (or firefox/safari on a "
                     "current Xray client).")
            if not reality.get("serverName"):
                sink.add(Severity.WARN, "xray/reality-no-server-name",
                         "REALITY client has no serverName: the handshake has "
                         "no camouflage SNI to present.",
                         f"{path}.streamSettings.realitySettings",
                         "Set serverName to one of the server's serverNames.")
        elif not reality.get("serverName"):
            sink.add(Severity.WARN, "xray/reality-no-server-name",
                     "REALITY client has no serverName: the handshake has "
                     "no camouflage SNI to present.",
                     f"{path}.streamSettings.realitySettings",
                     "Set serverName to one of the server's serverNames.")
    if security == "tls":
        tls = stream.get("tlsSettings")
        if isinstance(tls, dict) and tls.get("allowInsecure"):
            if tls.get("pinnedPeerCertSha256"):
                sink.add(Severity.INFO, "xray/tls-allow-insecure-pinned",
                         "allowInsecure is on but pinnedPeerCertSha256 "
                         "pins the server certificate, which still "
                         "blocks MITM.",
                         f"{path}.streamSettings.tlsSettings",
                         "Keep the pin accurate, or remove "
                         "allowInsecure and use a verifiable "
                         "certificate.")
            else:
                sink.add(Severity.ERROR, "xray/tls-allow-insecure",
                         "allowInsecure is on: certificate verification is "
                         "disabled, so anyone on the path can impersonate the "
                         "server (MITM).", f"{path}.streamSettings.tlsSettings",
                         "Remove allowInsecure and fix the certificate/SNI "
                         "instead.")


def _xray_outbounds(sink: _Sink, cfg: dict,
                    outbounds: list[dict]) -> None:
    routing = cfg.get("routing") if isinstance(cfg.get("routing"), dict) \
        else {}
    from .xray_checks import _is_catch_all
    has_catch_all = any(_is_catch_all(r)
                        for r in _dicts(routing.get("rules")))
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
        if proto == "freedom" and i == 0 and not has_catch_all \
                and not is_server_config(cfg, "xray"):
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
    for section in ("api", "metrics"):
        obj = cfg.get(section)
        if isinstance(obj, dict) and _scalar_str(obj.get("tag")):
            outbound_tags.add(obj["tag"])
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
                           "localhost", "fakedns", "h2c://")) \
                or "+local://" in low:
            continue
        host = low.split(":")[0].strip("[]")
        try:
            ip = ipaddress.ip_address(host)
            if is_loopback_ip(ip) or is_private_ip(ip):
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
    if isinstance(log, dict) and str(
            log.get("logLevel") or log.get("loglevel") or ""
    ).lower() == "debug":
        sink.add(Severity.WARN, "xray/log-debug",
                 "loglevel is debug: logs will contain connection details "
                 "and grow fast. Fine while troubleshooting, risky to "
                 "leave on.", "log.loglevel",
                 "Set loglevel to warning (or none) for daily use.")


# --------------------------------------------------------------------------- #
# Mihomo engine
#
# Data-driven: field type/enum/range/format/required checks come from
# mihomo_fields.SPECS (official-docs field inventory); cross-field and
# semantic checks are explicit below. Every code is registered in
# mihomo_fields.CHECK_DEFS with en + zh beginner text, except the
# original v0.6 codes whose wording lives in present.py.
# --------------------------------------------------------------------------- #

_BUILTIN_TARGETS = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE",
                    "GLOBAL"}
_BUILTIN_INBOUNDS = {"mixed-in", "tun-in", "redir-in", "tproxy-in",
                     "socks-in", "http-in", "https-in"}
_SPECS_BY_SECTION: dict[str, list] = {}
for _spec in SPECS:
    _SPECS_BY_SECTION.setdefault(_spec.section, []).append(_spec)


def _sev(name: str) -> Severity:
    return {"error": Severity.ERROR, "warn": Severity.WARN,
            "info": Severity.INFO}[name]


def _add(sink: _Sink, code: str, path: str = "", detail: str = "") -> None:
    d = CHECK_DEFS.get(code)
    if d is None:  # registry/engine drift must never crash an audit
        sink.add(Severity.INFO, code, detail or code, path)
        return
    message = d["problem_en"].replace("{detail}", detail).strip()
    message = re.sub(r"\s+", " ", message)
    sink.add(_sev(d["severity"]), code, message, path, d["fix_en"],
             detail=detail)


def _is_anchor_ref(value: Any) -> bool:
    return isinstance(value, str) and bool(
        re.match(r"^[&*][A-Za-z0-9_-]+$", value.strip()))


def _has_unresolved_merge(obj: Any) -> bool:
    return isinstance(obj, dict) and "<<" in obj


def _type_name(value: Any) -> str:
    if isinstance(value, bool):
        return "a boolean"
    if isinstance(value, str):
        return f"text ({value[:40]!r})"
    if isinstance(value, (int, float)):
        return f"a number ({value})"
    if isinstance(value, list):
        return "a list"
    if isinstance(value, dict):
        return "a mapping"
    return type(value).__name__


def _format_ok(fmt: str, value: Any) -> bool:
    if fmt in ("mac", "uuid", "wgkey"):
        # kernel-measured (v0.72.0/v0.73.0): MAC/UUID/key
        # literals are never stripped by the kernels; padding
        # is malformed. Empty means unset; required checks
        # handle absence.
        if isinstance(value, str) and not value:
            return True
        if fmt == "wgkey":
            return _valid_wg_key(value)
        from .mac_uuid_literal import (parse_mac_literal,
                                       parse_uuid_literal)
        if fmt == "mac":
            return parse_mac_literal(value)
        return parse_uuid_literal(value, "shape")
    s = str(value).strip()
    if not s:
        return True  # empty means unset; required checks handle absence
    try:
        if fmt == "cidr":
            # kernel-measured (mihomo 1.19.35, v0.65.0): strict
            # prefix grammar; netmask form, /08, bare IPs and IPv6
            # zones fail config load on these surfaces.
            return parse_prefix_literal(s) is not None
        if fmt == "cidr-lazy":
            # Load-lazy surfaces (`-t` accepts even garbage; runtime
            # unverified): keep the lenient intent check only.
            ipaddress.ip_network(s, strict=False)
            return True
        if fmt == "ip":
            # kernel-measured (mihomo wireguard ip/ipv6): bare IP or
            # strict prefix; netmask form, /08 and zones rejected.
            return parse_prefix_literal(s, allow_bare=True) is not None
        if fmt == "ip-or-star":
            return s == "*" or bool(re.match(r"^[A-Za-z0-9_.\-:]+$", s))
        if fmt == "url":
            return bool(re.match(r"^https?://[^/ \t\n\r\f\v]+", s))
        if fmt == "https-url":
            return bool(re.match(r"^https://[^/ \t\n\r\f\v]+", s))
        if fmt == "hostport":
            if re.fullmatch(r"[0-9]{1,5}", s):
                return 1 <= int(s) <= 65535
            _, port = _host_port(s)
            return port is not None and 1 <= port <= 65535 and ":" in s
        if fmt == "hijack":
            t = re.sub(r"^(tcp|udp)://", "", s)
            _, port = _host_port(t)
            return port is not None and 1 <= port <= 65535
        if fmt == "regex":
            for part in s.split("`"):
                if part:
                    re.compile(part)
            return True
        if fmt == "uuid":
            return _valid_uuid(s)
        if fmt == "domain":
            return bool(re.match(
                r"^(\+\.|\*\.)?[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$", s))
        if fmt == "wgkey":
            return _valid_wg_key(s)
        if fmt == "fingerprint":
            return bool(re.fullmatch(r"[0-9A-Fa-f]{64}",
                                     re.sub(r"[: \t\n\r\f\v]", "", s)))
        if fmt == "port-range":
            # Kernel-measured (mihomo 1.19.35, v0.67.0): spaces
            # around the hyphen load ("1000 - 2000"); 0, reversed
            # and >65535 load too (load-lazy) but stay semantic
            # errors here.
            for part in s.split(","):
                part = part.strip()
                if "-" in part:
                    a, b = (x.strip() for x in part.split("-", 1))
                    if not (is_ascii_digits(a) and is_ascii_digits(b)
                            and 1 <= int(a) <= int(b) <= 65535):
                        return False
                elif not (is_ascii_digits(part) and 1 <= int(part) <= 65535):
                    return False
            return True
        if fmt == "bandwidth":
            parsed = _parse_bandwidth(value)
            return parsed is not None and parsed > 0
        if fmt == "auth-entry":
            user, sep, password = s.partition(":")
            return bool(sep and user.strip() and password)
        if fmt == "dns-server":
            if s in ("system", "dhcp://system"):
                return True
            if " " in s:
                return False
            m = re.match(r"^([a-z][a-z0-9+.-]*)://", s)
            if m:
                return m.group(1) in ("https", "tls", "quic", "h3", "dhcp",
                                      "udp", "tcp", "rcode", "et")
            return bool(re.match(r"^[A-Za-z0-9_.\-:\[\]#&=/]+$", s))
        if fmt == "geoip-code":
            return bool(re.fullmatch(r"[A-Za-z]{2}", s)) or \
                s.lower() in ("lan", "private", "local")
        if fmt == "expected-status":
            if isinstance(value, int) and not isinstance(value, bool):
                return 100 <= value <= 599
            for part in re.split(r"[/,]", s):
                part = part.strip()
                if "-" in part:
                    a, b = part.split("-", 1)
                    if not (is_ascii_digits(a) and is_ascii_digits(b)
                            and 100 <= int(a) <= int(b) <= 599):
                        return False
                elif not (is_ascii_digits(part) and 100 <= int(part) <= 599):
                    return False
            return True
        if fmt == "nonempty":
            return bool(s)
    except Exception:  # noqa: BLE001 - validators must never raise
        return False
    return True


# Fields whose literal grammar is reported by a dedicated semantic
# code (v0.64.0); the generic format code would double-report.
_DEDICATED_FMT_FIELDS = frozenset({
    ("general", "lan-allowed-ips"),
    ("general", "lan-disallowed-ips"),
    ("general", "skip-auth-prefixes"),
    ("dns", "fake-ip-range"),
    ("dns", "fake-ip-range6"),
    ("tun", "route-exclude-address"),
})


_CREDENTIAL_FIELD_PARTS = ("password", "secret", "private", "uuid",
                           "token", "psk", "preshared", "pre-shared",
                           "passphrase", "public-key", "short-id",
                           "authentication")


def _is_credential_field(field: str) -> bool:
    lowered = field.lower()
    return any(part in lowered for part in _CREDENTIAL_FIELD_PARTS)


def _check_spec(sink: _Sink, spec: Any, obj: dict, path: str) -> None:
    field = spec.field
    if field not in obj or obj.get(field) is None:
        if spec.required and not _has_unresolved_merge(obj):
            _add(sink, spec.code("missing"), path)
        return
    value = obj[field]
    if _is_anchor_ref(value):
        return
    kind = spec.kind
    type_ok = True
    if kind == "bool":
        type_ok = isinstance(value, bool)
    elif kind == "int":
        type_ok = isinstance(value, int) and not isinstance(value, bool)
    elif kind == "number":
        type_ok = isinstance(value, (int, float)) \
            and not isinstance(value, bool)
    elif kind == "str":
        type_ok = isinstance(value, (str, int, float)) \
            and not isinstance(value, bool)
    elif kind == "list":
        type_ok = isinstance(value, list)
    elif kind == "list_str":
        type_ok = isinstance(value, list) and all(
            isinstance(v, (str, int, float)) and not isinstance(v, bool)
            for v in value)
    elif kind == "dict":
        type_ok = isinstance(value, dict)
    if not type_ok:
        _add(sink, spec.code("type"), path,
             f"It is currently written as {_type_name(value)}.")
        return
    if spec.enum is not None and isinstance(value, (str, int)) \
            and not isinstance(value, bool):
        if isinstance(value, str) and value == "" and "" not in spec.enum:
            pass  # empty means unset
        else:
            allowed = {str(v).lower() for v in spec.enum}
            if str(value).lower() not in allowed:
                shown = (redacted_value(value)
                         if _is_credential_field(field)
                         else repr(value))
                _add(sink, spec.code("unknown"), path,
                     f"Current value: {shown}.")
    if spec.rng is not None and isinstance(value, int) \
            and not isinstance(value, bool):
        lo, hi = spec.rng
        if not lo <= value <= hi:
            _add(sink, spec.code("out-of-range"), path,
                 f"Current value: {value}.")
    if spec.fmt is not None and (spec.section, spec.field) \
            not in _DEDICATED_FMT_FIELDS:
        items = value if isinstance(value, list) else [value]
        for item in items:
            if _is_anchor_ref(item):
                continue
            if not _format_ok(spec.fmt, item):
                shown = (redacted_value(item)
                         if _is_credential_field(field)
                         else repr(str(item)[:60]))
                _add(sink, spec.code("invalid"), path,
                     f"Current value: {shown}.")
                break


def _run_specs(sink: _Sink, section: str, obj: Any, prefix: str) -> None:
    if not isinstance(obj, dict):
        return
    for spec in _SPECS_BY_SECTION.get(section, ()):
        _check_spec(sink, spec, obj, f"{prefix}{spec.field}")


def _dict_or_none(value: Any) -> dict | None:
    return value if isinstance(value, dict) else None


def _list_or_empty(value: Any) -> list:
    return value if isinstance(value, list) else []


def _name_of(obj: Any) -> str | None:
    return _scalar_str(obj.get("name")) if isinstance(obj, dict) else None


class _MihomoCtx:
    def __init__(self, cfg: dict) -> None:
        self.cfg = cfg
        self.proxies = _list_or_empty(cfg.get("proxies"))
        self.groups = _list_or_empty(cfg.get("proxy-groups"))
        self.proxy_providers = _dict_or_none(cfg.get("proxy-providers")) or {}
        self.rule_providers = _dict_or_none(cfg.get("rule-providers")) or {}
        self.listeners = _list_or_empty(cfg.get("listeners"))
        self.sub_rules = _dict_or_none(cfg.get("sub-rules")) or {}
        self.proxy_names = {n for p in self.proxies
                            if (n := _name_of(p)) is not None}
        self.group_names = {n for g in self.groups
                            if (n := _name_of(g)) is not None}
        self.listener_names = {n for item in self.listeners
                               if (n := _name_of(item)) is not None}
        self.known = self.proxy_names | self.group_names | _BUILTIN_TARGETS
        # Provider node names are unknown offline, so name-existence
        # checks that could legitimately point at a provider node are
        # suppressed when proxy-providers exist (false-positive gate).
        self.suppress_undefined = bool(self.proxy_providers)


def _mihomo_community(sink: _Sink, cfg: dict) -> None:
    from .community_checks import mihomo_extra
    _add_community(sink, mihomo_extra(cfg))


def _mihomo_hardening(sink: _Sink, cfg: dict) -> None:
    from .hardening import mihomo_extra
    _add_hardening(sink, mihomo_extra(cfg))


def audit_mihomo(config: Any) -> list[Finding]:
    sink = _Sink()
    if not isinstance(config, dict):
        sink.add(Severity.ERROR, "config/not-object",
                 "Top-level config is not a YAML mapping.",
                 hint="mihomo expects a mapping of keys at the top level.")
        return _finish(sink)
    cfg = config
    ctx = _MihomoCtx(cfg)
    groups = [
        lambda: _mihomo_structure(sink, ctx),
        lambda: _mihomo_general(sink, ctx),
        lambda: _mihomo_dns(sink, ctx),
        lambda: _mihomo_tun_sniffer(sink, ctx),
        lambda: _mihomo_misc_sections(sink, ctx),
        lambda: _mihomo_proxies(sink, ctx),
        lambda: _mihomo_groups(sink, ctx),
        lambda: _mihomo_rules(sink, ctx),
        lambda: _mihomo_ip_version_preresolve(sink, ctx),
        lambda: _mihomo_providers(sink, ctx),
        lambda: _mihomo_listeners_tunnels(sink, ctx),
        lambda: _mihomo_schema_fields(sink, ctx),
        lambda: _mihomo_community(sink, cfg),
        lambda: _mihomo_hardening(sink, cfg),
    ]
    for group in groups:
        try:
            group()
        except Exception as exc:  # noqa: BLE001 - crash-proofing boundary
            sink.add(Severity.ERROR, "config/check-failed",
                     f"Part of this config could not be checked "
                     f"({type(exc).__name__}); that section was skipped.",
                     hint="Validate with `mihomo -t`; please report this "
                          "as a ai-proxy-doctor bug.")
    return _finish(sink)



def _mihomo_schema_fields(sink: _Sink, ctx: _MihomoCtx) -> None:
    """Type/enum checks for schema-derived deep fields (WARN-capped).

    Specs: schema_fields.MIHOMO_SCHEMA_FIELDS, derived from
    meta-json-schema (denominator in docs/COVERAGE.md).  Only the
    listeners/proxies/tuic-server subtrees are walked -- that is where
    these nested fields live -- and free-form maps are skipped.
    Unknown top-level keys remain INFO-only, never errors.
    """
    from .mihomo_fields import SECTIONS
    from .schema_fields import MIHOMO_KNOWN_KEYS, MIHOMO_SCHEMA_FIELDS

    # The schema snapshot behind MIHOMO_KNOWN_KEYS predates fields
    # the project's own spec tables document (amnezia-wg-option
    # jc/jmin/..., tun auto-redirect-*-mark, smart-group fields,
    # listener *-config objects).  Union the spec field names and
    # section path components in so documented fields are never
    # reported as unknown nested keys.
    known_keys = MIHOMO_KNOWN_KEYS | {spec.field for spec in SPECS}
    for prefix, _en, _zh in SECTIONS.values():
        known_keys |= {part for part in
                       prefix.replace("[]", "").replace("*", "")
                       .split(".") if part}

    # Free-form maps: child keys are user data, not config keys --
    # nameserver-policy keys are domain/geosite/rule-set selectors,
    # sniff keys are protocol names (HTTP/QUIC/TLS), and
    # plugin-opts keys are specific to the chosen SS plugin
    # (obfs-host, mux, ...).
    skip = {"headers", "hosts", "ws-headers", "payload",
            "nameserver-policy", "proxy-server-nameserver-policy",
            "sniff", "plugin-opts"}

    def type_ok(types, value):
        if value is None or _is_anchor_ref(value):
            return True
        for t in types:
            if t == "boolean" and isinstance(value, bool):
                return True
            if t == "integer" and isinstance(value, int) \
                    and not isinstance(value, bool):
                return True
            if t == "number" and isinstance(value, (int, float)) \
                    and not isinstance(value, bool):
                return True
            if t == "string" and isinstance(value, (str, int, float)) \
                    and not isinstance(value, bool):
                return True
            if t == "array" and isinstance(value, list):
                return True
            if t == "object" and isinstance(value, dict):
                return True
        return False

    unknown = [0]

    def visit(node, path):
        if isinstance(node, dict):
            if _has_unresolved_merge(node):
                return
            for key, value in node.items():
                if not isinstance(key, str):
                    continue
                child = f"{path}.{key}" if path else key
                if path and key not in known_keys \
                        and not key.startswith("x-") and key != "<<" \
                        and unknown[0] < 20:
                    unknown[0] += 1
                    _add(sink, "mihomo/unknown-nested-key", child,
                         f"Nested key '{key}'.")
                spec = MIHOMO_SCHEMA_FIELDS.get(key)
                if spec is not None and value is not None:
                    types, enum = spec
                    if types and not type_ok(types, value):
                        _add(sink, "mihomo/schema-field-type-invalid",
                             child,
                             f"Field '{key}' should be "
                             f"{'/'.join(types)}, currently "
                             f"{_type_name(value)}.")
                    elif enum and isinstance(value, (str, int)) \
                            and not isinstance(value, bool) \
                            and str(value) != "" \
                            and str(value) not in enum:
                        _add(sink, "mihomo/schema-field-enum-unknown",
                             child,
                             f"Field '{key}' is {value!r}; allowed: "
                             f"{', '.join(enum)}.")
                if key not in skip and not (
                        key == "users" and isinstance(value, dict)):
                    # users as a dict is a free-form username->secret
                    # map (shadowsocks/tuic/anytls listeners); the
                    # usernames are not config keys.
                    visit(value, child)
        elif isinstance(node, list):
            for i, item in enumerate(node):
                visit(item, f"{path}[{i}]")

    for key in ("listeners", "proxies", "tuic-server", "dns", "tun",
                "sniffer", "profile", "experimental", "ntp", "tls",
                "proxy-groups"):
        if key in ctx.cfg:
            visit({key: ctx.cfg[key]}, "")


def _mihomo_structure(sink: _Sink, ctx: _MihomoCtx) -> None:
    cfg = ctx.cfg
    containers = [
        ("dns", dict), ("tun", dict), ("sniffer", dict), ("profile", dict),
        ("experimental", dict), ("ntp", dict), ("iptables", dict),
        ("hosts", dict), ("geox-url", dict), ("tls", dict),
        ("external-controller-cors", dict), ("proxy-providers", dict),
        ("rule-providers", dict), ("sub-rules", dict),
        ("proxies", list), ("proxy-groups", list), ("rules", list),
        ("listeners", list), ("tunnels", list),
        ("clash-for-android", dict),
    ]
    for key, expected in containers:
        value = cfg.get(key)
        if value is not None and not _is_anchor_ref(value) \
                and not isinstance(value, expected):
            _add(sink, "mihomo/section-wrong-type", key,
                 f"'{key}' is written as {_type_name(value)}.")
    unknown = 0
    for key in cfg:
        if not isinstance(key, str) or key in TOP_LEVEL_KEYS \
                or key.startswith("x-") or key == "<<":
            continue
        unknown += 1
        if unknown <= 20:
            _add(sink, "mihomo/unknown-top-level-key", key,
                 f"Top-level key '{key}'.")


def _controller_host(cfg: dict) -> str | None:
    controller = cfg.get("external-controller")
    if not isinstance(controller, str) or not controller.strip():
        return None
    host, _ = _host_port(controller.strip())
    return host.strip("[]")


def _host_is_public(host: str | None) -> bool:
    if host is None:
        return False
    if host in ("", "0.0.0.0", "::", "*"):
        return True
    return _is_public_listen(host) is True


def _mihomo_general(sink: _Sink, ctx: _MihomoCtx) -> None:
    cfg = ctx.cfg
    _run_specs(sink, "general", cfg, "")
    _run_specs(sink, "controller-cors",
               _dict_or_none(cfg.get("external-controller-cors")),
               "external-controller-cors.")
    _run_specs(sink, "tls", _dict_or_none(cfg.get("tls")), "tls.")
    geox = _dict_or_none(cfg.get("geox-url"))
    _run_specs(sink, "geox-url", geox, "geox-url.")
    if geox:
        for key in geox:
            if key not in ("geoip", "geosite", "mmdb", "asn"):
                _add(sink, "mihomo/geox-url-unknown-key", f"geox-url.{key}",
                     f"geox-url key '{key}'.")

    auth = cfg.get("authentication")
    has_auth = isinstance(auth, list) and len(auth) > 0
    if cfg.get("allow-lan") is True and not has_auth:
        sink.add(Severity.WARN, "mihomo/allow-lan-no-auth",
                 "allow-lan is on with no authentication: anyone on your "
                 "local network can use this proxy. Static checks cannot "
                 "see the host firewall: if it already restricts the port "
                 "to one LAN address, exposure is smaller but single-layer.",
                 "allow-lan",
                 "Add authentication: [\"user:password\"], or turn "
                 "allow-lan off; if you rely on the firewall, confirm it "
                 "only allows the devices that need it.")
    host = _controller_host(cfg)
    if host is not None and _host_is_public(host):
        if not cfg.get("secret"):
            sink.add(Severity.ERROR, "mihomo/controller-public-no-secret",
                     "external-controller listens on all interfaces with no "
                     "secret: anyone on the network can control mihomo "
                     "(switch nodes, read connections).",
                     "external-controller",
                     "Bind it to 127.0.0.1, or set a strong secret.")
        else:
            sink.add(Severity.INFO, "mihomo/controller-public",
                     "external-controller is reachable from the network "
                     "(protected by secret). Keep the secret strong and "
                     "private.", "external-controller",
                     "Prefer 127.0.0.1 unless you need remote control.")

    mode = str(cfg.get("mode", "")).lower()
    if mode == "direct":
        _add(sink, "mihomo/mode-direct", "mode")
    elif mode == "global":
        _add(sink, "mihomo/mode-global", "mode")
    log_level = str(cfg.get("log-level", "")).lower()
    if log_level == "debug":
        _add(sink, "mihomo/log-debug", "log-level")
    elif log_level == "silent":
        _add(sink, "mihomo/log-silent", "log-level")
    secret = cfg.get("secret")
    if isinstance(secret, str) and secret and _weak_secret(secret):
        _add(sink, "mihomo/secret-weak", "secret",
             "The current secret is short or a known placeholder.")
    if secret and host is None:
        _add(sink, "mihomo/secret-without-controller", "secret")
    if cfg.get("external-ui") and host is None:
        _add(sink, "mihomo/external-ui-without-controller", "external-ui")
    if cfg.get("external-ui-url") and not cfg.get("external-ui"):
        _add(sink, "mihomo/external-ui-url-without-ui", "external-ui-url")
    cors = _dict_or_none(cfg.get("external-controller-cors")) or {}
    origins = cors.get("allow-origins")
    if isinstance(origins, list) and "*" in origins:
        _add(sink, "mihomo/controller-cors-open",
             "external-controller-cors.allow-origins")
    if cfg.get("external-doh-server") and (
            _host_is_public(host) or not cfg.get("secret")):
        _add(sink, "mihomo/external-doh-no-secret", "external-doh-server")
    if cfg.get("external-controller-tls") and host is None:
        _add(sink, "mihomo/controller-tls-without-controller",
             "external-controller-tls")
    tls = _dict_or_none(cfg.get("tls"))
    if tls and bool(tls.get("certificate")) != bool(tls.get("private-key")):
        _add(sink, "mihomo/tls-cert-key-incomplete", "tls")
    if tls:
        # Certificate/key PEM literal grammar, kernel-measured
        # (v0.76.0, see pem_literal.py): content, not a path;
        # load-lazy, garbage/path values fail every handshake.
        from .pem_literal import (certificate_ok, key_ok,
                                  pair_type_mismatch)
        if tls.get("certificate") not in (None, "") \
                and not certificate_ok(tls.get("certificate")):
            _add(sink, "mihomo/certificate-not-pem",
                 "tls.certificate")
        if tls.get("private-key") not in (None, "") \
                and not key_ok(tls.get("private-key")):
            _add(sink, "mihomo/private-key-not-pem",
                 "tls.private-key")
        if tls.get("certificate") and tls.get("private-key") \
                and pair_type_mismatch(tls.get("certificate"),
                                       tls.get("private-key")):
            _add(sink, "mihomo/cert-key-type-mismatch", "tls")
        _custom = tls.get("custom-certifactes")
        if isinstance(_custom, list):
            for _ci, _entry in enumerate(_custom):
                if _entry not in (None, "") \
                        and not certificate_ok(_entry, pool=True):
                    _add(sink, "mihomo/certificate-not-pem",
                         f"tls.custom-certifactes[{_ci}]")
    if tls is not None and tls.get("ech-key") not in (None, ""):
        from .ech_literal import pem_block_ok as _ech_pem
        if not _ech_pem(tls.get("ech-key"), "ECH KEYS"):
            _add(sink, "mihomo/ech-key-malformed", "tls.ech-key")
    if tls is not None and "custom-certificates" in tls:
        _add(sink, "mihomo/custom-certificates-spelling",
             "tls.custom-certificates")

    ports: dict[int, str] = {}
    for key in ("mixed-port", "port", "socks-port", "redir-port",
                "tproxy-port"):
        value = cfg.get(key)
        if isinstance(value, int) and not isinstance(value, bool) \
                and value != 0:
            if value in ports:
                _add(sink, "mihomo/port-conflict", key,
                     f"{ports[value]} and {key} both use port {value}.")
            ports[value] = key
    tun = _dict_or_none(cfg.get("tun")) or {}
    if not ports and tun.get("enable") is not True and not ctx.listeners:
        _add(sink, "mihomo/no-inbound", "")
    tuic_server = _dict_or_none(cfg.get("tuic-server"))
    _run_specs(sink, "tuic-server", tuic_server, "tuic-server.")
    iptables = _dict_or_none(cfg.get("iptables")) or {}
    for key in ("redir-port", "tproxy-port"):
        value = cfg.get(key)
        if isinstance(value, int) and value != 0 \
                and iptables.get("enable") is not True \
                and tun.get("enable") is not True:
            _add(sink, "mihomo/transparent-port-no-firewall", key,
                 f"{key} is set to {value}.")
    dns = _dict_or_none(cfg.get("dns")) or {}
    if cfg.get("ipv6") is False and dns.get("ipv6") is True:
        _add(sink, "mihomo/ipv6-mismatch", "dns.ipv6",
             "Top-level ipv6 is false but dns.ipv6 is true.")
    if (cfg.get("lan-allowed-ips") or cfg.get("lan-disallowed-ips")) \
            and cfg.get("allow-lan") is not True:
        _add(sink, "mihomo/lan-ips-without-allow-lan", "lan-allowed-ips")
    # kernel-measured (1.19.35): these lists take strict prefixes;
    # bare IPs, netmask form and IPv6 zones fail config load.
    for key, code in (("lan-allowed-ips", "mihomo/lan-allowed-ips-invalid"),
                      ("lan-disallowed-ips",
                       "mihomo/lan-disallowed-ips-invalid"),
                      ("skip-auth-prefixes",
                       "mihomo/skip-auth-prefix-invalid")):
        entries = cfg.get(key)
        if isinstance(entries, list):
            for i, entry in enumerate(entries):
                if isinstance(entry, str) and not _is_anchor_ref(entry) \
                        and parse_prefix_literal(entry) is None:
                    _add(sink, code, f"{key}[{i}]", f"Entry '{entry}'.")

    if isinstance(auth, list):
        seen_users: set[str] = set()
        for i, entry in enumerate(auth):
            if not isinstance(entry, str) or ":" not in entry:
                continue
            user, _, password = entry.partition(":")
            if user in seen_users:
                _add(sink, "mihomo/auth-duplicate-user",
                     f"authentication[{i}]", f"User '{user}' repeats.")
            seen_users.add(user)
            if _weak_secret(password):
                _add(sink, "mihomo/auth-weak-password",
                     f"authentication[{i}]",
                     f"The password for user '{user}' is short or a "
                     "placeholder.")
    skip_auth = cfg.get("skip-auth-prefixes")
    if isinstance(skip_auth, list) and skip_auth:
        if not has_auth:
            _add(sink, "mihomo/skip-auth-without-auth", "skip-auth-prefixes")
        for i, entry in enumerate(skip_auth):
            if isinstance(entry, str):
                try:
                    net = ipaddress.ip_network(entry, strict=False)
                    if net.prefixlen == 0:
                        _add(sink, "mihomo/skip-auth-too-broad",
                             f"skip-auth-prefixes[{i}]",
                             f"Range {entry} covers every address.")
                except ValueError:
                    pass  # format check already reported it
    if cfg.get("global-client-fingerprint"):
        _add(sink, "mihomo/global-fingerprint-deprecated",
             "global-client-fingerprint")
    if cfg.get("geo-auto-update") is True \
            and cfg.get("geo-update-interval") is None:
        _add(sink, "mihomo/geo-auto-update-no-interval", "geo-auto-update")
    if str(cfg.get("find-process-mode", "")).lower() == "always":
        _add(sink, "mihomo/find-process-always", "find-process-mode")


def _dns_entries(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def _dns_plaintext(sink: _Sink, server: str, path: str, key: str) -> None:
    low = server.lower()
    if low.startswith(("https://", "tls://", "quic://", "h3://",
                       "dhcp://", "system", "rcode://", "et://")) \
            or "#" in server:
        return
    host = low.split(":")[0].strip("[]")
    try:
        ip = ipaddress.ip_address(host)
        if is_loopback_ip(ip) or is_private_ip(ip):
            return
    except ValueError:
        pass
    sink.add(Severity.WARN, "mihomo/dns-plaintext",
             f"DNS server '{server}' in {key} is plaintext: "
             "queries are visible to the network unless they are "
             "sent through a proxy (add #PROXY-NAME).", path,
             "Use https:// (DoH) or tls:// (DoT), or append "
             "#<proxy group> to send it through the proxy.")


_DNS_UNSUPPORTED_SCHEMES = ("h3", "doq", "doh", "dot", "unix")


def _dns_scheme_check(sink: _Sink, server: str, path: str) -> None:
    scheme = server.split("://", 1)[0].lower() if "://" in server else ""
    if scheme in _DNS_UNSUPPORTED_SCHEMES:
        _add(sink, "mihomo/dns-nameserver-scheme-unsupported", path,
             f"Nameserver '{server}' uses scheme '{scheme}://'.")


def _mihomo_dns(sink: _Sink, ctx: _MihomoCtx) -> None:
    cfg = ctx.cfg
    dns = _dict_or_none(cfg.get("dns"))
    hosts = _dict_or_none(cfg.get("hosts"))
    if hosts is not None:
        if not hosts:
            _add(sink, "mihomo/hosts-empty", "hosts")
        for name, value in hosts.items():
            values = value if isinstance(value, list) else [value]
            for item in values:
                if _is_anchor_ref(item):
                    continue
                try:
                    ipaddress.ip_address(str(item).strip())
                except ValueError:
                    # Domain values are legal aliases (kernel-verified
                    # 1.19.35: chain to an IP entry dials that IP);
                    # only non-IP non-domain garbage is rejected.
                    if isinstance(item, str) and re.fullmatch(
                            r"[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*\.?",
                            item.strip()):
                        continue
                    _add(sink, "mihomo/hosts-invalid-address",
                         f"hosts.{name}",
                         f"hosts entry '{name}' has value {item!r}.")
                    break
    if dns is None:
        return
    _run_specs(sink, "dns", dns, "dns.")
    _run_specs(sink, "dns-fallback-filter",
               _dict_or_none(dns.get("fallback-filter")),
               "dns.fallback-filter.")
    mode = str(dns.get("enhanced-mode", "")).lower()
    tun = _dict_or_none(cfg.get("tun")) or {}
    if dns.get("enable") is True and mode in ("", "normal") \
            and tun.get("enable") is True:
        sink.add(Severity.WARN, "mihomo/dns-normal-mode-tun",
                 "DNS enhanced-mode is normal while TUN is on: apps get "
                 "real IPs, so domain-based split routing cannot see the "
                 "names and rules misfire.", "dns.enhanced-mode",
                 "Use enhanced-mode: fake-ip (typical with TUN) or "
                 "redir-host, and keep fake-ip-range out of your LAN.")
    # kernel-measured (1.19.35, v0.65.0): an invalid fake-ip-range
    # fails config load in every enhanced-mode, not just fake-ip.
    _rng_any = dns.get("fake-ip-range")
    if mode != "fake-ip" and isinstance(_rng_any, str) and _rng_any \
            and not _is_anchor_ref(_rng_any):
        _parsed_any = parse_prefix_literal(_rng_any)
        if _parsed_any is None or _parsed_any[0].version != 4:
            sink.add(Severity.ERROR, "mihomo/fake-ip-range-invalid",
                     f"fake-ip-range '{_rng_any}' is not a valid IPv4 "
                     "CIDR range.",
                     "dns.fake-ip-range",
                     "Write it as network/prefix, e.g. 198.18.0.1/16.")
    if mode == "fake-ip":
        rng = dns.get("fake-ip-range")
        if not rng:
            sink.add(Severity.INFO, "mihomo/fake-ip-no-range",
                     "fake-ip mode has no fake-ip-range; mihomo uses its "
                     "default 198.18.0.1/16, which is usually fine — just "
                     "make sure it does not collide with your LAN.",
                     "dns.fake-ip-range",
                     "Set fake-ip-range explicitly, e.g. 198.18.0.1/16.")
        elif isinstance(rng, str) and not _is_anchor_ref(rng):
            # kernel-measured (1.19.35): strict IPv4 prefix only;
            # bare IP, netmask form, /024, zones and IPv4-mapped or
            # IPv6 ranges all fail config load.
            parsed = parse_prefix_literal(rng)
            if parsed is None or parsed[0].version != 4:
                sink.add(Severity.ERROR, "mihomo/fake-ip-range-invalid",
                         f"fake-ip-range '{rng}' is not a valid IPv4 "
                         "CIDR range.",
                         "dns.fake-ip-range",
                         "Write it as network/prefix, e.g. 198.18.0.1/16.")
            else:
                net = parsed[0]
                private = [ipaddress.ip_network(x) for x in
                           ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
                if any(net.overlaps(p) for p in private):
                    sink.add(Severity.ERROR, "mihomo/fake-ip-range-overlap",
                             f"fake-ip-range {rng} overlaps a private LAN "
                             "range: real LAN hosts can be shadowed by "
                             "fake addresses.", "dns.fake-ip-range",
                             "Use 198.18.0.1/16; it is reserved for "
                             "benchmarking and rarely used on LANs.")
                elif net.prefixlen > 24:
                    _add(sink, "mihomo/fake-ip-range-too-small",
                         "dns.fake-ip-range", f"Range {rng}.")
    rng6 = dns.get("fake-ip-range6")
    if isinstance(rng6, str) and rng6 and not _is_anchor_ref(rng6):
        # kernel-measured (1.19.35): strict IPv6 prefix (IPv4-mapped
        # loads); an IPv4 range, bare IP, /018 or zone fails load.
        parsed6 = parse_prefix_literal(rng6)
        if parsed6 is None or parsed6[0].version != 6:
            _add(sink, "mihomo/fake-ip-range6-invalid",
                 "dns.fake-ip-range6", f"Range '{rng6}'.")
    if dns.get("enable") is True and not (
            _dns_entries(dns.get("nameserver"))
            or _dns_entries(dns.get("fallback"))
            or dns.get("nameserver-policy")):
        _add(sink, "mihomo/dns-no-nameserver", "dns.nameserver")
    if mode == "fake-ip" and dns.get("enable") is False:
        _add(sink, "mihomo/dns-disabled-fake-ip", "dns.enable")
    listen = dns.get("listen")
    if isinstance(listen, str) and listen:
        host, _ = _host_port(listen)
        if _host_is_public(host.strip("[]")):
            _add(sink, "mihomo/dns-listen-public", "dns.listen",
                 f"dns.listen is {listen}.")
    for i, server in enumerate(_dns_entries(dns.get("default-nameserver"))):
        host_part = re.sub(r"^[a-z]+://", "", server.lower())
        host_part = host_part.split("/")[0].split("#")[0]
        host_only, _ = _host_port(host_part)
        try:
            ipaddress.ip_address(host_only.strip("[]"))
        except ValueError:
            # kernel-measured (1.19.35): a hostname here is rejected
            # at load ("default nameserver should be pure IP"), while
            # a malformed numeric address (999.999.999.999) loads.
            if re.search(r"[a-z]", host_only):
                _add(sink, "mihomo/default-nameserver-hostname",
                     f"dns.default-nameserver[{i}]",
                     f"Server '{server}'.")
            else:
                _add(sink, "mihomo/default-nameserver-not-ip",
                     f"dns.default-nameserver[{i}]",
                     f"Server '{server}'.")
    # Domain-pattern grammar (v0.70.0, kernel-measured 1.19.35):
    # one validator backs fake-ip-filter (non-rule mode), the two
    # nameserver-policy key sets, fallback-filter.domain and the
    # sniffer domain lists; a bad entry refuses the whole load.
    if str(dns.get("fake-ip-filter-mode", "")).lower() != "rule":
        for i, entry in enumerate(_dns_entries(dns.get("fake-ip-filter"))):
            if _is_anchor_ref(entry):
                continue
            reason = domain_pattern_error(entry)
            if reason:
                _add(sink, "mihomo/fake-ip-filter-domain-invalid",
                     f"dns.fake-ip-filter[{i}]",
                     f"Entry '{entry}': {reason}.")
    _ff = _dict_or_none(dns.get("fallback-filter")) or {}
    for i, entry in enumerate(_dns_entries(_ff.get("domain"))):
        if _is_anchor_ref(entry):
            continue
        reason = domain_pattern_error(entry)
        if reason:
            _add(sink, "mihomo/fallback-filter-domain-invalid",
                 f"dns.fallback-filter.domain[{i}]",
                 f"Entry '{entry}': {reason}.")
    if dns.get("fake-ip-filter") and mode != "fake-ip":
        _add(sink, "mihomo/fake-ip-filter-without-fake-ip",
             "dns.fake-ip-filter")
    if str(dns.get("fake-ip-filter-mode", "")).lower() == "rule":
        for i, entry in enumerate(_dns_entries(dns.get("fake-ip-filter"))):
            if not re.search(r",(fake-ip|real-ip)[ \t\n\r\f\v]*$", entry):
                _add(sink, "mihomo/fake-ip-filter-rule-syntax",
                     f"dns.fake-ip-filter[{i}]", f"Entry '{entry}'.")
    for i, server in enumerate(_dns_entries(dns.get("direct-nameserver"))):
        _dns_scheme_check(sink, server, f"dns.direct-nameserver[{i}]")
    for key in ("nameserver", "fallback", "proxy-server-nameserver"):
        for i, server in enumerate(_dns_entries(dns.get(key))):
            _dns_scheme_check(sink, server, f"dns.{key}[{i}]")
            _dns_plaintext(sink, server, f"dns.{key}[{i}]", key)
            _dns_fragment_check(sink, ctx, server, f"dns.{key}[{i}]")
    for policy_key in ("nameserver-policy",
                       "proxy-server-nameserver-policy"):
        policy = _dict_or_none(dns.get(policy_key))
        if not policy:
            continue
        for name, value in policy.items():
            if isinstance(name, str) and not _is_anchor_ref(name):
                reason = domain_pattern_error(name)
                if reason:
                    _add(sink,
                         f"mihomo/{policy_key}-domain-invalid",
                         f"dns.{policy_key}",
                         f"Key '{name}': {reason}.")
            if not isinstance(value, (str, list)):
                _add(sink, "mihomo/nameserver-policy-value-type",
                     f"dns.{policy_key}.{name}",
                     f"Policy '{name}' is written as {_type_name(value)}.")
                continue
            if isinstance(name, str) and name.startswith("rule-set:"):
                for ref in name[len("rule-set:"):].split(","):
                    if ref.strip() and ref.strip() not in ctx.rule_providers:
                        _add(sink,
                             "mihomo/nameserver-policy-ruleset-undefined",
                             f"dns.{policy_key}",
                             f"rule-set:{ref.strip()} is not defined.")
            # Token-boundary "cn": "geosite:cn" / "+.cn" are local,
            # "cname.example.com" is not a China selector.
            local_key = isinstance(name, str) and (
                re.search(r"(?<![a-z])cn(?![a-z])", name.lower())
                or "private" in name.lower()
                or name.lower().rstrip(".").endswith(
                    (".lan", ".local", ".arpa", ".home", ".internal"))
                or name.lower().rstrip(".") in (
                    "lan", "local", "home", "internal"))
            for server in _dns_entries(value):
                _dns_scheme_check(
                    sink, server, f"dns.{policy_key}.{name}")
                if not local_key:
                    _dns_plaintext(sink, server,
                                   f"dns.{policy_key}.{name}", policy_key)
                _dns_fragment_check(sink, ctx, server,
                                    f"dns.{policy_key}.{name}")
    if dns.get("respect-rules") is True \
            and not _dns_entries(dns.get("proxy-server-nameserver")):
        _add(sink, "mihomo/respect-rules-no-proxy-server-nameserver",
             "dns.respect-rules")
    if dns.get("prefer-h3") is True and dns.get("respect-rules") is True:
        _add(sink, "mihomo/prefer-h3-respect-rules", "dns.prefer-h3")
    if dns.get("fallback-filter") and not _dns_entries(dns.get("fallback")):
        _add(sink, "mihomo/fallback-filter-without-fallback",
             "dns.fallback-filter")
    if dns.get("direct-nameserver-follow-policy") is True \
            and not _dns_entries(dns.get("direct-nameserver")):
        _add(sink, "mihomo/direct-nameserver-follow-policy-useless",
             "dns.direct-nameserver-follow-policy")
    if dns.get("proxy-server-nameserver-policy") \
            and not _dns_entries(dns.get("proxy-server-nameserver")):
        _add(sink, "mihomo/proxy-server-policy-useless",
             "dns.proxy-server-nameserver-policy")
    _ps_policy = _dict_or_none(
        dns.get("proxy-server-nameserver-policy")) or {}
    if any(isinstance(k, str) and k.startswith("rule-set:")
           for k in _ps_policy):
        _hc_on = any(
            isinstance(_dict_or_none(prov), dict)
            and (_dict_or_none(_dict_or_none(prov).get(
                "health-check")) or {}).get("enable") is True
            for prov in ctx.proxy_providers.values())
        if _hc_on:
            _add(sink,
                 "mihomo/proxy-server-policy-ruleset-health-check",
                 "dns.proxy-server-nameserver-policy")
    if dns.get("use-hosts") is False and hosts:
        _add(sink, "mihomo/use-hosts-off-with-hosts", "dns.use-hosts")


def _dns_fragment_check(sink: _Sink, ctx: _MihomoCtx, server: str,
                        path: str) -> None:
    if "#" not in server or ctx.suppress_undefined:
        return
    fragment = server.split("#", 1)[1].split("&")[0].strip()
    # "#disable-qtype-65=true" is a parameter, not a proxy pin
    # (field finding 2026-12-18, external Claude config audit).
    if "=" in fragment:
        return
    if fragment and fragment.upper() != "RULES" \
            and fragment not in ctx.known:
        _add(sink, "mihomo/dns-fragment-proxy-undefined", path,
             f"DNS server '{server}' is pinned to '{fragment}'.")


def _mihomo_tun_sniffer(sink: _Sink, ctx: _MihomoCtx) -> None:
    cfg = ctx.cfg
    tun = _dict_or_none(cfg.get("tun"))
    if tun is not None:
        _run_specs(sink, "tun", tun, "tun.")
        # kernel-measured (1.19.35): route-exclude-address entries
        # are strict prefixes; bare IP, netmask form, /024 and
        # zones fail config load.
        excl = tun.get("route-exclude-address")
        if isinstance(excl, list):
            for i, entry in enumerate(excl):
                if isinstance(entry, str) and not _is_anchor_ref(entry) \
                        and parse_prefix_literal(entry) is None:
                    _add(sink, "mihomo/tun-route-exclude-invalid",
                         f"tun.route-exclude-address[{i}]",
                         f"Entry '{entry}'.")
        dns = _dict_or_none(cfg.get("dns")) or {}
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
        if tun.get("auto-redirect") is True \
                and tun.get("auto-route") is not True:
            _add(sink, "mihomo/tun-auto-redirect-without-auto-route",
                 "tun.auto-redirect")
        if tun.get("strict-route") is True \
                and tun.get("auto-route") is not True \
                and tun.get("enable") is True:
            _add(sink, "mihomo/tun-strict-route-without-auto-route",
                 "tun.strict-route")
        if tun.get("enable") is True and dns.get("enable") is True \
                and str(dns.get("enhanced-mode", "")).lower() == "fake-ip" \
                and not tun.get("dns-hijack") \
                and not tun.get("dns-mode"):
            _add(sink, "mihomo/tun-no-dns-hijack", "tun.dns-hijack")
        if tun.get("dns-hijack") and dns.get("enable") is False:
            _add(sink, "mihomo/tun-dns-hijack-dns-disabled", "tun.dns-hijack")
        mtu = tun.get("mtu")
        if isinstance(mtu, int) and not isinstance(mtu, bool) and mtu != 0 \
                and (mtu < 576 or mtu > 9000):
            _add(sink, "mihomo/tun-mtu-absurd", "tun.mtu",
                 f"Current mtu is {mtu}.")
        if tun.get("include-interface") and tun.get("exclude-interface"):
            _add(sink, "mihomo/tun-interface-include-exclude",
                 "tun.include-interface")
        if tun.get("endpoint-independent-nat") is True:
            _add(sink, "mihomo/tun-endpoint-independent-nat",
                 "tun.endpoint-independent-nat")
    sniffer = _dict_or_none(cfg.get("sniffer"))
    if sniffer is not None:
        _run_specs(sink, "sniffer", sniffer, "sniffer.")
        sniff = _dict_or_none(sniffer.get("sniff"))
        _run_specs(sink, "sniffer-sniff", sniff, "sniffer.sniff.")
        if sniffer.get("enable") is True and not sniff:
            _add(sink, "mihomo/sniffer-no-sniff", "sniffer.sniff")
        if sniff:
            for proto, opts in sniff.items():
                if str(proto).upper() not in ("HTTP", "TLS", "QUIC"):
                    _add(sink, "mihomo/sniffer-unknown-protocol",
                         f"sniffer.sniff.{proto}", f"Protocol '{proto}'.")
                    continue
                if isinstance(opts, dict) and opts.get("ports") is not None:
                    ports = opts["ports"]
                    items = ports if isinstance(ports, list) else [ports]
                    for item in items:
                        if not _format_ok("port-range", item):
                            _add(sink, "mihomo/sniffer-ports-invalid",
                                 f"sniffer.sniff.{proto}.ports",
                                 f"Port entry {item!r}.")
                            break
        for _key in ("skip-domain", "force-domain"):
            for i, entry in enumerate(_dns_entries(sniffer.get(_key))):
                if _is_anchor_ref(entry):
                    continue
                reason = domain_pattern_error(entry)
                if reason:
                    _add(sink, f"mihomo/sniffer-{_key}-invalid",
                         f"sniffer.{_key}[{i}]",
                         f"Entry '{entry}': {reason}.")
        force = {str(v) for v in _list_or_empty(sniffer.get("force-domain"))}
        skip = {str(v) for v in _list_or_empty(sniffer.get("skip-domain"))}
        for domain in sorted(force & skip):
            _add(sink, "mihomo/sniffer-force-skip-overlap",
                 "sniffer.force-domain", f"Domain '{domain}'.")


def _mihomo_misc_sections(sink: _Sink, ctx: _MihomoCtx) -> None:
    cfg = ctx.cfg
    profile = _dict_or_none(cfg.get("profile"))
    _run_specs(sink, "profile", profile, "profile.")
    dns = _dict_or_none(cfg.get("dns")) or {}
    if profile and profile.get("store-fake-ip") is True \
            and str(dns.get("enhanced-mode", "")).lower() != "fake-ip":
        _add(sink, "mihomo/profile-store-fake-ip-no-fake-ip",
             "profile.store-fake-ip")
    experimental = _dict_or_none(cfg.get("experimental"))
    _run_specs(sink, "experimental", experimental, "experimental.")
    if experimental and experimental.get("fingerprints"):
        _add(sink, "mihomo/experimental-fingerprints-deprecated",
             "experimental.fingerprints")
    ntp = _dict_or_none(cfg.get("ntp"))
    _run_specs(sink, "ntp", ntp, "ntp.")
    if ntp:
        if ntp.get("write-to-system") is True:
            _add(sink, "mihomo/ntp-write-to-system", "ntp.write-to-system")
        if ntp.get("enable") is True and not ntp.get("server"):
            _add(sink, "mihomo/ntp-no-server", "ntp.server")
        dialer = _scalar_str(ntp.get("dialer-proxy"))
        if dialer and dialer not in ctx.known \
                and not ctx.suppress_undefined:
            _add(sink, "mihomo/ntp-dialer-proxy-undefined",
                 "ntp.dialer-proxy", f"dialer-proxy '{dialer}'.")
    iptables = _dict_or_none(cfg.get("iptables"))
    _run_specs(sink, "iptables", iptables, "iptables.")
    _run_specs(sink, "clash-for-android",
               _dict_or_none(cfg.get("clash-for-android")),
               "clash-for-android.")
    if iptables and iptables.get("enable") is True:
        if not cfg.get("tproxy-port") and not cfg.get("redir-port"):
            _add(sink, "mihomo/iptables-no-transparent-port", "iptables")
        tun = _dict_or_none(cfg.get("tun")) or {}
        if tun.get("enable") is True:
            _add(sink, "mihomo/iptables-and-tun", "iptables")


_PROXY_NETWORKS = {
    "vmess": {"tcp", "ws", "http", "h2", "grpc", "mkcp", "mekya", ""},
    "vless": {"tcp", "ws", "http", "h2", "grpc", "xhttp", ""},
    "trojan": {"tcp", "ws", "grpc", "http", "h2", ""},
}
_NO_SERVER_TYPES = {"direct", "reject", "pass", "dns", "rematch",
                    "compatible", "easytier", "zerotier", "tailscale"}
_PASSWORD_TYPES = {"ss", "ssr", "trojan", "hysteria2", "tuic", "anytls"}


def _mihomo_proxies(sink: _Sink, ctx: _MihomoCtx) -> None:
    seen: dict[str, int] = {}
    dialer_edges: dict[str, str] = {}
    for i, proxy in enumerate(ctx.proxies):
        path = f"proxies[{i}]"
        if _is_anchor_ref(proxy):
            continue
        if not isinstance(proxy, dict):
            _add(sink, "mihomo/proxy-not-mapping", path,
                 f"proxies[{i}] is written as {_type_name(proxy)}.")
            continue
        _run_specs(sink, "proxy", proxy, f"{path}.")
        name = _name_of(proxy)
        if name is not None:
            if name in seen:
                sink.add(Severity.ERROR, "mihomo/duplicate-name",
                         f"Duplicate proxy name '{name}'.", path,
                         "Names must be unique; rules and groups refer "
                         "to them.")
            seen[name] = i
            if name in ctx.group_names:
                _add(sink, "mihomo/proxy-name-collision", path,
                     f"'{name}' is both a proxy and a proxy-group.")
        ptype = str(proxy.get("type", "")).lower()
        if ptype and ptype not in PROXY_TYPES:
            _add(sink, "mihomo/proxy-type-unknown", f"{path}.type",
                 f"Type '{proxy.get('type')}'.")
        raw_ptype = proxy.get("type")
        if raw_ptype in ("pass", "compatible"):
            _add(sink, "mihomo/proxy-type-unsupported", f"{path}.type",
                 f"Node '{name or i}' has type '{raw_ptype}'.")
        elif isinstance(raw_ptype, str) and raw_ptype != ptype \
                and ptype in PROXY_TYPES \
                and ptype not in ("pass", "compatible"):
            _add(sink, "mihomo/type-case-mismatch", f"{path}.type",
                 f"Node '{name or i}' has type '{raw_ptype}'.")
        if f"proxy-{ptype}" in _SPECS_BY_SECTION:
            _run_specs(sink, f"proxy-{ptype}", proxy, f"{path}.")
        label = f"Node '{name or i}' ({ptype or 'unknown type'})"
        if ptype and ptype not in _NO_SERVER_TYPES:
            if not proxy.get("server") and not proxy.get("peers"):
                _add(sink, "mihomo/proxy-server-missing", f"{path}.server",
                     f"{label} has no server.")
            port_missing = proxy.get("port") is None
            if ptype == "hysteria2" and proxy.get("ports"):
                port_missing = False
            if ptype == "mieru" and proxy.get("port-range"):
                port_missing = False
            if ptype == "wireguard" and proxy.get("peers"):
                port_missing = False
            if port_missing:
                _add(sink, "mihomo/proxy-port-missing", f"{path}.port",
                     f"{label} has no port.")
        if proxy.get("skip-cert-verify") is True:
            if proxy.get("fingerprint"):
                _add(sink, "mihomo/proxy-skip-cert-verify-pinned",
                     f"{path}.skip-cert-verify", f"{label}.")
            else:
                _add(sink, "mihomo/proxy-skip-cert-verify",
                     f"{path}.skip-cert-verify", f"{label}.")
        # SNI hostname grammar, kernel-measured (v0.81.0, see
        # sni_literal.py): load-lazy, sent verbatim on the wire.
        from .sni_literal import is_sni_hostname
        for _sni_field in ("sni", "servername"):
            _sni = proxy.get(_sni_field)
            if isinstance(_sni, str) and _sni \
                    and not is_sni_hostname(_sni):
                _add(sink, "mihomo/proxy-sni-not-hostname",
                     f"{path}.{_sni_field}",
                     f"{label} {_sni_field} {_sni!r}.")
        dialer = _scalar_str(proxy.get("dialer-proxy"))
        if dialer:
            if name and dialer == name:
                _add(sink, "mihomo/proxy-dialer-proxy-self",
                     f"{path}.dialer-proxy", f"{label}.")
            elif dialer not in ctx.known and not ctx.suppress_undefined:
                _add(sink, "mihomo/proxy-dialer-proxy-undefined",
                     f"{path}.dialer-proxy",
                     f"{label} dials through '{dialer}'.")
            if name:
                dialer_edges[name] = dialer
        password = proxy.get("password")
        if ptype in _PASSWORD_TYPES and isinstance(password, str) \
                and password and _weak_secret(password):
            _add(sink, "mihomo/proxy-password-weak", f"{path}.password",
                 f"{label} password is short or a placeholder.")
        if ptype == "snell" and isinstance(proxy.get("psk"), str) \
                and proxy["psk"] and _weak_secret(proxy["psk"]):
            _add(sink, "mihomo/proxy-password-weak", f"{path}.psk",
                 f"{label} psk is short or a placeholder.")
        network = str(proxy.get("network", "")).lower()
        if ptype in _PROXY_NETWORKS and network not in _PROXY_NETWORKS[ptype]:
            _add(sink, "mihomo/proxy-network-unknown", f"{path}.network",
                 f"{label} uses network '{proxy.get('network')}'.")
        if network == "ws" and ptype in _PROXY_NETWORKS \
                and not proxy.get("ws-opts"):
            _add(sink, "mihomo/proxy-ws-opts-missing", f"{path}.ws-opts",
                 f"{label} uses ws transport.")
        if network == "grpc" and ptype in _PROXY_NETWORKS:
            grpc = _dict_or_none(proxy.get("grpc-opts")) or {}
            if not grpc.get("grpc-service-name"):
                _add(sink, "mihomo/proxy-grpc-service-missing",
                     f"{path}.grpc-opts", f"{label} uses grpc transport.")
        ws = _dict_or_none(proxy.get("ws-opts"))
        if ws is not None:
            _run_specs(sink, "proxy-ws-opts", ws, f"{path}.ws-opts.")
            ws_path = ws.get("path")
            if isinstance(ws_path, str) and ws_path \
                    and not ws_path.startswith("/"):
                _add(sink, "mihomo/proxy-ws-path-invalid",
                     f"{path}.ws-opts.path", f"{label} path {ws_path!r}.")
        # Percent-escape grammar, kernel-measured (v0.97.0, see
        # path_literal.py): mihomo loads a bad escape, so warn.
        from .path_literal import has_bad_percent_escape as _bad_esc
        for _opts_key in ("ws-opts", "xhttp-opts", "h2-opts",
                          "http-opts"):
            _opts = _dict_or_none(proxy.get(_opts_key)) or {}
            _pv = _opts.get("path")
            for _item in (_pv if isinstance(_pv, list) else [_pv]):
                if _bad_esc(_item):
                    _add(sink, "mihomo/proxy-path-escape-invalid",
                         f"{path}.{_opts_key}.path",
                         f"{label} path {_item!r}.")
        grpc = _dict_or_none(proxy.get("grpc-opts"))
        if grpc is not None:
            _run_specs(sink, "proxy-grpc-opts", grpc, f"{path}.grpc-opts.")
        # Host header grammar, kernel-measured (v0.87.0, see
        # host_literal.py): load-lazy on all three cores.
        from .host_literal import is_http_host as _is_host
        _host_candidates = []
        for _opts_key in ("ws-opts", "http-opts", "xhttp-opts"):
            _opts = _dict_or_none(proxy.get(_opts_key)) or {}
            _hdrs = _dict_or_none(_opts.get("headers")) or {}
            for _hk, _hv in _hdrs.items():
                if str(_hk).lower() == "host":
                    _host_candidates.append(
                        (_hv, f"{path}.{_opts_key}.headers.{_hk}"))
            if _opts_key == "xhttp-opts":
                _host_candidates.append(
                    (_opts.get("host"), f"{path}.xhttp-opts.host"))
        # Header name/value grammar, kernel-measured
        # (v0.98.0, see header_literal.py): non-token names
        # are silently dropped, CR/LF values are rewritten,
        # other controls go out verbatim; mihomo loads all.
        from .header_literal import (
            is_valid_header_name as _valid_hname,
            is_valid_header_value as _valid_hvalue)
        for _opts_key in ("ws-opts", "http-opts", "xhttp-opts"):
            _opts = _dict_or_none(proxy.get(_opts_key)) or {}
            _hdrs = _dict_or_none(_opts.get("headers")) or {}
            for _hk, _hv in _hdrs.items():
                if not _valid_hname(_hk):
                    _add(sink, "mihomo/proxy-header-name-invalid",
                         f"{path}.{_opts_key}.headers",
                         f"{label} header name {_hk!r}.")
                for _item in (_hv if isinstance(_hv, list)
                              else [_hv]):
                    if isinstance(_item, str) \
                            and not _valid_hvalue(_item):
                        _add(sink,
                             "mihomo/proxy-header-value-invalid",
                             f"{path}.{_opts_key}.headers.{_hk}",
                             f"{label} header {_hk!r} value "
                             "contains control characters.")
        # HTTP method grammar, kernel-measured (v0.99.0,
        # see header_literal.py): http-opts sends a
        # non-token method verbatim in the request line;
        # xhttp-opts uplink-http-method loads but the
        # uplink request is never sent.
        from .header_literal import (
            is_valid_http_method as _valid_method)
        for _opts_key, _field in (
                ("http-opts", "method"),
                ("xhttp-opts", "uplink-http-method")):
            _opts = _dict_or_none(proxy.get(_opts_key)) or {}
            _method = _opts.get(_field)
            if isinstance(_method, str) and _method \
                    and not _valid_method(_method):
                _add(sink, "mihomo/proxy-http-method-invalid",
                     f"{path}.{_opts_key}.{_field}",
                     f"{label} method {_method!r}.")
        _h2 = _dict_or_none(proxy.get("h2-opts")) or {}
        _host_candidates.append((_h2.get("host"),
                                 f"{path}.h2-opts.host"))
        for _hv, _hp in _host_candidates:
            for _item in (_hv if isinstance(_hv, list) else [_hv]):
                if isinstance(_item, str) and _item \
                        and not _is_host(_item):
                    _add(sink, "mihomo/proxy-host-not-hostname", _hp,
                         f"{label} Host {_item!r}.")
        reality = _dict_or_none(proxy.get("reality-opts"))
        if reality is not None:
            _run_specs(sink, "proxy-reality-opts", reality,
                       f"{path}.reality-opts.")
            pub = reality.get("public-key")
            # Kernel-measured (mihomo 1.19.35, v0.73.0): raw
            # 43-char key in either alphabet; padding, mixed
            # alphabets and surrounding whitespace refuse load
            # ("invalid REALITY public key"), hence error
            # severity since v0.95.0; same for short-id below
            # ("invalid REALITY short id").
            from .key32_literal import parse_key32
            if isinstance(pub, str) and pub and not parse_key32(
                    pub, "raw-any"):
                _add(sink, "mihomo/proxy-reality-public-key-invalid",
                     f"{path}.reality-opts.public-key", f"{label}.")
            short_id = reality.get("short-id")
            if isinstance(short_id, float):
                # Unquoted hex like 12e34 parsed as a number; the
                # original short-id text is lost. Quote it.
                _add(sink, "mihomo/proxy-reality-short-id-invalid",
                     f"{path}.reality-opts.short-id",
                     f"{label} short-id parsed as a number; "
                     f"quote it in YAML.")
            elif isinstance(short_id, (str, int)) \
                    and str(short_id) != "":
                sid = str(short_id)
                if len(sid) > 16 or len(sid) % 2 \
                        or not re.fullmatch(r"[0-9A-Fa-f]+", sid):
                    _add(sink, "mihomo/proxy-reality-short-id-invalid",
                         f"{path}.reality-opts.short-id",
                         f"{label} short-id {redacted_value(sid)}.")
            if proxy.get("tls") is not True:
                _add(sink, "mihomo/proxy-reality-without-tls",
                     f"{path}.reality-opts", f"{label}.")
            if reality.get("support-x25519mlkem768") is not True:
                _add(sink, "mihomo/reality-mlkem-not-enabled",
                     f"{path}.reality-opts.support-x25519mlkem768",
                     f"{label}.")
            else:
                _fp = str(proxy.get("client-fingerprint") or "").lower()
                if _fp and not _fp.startswith("chrome"):
                    _add(sink, "mihomo/reality-mlkem-fingerprint",
                         f"{path}.client-fingerprint", f"{label}.")
        for _key, _sec in (
                ("http-opts", "proxy-http-opts"), ("h2-opts", "proxy-h2-opts"),
                ("xhttp-opts", "proxy-xhttp-opts"),
                ("mkcp-opts", "proxy-mkcp-opts"),
                ("mekya-opts", "proxy-mekya-opts"),
                ("ech-opts", "proxy-ech-opts"),
                ("shadow-tls-opts", "proxy-shadow-tls-opts"),
                ("restls-opts", "proxy-restls-opts"),
                ("jls-opts", "proxy-jls-opts"), ("smux", "proxy-smux"),
                ("ip-stack", "proxy-ip-stack"),
                ("httpmask", "proxy-httpmask"),
                ("realm-opts", "proxy-realm-opts"),
                ("amnezia-wg-option", "proxy-amnezia")):
            _obj = _dict_or_none(proxy.get(_key))
            if _obj is not None:
                _run_specs(sink, _sec, _obj, f"{path}.{_key}.")
        _xhttp = _dict_or_none(proxy.get("xhttp-opts")) or {}
        for _key, _sec in (("reuse-settings", "proxy-xhttp-reuse"),
                           ("download-settings", "proxy-xhttp-download")):
            _obj = _dict_or_none(_xhttp.get(_key))
            if _obj is not None:
                _run_specs(sink, _sec, _obj,
                           f"{path}.xhttp-opts.{_key}.")
        _dl = _dict_or_none(_xhttp.get("download-settings")) or {}
        _dl_reuse = _dict_or_none(_dl.get("reuse-settings"))
        if _dl_reuse is not None:
            _run_specs(sink, "proxy-xhttp-reuse", _dl_reuse,
                       f"{path}.xhttp-opts.download-settings."
                       "reuse-settings.")
        _smux = _dict_or_none(proxy.get("smux")) or {}
        _brutal = _dict_or_none(_smux.get("brutal-opts"))
        if _brutal is not None:
            _run_specs(sink, "proxy-smux-brutal", _brutal,
                       f"{path}.smux.brutal-opts.")
        if _smux.get("max-streams") is not None and (
                _smux.get("max-connections") is not None
                or _smux.get("min-streams") is not None):
            _add(sink, "mihomo/proxy-smux-streams-conflict",
                 f"{path}.smux", f"{label}.")
        _mekya = _dict_or_none(proxy.get("mekya-opts")) or {}
        _kcp = _dict_or_none(_mekya.get("kcp"))
        if _kcp is not None:
            _run_specs(sink, "proxy-mkcp-opts", _kcp,
                       f"{path}.mekya-opts.kcp.")
        _ech = _dict_or_none(proxy.get("ech-opts"))
        if ptype == "tuic" and _ech is not None \
                and _ech.get("enable") is not False:
            _add(sink, "mihomo/tuic-ech-opts-ignored",
                 f"{path}.ech-opts", f"{label}.")
        # ECH literal grammar, kernel-measured (v0.75.0, see
        # ech_literal.py): bare padded base64 only when enabled.
        from .ech_literal import std_padded_b64 as _ech_b64
        for _opts, _opath in (
                (_ech, f"{path}.ech-opts"),
                (_dict_or_none(_dl.get("ech-opts")),
                 f"{path}.xhttp-opts.download-settings.ech-opts")):
            if _opts is not None and _opts.get("enable") is True:
                _cfg = _opts.get("config")
                if _cfg not in (None, "") and not _ech_b64(_cfg):
                    _add(sink, "mihomo/proxy-ech-config-not-base64",
                         f"{_opath}.config", f"{label}.")
        if proxy.get("ca-str") not in (None, ""):
            from .pem_literal import certificate_ok as _ca_ok
            if not _ca_ok(proxy.get("ca-str"), pool=True):
                _add(sink, "mihomo/certificate-not-pem",
                     f"{path}.ca-str", f"{label}.")
        _mihomo_tlsmirror(sink, proxy, ptype, path, label)
        _mihomo_amnezia(sink, proxy, path, label)
        _mihomo_proxy_type_semantics(sink, proxy, ptype, path, label)
    # dialer-proxy cycles
    for start in dialer_edges:
        seen_path: list[str] = []
        node = start
        while node in dialer_edges and node not in seen_path:
            seen_path.append(node)
            node = dialer_edges[node]
        if node == start and len(seen_path) > 1:
            _add(sink, "mihomo/proxy-dialer-cycle", "proxies",
                 "Chain: " + " -> ".join(seen_path + [start]) + ".")
            break



def _b64_len(value) -> int | None:
    """Decoded length of a base64 string, or None if not base64."""
    if not isinstance(value, str) or not value.strip():
        return None
    raw = decode_b64_strict(value.strip())
    return None if raw is None else len(raw)


def _mihomo_tlsmirror(sink: _Sink, proxy: dict, ptype: str,
                      path: str, label: str) -> None:
    """tlsmirror-opts internals (official TLS page, checked 2026-12-16).

    VMess-only and requires tls: true; primary-key is required base64
    of 32 bytes; explicit-nonce-ciphersuites are uint16 TLS IDs;
    embedded-traffic-generator steps redirect via next-step
    goto-location indices into the steps list.
    """
    tm = _dict_or_none(proxy.get("tlsmirror-opts"))
    if tm is None:
        return
    base = f"{path}.tlsmirror-opts"
    _run_specs(sink, "proxy-tlsmirror-opts", tm, f"{base}.")
    if ptype and ptype != "vmess":
        _add(sink, "mihomo/proxy-tlsmirror-non-vmess", base,
             f"{label} type is '{ptype}'.")
    if proxy.get("tls") is not True:
        _add(sink, "mihomo/proxy-tlsmirror-without-tls", base,
             f"{label}.")
    key = tm.get("primary-key")
    if isinstance(key, str) and key and _b64_len(key) != 32:
        _add(sink, "mihomo/proxy-tlsmirror-primary-key-malformed",
             f"{base}.primary-key", f"{label}.")
    suites = tm.get("explicit-nonce-ciphersuites")
    if isinstance(suites, list):
        for i, entry in enumerate(suites):
            if isinstance(entry, bool) or not isinstance(entry, int) \
                    or not 0 <= entry <= 65535:
                _add(sink, "mihomo/proxy-tlsmirror-ciphersuite-invalid",
                     f"{base}.explicit-nonce-ciphersuites[{i}]",
                     f"{label} entry {entry!r}.")
                break
    for _key, _sec in (
            ("defer-instance-derived-write-time", "proxy-tlsmirror-defer"),
            ("transport-layer-padding", "proxy-tlsmirror-padding"),
            ("connection-enrolment", "proxy-tlsmirror-enrolment"),
            ("embedded-traffic-generator", "proxy-tlsmirror-generator")):
        _obj = _dict_or_none(tm.get(_key))
        if _obj is not None:
            _run_specs(sink, _sec, _obj, f"{base}.{_key}.")
    gen = _dict_or_none(tm.get("embedded-traffic-generator")) or {}
    steps = gen.get("steps")
    if not isinstance(steps, list):
        return
    for i, step in enumerate(steps):
        step = _dict_or_none(step)
        if step is None:
            continue
        sp = f"{base}.embedded-traffic-generator.steps[{i}]"
        _run_specs(sink, "proxy-tlsmirror-step", step, f"{sp}.")
        wait = _dict_or_none(step.get("wait-time"))
        if wait is not None:
            _run_specs(sink, "proxy-tlsmirror-step-wait", wait,
                       f"{sp}.wait-time.")
        headers = step.get("headers")
        if isinstance(headers, list):
            for j, header in enumerate(headers):
                header = _dict_or_none(header)
                if header is None:
                    continue
                hp = f"{sp}.headers[{j}]"
                _run_specs(sink, "proxy-tlsmirror-header", header,
                           f"{hp}.")
                if header.get("value") is not None \
                        and header.get("values") is not None:
                    _add(sink, "mihomo/proxy-tlsmirror-header-ambiguous",
                         hp, f"{label} header "
                         f"'{header.get('name', '')}'.")
        nxt = step.get("next-step")
        if isinstance(nxt, list):
            for j, entry in enumerate(nxt):
                entry = _dict_or_none(entry)
                if entry is None:
                    continue
                np_ = f"{sp}.next-step[{j}]"
                _run_specs(sink, "proxy-tlsmirror-next", entry,
                           f"{np_}.")
                goto = entry.get("goto-location")
                if isinstance(goto, int) \
                        and not isinstance(goto, bool) \
                        and goto >= len(steps):
                    _add(sink,
                         "mihomo/proxy-tlsmirror-goto-out-of-range",
                         f"{np_}.goto-location",
                         f"{label} goto-location {goto} with "
                         f"{len(steps)} step(s).")


def _mihomo_amnezia(sink: _Sink, proxy: dict, path: str,
                    label: str) -> None:
    """AmneziaWG version gates (official WireGuard page, 2026-12-16).

    Only an explicitly configured version is judged: j1/j2/j3/itime
    were removed in v2+; header-protection-key, content-padding-
    addition, rekey-*, reject-after-time, keepalive-timeout and
    max-handshake-attempts need v3; random-trailers/disable-cookies
    need v3.1 (flagged only below v3, since 3 vs 3.1 is not
    distinguishable from the integer version field).
    """
    awg = _dict_or_none(proxy.get("amnezia-wg-option"))
    if awg is None:
        return
    base = f"{path}.amnezia-wg-option"
    jmin, jmax = awg.get("jmin"), awg.get("jmax")
    if isinstance(jmin, int) and isinstance(jmax, int) \
            and not isinstance(jmin, bool) \
            and not isinstance(jmax, bool) and jmin > jmax:
        _add(sink, "mihomo/proxy-amnezia-jmin-jmax-inverted", base,
             f"{label} jmin {jmin} > jmax {jmax}.")
    hpk = awg.get("header-protection-key")
    if isinstance(hpk, str) and hpk.strip() and _b64_len(hpk) != 32:
        _add(sink,
             "mihomo/proxy-amnezia-header-protection-key-malformed",
             f"{base}.header-protection-key", f"{label}.")
    version = awg.get("version")
    if isinstance(version, bool) or not isinstance(version, (int, float)):
        return
    removed_v2 = ("j1", "j2", "j3", "itime")
    needs_v3 = ("header-protection-key", "content-padding-addition",
                "rekey-after-time", "rekey-timeout",
                "reject-after-time", "keepalive-timeout",
                "max-handshake-attempts", "random-trailers",
                "disable-cookies")
    for field in removed_v2:
        if version >= 2 and awg.get(field) not in (None, ""):
            _add(sink, "mihomo/proxy-amnezia-version-field-mismatch",
                 f"{base}.{field}",
                 f"{label} {field} with version {version:g}.")
    for field in needs_v3:
        if version < 3 and awg.get(field) not in (None, ""):
            _add(sink, "mihomo/proxy-amnezia-version-field-mismatch",
                 f"{base}.{field}",
                 f"{label} {field} with version {version:g}.")

_CLIENT_FINGERPRINTS = {"chrome", "firefox", "safari", "ios",
                        "android", "edge", "360", "qq", "random",
                        "randomized"}


def _mihomo_proxy_type_semantics(sink: _Sink, proxy: dict, ptype: str,
                                 path: str, label: str) -> None:
    _cfp = proxy.get("client-fingerprint")
    if isinstance(_cfp, str) and _cfp.strip():
        _cfp_norm = _cfp.strip().lower()
        # kernel-measured (1.19.35): unknown values load silently and
        # apply no fingerprint.  Versioned names (chrome_120) are
        # accepted shapes in the wild, so they stay quiet.
        if _cfp_norm not in _CLIENT_FINGERPRINTS and not re.fullmatch(
                r"(chrome|firefox|safari|ios|android|edge)_[0-9_]+",
                _cfp_norm):
            _add(sink, "mihomo/proxy-client-fingerprint-unknown",
                 f"{path}.client-fingerprint",
                 f"{label} client-fingerprint '{_cfp}'.")
    if ptype == "ss":
        # kernel-measured (1.19.35): cipher names are case-sensitive
        # (AES-128-GCM is rejected as unknown method).
        cipher_raw = str(proxy.get("cipher", ""))
        cipher = cipher_raw.lower()
        if cipher_raw and cipher_raw not in SS_CIPHERS:
            _add(sink, "mihomo/proxy-ss-cipher-unknown", f"{path}.cipher",
                 f"{label} cipher '{proxy.get('cipher')}'.")
        elif cipher == "none":
            _add(sink, "mihomo/proxy-ss-cipher-none", f"{path}.cipher",
                 f"{label}.")
        elif cipher in SS_STREAM_CIPHERS:
            _add(sink, "mihomo/proxy-ss-cipher-stream", f"{path}.cipher",
                 f"{label} cipher '{cipher}'.")
        if cipher.startswith("2022-blake3"):
            password = proxy.get("password")
            need = 16 if "aes-128" in cipher else 32
            # Kernel-measured (1.19.35, ss2022_literal): every
            # colon-chain part must be a strict padded-base64 key
            # of the exact length (aes only); a bad key refuses
            # the whole config test, so this is an error.
            from .ss2022_literal import client_chain_ok
            if password and not client_chain_ok(cipher, password):
                _add(sink, "mihomo/proxy-ss-2022-key-length",
                     f"{path}.password",
                     f"{label} cipher {cipher} needs a {need}-byte key.")
        if proxy.get("plugin") and not proxy.get("plugin-opts"):
            _add(sink, "mihomo/proxy-ss-plugin-opts-missing",
                 f"{path}.plugin-opts", f"{label}.")
    elif ptype == "ssr":
        cipher = str(proxy.get("cipher", "")).lower()
        if cipher and cipher not in SSR_CIPHERS:
            _add(sink, "mihomo/proxy-ssr-cipher-unknown", f"{path}.cipher",
                 f"{label} cipher '{proxy.get('cipher')}'.")
    elif ptype == "vmess":
        alter = proxy.get("alterId")
        if isinstance(alter, int) and alter != 0:
            _add(sink, "mihomo/proxy-vmess-alterid-nonzero",
                 f"{path}.alterId", f"{label} alterId is {alter}.")
        if str(proxy.get("cipher", "")).lower() in ("none", "zero"):
            _add(sink, "mihomo/proxy-vmess-cipher-none", f"{path}.cipher",
                 f"{label}.")
    elif ptype == "vless":
        if str(proxy.get("flow", "")).lower() == "xtls-rprx-vision":
            if proxy.get("tls") is not True and not proxy.get("reality-opts"):
                _add(sink, "mihomo/proxy-vless-flow-without-tls",
                     f"{path}.flow", f"{label}.")
            network = str(proxy.get("network", "")).lower()
            if network not in ("", "tcp"):
                _add(sink, "mihomo/proxy-vless-flow-with-transport",
                     f"{path}.flow", f"{label} network is '{network}'.")
    elif ptype == "trojan":
        if proxy.get("tls") is False:
            _add(sink, "mihomo/proxy-trojan-tls-disabled", f"{path}.tls",
                 f"{label}.")
    elif ptype == "hysteria":
        if not proxy.get("auth-str") and not proxy.get("auth"):
            _add(sink, "mihomo/proxy-hysteria-auth-missing", path,
                 f"{label}.")
        if proxy.get("up") is None and proxy.get("down") is None:
            _add(sink, "mihomo/proxy-hysteria-bandwidth-missing", path,
                 f"{label}.")
    elif ptype == "hysteria2":
        if proxy.get("obfs") and not proxy.get("obfs-password"):
            _add(sink, "mihomo/proxy-hysteria2-obfs-no-password",
                 f"{path}.obfs-password", f"{label}.")
        if proxy.get("obfs-password") and not proxy.get("obfs"):
            _add(sink, "mihomo/proxy-hysteria2-obfs-password-unused",
                 f"{path}.obfs-password", f"{label}.")
    elif ptype == "tuic":
        has_token = bool(proxy.get("token"))
        has_v5 = bool(proxy.get("uuid") or proxy.get("password"))
        if has_token and has_v5:
            _add(sink, "mihomo/proxy-tuic-credentials-conflict", path,
                 f"{label}.")
        elif not has_token and not (proxy.get("uuid")
                                    and proxy.get("password")):
            _add(sink, "mihomo/proxy-tuic-credentials-missing", path,
                 f"{label}.")
        if proxy.get("reduce-rtt") is True:
            _add(sink, "mihomo/proxy-tuic-reduce-rtt",
                 f"{path}.reduce-rtt", f"{label}.")
        if proxy.get("disable-sni") is True:
            _add(sink, "mihomo/proxy-tuic-disable-sni",
                 f"{path}.disable-sni", f"{label}.")
    elif ptype == "wireguard":
        if not proxy.get("peers"):
            if not proxy.get("public-key"):
                _add(sink, "mihomo/proxy-wireguard-public-key-missing",
                     f"{path}.public-key", f"{label}.")
            if not proxy.get("ip") and not proxy.get("ipv6"):
                _add(sink, "mihomo/proxy-wireguard-ip-missing",
                     f"{path}.ip", f"{label}.")
        allowed = proxy.get("allowed-ips")
        if isinstance(allowed, list) and not allowed:
            _add(sink, "mihomo/proxy-wireguard-allowed-ips-empty",
                 f"{path}.allowed-ips", f"{label}.")
        reserved = proxy.get("reserved")
        if reserved is not None:
            ok = isinstance(reserved, list) and len(reserved) == 3 and all(
                isinstance(v, int) and not isinstance(v, bool)
                and 0 <= v <= 255 for v in reserved)
            if not ok:
                _add(sink, "mihomo/proxy-wireguard-reserved-invalid",
                     f"{path}.reserved", f"{label} reserved {reserved!r}.")
    elif ptype == "snell":
        version = proxy.get("version")
        if proxy.get("udp") is True and isinstance(version, int) \
                and version < 3:
            _add(sink, "mihomo/proxy-snell-udp-old-version",
                 f"{path}.version", f"{label} version is {version}.")
        # userkey/mode are v6-only; mihomo rejects userkey on older
        # versions and over 255 bytes (PR #3460, v1.19.35).
        userkey = proxy.get("userkey")
        if isinstance(userkey, str) and userkey:
            if version != 6:
                _add(sink, "mihomo/proxy-snell-userkey-version",
                     f"{path}.userkey",
                     f"{label} version is {version!r}.")
            if len(userkey.encode("utf-8")) > 255:
                _add(sink, "mihomo/proxy-snell-userkey-too-long",
                     f"{path}.userkey",
                     f"{label} userkey is "
                     f"{len(userkey.encode('utf-8'))} bytes.")
        if proxy.get("mode") and version != 6:
            _add(sink, "mihomo/proxy-snell-mode-version",
                 f"{path}.mode", f"{label} version is {version!r}.")
        obfs_opts = _dict_or_none(proxy.get("obfs-opts")) or {}
        obfs_mode = str(obfs_opts.get("mode", "")).lower()
        if obfs_mode and obfs_mode not in (
                "http", "tls", "shadow-tls", "restls", "jls"):
            _add(sink, "mihomo/proxy-snell-obfs-mode-unknown",
                 f"{path}.obfs-opts.mode", f"{label} mode '{obfs_mode}'.")
    elif ptype in ("socks5", "http"):
        if bool(proxy.get("username")) != bool(proxy.get("password")):
            _add(sink, "mihomo/proxy-username-password-pair", path,
                 f"{label}.")
    elif ptype == "ssh":
        if not proxy.get("password") and not proxy.get("private-key"):
            _add(sink, "mihomo/proxy-ssh-no-credential", path, f"{label}.")
        if proxy.get("private-key-passphrase") \
                and not proxy.get("private-key"):
            _add(sink, "mihomo/proxy-ssh-passphrase-without-key",
                 f"{path}.private-key-passphrase", f"{label}.")
    elif ptype == "anytls":
        if proxy.get("client-metadata"):
            _add(sink, "mihomo/proxy-anytls-client-metadata",
                 f"{path}.client-metadata", f"{label}.")
    elif ptype == "sudoku":
        pmin, pmax = proxy.get("padding-min"), proxy.get("padding-max")
        if isinstance(pmin, int) and isinstance(pmax, int) \
                and pmin > pmax:
            _add(sink, "mihomo/proxy-sudoku-padding-order",
                 f"{path}.padding-min",
                 f"{label} padding-min {pmin} > padding-max {pmax}.")
        table = proxy.get("custom-table")
        if isinstance(table, str) and table and not (
                len(table) == 8 and table.count("x") == 2
                and table.count("p") == 2 and table.count("v") == 4):
            _add(sink, "mihomo/proxy-sudoku-custom-table-invalid",
                 f"{path}.custom-table", f"{label} table {table!r}.")
    elif ptype == "trusttunnel":
        if proxy.get("max-streams") is not None and (
                proxy.get("max-connections") is not None
                or proxy.get("min-streams") is not None):
            _add(sink, "mihomo/proxy-trusttunnel-streams-conflict",
                 path, f"{label}.")
    elif ptype == "openvpn":
        if not (proxy.get("username") and proxy.get("password")) \
                and not (proxy.get("cert") and proxy.get("key")):
            _add(sink, "mihomo/proxy-openvpn-no-auth", path, f"{label}.")
        wraps = [k for k in ("tls-auth", "tls-crypt", "tls-crypt-v2")
                 if proxy.get(k)]
        if len(wraps) > 1:
            _add(sink, "mihomo/proxy-openvpn-tls-wrap-conflict",
                 path, f"{label} sets {', '.join(wraps)}.")
    elif ptype == "masque":
        if str(proxy.get("network", "")).lower() == "h3-l4proxy" \
                and proxy.get("udp") is True:
            _add(sink, "mihomo/proxy-masque-h3-l4proxy-udp",
                 f"{path}.network", f"{label}.")
    elif ptype == "zerotier":
        net = proxy.get("network")
        if net is not None and not (
                isinstance(net, str)
                and re.fullmatch(r"[0-9A-Fa-f]{16}", net.strip())):
            _add(sink, "mihomo/proxy-zerotier-network-invalid",
                 f"{path}.network", f"{label} network {net!r}.")


def _mihomo_groups(sink: _Sink, ctx: _MihomoCtx) -> None:
    seen: dict[str, int] = {}
    edges: dict[str, list[str]] = {}
    for i, group in enumerate(ctx.groups):
        path = f"proxy-groups[{i}]"
        if _is_anchor_ref(group):
            continue
        if not isinstance(group, dict):
            _add(sink, "mihomo/group-not-mapping", path,
                 f"proxy-groups[{i}] is written as {_type_name(group)}.")
            continue
        _run_specs(sink, "group", group, f"{path}.")
        name = _name_of(group)
        if name is not None:
            if name in seen:
                _add(sink, "mihomo/group-duplicate-name", path,
                     f"Group '{name}' repeats.")
            seen[name] = i
        gtype = str(group.get("type", "")).lower()
        label = f"Group '{name or i}' ({gtype or 'unknown type'})"
        raw_gtype = group.get("type")
        if isinstance(raw_gtype, str) and raw_gtype != gtype and gtype in (
                "select", "url-test", "fallback", "load-balance",
                "relay"):
            _add(sink, "mihomo/type-case-mismatch", f"{path}.type",
                 f"Group '{name or i}' has type '{raw_gtype}'.")
        if raw_gtype == "relay":
            _add(sink, "mihomo/group-relay-deprecated", f"{path}.type",
                 f"{label}.")
        members = group.get("proxies")
        member_names = [m for m in _list_or_empty(members)
                        if isinstance(m, str) and not _is_anchor_ref(m)]
        use = [u for u in _list_or_empty(group.get("use"))
               if isinstance(u, str)]
        has_source = bool(member_names or use
                          or group.get("include-all") is True
                          or group.get("include-all-providers") is True
                          or group.get("include-all-proxies") is True)
        if not has_source:
            sink.add(Severity.ERROR, "mihomo/group-empty",
                     f"Proxy group '{group.get('name')}' has no members "
                     "and no provider (use:), so it can never connect.",
                     path,
                     "Add proxy names under proxies:, or a provider "
                     "under use:.")
        for member in member_names:
            if name and member == name:
                _add(sink, "mihomo/group-self-reference", path,
                     f"{label} lists itself.")
            elif member not in ctx.known and not ctx.suppress_undefined:
                sink.add(Severity.ERROR, "mihomo/group-member-undefined",
                         f"Proxy group '{group.get('name')}' lists "
                         f"'{member}', which is not a defined proxy or "
                         "group.", path,
                         "Fix the name, or add that proxy.")
        if name:
            edges[name] = [m for m in member_names
                           if m in ctx.group_names and m != name]
        for provider in use:
            if provider not in ctx.proxy_providers:
                _add(sink, "mihomo/group-use-undefined", f"{path}.use",
                     f"{label} uses provider '{provider}'.")
        if gtype in ("url-test", "fallback", "load-balance"):
            if not group.get("url"):
                _add(sink, "mihomo/group-health-url-missing",
                     f"{path}.url", f"{label}.")
            interval = group.get("interval")
            if isinstance(interval, int) and not isinstance(interval, bool):
                if interval <= 0:
                    _add(sink, "mihomo/group-interval-invalid",
                         f"{path}.interval",
                         f"{label} interval is {interval}.")
                elif interval < 30:
                    _add(sink, "mihomo/group-interval-too-small",
                         f"{path}.interval",
                         f"{label} interval is {interval}s.")
        tolerance = group.get("tolerance")
        if tolerance is not None:
            if isinstance(tolerance, int) \
                    and not isinstance(tolerance, bool) \
                    and (tolerance < 0 or tolerance > 1000):
                _add(sink, "mihomo/group-tolerance-invalid",
                     f"{path}.tolerance",
                     f"{label} tolerance is {tolerance}.")
            if gtype and gtype != "url-test":
                _add(sink, "mihomo/group-tolerance-unused",
                     f"{path}.tolerance", f"{label}.")
        if group.get("strategy") and gtype and gtype != "load-balance":
            _add(sink, "mihomo/group-strategy-unused", f"{path}.strategy",
                 f"{label}.")
        fallback = _scalar_str(group.get("empty-fallback"))
        if fallback and fallback not in ctx.known \
                and not ctx.suppress_undefined:
            _add(sink, "mihomo/group-empty-fallback-undefined",
                 f"{path}.empty-fallback",
                 f"{label} empty-fallback is '{fallback}'.")
        if (group.get("filter") or group.get("exclude-filter")) \
                and not (use or group.get("include-all") is True
                         or group.get("include-all-providers") is True
                         or group.get("include-all-proxies") is True):
            _add(sink, "mihomo/group-filter-without-source",
                 f"{path}.filter", f"{label}.")
        exclude_type = group.get("exclude-type")
        if isinstance(exclude_type, str) and exclude_type:
            for token in exclude_type.split("|"):
                if token.strip().lower() not in PROXY_TYPES:
                    _add(sink, "mihomo/group-exclude-type-unknown",
                         f"{path}.exclude-type",
                         f"{label} exclude-type '{token.strip()}'.")
                    break
    # group cycles (iterative DFS, bounded)
    state: dict[str, int] = {}

    def visit(node: str, stack: list[str]) -> bool:
        state[node] = 1
        stack.append(node)
        for nxt in edges.get(node, ()):
            if state.get(nxt) == 1:
                _add(sink, "mihomo/group-cycle", "proxy-groups",
                     "Chain: " + " -> ".join(stack + [nxt]) + ".")
                return True
            if state.get(nxt, 0) == 0 and visit(nxt, stack):
                return True
        stack.pop()
        state[node] = 2
        return False

    for node in list(edges):
        if state.get(node, 0) == 0 and visit(node, []):
            break


def _parse_rule(rule: str) -> tuple[str, str, str, list[str]] | None:
    """Return (type, payload, target, options) or None if malformed."""
    text = rule.strip()
    if not text:
        return None
    rtype = text.split(",", 1)[0].strip().upper()
    if rtype in ("AND", "OR", "NOT"):
        m = re.match(r"^(AND|OR|NOT),\((.*)\),([^,]+)$", text, re.S)
        if not m or not m.group(2).strip().startswith("(") \
                or text.count("(") != text.count(")"):
            return (rtype, "", "", ["__logical_malformed__"])
        return (rtype, m.group(2), m.group(3).strip(), [])
    if rtype == "SUB-RULE":
        m = re.match(r"^SUB-RULE,\((.*)\),([^,]+)$", text, re.S)
        if not m:
            return (rtype, "", "", ["__logical_malformed__"])
        return (rtype, m.group(1), m.group(2).strip(), [])
    parts = [p.strip() for p in text.split(",")]
    if rtype == "MATCH":
        if len(parts) < 2 or not parts[1]:
            return None
        return (rtype, "", parts[1], parts[2:])
    if len(parts) < 3:
        return None
    options: list[str] = []
    if parts[-1].lower() in ("no-resolve", "src"):
        options.append(parts.pop().lower())
    if len(parts) < 3:
        return None
    target = parts[-1]
    payload = ",".join(parts[1:-1])
    return (rtype, payload, target, options)


def _mihomo_rules(sink: _Sink, ctx: _MihomoCtx) -> None:
    rules = ctx.cfg.get("rules")
    if isinstance(rules, list):
        if not rules:
            _add(sink, "mihomo/rules-empty", "rules")
        else:
            _audit_rule_list(sink, ctx, rules, "rules", require_match=True)
    for sub_name, sub in ctx.sub_rules.items():
        if isinstance(sub, list):
            _audit_rule_list(sink, ctx, sub, f"sub-rules.{sub_name}",
                             require_match=False)


_RESOLVING_RULE_TYPES = ("GEOIP", "IP-CIDR", "IP-CIDR6", "IP-ASN")


def _rule_resolves_dst(ctx: _MihomoCtx, rule: str) -> bool:
    """True when matching this rule pre-resolves the destination
    domain (measured on mihomo 1.19.35; see
    tests/test_mihomo_ip_version_preresolve.py)."""
    parsed = _parse_rule(rule)
    if parsed is None:
        return False
    rtype, payload, _target, options = parsed
    if "no-resolve" in options:
        return False
    if rtype in _RESOLVING_RULE_TYPES:
        return True
    if rtype == "RULE-SET":
        provider = _dict_or_none(ctx.rule_providers.get(payload)) or {}
        return str(provider.get("behavior", "")).lower() in (
            "ipcidr", "classical")
    if rtype in ("AND", "OR", "NOT"):
        for inner in re.findall(r"\(([^()]*)\)", payload):
            parts = [p.strip() for p in inner.split(",")]
            if parts and parts[0].upper() in _RESOLVING_RULE_TYPES \
                    and "no-resolve" not in [p.lower() for p in parts]:
                return True
    return False


def _mihomo_ip_version_preresolve(sink: _Sink, ctx: _MihomoCtx) -> None:
    """ip-version ipv6/ipv6-prefer + resolving IP rule before the
    proxy is reached: UDP domain targets keep the rule-stage
    IPv4-preferring result, so ip-version silently does not apply
    to them (measured; TCP and server dial are unaffected)."""
    if str(ctx.cfg.get("mode", "rule")).lower() in ("global", "direct"):
        return
    rules = ctx.cfg.get("rules")
    if not isinstance(rules, list):
        return
    parsed_rules = []
    first_resolving = None
    for i, rule in enumerate(rules):
        if not isinstance(rule, str):
            parsed_rules.append(None)
            continue
        parsed = _parse_rule(rule)
        parsed_rules.append(parsed)
        if parsed is not None and parsed[0] == "MATCH":
            break
        if first_resolving is None and _rule_resolves_dst(ctx, rule):
            first_resolving = i
    if first_resolving is None:
        return
    # Targets reachable at/after the first resolving rule, expanding
    # groups recursively (proxies + provider use).
    group_by_name = {}
    for group in ctx.groups:
        name = _name_of(group)
        if name is not None and isinstance(group, dict):
            group_by_name[name] = group
    reachable_proxies: set[str] = set()
    reachable_providers: set[str] = set()

    def expand(target: str, seen: set[str]) -> None:
        if target in seen:
            return
        seen.add(target)
        group = group_by_name.get(target)
        if group is None:
            reachable_proxies.add(target)
            return
        for member in _list_or_empty(group.get("proxies")):
            if isinstance(member, str):
                expand(member, seen)
        for provider in _list_or_empty(group.get("use")):
            if isinstance(provider, str):
                reachable_providers.add(provider)

    for parsed in parsed_rules[first_resolving:]:
        if parsed is not None and parsed[2]:
            expand(parsed[2], set())
    resolving_rule = rules[first_resolving]
    for i, proxy in enumerate(ctx.proxies):
        if not isinstance(proxy, dict):
            continue
        ip_version = str(proxy.get("ip-version", "")).lower()
        if ip_version not in ("ipv6", "ipv6-prefer") \
                or proxy.get("udp") is False:
            continue
        name = _name_of(proxy)
        if name is not None and name in reachable_proxies:
            _add(sink, "mihomo/proxy-ip-version-udp-preresolve",
                 f"proxies[{i}].ip-version",
                 f"Proxy '{name}' sets ip-version: {ip_version}, "
                 f"but rule {first_resolving + 1} "
                 f"('{resolving_rule}') resolves domains first.")
    for provider_name, provider in ctx.proxy_providers.items():
        if provider_name not in reachable_providers \
                or not isinstance(provider, dict):
            continue
        override = _dict_or_none(provider.get("override")) or {}
        ip_version = str(override.get("ip-version", "")).lower()
        if ip_version in ("ipv6", "ipv6-prefer") \
                and override.get("udp") is not False:
            _add(sink, "mihomo/proxy-ip-version-udp-preresolve",
                 f"proxy-providers.{provider_name}.override.ip-version",
                 f"Provider '{provider_name}' overrides ip-version: "
                 f"{ip_version}, but rule {first_resolving + 1} "
                 f"('{resolving_rule}') resolves domains first.")


def _audit_rule_list(sink: _Sink, ctx: _MihomoCtx, rules: list,
                     prefix: str, require_match: bool) -> None:
    seen: set[str] = set()
    has_match = False
    for i, rule in enumerate(rules):
        path = f"{prefix}[{i}]"
        if not isinstance(rule, str):
            _add(sink, "mihomo/rule-not-string", path,
                 f"Rule is written as {_type_name(rule)}.")
            continue
        if rule in seen:
            _add(sink, "mihomo/rule-duplicate", path, f"Rule '{rule}'.")
        seen.add(rule)
        parsed = _parse_rule(rule)
        if parsed is None:
            hint = ""
            if i + 1 < len(rules) and isinstance(rules[i + 1], str) \
                    and _parse_rule(f"{rule},{rules[i + 1]}") is not None:
                hint = (f" Flow style splits on commas: if you meant "
                        f"one rule, quote it: \"{rule},{rules[i + 1]}\".")
            _add(sink, "mihomo/rule-malformed", path,
                 f"Rule '{rule}'.{hint}")
            continue
        rtype, payload, target, options = parsed
        if options == ["__logical_malformed__"]:
            _add(sink, "mihomo/rule-logical-malformed", path,
                 f"Rule '{rule}'.")
            continue
        if rtype not in RULE_TYPES:
            _add(sink, "mihomo/rule-type-unknown", path,
                 f"Rule type '{rtype}' in '{rule}'.")
            continue
        if rtype == "MATCH":
            has_match = True
            if i != len(rules) - 1:
                _add(sink, "mihomo/rule-match-not-last", path,
                     f"MATCH is rule {i + 1} of {len(rules)}.")
        # unknown trailing option: TYPE,payload,KNOWN-TARGET,option
        parts = [p.strip() for p in rule.split(",")]
        if rtype not in ("MATCH", "AND", "OR", "NOT", "SUB-RULE") \
                and len(parts) >= 4 and target not in ctx.known \
                and parts[-2] in ctx.known \
                and re.fullmatch(r"[A-Za-z][A-Za-z-]*", target or ""):
            _add(sink, "mihomo/rule-unknown-option", path,
                 f"Option '{target}' in '{rule}'.")
            target = parts[-2]
            payload = ",".join(parts[1:-2])
        for option in options:
            if option not in ("no-resolve", "src"):
                _add(sink, "mihomo/rule-unknown-option", path,
                     f"Option '{option}' in '{rule}'.")
            elif option == "no-resolve" and rtype in (
                    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
                    "DOMAIN-REGEX", "GEOSITE", "MATCH", "PROCESS-NAME",
                    "PROCESS-PATH", "NETWORK", "DST-PORT", "SRC-PORT"):
                _add(sink, "mihomo/rule-no-resolve-useless", path,
                     f"Rule '{rule}'.")
        if rtype == "SUB-RULE":
            if target not in ctx.sub_rules:
                _add(sink, "mihomo/rule-sub-rule-undefined", path,
                     f"Sub-rule '{target}'.")
            continue
        if target and target not in ctx.known \
                and not ctx.suppress_undefined:
            sink.add(Severity.ERROR, "mihomo/rule-target-undefined",
                     f"Rule sends traffic to '{target}', which is not a "
                     "defined proxy, group, DIRECT or REJECT.", path,
                     "Fix the target name, or define that proxy/group.")
        _audit_rule_payload(sink, ctx, rtype, payload, path, rule)
    if require_match and rules and not has_match:
        sink.add(Severity.WARN, "mihomo/rules-no-match",
                 "Rules have no final MATCH rule: traffic that matches "
                 "nothing falls back to DIRECT, which can leak outside "
                 "the proxy.", "rules",
                 "End the rules with MATCH,<group> (or MATCH,DIRECT if "
                 "that is really intended).")


def _audit_rule_payload(sink: _Sink, ctx: _MihomoCtx, rtype: str,
                        payload: str, path: str, rule: str) -> None:
    if rtype in ("DOMAIN", "DOMAIN-SUFFIX"):
        if not payload or "://" in payload or "/" in payload \
                or " " in payload or payload.startswith("*.") \
                or (rtype == "DOMAIN-SUFFIX" and payload.startswith(".")):
            _add(sink, "mihomo/rule-domain-payload-invalid", path,
                 f"Rule '{rule}'.")
    elif rtype == "DOMAIN-KEYWORD":
        if not payload or " " in payload:
            _add(sink, "mihomo/rule-domain-payload-invalid", path,
                 f"Rule '{rule}'.")
    elif rtype in ("DOMAIN-REGEX", "PROCESS-NAME-REGEX",
                   "PROCESS-PATH-REGEX"):
        # mihomo compiles these with a .NET-style engine
        # (measured 1.19.35): lookahead/backreferences load,
        # \Q and (?P<name>) refuse the start. Python re
        # diverged in both directions (v0.71.0).
        if regex_error(payload, "regexp2") is not None:
            _add(sink, "mihomo/rule-regex-invalid", path,
                 f"Rule '{rule}'.")
    elif rtype in ("IP-CIDR", "IP-CIDR6", "IP-SUFFIX", "SRC-IP-CIDR",
                   "SRC-IP-SUFFIX"):
        # kernel-measured (1.19.35): payloads are strict prefixes
        # (bare IP, netmask form, /024 and zones fail load; rule
        # whitespace is trimmed by the parser). An IPv4-mapped
        # IP-CIDR payload loads and matches as IPv4.
        parsed = parse_prefix_literal(payload)
        if parsed is None:
            _add(sink, "mihomo/rule-cidr-invalid", path, f"Rule '{rule}'.")
        else:
            net, addr = parsed
            if rtype == "IP-CIDR6" and net.version != 6:
                _add(sink, "mihomo/rule-cidr-family-mismatch", path,
                     f"Rule '{rule}'.")
            elif rtype in ("IP-CIDR", "SRC-IP-CIDR") \
                    and net.version != 4 and not is_mapped(addr):
                _add(sink, "mihomo/rule-cidr-family-mismatch", path,
                     f"Rule '{rule}'.")
    elif rtype in ("GEOIP", "SRC-GEOIP"):
        if not re.fullmatch(r"[A-Za-z0-9_!.\-]+", payload or ""):
            _add(sink, "mihomo/rule-geoip-payload-invalid", path,
                 f"Rule '{rule}'.")
    elif rtype == "GEOSITE":
        if not re.fullmatch(r"[A-Za-z0-9_!.\-@]+", payload or ""):
            _add(sink, "mihomo/rule-geosite-payload-invalid", path,
                 f"Rule '{rule}'.")
    elif rtype == "RULE-SET":
        if payload not in ctx.rule_providers:
            _add(sink, "mihomo/rule-set-undefined", path,
                 f"Rule-set '{payload}'.")
    elif rtype in ("DST-PORT", "SRC-PORT", "IN-PORT"):
        # Kernel-measured (mihomo 1.19.35, v0.67.0): empty slash
        # segments load ("443/", "/443").
        parts = [part for part in payload.split("/") if part.strip()]
        ok = bool(parts) and all(
            _format_ok("port-range", part) for part in parts)
        if not ok:
            _add(sink, "mihomo/rule-port-invalid", path, f"Rule '{rule}'.")
    elif rtype == "NETWORK":
        if payload.lower() not in ("tcp", "udp"):
            _add(sink, "mihomo/rule-network-invalid", path,
                 f"Rule '{rule}'.")
    elif rtype in ("PROCESS-NAME", "PROCESS-PATH"):
        if not payload:
            _add(sink, "mihomo/rule-process-empty", path, f"Rule '{rule}'.")
    elif rtype == "IN-NAME":
        if payload not in ctx.listener_names \
                and payload not in _BUILTIN_INBOUNDS:
            _add(sink, "mihomo/rule-in-name-undefined", path,
                 f"Listener '{payload}'.")
    elif rtype == "UID":
        if not is_ascii_digits(payload):
            _add(sink, "mihomo/rule-uid-dscp-invalid", path,
                 f"Rule '{rule}'.")
    elif rtype == "DSCP":
        if not (is_ascii_digits(payload) and 0 <= int(payload) <= 63):
            _add(sink, "mihomo/rule-uid-dscp-invalid", path,
                 f"Rule '{rule}'.")
    elif rtype in ("IP-ASN", "SRC-IP-ASN"):
        if not is_ascii_digits(payload):
            _add(sink, "mihomo/rule-asn-invalid", path, f"Rule '{rule}'.")


_FORMAT_EXT = {".yaml": "yaml", ".yml": "yaml", ".text": "text",
               ".list": "text", ".mrs": "mrs"}


def _provider_conditionals(sink: _Sink, provider: dict, kind: str,
                           prefix: str, path: str) -> None:
    if _has_unresolved_merge(provider):
        return
    ptype = str(provider.get("type", "")).lower()
    if ptype == "http" and not provider.get("url"):
        _add(sink, f"mihomo/{prefix}-http-no-url", f"{path}.url",
             f"{kind} at {path} is type http.")
    if ptype == "file" and not provider.get("path"):
        _add(sink, f"mihomo/{prefix}-file-no-path", f"{path}.path",
             f"{kind} at {path} is type file.")
    if ptype == "inline" and not provider.get("payload"):
        _add(sink, f"mihomo/{prefix}-inline-no-payload", f"{path}.payload",
             f"{kind} at {path} is type inline.")
    interval = provider.get("interval")
    if isinstance(interval, int) and not isinstance(interval, bool) \
            and 0 < interval < 60:
        _add(sink, f"mihomo/{prefix}-interval-too-small",
             f"{path}.interval", f"{kind} at {path} interval {interval}s.")


def _mihomo_providers(sink: _Sink, ctx: _MihomoCtx) -> None:
    cfg = ctx.cfg
    for name, provider in ctx.rule_providers.items():
        path = f"rule-providers.{name}"
        if not isinstance(provider, dict):
            _add(sink, "mihomo/provider-not-mapping", path,
                 f"Rule provider '{name}' is written as "
                 f"{_type_name(provider)}.")
            continue
        _run_specs(sink, "rule-provider", provider, f"{path}.")
        _provider_conditionals(sink, provider, "Rule provider",
                               "rule-provider", path)
        if str(provider.get("format", "")).lower() == "mrs" \
                and str(provider.get("behavior", "")).lower() == "classical":
            _add(sink, "mihomo/rule-provider-mrs-classical",
                 f"{path}.behavior", f"Rule provider '{name}'.")
        proxy = _scalar_str(provider.get("proxy"))
        if proxy and proxy not in ctx.known:
            _add(sink, "mihomo/rule-provider-proxy-undefined",
                 f"{path}.proxy",
                 f"Rule provider '{name}' downloads through '{proxy}'.")
        fmt = str(provider.get("format", "yaml")).lower()
        source = provider.get("path") or provider.get("url")
        if isinstance(source, str) and fmt in ("yaml", "text", "mrs"):
            clean = source.split("?")[0].lower()
            for ext, expected in _FORMAT_EXT.items():
                if clean.endswith(ext) and expected != fmt:
                    _add(sink, "mihomo/rule-provider-path-format-mismatch",
                         path,
                         f"Rule provider '{name}': format {fmt} but "
                         f"file ends {ext}.")
    for name, provider in ctx.proxy_providers.items():
        path = f"proxy-providers.{name}"
        if not isinstance(provider, dict):
            _add(sink, "mihomo/provider-not-mapping", path,
                 f"Proxy provider '{name}' is written as "
                 f"{_type_name(provider)}.")
            continue
        _run_specs(sink, "proxy-provider", provider, f"{path}.")
        _provider_conditionals(sink, provider, "Proxy provider",
                               "proxy-provider", path)
        proxy = _scalar_str(provider.get("proxy"))
        if proxy and proxy not in ctx.known:
            _add(sink, "mihomo/proxy-provider-proxy-undefined",
                 f"{path}.proxy",
                 f"Proxy provider '{name}' downloads through '{proxy}'.")
        override = _dict_or_none(provider.get("override"))
        if override is not None:
            _run_specs(sink, "provider-override", override,
                       f"{path}.override.")
            for _i, _entry in enumerate(
                    _list_or_empty(override.get("proxy-name"))):
                if isinstance(_entry, dict):
                    _run_specs(sink, "provider-override-proxy-name",
                               _entry,
                               f"{path}.override.proxy-name[{_i}].")
        health = _dict_or_none(provider.get("health-check"))
        if health is not None:
            _run_specs(sink, "provider-health-check", health,
                       f"{path}.health-check.")
            h_interval = health.get("interval")
            if isinstance(h_interval, int) \
                    and not isinstance(h_interval, bool) \
                    and 0 < h_interval < 30:
                _add(sink, "mihomo/provider-health-check-interval-too-small",
                     f"{path}.health-check.interval",
                     f"Proxy provider '{name}' checks every "
                     f"{h_interval}s.")
            if health.get("enable") is True and not health.get("url"):
                _add(sink, "mihomo/provider-health-check-no-url",
                     f"{path}.health-check.url",
                     f"Proxy provider '{name}'.")
    # unused providers (info)
    used_proxy_providers: set[str] = set()
    include_all = False
    for group in ctx.groups:
        if isinstance(group, dict):
            used_proxy_providers.update(
                u for u in _list_or_empty(group.get("use"))
                if isinstance(u, str))
            if group.get("include-all") is True \
                    or group.get("include-all-providers") is True:
                include_all = True
    if not include_all:
        for name in ctx.proxy_providers:
            if name not in used_proxy_providers:
                _add(sink, "mihomo/provider-unused",
                     f"proxy-providers.{name}", f"Provider '{name}'.")
    used_rule_providers: set[str] = set()
    rule_lists = [cfg.get("rules")] + list(ctx.sub_rules.values())
    for rules in rule_lists:
        for rule in _list_or_empty(rules):
            if isinstance(rule, str) and rule.upper().startswith("RULE-SET,"):
                parsed = _parse_rule(rule)
                if parsed:
                    used_rule_providers.add(parsed[1])
    dns = _dict_or_none(cfg.get("dns")) or {}
    for key in ("nameserver-policy", "proxy-server-nameserver-policy"):
        policy = _dict_or_none(dns.get(key)) or {}
        for name in policy:
            if isinstance(name, str) and name.startswith("rule-set:"):
                used_rule_providers.update(
                    p.strip() for p in name[len("rule-set:"):].split(","))
    for name in ctx.rule_providers:
        if name not in used_rule_providers:
            _add(sink, "mihomo/provider-unused", f"rule-providers.{name}",
                 f"Provider '{name}'.")


def _valid_ports_value(value: Any) -> bool:
    if isinstance(value, int) and not isinstance(value, bool):
        return 1 <= value <= 65535
    if isinstance(value, str):
        return all(_format_ok("port-range", part)
                   for part in value.split(",") if part.strip())
    return False


_LISTENER_TRANSPORTS = {
    "socks": {"tcp", "udp"}, "http": {"tcp"},
    "mixed": {"tcp", "udp"}, "redir": {"tcp"},
    "tproxy": {"tcp", "udp"}, "shadowsocks": {"tcp", "udp"},
    "ss": {"tcp", "udp"}, "vmess": {"tcp"}, "vless": {"tcp"},
    "trojan": {"tcp"}, "anytls": {"tcp"}, "snell": {"tcp"},
    "mieru": {"tcp"}, "sudoku": {"tcp"}, "trusttunnel": {"tcp"},
    "tuic": {"udp"}, "hysteria2": {"udp"}, "shadowquic": {"udp"},
}
_TOP_PORT_TRANSPORTS = {
    "mixed-port": {"tcp", "udp"}, "port": {"tcp"},
    "socks-port": {"tcp", "udp"}, "redir-port": {"tcp"},
    "tproxy-port": {"tcp", "udp"},
}


def _ports_of(value: Any) -> set[int]:
    """Expand a listener port value (int or "200,401-429")."""
    ports: set[int] = set()
    if isinstance(value, int) and not isinstance(value, bool):
        if 1 <= value <= 65535:
            ports.add(value)
    elif isinstance(value, str):
        for part in value.split(","):
            part = part.strip()
            if "-" in part:
                lo, _, hi = part.partition("-")
                try:
                    lo_i, hi_i = int(lo), int(hi)
                except ValueError:
                    continue
                if 1 <= lo_i <= hi_i <= 65535 and hi_i - lo_i <= 4096:
                    ports.update(range(lo_i, hi_i + 1))
            elif is_ascii_digits(part) and 1 <= int(part) <= 65535:
                ports.add(int(part))
    return ports


def _addr_overlap(a: str, b: str) -> bool:
    wild = {"", "0.0.0.0", "::", "*"}
    a, b = a.strip("[]").lower(), b.strip("[]").lower()
    return a in wild or b in wild or a == b


def _mihomo_listeners_tunnels(sink: _Sink, ctx: _MihomoCtx) -> None:
    cfg = ctx.cfg
    seen: set[str] = set()
    endpoints: list = []
    top_auth = bool(cfg.get("authentication"))
    for i, listener in enumerate(ctx.listeners):
        path = f"listeners[{i}]"
        if _is_anchor_ref(listener):
            continue
        if not isinstance(listener, dict):
            _add(sink, "mihomo/listener-not-mapping", path,
                 f"listeners[{i}] is written as {_type_name(listener)}.")
            continue
        _run_specs(sink, "listener", listener, f"{path}.")
        _ltype0 = str(listener.get("type", "")).lower()
        if f"listener-{_ltype0}" in _SPECS_BY_SECTION:
            _run_specs(sink, f"listener-{_ltype0}", listener, f"{path}.")
        for _key, _sec in (("httpmask", "proxy-httpmask"),
                           ("realm-opts", "proxy-realm-opts")):
            _obj = _dict_or_none(listener.get(_key))
            if _obj is not None:
                _run_specs(sink, _sec, _obj, f"{path}.{_key}.")
        name = _name_of(listener)
        if name is not None:
            if name in seen:
                _add(sink, "mihomo/listener-duplicate-name", path,
                     f"Listener '{name}' repeats.")
            seen.add(name)
        ltype = str(listener.get("type", "")).lower()
        label = f"Listener '{name or i}' ({ltype or 'unknown type'})"
        if ltype and ltype not in LISTENER_TYPES:
            _add(sink, "mihomo/listener-type-unknown", f"{path}.type",
                 f"{label}.")
        raw_ltype = listener.get("type")
        if raw_ltype == "ss":
            _add(sink, "mihomo/listener-type-unsupported",
                 f"{path}.type", f"{label}.")
        elif isinstance(raw_ltype, str) and raw_ltype != ltype \
                and ltype in LISTENER_TYPES and ltype != "ss":
            _add(sink, "mihomo/type-case-mismatch", f"{path}.type",
                 f"Listener '{name or i}' has type '{raw_ltype}'.")
        if ltype != "tun":
            if listener.get("port") is None:
                _add(sink, "mihomo/listener-port-missing", f"{path}.port",
                     f"{label}.")
            elif not _valid_ports_value(listener.get("port")):
                _add(sink, "mihomo/listener-port-invalid", f"{path}.port",
                     f"{label} port {listener.get('port')!r}.")
        if ltype in ("socks", "http", "mixed"):
            listen = listener.get("listen")
            public = True  # docs default listen is 0.0.0.0
            if isinstance(listen, str) and listen:
                public = _host_is_public(listen.strip("[]"))
            if public and not listener.get("users") and not top_auth:
                _add(sink, "mihomo/listener-public-no-auth", path,
                     f"{label} has no users.")
        rule = _scalar_str(listener.get("rule"))
        if rule and rule not in ctx.sub_rules:
            _add(sink, "mihomo/listener-rule-undefined", f"{path}.rule",
                 f"{label} rule '{rule}'.")
        proxy = _scalar_str(listener.get("proxy"))
        if proxy and proxy not in ctx.known and not ctx.suppress_undefined:
            _add(sink, "mihomo/listener-proxy-undefined", f"{path}.proxy",
                 f"{label} proxy '{proxy}'.")
        if listener.get("ech-key") not in (None, ""):
            from .ech_literal import pem_block_ok as _ech_pem
            if not _ech_pem(listener.get("ech-key"), "ECH KEYS"):
                _add(sink, "mihomo/ech-key-malformed",
                     f"{path}.ech-key", f"{label}.")
        if bool(listener.get("certificate")) != bool(
                listener.get("private-key")):
            _add(sink, "mihomo/listener-cert-key-incomplete", path,
                 f"{label}.")
        from .pem_literal import (certificate_ok as _cert_ok,
                                  key_ok as _key_ok,
                                  pair_type_mismatch as _pair_mm)
        if listener.get("certificate") not in (None, "") \
                and not _cert_ok(listener.get("certificate")):
            _add(sink, "mihomo/certificate-not-pem",
                 f"{path}.certificate", f"{label}.")
        if listener.get("private-key") not in (None, "") \
                and not _key_ok(listener.get("private-key")):
            _add(sink, "mihomo/private-key-not-pem",
                 f"{path}.private-key", f"{label}.")
        if listener.get("certificate") \
                and listener.get("private-key") \
                and _pair_mm(listener.get("certificate"),
                             listener.get("private-key")):
            _add(sink, "mihomo/cert-key-type-mismatch", path,
                 f"{label}.")
        if listener.get("client-auth-cert") not in (None, "") \
                and not _cert_ok(listener.get("client-auth-cert"),
                                 pool=True):
            _add(sink, "mihomo/certificate-not-pem",
                 f"{path}.client-auth-cert", f"{label}.")
        users = listener.get("users")
        if users is not None and not isinstance(users, (list, dict)):
            _add(sink, "mihomo/listener-users-type", f"{path}.users",
                 f"{label} users is written as {_type_name(users)}.")
        if listener.get("client-auth-type") in (
                "verify-if-given", "require-and-verify") and \
                not listener.get("client-auth-cert"):
            _add(sink, "mihomo/listener-client-auth-no-cert",
                 f"{path}.client-auth-type", f"{label}.")
        if ltype == "hysteria2":
            if listener.get("obfs") and \
                    not listener.get("obfs-password"):
                _add(sink,
                     "mihomo/listener-hysteria2-obfs-no-password",
                     f"{path}.obfs", f"{label}.")
            elif listener.get("obfs-password") and \
                    not listener.get("obfs"):
                _add(sink,
                     "mihomo/listener-hysteria2-obfs-password-unused",
                     f"{path}.obfs-password", f"{label}.")
        if ltype == "shadowsocks":
            # Kernel-measured (1.19.35, ss2022_literal): no
            # credential refuses the start; a bad 2022 key in
            # users/password is load-lazy and can never
            # authenticate (warn).
            users_map = listener.get("users") \
                if isinstance(listener.get("users"), dict) else {}
            if not users_map and not listener.get("password"):
                _add(sink, "mihomo/listener-ss-no-credential", path,
                     f"{label} has no users and no password.")
            cipher = str(listener.get("cipher", "")).lower()
            if cipher.startswith("2022-blake3"):
                from .ss2022_literal import server_single_state
                spots = [(listener.get("password"),
                          f"{path}.password")]
                spots += [(v, f"{path}.users")
                          for v in users_map.values()]
                for pw, spot in spots:
                    if server_single_state(
                            cipher, pw,
                            allow_oversize=False) == "bad":
                        _add(sink,
                             "mihomo/listener-ss-2022-key-length",
                             spot,
                             f"{label} cipher {cipher} key is "
                             "not a valid pre-shared key.")
                        break
        if ltype == "sudoku":
            pmin, pmax = (listener.get("padding-min"),
                          listener.get("padding-max"))
            if isinstance(pmin, int) and isinstance(pmax, int) \
                    and not isinstance(pmin, bool) \
                    and not isinstance(pmax, bool) and pmin > pmax:
                _add(sink, "mihomo/listener-sudoku-padding-order",
                     f"{path}.padding-min", f"{label}.")
        transports = _LISTENER_TRANSPORTS.get(ltype)
        ports = _ports_of(listener.get("port"))
        if transports and ports:
            listen = listener.get("listen")
            addr = listen if isinstance(listen, str) else ""
            endpoints.append((addr, ports, transports, path, label))
    # Endpoint collisions: listener vs listener and listener vs
    # top-level ports. Only same-transport overlaps on overlapping
    # bind addresses count (a UDP hysteria2 and a TCP socks may
    # share a port number legitimately).
    bind_addr = cfg.get("bind-address")
    bind_addr = bind_addr if isinstance(bind_addr, str) else ""
    for key, transports in _TOP_PORT_TRANSPORTS.items():
        ports = _ports_of(cfg.get(key))
        if ports:
            endpoints.append((bind_addr, ports, transports, key,
                              f"top-level {key}"))
    for a in range(len(endpoints)):
        for b in range(a + 1, len(endpoints)):
            addr_a, ports_a, trans_a, path_a, label_a = endpoints[a]
            addr_b, ports_b, trans_b, path_b, label_b = endpoints[b]
            if trans_a & trans_b and ports_a & ports_b and \
                    _addr_overlap(addr_a, addr_b):
                _add(sink, "mihomo/listener-endpoint-duplicate",
                     path_b if path_b.startswith("listeners")
                     else path_a,
                     f"{label_b} collides with {label_a} on "
                     f"port {sorted(ports_a & ports_b)[0]}.")
    for i, tunnel in enumerate(_list_or_empty(cfg.get("tunnels"))):
        path = f"tunnels[{i}]"
        if isinstance(tunnel, str):
            parts = [p.strip() for p in tunnel.split(",")]
            if len(parts) < 3:
                _add(sink, "mihomo/tunnel-malformed", path,
                     f"Tunnel '{tunnel}'.")
                continue
            network, address, target = parts[0], parts[1], parts[2]
            for proto in network.split("/"):
                if proto.lower() not in ("tcp", "udp"):
                    _add(sink, "mihomo/tunnel-network-unknown", path,
                         f"Network '{proto}'.")
            if not _format_ok("hostport", address):
                _add(sink, "mihomo/tunnel-address-invalid", path,
                     f"Tunnel '{tunnel}'.")
            if not _format_ok("hostport", target):
                _add(sink, "mihomo/tunnel-target-invalid", path,
                     f"Tunnel '{tunnel}'.")
            host, _ = _host_port(address)
            if _host_is_public(host.strip("[]")):
                _add(sink, "mihomo/tunnel-address-public", path,
                     f"Tunnel address {address}.")
            if len(parts) > 3 and parts[3] and parts[3] not in ctx.known \
                    and not ctx.suppress_undefined:
                _add(sink, "mihomo/tunnel-proxy-undefined", path,
                     f"Tunnel proxy '{parts[3]}'.")
        elif isinstance(tunnel, dict):
            _run_specs(sink, "tunnel", tunnel, f"{path}.")
            if not tunnel.get("network"):
                _add(sink, "mihomo/tunnel-network-missing",
                     f"{path}.network", f"Tunnel {i}.")
            else:
                for proto in _list_or_empty(tunnel.get("network")):
                    if str(proto).lower() not in ("tcp", "udp"):
                        _add(sink, "mihomo/tunnel-network-unknown",
                             f"{path}.network", f"Network '{proto}'.")
            address = tunnel.get("address")
            if isinstance(address, str) and address:
                host, _ = _host_port(address)
                if _host_is_public(host.strip("[]")):
                    _add(sink, "mihomo/tunnel-address-public",
                         f"{path}.address", f"Tunnel address {address}.")
            proxy = _scalar_str(tunnel.get("proxy"))
            if proxy and proxy not in ctx.known \
                    and not ctx.suppress_undefined:
                _add(sink, "mihomo/tunnel-proxy-undefined",
                     f"{path}.proxy", f"Tunnel proxy '{proxy}'.")
        else:
            _add(sink, "mihomo/tunnel-malformed", path,
                 f"Tunnel is written as {_type_name(tunnel)}.")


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
        _uuid.UUID(value)
        return True
    except (ValueError, AttributeError):
        return False


def _valid_wg_key(value: Any) -> bool:
    # Kernel-measured (mihomo 1.19.35, v0.73.0): std-padded
    # only, no stripping (see key32_literal).
    from .key32_literal import parse_key32
    return parse_key32(value, "std-padded")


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
             "t": 10**12, "tb": 10**12, "tbps": 10**12,
             "p": 10**15, "pb": 10**15, "pbps": 10**15,
             "e": 10**18, "eb": 10**18, "ebps": 10**18,
             "kib": 1024, "mib": 1024**2, "gib": 1024**3,
             "tib": 1024**4, "pib": 1024**5}


def _parse_bandwidth(value: Any) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if not isinstance(value, str):
        return None
    m = re.fullmatch(r"[ \t\n\r\f\v]*([0-9]*\.?[0-9]+)[ \t\n\r\f\v]*([a-zA-Z]*)[ \t\n\r\f\v]*", value)
    if not m:
        return None
    unit = m.group(2).lower()
    if unit == "":
        return float(m.group(1))
    if unit not in _BW_UNITS:
        return None
    return float(m.group(1)) * _BW_UNITS[unit]


def _hy2_bandwidth_format_ok(value: Any) -> bool:
    # Official Hysteria2 (measured 2.14.1, server and client):
    # bandwidth must be a string of an integer plus a unit.  A bare
    # number (YAML int or quoted) and decimals such as "1.5 gbps"
    # are rejected at startup; "0 mbps" loads (no limit).
    if not isinstance(value, str):
        return False
    m = re.fullmatch(r"[ \t\n\r\f\v]*([0-9]+)[ \t\n\r\f\v]*([a-zA-Z]+)[ \t\n\r\f\v]*", value)
    return bool(m) and m.group(2).lower() in _BW_UNITS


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
        from .others_fields import hy2_extra
        _add_extra(sink, hy2_extra(cfg, is_client))
        from .community_checks import hy2_extra as _community_hy2
        _add_community(sink, _community_hy2(cfg, is_client))
        from .hardening import hy2_extra as _hardening_hy2
        _add_hardening(sink, _hardening_hy2(cfg, is_client))
    except Exception as exc:  # noqa: BLE001
        sink.add(Severity.ERROR, "config/check-failed",
                 f"Part of this config could not be checked "
                 f"({type(exc).__name__}); that section was skipped.",
                 hint="Validate with `hysteria server/client` config check; "
                      "please report this as a ai-proxy-doctor bug.")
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
            sink.add(Severity.ERROR, "hysteria2/resolver-type-unknown",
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
        # Built-ins direct/reject/default; outbound names are
        # case-insensitive (official ACL docs, 2.14.0).
        outbound_names = {str(o.get("name")).lower()
                          for o in _dicts(cfg.get("outbounds"))
                          if o.get("name") is not None}
        targets = [(f"acl.rules[{i}]", _scalar_str(rule.get("outbound")))
                   for i, rule in enumerate(_dicts(acl.get("rules")))]
        inline = acl.get("inline")
        if isinstance(inline, list):
            for i, line in enumerate(inline):
                # Inline ACL syntax: outboundName(condition, ...) — the
                # leading identifier before "(" is the target outbound.
                m = re.match(r"[ \t\n\r\f\v]*([A-Za-z0-9_-]+)[ \t\n\r\f\v]*\(",
                             line if isinstance(line, str) else "")
                if m:
                    targets.append((f"acl.inline[{i}]", m.group(1)))
        # Legacy lines mixed into rules (2.14.0): {legacy: "..."}.
        for i, rule in enumerate(_dicts(acl.get("rules"))):
            legacy = rule.get("legacy")
            if isinstance(legacy, str):
                for line in legacy.splitlines():
                    m = re.match(r"[ \t\n\r\f\v]*([A-Za-z0-9_-]+)[ \t\n\r\f\v]*\(", line)
                    if m:
                        targets.append((f"acl.rules[{i}].legacy",
                                        m.group(1)))
        for path, target in targets:
            if target and target.lower() not in outbound_names | {
                    "direct", "reject", "default"}:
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
            raw_bw = bandwidth.get(direction)
            bps = _parse_bandwidth(raw_bw)
            if bps is None or not _hy2_bandwidth_format_ok(raw_bw):
                sink.add(Severity.ERROR, "hysteria2/bandwidth-invalid",
                         f"bandwidth.{direction} "
                         f"'{bandwidth.get(direction)}' is not an integer "
                         "plus unit (use e.g. '100 mbps'); the core "
                         "rejects it at startup.", f"bandwidth.{direction}",
                         "Write it as an integer plus unit: bps/kbps/mbps/gbps "
                         "(bare numbers and decimals are rejected).")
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
            sink.add(Severity.ERROR, "hysteria2/congestion-type-unknown",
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
            is_client = True
        else:
            _tuic_server(sink, cfg)
            is_client = False
        from .others_fields import tuic_extra
        _add_extra(sink, tuic_extra(cfg, is_client))
        from .community_checks import tuic_extra as _community_tuic
        _add_community(sink, _community_tuic(cfg, is_client))
        from .hardening import tuic_extra as _hardening_tuic
        _add_hardening(sink, _hardening_tuic(cfg, is_client))
    except Exception as exc:  # noqa: BLE001
        sink.add(Severity.ERROR, "config/check-failed",
                 f"Part of this config could not be checked "
                 f"({type(exc).__name__}); that section was skipped.",
                 hint="Validate against the TUIC client/server config "
                      "reference; please report this as a ai-proxy-doctor bug.")
    return _finish(sink)


def _tuic_common(sink: _Sink, node: dict, base: str) -> None:
    cc = node.get("congestion_control", node.get("congestion-controller"))
    if cc is not None and str(cc).lower() not in _TUIC_CC:
        sink.add(Severity.ERROR, "tuic/congestion-unknown",
                 f"congestion_control '{cc}' is not cubic, new_reno or "
                 "bbr; the reference core rejects it at startup.",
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
        sink.add(Severity.ERROR, "tuic/udp-relay-mode-unknown",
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
                         f"User key {redacted_value(uuid_value)} "
                         "is not a valid UUID.",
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
    duplicates: list[str] = []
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
            # Never echo the line: it may be a private key missing "=".
            raise ValueError(
                "malformed line (expected key = value; line content "
                "not shown because it may contain a key)")
        key, value = line.split("=", 1)
        key = _WG_CANON.get(key.strip().lower(), key.strip())
        value = value.strip()
        # Inline comments are not part of wg-quick values for our keys;
        # keep values verbatim except trailing comment on non-command keys.
        if key not in ("PreUp", "PostUp", "PreDown", "PostDown"):
            value = re.split(r"[ \t\n\r\f\v][#;][ \t\n\r\f\v]", value)[0].strip()
        if key in current and key in ("Address", "AllowedIPs", "DNS"):
            current[key] = current[key] + ", " + value
        elif key in current and key in ("PreUp", "PostUp", "PreDown",
                                        "PostDown"):
            current[key] = current[key] + "\n" + value
        else:
            if key in current:
                section = "Interface" if current is interface else "Peer"
                duplicates.append(f"{section}.{key}")
            current[key] = value
    if interface is None:
        raise ValueError("missing [Interface] section")
    return {"_wireguard": True, "Interface": interface, "Peer": peers,
            "_duplicates": duplicates}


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
        from .others_fields import wg_extra
        dups = config.get("_duplicates")
        _add_extra(sink, wg_extra(
            iface, peers, dups if isinstance(dups, list) else None))
        from .community_checks import wg_extra as _community_wg
        _add_community(sink, _community_wg(iface, peers))
        from .hardening import wg_extra as _hardening_wg
        _add_hardening(sink, _hardening_wg(iface, peers))
    except Exception as exc:  # noqa: BLE001
        sink.add(Severity.ERROR, "config/check-failed",
                 f"Part of this config could not be checked "
                 f"({type(exc).__name__}); that section was skipped.",
                 hint="Validate with `wg-quick strip`; please report this "
                      "as a ai-proxy-doctor bug.")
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
