"""Cross-interpreter determinism: explicit tables, not stdlib drift.

The tool's selling point is "same config, same verdict".  Several
stdlib behaviours that verdicts used to depend on are *not* stable
across Python 3.10-3.13 (measured 2026-12-25, patch releases
included; see docs/DETERMINISM.md for the full scan):

- ``ipaddress`` classification: ``3fff::/20`` is private on
  3.10.22/3.11.18/3.13.18 but global on 3.12.3; broad networks
  (``0.0.0.0/0``, ``0.0.0.0/1``) flip ``is_private`` between 3.10
  and 3.11+; ``::ffff:a.b.c.d`` flips ``is_reserved`` on 3.12.3.
  The IANA special-purpose registries also gain entries over time,
  so a future interpreter would silently reclassify addresses.
- ``base64.b64decode`` padding tolerance: excess padding is
  accepted by some versions and rejected by others, and the
  non-validating form silently discards non-alphabet characters
  (and stops at interior padding on some versions, not others).
- ``json.loads`` accepts the non-standard constants ``NaN`` /
  ``Infinity`` / ``-Infinity`` that every proxy core (Go/Rust JSON)
  rejects at load.
- ``str.isdigit()`` / ``int()`` accept non-ASCII decimal digits
  (and ``int()`` underscores), whose set grows with the Unicode
  version bundled in each interpreter.

Everything in this module is an explicit, frozen table or grammar:
the answer depends only on this file, never on the interpreter
version.  The IP tables freeze the IANA special-purpose registries
as of the v0.91.0 scan, preserving the verdicts the previous
``ipaddress``-based code gave on current interpreters; updating a
table is a deliberate, changelogged change, not a side effect of
upgrading Python.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re

# --------------------------------------------------------------------------- #
# IP classification (explicit IANA special-purpose tables)
# --------------------------------------------------------------------------- #

def _nets(*cidrs: str) -> tuple:
    return tuple(ipaddress.ip_network(c) for c in cidrs)


# "Not globally reachable" per iana-ipv4-special-registry /
# iana-ipv6-special-registry, frozen at the v0.91.0 scan.  This is
# the set the old ``ip.is_private`` checks meant, including its
# known quirks, preserved deliberately so no finding changes
# meaning: documentation TEST-NET ranges count as private, CGNAT
# 100.64.0.0/10 does not (it is neither private nor global), and
# the exception ranges below count as global.  Surfaces that need
# a different notion use their own named table (LOCAL_HOST_NETS
# for exposure, the fetch policy in generate.py) instead of
# silently inheriting this one.
_PRIVATE_NETS = _nets(
    # IPv4
    "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.0.170/31",
    "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
    "255.255.255.255/32",
    # IPv6
    "::1/128", "::/128", "::ffff:0:0/96", "64:ff9b:1::/48",
    "100::/64", "2001::/23", "2001:db8::/32", "2002::/16",
    "3fff::/20", "fc00::/7", "fe80::/10",
)
_PRIVATE_EXCEPTIONS = _nets(
    "192.0.0.9/32", "192.0.0.10/32",
    "2001:1::1/128", "2001:1::2/128", "2001:3::/32",
    "2001:4:112::/48", "2001:20::/28", "2001:30::/28",
)
# CGNAT shared address space: neither private nor global.
_SHARED_NETS = _nets("100.64.0.0/10")
_LOOPBACK_NETS = _nets("127.0.0.0/8", "::1/128")
_LINK_LOCAL_NETS = _nets("169.254.0.0/16", "fe80::/10")
_MULTICAST_NETS = _nets("224.0.0.0/4", "ff00::/8")
# Reserved: IPv4 240.0.0.0/4; IPv6 everything outside the global
# unicast block 2000::/3 except link-local/multicast/site-local
# (the RFC 3513 reserved ranges, as one explicit list).
_RESERVED_NETS = _nets(
    "240.0.0.0/4",
    "::/8", "100::/8", "200::/7", "400::/6", "800::/5",
    "1000::/4", "4000::/3", "6000::/3", "8000::/3", "a000::/3",
    "c000::/3", "e000::/4", "f000::/5", "f800::/6", "fe00::/9",
)
# Local/LAN host for exposure purposes (listen binds, endpoints):
# RFC 1918 + loopback + link-local + CGNAT + ULA.  Documentation
# ranges are *not* local here -- a bind to a TEST-NET address is a
# public bind in every way that matters.  This is the table
# xray_checks already used; it now lives here so every surface
# that means "local" shares one definition.
LOCAL_HOST_NETS = _nets(
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
    "::1/128", "fc00::/7", "fe80::/10",
)


def _in(ip, nets: tuple) -> bool:
    return any(ip.version == net.version and ip in net for net in nets)


def _unmapped(ip):
    """IPv4-mapped IPv6 addresses classify by the embedded IPv4."""
    if isinstance(ip, ipaddress.IPv6Address):
        mapped = ip.ipv4_mapped
        if mapped is not None:
            return mapped
    return ip


def is_private_ip(ip) -> bool:
    """IANA special-purpose "not globally reachable" (frozen table).

    Preserves the old ``ip.is_private`` verdicts, quirks included
    (see _PRIVATE_NETS): TEST-NET is private, CGNAT is not.
    """
    ip = _unmapped(ip)
    return _in(ip, _PRIVATE_NETS) \
        and not _in(ip, _PRIVATE_EXCEPTIONS)


def is_global_ip(ip) -> bool:
    """Globally reachable: not private and not CGNAT shared space."""
    ip = _unmapped(ip)
    return not is_private_ip(ip) and not _in(ip, _SHARED_NETS)


def is_loopback_ip(ip) -> bool:
    return _in(_unmapped(ip), _LOOPBACK_NETS)


def is_link_local_ip(ip) -> bool:
    return _in(_unmapped(ip), _LINK_LOCAL_NETS)


def is_multicast_ip(ip) -> bool:
    return _in(ip, _MULTICAST_NETS)


def is_unspecified_ip(ip) -> bool:
    return int(ip) == 0


def is_reserved_ip(ip) -> bool:
    return _in(_unmapped(ip), _RESERVED_NETS)


def is_local_host_ip(ip) -> bool:
    """LAN/local host for exposure checks (LOCAL_HOST_NETS)."""
    return _in(_unmapped(ip), LOCAL_HOST_NETS)


def _net_wholly_in(net, nets: tuple) -> bool:
    return any(net.version == other.version and net.subnet_of(other)
               for other in nets)


def is_private_net(net) -> bool:
    """Network wholly inside one private range (exceptions excluded).

    Mirrors the old ``net.is_private`` shape -- both ends in the
    same private range and neither end in an exception range --
    but on the frozen table, so broad networks (0.0.0.0/0) answer
    the same on every interpreter.
    """
    if not _net_wholly_in(net, _PRIVATE_NETS):
        return False
    return not (_in(net.network_address, _PRIVATE_EXCEPTIONS)
                or _in(net.broadcast_address, _PRIVATE_EXCEPTIONS))


def is_global_net(net) -> bool:
    """Network not wholly private/shared (old ``net.is_global``)."""
    return not is_private_net(net) \
        and not _net_wholly_in(net, _SHARED_NETS)


def is_loopback_net(net) -> bool:
    return _net_wholly_in(net, _LOOPBACK_NETS)


def is_multicast_net(net) -> bool:
    """Network whose first address is multicast (old semantics)."""
    return is_multicast_ip(net.network_address)


def is_reserved_net(net) -> bool:
    return _in(net.network_address, _RESERVED_NETS) \
        and _in(net.broadcast_address, _RESERVED_NETS)


# --------------------------------------------------------------------------- #
# Base64 (padding/alphabet normalised here, never by b64decode)
# --------------------------------------------------------------------------- #

_B64_STD = re.compile(r"[A-Za-z0-9+/]*")
_B64_ANY = re.compile(r"[A-Za-z0-9+/_-]*")


def decode_b64_tolerant(text: str) -> bytes | None:
    """Tolerant base64: either alphabet, padding optional/excess.

    Whitespace must already be stripped by the caller.  Interior
    padding and non-alphabet characters are rejected -- the
    non-validating stdlib decoder silently discards those, and
    how much it discards differs across versions.
    """
    if not isinstance(text, str):
        return None
    core = text.rstrip("=")
    if not core or "=" in core or len(core) % 4 == 1:
        return None
    if not _B64_ANY.fullmatch(core):
        return None
    translated = core.translate(str.maketrans("-_", "+/"))
    try:
        return base64.b64decode(
            translated + "=" * (-len(translated) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def decode_b64_strict(text: str) -> bytes | None:
    """Canonical padded standard base64 (Go StdEncoding shape).

    Length a multiple of 4, standard alphabet, 0-2 padding chars
    at the end only.  Excess padding is rejected on every
    interpreter (stdlib accepts it on some).
    """
    if not isinstance(text, str) or not text or len(text) % 4:
        return None
    core = text.rstrip("=")
    if len(text) - len(core) > 2 or "=" in core:
        return None
    if not _B64_STD.fullmatch(core):
        return None
    # Padding must match the core length: a full final quantum
    # takes none, a 2-char remainder takes "==", 3 takes "=".
    want = (-len(core)) % 4
    if len(text) - len(core) != want:
        return None
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None


# --------------------------------------------------------------------------- #
# JSON (no Python-only constants)
# --------------------------------------------------------------------------- #

def _reject_constant(name: str):
    raise ValueError(f"non-standard JSON constant {name}")


def loads_strict_json(text: str, **kwargs):
    """json.loads that rejects NaN/Infinity/-Infinity.

    Every proxy core rejects those constants at load; accepting
    them here would audit a config the core refuses to start, and
    float('nan') comparisons would silently disable checks.
    Duplicate-key hooks etc. pass through via kwargs.
    """
    return json.loads(text, parse_constant=_reject_constant, **kwargs)


# --------------------------------------------------------------------------- #
# ASCII digits (str.isdigit/int accept Unicode digits; cores don't)
# --------------------------------------------------------------------------- #

def is_ascii_digits(text, max_len: int = 18) -> bool:
    """Non-empty ASCII decimal digits, short enough for int().

    The length cap keeps a hostile 5000-digit port string from
    tripping the interpreter's int-conversion limit (which itself
    arrived in different patch releases) at the call site.
    """
    return isinstance(text, str) and 0 < len(text) <= max_len \
        and text.isascii() and text.isdigit()


# --------------------------------------------------------------------------- #
# Config-content path grammar (POSIX + Windows forms, host-independent)
# --------------------------------------------------------------------------- #
# A config written for Windows is audited on any host, so path
# classification must not depend on the auditor's OS: ``C:/...``,
# ``C:\...``, UNC and root-relative forms are absolute; drive-
# relative ``C:foo`` is not (it depends on the drive's cwd).

_ABS_PATH_RE = re.compile(
    r"^(?:/|\\)"                      # POSIX / root-relative
    r"|^[A-Za-z]:[\\/]"               # drive-absolute, either slash
    r"|^\\\\[^\\]+\\[^\\]+")          # UNC server/share form


def is_absolute_path(text) -> bool:
    """True for POSIX-absolute and Windows-absolute path strings."""
    return isinstance(text, str) and bool(_ABS_PATH_RE.match(text))


def normalize_path_key(text) -> str:
    """Comparison key: slash- and case-insensitive for Windows
    forms, exact for POSIX forms."""
    if not isinstance(text, str):
        return ""
    if re.match(r"^[A-Za-z]:", text) or "\\" in text:
        return text.replace("\\", "/").lower()
    return text


def is_temp_path(text) -> bool:
    """True for paths inside a POSIX or Windows temp directory."""
    if not isinstance(text, str):
        return False
    if text.startswith(("/tmp/", "/var/tmp/")):
        return True
    lowered = text.replace("\\", "/").lower()
    return "/appdata/local/temp/" in lowered or \
        lowered.startswith(("c:/windows/temp/", "/windows/temp/"))
