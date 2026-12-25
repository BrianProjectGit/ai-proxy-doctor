"""HTTP Host header value grammar, kernel-measured.

Measured 2026-12-25 with placeholder configs against the
official kernels on this VM (sing-box 1.14.10, mihomo
1.19.35, Xray 26.11.9): all three load a WebSocket Host of
``https://example.com/path`` without complaint, and
sing-box sends it verbatim on the wire (captured from a
local TCP listener: ``Host: https://example.com/path``).
A pasted URL, path, query, wildcard, whitespace, empty
label, oversize label or non-ASCII name therefore reaches
the server as the Host and cannot match its vhost routing.
Load-lazy on all three cores, so callers report warnings,
never errors.

Unlike SNI, a Host value may legally carry a port and may
be an IP literal (RFC 9110: ``Host = uri-host [ ":" port ]``),
so ``example.com:8443``, ``192.0.2.1:443`` and
``[2001:db8::1]:443`` stay silent, as do uppercase, one
trailing dot, a single label and punycode.  Underscore
labels also stay silent: not a valid hostname, but vhost
routing is exact-string matching and underscore names do
route in practice, so warning would be a false positive
on working configs.  An all-numeric dotted value
(``192.0.2``) is a malformed IP, not a hostname.
"""

from __future__ import annotations

import ipaddress
import re

from .determinism import is_ascii_digits

_LABEL = re.compile(
    r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\Z")


def _is_port(text: str) -> bool:
    return is_ascii_digits(text) and 1 <= int(text) <= 65535


def is_http_host(value: object) -> bool:
    """True when *value* is a usable HTTP Host header value."""
    if not isinstance(value, str) or not value:
        return False
    host = value
    if host.startswith("["):
        end = host.find("]")
        if end < 0:
            return False
        try:
            ip = ipaddress.ip_address(host[1:end])
        except ValueError:
            return False
        if not isinstance(ip, ipaddress.IPv6Address):
            return False
        rest = host[end + 1:]
        return rest == "" or (
            rest.startswith(":") and _is_port(rest[1:]))
    if host.count(":") > 1:
        return False
    if ":" in host:
        host, _, port = host.partition(":")
        if not _is_port(port):
            return False
    if not host:
        return False
    name = host[:-1] if host.endswith(".") else host
    if not name or len(name) > 253:
        return False
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        pass
    labels = name.split(".")
    if len(labels) > 1 and all(is_ascii_digits(label, max_len=63) for label in labels):
        return False
    return all(_LABEL.match(label) for label in labels)
