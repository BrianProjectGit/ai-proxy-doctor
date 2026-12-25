"""TLS server-name (SNI) hostname grammar, kernel-measured.

Measured 2026-12-22 with placeholder configs against the
official kernels on this VM (sing-box 1.14.10 ``check`` +
live ClientHello capture, mihomo 1.19.35 ``-t`` + live
capture, Xray 26.11.9 ``run -test`` + live capture): every
core loads any string as the TLS server name and sends it
verbatim as the SNI, except that one trailing dot is
stripped (``example.com.`` arrives as ``example.com``) and
an IP literal omits SNI entirely.  A pasted URL, host:port,
path, wildcard, whitespace, empty label, underscore,
oversize label or non-ASCII name therefore reaches the
server as-is and cannot match its certificate or vhost.
Load-lazy on all three cores, so callers report warnings,
never errors.

Legal names stay silent: plain FQDN, uppercase (DNS is
case-insensitive), one trailing dot, a single label
(localhost / intranet host), punycode, digits and interior
hyphens.  An all-numeric dotted value (``192.0.2``) is a
malformed IP, not a hostname; a full IP literal is the
caller's existing separate finding, not this grammar's.
"""

from __future__ import annotations

import ipaddress
import re

from .determinism import is_ascii_digits

_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")


def is_sni_hostname(value: object) -> bool:
    """True when *value* is a hostname usable as TLS SNI."""
    if not isinstance(value, str) or not value:
        return False
    name = value[:-1] if value.endswith(".") else value
    if not name or len(name) > 253:
        return False
    try:
        ipaddress.ip_address(name)
        return False
    except ValueError:
        pass
    labels = name.split(".")
    if len(labels) > 1 and all(is_ascii_digits(label, max_len=63) for label in labels):
        return False
    return all(_LABEL.match(label) for label in labels)
