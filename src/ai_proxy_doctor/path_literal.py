"""Percent-escape grammar for HTTP-style paths, kernel-measured.

Measured 2026-12-31 with placeholder configs against the
official kernels on this VM: sing-box 1.14.10 refuses to
load a ws/http/httpupgrade transport path or an https DNS
path containing an invalid percent escape (``/ws%zz``,
``/ws%2`` -- "invalid URL escape"), so callers report
errors there.  mihomo 1.19.35 (ws/xhttp/http/h2 path) and
Xray 26.11.9 (ws/xhttp/httpupgrade path) load the same
value, so callers report warnings: the literal reaches
the server and cannot match a normally configured path.

A percent sign must be followed by exactly two hex
digits (RFC 3986 pct-encoded).  Valid escapes, query
strings and percent-free paths are fine; this module
judges escapes only, never the rest of the path shape.
"""

from __future__ import annotations

_HEX = frozenset("0123456789abcdefABCDEF")


def has_bad_percent_escape(value: object) -> bool:
    """True when *value* is a string with a malformed
    percent escape (``%`` not followed by two hex digits)."""
    if not isinstance(value, str):
        return False
    i = value.find("%")
    while i >= 0:
        if i + 2 >= len(value) or value[i + 1] not in _HEX \
                or value[i + 2] not in _HEX:
            return True
        i = value.find("%", i + 3)
    return False
