"""Strict Go duration literal grammar, kernel-measured (v0.66.0).

sing-box 1.14.10 and Xray 26.11.9 both decode duration fields
with Go's ``time.ParseDuration`` shape: an optional sign, then
one or more ``<number><unit>`` parts (``1m30s``), where a number
may be ``5``, ``5.``, ``.5`` or ``5.25`` and units are ``ns``,
``us``/``µs``/``μs``, ``ms``, ``s``, ``m``, ``h``.  The bare
string ``"0"`` (optionally signed) is the only unit-less form.
Units are case-sensitive (``30S`` rejects), surrounding spaces
reject, and overflow past int64 nanoseconds rejects.  sing-box
additionally accepts a ``d`` (day) unit, compound included
(``1d12h`` loads); Xray rejects ``d``.  Bare JSON numbers reject
on both cores' duration fields.

Returns seconds as a float, or ``None`` when the literal does
not parse.  Semantic range checks (positive, not-too-small)
stay with the callers.
"""
from __future__ import annotations

import re
from fractions import Fraction
from typing import Any

_UNIT_NS = {
    "ns": 1,
    "us": 1_000,
    "µs": 1_000,  # U+00B5 micro sign
    "μs": 1_000,  # U+03BC greek mu
    "ms": 1_000_000,
    "s": 1_000_000_000,
    "m": 60 * 1_000_000_000,
    "h": 3600 * 1_000_000_000,
    "d": 86400 * 1_000_000_000,
}
_PART_RE = re.compile(r"([0-9]+(?:\.[0-9]*)?|\.[0-9]+)(ns|us|µs|μs|ms|s|m|h|d)")
_MAX_NS = 2**63 - 1


def parse_duration_literal(value: Any,
                           allow_days: bool = False) -> float | None:
    """Seconds for a strict Go duration string, else ``None``."""
    if not isinstance(value, str) or not value:
        return None
    text = value
    sign = 1
    if text[0] in "+-":
        sign = -1 if text[0] == "-" else 1
        text = text[1:]
        if not text:
            return None
    if text == "0":
        return 0.0
    total_ns = Fraction(0)
    pos = 0
    while pos < len(text):
        match = _PART_RE.match(text, pos)
        if match is None:
            return None
        number, unit = match.group(1), match.group(2)
        if unit == "d" and not allow_days:
            return None
        total_ns += Fraction(number) * _UNIT_NS[unit]
        if total_ns > _MAX_NS:
            return None
        pos = match.end()
    return sign * float(total_ns) / 1e9
