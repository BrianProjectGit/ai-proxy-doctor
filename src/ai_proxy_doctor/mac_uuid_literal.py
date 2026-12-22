"""MAC / UUID literal grammar per kernel (v0.72.0).

Kernel-measured with placeholder configs against sing-box 1.14.10
``check``, Xray 26.11.9 ``run -test`` and mihomo 1.19.35 ``-t``.
The doctor previously validated every MAC as colon-only (after
stripping whitespace) and every UUID as canonical 8-4-4-4-12,
diverging from all three kernels in both directions:

MAC addresses
- sing-box TUN ``include_mac_address`` / ``exclude_mac_address``
  parse at load with Go ``net.ParseMAC`` plus a bare-hex form:
  colon or hyphen groups of two hex digits (6 or 8 groups,
  EUI-48/EUI-64), dot groups of four (3 or 4 groups), or bare
  12/16 hex digits all load. Single-digit groups, mixed
  separators, dot groups of two, 7/9 groups and any surrounding
  whitespace refuse the whole start. The doctor reported the
  hyphen/dot/bare/EUI-64 forms as errors and missed the
  whitespace form.
- sing-box route ``source_mac_address`` / ``wifi_bssid`` and
  mihomo TUN ``include-mac-address`` / ``exclude-mac-address``
  are load-lazy: even garbage loads (runtime matching
  unverified), so a malformed entry can only silently never
  match. mihomo's two fields were not checked at all.

UUIDs (three dialects)
- ``google`` (sing-box TUIC outbound and inbound users, parsed
  at load): canonical, bare 32 hex, ``{canonical}`` and
  ``urn:uuid:canonical`` load; anything else, including
  surrounding whitespace, refuses the start.
- ``xray`` (Xray VLESS/VMess client and user ids, parsed at
  load): any string of 1-30 *bytes* loads (hashed into a UUID),
  as does a 31-36 byte string carrying 32 hex digits with single
  dashes only at canonical segment boundaries (leading/trailing dash
  included; trailing junk after the 32nd hex digit is ignored
  within the length cap). Braces, ``urn:uuid:``, underscores,
  double dashes, misplaced dashes, padding and 31+ byte
  non-UUID strings refuse the start. The doctor accepted up to
  64 stripped characters, missing real load failures, and
  rejected bare-32 and short hashed ids that load fine.
- ``shape`` (load-lazy surfaces: sing-box VLESS/VMess outbound
  and inbound users, mihomo proxy uuid, Xray TUN guid): even
  garbage loads, so only the unambiguous UUID encodings
  (canonical, bare 32 hex, braces, urn) are accepted as
  well-formed; anything else is still reported because it
  cannot match the other side's UUID. No stripping: padded
  values are reported.
"""

from __future__ import annotations

import re

_HEX2 = r"[0-9a-fA-F]{2}"
_HEX4 = r"[0-9a-fA-F]{4}"
_MAC_RE = re.compile(
    rf"(?:{_HEX2}(?::{_HEX2}){{5}}|{_HEX2}(?::{_HEX2}){{7}}"
    rf"|{_HEX2}(?:-{_HEX2}){{5}}|{_HEX2}(?:-{_HEX2}){{7}}"
    rf"|{_HEX4}(?:\.{_HEX4}){{2}}|{_HEX4}(?:\.{_HEX4}){{3}}"
    rf"|[0-9a-fA-F]{{12}}|[0-9a-fA-F]{{16}})")
_CANONICAL_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_BARE_RE = re.compile(r"[0-9a-fA-F]{32}")
_HEX = frozenset("0123456789abcdefABCDEF")


def parse_mac_literal(value) -> bool:
    """True if *value* is a MAC form the kernels parse (no strip)."""
    return isinstance(value, str) and bool(_MAC_RE.fullmatch(value))


def _google_uuid(value: str) -> bool:
    if _CANONICAL_RE.fullmatch(value) or _BARE_RE.fullmatch(value):
        return True
    if value.startswith("{") and value.endswith("}"):
        return bool(_CANONICAL_RE.fullmatch(value[1:-1]))
    if value.startswith("urn:uuid:"):
        return bool(_CANONICAL_RE.fullmatch(value[9:]))
    return False


def _xray_uuid(value: str) -> bool:
    size = len(value.encode("utf-8", "surrogatepass"))
    if size == 0:
        return False
    if size <= 30:
        return True  # hashed into a UUID at load
    if size > 36:
        return False
    hex_digits = 0
    previous_dash = False
    for char in value:
        if hex_digits == 32:
            break  # trailing junk ignored within the length cap
        if char == "-":
            # dashes only at canonical segment boundaries in
            # the hex stream (measured positions 0/8/12/16/20/32)
            if previous_dash or hex_digits not in (0, 8, 12, 16, 20, 32):
                return False
            previous_dash = True
            continue
        if char not in _HEX:
            return False
        hex_digits += 1
        previous_dash = False
    return hex_digits == 32


def parse_uuid_literal(value, dialect: str = "shape") -> bool:
    """True if *value* is a UUID form *dialect* accepts (no strip).

    Dialects: ``google`` (load-parsed, sing-box TUIC), ``xray``
    (load-parsed, Xray ids) and ``shape`` (load-lazy surfaces;
    same encodings as ``google``, reported on mismatch risk).
    """
    if not isinstance(value, str) or not value:
        return False
    if dialect == "xray":
        return _xray_uuid(value)
    return _google_uuid(value)
