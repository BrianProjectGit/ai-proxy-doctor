"""Shadowsocks 2022-blake3 PSK literal grammar per kernel (v0.74.0).

Kernel-measured with placeholder configs against sing-box 1.14.10
``check``, Xray 26.11.9 ``run -test``, mihomo 1.19.35 ``-t`` and
shadowsocks-rust 1.25.0 ``sslocal`` (start-or-refuse), plus a live
sing-box inbound/outbound handshake for the oversize case.  Each
engine previously decoded the PSK with its own leniency, diverging
in both directions: keys the kernels refuse at load passed the
audit (unpadded / space-padded / chacha20 colon chains in Xray,
a wrong-length identity key in mihomo, users without a server PSK
in sing-box and Xray), and keys that load were reported as errors
(CR/LF inside a sing-box key, an oversize sing-box inbound key).

Measured grammar (SIP022: 16-byte key for aes-128, 32 for
aes-256/chacha20; multi-user identity keys join with ``:`` only
for the aes methods -- a chacha20 colon chain refuses the start
in every kernel measured):

- Go kernels (sing-box, Xray, mihomo): standard-alphabet padded
  base64 only; CR/LF anywhere are ignored (Go decoder), a space
  or tab refuses the start, the URL alphabet and missing/extra
  padding refuse the start.  Client side (sing-box/Xray outbound,
  mihomo proxy) accepts a colon chain of any length for the aes
  methods, every part exactly the key length.
- sing-box inbound: ``password`` is the server PSK and each
  ``users[].password`` a user PSK; neither accepts a colon chain.
  A decoded key *longer* than the method length loads, but a live
  handshake against the exact-length key fails (the extra bytes
  are not a compatible truncation), so oversize is a warning.
  Users without a top-level ``password`` refuse the start
  ("missing psk"); chacha20 with users refuses it too.
- Xray inbound: ``settings.password`` is the server PSK (single,
  exact length; a colon chain refuses the start) and each
  ``clients[].password`` a user PSK (single, exact).  Clients
  without a settings password refuse the start ("bad key").
- mihomo listener: user/password keys are load-lazy -- a bad key
  loads and can never authenticate, so it is a warning; no
  credential at all refuses the start.
- shadowsocks-rust (native config): standard alphabet, padding
  optional, no whitespace tolerated (CR/LF refuse the start,
  unlike the Go kernels), colon chain for the aes methods only.
- V2Ray 5.53.0 does not know the 2022-blake3 methods at all
  ("unknown cipher method" at load).
"""

from __future__ import annotations

import base64
import binascii
import re

SS2022_LEN = {"2022-blake3-aes-128-gcm": 16,
              "2022-blake3-aes-256-gcm": 32,
              "2022-blake3-chacha20-poly1305": 32}

_STD_PADDED = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_STD_ANY_PAD = re.compile(r"[A-Za-z0-9+/]+={0,2}")


def want_len(method) -> int | None:
    if not isinstance(method, str):
        return None
    return SS2022_LEN.get(method.strip().lower())


def _decode_go_std(part: str) -> bytes | None:
    """Go StdEncoding: CR/LF ignored, padding required and exact."""
    text = part.replace("\r", "").replace("\n", "")
    if not text or len(text) % 4 or not _STD_PADDED.fullmatch(text):
        return None
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None


def _decode_rust(part: str) -> bytes | None:
    """shadowsocks-rust: standard alphabet, padding optional,
    no whitespace tolerated."""
    if not part or not _STD_ANY_PAD.fullmatch(part):
        return None
    core = part.rstrip("=")
    if len(part) - len(core) > 2 or len(core) % 4 == 1:
        return None
    try:
        return base64.b64decode(core + "=" * (-len(core) % 4),
                                validate=True)
    except (binascii.Error, ValueError):
        return None


def _chain_ok(method: str, password, decode) -> bool:
    want = want_len(method)
    if want is None or not isinstance(password, str) or not password:
        return True  # not ours to judge (absence handled elsewhere)
    parts = password.split(":")
    if len(parts) > 1 and "chacha20" in method.lower():
        return False
    for part in parts:
        raw = decode(part)
        if raw is None or len(raw) != want:
            return False
    return True


def client_chain_ok(method, password) -> bool:
    """Go-kernel client PSK (outbound / mihomo proxy)."""
    return _chain_ok(method, password, _decode_go_std)


def rust_chain_ok(method, password) -> bool:
    """Native shadowsocks-rust PSK."""
    return _chain_ok(method, password, _decode_rust)


def rust_chain_parts(method, password) -> list[bytes] | None:
    """Decoded parts when the rust chain is well-formed, else None."""
    want = want_len(method)
    if want is None or not isinstance(password, str) or not password:
        return None
    parts = password.split(":")
    if len(parts) > 1 and "chacha20" in method.lower():
        return None
    decoded = []
    for part in parts:
        raw = _decode_rust(part)
        if raw is None or len(raw) != want:
            return None
        decoded.append(raw)
    return decoded


def server_single_state(method, password,
                        allow_oversize: bool) -> str:
    """Classify a server/user PSK that must be a single key.

    Returns "ok", "oversize" (loads in sing-box but cannot
    handshake; only when ``allow_oversize``), "bad" (refuses the
    start) or "skip" (not a 2022 method / absent / not a string).
    """
    want = want_len(method)
    if want is None or not isinstance(password, str) or not password:
        return "skip"
    if ":" in password:
        return "bad"
    raw = _decode_go_std(password)
    if raw is None or len(raw) < want:
        return "bad"
    if len(raw) > want:
        return "oversize" if allow_oversize else "bad"
    return "ok"
