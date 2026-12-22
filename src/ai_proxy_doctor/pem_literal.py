"""TLS certificate / private-key PEM literal grammar (v0.76.0).

Kernel-measured with placeholder configs against sing-box 1.14.10
``check``, Xray 26.11.9 ``run -test`` plus a live handshake, and
mihomo 1.19.35 ``-t`` plus live handshakes (listener and
controller TLS).  The audit previously accepted any string in
these fields on every core:

- sing-box parses eagerly: a server ``tls.certificate`` /
  ``tls.key`` pair, a client CA ``tls.certificate``, a server
  client-CA ``tls.client_certificate`` and a client
  ``client_certificate`` / ``client_key`` pair that contain no
  usable PEM block refuse the start ("failed to find any PEM
  data", "malformed certificate", "failed to parse private
  key").  Bare base64, a file path pasted as the value, the
  key pasted into the certificate field (or the reverse), an
  ``ENCRYPTED PRIVATE KEY`` block and a truncated DER body all
  refuse it.  A chain of CERTIFICATE blocks, leading/trailing
  junk text and non-certificate blocks around the certificate
  load; in a CA pool one usable certificate is enough (a
  garbage block beside a valid one still loads), while a
  server chain parses every CERTIFICATE block.  An empty
  string counts as present and refuses; an empty list counts
  as absent.  With ``tls.enabled`` not true the literal is
  never parsed.  ``key`` / ``key_path`` on a client and
  ``client_key`` / ``client_key_path`` on a server are unknown
  fields under strict decoding and refuse the start even when
  TLS is disabled.
- Xray inline ``certificates[].certificate`` / ``key`` (lists
  of PEM lines) and mihomo ``certificate`` / ``private-key``
  (listeners and the top-level ``tls`` controller section,
  plus ``ca-str``, ``tls.custom-certifactes`` entries and
  listener ``client-auth-cert``) are load-lazy: garbage, a
  swapped pair and even a file path pasted as the value load
  and start, then fail every TLS handshake (measured: no peer
  certificate / controller HTTPS unreachable, while PEM
  content handshakes fine).  Those are warnings, not errors.
- A certificate/key pair whose key type cannot match the
  certificate public key (RSA certificate with an EC key and
  the reverse) refuses the sing-box start ("private key type
  does not match public key type"); the same Go key-pair parse
  runs at handshake time on the load-lazy cores.

Only structure is checked here, never validity dates, chains
of trust or whether the key mathematically matches the
certificate beyond its type: a well-formed DER SEQUENCE inside
the right PEM type passes, exactly as far as the kernels'
load-time parse can be mirrored without a crypto library.
"""

from __future__ import annotations

import base64
import binascii
import re

_BEGIN = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----[ \t]*\r?$")
_END = re.compile(r"-----END ([A-Z0-9 ]+)-----[ \t]*\r?$")
_KEY_TYPES = {"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"}
# Public-key algorithm OIDs -> family name.
_OID_FAMILY = {
    (1, 2, 840, 113549, 1, 1, 1): "rsa",
    (1, 2, 840, 10045, 2, 1): "ec",
    (1, 3, 101, 112): "ed25519",
    (1, 3, 101, 113): "ed448",
}


def _text(value) -> str | None:
    if isinstance(value, list):
        if not all(isinstance(item, str) for item in value):
            return None
        return "\n".join(value)
    return value if isinstance(value, str) else None


def pem_blocks(value) -> list[tuple[str, bytes]]:
    """All decodable PEM blocks as (type, DER bytes).

    Mirrors Go ``encoding/pem`` tolerance: junk text before,
    between and after blocks is skipped, header lines
    (``Key: value``) inside a block are skipped, and a block
    whose body is not base64 yields nothing.
    """
    text = _text(value)
    if text is None:
        return []
    blocks: list[tuple[str, bytes]] = []
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        m = _BEGIN.match(lines[i].rstrip("\r"))
        if not m:
            i += 1
            continue
        kind = m.group(1).strip()
        body: list[str] = []
        i += 1
        closed = False
        while i < len(lines):
            line = lines[i].rstrip("\r")
            end = _END.match(line)
            if end:
                closed = end.group(1).strip() == kind
                i += 1
                break
            if ":" in line and not body:
                i += 1  # PEM header line
                continue
            body.append(line.strip())
            i += 1
        if not closed:
            continue
        try:
            der = base64.b64decode("".join(body), validate=True)
        except (binascii.Error, ValueError):
            continue
        if der:
            blocks.append((kind, der))
    return blocks


def _der_element(data: bytes, pos: int):
    """One DER element at pos: (tag, content_start, end) or None."""
    if pos + 2 > len(data):
        return None
    tag = data[pos]
    pos += 1
    if tag & 0x1F == 0x1F:  # multi-byte tag, not in certs/keys
        return None
    first = data[pos]
    pos += 1
    if first & 0x80:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            return None
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    else:
        length = first
    end = pos + length
    if end > len(data):
        return None
    return tag, pos, end


def _der_sequence_ok(der: bytes) -> bool:
    """DER is exactly one SEQUENCE consuming every byte."""
    el = _der_element(der, 0)
    return bool(el and el[0] == 0x30 and el[2] == len(der)
                and el[1] < el[2])


def _children(data: bytes, start: int, end: int):
    out = []
    pos = start
    while pos < end:
        el = _der_element(data, pos)
        if el is None or el[2] > end:
            return None
        out.append(el)
        pos = el[2]
    return out if pos == end else None


def _oid(data: bytes, start: int, end: int):
    if start >= end:
        return None
    arcs = [data[start] // 40, data[start] % 40]
    value = 0
    for byte in data[start + 1:end]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
    return tuple(arcs)


def certificate_ok(value, pool: bool = False) -> bool:
    """Value holds usable CERTIFICATE block(s).

    ``pool`` (CA trust pools): one usable certificate is
    enough, matching AppendCertsFromPEM.  Otherwise (server
    chain / client pair) every CERTIFICATE block must parse
    structurally and at least one must exist.
    """
    certs = [der for kind, der in pem_blocks(value)
             if kind == "CERTIFICATE"]
    if not certs:
        return False
    good = [_der_sequence_ok(der) for der in certs]
    return any(good) if pool else all(good)


def key_ok(value) -> bool:
    """Value holds a usable unencrypted private-key block."""
    return any(kind in _KEY_TYPES and _der_sequence_ok(der)
               for kind, der in pem_blocks(value))


def _cert_family(value):
    for kind, der in pem_blocks(value):
        if kind != "CERTIFICATE" or not _der_sequence_ok(der):
            continue
        outer = _der_element(der, 0)
        parts = _children(der, outer[1], outer[2])
        if not parts or parts[0][0] != 0x30:
            return None
        tbs = _children(der, parts[0][1], parts[0][2])
        if not tbs:
            return None
        idx = 1 if tbs[0][0] == 0xA0 else 0  # [0] version
        # serial, signature, issuer, validity, subject, SPKI
        if len(tbs) < idx + 6:
            return None
        spki = tbs[idx + 5]
        if spki[0] != 0x30:
            return None
        spki_parts = _children(der, spki[1], spki[2])
        if not spki_parts or spki_parts[0][0] != 0x30:
            return None
        alg = _children(der, spki_parts[0][1], spki_parts[0][2])
        if not alg or alg[0][0] != 0x06:
            return None
        return _OID_FAMILY.get(_oid(der, alg[0][1], alg[0][2]))
    return None


def _key_family(value):
    for kind, der in pem_blocks(value):
        if kind not in _KEY_TYPES or not _der_sequence_ok(der):
            continue
        if kind == "RSA PRIVATE KEY":
            return "rsa"
        if kind == "EC PRIVATE KEY":
            return "ec"
        outer = _der_element(der, 0)
        parts = _children(der, outer[1], outer[2])
        # PKCS#8: version, algorithm SEQUENCE, private key
        if not parts or len(parts) < 2 or parts[1][0] != 0x30:
            return None
        alg = _children(der, parts[1][1], parts[1][2])
        if not alg or alg[0][0] != 0x06:
            return None
        return _OID_FAMILY.get(_oid(der, alg[0][1], alg[0][2]))
    return None


def pair_type_mismatch(certificate, key) -> bool:
    """Both parse, but the key type cannot match the cert."""
    cert_family = _cert_family(certificate)
    key_family = _key_family(key)
    return bool(cert_family and key_family
                and cert_family != key_family)
