"""32-byte key / certificate-pin literal grammar per kernel (v0.73.0).

Kernel-measured with placeholder configs against sing-box 1.14.10
``check``, Xray 26.11.9 ``run -test`` and mihomo 1.19.35 ``-t``.
The doctor previously validated every 32-byte key with one lenient
decoder (strip whitespace, either alphabet, padding optional),
diverging from all three kernels in both directions: keys the
kernels refuse at load passed the audit, and keys that load were
reported as errors.

Dialects (all measured; Go base64 decoders ignore ``\\r``/``\\n``
anywhere, but a space or tab refuses the start, and no kernel
strips surrounding whitespace):

- ``raw-url``: Go ``RawURLEncoding`` — exactly 43 base64url
  characters, no padding, no ``+``/``/``. sing-box Reality
  ``private_key``/``public_key`` and Xray Reality ``privateKey``.
  A padded or standard-alphabet key refuses the whole start.
- ``raw-any``: 43 characters in *one* raw alphabet, URL or
  standard; mixing alphabets and any padding refuse the start.
  Xray Reality client ``publicKey``/``password`` and mihomo
  ``reality-opts.public-key`` (empty loads in mihomo; absence is
  a separate required check).
- ``std-padded``: Go ``StdEncoding`` — 44 characters, standard
  alphabet, one trailing ``=``. sing-box WireGuard endpoint
  ``private_key``, peer ``public_key``/``pre_shared_key`` and
  mihomo WireGuard ``private-key``/``public-key``/
  ``pre-shared-key``. The raw-url form refuses the start. An
  empty sing-box peer ``public_key`` loads (the peer simply has
  no key), so absence is a warning there, not a load error.
- ``any32``: raw-any or padded in either single alphabet, 32
  bytes. Xray WireGuard *inbound* ``secretKey``.
- Xray WireGuard *outbound* ``secretKey``, peer ``publicKey``
  and ``preSharedKey`` decode leniently at load: any single-
  alphabet base64 of length != 1 (mod 4 after trailing ``=``),
  even 2 characters or a bare ``=``, loads; mixed alphabets,
  ``=`` in the middle, spaces and other characters refuse the
  start. A loadable but non-32-byte key cannot handshake, so it
  is a shape warning, not a load error.
- sing-box ``certificate_public_key_sha256`` entries decode as
  Go ``[]byte`` JSON: padded base64 (length a multiple of 4,
  either alphabet, even mixed) of *any* byte length loads,
  including empty and 64 hex characters; the unpadded 43-char
  raw form refuses the start. A pin that is not 32 bytes can
  never match, so it is a length warning, not a load error.
"""

from __future__ import annotations

import base64
import re

_RAW_URL_RE = re.compile(r"[A-Za-z0-9_-]{43}")
_RAW_STD_RE = re.compile(r"[A-Za-z0-9+/]{43}")
_PAD_URL_RE = re.compile(r"[A-Za-z0-9_-]{43}=")
_PAD_STD_RE = re.compile(r"[A-Za-z0-9+/]{43}=")
_PIN_RE = re.compile(r"[A-Za-z0-9+/_-]*={0,2}")


def _clean(value):
    """Remove CR/LF (ignored by Go decoders); None if not a string."""
    if not isinstance(value, str):
        return None
    return value.replace("\r", "").replace("\n", "")


def parse_key32(value, dialect):
    """True when ``value`` is a loadable canonical 32-byte key."""
    text = _clean(value)
    if text is None:
        return False
    if dialect == "raw-url":
        return bool(_RAW_URL_RE.fullmatch(text))
    if dialect == "raw-any":
        return bool(_RAW_URL_RE.fullmatch(text)
                    or _RAW_STD_RE.fullmatch(text))
    if dialect == "std-padded":
        return bool(_PAD_STD_RE.fullmatch(text))
    if dialect == "any32":
        return bool(_RAW_URL_RE.fullmatch(text)
                    or _RAW_STD_RE.fullmatch(text)
                    or _PAD_URL_RE.fullmatch(text)
                    or _PAD_STD_RE.fullmatch(text))
    raise ValueError(f"unknown key32 dialect: {dialect!r}")


def parse_xray_wg_key(value):
    """True when Xray's lenient WireGuard decoder loads ``value``.

    Empty is rejected here; callers that allow an unset key
    (preSharedKey) check emptiness separately.
    """
    text = _clean(value)
    if not text:
        return False
    body = text.rstrip("=")
    if "=" in body or len(body) % 4 == 1:
        return False
    if not body:
        return True  # bare "=" loads (decodes to zero bytes)
    url = bool(re.fullmatch(r"[A-Za-z0-9_-]+", body))
    std = bool(re.fullmatch(r"[A-Za-z0-9+/]+", body))
    return url or std


def parse_pin(value):
    """Decoded byte length of a sing-box cert pin, or None.

    None means the kernel refuses to load the config; a length
    other than 32 loads but can never match a certificate.
    """
    text = _clean(value)
    if text is None or len(text) % 4 or not _PIN_RE.fullmatch(text):
        return None
    body = text.rstrip("=")
    if len(text) - len(body) > 2:
        return None
    try:
        raw = base64.urlsafe_b64decode(
            body.translate(str.maketrans("+/", "-_"))
            + "=" * (-len(body) % 4))
    except Exception:  # noqa: BLE001 - malformed base64
        return None
    return len(raw)


def normalize_reality_key(value):
    """Canonical raw-url form of a Reality public key, or None.

    Share links and other cores may carry the padded or
    standard-alphabet spelling; sing-box refuses both at load,
    so the generator rewrites any 32-byte spelling to raw-url.
    """
    text = _clean(value)
    if text is None:
        return None
    if _RAW_URL_RE.fullmatch(text):
        return text
    body = text.rstrip("=")
    if len(body) != 43 or len(text) - len(body) > 1:
        return None
    if not (_RAW_URL_RE.fullmatch(body) or _RAW_STD_RE.fullmatch(body)):
        return None
    raw = base64.urlsafe_b64decode(
        body.translate(str.maketrans("+/", "-_")) + "=")
    if len(raw) != 32:
        return None
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")
