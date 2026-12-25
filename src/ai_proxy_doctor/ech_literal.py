"""ECH config/key literal grammar per kernel (v0.75.0).

Kernel-measured with placeholder configs against sing-box 1.14.10
``check``, Xray 26.11.9 ``run -test`` and mihomo 1.19.35 ``-t``
(plus start-or-refuse for the load-lazy surfaces).  The same ECH
material is pasted between cores in three different envelopes, and
each kernel refuses the other cores' envelope at load while the
audit previously accepted all of them:

- sing-box client ``tls.ech.config`` (outbound / DNS server /
  http client): a single PEM block of type ``ECH CONFIGS`` (string
  or list of lines).  A bare base64 ECHConfigList -- the form
  mihomo and Xray use -- refuses the start ("invalid ECH configs
  pem"), as do the URL alphabet, extra padding, a wrong PEM type,
  a second block, or trailing junk after the END line.  Leading
  text lines before BEGIN are tolerated, as are spaces/tabs and
  blank lines inside the body.  The decoded bytes are *not*
  structure-checked at load (garbage inside a well-formed PEM
  loads), so neither are they here.  An empty config is "no
  config" (DNS query mode); ``config`` present (even empty) wins
  over ``config_path``, which is then never read.
- sing-box server ``tls.ech.key``: a single PEM block of type
  ``ECH KEYS``; bare base64, garbage and an empty string refuse
  the start, and enabled ECH with neither ``key`` nor ``key_path``
  refuses it too ("missing ECH keys").  ``key`` present wins over
  ``key_path``.  Client-only fields (``config``/``config_path``/
  ``query_server_name``) on a server and server-only fields
  (``key``/``key_path``) on a client are unknown fields under
  strict decoding and refuse the start even when ECH is disabled.
  With ``tls.enabled`` not true or ``ech.enabled`` not true the
  literal itself is never parsed.
- mihomo ``ech-opts.config`` (proxy and xhttp download-settings):
  bare standard-alphabet padded base64 only (CR/LF ignored);
  unpadded, URL alphabet, spaces/tabs and the sing-box PEM
  envelope refuse the config test.  Structure is not checked at
  load.  ``enable`` not true means the literal is never parsed.
  Listener / top-level ``ech-key`` is load-lazy: garbage loads
  and starts, so a non-PEM value is a warning, not an error.
- Xray ``tlsSettings.echServerKeys``: bare standard-alphabet
  padded base64 (CR/LF ignored); URL alphabet, spaces/tabs, PEM
  envelope and missing/extra padding refuse the start.
  ``echConfigList`` is load-lazy (every form passes ``run
  -test``): a value that is neither a DNS query form
  (``name+udp://...`` / ``https://...``) nor decodable base64
  can only fail at dial time, so it is a warning.
"""

from __future__ import annotations

import base64
import binascii
import re

_STD_PADDED = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_BEGIN = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----[ \t]*")
_END = re.compile(r"-----END ([A-Z0-9 ]+)-----[ \t]*")
_HOSTNAME = re.compile(
    r"[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+")


def std_padded_b64(value) -> bool:
    """Go StdEncoding grammar: padded standard base64, CR/LF ignored."""
    if not isinstance(value, str):
        return False
    text = value.replace("\r", "").replace("\n", "")
    if not text or len(text) % 4 or not _STD_PADDED.fullmatch(text):
        return False
    try:
        base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return False
    return True


def pem_block_ok(value, want_type: str) -> bool:
    """Single PEM block of ``want_type`` with a base64 body.

    ``value`` may be a string or a list of lines (sing-box accepts
    both for ech.config).  Mirrors the measured kernel behaviour:
    leading text lines tolerated, spaces/tabs/blank lines inside
    the body tolerated, anything but one optional newline after
    the END line refused, body structure not checked.
    """
    if isinstance(value, list):
        if not all(isinstance(item, str) for item in value):
            return False
        value = "\n".join(value)
    if not isinstance(value, str):
        return False
    lines = value.split("\n")
    begin = None
    for i, line in enumerate(lines):
        m = _BEGIN.fullmatch(line.rstrip("\r"))
        if m:
            if m.group(1) != want_type:
                return False
            begin = i
            break
        if line.startswith("-----BEGIN"):
            return False
    if begin is None:
        return False
    body: list[str] = []
    for i in range(begin + 1, len(lines)):
        line = lines[i].rstrip("\r")
        m = _END.fullmatch(line)
        if m:
            if m.group(1) != want_type:
                return False
            # One optional newline after the END line; anything
            # else (second newline, text, another block) refuses.
            if i + 1 < len(lines) and "\n".join(lines[i + 1:]) != "":
                return False
            text = "".join(body)
            return not text or std_padded_b64(text)
        if line.startswith("-----"):
            return False
        stripped = line.replace(" ", "").replace("\t", "")
        if not stripped:
            continue
        if ":" in line and not body and not _STD_PADDED.fullmatch(stripped):
            continue  # PEM header line (e.g. "Comment: ...")
        body.append(stripped)
    return False


def ech_config_list_ok(value) -> bool:
    """Xray echConfigList: DNS query form or decodable base64."""
    if not isinstance(value, str):
        return False
    text = value.strip()
    if "-----BEGIN" in text:
        return False  # sing-box PEM envelope, not an Xray form
    if "://" in text or _HOSTNAME.fullmatch(text):
        return True
    compact = re.sub(r"[ \t\n\r\f\v]+", "", text)
    if not compact or not re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", compact):
        return False
    # Normalise padding ourselves: b64decode's tolerance for
    # excess padding differs across Python versions (3.10/3.13
    # reject what 3.11/3.12 accept), and this check must be
    # deterministic across interpreters.
    core = compact.rstrip("=")
    padded = core + "=" * (-len(core) % 4)
    try:
        base64.b64decode(padded, altchars=b"-_", validate=False)
    except (binascii.Error, ValueError):
        return False
    # validate=True rejects the URL alphabet; check the standard
    # translation instead so both alphabets are accepted.
    translated = padded.translate(str.maketrans("-_", "+/"))
    try:
        base64.b64decode(translated, validate=True)
    except (binascii.Error, ValueError):
        return False
    return True
