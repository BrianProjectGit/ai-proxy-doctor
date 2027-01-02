"""HTTP header name/value grammar, kernel-measured.

Measured 2027-01-01 with placeholder configs and a local
TCP capture of the ws handshake on all three cores
(sing-box 1.14.10, mihomo 1.19.35, Xray 26.11.9): every
core loads a header whose name is not an RFC 9110 token
(``Bad Header``, ``Bad:Header``) and then silently drops
it from the handshake request.  A value containing CR/LF
is sent with the line breaks rewritten to spaces; other
control characters (e.g. 0x01) are sent verbatim, so the
request on the wire is malformed and a strict server or
CDN can reject it.  Callers therefore report warnings:
the header never reaches the server as written.

Name grammar is the RFC 9110 ``token`` production.  Value
grammar allows HTAB, SP, VCHAR and obs-text (non-ASCII
text, sent as UTF-8 bytes); other C0 controls and DEL
are invalid.  This module judges grammar only, never
which headers are sensible.

The HTTP method is the same ``token`` production.
Measured 2027-01-02 the same way: sing-box (http
transport) and mihomo (http-opts) send a non-token
method (``GE T``, ``G\\x01ET``) verbatim in the request
line; Xray (xhttp uplinkHTTPMethod) and mihomo
(xhttp-opts uplink-http-method) load it but never send
the uplink request.  An empty method is not judged
here: every core substitutes its own default.
"""

from __future__ import annotations

_TOKEN_SPECIALS = frozenset("!#$%&'*+-.^_`|~")


def is_valid_header_name(value: object) -> bool:
    """True when *value* is a non-empty RFC 9110 token."""
    if not isinstance(value, str) or not value:
        return False
    for ch in value:
        if ch in _TOKEN_SPECIALS:
            continue
        if "0" <= ch <= "9" or "a" <= ch <= "z" \
                or "A" <= ch <= "Z":
            continue
        return False
    return True


def is_valid_http_method(value: object) -> bool:
    """True when *value* is a non-empty RFC 9110 token,
    the grammar of an HTTP method."""
    return is_valid_header_name(value)


def is_valid_header_value(value: object) -> bool:
    """True when *value* is a string free of control
    characters other than HTAB (CR/LF included)."""
    if not isinstance(value, str):
        return False
    for ch in value:
        code = ord(ch)
        if code == 0x7F or (code < 0x20 and ch != "\t"):
            return False
    return True
