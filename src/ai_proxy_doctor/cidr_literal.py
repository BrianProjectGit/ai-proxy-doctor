"""Strict CIDR/IP literal grammar matching the Go core parsers.

Python's ``ipaddress`` accepts literal forms the proxy cores reject
at load (measured 2026-12-21 against sing-box 1.14.10, mihomo
1.19.35, Xray 26.11.9 with placeholder configs):

- netmask form ``1.2.3.0/255.255.255.0`` (all three kernels reject)
- leading-zero prefix bits ``1.2.3.0/024`` (sing-box/mihomo reject,
  Xray accepts)
- bare IP where a prefix is required (mihomo rules/ranges and
  sing-box fakeip/tun fields reject; sing-box ip_cidr and Xray
  routing ip accept)
- IPv6 zone ``fe80::1%eth0/64`` (sing-box ip_cidr accepts; fakeip
  ranges, mihomo and Xray reject)
- IPv4-mapped prefix bits above 32 (Xray rejects; sing-box and
  mihomo accept)

Each caller picks the measured grammar for its surface; nothing
here guesses beyond those measurements.
"""
from __future__ import annotations

import ipaddress
import re

_BITS = re.compile(r"0|[1-9][0-9]*")
_BITS_LEADING_ZERO = re.compile(r"[0-9]+")


def parse_ip_literal(value, allow_zone=False):
    """Parse a bare IP literal; None when the grammar rejects it."""
    if not isinstance(value, str) or not value or value != value.strip():
        return None
    addr = value
    if "%" in addr:
        if not allow_zone:
            return None
        addr, _, zone = addr.partition("%")
        if not zone or "%" in zone:
            return None
    try:
        return ipaddress.ip_address(addr)
    except ValueError:
        return None


def is_mapped(ip) -> bool:
    return isinstance(ip, ipaddress.IPv6Address) \
        and ip.ipv4_mapped is not None


def parse_prefix_literal(value, allow_bare=False, allow_zone=False,
                         leading_zero_bits=False, mapped_bits_cap=False):
    """Parse a CIDR prefix literal.

    Returns ``(network, address)`` where network is the masked
    ``ipaddress`` network and address the literal address part
    (host bits preserved), or None when rejected. A bare IP (when
    allowed) yields its host-route network.
    """
    if not isinstance(value, str) or not value or value != value.strip():
        return None
    if "/" not in value:
        if not allow_bare:
            return None
        ip = parse_ip_literal(value, allow_zone=allow_zone)
        if ip is None:
            return None
        return ipaddress.ip_network(ip), ip
    addr_part, _, bits_part = value.partition("/")
    pattern = _BITS_LEADING_ZERO if leading_zero_bits else _BITS
    if not pattern.fullmatch(bits_part):
        return None
    ip = parse_ip_literal(addr_part, allow_zone=allow_zone)
    if ip is None:
        return None
    bits = int(bits_part)
    if mapped_bits_cap and is_mapped(ip) and bits > 32:
        return None
    if bits > ip.max_prefixlen:
        return None
    network = ipaddress.ip_network(f"{ip}/{bits}", strict=False)
    return network, ip
