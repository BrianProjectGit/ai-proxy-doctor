"""HTTP Host header grammar audit (v0.87.0).

Kernel-measured 2026-12-25 with placeholder configs
against sing-box 1.14.10, mihomo 1.19.35 and Xray
26.11.9 on this VM: all three load a WebSocket Host of
``https://example.com/path`` and sing-box sends it
verbatim on the wire (local TCP capture).  Load-lazy on
every core, so the new findings are warnings.  Unlike
SNI, Host may carry a port and may be an IP literal;
underscore labels stay silent because vhost routing is
exact-string matching and they route in practice.
"""
import unittest

from ai_proxy_doctor import audit_config
from ai_proxy_doctor.cores import audit_mihomo, audit_xray
from ai_proxy_doctor.host_literal import is_http_host
from ai_proxy_doctor.present import SEVERITIES

BAD = [
    "https://example.com",
    "https://example.com/path",
    "example.com/path",
    "example.com?x=1",
    "*.example.com",
    "exa mple.com",
    " example.com",
    "example.com ",
    "example..com",
    ".example.com",
    "-bad.example.com",
    "bad-.example.com",
    "a" * 64 + ".com",
    "user@example.com",
    "192.0.2",
    "example.com:0",
    "example.com:65536",
    "example.com:abc",
    "example.com:",
    "[::1",
    "[192.0.2.1]",
    "::1",
]
GOOD = [
    "example.com",
    "EXAMPLE.COM",
    "example.com.",
    "example.com:8443",
    "localhost",
    "localhost:8080",
    "my-server",
    "my_server.example.com",
    "xn--nxasmq6b.example",
    "192.0.2.1",
    "192.0.2.1:443",
    "[2001:db8::1]",
    "[2001:db8::1]:443",
    "www.example.co.uk",
]


def sb_codes(transport):
    cfg = {"outbounds": [{
        "type": "vless", "tag": "out", "server": "192.0.2.1",
        "server_port": 443,
        "uuid": "11111111-2222-3333-4444-555555555555",
        "tls": {"enabled": True, "server_name": "example.com"},
        "transport": transport}]}
    return {f.code: f.severity.value for f in audit_config(cfg)}


def mh_codes(proxy):
    cfg = {"proxies": [proxy], "rules": ["MATCH,DIRECT"]}
    return {f.code: f.severity.value for f in audit_mihomo(cfg)}


def xr_codes(stream):
    cfg = {"outbounds": [{
        "protocol": "vless",
        "settings": {"vnext": [{
            "address": "192.0.2.1", "port": 443,
            "users": [{"id": "11111111-2222-3333-4444-555555555555",
                       "encryption": "none"}]}]},
        "streamSettings": stream}]}
    return {f.code: f.severity.value for f in audit_xray(cfg)}


class GrammarTest(unittest.TestCase):
    def test_bad_hosts_rejected(self):
        for value in BAD:
            self.assertFalse(is_http_host(value), value)

    def test_good_hosts_accepted(self):
        for value in GOOD:
            self.assertTrue(is_http_host(value), value)

    def test_non_ascii_and_oversize_total_rejected(self):
        self.assertFalse(is_http_host("例子.example"))
        self.assertFalse(is_http_host(
            ".".join(["a" * 63] * 4) + ".com"))

    def test_empty_and_non_string_rejected(self):
        for value in ("", None, 443, ["example.com"]):
            self.assertFalse(is_http_host(value), value)


class SingBoxHostTest(unittest.TestCase):
    def test_bad_ws_host_warns(self):
        for value in BAD:
            got = sb_codes({"type": "ws", "path": "/ws",
                            "headers": {"Host": value}})
            self.assertEqual(
                got.get("transport/host-not-hostname"), "warn", value)

    def test_good_ws_host_silent(self):
        for value in GOOD:
            got = sb_codes({"type": "ws", "path": "/ws",
                            "headers": {"Host": value}})
            self.assertNotIn("transport/host-not-hostname", got, value)

    def test_http_transport_host_list(self):
        got = sb_codes({"type": "http",
                        "host": ["example.com", "https://bad.example"]})
        self.assertEqual(got.get("transport/host-not-hostname"), "warn")


class MihomoHostTest(unittest.TestCase):
    BASE = {"name": "p", "type": "vless", "server": "192.0.2.1",
            "port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "network": "ws"}

    def test_bad_ws_host_warns(self):
        got = mh_codes({**self.BASE, "ws-opts": {
            "path": "/ws",
            "headers": {"Host": "https://example.com/path"}}})
        self.assertEqual(got.get("mihomo/proxy-host-not-hostname"),
                         "warn")

    def test_bad_h2_and_xhttp_host_warn(self):
        got = mh_codes({**self.BASE, "network": "h2",
                        "h2-opts": {"host": ["*.example.com"]}})
        self.assertEqual(got.get("mihomo/proxy-host-not-hostname"),
                         "warn")
        got = mh_codes({**self.BASE, "network": "xhttp",
                        "xhttp-opts": {"host": "example.com/path"}})
        self.assertEqual(got.get("mihomo/proxy-host-not-hostname"),
                         "warn")

    def test_good_host_silent(self):
        for value in GOOD:
            got = mh_codes({**self.BASE, "ws-opts": {
                "path": "/ws", "headers": {"Host": value}}})
            self.assertNotIn("mihomo/proxy-host-not-hostname",
                             got, value)


class XrayHostTest(unittest.TestCase):
    def test_bad_ws_host_warns(self):
        got = xr_codes({"network": "ws", "wsSettings": {
            "path": "/ws", "host": "https://example.com/path"}})
        self.assertEqual(got.get("xray/host-not-hostname"), "warn")
        got = xr_codes({"network": "ws", "wsSettings": {
            "path": "/ws",
            "headers": {"Host": "*.example.com"}}})
        self.assertEqual(got.get("xray/host-not-hostname"), "warn")

    def test_bad_upgrade_and_xhttp_host_warn(self):
        got = xr_codes({"network": "httpupgrade",
                        "httpupgradeSettings": {
                            "path": "/up", "host": "exa mple.com"}})
        self.assertEqual(got.get("xray/host-not-hostname"), "warn")
        got = xr_codes({"network": "xhttp", "xhttpSettings": {
            "path": "/x", "host": "example.com:99999"}})
        self.assertEqual(got.get("xray/host-not-hostname"), "warn")

    def test_good_host_silent(self):
        for value in GOOD:
            got = xr_codes({"network": "ws", "wsSettings": {
                "path": "/ws", "host": value}})
            self.assertNotIn("xray/host-not-hostname", got, value)


class RegistryTest(unittest.TestCase):
    def test_severities_registered(self):
        for code in ("transport/host-not-hostname",
                     "mihomo/proxy-host-not-hostname",
                     "xray/host-not-hostname"):
            self.assertEqual(SEVERITIES[code], "warn", code)


if __name__ == "__main__":
    unittest.main()
