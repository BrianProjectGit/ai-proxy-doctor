"""Percent-escape grammar in transport/DoH paths (v0.97.0).

Kernel-measured 2026-12-31 with placeholder configs:
sing-box 1.14.10 refuses to load a ws/http/httpupgrade
transport path or https DNS path containing an invalid
percent escape (``/ws%zz``, ``/ws%2``: "invalid URL
escape"), so those findings are errors.  mihomo 1.19.35
(ws/xhttp/http/h2 path) and Xray 26.11.9
(ws/xhttp/httpupgrade path) load the same value, so
theirs are warnings: the literal reaches the server and
cannot match a normally configured path.  Valid escapes
(``%20``, ``%2F``), query strings (``?ed=2048``) and a
bare ``%``-free path stay silent everywhere.
"""
import unittest

from ai_proxy_doctor import audit_config
from ai_proxy_doctor.cores import audit_mihomo, audit_xray
from ai_proxy_doctor.path_literal import has_bad_percent_escape
from ai_proxy_doctor.present import SEVERITIES

UUID = "123e4567-e89b-12d3-a456-426614174000"
BAD = ["/ws%zz", "/ws%2", "/ws%", "/%g0", "/a%2zb", "/a%%20"]
GOOD = ["/ws", "/ws%20x", "/ws%2Fy", "/ws?ed=2048", "/a%2fb",
        "/", "/dns-query", "/p%25q"]


def codes(findings):
    return [f.code for f in findings]


def singbox_transport(path, tt="ws"):
    return {"outbounds": [{
        "type": "vless", "tag": "o", "server": "example.com",
        "server_port": 443, "uuid": UUID,
        "tls": {"enabled": True, "server_name": "example.com"},
        "transport": {"type": tt, "path": path}}]}


class GrammarTest(unittest.TestCase):
    def test_bad(self):
        for value in BAD:
            self.assertTrue(has_bad_percent_escape(value), value)

    def test_good(self):
        for value in GOOD:
            self.assertFalse(has_bad_percent_escape(value), value)

    def test_non_string(self):
        for value in (None, 3, ["/ws%zz"]):
            self.assertFalse(has_bad_percent_escape(value))


class SingBoxTest(unittest.TestCase):
    def test_transport_error(self):
        for tt in ("ws", "http", "httpupgrade"):
            found = codes(audit_config(
                singbox_transport("/ws%zz", tt)))
            self.assertIn("transport/path-escape-invalid", found, tt)
        self.assertEqual(
            SEVERITIES["transport/path-escape-invalid"], "error")

    def test_doh_error(self):
        cfg = {"dns": {"servers": [{
            "type": "https", "tag": "d", "server": "1.1.1.1",
            "path": "/dns%zz"}]},
            "outbounds": [{"type": "direct", "tag": "o"}]}
        self.assertIn("dns/https-path-escape-invalid",
                      codes(audit_config(cfg)))
        self.assertEqual(
            SEVERITIES["dns/https-path-escape-invalid"], "error")

    def test_good_silent(self):
        for path in GOOD:
            found = codes(audit_config(
                singbox_transport(path)))
            self.assertNotIn("transport/path-escape-invalid",
                             found, path)


class MihomoTest(unittest.TestCase):
    def audit(self, opts_key, opts):
        cfg = {"proxies": [{
            "name": "o", "type": "vless", "server": "example.com",
            "port": 443, "uuid": UUID, "tls": True,
            "servername": "example.com", opts_key: opts}]}
        return codes(audit_mihomo(cfg))

    def test_warn(self):
        self.assertIn("mihomo/proxy-path-escape-invalid",
                      self.audit("ws-opts", {"path": "/ws%zz"}))
        self.assertIn("mihomo/proxy-path-escape-invalid",
                      self.audit("xhttp-opts", {"path": "/x%2"}))
        self.assertIn("mihomo/proxy-path-escape-invalid",
                      self.audit("http-opts", {"path": ["/h%zz"]}))
        self.assertEqual(
            SEVERITIES["mihomo/proxy-path-escape-invalid"], "warn")

    def test_good_silent(self):
        self.assertNotIn("mihomo/proxy-path-escape-invalid",
                         self.audit("ws-opts", {"path": "/ws%20x"}))


class XrayTest(unittest.TestCase):
    def audit(self, block, path):
        cfg = {"outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{
                "address": "example.com", "port": 443,
                "users": [{"id": UUID, "encryption": "none"}]}]},
            "streamSettings": {
                "network": "ws", "security": "tls",
                "tlsSettings": {"serverName": "example.com"},
                block: {"path": path}}}]}
        return codes(audit_xray(cfg))

    def test_warn(self):
        for block in ("wsSettings", "xhttpSettings",
                      "httpupgradeSettings", "httpSettings"):
            self.assertIn("xray/path-escape-invalid",
                          self.audit(block, "/p%zz"), block)
        self.assertEqual(SEVERITIES["xray/path-escape-invalid"],
                         "warn")

    def test_good_silent(self):
        self.assertNotIn("xray/path-escape-invalid",
                         self.audit("wsSettings", "/p%2Fq"))


if __name__ == "__main__":
    unittest.main()
