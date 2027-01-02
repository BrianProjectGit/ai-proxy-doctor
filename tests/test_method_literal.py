"""HTTP method grammar (v0.99.0).

Kernel-measured 2027-01-02 with placeholder configs and a
local TCP capture: sing-box 1.14.10 (http transport) and
mihomo 1.19.35 (http-opts) load a non-token method such
as ``GE T`` or ``G\\x01ET`` and send it verbatim in the
request line, producing a malformed request a strict
server or CDN can reject.  Xray 26.11.9 (xhttp
uplinkHTTPMethod) and mihomo (xhttp-opts
uplink-http-method) load it but never send the uplink
request at all.  The doctor passed all of these
silently, so new warnings on all three cores.  Legal
shapes stay silent: standard methods, custom token
methods (``PURGE``, ``X-CUSTOM``), lowercase tokens
(sent verbatim or normalised by the core), and the
empty string (each core substitutes its default).
"""
import unittest

from ai_proxy_doctor import audit_config
from ai_proxy_doctor.cores import audit_mihomo, audit_xray
from ai_proxy_doctor.header_literal import is_valid_http_method
from ai_proxy_doctor.present import SEVERITIES

UUID = "123e4567-e89b-12d3-a456-426614174000"
BAD = ["GE T", "GET/path", "G\x01ET", "GET\r\nX: y", "G@T",
       "caf\u00e9", " GET", "GET ", "GET:80", "G(T)"]
GOOD = ["GET", "PUT", "POST", "PURGE", "X-CUSTOM", "get",
        "M-SEARCH", "PROPFIND"]


def codes(findings):
    return [f.code for f in findings]


class GrammarTest(unittest.TestCase):
    def test_methods(self):
        for value in BAD:
            self.assertFalse(is_valid_http_method(value),
                             repr(value))
        for value in GOOD:
            self.assertTrue(is_valid_http_method(value), value)

    def test_empty_and_non_string(self):
        for value in ("", None, 3, ["GET"]):
            self.assertFalse(is_valid_http_method(value))


def singbox(method):
    return {"outbounds": [{
        "type": "vless", "tag": "o", "server": "example.com",
        "server_port": 443, "uuid": UUID,
        "tls": {"enabled": True, "server_name": "example.com"},
        "transport": {"type": "http", "host": ["example.com"],
                      "path": "/h", "method": method}}]}


class SingBoxTest(unittest.TestCase):
    def test_bad_method_warns(self):
        for method in BAD:
            self.assertIn("transport/method-invalid",
                          codes(audit_config(singbox(method))),
                          repr(method))
        self.assertEqual(
            SEVERITIES["transport/method-invalid"], "warn")

    def test_good_and_empty_silent(self):
        for method in GOOD + [""]:
            self.assertNotIn(
                "transport/method-invalid",
                codes(audit_config(singbox(method))), method)


class MihomoTest(unittest.TestCase):
    def audit(self, opts_key, opts):
        cfg = {"proxies": [{
            "name": "o", "type": "vless", "server": "example.com",
            "port": 443, "uuid": UUID, "tls": True,
            "servername": "example.com", opts_key: opts}]}
        return codes(audit_mihomo(cfg))

    def test_http_opts_method_warns(self):
        found = self.audit("http-opts", {
            "method": "GE T", "path": ["/h"],
            "headers": {"Host": ["example.com"]}})
        self.assertIn("mihomo/proxy-http-method-invalid", found)
        self.assertEqual(
            SEVERITIES["mihomo/proxy-http-method-invalid"],
            "warn")

    def test_xhttp_uplink_method_warns(self):
        found = self.audit("xhttp-opts", {
            "path": "/x", "host": "example.com",
            "mode": "stream-up",
            "uplink-http-method": "PO ST"})
        self.assertIn("mihomo/proxy-http-method-invalid", found)

    def test_good_and_empty_silent(self):
        for method in GOOD + [""]:
            found = self.audit("http-opts", {
                "method": method, "path": ["/h"],
                "headers": {"Host": ["example.com"]}})
            self.assertNotIn(
                "mihomo/proxy-http-method-invalid", found,
                method)


class XrayTest(unittest.TestCase):
    def audit(self, xhttp):
        cfg = {"outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{
                "address": "example.com", "port": 443,
                "users": [{"id": UUID, "encryption": "none"}]}]},
            "streamSettings": {
                "network": "xhttp", "security": "tls",
                "tlsSettings": {"serverName": "example.com",
                                "alpn": ["h2"]},
                "xhttpSettings": xhttp}}]}
        return codes(audit_xray(cfg))

    def test_extra_uplink_method_warns(self):
        found = self.audit({
            "host": "example.com", "path": "/x",
            "mode": "packet-up",
            "extra": {"uplinkHTTPMethod": "PO ST"}})
        self.assertIn("xray/xhttp-uplink-method-invalid", found)
        self.assertEqual(
            SEVERITIES["xray/xhttp-uplink-method-invalid"],
            "warn")

    def test_flat_uplink_method_warns(self):
        found = self.audit({
            "host": "example.com", "path": "/x",
            "mode": "packet-up",
            "uplinkHTTPMethod": "P\x01OST"})
        self.assertIn("xray/xhttp-uplink-method-invalid", found)

    def test_good_and_empty_silent(self):
        for method in GOOD + [""]:
            found = self.audit({
                "host": "example.com", "path": "/x",
                "mode": "packet-up",
                "extra": {"uplinkHTTPMethod": method}})
            self.assertNotIn(
                "xray/xhttp-uplink-method-invalid", found,
                method)


if __name__ == "__main__":
    unittest.main()
