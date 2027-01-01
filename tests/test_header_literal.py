"""HTTP header name/value grammar (v0.98.0).

Kernel-measured 2027-01-01 with placeholder configs and a
local TCP capture of the ws handshake on all three cores
(sing-box 1.14.10, mihomo 1.19.35, Xray 26.11.9): every
core loads a header whose name is not an RFC 9110 token
(``Bad Header``, ``Bad:Header``) and then silently drops
it from the handshake; a value containing CR/LF is sent
with the line breaks rewritten to spaces; other control
characters (0x01) are sent verbatim, producing a malformed
request a strict server or CDN can reject.  The doctor
passed all of these silently, so new warnings on all
three cores.  Legal shapes stay silent: token names with
``_``/``.``/digits, values with tab, spaces, ``:``/``=``/
``;`` punctuation and non-ASCII text (obs-text).
"""
import unittest

from ai_proxy_doctor import audit_config
from ai_proxy_doctor.cores import audit_mihomo, audit_xray
from ai_proxy_doctor.header_literal import (
    is_valid_header_name, is_valid_header_value)
from ai_proxy_doctor.present import SEVERITIES

UUID = "123e4567-e89b-12d3-a456-426614174000"
BAD_NAMES = ["Bad Header", "Bad:Header", "", "X@Test",
             "X/Test", " X-Test", "X-Test ", "caf\u00e9"]
GOOD_NAMES = ["Host", "User-Agent", "X-Custom_1", "a.b",
              "X123", "Sec-WebSocket-Key", "!#$%&'*+-.^_`|~"]
BAD_VALUES = ["a\r\nInjected: b", "a\nb", "a\rb", "a\x01b",
              "a\x00b", "a\x7fb", "\x1b[31m"]
GOOD_VALUES = ["Mozilla/5.0", "a\tb", "a: b; c=d",
               "caf\u00e9", "", "  spaced  ",
               "Bearer abc.def-ghi_jkl"]


def codes(findings):
    return [f.code for f in findings]


class GrammarTest(unittest.TestCase):
    def test_names(self):
        for value in BAD_NAMES:
            self.assertFalse(is_valid_header_name(value), value)
        for value in GOOD_NAMES:
            self.assertTrue(is_valid_header_name(value), value)

    def test_values(self):
        for value in BAD_VALUES:
            self.assertFalse(is_valid_header_value(value),
                             repr(value))
        for value in GOOD_VALUES:
            self.assertTrue(is_valid_header_value(value), value)

    def test_non_string(self):
        for value in (None, 3, ["x"]):
            self.assertFalse(is_valid_header_name(value))
            self.assertFalse(is_valid_header_value(value))


def singbox(headers, **transport):
    tr = {"type": "ws", "path": "/ws", "headers": headers}
    tr.update(transport)
    return {"outbounds": [{
        "type": "vless", "tag": "o", "server": "example.com",
        "server_port": 443, "uuid": UUID,
        "tls": {"enabled": True, "server_name": "example.com"},
        "transport": tr}]}


class SingBoxTest(unittest.TestCase):
    def test_bad_name_warns(self):
        found = codes(audit_config(singbox({"Bad Header": "v"})))
        self.assertIn("transport/header-name-invalid", found)
        self.assertEqual(
            SEVERITIES["transport/header-name-invalid"], "warn")

    def test_bad_value_warns(self):
        found = codes(audit_config(
            singbox({"X-Test": "a\r\nInjected: b"})))
        self.assertIn("transport/header-value-invalid", found)
        self.assertEqual(
            SEVERITIES["transport/header-value-invalid"], "warn")

    def test_early_data_header_name(self):
        found = codes(audit_config(singbox(
            {}, max_early_data=2048,
            early_data_header_name="Bad Header")))
        self.assertIn("transport/header-name-invalid", found)

    def test_good_silent(self):
        found = codes(audit_config(singbox(
            {"User-Agent": "Mozilla/5.0", "X-Custom_1": "a\tb",
             "Host": "example.com"})))
        self.assertNotIn("transport/header-name-invalid", found)
        self.assertNotIn("transport/header-value-invalid", found)


class MihomoTest(unittest.TestCase):
    def audit(self, opts_key, headers):
        cfg = {"proxies": [{
            "name": "o", "type": "vless", "server": "example.com",
            "port": 443, "uuid": UUID, "tls": True,
            "servername": "example.com",
            opts_key: {"path": "/ws", "headers": headers}}]}
        return codes(audit_mihomo(cfg))

    def test_bad_name_and_value_warn(self):
        for key in ("ws-opts", "http-opts", "xhttp-opts"):
            self.assertIn("mihomo/proxy-header-name-invalid",
                          self.audit(key, {"Bad Header": "v"}), key)
            self.assertIn("mihomo/proxy-header-value-invalid",
                          self.audit(key, {"X-Test": ["a\x01b"]}),
                          key)
        self.assertEqual(
            SEVERITIES["mihomo/proxy-header-name-invalid"], "warn")
        self.assertEqual(
            SEVERITIES["mihomo/proxy-header-value-invalid"], "warn")

    def test_good_silent(self):
        found = self.audit("ws-opts", {"User-Agent": "Mozilla/5.0"})
        self.assertNotIn("mihomo/proxy-header-name-invalid", found)
        self.assertNotIn("mihomo/proxy-header-value-invalid", found)


class XrayTest(unittest.TestCase):
    def audit(self, block, headers):
        cfg = {"outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{
                "address": "example.com", "port": 443,
                "users": [{"id": UUID, "encryption": "none"}]}]},
            "streamSettings": {
                "network": "ws", "security": "tls",
                "tlsSettings": {"serverName": "example.com"},
                block: {"path": "/ws", "headers": headers}}}]}
        return codes(audit_xray(cfg))

    def test_bad_name_and_value_warn(self):
        for block in ("wsSettings", "httpSettings",
                      "httpupgradeSettings", "xhttpSettings"):
            self.assertIn("xray/header-name-invalid",
                          self.audit(block, {"Bad:Header": "v"}),
                          block)
            self.assertIn("xray/header-value-invalid",
                          self.audit(block, {"X-Test": "a\nb"}),
                          block)
        self.assertEqual(
            SEVERITIES["xray/header-name-invalid"], "warn")
        self.assertEqual(
            SEVERITIES["xray/header-value-invalid"], "warn")

    def test_good_silent(self):
        found = self.audit("wsSettings",
                           {"User-Agent": "Mozilla/5.0"})
        self.assertNotIn("xray/header-name-invalid", found)
        self.assertNotIn("xray/header-value-invalid", found)


if __name__ == "__main__":
    unittest.main()
