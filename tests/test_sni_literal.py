"""SNI / server_name hostname grammar audit (v0.81.0).

Kernel-measured with placeholder configs against sing-box
1.14.10, mihomo 1.19.35 and Xray 26.11.9 on this VM: all
three load any string as the TLS server name and send it
verbatim as the SNI in the ClientHello (captured with a
local TLS server's SNI callback), except that one trailing
dot is stripped and an IP literal omits SNI entirely.  A
pasted URL (``https://example.com``), host:port, path,
wildcard, whitespace, empty label, underscore, oversize
label or non-ASCII name therefore reaches the server
as-is and cannot match its certificate or vhost.  Load-
lazy on every core, so the new findings are warnings.
Legal counterexamples stay silent: plain FQDN, uppercase,
one trailing dot, single label (localhost / intranet),
punycode, digits and interior hyphens.  An IP literal
keeps its existing sing-box warning and is not double-
reported as a grammar error.
"""
import unittest

from ai_proxy_doctor import audit_config
from ai_proxy_doctor.cores import audit_mihomo, audit_xray
from ai_proxy_doctor.present import SEVERITIES
from ai_proxy_doctor.sni_literal import is_sni_hostname

BAD = [
    "https://example.com",
    "example.com:443",
    "example.com/path",
    "*.example.com",
    "exa mple.com",
    " example.com",
    "example.com ",
    "example..com",
    ".example.com",
    "exam_ple.com",
    "-bad.example.com",
    "bad-.example.com",
    "a" * 64 + ".com",
    "user@example.com",
    "[::1]",
    "192.0.2",
]
GOOD = [
    "example.com",
    "EXAMPLE.COM",
    "example.com.",
    "localhost",
    "my-server",
    "xn--nxasmq6b.example",
    "1example.com",
    "a.b",
    "www.example.co.uk",
]


def sb_codes(server_name):
    cfg = {"outbounds": [{
        "type": "trojan", "tag": "out", "server": "192.0.2.1",
        "server_port": 443, "password": "placeholder",
        "tls": {"enabled": True, "server_name": server_name}}]}
    return {f.code: f.severity.value for f in audit_config(cfg)}


def mh_codes(proxy):
    cfg = {"proxies": [proxy], "rules": ["MATCH,DIRECT"]}
    return {f.code: f.severity.value for f in audit_mihomo(cfg)}


def xr_codes(stream):
    cfg = {"outbounds": [{
        "protocol": "trojan",
        "settings": {"servers": [{
            "address": "192.0.2.1", "port": 443,
            "password": "placeholder"}]},
        "streamSettings": stream}]}
    return {f.code: f.severity.value for f in audit_xray(cfg)}


class GrammarTest(unittest.TestCase):
    def test_bad_names_rejected(self):
        for value in BAD:
            self.assertFalse(is_sni_hostname(value), value)

    def test_good_names_accepted(self):
        for value in GOOD:
            self.assertTrue(is_sni_hostname(value), value)

    def test_non_ascii_and_oversize_total_rejected(self):
        self.assertFalse(is_sni_hostname("例子.example"))
        self.assertFalse(is_sni_hostname(
            ".".join(["a" * 63] * 4) + ".com"))

    def test_empty_and_non_string_rejected(self):
        for value in ("", None, 443, ["example.com"]):
            self.assertFalse(is_sni_hostname(value), value)


class SingBoxSniTest(unittest.TestCase):
    def test_bad_server_name_warns(self):
        for value in BAD:
            got = sb_codes(value)
            self.assertEqual(
                got.get("tls/server-name-not-hostname"), "warn", value)

    def test_good_server_name_silent(self):
        for value in GOOD:
            self.assertNotIn("tls/server-name-not-hostname",
                             sb_codes(value), value)

    def test_ip_keeps_existing_warning_only(self):
        got = sb_codes("192.0.2.1")
        self.assertEqual(got.get("tls/server-name-is-ip"), "warn")
        self.assertNotIn("tls/server-name-not-hostname", got)


class MihomoSniTest(unittest.TestCase):
    def test_bad_sni_and_servername_warn(self):
        base = {"name": "p", "type": "trojan", "server": "192.0.2.1",
                "port": 443, "password": "placeholder"}
        for field in ("sni", "servername"):
            got = mh_codes({**base, field: "https://example.com"})
            self.assertEqual(
                got.get("mihomo/proxy-sni-not-hostname"), "warn", field)

    def test_good_sni_silent(self):
        base = {"name": "p", "type": "trojan", "server": "192.0.2.1",
                "port": 443, "password": "placeholder"}
        for value in GOOD:
            self.assertNotIn("mihomo/proxy-sni-not-hostname",
                             mh_codes({**base, "sni": value}), value)


class XraySniTest(unittest.TestCase):
    def test_bad_tls_server_name_warns(self):
        got = xr_codes({"network": "tcp", "security": "tls",
                        "tlsSettings": {
                            "serverName": "example.com:443"}})
        self.assertEqual(
            got.get("xray/tls-server-name-not-hostname"), "warn")

    def test_bad_reality_names_warn(self):
        got = xr_codes({"network": "tcp", "security": "reality",
                        "realitySettings": {
                            "serverName": "*.example.com",
                            "fingerprint": "chrome",
                            "publicKey": "A" * 43,
                            "shortId": "0123"}})
        self.assertEqual(
            got.get("xray/tls-server-name-not-hostname"), "warn")
        cfg = {"inbounds": [{
            "port": 8443, "protocol": "vless",
            "settings": {"clients": [{
                "id": "11111111-2222-3333-4444-555555555555"}],
                "decryption": "none"},
            "streamSettings": {
                "network": "tcp", "security": "reality",
                "realitySettings": {
                    "dest": "example.com:443",
                    "serverNames": ["https://example.com"],
                    "privateKey": "A" * 43,
                    "shortIds": ["0123"]}}}],
            "outbounds": [{"protocol": "freedom"}]}
        got = {f.code: f.severity.value for f in audit_xray(cfg)}
        self.assertEqual(
            got.get("xray/tls-server-name-not-hostname"), "warn")

    def test_good_server_name_silent(self):
        for value in GOOD:
            got = xr_codes({"network": "tcp", "security": "tls",
                            "tlsSettings": {"serverName": value}})
            self.assertNotIn("xray/tls-server-name-not-hostname",
                             got, value)


class RegistryTest(unittest.TestCase):
    def test_severities_registered(self):
        for code in ("tls/server-name-not-hostname",
                     "mihomo/proxy-sni-not-hostname",
                     "xray/tls-server-name-not-hostname"):
            self.assertEqual(SEVERITIES[code], "warn", code)


if __name__ == "__main__":
    unittest.main()
