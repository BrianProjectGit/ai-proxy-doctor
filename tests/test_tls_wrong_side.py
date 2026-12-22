"""sing-box TLS wrong-side field full set (v0.77.0).

Kernel-measured with placeholder configs against sing-box
1.14.10 ``check``: every documented TLS field probed on both
sides.  Client-only fields on a server (disable_sni,
certificate_public_key_sha256, certificate_sha256, utls,
fragment, record_fragment, engine) and server-only fields on a
client (client_certificate_public_key_sha256,
client_certificate_sha256, client_authentication,
certificate_provider, acme, certificate_authority) are
strict-decode unknown fields refusing the start, even with TLS
disabled; reality public_key/private_key/handshake/
max_time_difference likewise.  An empty list/object value is
elided by the decoder and loads (also for the v0.75/v0.76
ech/key wrong-side codes); false/null/"" refuse.  Before this
version the audit passed all of these (or misdiagnosed them,
e.g. certificate_provider on a client as "undefined").
"""
import unittest

from ai_proxy_doctor import audit_config
from ai_proxy_doctor.present import SEVERITIES

CLIENT_ONLY = {"disable_sni": True,
               "certificate_public_key_sha256": ["AAAA"],
               "certificate_sha256": ["AAAA"],
               "utls": {"enabled": True},
               "fragment": True, "record_fragment": True,
               "engine": "go"}
SERVER_ONLY = {"client_certificate_public_key_sha256": ["AAAA"],
               "client_certificate_sha256": ["AAAA"],
               "client_authentication": "require-and-verify",
               "certificate_provider": "p",
               "acme": {"domain": ["example.com"]},
               "certificate_authority": ["x"]}


def codes(cfg):
    return {f.code: f.severity.value for f in audit_config(cfg)}


def sb_in(tls):
    return {"inbounds": [{"type": "trojan", "tag": "i",
                          "listen": "127.0.0.1",
                          "listen_port": 18444,
                          "users": [{"password": "x"}],
                          "tls": tls}],
            "outbounds": [{"type": "direct"}]}


def sb_out(tls):
    return {"outbounds": [{"type": "trojan", "tag": "o",
                           "server": "example.com",
                           "server_port": 443, "password": "x",
                           "tls": tls}],
            "route": {"final": "o"}}


BASE_S = {"enabled": True, "certificate_path": "c.pem",
          "key_path": "k.pem"}
BASE_C = {"enabled": True, "server_name": "example.com"}


class TlsWrongSideTest(unittest.TestCase):
    def test_client_only_on_server(self):
        for field, value in CLIENT_ONLY.items():
            got = codes(sb_in({**BASE_S, field: value}))
            self.assertEqual(got.get("tls/field-wrong-side"),
                             "error", field)

    def test_server_only_on_client(self):
        for field, value in SERVER_ONLY.items():
            got = codes(sb_out({**BASE_C, field: value}))
            self.assertEqual(got.get("tls/field-wrong-side"),
                             "error", field)

    def test_right_side_clean(self):
        got = codes(sb_out({**BASE_C, **CLIENT_ONLY}))
        self.assertNotIn("tls/field-wrong-side", got)
        got = codes(sb_in({**BASE_S, **SERVER_ONLY}))
        self.assertNotIn("tls/field-wrong-side", got)

    def test_even_disabled_and_zero_values(self):
        for value in (False, None, ""):
            got = codes(sb_in({"enabled": False,
                               "disable_sni": value}))
            self.assertIn("tls/field-wrong-side", got, value)
        got = codes(sb_out({"enabled": False,
                            "client_authentication": None}))
        self.assertIn("tls/field-wrong-side", got)

    def test_empty_list_object_elided(self):
        got = codes(sb_in({**BASE_S, "utls": {},
                           "certificate_public_key_sha256": []}))
        self.assertNotIn("tls/field-wrong-side", got)
        got = codes(sb_out({**BASE_C, "acme": {},
                            "certificate_authority": []}))
        self.assertNotIn("tls/field-wrong-side", got)
        # Same elision for the older ech/key codes.
        got = codes(sb_out({"enabled": False, "key": []}))
        self.assertNotIn("tls/key-field-wrong-side", got)
        got = codes(sb_in({"enabled": False,
                           "ech": {"config": []}}))
        self.assertNotIn("tls/ech-field-wrong-side", got)

    def test_no_misdiagnosis_on_wrong_side(self):
        got = codes(sb_out({**BASE_C,
                            "certificate_provider": "p",
                            "acme": {"domain": ["example.com"]}}))
        self.assertNotIn("tls/certificate-provider-undefined",
                         got)
        self.assertNotIn("tls/acme-inline-deprecated", got)
        got = codes(sb_in({**BASE_S,
                           "certificate_public_key_sha256":
                           ["AAAA"]}))
        self.assertNotIn("tls/certificate-pin-length", got)
        self.assertNotIn("tls/certificate-pin-malformed", got)

    def test_reality_wrong_side(self):
        got = codes(sb_in({**BASE_S, "reality": {
            "enabled": False, "public_key": "x"}}))
        self.assertEqual(got.get("tls/reality-field-wrong-side"),
                         "error")
        for field, value in (("private_key", "x"),
                             ("handshake",
                              {"server": "example.com"}),
                             ("max_time_difference", "1m")):
            got = codes(sb_out({**BASE_C, "reality": {
                "enabled": False, field: value}}))
            self.assertEqual(
                got.get("tls/reality-field-wrong-side"),
                "error", field)
        got = codes(sb_out({**BASE_C, "reality": {
            "enabled": False, "handshake": {}}}))
        self.assertNotIn("tls/reality-field-wrong-side", got)

    def test_registered(self):
        for code in ("tls/field-wrong-side",
                     "tls/reality-field-wrong-side"):
            self.assertEqual(SEVERITIES[code], "error")


if __name__ == "__main__":
    unittest.main()
