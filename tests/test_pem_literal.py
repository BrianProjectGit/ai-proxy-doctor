"""TLS certificate/key PEM literal grammar (v0.76.0).

Kernel-measured with placeholder configs: sing-box 1.14.10
``check`` (eager parse, refuses the start), Xray 26.11.9
``run -test`` plus a live handshake and mihomo 1.19.35 ``-t``
plus live handshakes (load-lazy, garbage/path values start
then fail every handshake).  See pem_literal.py.  Before this
version the audit accepted any string in these fields on
every core.  Fixtures are synthetic DER structures (no real
key material): the checks are structural, like the load-time
parse they mirror.
"""
import base64
import unittest

from ai_proxy_doctor import audit_config
from ai_proxy_doctor.pem_literal import (certificate_ok, key_ok,
                                         pair_type_mismatch)
from ai_proxy_doctor.present import SEVERITIES


def _len(n):
    if n < 128:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag, content):
    return bytes([tag]) + _len(len(content)) + content


def _seq(*parts):
    return _tlv(0x30, b"".join(parts))


_RSA_OID = _tlv(0x06, bytes.fromhex("2a864886f70d010101"))
_EC_OID = _tlv(0x06, bytes.fromhex("2a8648ce3d0201"))
_INT = _tlv(0x02, b"\x01")
_NULL = b"\x05\x00"
_BITS = _tlv(0x03, b"\x00\x01\x02")


def cert_pem(oid=_RSA_OID):
    spki = _seq(_seq(oid, _NULL), _BITS)
    tbs = _seq(_INT, _seq(oid), _seq(), _seq(), _seq(), spki)
    der = _seq(tbs, _seq(oid), _BITS)
    return _pem("CERTIFICATE", der)


def key_pem(oid=_RSA_OID, kind="PRIVATE KEY"):
    if kind == "PRIVATE KEY":
        der = _seq(_INT, _seq(oid, _NULL), _tlv(0x04, b"\x01\x02"))
    else:
        der = _seq(_INT, _INT, _INT)
    return _pem(kind, der)


def _pem(kind, der):
    body = base64.encodebytes(der).decode()
    return f"-----BEGIN {kind}-----\n{body}-----END {kind}-----\n"


CERT = cert_pem()
EC_CERT = cert_pem(_EC_OID)
KEY = key_pem()
EC_KEY = key_pem(_EC_OID, "EC PRIVATE KEY")
RSA_KEY = key_pem(kind="RSA PRIVATE KEY")
GARBAGE_PEM = _pem("CERTIFICATE", b"hello")


def codes(cfg, core="auto"):
    return {f.code: f.severity.value
            for f in audit_config(cfg, core)}


def sb_in(tls):
    return {"inbounds": [{"type": "trojan", "tag": "i",
                          "listen": "127.0.0.1", "listen_port": 18444,
                          "users": [{"password": "x"}], "tls": tls}],
            "outbounds": [{"type": "direct"}]}


def sb_out(tls):
    return {"outbounds": [{"type": "trojan", "tag": "o",
                           "server": "example.com", "server_port": 443,
                           "password": "x", "tls": tls}],
            "route": {"final": "o"}}


BASE = {"enabled": True, "server_name": "example.com"}


class PemLiteralUnitTest(unittest.TestCase):
    def test_certificate_forms(self):
        self.assertTrue(certificate_ok(CERT))
        self.assertTrue(certificate_ok(CERT + CERT))  # chain
        self.assertTrue(certificate_ok("junk\n" + CERT + "junk"))
        self.assertTrue(certificate_ok(CERT.splitlines()))
        self.assertFalse(certificate_ok("hello"))
        self.assertFalse(certificate_ok(KEY))  # key in cert field
        self.assertFalse(certificate_ok(GARBAGE_PEM))
        self.assertFalse(certificate_ok(""))
        self.assertFalse(certificate_ok(None))
        self.assertFalse(certificate_ok(42))

    def test_pool_tolerates_garbage_beside_valid(self):
        self.assertTrue(certificate_ok(GARBAGE_PEM + CERT,
                                       pool=True))
        self.assertFalse(certificate_ok(GARBAGE_PEM + CERT))

    def test_key_forms(self):
        self.assertTrue(key_ok(KEY))
        self.assertTrue(key_ok(RSA_KEY))
        self.assertTrue(key_ok(EC_KEY))
        self.assertFalse(key_ok(CERT))
        self.assertFalse(key_ok("hello"))
        self.assertFalse(key_ok(_pem("ENCRYPTED PRIVATE KEY",
                                     _seq(_INT))))
        self.assertFalse(key_ok(_pem("OPENSSH PRIVATE KEY",
                                     _seq(_INT))))

    def test_pair_type_mismatch(self):
        self.assertFalse(pair_type_mismatch(CERT, KEY))
        self.assertFalse(pair_type_mismatch(EC_CERT, EC_KEY))
        self.assertTrue(pair_type_mismatch(CERT, EC_KEY))
        self.assertTrue(pair_type_mismatch(EC_CERT, RSA_KEY))
        self.assertFalse(pair_type_mismatch("hello", EC_KEY))


class SingBoxPemTest(unittest.TestCase):
    def test_server_garbage_pair_is_error(self):
        got = codes(sb_in({**BASE, "certificate": "hello",
                           "key": "hello"}))
        self.assertEqual(got.get("tls/certificate-not-pem"),
                         "error")
        self.assertEqual(got.get("tls/key-not-pem"), "error")

    def test_server_valid_pair_quiet(self):
        got = codes(sb_in({**BASE, "certificate": CERT + CERT,
                           "key": KEY}))
        self.assertNotIn("tls/certificate-not-pem", got)
        self.assertNotIn("tls/key-not-pem", got)
        self.assertNotIn("tls/cert-key-type-mismatch", got)

    def test_server_swapped_and_path_and_empty(self):
        got = codes(sb_in({**BASE, "certificate": KEY,
                           "key": CERT}))
        self.assertIn("tls/certificate-not-pem", got)
        self.assertIn("tls/key-not-pem", got)
        got = codes(sb_in({**BASE,
                           "certificate": "/etc/cert.pem",
                           "key": ""}))
        self.assertIn("tls/certificate-not-pem", got)
        self.assertIn("tls/key-not-pem", got)
        self.assertNotIn("tls/cert-without-key", got)
        self.assertNotIn("tls/key-without-cert", got)

    def test_server_type_mismatch(self):
        got = codes(sb_in({**BASE, "certificate": CERT,
                           "key": EC_KEY}))
        self.assertEqual(got.get("tls/cert-key-type-mismatch"),
                         "error")

    def test_client_ca_and_empty(self):
        got = codes(sb_out({**BASE, "certificate": "hello"}))
        self.assertEqual(got.get("tls/certificate-not-pem"),
                         "error")
        for empty in ("", []):
            got = codes(sb_out({**BASE, "certificate": empty}))
            self.assertNotIn("tls/certificate-not-pem", got)
        got = codes(sb_out({**BASE,
                            "certificate": GARBAGE_PEM + CERT}))
        self.assertNotIn("tls/certificate-not-pem", got)

    def test_client_pair_and_server_client_ca(self):
        got = codes(sb_out({**BASE, "client_certificate": CERT,
                            "client_key": "hello"}))
        self.assertIn("tls/key-not-pem", got)
        got = codes(sb_in({**BASE, "certificate": CERT,
                           "key": KEY,
                           "client_certificate": "hello"}))
        self.assertIn("tls/certificate-not-pem", got)

    def test_wrong_side_key_fields_even_disabled(self):
        got = codes(sb_out({"enabled": False, "key": KEY}))
        self.assertEqual(got.get("tls/key-field-wrong-side"),
                         "error")
        got = codes(sb_in({"enabled": False,
                           "client_key_path": "k.pem"}))
        self.assertIn("tls/key-field-wrong-side", got)

    def test_disabled_literal_not_parsed(self):
        got = codes(sb_in({"enabled": False,
                           "certificate": "hello", "key": "hello"}))
        self.assertNotIn("tls/certificate-not-pem", got)
        self.assertNotIn("tls/key-not-pem", got)


class XrayPemTest(unittest.TestCase):
    def _xr(self, entry):
        return {"inbounds": [{
                    "port": 18444, "protocol": "trojan",
                    "settings": {"clients": [{"password": "x"}]},
                    "streamSettings": {
                        "network": "tcp", "security": "tls",
                        "tlsSettings": {"certificates": [entry]}}}],
                "outbounds": [{"protocol": "freedom"}]}

    def test_inline_garbage_is_warning(self):
        got = codes(self._xr({"certificate": ["hello"],
                              "key": KEY.splitlines()}))
        self.assertEqual(got.get("xray/certificate-not-pem"),
                         "warn")
        self.assertNotIn("xray/key-not-pem", got)

    def test_inline_valid_and_mismatch(self):
        got = codes(self._xr({"certificate": CERT.splitlines(),
                              "key": EC_KEY.splitlines()}))
        self.assertNotIn("xray/certificate-not-pem", got)
        self.assertEqual(got.get("xray/cert-key-type-mismatch"),
                         "warn")


class MihomoPemTest(unittest.TestCase):
    def test_listener_path_value_is_warning(self):
        cfg = {"mixed-port": 17891,
               "listeners": [{"name": "i", "type": "trojan",
                              "port": 18445,
                              "users": [{"username": "u",
                                         "password": "x"}],
                              "certificate": "/etc/cert.pem",
                              "private-key": "hello"}],
               "rules": ["MATCH,DIRECT"]}
        got = codes(cfg)
        self.assertEqual(got.get("mihomo/certificate-not-pem"),
                         "warn")
        self.assertEqual(got.get("mihomo/private-key-not-pem"),
                         "warn")

    def test_top_tls_and_ca_str_and_custom(self):
        cfg = {"mixed-port": 17891,
               "tls": {"certificate": CERT, "private-key": EC_KEY,
                       "custom-certifactes": ["hello"]},
               "proxies": [{"name": "p", "type": "trojan",
                            "server": "example.com", "port": 443,
                            "password": "x", "ca-str": "hello"}],
               "rules": ["MATCH,p"]}
        got = codes(cfg)
        self.assertEqual(got.get("mihomo/cert-key-type-mismatch"),
                         "warn")
        self.assertIn("mihomo/certificate-not-pem", got)

    def test_valid_content_quiet(self):
        cfg = {"mixed-port": 17891,
               "listeners": [{"name": "i", "type": "trojan",
                              "port": 18445,
                              "users": [{"username": "u",
                                         "password": "x"}],
                              "certificate": CERT,
                              "private-key": KEY,
                              "client-auth-cert": CERT}],
               "rules": ["MATCH,DIRECT"]}
        got = codes(cfg)
        self.assertNotIn("mihomo/certificate-not-pem", got)
        self.assertNotIn("mihomo/private-key-not-pem", got)
        self.assertNotIn("mihomo/cert-key-type-mismatch", got)


class RegistryTest(unittest.TestCase):
    def test_severities_registered(self):
        for code, sev in (
                ("tls/certificate-not-pem", "error"),
                ("tls/key-not-pem", "error"),
                ("tls/cert-key-type-mismatch", "error"),
                ("tls/key-field-wrong-side", "error"),
                ("xray/certificate-not-pem", "warn"),
                ("xray/key-not-pem", "warn"),
                ("xray/cert-key-type-mismatch", "warn"),
                ("mihomo/certificate-not-pem", "warn"),
                ("mihomo/private-key-not-pem", "warn"),
                ("mihomo/cert-key-type-mismatch", "warn")):
            self.assertEqual(SEVERITIES.get(code), sev, code)


if __name__ == "__main__":
    unittest.main()
