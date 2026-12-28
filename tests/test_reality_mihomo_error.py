"""mihomo REALITY public-key / short-id load rejection (v0.95.0).

Kernel-measured with mihomo 1.19.35: a vless proxy whose
reality-opts.public-key is not the raw 43-character base64 /
base64url encoding of a 32-byte key (padded 44-char, 42-char and
44-char shapes all measured) fails to load with "invalid REALITY
public key"; a malformed short-id (non-hex, odd length, more
than 16 hex characters, or an unquoted YAML float such as 12e34)
fails to load with "invalid REALITY short id".  Legal and silent:
empty short-id, uppercase hex, unquoted integer short-id
(coerced to its decimal text), and a raw 43-character public
key in either alphabet.

Before v0.95.0 the doctor emitted only the warn codes
mihomo/proxy-reality-public-key-malformed and
mihomo/proxy-reality-short-id-malformed, so convert/generate to
mihomo emitted configs the kernel rejects with errors=0.  The
live checks now emit new error codes; the old warn codes stay in
the registry at their published severity (deprecated, removed
at the next major version; see docs/STABILITY.md) and are never
emitted.
"""
import base64
import unittest

from ai_proxy_doctor import ConvertError, convert_config
from ai_proxy_doctor.cores import audit_mihomo
from ai_proxy_doctor.present import SEVERITIES, TITLES, ZH

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
RAW_URL = "JtAmAMY9_ehkZ1GD-M7SfQ97RwnkFO2VRZqC7LFIoS0"
_raw = base64.urlsafe_b64decode(RAW_URL + "=")
PAD_URL = base64.urlsafe_b64encode(_raw).decode()
RAW_STD = base64.b64encode(_raw).decode().rstrip("=")

NEW_PK = "mihomo/proxy-reality-public-key-invalid"
NEW_SID = "mihomo/proxy-reality-short-id-invalid"
OLD_PK = "mihomo/proxy-reality-public-key-malformed"
OLD_SID = "mihomo/proxy-reality-short-id-malformed"


def mihomo_cfg(public_key=RAW_URL, short_id="abcd1234"):
    return {"proxies": [{
        "name": "n1", "type": "vless", "server": "example.com",
        "port": 443, "uuid": UUID, "tls": True,
        "servername": "example.com",
        "client-fingerprint": "chrome",
        "reality-opts": {"public-key": public_key,
                         "short-id": short_id,
                         "support-x25519mlkem768": True}}],
        "rules": ["MATCH,DIRECT"]}


def singbox_cfg(public_key=RAW_URL, short_id="abcd1234"):
    return {"outbounds": [{
        "type": "vless", "tag": "node", "server": "example.com",
        "server_port": 443, "uuid": UUID,
        "flow": "xtls-rprx-vision",
        "tls": {"enabled": True, "server_name": "example.com",
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {"enabled": True,
                            "public_key": public_key,
                            "short_id": short_id}}}]}


def codes(findings):
    return {f.code for f in findings}


def severities(findings, code):
    return {f.severity.value for f in findings if f.code == code}


class PublicKeyInvalidTest(unittest.TestCase):
    def test_bad_public_key_is_error(self):
        for pub in ("short", PAD_URL, RAW_URL[:42], RAW_URL + "A",
                    " " + RAW_URL):
            with self.subTest(public_key=pub):
                found = audit_mihomo(mihomo_cfg(public_key=pub))
                self.assertIn(NEW_PK, codes(found))
                self.assertEqual(severities(found, NEW_PK), {"error"})
                self.assertNotIn(OLD_PK, codes(found))

    def test_legal_public_key_both_alphabets_silent(self):
        for pub in (RAW_URL, RAW_STD):
            with self.subTest(public_key=pub):
                found = audit_mihomo(mihomo_cfg(public_key=pub))
                self.assertNotIn(NEW_PK, codes(found))
                self.assertNotIn(OLD_PK, codes(found))


class ShortIdInvalidTest(unittest.TestCase):
    def test_bad_short_id_is_error(self):
        for sid in ("zz", "abc", "a" * 18, 12e34):
            with self.subTest(short_id=sid):
                found = audit_mihomo(mihomo_cfg(short_id=sid))
                self.assertIn(NEW_SID, codes(found))
                self.assertEqual(severities(found, NEW_SID), {"error"})
                self.assertNotIn(OLD_SID, codes(found))

    def test_legal_short_id_silent(self):
        for sid in ("", "ABCD1234", "abcd1234", 1234):
            with self.subTest(short_id=sid):
                found = audit_mihomo(mihomo_cfg(short_id=sid))
                self.assertNotIn(NEW_SID, codes(found))
                self.assertNotIn(OLD_SID, codes(found))


class RegistryDeprecationTest(unittest.TestCase):
    def test_new_codes_registered_error_old_codes_deprecated_warn(self):
        self.assertEqual(SEVERITIES[NEW_PK], "error")
        self.assertEqual(SEVERITIES[NEW_SID], "error")
        # Published severities are frozen; removal is major-only.
        self.assertEqual(SEVERITIES[OLD_PK], "warn")
        self.assertEqual(SEVERITIES[OLD_SID], "warn")
        for code in (NEW_PK, NEW_SID, OLD_PK, OLD_SID):
            self.assertIn(code, TITLES)
            self.assertIn(code, ZH)
        self.assertIn("deprecated", TITLES[OLD_PK])
        self.assertIn(NEW_PK, TITLES[OLD_PK])
        self.assertIn("deprecated", TITLES[OLD_SID])
        self.assertIn(NEW_SID, TITLES[OLD_SID])


class ConvertRefusalTest(unittest.TestCase):
    def test_convert_bad_public_key_to_mihomo_refused(self):
        with self.assertRaises(ConvertError):
            convert_config(singbox_cfg(public_key="short"),
                           "mihomo", source_core="sing-box")

    def test_convert_bad_short_id_to_mihomo_refused(self):
        with self.assertRaises(ConvertError):
            convert_config(singbox_cfg(short_id="xyz"),
                           "mihomo", source_core="sing-box")

    def test_convert_legal_reality_to_mihomo_still_works(self):
        result = convert_config(singbox_cfg(), "mihomo",
                                source_core="sing-box")
        self.assertIn("reality-opts", result.text)


if __name__ == "__main__":
    unittest.main()
