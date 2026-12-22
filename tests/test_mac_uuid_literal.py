"""MAC / UUID literal grammar per kernel (v0.72.0).

Truth audit measured with placeholder configs against sing-box
1.14.10 ``check``, Xray 26.11.9 ``run -test`` and mihomo 1.19.35
``-t``. Before this version the doctor validated MACs as
colon-only after stripping (hyphen/dot/bare/EUI-64 forms that
load were errors; padded forms that refuse the sing-box TUN
start passed), UUIDs as canonical-only (bare/braces/urn forms
that parse were errors), Xray ids as up to 64 stripped
characters (31-64 byte non-UUIDs that refuse the start passed),
and mihomo TUN MAC lists not at all.
"""
import unittest

from ai_proxy_doctor import audit_config
from ai_proxy_doctor.cores import audit_mihomo, audit_xray
from ai_proxy_doctor.mac_uuid_literal import (parse_mac_literal,
                                              parse_uuid_literal)
from ai_proxy_doctor.present import SEVERITIES

CANON = "b831381d-6324-4d53-ad4f-8cda48b30811"
BARE = "b831381d63244d53ad4f8cda48b30811"

# Kernel-measured MAC verdicts (sing-box TUN load parse).
MAC_OK = ["aa:bb:cc:dd:ee:ff", "AA:BB:CC:DD:EE:FF",
          "aa-bb-cc-dd-ee-ff", "aabb.ccdd.eeff", "aabbccddeeff",
          "aa:bb:cc:dd:ee:ff:00:11", "aa-bb-cc-dd-ee-ff-00-11",
          "aabb.ccdd.eeff.0011", "aabbccddeeff0011",
          "ff:ff:ff:ff:ff:ff"]
MAC_BAD = ["aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:ff:00", "a:b:c:d:e:f",
           "aa:bb:cc:dd:ee:fg", " aa:bb:cc:dd:ee:ff",
           "aa:bb:cc:dd:ee:ff ", "aa.bb.cc.dd.ee.ff",
           "aa:bb:cc:dd:ee:fff", "aaa:bb:cc:dd:ee:ff", "",
           "aa:bb-cc:dd-ee:ff", "aabbccdd", "aabbccddeeff00",
           "aa:bb:cc:dd:ee:ff:00:11:22", "0:0:0:0:0:0", None, 42]

GOOGLE_OK = [CANON, CANON.upper(), BARE, "{%s}" % CANON,
             "urn:uuid:" + CANON,
             "00000000-0000-0000-0000-000000000000"]
GOOGLE_BAD = ["not-a-uuid", "", " " + CANON + " ",
              CANON[:-1], CANON + "1",
              "b831381d6324-4d53-ad4f-8cda48b30811",
              "b831381d_6324_4d53_ad4f_8cda48b30811",
              "g" + CANON[1:], None, 42]

# Kernel-measured Xray id verdicts (load parse).
XRAY_OK = [CANON, BARE, BARE.upper(), "a", "not-a-uuid",
           "hello world", "x" * 30, "é" * 15, " " * 30,
           "b831381d-63244d53ad4f8cda48b30811",
           "-" + BARE, BARE + "-", BARE + "gggg",
           "b831381d6324-4d53-ad4f-8cda48b30811",
           "b831381d-6324-4d53ad4f8cda48b30811"]
XRAY_BAD = ["", "x" * 31, "x" * 64, "é" * 16, "{%s}" % CANON,
            "urn:uuid:" + CANON, " " + CANON + " ", CANON[:-1],
            "b831381d_6324_4d53_ad4f_8cda48b30811",
            "b831381d--63244d53ad4f8cda48b30811",
            "b831-381d-63244d53ad4f8cda48b30811",
            BARE + "g" * 5, "-" + CANON, None, 42]


def codes(findings):
    return {f.code for f in findings}


class LiteralTest(unittest.TestCase):
    def test_mac_grammar(self):
        for value in MAC_OK:
            self.assertTrue(parse_mac_literal(value), value)
        for value in MAC_BAD:
            self.assertFalse(parse_mac_literal(value), value)

    def test_google_uuid_grammar(self):
        for dialect in ("google", "shape"):
            for value in GOOGLE_OK:
                self.assertTrue(
                    parse_uuid_literal(value, dialect), value)
            for value in GOOGLE_BAD:
                self.assertFalse(
                    parse_uuid_literal(value, dialect), value)

    def test_xray_uuid_grammar(self):
        for value in XRAY_OK:
            self.assertTrue(parse_uuid_literal(value, "xray"), value)
        for value in XRAY_BAD:
            self.assertFalse(parse_uuid_literal(value, "xray"), value)


class SingboxSurfaceTest(unittest.TestCase):
    def test_tun_mac_forms(self):
        for mac in MAC_OK:
            cfg = {"inbounds": [{"type": "tun", "tag": "t",
                                 "address": ["172.19.0.1/30"],
                                 "include_mac_address": [mac]}]}
            self.assertNotIn("inbound/tun-mac-invalid",
                             codes(audit_config(cfg)), mac)
        for mac in ("aa:bb:cc:dd:ee:ff ", "a:b:c:d:e:f", "bogus"):
            cfg = {"inbounds": [{"type": "tun", "tag": "t",
                                 "address": ["172.19.0.1/30"],
                                 "exclude_mac_address": [mac]}]}
            self.assertIn("inbound/tun-mac-invalid",
                          codes(audit_config(cfg)), mac)

    def test_route_mac_forms(self):
        for mac in ("aa-bb-cc-dd-ee-ff", "aabb.ccdd.eeff"):
            cfg = {"route": {"rules": [
                {"source_mac_address": [mac], "wifi_bssid": [mac],
                 "outbound": "direct"}], "final": "direct"},
                "outbounds": [{"type": "direct", "tag": "direct"}]}
            found = codes(audit_config(cfg))
            self.assertNotIn("route/source-mac-invalid", found, mac)
            self.assertNotIn("route/wifi-bssid-invalid", found, mac)

    def test_tuic_uuid_forms(self):
        for uuid in GOOGLE_OK:
            cfg = {"outbounds": [{"type": "tuic", "tag": "o",
                                  "server": "example.com",
                                  "server_port": 443, "uuid": uuid,
                                  "password": "x",
                                  "tls": {"enabled": True,
                                          "server_name":
                                              "example.com"}}]}
            self.assertNotIn("outbound/uuid-malformed",
                             codes(audit_config(cfg)), uuid)
        cfg = {"outbounds": [{"type": "tuic", "tag": "o",
                              "server": "example.com",
                              "server_port": 443,
                              "uuid": " " + CANON,
                              "password": "x",
                              "tls": {"enabled": True,
                                      "server_name":
                                          "example.com"}}]}
        self.assertIn("outbound/uuid-malformed",
                      codes(audit_config(cfg)))

    def test_vless_uuid_bare_accepted_padded_reported(self):
        base = {"type": "vless", "tag": "o",
                "server": "example.com", "server_port": 443,
                "tls": {"enabled": True,
                        "server_name": "example.com"}}
        for uuid, expected in ((BARE, False), ("{%s}" % CANON, False),
                               (" " + CANON, True),
                               ("not-a-uuid", True)):
            cfg = {"outbounds": [dict(base, uuid=uuid)]}
            self.assertEqual(
                "outbound/uuid-malformed" in codes(audit_config(cfg)),
                expected, uuid)


class XraySurfaceTest(unittest.TestCase):
    def _cfg(self, uuid, protocol="vless"):
        return {"inbounds": [{"protocol": protocol, "port": 8443,
                              "settings": {
                                  "clients": [{"id": uuid}],
                                  "decryption": "none"}}]}

    def test_short_and_bare_ids_load(self):
        for uuid in ("not-a-uuid", BARE, "x" * 30):
            found = codes(audit_xray(self._cfg(uuid)))
            self.assertNotIn("xray/vless-client-id-invalid",
                             found, uuid)

    def test_long_non_uuid_refused(self):
        for uuid in ("x" * 31, "x" * 64, "{%s}" % CANON,
                     " " + CANON + " "):
            found = codes(audit_xray(self._cfg(uuid)))
            self.assertIn("xray/vless-client-id-invalid",
                          found, uuid)

    def test_vmess_id_same_grammar(self):
        cfg = {"outbounds": [{"protocol": "vmess", "settings": {
            "vnext": [{"address": "example.com", "port": 443,
                       "users": [{"id": "x" * 40}]}]}}]}
        self.assertIn("xray/vmess-user-id-invalid",
                      codes(audit_xray(cfg)))


class MihomoSurfaceTest(unittest.TestCase):
    def test_tun_mac_checked_as_warn(self):
        cfg = {"tun": {"enable": True,
                       "include-mac-address": ["bogus"],
                       "exclude-mac-address": ["aa-bb-cc-dd-ee-ff"]},
               "rules": ["MATCH,DIRECT"]}
        findings = audit_mihomo(cfg)
        found = codes(findings)
        self.assertIn("mihomo/tun-include-mac-address-invalid", found)
        self.assertNotIn("mihomo/tun-exclude-mac-address-invalid",
                         found)
        self.assertEqual(
            SEVERITIES["mihomo/tun-include-mac-address-invalid"],
            "warn")
        self.assertEqual(
            SEVERITIES["mihomo/tun-exclude-mac-address-invalid"],
            "warn")

    def test_proxy_uuid_padded_reported_bare_ok(self):
        for uuid, expected in ((BARE, False), (" " + CANON, True)):
            cfg = {"proxies": [{"name": "p", "type": "vless",
                                "server": "example.com", "port": 443,
                                "uuid": uuid, "tls": True}],
                   "rules": ["MATCH,DIRECT"]}
            found = codes(audit_mihomo(cfg))
            self.assertEqual(
                any(c.endswith("uuid-invalid") for c in found),
                expected, (uuid, found))


if __name__ == "__main__":
    unittest.main()
