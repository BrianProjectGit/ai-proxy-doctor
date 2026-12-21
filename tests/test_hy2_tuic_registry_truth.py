"""Hysteria2 / TUIC enum-registry truth audit vs official kernels.

v0.57.0: every enum value the doctor treated as merely "unknown"
(warn) was probed against the official Hysteria2 2.14.1 binary
(server load + client initialise, placeholder configs, sha256
checked against the release digest) and the official TUIC
reference client/server 1.0.0 (sha256sum assets verified).

Measured startup rejections (were warn, now error):
- Hysteria2: resolver.type, congestion.type, congestion.bbrProfile
  (only when BBR applies), tls.sniGuard, acme.ca, acme.type,
  outbounds[].direct.mode, client transport.type, and bandwidth
  values that are not an integer plus unit (bare numbers and
  decimals such as "1.5 gbps" are rejected; "0 mbps" loads).
- TUIC: congestion_control, udp_relay_mode, log_level.

Measured loads that stay quiet or warn:
- Enum values are case-insensitive in both cores (PASSWORD, BBR,
  AUTO, QUIC, WARN all load); direct.mode "AUTO" was a false
  positive before this version.
- congestion type reno ignores bbrProfile entirely, even a bogus
  value loads, so it draws the info note, not the error.
- Hysteria2 realm.ipMode with a bogus value loads (silently
  defaulted), so it stays warn; unknown top-level keys load too.
- TUIC unknown fields are rejected by the reference core, but the
  code stays warn because fork/panel spellings exist that other
  builds accept; only the wording was corrected.
"""
import copy
import unittest

from ai_proxy_doctor import Severity
from ai_proxy_doctor.cores import audit_hysteria2, audit_tuic

HY2_SERVER = {
    "listen": ":443",
    "tls": {"cert": "/etc/hysteria/server.crt",
            "key": "/etc/hysteria/server.key"},
    "auth": {"type": "password", "password": "a-long-random-password-1"},
    "bandwidth": {"up": "100 mbps", "down": "100 mbps"},
}
HY2_CLIENT = {
    "server": "example.com:443", "auth": "a-long-random-password-1",
    "tls": {"sni": "example.com"},
    "socks5": {"listen": "127.0.0.1:1080"},
}
TUIC_CLIENT = {
    "relay": {"server": "example.com:443",
              "uuid": "11111111-2222-3333-4444-555555555555",
              "password": "a-long-random-password-1",
              "udp_relay_mode": "quic", "congestion_control": "bbr",
              "alpn": ["h3"]},
    "local": {"server": "127.0.0.1:1080"},
}
TUIC_SERVER = {
    "server": "[::]:443",
    "users": {"11111111-2222-3333-4444-555555555555":
              "a-long-random-password-1"},
    "certificate": "/etc/tuic/cert.pem",
    "private_key": "/etc/tuic/key.pem",
    "congestion_control": "bbr", "alpn": ["h3"],
}


def hy2(base, **kw):
    cfg = copy.deepcopy(base)
    for key, value in kw.items():
        if value is None:
            cfg.pop(key, None)
        else:
            cfg[key] = value
    return {f.code: f.severity for f in audit_hysteria2(cfg)}


def tuic(base, **kw):
    cfg = copy.deepcopy(base)
    cfg.update(kw)
    return {f.code: f.severity for f in audit_tuic(cfg)}


class Hy2RejectedEnumTest(unittest.TestCase):
    def test_server_enums_are_errors(self):
        cases = [
            ({"resolver": {"type": "bogus"}},
             "hysteria2/resolver-type-unknown"),
            ({"congestion": {"type": "bogus"}},
             "hysteria2/congestion-type-unknown"),
            ({"congestion": {"type": "bbr", "bbrProfile": "bogus"}},
             "hysteria2/congestion-bbr-profile-unknown"),
            ({"tls": {"cert": "c", "key": "k", "sniGuard": "bogus"}},
             "hysteria2/tls-sni-guard-unknown"),
            ({"tls": None, "acme": {"domains": ["example.com"],
                                    "email": "a@example.com",
                                    "ca": "bogus"}},
             "hysteria2/acme-ca-unknown"),
            ({"tls": None, "acme": {"domains": ["example.com"],
                                    "email": "a@example.com",
                                    "type": "bogus"}},
             "hysteria2/acme-type-unknown"),
            ({"outbounds": [{"name": "x", "type": "direct",
                             "direct": {"mode": "bogus"}}]},
             "hysteria2/outbound-direct-mode-unknown"),
        ]
        for kw, code in cases:
            self.assertEqual(hy2(HY2_SERVER, **kw).get(code),
                             Severity.ERROR, code)

    def test_client_enums_are_errors(self):
        self.assertEqual(
            hy2(HY2_CLIENT, transport={"type": "bogus"}).get(
                "hysteria2/transport-type-unknown"), Severity.ERROR)
        self.assertEqual(
            hy2(HY2_CLIENT, congestion={"type": "bogus"}).get(
                "hysteria2/congestion-type-unknown"), Severity.ERROR)
        self.assertEqual(
            hy2(HY2_CLIENT, congestion={"bbrProfile": "bogus"}).get(
                "hysteria2/congestion-bbr-profile-unknown"),
            Severity.ERROR)

    def test_bandwidth_format_is_error(self):
        for value in ("bogus", 100, "100", "1.5 gbps", "100.0 mbps"):
            found = hy2(HY2_SERVER,
                        bandwidth={"up": value, "down": "100 mbps"})
            self.assertEqual(found.get("hysteria2/bandwidth-invalid"),
                             Severity.ERROR, repr(value))

    def test_bandwidth_valid_shapes_stay_quiet(self):
        for value in ("100 mbps", "100mbps", "1 gbps", "0 mbps",
                      "1500kbps"):
            found = hy2(HY2_SERVER,
                        bandwidth={"up": value, "down": "100 mbps"})
            self.assertNotIn("hysteria2/bandwidth-invalid", found, value)


class Hy2LoadsQuietlyTest(unittest.TestCase):
    def test_case_insensitive_enums_stay_quiet(self):
        found = hy2(HY2_SERVER,
                    auth={"type": "PASSWORD",
                          "password": "a-long-random-password-1"},
                    congestion={"type": "BBR", "bbrProfile": "STANDARD"},
                    resolver={"type": "HTTPS",
                              "https": {"addr": "1.1.1.1:443"}},
                    outbounds=[{"name": "x", "type": "DIRECT",
                                "direct": {"mode": "AUTO"}}])
        for code in ("hysteria2/auth-type-unknown",
                     "hysteria2/congestion-type-unknown",
                     "hysteria2/congestion-bbr-profile-unknown",
                     "hysteria2/resolver-type-unknown",
                     "hysteria2/outbound-type-unknown",
                     "hysteria2/outbound-direct-mode-unknown"):
            self.assertNotIn(code, found, code)

    def test_reno_ignores_bogus_bbr_profile(self):
        found = hy2(HY2_SERVER,
                    congestion={"type": "reno", "bbrProfile": "bogus"})
        self.assertNotIn("hysteria2/congestion-bbr-profile-unknown",
                         found)
        self.assertEqual(
            found.get("hysteria2/congestion-profile-with-reno"),
            Severity.INFO)

    def test_realm_ip_mode_bogus_stays_warn(self):
        found = hy2(HY2_SERVER, realm={"ipMode": "bogus"})
        self.assertEqual(found.get("hysteria2/realm-ip-mode-unknown"),
                         Severity.WARN)

    def test_empty_congestion_and_transport_type_load(self):
        found = hy2(HY2_CLIENT, congestion={"type": ""},
                    transport={"type": ""})
        self.assertNotIn("hysteria2/congestion-type-unknown", found)
        self.assertNotIn("hysteria2/transport-type-unknown", found)


class TuicRejectedEnumTest(unittest.TestCase):
    def test_client_enums_are_errors(self):
        relay = dict(TUIC_CLIENT["relay"], congestion_control="bogus")
        self.assertEqual(
            tuic(TUIC_CLIENT, relay=relay).get("tuic/congestion-unknown"),
            Severity.ERROR)
        relay = dict(TUIC_CLIENT["relay"], udp_relay_mode="bogus")
        self.assertEqual(
            tuic(TUIC_CLIENT, relay=relay).get(
                "tuic/udp-relay-mode-unknown"), Severity.ERROR)
        self.assertEqual(
            tuic(TUIC_CLIENT, log_level="bogus").get(
                "tuic/log-level-unknown"), Severity.ERROR)

    def test_server_enums_are_errors(self):
        self.assertEqual(
            tuic(TUIC_SERVER, congestion_control="bogus").get(
                "tuic/congestion-unknown"), Severity.ERROR)
        self.assertEqual(
            tuic(TUIC_SERVER, log_level="bogus").get(
                "tuic/log-level-unknown"), Severity.ERROR)

    def test_case_insensitive_enums_stay_quiet(self):
        relay = dict(TUIC_CLIENT["relay"], congestion_control="BBR",
                     udp_relay_mode="QUIC")
        found = tuic(TUIC_CLIENT, relay=relay, log_level="WARN")
        for code in ("tuic/congestion-unknown",
                     "tuic/udp-relay-mode-unknown",
                     "tuic/log-level-unknown"):
            self.assertNotIn(code, found, code)

    def test_unknown_field_stays_warn(self):
        # Reference core rejects it, but fork spellings exist.
        found = tuic(TUIC_CLIENT, bogus_field=1)
        self.assertEqual(found.get("tuic/unknown-field"), Severity.WARN)


if __name__ == "__main__":
    unittest.main()
