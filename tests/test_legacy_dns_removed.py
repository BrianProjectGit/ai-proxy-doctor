"""Legacy sing-box DNS formats removed in 1.14 (kernel-measured).

Found by benchmark kernel secondary scoring (2026-12-26): the
pilot loop configs passed the doctor with zero errors yet
sing-box 1.14.10 `check` refused them -- legacy DNS server
format (`address` without `type`) and the legacy `dns.fakeip`
options block were deprecated in 1.12 and removed in 1.14.
The doctor rated the first info-only and did not report the
second at all.  Every variant below was probed on the official
1.14.10 binary: no-type server (any address, empty, missing,
null), empty-string type, typed server carrying `address`
(unknown field; []/{} elided and load), and `dns.fakeip`
present in any shape (object, {}, disabled, null, string,
list) all refuse to start.  Modern typed servers load.
"""
import unittest

from ai_proxy_doctor import Severity, audit_config


def codes(cfg):
    return {(f.code, f.severity) for f in audit_config(cfg)}


def dns_cfg(dns):
    return {"dns": dns,
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "direct"}}


MODERN = [{"tag": "s", "type": "https", "server": "1.1.1.1"}]


class LegacyServerFormatRemovedTest(unittest.TestCase):
    def test_legacy_address_is_error(self):
        for addr in ("https://1.1.1.1/dns-query", "tls://1.1.1.1",
                     "8.8.8.8", "local", "dhcp", "fakeip",
                     "rcode://success", "bogus://1.1.1.1", ""):
            cfg = dns_cfg({"servers": [{"tag": "s", "address": addr}],
                           "final": "s"})
            self.assertIn(("dns/legacy-server-format-removed",
                           Severity.ERROR), codes(cfg), addr)

    def test_no_type_no_address_is_error(self):
        for srv in ({"tag": "s"}, {"tag": "s", "address": None},
                    {"tag": "s", "type": "",
                     "address": "https://1.1.1.1/dns-query"}):
            cfg = dns_cfg({"servers": [srv], "final": "s"})
            self.assertIn(("dns/legacy-server-format-removed",
                           Severity.ERROR), codes(cfg), srv)

    def test_old_info_code_retained_for_compatibility(self):
        # Severity freeze: the published info code keeps its
        # severity and still fires; the new error code carries
        # the refusal.  Removal waits for a major version.
        cfg = dns_cfg({"servers": [
            {"tag": "s", "address": "https://1.1.1.1/dns-query"}],
            "final": "s"})
        self.assertIn(("dns/legacy-address-format", Severity.INFO),
                      codes(cfg))

    def test_modern_typed_server_is_silent(self):
        cfg = dns_cfg({"servers": MODERN, "final": "s"})
        found = {c for c, _ in codes(cfg)}
        self.assertNotIn("dns/legacy-server-format-removed", found)
        self.assertNotIn("dns/legacy-fakeip-options-removed", found)

    def test_typed_server_with_address_is_error(self):
        for addr in ("https://1.1.1.1/dns-query", "", None, False):
            cfg = dns_cfg({"servers": [
                {"tag": "s", "type": "https", "server": "1.1.1.1",
                 "address": addr}], "final": "s"})
            self.assertIn(("dns/server-field-wrong-type",
                           Severity.ERROR), codes(cfg), addr)

    def test_typed_server_empty_address_container_loads(self):
        # Decoder elides []/{} (kernel-measured): no error.
        for addr in ([], {}):
            cfg = dns_cfg({"servers": [
                {"tag": "s", "type": "https", "server": "1.1.1.1",
                 "address": addr}], "final": "s"})
            self.assertNotIn(("dns/server-field-wrong-type",
                              Severity.ERROR), codes(cfg), addr)


class LegacyFakeipOptionsRemovedTest(unittest.TestCase):
    def test_dns_fakeip_block_is_error_in_any_shape(self):
        for fakeip in ({"enabled": True,
                        "inet4_range": "198.18.0.0/15"},
                       {"enabled": False}, {}, None, "x", []):
            cfg = dns_cfg({"servers": MODERN, "final": "s",
                           "fakeip": fakeip})
            self.assertIn(("dns/legacy-fakeip-options-removed",
                           Severity.ERROR), codes(cfg), fakeip)

    def test_fakeip_server_type_is_the_replacement(self):
        cfg = dns_cfg({"servers": [
            {"tag": "fakeip", "type": "fakeip",
             "inet4_range": "198.18.0.0/15"}], "final": "fakeip"})
        self.assertNotIn(("dns/legacy-fakeip-options-removed",
                          Severity.ERROR), codes(cfg))


if __name__ == "__main__":
    unittest.main()
