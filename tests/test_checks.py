import copy
import json
import unittest
from pathlib import Path

from ai_proxy_doctor import Severity, audit_config

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def load(name):
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


def codes(findings):
    return {f.code for f in findings}


class ExampleConfigsTest(unittest.TestCase):
    def test_good_config_has_no_errors_or_warnings(self):
        findings = audit_config(load("good-config.json"))
        bad = [f for f in findings if f.severity in (Severity.ERROR, Severity.WARN)]
        self.assertEqual(bad, [], f"unexpected findings: {bad}")

    def test_bad_config_trips_the_major_checks(self):
        found = codes(audit_config(load("bad-config.json")))
        expected = {
            "dns/plaintext",
            "dns/plaintext-via-direct",
            "dns/detour-undefined",
            "dns/final-undefined",
            "dns/rule-server-undefined",
            "dns/rule-set-undefined",
            "dns/https-svcb-not-rejected",
            "fakeip/overlaps-lan",
            "fakeip/not-routed",
            "route/final-direct",
            "route/outbound-undefined",
            "route/rule-set-undefined",
            "tags/duplicate",
            "exposure/clash-api-no-secret",
            "exposure/open-proxy-inbound",
            "platform/enforce-routes",
            "outbound/tls-insecure",
            "outbound/reality-no-server-name",
            "outbound/uuid-malformed",
            "outbound/bootstrap-dns",
            "outbound/detour-cycle",
            "outbound/group-empty",
            "route/unreachable-rule",
            "route/invalid-cidr",
            "route/rule-set-no-download-detour",
            "tun/mtu-absurd",
            "log/verbose-level",
            "security/private-key-in-config",
        }
        self.assertTrue(expected.issubset(found), f"missing: {expected - found}")


class TargetedChecksTest(unittest.TestCase):
    def base(self):
        return copy.deepcopy(load("good-config.json"))

    def test_legacy_plaintext_address(self):
        cfg = self.base()
        cfg["dns"]["servers"][0] = {"tag": "dns-remote", "address": "8.8.8.8"}
        self.assertIn("dns/plaintext", codes(audit_config(cfg)))

    def test_legacy_doh_address_is_encrypted(self):
        cfg = self.base()
        cfg["dns"]["servers"][0] = {
            "tag": "dns-remote",
            "address": "https://dns.google/dns-query",
            "detour": "proxy",
        }
        self.assertNotIn("dns/plaintext", codes(audit_config(cfg)))

    def test_missing_fakeip_with_tun(self):
        cfg = self.base()
        cfg["dns"]["servers"] = [
            s for s in cfg["dns"]["servers"] if s.get("type") != "fakeip"
        ]
        cfg["dns"]["rules"] = [
            r for r in cfg["dns"]["rules"] if r.get("server") != "dns-fakeip"
        ]
        self.assertIn("fakeip/missing-with-tun", codes(audit_config(cfg)))

    def test_clash_api_localhost_with_secret_is_clean(self):
        found = codes(audit_config(self.base()))
        self.assertNotIn("exposure/clash-api-no-secret", found)
        self.assertNotIn("exposure/clash-api-public", found)

    def test_non_object_config(self):
        findings = audit_config([1, 2, 3])
        self.assertEqual(findings[0].severity, Severity.ERROR)

    def test_empty_config_does_not_crash(self):
        findings = audit_config({})
        self.assertTrue(findings)  # at least the missing-DNS warning


if __name__ == "__main__":
    unittest.main()
