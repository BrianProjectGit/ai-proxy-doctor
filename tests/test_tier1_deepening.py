"""Tier1 deepening 2026-12-15: verified client versions, schema-enum
false positives, and the new legit-shaped samples.

Versions were verified against official releases/tags or official
docs/App Store listings, with recorded setting names confirmed in
locale/resource files at the tag (open source) or official
manual/App Store text (closed source). Shadowrocket deliberately
stays unversioned: no official manual exists and the App Store
text does not name the recorded toggles.
"""
import json
import unittest
from pathlib import Path

from ai_proxy_doctor import Severity, audit_config
from ai_proxy_doctor.clients import CLIENTS, audit_client

SAMPLES = Path(__file__).resolve().parent.parent / "examples" / "samples"

TIER1_VERIFIED = {
    "clash-verge": "2.5.10",
    "v2rayn": "7.25.6",
    "flclash": "0.9.5",
    "hiddify": "5.9.15",
    "nekobox": "1.4.2",
    "quantumult-x": "1.9.1",
    "surge": "6.12.0",  # Mac line; iOS line is 6.0.1
    "loon": "3.5.4",
}


class Tier1VerifiedVersionsTest(unittest.TestCase):
    def test_verified_up_to_and_changelog(self):
        for name, version in TIER1_VERIFIED.items():
            with self.subTest(client=name):
                client = CLIENTS[name]
                self.assertEqual(client.verified_up_to, version)
                self.assertTrue(client.changelog_url.startswith("https://"))

    def test_shadowrocket_unversioned_but_has_changelog(self):
        client = CLIENTS["shadowrocket"]
        self.assertEqual(client.verified_up_to, "")
        self.assertIn("apps.apple.com", client.changelog_url)

    def test_flclash_repo_moved_to_concord_net(self):
        self.assertIn("concord-net/FlClash", CLIENTS["flclash"].docs)
        self.assertIn("concord-net/FlClash",
                      CLIENTS["flclash"].changelog_url)

    def test_kb_stale_fires_past_verified_version(self):
        got = {f.code for f in audit_client(
            {}, "mihomo", "windows", "clash-verge", "2.6.0")}
        self.assertIn("client/kb-stale", got)
        got = {f.code for f in audit_client(
            {}, "mihomo", "windows", "clash-verge", "2.5.10")}
        self.assertNotIn("client/kb-stale", got)


class SchemaEnumFalsePositiveTest(unittest.TestCase):
    """Official sing-box schema enum values must never be flagged."""

    def test_strategy_as_is_everywhere(self):
        cfg = {
            "dns": {"servers": [{"type": "https", "tag": "d",
                                 "server": "1.1.1.1"}],
                    "final": "d", "strategy": "as_is"},
            "route": {"rules": [{"action": "resolve",
                                 "strategy": "as_is"}],
                      "final": "direct"},
            "outbounds": [{"type": "direct", "tag": "direct",
                           "domain_resolver": {"server": "d",
                                               "strategy": "as_is"}}],
        }
        bad = [f.code for f in audit_config(cfg, "sing-box")
               if "strategy" in f.code]
        self.assertEqual(bad, [])

    def test_chrome_pq_fingerprint_family(self):
        for fp in ("chrome_pq", "chrome_pq_psk", "chrome_psk",
                   "chrome_psk_shuffle", "chrome_padding_psk_shuffle"):
            with self.subTest(fingerprint=fp):
                cfg = {"outbounds": [{
                    "type": "vless", "tag": "o",
                    "server": "example.com", "server_port": 443,
                    "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
                    "tls": {"enabled": True,
                            "server_name": "example.com",
                            "utls": {"enabled": True,
                                     "fingerprint": fp}}}]}
                codes = {f.code for f in audit_config(cfg, "sing-box")}
                self.assertNotIn("tls/utls-fingerprint-unknown", codes)


class Tier1SamplesTest(unittest.TestCase):
    def test_new_samples_zero_errors(self):
        for name in ("singbox-inline-ruleset-endpoint.json",
                     "mihomo-providers-groups.yaml",
                     "xray-balancer-observatory.json"):
            with self.subTest(sample=name):
                path = SAMPLES / name
                self.assertTrue(path.exists(), name)
                if name.endswith(".json"):
                    cfg = json.loads(path.read_text(encoding="utf-8"))
                    core = ("sing-box" if name.startswith("singbox")
                            else "xray")
                    errors = [f for f in audit_config(cfg, core)
                              if f.severity is Severity.ERROR]
                    self.assertEqual(errors, [], name)


if __name__ == "__main__":
    unittest.main()
