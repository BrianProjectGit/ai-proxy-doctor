"""Tier1/Tier2 deepening round 3, 2026-12-15: remaining empty
verified_up_to entries and false-positive sample configs.

Evidence (official release records fetched live 2026-12-15):
- Throne 1.4.6: throneproj/Throne releases/latest; notes confirm
  rule-based routing profiles and the unsigned macOS build.
- PassWall 26.12.13-1 / PassWall2 26.12.1-1: Openwrt-Passwall
  GitHub releases (PassWall2 release body names its version;
  PassWall's newest release badge does). PassWall2 official
  README still documents "Enable transparent proxy".
- Nikki 1.27.0: nikkinikki-org/OpenWrt-nikki releases (Full
  Changelog v1.26.2...v1.27.0); README still lists Profile Mixin
  and Redirect/TPROXY/TUN transparent proxy.
- Shadowrocket stays empty: App Store 2.2.93 (fetched live) still
  does not name the recorded config-mode / IPv6 toggles and no
  official manual exists, so a version would be a guess.
- sing-box route/DNS rule "network" is listable (official rule
  structure shows "network": ["tcp", ...]); the sample with
  ["tcp", "udp"] exposed a doctor false positive, fixed here.
"""
import unittest
from pathlib import Path

from ai_proxy_doctor import audit_config
from ai_proxy_doctor.clients import CLIENTS, RELEASE_FEEDS, audit_client

SAMPLES = Path(__file__).resolve().parent.parent / "examples" / "samples"

NEW_SAMPLES = (
    "singbox-http-client-rulesets.json",
    "singbox-logical-selector-hosts.json",
    "mihomo-sniffer-policy-maps.yaml",
    "xray-policy-levels-sniffing.json",
)


def codes(cfg, core="sing-box"):
    return {f.code for f in audit_config(cfg, core)}


class Tier2VerifiedVersionsTest(unittest.TestCase):
    EXPECTED = {
        "throne": "1.4.6",
        "passwall": "26.12.13-1",
        "passwall2": "26.12.1-1",
        "nikki": "1.27.0",
    }

    def test_verified_up_to_and_changelog(self):
        for name, version in self.EXPECTED.items():
            with self.subTest(client=name):
                self.assertEqual(CLIENTS[name].verified_up_to, version)
                self.assertTrue(
                    CLIENTS[name].changelog_url.startswith("https://"))
                self.assertEqual(RELEASE_FEEDS[name],
                                 CLIENTS[name].changelog_url)

    def test_shadowrocket_still_unversioned(self):
        self.assertEqual(CLIENTS["shadowrocket"].verified_up_to, "")
        self.assertIn("apps.apple.com",
                      CLIENTS["shadowrocket"].changelog_url)

    def test_kb_stale_fires_past_verified_version(self):
        got = {f.code for f in audit_client(
            {}, "sing-box", "windows", "throne", "1.5.0")}
        self.assertIn("client/kb-stale", got)
        got = {f.code for f in audit_client(
            {}, "sing-box", "windows", "throne", "1.4.6")}
        self.assertNotIn("client/kb-stale", got)


class NetworkListFalsePositiveTest(unittest.TestCase):
    BASE = {
        "dns": {"servers": [{"type": "https", "tag": "d",
                             "server": "1.1.1.1", "detour": "direct"}],
                "final": "d"},
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct"},
    }

    def test_route_network_list_is_legal(self):
        cfg = dict(self.BASE, route={
            "final": "direct",
            "rules": [{"network": ["tcp", "udp", "icmp"],
                       "outbound": "direct"}]})
        self.assertNotIn("route/rule-network-unknown", codes(cfg))

    def test_route_network_unknown_entry_still_errors(self):
        cfg = dict(self.BASE, route={
            "final": "direct",
            "rules": [{"network": ["tcp", "sctp"],
                       "outbound": "direct"}]})
        self.assertIn("route/rule-network-unknown", codes(cfg))

    def test_dns_network_list_is_legal(self):
        cfg = dict(self.BASE)
        cfg["dns"] = dict(self.BASE["dns"], rules=[
            {"network": ["tcp", "udp"], "server": "d"}])
        self.assertNotIn("dns/rule-network-unknown", codes(cfg))


class NewSamplesTest(unittest.TestCase):
    def test_new_samples_zero_errors_and_warnings(self):
        from ai_proxy_doctor.cli import _load_config
        readme = (SAMPLES / "README.md").read_text(encoding="utf-8")
        for name in NEW_SAMPLES:
            with self.subTest(sample=name):
                config, error, core = _load_config(
                    str(SAMPLES / name), "auto")
                self.assertIsNone(error, name)
                bad = [f.code for f in audit_config(config, core)
                       if f.severity.value in ("error", "warn")]
                self.assertEqual(bad, [], name)
                self.assertIn(name, readme)


if __name__ == "__main__":
    unittest.main()
