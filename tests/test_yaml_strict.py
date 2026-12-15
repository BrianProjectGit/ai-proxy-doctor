"""YAML/JSON parser must not silently diverge (audit 2026-12-15 H4)."""
import unittest

from ai_proxy_doctor.cli import parse_config_text
from ai_proxy_doctor.cores import audit_mihomo, parse_yaml_subset


class YamlStrictTest(unittest.TestCase):
    def test_duplicate_key_rejected(self):
        with self.assertRaises(ValueError):
            parse_yaml_subset(
                "external-controller: 127.0.0.1:9090\n"
                "external-controller: 0.0.0.0:9090\n")

    def test_duplicate_key_in_list_item_rejected(self):
        with self.assertRaises(ValueError):
            parse_yaml_subset("proxies:\n  - name: a\n    name: b\n")

    def test_multi_document_rejected(self):
        with self.assertRaises(ValueError):
            parse_yaml_subset("a: 1\n---\nb: 2\n")
        # Leading document marker is fine.
        self.assertEqual(parse_yaml_subset("---\na: 1\n"), {"a": 1})

    def test_trailing_unparsed_rejected(self):
        with self.assertRaises(ValueError):
            parse_yaml_subset("a: 1\n- stray\nb: 2\n")

    def test_flow_depth_capped(self):
        with self.assertRaises(ValueError):
            parse_yaml_subset("a: " + "[" * 500 + "]" * 500 + "\n")

    def test_flow_duplicate_key_rejected(self):
        with self.assertRaises(ValueError):
            parse_yaml_subset("a: {x: 1, x: 2}\n")

    def test_alias_is_copied_not_shared(self):
        cfg = parse_yaml_subset(
            "base: &b\n  name: n\n  port: 443\n"
            "proxies:\n  - *b\n  - *b\n")
        cfg["proxies"][0]["name"] = "changed"
        self.assertEqual(cfg["proxies"][1]["name"], "n")
        self.assertEqual(cfg["base"]["name"], "n")

    def test_flow_rule_hint(self):
        findings = audit_mihomo({"rules": ["MATCH", "DIRECT"]})
        malformed = [f for f in findings
                     if f.code == "mihomo/rule-malformed"]
        self.assertTrue(any("quote it" in f.message for f in malformed))

    def test_json_duplicate_key_rejected(self):
        _cfg, error, _core = parse_config_text(
            '{"a": 1, "a": 2}', "sing-box")
        self.assertIsNotNone(error)
        self.assertIn("duplicate JSON key", error)


class MihomoRealConfigRegressionTest(unittest.TestCase):
    """Bugs found auditing a real mihomo.yaml (synthetic values)."""

    def test_overflow_hex_short_id_parses_as_string(self):
        # Unquoted hex resembling scientific notation must not
        # crash the parser; Go yaml.v3 into a string field keeps
        # the original text.
        cfg = parse_yaml_subset(
            "proxies:\n  - name: t\n    reality-opts:\n"
            "      short-id: 12345678e9012345\n")
        self.assertEqual(
            cfg["proxies"][0]["reality-opts"]["short-id"],
            "12345678e9012345")

    def test_overflow_float_token_is_string_not_crash(self):
        self.assertEqual(parse_yaml_subset("a: 1e999\n"), {"a": "1e999"})
        self.assertEqual(parse_yaml_subset("a: -1e999\n"),
                         {"a": "-1e999"})

    def test_numeric_short_id_warns_quote_it(self):
        findings = audit_mihomo({"proxies": [{
            "name": "t", "type": "vless", "server": "example.com",
            "port": 443, "tls": True,
            "reality-opts": {"public-key": "A" * 43,
                             "short-id": 1.2e35}}]})
        self.assertIn("mihomo/proxy-reality-short-id-malformed",
                      [f.code for f in findings])

    def test_nameserver_policy_and_sniff_keys_not_unknown(self):
        findings = audit_mihomo({
            "dns": {"enable": True,
                    "nameserver-policy": {
                        "geosite:cn": ["223.5.5.5"],
                        "connectivity-check": ["223.5.5.5"],
                        "private": ["223.5.5.5"]}},
            "sniffer": {"enable": True, "sniff": {
                "HTTP": {"ports": [80]},
                "QUIC": {"ports": [443]},
                "TLS": {"ports": [443]}}}})
        self.assertNotIn("mihomo/unknown-nested-key",
                         [f.code for f in findings])

    def test_fake_ip_filter_lan_local_not_broad(self):
        for entry in ("+.lan", "+.local", "*.lan", "lan", "local"):
            findings = audit_mihomo({"dns": {
                "enable": True, "enhanced-mode": "fake-ip",
                "fake-ip-filter": [entry]}})
            self.assertNotIn(
                "leak/mihomo-fake-ip-filter-broad",
                [f.code for f in findings], entry)

    def test_fake_ip_filter_broad_tld_warns(self):
        for entry in ("+.com", "*.com", "com"):
            findings = audit_mihomo({"dns": {
                "enable": True, "enhanced-mode": "fake-ip",
                "fake-ip-filter": [entry]}})
            self.assertIn(
                "leak/mihomo-fake-ip-filter-broad",
                [f.code for f in findings], entry)

    def test_bogus_nested_key_still_flagged(self):
        findings = audit_mihomo(
            {"dns": {"enable": True, "bogus-nested": 1}})
        self.assertIn("mihomo/unknown-nested-key",
                      [f.code for f in findings])


if __name__ == "__main__":
    unittest.main()
