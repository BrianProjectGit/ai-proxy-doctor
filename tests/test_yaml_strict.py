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


if __name__ == "__main__":
    unittest.main()
