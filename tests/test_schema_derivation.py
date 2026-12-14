"""Schema-denominator derivation + schema-derived field checks.

Covers scripts/derive_from_schema.py (extraction incl. nested $ref
pointers, enum/required, gap diff) and the runtime checks built from
its output.  Unknown fields must stay INFO-only, never error, in both
sing-box and mihomo (official schema additionalProperties strictness
must not false-positive newer core fields).
"""
import importlib.util
import unittest
from pathlib import Path

from ai_proxy_doctor import Severity, audit_config
from ai_proxy_doctor.schema_fields import (MIHOMO_SCHEMA_FIELDS,
                                        SINGBOX_SCHEMA_FIELDS)

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "derive_from_schema", ROOT / "scripts" / "derive_from_schema.py")
derive = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(derive)

SCHEMA = {
    "type": "object",
    "properties": {
        "log": {"$ref": "#/$defs/Log"},
        "outbounds": {"type": "array",
                      "items": {"$ref": "#/$defs/Outbound"}},
        "weird": {"$ref": "#/definitions/nested/Thing"},
    },
    "required": ["log"],
    "$defs": {
        "Log": {"type": "object",
                "properties": {
                    "level": {"type": "string",
                              "enum": ["info", "debug"]},
                    "ttl": {"$ref": "#/$defs/Duration"}},
                "required": ["level"]},
        "Duration": {"type": "string"},
        "Outbound": {"oneOf": [
            {"type": "object",
             "properties": {"type": {"const": "direct"},
                            "tag": {"type": "string"}},
             "required": ["type"]},
            {"type": "object",
             "properties": {"type": {"const": "vless"},
                            "server": {"type": "string"}},
             "required": ["type", "server"]}]},
    },
    "definitions": {"nested": {"Thing": {
        "type": "object",
        "properties": {"deep-field": {"type": "integer"}}}}},
}


class DeriveScriptTest(unittest.TestCase):
    def test_extract_paths_types_enum_required(self):
        inv = {e["path"]: e for e in derive.extract_inventory(SCHEMA)}
        self.assertEqual(inv["log"]["types"], ["object"])
        self.assertTrue(inv["log"]["required"])
        self.assertEqual(inv["log.level"]["enum"], ["debug", "info"])
        self.assertTrue(inv["log.level"]["required"])
        # $ref to a scalar definition resolves its type
        self.assertEqual(inv["log.ttl"]["types"], ["string"])
        # variant objects merge: type enum unioned, required if any
        self.assertEqual(inv["outbounds[].type"]["enum"],
                         ["direct", "vless"])
        self.assertTrue(inv["outbounds[].server"]["required"])
        # nested JSON-pointer $ref (meta-json-schema style)
        self.assertEqual(inv["weird.deep-field"]["types"], ["integer"])

    def test_gap_report(self):
        inv = derive.extract_inventory(SCHEMA)
        report = derive.gap_report(inv, {"log", "level", "type"})
        self.assertIn("deep-field", report["gap_leaves"])
        self.assertNotIn("level", report["gap_leaves"])
        self.assertGreater(report["leaf_coverage_pct"], 0)
        self.assertLess(report["leaf_coverage_pct"], 100)

    def test_emit_registry_enum_only_when_everywhere(self):
        text = derive.emit_registry(derive.extract_inventory(SCHEMA),
                                    {"log", "outbounds", "weird"})
        self.assertIn("'level': (('string',), ('debug', 'info'))", text)
        self.assertIn("'deep-field': (('integer',), ())", text)


class UnknownFieldInfoOnlyTest(unittest.TestCase):
    def test_singbox_unknown_top_level_is_info_never_error(self):
        findings = audit_config({"brand-new-section": {"x": 1},
                                 "outbounds": [{"type": "direct",
                                                "tag": "d"}]})
        unknown = [f for f in findings
                   if f.code == "config/unknown-top-level-key"]
        self.assertEqual(len(unknown), 1)
        self.assertIs(unknown[0].severity, Severity.INFO)
        self.assertFalse([f for f in findings
                          if f.severity is Severity.ERROR
                          and "unknown" in f.code])

    def test_mihomo_unknown_top_level_is_info_never_error(self):
        findings = audit_config({"mixed-port": 7890, "brand-new-key": 1},
                                core="mihomo")
        unknown = [f for f in findings
                   if f.code == "mihomo/unknown-top-level-key"]
        self.assertEqual(len(unknown), 1)
        self.assertIs(unknown[0].severity, Severity.INFO)


class SchemaFieldChecksTest(unittest.TestCase):
    def test_registry_sizes(self):
        # Derived 2026-12-14; see docs/COVERAGE.md schema denominator.
        self.assertEqual(len(SINGBOX_SCHEMA_FIELDS), 272)
        self.assertEqual(len(MIHOMO_SCHEMA_FIELDS), 64)

    def test_singbox_schema_enum_and_type_warn_not_error(self):
        findings = audit_config({
            "certificate": {"store": "bogus"},
            "endpoints": [{"type": "ikev2-client", "tag": "e",
                           "child_lifetime": []}],
            "services": [{"type": "oom-killer", "tag": "s"}],
            "outbounds": [{"type": "direct", "tag": "d"}]})
        by_code = {f.code: f for f in findings}
        self.assertIs(by_code["schema/field-enum-unknown"].severity,
                      Severity.WARN)
        self.assertIs(by_code["schema/field-type-invalid"].severity,
                      Severity.WARN)
        # new endpoint/service types are recognised, not unknown
        self.assertNotIn("endpoint/unknown-type", by_code)
        self.assertNotIn("service/unknown-type", by_code)

    def test_singbox_free_form_maps_not_matched(self):
        findings = audit_config({
            "outbounds": [{"type": "direct", "tag": "d",
                           "headers": {"store": 123}}],
            "dns": {"servers": [{"type": "hosts", "tag": "h",
                                 "hosts": {"store": 123}}],
                    "final": "h"}})
        self.assertFalse([f for f in findings
                          if f.code.startswith("schema/")])

    def test_mihomo_schema_deep_fields(self):
        findings = audit_config({
            "mixed-port": 7890,
            "listeners": [{"name": "in1", "type": "tun",
                           "kcp-tun": {"datashard": "x"},
                           "shadow-tls": {"wildcard-sni": "bogus"}}],
            "clash-for-android": {"append-system-dns": True},
            "geosite-matcher": "bogus"}, core="mihomo")
        codes = {f.code for f in findings}
        self.assertIn("mihomo/schema-field-type-invalid", codes)
        self.assertIn("mihomo/schema-field-enum-unknown", codes)
        self.assertIn("mihomo/general-geosite-matcher-unknown", codes)
        # clash-for-android is a known top-level key now
        self.assertNotIn("mihomo/unknown-top-level-key", codes)
        for f in findings:
            if f.code.startswith("mihomo/schema-"):
                self.assertIsNot(f.severity, Severity.ERROR)

    def test_mihomo_provider_proxy_name_pattern_required(self):
        findings = audit_config({
            "mixed-port": 7890,
            "proxy-providers": {"p": {
                "type": "http", "url": "https://example.com/sub",
                "override": {"proxy-name": [{"target": "x"}],
                             "override-expr": ["a"]}}}}, core="mihomo")
        codes = {f.code for f in findings}
        self.assertIn(
            "mihomo/provider-override-proxy-name-pattern-missing", codes)


if __name__ == "__main__":
    unittest.main()
