"""Task B external-audit hardening regressions (2026-12-15).

1. YAML subset parser vs documented YAML / Go yaml.v3 behaviour:
   silent divergences fixed or explicitly rejected.
2. Severity consistency across cores (docs/STABILITY.md).
3. Evidence grade surfaced in hardening output / agent JSON.
"""
import ast
import unittest
from pathlib import Path

from ai_proxy_doctor.checks import Severity, audit_config
from ai_proxy_doctor.cli import agent_payload
from ai_proxy_doctor.cores import parse_yaml_subset

ROOT = Path(__file__).resolve().parent.parent


class YamlBlockScalarTest(unittest.TestCase):
    def test_comment_and_blank_lines_are_content(self):
        cfg = parse_yaml_subset(
            "key: |\n  # not a comment\n  a # also content\n\n  b\n"
            "other: 1\n")
        self.assertEqual(cfg["key"], "# not a comment\na # also content\n\nb\n")
        self.assertEqual(cfg["other"], 1)

    def test_folded_and_chomping(self):
        self.assertEqual(
            parse_yaml_subset("k: >\n  folded\n  text\n\n  para\n")["k"],
            "folded text\npara\n")
        self.assertEqual(
            parse_yaml_subset("k: |-\n  a\n  b\n")["k"], "a\nb")
        self.assertEqual(
            parse_yaml_subset("k: |+\n  a\n\n\nother: 1\n")["k"],
            "a\n\n\n")
        self.assertEqual(
            parse_yaml_subset("k: |\n\n  a\n")["k"], "\na\n")
        self.assertEqual(
            parse_yaml_subset("k: >\n  a\n    code\n  b\n")["k"],
            "a\n  code\nb\n")

    def test_indent_indicator_and_anchor(self):
        self.assertEqual(
            parse_yaml_subset("k: |2\n   a\n   b\n")["k"], " a\n b\n")
        self.assertEqual(
            parse_yaml_subset("k: |-2\n   a\n")["k"], " a")
        cfg = parse_yaml_subset("a: &x |\n  text\nb: *x\n")
        self.assertEqual(cfg, {"a": "text\n", "b": "text\n"})

    def test_block_in_list_and_nested(self):
        cfg = parse_yaml_subset(
            "items:\n  - name: a\n    script: |\n      #!/bin/sh\n"
            "      echo hi # there\n  - name: b\n")
        self.assertEqual(cfg["items"][0]["script"],
                         "#!/bin/sh\necho hi # there\n")
        self.assertEqual(cfg["items"][1], {"name": "b"})

    def test_dedent_below_block_indent_rejected(self):
        with self.assertRaises(ValueError):
            parse_yaml_subset("key: |\n    deep\n  shallow\n")

    def test_eof_without_final_newline(self):
        self.assertEqual(parse_yaml_subset("key: |\n  a")["key"], "a")


class YamlCommentQuoteTest(unittest.TestCase):
    def test_apostrophe_in_plain_scalar(self):
        cfg = parse_yaml_subset("name: it's fine # comment\nother: 1\n")
        self.assertEqual(cfg, {"name": "it's fine", "other": 1})
        cfg = parse_yaml_subset("name: dogs' toys # comment\n")
        self.assertEqual(cfg["name"], "dogs' toys")

    def test_quote_in_plain_scalar(self):
        cfg = parse_yaml_subset('name: say "hi # comment\nother: 1\n')
        self.assertEqual(cfg["name"], 'say "hi')

    def test_escaped_quote_and_doubled_single(self):
        cfg = parse_yaml_subset(
            'name: "a \\" # not comment" # comment\nother: 1\n')
        self.assertEqual(cfg["name"], 'a " # not comment')
        cfg = parse_yaml_subset(
            "name: 'it''s # not comment' # comment\n")
        self.assertEqual(cfg["name"], "it's # not comment")

    def test_flow_quotes(self):
        cfg = parse_yaml_subset('a: ["x\\" , y", z] # comment\n')
        self.assertEqual(cfg["a"], ['x" , y', "z"])
        cfg = parse_yaml_subset("a: [it's, \"x # y\"] # comment\n")
        self.assertEqual(cfg["a"], ["it's", "x # y"])


class YamlDivergenceTest(unittest.TestCase):
    def test_flow_mapping_entries_not_dropped(self):
        self.assertEqual(parse_yaml_subset("a: {x: 1, y}\n"),
                         {"a": {"x": 1, "y": None}})
        self.assertEqual(parse_yaml_subset("a: {x:}\n"),
                         {"a": {"x": None}})
        self.assertEqual(parse_yaml_subset("a: {x:1}\n"),
                         {"a": {"x:1": None}})
        self.assertEqual(parse_yaml_subset("a: [x: 1]\n"),
                         {"a": [{"x": 1}]})

    def test_bom_and_document_markers(self):
        self.assertEqual(parse_yaml_subset("\ufeffa: 1\n"), {"a": 1})
        self.assertEqual(parse_yaml_subset("--- {a: 1}\n"), {"a": 1})
        self.assertEqual(parse_yaml_subset("--- hello\n"), "hello")
        self.assertEqual(parse_yaml_subset("a: 1\n...\n# end\n"),
                         {"a": 1})
        with self.assertRaises(ValueError):
            parse_yaml_subset("a: 1\n...\n---\nb: 2\n")
        with self.assertRaises(ValueError):
            parse_yaml_subset("a: 1\n--- b: 2\n")

    def test_colon_bearing_plain_key(self):
        self.assertEqual(parse_yaml_subset("a:b: 1\n"), {"a:b": 1})
        self.assertEqual(parse_yaml_subset('"a\\"b": 1\n'),
                         {'a"b': 1})

    def test_explicit_rejects(self):
        bad = [
            "a: b: c\n",                 # second mapping value
            "a: foo:\n",                 # plain scalar ending ':'
            "a: %YAML\n",                # directive indicator
            "a: @foo\n",                 # reserved indicator
            "a:\n\tb: 1\n",              # tab indentation
            "a: yes\n",                  # YAML 1.1 bool (typed in core)
            "allow-lan: on\n",
            "a: {x: 1,, y: 2}\n",        # empty flow entry
            "a: [1,,3]\n",
            "a: {: 1}\n",                # empty flow key
            "a:\n  <<: foo\n",           # merge of non-mapping
            "a:\n  <<: [foo]\n",
            "&k a: 1\n",                 # anchored key
            "x: &k name\na:\n  *k : 1\n",  # alias key
            "? complex\n",               # explicit key
            "a: & foo\n",                # malformed anchor
            "a: &x.y 1\n",               # anchor name Go rejects
            "a: *foo bar\n",             # alias plus junk
            'a: "unterminated\n',        # unterminated quote
            "a: [1, 2\n",                # unterminated flow
            'a: "\\q"\n',                # unknown escape
            "%YAML 1.2\n---\na: 1\n",    # directive
        ]
        for text in bad:
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    parse_yaml_subset(text)

    def test_bool_words_quoted_or_keys_are_fine(self):
        self.assertEqual(parse_yaml_subset("a: 'yes'\nb: \"on\"\n"),
                         {"a": "yes", "b": "on"})
        self.assertEqual(parse_yaml_subset("yes: 1\non: 2\n"),
                         {"yes": 1, "on": 2})
        # Single-letter y/n stay strings (documented residual).
        self.assertEqual(parse_yaml_subset("name: n\n"), {"name": "n"})

    def test_yaml_v3_typing_residuals(self):
        # Go yaml.v3 generic decoding: no base-60, timestamps are
        # strings, legacy + 0o octal both decode.
        cfg = parse_yaml_subset("a: 1:20\nb: 2026-01-01\nc: 0123\nd: 0o17\n")
        self.assertEqual(cfg, {"a": "1:20", "b": "2026-01-01",
                               "c": 83, "d": 15})

    def test_unresolved_alias_documented_leniency(self):
        self.assertEqual(parse_yaml_subset("a: *nope\n"), {"a": "*nope"})


def _findings(cfg, core="auto"):
    return {(f.code, f.severity) for f in audit_config(cfg, core)}


class SeverityConsistencyTest(unittest.TestCase):
    def test_tls_insecure_error_every_core(self):
        singbox = {"outbounds": [{"type": "trojan", "tag": "p",
                                  "server": "example.com",
                                  "server_port": 443,
                                  "password": "x" * 20,
                                  "tls": {"enabled": True,
                                          "insecure": True}}]}
        self.assertIn(("outbound/tls-insecure", Severity.ERROR),
                      _findings(singbox, "sing-box"))
        xray = {"outbounds": [{"protocol": "trojan", "tag": "p",
                               "settings": {"servers": [{
                                   "address": "example.com", "port": 443,
                                   "password": "x" * 20}]},
                               "streamSettings": {
                                   "security": "tls",
                                   "tlsSettings": {
                                       "allowInsecure": True}}}]}
        self.assertIn(("xray/tls-allow-insecure", Severity.ERROR),
                      _findings(xray, "xray"))
        mihomo = {"proxies": [{"name": "p", "type": "trojan",
                               "server": "example.com", "port": 443,
                               "password": "x" * 20,
                               "skip-cert-verify": True}]}
        self.assertIn(("mihomo/proxy-skip-cert-verify", Severity.ERROR),
                      _findings(mihomo, "mihomo"))

    def test_tls_insecure_pinned_is_info(self):
        singbox = {"outbounds": [{"type": "trojan", "tag": "p",
                                  "server": "example.com",
                                  "server_port": 443,
                                  "password": "x" * 20,
                                  "tls": {"enabled": True,
                                          "insecure": True,
                                          "certificate_public_key_sha256":
                                              ["a" * 44]}}]}
        found = _findings(singbox, "sing-box")
        self.assertIn(("outbound/tls-insecure-pinned", Severity.INFO),
                      found)
        self.assertNotIn(("outbound/tls-insecure", Severity.ERROR),
                         found)
        xray = {"outbounds": [{"protocol": "trojan", "tag": "p",
                               "settings": {"servers": [{
                                   "address": "example.com", "port": 443,
                                   "password": "x" * 20}]},
                               "streamSettings": {
                                   "security": "tls",
                                   "tlsSettings": {
                                       "allowInsecure": True,
                                       "pinnedPeerCertSha256":
                                           "ab" * 32}}}]}
        found = _findings(xray, "xray")
        self.assertIn(("xray/tls-allow-insecure-pinned", Severity.INFO),
                      found)
        mihomo = {"proxies": [{"name": "p", "type": "trojan",
                               "server": "example.com", "port": 443,
                               "password": "x" * 20,
                               "skip-cert-verify": True,
                               "fingerprint": "ab" * 32}]}
        self.assertIn(
            ("mihomo/proxy-skip-cert-verify-pinned", Severity.INFO),
            _findings(mihomo, "mihomo"))

    def test_singbox_server_side_insecure_own_code(self):
        cfg = {"inbounds": [{"type": "trojan", "tag": "in",
                             "listen": "127.0.0.1", "listen_port": 443,
                             "users": [{"password": "x" * 20}],
                             "tls": {"enabled": True,
                                     "insecure": True}}],
               "outbounds": [{"type": "direct", "tag": "direct"}]}
        found = _findings(cfg, "sing-box")
        self.assertIn(("inbound/tls-insecure", Severity.WARN), found)
        self.assertNotIn(("outbound/tls-insecure", Severity.WARN),
                         found)

    def test_singbox_dns_client_insecure_is_error(self):
        cfg = {"dns": {"servers": [{"type": "https", "tag": "d",
                                    "server": "1.1.1.1",
                                    "tls": {"insecure": True}}],
                       "final": "d"},
               "outbounds": [{"type": "direct", "tag": "direct"}]}
        self.assertIn(("outbound/tls-insecure", Severity.ERROR),
                      _findings(cfg, "sing-box"))

    def test_unknown_protocol_warn_closed_enum_error(self):
        # v0.60.0 kernel measurement: Xray 26.11.9 and V2Ray 5.53.0
        # both reject an unknown protocol at startup, so this is an
        # error now (was warn on future-proofing grounds).
        xray = {"outbounds": [{"protocol": "future-proto", "tag": "p"}]}
        self.assertIn(("xray/outbound-protocol-unknown", Severity.ERROR),
                      _findings(xray, "xray"))
        singbox = {"outbounds": [{"type": "future-type", "tag": "p"}]}
        self.assertIn(("outbound/unknown-type", Severity.WARN),
                      _findings(singbox, "sing-box"))

    def test_one_code_one_severity_emit_scan(self):
        # AST scan: literal Severity.X + code-string emit sites must
        # agree with each other and with the registry.
        from ai_proxy_doctor.present import SEVERITIES
        found = {}
        for path in (ROOT / "src" / "ai_proxy_doctor").glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                sevs = [a.attr.lower() for a in node.args
                        if isinstance(a, ast.Attribute)
                        and isinstance(a.value, ast.Name)
                        and a.value.id == "Severity"]
                codes = [a.value for a in node.args
                         if isinstance(a, ast.Constant)
                         and isinstance(a.value, str)
                         and "/" in a.value
                         and a.value in SEVERITIES]
                if not sevs:
                    continue
                for code in codes:
                    found.setdefault(code, set()).update(sevs)
        multi = {c: s for c, s in found.items() if len(s) > 1}
        self.assertEqual(multi, {})
        mismatch = {c: (s, SEVERITIES[c]) for c, s in found.items()
                    if SEVERITIES[c] not in s}
        self.assertEqual(mismatch, {})


class EvidenceGradeTest(unittest.TestCase):
    def test_every_hardening_code_graded(self):
        from ai_proxy_doctor.hardening import DEFS, EVIDENCE_GRADES
        self.assertEqual(set(EVIDENCE_GRADES), set(DEFS))
        self.assertTrue(all(g in "ABCD"
                            for g in EVIDENCE_GRADES.values()))
        # Apple guidance is observational, never official.
        for code in DEFS:
            if "apple" in code and "tun-exclude" not in code:
                # Split-routing guidance is observational; the TUN
                # exclusion conflict is deterministic config
                # semantics (B).
                self.assertEqual(EVIDENCE_GRADES[code], "C", code)

    def test_agent_json_surfaces_grade(self):
        cfg = {"inbounds": [{"type": "tun", "tag": "tun-in",
                             "address": ["172.19.0.1/30"],
                             "auto_route": True}],
               "outbounds": [{"type": "direct", "tag": "direct"}],
               "route": {"final": "direct"}}
        findings = audit_config(cfg, "sing-box")
        payload = agent_payload("x.json", findings, ok=True)
        graded = [f for f in payload["findings"]
                  if f["code"].startswith(("leak/", "robust/"))]
        self.assertTrue(graded)
        for item in payload["findings"]:
            self.assertIn("evidence_grade", item)
        for item in graded:
            self.assertIn(item["evidence_grade"], "ABCD")
        for action in payload["summary"]["next_actions"]:
            self.assertIn("evidence_grade", action)

    def test_finding_to_dict_grade(self):
        cfg = {"inbounds": [{"type": "tun", "tag": "tun-in",
                             "address": ["172.19.0.1/30"],
                             "auto_route": True}],
               "outbounds": [{"type": "direct", "tag": "direct"}]}
        for finding in audit_config(cfg, "sing-box"):
            self.assertIn("evidence_grade", finding.to_dict())
            if finding.code.startswith("leak/"):
                self.assertIn(finding.evidence_grade, "ABCD")


if __name__ == "__main__":
    unittest.main()
