"""Secret redaction + terminal-escape sanitization (audit H3/M3/M4)."""
import json
import unittest

from ai_proxy_doctor.checks import Finding, Severity, audit_config, sanitize_text
from ai_proxy_doctor.cli import agent_payload
from ai_proxy_doctor.cores import parse_wireguard_ini
from ai_proxy_doctor.explain import explain_config
from ai_proxy_doctor.fix import fix_text
from ai_proxy_doctor.live import redact_output

ESC = "\x1b[31mEVIL\x1b[0m"
SECRET = "supersecretpassword123"


class SanitizeTest(unittest.TestCase):
    def test_control_chars_stripped(self):
        self.assertNotIn("\x1b", sanitize_text(f"tag {ESC}"))
        self.assertNotIn("\x07", sanitize_text("a\x07b"))
        self.assertIn("EVIL", sanitize_text(ESC))

    def test_url_credentials_and_query_redacted(self):
        out = sanitize_text(
            f"https://user:{SECRET}@example.com/x?token={SECRET}")
        self.assertNotIn(SECRET, out)

    def test_length_capped(self):
        out = sanitize_text("word " * 20000)
        self.assertLess(len(out), 1600)
        self.assertIn("truncated", out)

    def test_finding_sanitized_centrally(self):
        f = Finding(Severity.ERROR, "x/y", f"bad {ESC} password={SECRET}",
                    path=f"a{ESC}", hint=f"token: {SECRET}")
        for text in (f.message, f.path, f.hint):
            self.assertNotIn("\x1b", text)
            self.assertNotIn(SECRET, text)


class AuditRedactionTest(unittest.TestCase):
    def test_malformed_uuid_not_echoed(self):
        cfg = {"outbounds": [{"type": "vless", "tag": f"p{ESC}",
                              "server": "1.2.3.4", "server_port": 443,
                              "uuid": SECRET + "x" * 5000}]}
        blob = json.dumps(agent_payload("c.json", audit_config(cfg), False))
        self.assertNotIn(SECRET, blob)
        self.assertNotIn("\x1b", blob)
        self.assertLess(len(blob), 20000)

    def test_rule_set_url_token_redacted(self):
        cfg = {"route": {"rule_set": [{
            "type": "remote", "tag": "rs", "format": "binary",
            "url": f"http://example.com/rs.json?token={SECRET}"}]}}
        blob = json.dumps(agent_payload("c.json", audit_config(cfg), False))
        self.assertNotIn(SECRET, blob)

    def test_wireguard_malformed_line_not_echoed(self):
        with self.assertRaises(ValueError) as ctx:
            parse_wireguard_ini(f"[Interface]\nPrivateKey {SECRET}\n")
        self.assertNotIn(SECRET, str(ctx.exception))

    def test_explain_dns_url_redacted(self):
        cfg = {"dns": {"servers": [{
            "tag": "d", "address": f"https://user:{SECRET}@dns.example/dns-query?token={SECRET}"}]},
            "outbounds": [{"type": "direct", "tag": "direct"}]}
        self.assertNotIn(SECRET, explain_config(cfg))


class DiffAndLiveRedactionTest(unittest.TestCase):
    def test_fix_diff_context_secret_redacted(self):
        text = json.dumps({
            "dns": {"servers": [{"tag": "d", "type": "udp",
                                 "server": "8.8.8.8"}],
                    "final": "d"},
            "outbounds": [{"type": "direct", "tag": "direct"},
                          {"type": "trojan", "tag": "p",
                           "server": "1.2.3.4", "server_port": 443,
                           "password": SECRET}]}, indent=2)
        result = fix_text(text)
        if result.diff():
            self.assertNotIn(SECRET, result.diff())

    def test_live_redact_quoted_json_secrets(self):
        out = redact_output(
            '{"secret": "hunter2secret", "private_key": "abc-def_'
            + "x" * 40 + '", "password": "two words"}')
        self.assertNotIn("hunter2secret", out)
        self.assertNotIn("two words", out)
        self.assertNotIn("abc-def_", out)


if __name__ == "__main__":
    unittest.main()
