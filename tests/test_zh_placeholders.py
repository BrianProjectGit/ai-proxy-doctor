"""Chinese rendering must never contain literal {detail}/{value}
placeholders (audit 2026-12-15: 1,482/2,849 codes, 52%)."""
import re
import unittest

from ai_proxy_doctor.checks import Finding, Severity, audit_config
from ai_proxy_doctor.cli import _localized, agent_payload
from ai_proxy_doctor.mcp_server import _catalog
from ai_proxy_doctor.present import TITLES, ZH, render_zh

PLACEHOLDER = re.compile(r"\{[a-z_]+\}")


class ZhPlaceholderTest(unittest.TestCase):
    def test_every_code_renders_zh_without_placeholder(self):
        for code in TITLES:
            rendered = render_zh(code)
            self.assertIsNotNone(rendered, code)
            for part in rendered:
                self.assertIsNone(PLACEHOLDER.search(part),
                                  f"{code}: {part}")
                self.assertTrue(part.strip(), code)

    def test_every_code_localized_without_placeholder(self):
        for code in TITLES:
            finding = Finding(Severity.WARN, code, "problem", hint="fix")
            for lang in ("en", "zh"):
                # example may legitimately show URL templates
                for part in _localized(finding, lang)[:3]:
                    self.assertIsNone(PLACEHOLDER.search(part),
                                      f"{code} {lang}: {part}")

    def test_mcp_catalog_no_placeholders(self):
        for code, entry in _catalog().items():
            for lang in ("en", "zh"):
                for field_name in ("title", "problem", "fix"):
                    self.assertIsNone(
                        PLACEHOLDER.search(entry[lang][field_name]),
                        f"{code} {lang} {field_name}")

    def test_concrete_value_substituted(self):
        cfg = {"mixed-port": "7890", "proxies": [], "proxy-groups": [],
               "rules": ["MATCH,DIRECT"]}
        payload = agent_payload("c.yaml", audit_config(cfg, core="mihomo"),
                                False, lang="zh")
        blob = str(payload)
        self.assertIsNone(PLACEHOLDER.search(blob))
        self.assertIn("mixed-port", blob)

    def test_detail_substituted_in_zh(self):
        rendered = render_zh("mihomo/reality-mlkem-not-enabled",
                             detail="节点「JP-01」。")
        self.assertIn("JP-01", rendered[1])


if __name__ == "__main__":
    unittest.main()
