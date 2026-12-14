"""Live privacy disclosure must match what live actually sends.

Audit 2026-12-15 H5/L3: README and live-verification.md named stale
endpoints (ipify, baidu/google) while the code defaults are Cloudflare
trace + gov.cn/wikipedia; the binary disclosure named the first
candidate instead of --core-binary; DoH display dropped the query
string; egress display leaked token-in-path.
"""
import pathlib
import unittest

from ai_proxy_doctor import live

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ["README.md", "README.zh-CN.md", "docs/live-verification.md",
        "docs/LIVE-PRIVACY.md", "AGENTS.md"]


class DocsEndpointsTest(unittest.TestCase):
    def test_no_stale_default_endpoints_in_docs(self):
        for name in DOCS:
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertNotIn("default `www.baidu.com`", text, name)
            self.assertNotIn("default `www.google.com`", text, name)
            self.assertNotIn("default endpoint `https://api.ipify.org",
                             text, name)

    def test_docs_name_code_defaults(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(live.DEFAULT_EGRESS_URL, readme)
        self.assertIn(live.DEFAULT_CN_DOMAIN, readme)
        self.assertIn(live.DEFAULT_FOREIGN_DOMAIN, readme)
        doc = (ROOT / "docs/live-verification.md").read_text(encoding="utf-8")
        self.assertIn(live.DEFAULT_EGRESS_URL, doc)
        self.assertIn(live.DEFAULT_CN_DOMAIN, doc)
        self.assertIn(live.DEFAULT_FOREIGN_DOMAIN, doc)


class DisclosureMatchesCodeTest(unittest.TestCase):
    def _plan(self, **kw):
        options = live.LiveOptions(egress=True, **kw)
        return live.build_plan({}, "sing-box", "config.json", "config.json", options)

    def test_disclosure_names_actual_endpoints_and_domains(self):
        text = "\n".join(self._plan().disclosure)
        self.assertIn(live.DEFAULT_EGRESS_URL, text)
        self.assertIn("cloudflare.com/cdn-cgi/trace", text)
        for url in live.REFERENCE_DOH_URLS:
            host = url.split("/")[2]
            self.assertIn(host, text)
        self.assertIn(live.DEFAULT_FOREIGN_DOMAIN, text)

    def test_disclosure_names_core_binary_override(self):
        text = "\n".join(self._plan(core_binary="/opt/my/sing-box").disclosure)
        self.assertIn("/opt/my/sing-box", text)
        self.assertIn("--core-binary", text)

    def test_doh_display_discloses_query_presence_redacted(self):
        ep = live.DohEndpoint(url="https://dns.example/dns-query?token=SECRET")
        self.assertIn("query", ep.display)
        self.assertNotIn("SECRET", ep.display)

    def test_egress_display_redacts_token_path(self):
        shown = live._display_url("https://example.com/SECRETTOKEN/trace")
        self.assertNotIn("SECRETTOKEN", shown)
        self.assertEqual(
            live._display_url(live.DEFAULT_EGRESS_URL),
            live.DEFAULT_EGRESS_URL)


if __name__ == "__main__":
    unittest.main()
