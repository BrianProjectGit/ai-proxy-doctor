import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from ai_proxy_doctor.cli import agent_payload, main
from ai_proxy_doctor.clients import (
    CLIENTS, audit_client, client_guidance, normalize_platform,
    render_guide,
)
from ai_proxy_doctor.generate import generate_and_verify, parse_link

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
LINK = ("vless://11111111-2222-3333-4444-555555555555@example.com:443"
        "?security=reality&sni=www.sony.jp"
        "&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "&sid=0123456789abcdef&flow=xtls-rprx-vision#node")


def codes(findings):
    return {f.code for f in findings}


class RegistryTest(unittest.TestCase):
    def test_matrix_coverage(self):
        self.assertGreaterEqual(len(CLIENTS), 42)
        combos = sum(len(c.platforms) for c in CLIENTS.values())
        self.assertGreaterEqual(combos, 99)
        platforms = {p for c in CLIENTS.values() for p in c.platforms}
        self.assertEqual(platforms, {"ios", "android", "windows",
                                     "macos", "linux", "router"})
        for c in CLIENTS.values():
            self.assertTrue(c.settings, c.name)
            for s in c.settings:
                self.assertTrue(s.name_zh and s.expect_zh and s.why_zh)

    def test_normalize_platform(self):
        self.assertEqual(normalize_platform("desktop"), "windows")
        self.assertEqual(normalize_platform("OpenWrt"), "router")
        self.assertIsNone(normalize_platform("plan9"))
        self.assertIsNone(normalize_platform(None))


class AuditClientTest(unittest.TestCase):
    def test_ios_process_rules_and_clash_api(self):
        cfg = {"inbounds": [{"type": "tun", "strict_route": True,
                             "platform": {"http_proxy": {"enabled": True}}}],
               "route": {"rules": [{"process_name": ["curl"],
                                    "outbound": "proxy"}]},
               "experimental": {"clash_api": {"external_controller":
                                              "127.0.0.1:9090"}}}
        got = codes(audit_client(cfg, "sing-box", "ios", "sing-box-mt"))
        self.assertIn("client/ios-process-rules", got)
        self.assertIn("client/ios-clash-api", got)
        self.assertIn("client/ios-system-http-proxy", got)
        self.assertIn("client/ios-strict-route", got)
        self.assertIn("client/settings-reminder", got)

    def test_mismatch_and_unknown_client(self):
        got = codes(audit_client({}, "mihomo", "ios", "clash-verge"))
        self.assertIn("client/platform-mismatch", got)
        got = codes(audit_client({}, "sing-box", "ios", "nope"))
        self.assertEqual(got, {"client/platform-mismatch"})
        got = codes(audit_client({}, "mihomo", "ios", "sing-box-mt"))
        self.assertIn("client/core-mismatch", got)

    def test_no_platform_no_client_no_findings(self):
        self.assertEqual(audit_client({}, "sing-box"), [])

    def test_desktop_and_router(self):
        cfg = {"inbounds": [{"type": "mixed", "listen": "0.0.0.0"}],
               "route": {"rules": []}}
        got = codes(audit_client(cfg, "sing-box", "windows",
                                 "clash-verge"))
        self.assertIn("client/desktop-no-tun", got)
        self.assertIn("client/desktop-listen-lan", got)
        got = codes(audit_client(cfg, "sing-box", "router", "openwrt"))
        self.assertIn("client/router-no-dns-hijack", got)

    def test_never_crashes_on_garbage(self):
        for cfg in (None, [], "x", 42, {"inbounds": "x",
                                       "route": {"rules": [None, 1]}}):
            audit_client(cfg, "sing-box", "ios", "sing-box-mt")
            audit_client(cfg, "mihomo", "router", "openwrt")


class GuideTest(unittest.TestCase):
    def test_guide_zh_ios(self):
        cfg = json.loads((EXAMPLES / "good-config.json").read_text(encoding="utf-8"))
        text = render_guide(cfg, "sing-box", "ios", "sing-box-mt", "zh")
        for needle in ("配置配套设置指南", "强制路由", "APNs",
                       "验证", "症状", "live"):
            self.assertIn(needle, text)

    def test_guide_en_desktop(self):
        text = render_guide(None, "mihomo", "windows", "clash-verge",
                            "en")
        for needle in ("Companion setup guide", "TUN mode",
                       "Service mode", "Verify", "Symptom"):
            self.assertIn(needle, text)

    def test_guidance_structured(self):
        g = client_guidance("ios", "sing-box-mt", "zh")
        self.assertTrue(any(x["key"] == "enforce-routes" for x in g))
        self.assertTrue(any(x["scope"] == "server" for x in g))
        for x in g:
            self.assertIn(x["evidence"],
                          ("official", "community", "inferred"))


class CliIntegrationTest(unittest.TestCase):
    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_check_platform_client_agent(self):
        code, out, _ = self.run_main(
            "--format", "agent", "--platform", "ios",
            "--client", "sing-box-mt",
            str(EXAMPLES / "good-config.json"))
        payload = json.loads(out)
        self.assertEqual(payload["platform"], "ios")
        self.assertEqual(payload["client"], "sing-box-mt")
        self.assertTrue(payload["client_guidance"])
        self.assertTrue(any(f["code"].startswith("client/")
                            for f in payload["findings"]))

    def test_guide_subcommand(self):
        code, out, _ = self.run_main(
            "guide", "--platform", "ios", "--client", "sing-box-mt",
            "--lang", "zh", str(EXAMPLES / "good-config.json"))
        self.assertEqual(code, 0)
        self.assertIn("配置配套设置指南", out)

    def test_agent_payload_additive_only_with_platform(self):
        plain = agent_payload("x", [], ok=True)
        self.assertNotIn("client_guidance", plain)
        rich = agent_payload("x", [], ok=True, platform="ios",
                             client="sing-box-mt")
        self.assertIn("client_guidance", rich)


class GeneratorClientTest(unittest.TestCase):
    def test_generate_ios_client_and_router(self):
        nodes = [parse_link(LINK)]
        for platform, client in (("ios", "sing-box-mt"),
                                 ("windows", "clash-verge"),
                                 ("router", "openwrt"),
                                 ("android", "nekobox")):
            text, findings = generate_and_verify(
                nodes, "sing-box", "split", platform, client)
            self.assertTrue(text)
            self.assertFalse(any(f.severity.value == "error"
                                 for f in findings))


if __name__ == "__main__":
    unittest.main()


class VersionedKbTest(unittest.TestCase):
    def test_kb_stale_and_deprecated(self):
        cfg = {"dns": {"independent_cache": True}}
        got = codes(audit_client(cfg, "sing-box", "ios",
                                 "sing-box-mt", "1.15"))
        self.assertIn("client/kb-stale", got)
        self.assertIn("client/deprecated-setting", got)
        got = codes(audit_client(cfg, "sing-box", "ios",
                                 "sing-box-mt", "1.13"))
        self.assertNotIn("client/kb-stale", got)
        self.assertNotIn("client/deprecated-setting", got)

    def test_release_feeds_and_version_compare(self):
        from ai_proxy_doctor.clients import RELEASE_FEEDS, version_newer
        self.assertIn("sing-box", RELEASE_FEEDS)
        self.assertTrue(version_newer("1.14.1", "1.14"))
        self.assertFalse(version_newer("v1.14", "1.14.0"))


class ExplicitDefaultsTest(unittest.TestCase):
    def test_implicit_defaults_flagged(self):
        got = codes(audit_client({"dns": {}, "route": {}},
                                 "sing-box", "ios", "sing-box-mt"))
        self.assertIn("client/implicit-defaults", got)

    def test_generated_config_explicit(self):
        nodes = [parse_link(LINK)]
        text, findings = generate_and_verify(
            nodes, "sing-box", "split", "ios", "sing-box-mt")
        self.assertNotIn("client/implicit-defaults", codes(findings))
        self.assertIn('"store_dns": true', text)


class AllCombosGuideTest(unittest.TestCase):
    def test_every_combo_guide_generates(self):
        count = 0
        for c in CLIENTS.values():
            self.assertTrue(c.docs, c.name)
            for plat in c.platforms:
                count += 1
                text = render_guide(None, c.cores[0], plat, c.name, "zh")
                self.assertIn("配置配套设置指南", text)
                g = client_guidance(plat, c.name, "en")
                self.assertTrue(g, (c.name, plat))
        self.assertGreaterEqual(count, 99)
