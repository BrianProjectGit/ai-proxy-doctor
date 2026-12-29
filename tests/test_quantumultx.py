"""Quantumult X geosite-equivalence + DNS-leak engine tests."""
import pathlib
import unittest

from ai_proxy_doctor import audit_config
from ai_proxy_doctor.cli import parse_config_text
from ai_proxy_doctor.generate import (GenerateError, generate_and_verify,
                                      parse_link)
from ai_proxy_doctor.quantumultx import (GEOSITE_QX_MAP,
                                         QX_LIST_AUDIT,
                                         audit_quantumultx,
                                         looks_like_quantumultx,
                                         parse_quantumultx, qx_list_url)

ROOT = pathlib.Path(__file__).resolve().parent.parent
VLESS = ("vless://123e4567-e89b-12d3-a456-426614174000"
         "@server.example.com:443?security=reality&sni=www.example.com"
         "&pbk=k4Uxez0sjl8bKaZH2Vgi8-WDFshML51QkxKFLWFIONk"
         "&sid=0123456789abcdef&flow=xtls-rprx-vision#Example")


def codes(text):
    return {f.code for f in audit_quantumultx(parse_quantumultx(text))}


class TestDetectParse(unittest.TestCase):
    def test_detect(self):
        self.assertTrue(looks_like_quantumultx(
            "[filter_local]\nfinal, proxy\n"))
        self.assertFalse(looks_like_quantumultx(
            "[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y\n"))
        self.assertFalse(looks_like_quantumultx(
            "[Proxy]\nNode = ss, example.com, 8388\n[Rule]\nFINAL,DIRECT\n"))

    def test_cli_parse_auto(self):
        text = (ROOT / "examples/quantumultx-good.conf").read_text(encoding="utf-8")
        config, error, core = parse_config_text(text, "auto")
        self.assertIsNone(error)
        self.assertEqual(core, "quantumultx")
        findings = audit_config(config, core=core)
        self.assertFalse([f for f in findings
                          if f.severity.value == "error"])


class TestLeakChecks(unittest.TestCase):
    def test_good_example_zero_error_zero_warn(self):
        text = (ROOT / "examples/quantumultx-good.conf").read_text(encoding="utf-8")
        findings = audit_quantumultx(parse_quantumultx(text))
        self.assertFalse([f for f in findings
                          if f.severity.value in ("error", "warn")])

    def test_bad_example_triggers(self):
        text = (ROOT / "examples/quantumultx-bad.conf").read_text(encoding="utf-8")
        got = codes(text)
        for code in ("qx/geosite-unsupported", "qx/geoip-dns-leak",
                     "qx/filter-region-dns-leak", "qx/remote-ip-rules",
                     "qx/doh-syntax-error", "qx/no-system-missing",
                     "qx/plaintext-dns", "qx/dns-exclusion-overbroad",
                     "qx/final-direct", "qx/tls-verification-off",
                     "qx/fallback-udp-direct"):
            self.assertIn(code, got)

    def test_catchall_suppresses_geoip_leak(self):
        text = ("[dns]\nno-system\ndoh-server = https://dns.example/dns-query\n"
                "[server_local]\ntrojan=a.example.com:443, password=x, tag=N\n"
                "[filter_local]\ngeoip, cn, direct\n"
                "host-keyword, ., proxy\nfinal, proxy\n")
        got = codes(text)
        self.assertNotIn("qx/geoip-dns-leak", got)
        self.assertIn("qx/ip-rules-with-catchall", got)

    def test_catchall_shadows_and_direct(self):
        text = ("[server_local]\ntrojan=a.example.com:443, password=x, tag=N\n"
                "[filter_local]\nhost-keyword, ., direct\n"
                "host-suffix, example.cn, direct\nfinal, proxy\n")
        got = codes(text)
        self.assertIn("qx/catchall-shadows-rules", got)
        self.assertIn("qx/catchall-direct", got)

    def test_doh_suppresses_no_system(self):
        text = ("[dns]\ndoh-server = https://dns.alidns.com/dns-query\n"
                "[server_local]\ntrojan=a.example.com:443, password=x, tag=N\n"
                "[filter_local]\nhost-keyword, ., proxy\nfinal, proxy\n")
        got = codes(text)
        self.assertNotIn("qx/no-system-missing", got)
        self.assertNotIn("qx/plaintext-dns", got)

    def test_policy_undefined_and_no_servers(self):
        text = "[filter_local]\nhost-suffix, example.com, Missing\nfinal, proxy\n"
        got = codes(text)
        self.assertIn("qx/policy-undefined", got)
        self.assertIn("qx/no-servers", got)

    def test_fuzz_never_crashes(self):
        for text in ("", "[filter_local]\n,,,\n[", "\x00\xff[general]\n=",
                     "[dns]\nserver =\n[filter_remote]\nhttp://x, enabled="):
            audit_quantumultx(parse_quantumultx(text))


class TestGenerate(unittest.TestCase):
    def test_generate_split_self_verifies(self):
        text, findings = generate_and_verify(
            [parse_link(VLESS)], core="quantumultx", profile="split",
            platform="ios")
        self.assertFalse([f for f in findings
                          if f.severity.value in ("error", "warn")])
        for needle in ("ChinaMaxNoIP", "host-suffix, apple.com, direct",
                       "host-keyword, ., proxy", "final, proxy",
                       "no-system", "doh-server",
                       "reality-base64-pubkey=", "vless-flow="):
            self.assertIn(needle, text)
        # IP-bearing lists must never be referenced (content audit:
        # Global 119 IP rules, Apple 13; no NoIP variants exist).
        for banned in ("Global/Global.list", "Apple/Apple.list",
                       "Advertising/Advertising.list",
                       "Netflix/Netflix.list",
                       "Telegram/Telegram.list"):
            self.assertNotIn(banned, text)
        active = "\n".join(ln for ln in text.splitlines()
                           if not ln.startswith("#"))
        self.assertNotIn("FILTER_REGION", active)
        self.assertNotIn("geoip", text.split("[filter_local]")[1])

    def test_generate_profiles(self):
        for profile in ("split", "global", "minimal", "acl4ssr",
                        "robust", "anti-leak"):
            _text, findings = generate_and_verify(
                [parse_link(VLESS)], core="quantumultx",
                profile=profile, platform="ios")
            self.assertFalse(
                [f for f in findings
                 if f.severity.value in ("error", "warn")],
                profile)

    def test_generate_rejects_hysteria2(self):
        node = parse_link(
            "hysteria2://pass@server.example.com:443?sni=server.example.com#H")
        with self.assertRaises(GenerateError):
            generate_and_verify([node], core="quantumultx")

    def test_geosite_map_urls(self):
        self.assertEqual(GEOSITE_QX_MAP["geosite:cn"],
                         ("ChinaMaxNoIP", "direct"))
        self.assertTrue(qx_list_url("ChinaMaxNoIP").endswith(
            "/ChinaMaxNoIP/ChinaMaxNoIP.list"))


if __name__ == "__main__":
    unittest.main()


class TestListAudit(unittest.TestCase):
    def test_registry_generator_lists_zero_ip(self):
        for name in ("ChinaMaxNoIP", "Microsoft"):
            self.assertEqual(QX_LIST_AUDIT[name][1], 0, name)
        self.assertEqual(QX_LIST_AUDIT["Global"][1], 119)
        self.assertEqual(QX_LIST_AUDIT["Apple"][1], 13)

    def test_remote_ip_rules_flagged_even_with_catchall(self):
        text = ("[dns]\nno-system\n"
                "doh-server = https://dns.alidns.com/dns-query\n"
                "[server_local]\n"
                "trojan=a.example.com:443, password=<redacted>, tag=T\n"
                "[filter_remote]\n" + qx_list_url("Global") +
                ", tag=Global, force-policy=proxy, enabled=true\n"
                "[filter_local]\nhost-keyword, ., proxy\n"
                "final, proxy\n")
        findings = audit_quantumultx(parse_quantumultx(text))
        hits = [f for f in findings
                if f.code == "qx/remote-ip-rules"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity.value, "warn")
        self.assertIn("119 IP rules", hits[0].detail)

    def test_count_rules_fixture(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "audit_qx_lists", ROOT / "scripts/audit_qx_lists.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        total, ip, _counts = mod.count_rules(
            "# comment\nHOST-SUFFIX,example.com,Global\n"
            "IP-CIDR,1.2.3.0/24,Global\nGEOIP,CN,Global\n\n"
            "USER-AGENT,foo*,Global\n")
        self.assertEqual((total, ip), (4, 2))


class TestExternalAuditFixes(unittest.TestCase):
    """2026-12-15 external audit critique, verified vs official
    sample.conf (crossutility, v1.9.0 build 973)."""

    def test_remote_not_inserted_warns_with_catchall(self):
        text = ("[dns]\nno-system\n"
                "doh-server = https://223.5.5.5/dns-query\n"
                "[server_local]\ntrojan=a.example.com:443, "
                "password=x, tag=N\n[filter_remote]\n"
                + qx_list_url("ChinaMaxNoIP") +
                ", tag=CN, force-policy=direct, enabled=true\n"
                "[filter_local]\nhost-keyword, ., proxy\n"
                "final, proxy\n")
        self.assertIn("qx/remote-not-inserted", codes(text))
        fixed = text.replace("force-policy=direct, enabled",
                             "force-policy=direct, "
                             "inserted-resource=true, enabled")
        self.assertNotIn("qx/remote-not-inserted", codes(fixed))

    def test_dns_bootstrap(self):
        base = ("[server_local]\ntrojan=a.example.com:443, "
                "password=x, tag=N\n[filter_local]\n"
                "host-keyword, ., proxy\nfinal, proxy\n")
        domain_only = ("[dns]\nno-system\n"
                       "doh-server = https://dns.alidns.com/dns-query, "
                       "https://doh.pub/dns-query\n" + base)
        self.assertIn("qx/dns-bootstrap", codes(domain_only))
        ip_form = ("[dns]\nno-system\n"
                   "doh-server = https://223.5.5.5/dns-query, "
                   "https://1.12.12.12/dns-query\n" + base)
        self.assertNotIn("qx/dns-bootstrap", codes(ip_form))
        bound = ("[dns]\nno-system\n"
                 "doh-server = https://dns.alidns.com/dns-query\n"
                 "server = /dns.alidns.com/223.5.5.5\n" + base)
        self.assertNotIn("qx/dns-bootstrap", codes(bound))

    def test_info_tradeoffs(self):
        text = ("[general]\n"
                "server_check_url = http://cp.cloudflare.com/"
                "generate_204\n[dns]\nno-system\n"
                "doh-server = https://223.5.5.5/dns-query\n"
                "server = /*.apple.com/system\n"
                "[server_local]\n"
                "vless=a.example.com:443, method=none, password=x, "
                "obfs=over-tls, obfs-host=www.example.com, "
                "tls-verification=true, "
                "reality-base64-pubkey=abc, udp-relay=true, tag=N\n"
                "[filter_remote]\n"
                "FILTER_LAN, tag=LAN, force-policy=direct, "
                "inserted-resource=true, enabled=true\n"
                "[filter_local]\nip-cidr, 192.168.0.0/16, direct\n"
                "host-keyword, ., proxy\nfinal, proxy\n")
        got = codes(text)
        for code in ("qx/server-check-http",
                     "qx/reality-tls-verification",
                     "qx/no-ipv6-absent", "qx/apple-system-dns",
                     "qx/udp-relay-quic", "qx/filter-lan-redundant"):
            self.assertIn(code, got)

    def test_generated_shape(self):
        text, findings = generate_and_verify(
            [parse_link(VLESS)], core="quantumultx",
            profile="anti-leak", platform="ios")
        self.assertFalse([f for f in findings
                          if f.severity.value in ("error", "warn")])
        for needle in ("inserted-resource=true",
                       "https://223.5.5.5/dns-query",
                       "https://1.12.12.12/dns-query",
                       "server_check_url = https://"):
            self.assertIn(needle, text)
        self.assertNotIn("tls-verification", text)
        self.assertNotIn("no-ipv6", text)  # IPv6 kept by default


class TestFallbackUdpHardening(unittest.TestCase):
    """fallback_udp_policy + IPv6 LAN direct (official sample:
    default reject since v1.0.19, evidence grade B)."""

    BASE = ("[dns]\nno-system\n"
            "doh-server = https://223.5.5.5/dns-query\n"
            "[server_local]\ntrojan=a.example.com:443, "
            "password=<redacted>\n"
            "[filter_local]\nhost-keyword, ., proxy\n"
            "final, proxy\n")

    def test_direct_warns_grade_b(self):
        text = "[general]\nfallback_udp_policy = direct\n" + self.BASE
        hits = [f for f in audit_quantumultx(parse_quantumultx(text))
                if f.code == "qx/fallback-udp-direct"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity.value, "warn")
        self.assertEqual(hits[0].evidence_grade, "B")
        self.assertNotIn("qx/fallback-udp-default", codes(text))

    def test_absent_info_relying_on_default(self):
        hits = [f for f in audit_quantumultx(
            parse_quantumultx(self.BASE))
            if f.code == "qx/fallback-udp-default"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity.value, "info")
        self.assertEqual(hits[0].evidence_grade, "B")

    def test_explicit_reject_silent(self):
        text = "[general]\nfallback_udp_policy = reject\n" + self.BASE
        got = codes(text)
        self.assertNotIn("qx/fallback-udp-direct", got)
        self.assertNotIn("qx/fallback-udp-default", got)

    def test_generated_hardening(self):
        for profile in ("split", "global", "minimal", "acl4ssr",
                        "robust", "anti-leak"):
            text, findings = generate_and_verify(
                [parse_link(VLESS)], core="quantumultx",
                profile=profile, platform="ios")
            self.assertIn("fallback_udp_policy = reject", text,
                          profile)
            for needle in ("ip6-cidr, ::1/128, direct",
                           "ip6-cidr, fe80::/10, direct",
                           "ip6-cidr, fc00::/7, direct"):
                self.assertIn(needle, text, profile)
            got = {f.code for f in findings}
            self.assertNotIn("qx/fallback-udp-direct", got, profile)
            self.assertNotIn("qx/fallback-udp-default", got, profile)
            self.assertFalse(
                [f for f in findings
                 if f.severity.value in ("error", "warn")], profile)
