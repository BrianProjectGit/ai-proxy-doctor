"""Native iOS client engines: Surge/Loon/Shadowrocket/Stash/Egern."""
import unittest
from pathlib import Path

from ai_proxy_doctor.checks import audit_config
from ai_proxy_doctor.cli import parse_config_text as load_config
from ai_proxy_doctor.cores import parse_yaml_subset
from ai_proxy_doctor.generate import (Node, generate_and_verify)
from ai_proxy_doctor.native_clients import (
    CLIENT_CHECK_DEFS, LOON_LIST_AUDIT, SHADOWROCKET_LIST_AUDIT,
    STASH_LIST_AUDIT, SURGE_LIST_AUDIT, audit_client,
    looks_like_egern, looks_like_ini_client, parse_ini_client)

ROOT = Path(__file__).resolve().parent.parent
LINK_NODE = Node(protocol="vless", server="203.0.113.5", port=443,
                 name="Tokyo",
                 uuid="00000000-0000-4000-8000-000000000000",
                 flow="xtls-rprx-vision", security="reality",
                 sni="www.sony.jp",
                 reality_public_key="A" * 43,
                 reality_short_id="0123abcd")


def codes(findings):
    return {f.code for f in findings}


class TestDetection(unittest.TestCase):
    def test_ini_discrimination(self):
        for client in ("surge", "loon", "shadowrocket"):
            text = (ROOT / f"examples/{client}-good.conf").read_text(encoding="utf-8")
            self.assertEqual(looks_like_ini_client(text), client)
            _cfg, err, core = load_config(text, "auto", "x")
            self.assertIsNone(err)
            self.assertEqual(core, client)

    def test_egern_detection_and_stash_forced(self):
        text = (ROOT / "examples/egern-good.yaml").read_text(encoding="utf-8")
        self.assertTrue(looks_like_egern(parse_yaml_subset(text)))
        _cfg, err, core = load_config(text, "auto", "x")
        self.assertEqual((err, core), (None, "egern"))
        stash = (ROOT / "examples/stash-good.yaml").read_text(encoding="utf-8")
        _cfg, err, core = load_config(stash, "stash", "x")
        self.assertEqual((err, core), (None, "stash"))


class TestExamples(unittest.TestCase):
    def test_good_examples_clean(self):
        for client, ext in (("surge", "conf"), ("loon", "conf"),
                            ("shadowrocket", "conf"),
                            ("stash", "yaml"), ("egern", "yaml")):
            text = (ROOT / f"examples/{client}-good.{ext}").read_text(encoding="utf-8")
            cfg, err, core = load_config(text, client, "x")
            self.assertIsNone(err, client)
            findings = audit_config(cfg, core=core)
            self.assertEqual(
                [f for f in findings
                 if f.severity.value in ("error", "warn")], [],
                client)

    def test_bad_examples_trigger_tailored_checks(self):
        expected = {
            "surge": {"surge/geosite-unsupported",
                      "surge/remote-list-fragment",
                      "surge/ruleset-lan-resolve",
                      "surge/geoip-resolve-leak",
                      "surge/final-direct"},
            "loon": {"loon/geosite-unsupported",
                     "loon/split-list-half",
                     "loon/ruleset-in-rule",
                     "loon/domain-dns-server-key",
                     "loon/plaintext-dns"},
            "shadowrocket": {"sr/geosite-unsupported",
                             "sr/resolve-variant",
                             "sr/doh-server-key",
                             "sr/fallback-system-dns",
                             "sr/always-ip-address"},
            "stash": {"stash/classical-ip-no-resolve",
                      "stash/mihomo-ism",
                      "stash/provider-type-mihomo",
                      "stash/plaintext-dns",
                      "stash/geosite-bootstrap"},
            "egern": {"egern/geosite-unsupported",
                      "egern/dns-no-catchall",
                      "egern/bootstrap-encrypted",
                      "egern/foreign-key",
                      "egern/include-dependency"},
        }
        for client, want in expected.items():
            ext = "yaml" if client in ("stash", "egern") else "conf"
            text = (ROOT / f"examples/{client}-bad.{ext}").read_text(encoding="utf-8")
            cfg, err, core = load_config(text, client, "x")
            self.assertIsNone(err, client)
            self.assertTrue(want <= codes(audit_config(cfg, core=core)),
                            client)


class TestTailoredSemantics(unittest.TestCase):
    def test_surge_no_resolve_suppresses_leak(self):
        text = ("[General]\nencrypted-dns-server = "
                "https://dns.alidns.com/dns-query\n[Proxy]\n"
                "A = ss, 1.2.3.4, 8388, encrypt-method=aes-128-gcm,"
                " password=x\n[Rule]\n"
                "GEOIP,CN,DIRECT,no-resolve\n"
                "RULE-SET,LAN,DIRECT,no-resolve\nFINAL,Proxy\n")
        found = codes(audit_client(parse_ini_client(text, "surge"),
                                   "surge"))
        self.assertNotIn("surge/geoip-resolve-leak", found)
        self.assertNotIn("surge/ruleset-lan-resolve", found)

    def test_stash_geosite_is_native_not_error(self):
        cfg = {"rules": ["GEOSITE,cn,DIRECT", "MATCH,Proxy"],
               "dns": {"nameserver": ["https://dns.alidns.com/"
                                      "dns-query"]}}
        found = codes(audit_client(cfg, "stash"))
        self.assertIn("stash/geosite-bootstrap", found)
        self.assertNotIn("stash/geosite-unsupported", found)

    def test_egern_no_resolve_inside_rule(self):
        cfg = {"rules": [
            {"geoip": {"match": "CN", "policy": "DIRECT",
                       "no_resolve": True}},
            {"default": {"policy": "Proxy"}}],
            "dns": {"bootstrap": ["223.5.5.5"],
                    "forward": [{"domain_wildcard":
                                 {"match": "*",
                                  "value": "bootstrap"}}]}}
        self.assertNotIn("egern/geoip-resolve-leak",
                         codes(audit_client(cfg, "egern")))

    def test_audit_registries_honest(self):
        # Surge fragment trap + split halves + classical gap.
        self.assertEqual(SURGE_LIST_AUDIT["ChinaMaxNoIP"][:2],
                         (137, 0))
        self.assertEqual(LOON_LIST_AUDIT["ChinaMaxNoIP"][3], 110104)
        self.assertEqual(
            SHADOWROCKET_LIST_AUDIT["ChinaMax"][1], 12557)
        classical = STASH_LIST_AUDIT["ChinaMax_Classical"]
        self.assertGreater(classical[1], classical[2])
        self.assertEqual(
            STASH_LIST_AUDIT["ChinaMax_Classical_No_Resolve"][1],
            STASH_LIST_AUDIT["ChinaMax_Classical_No_Resolve"][2])

    def test_defs_bilingual(self):
        for code, defn in CLIENT_CHECK_DEFS.items():
            self.assertEqual(len(defn), 8, code)
            self.assertTrue(all(defn[i] for i in range(7)), code)


class TestGenerator(unittest.TestCase):
    def test_generate_all_clients_self_verified(self):
        for client in ("surge", "loon", "shadowrocket", "stash",
                       "egern"):
            text, findings = generate_and_verify(
                [LINK_NODE], core=client, profile="anti-leak",
                platform="ios")
            self.assertTrue(text.strip(), client)
            self.assertEqual(
                [f for f in findings
                 if f.severity.value == "error"], [], client)

    def test_generated_lists_are_audited_variants(self):
        text, _ = generate_and_verify([LINK_NODE],
                                      core="shadowrocket",
                                      profile="split",
                                      platform="ios")
        self.assertNotIn("_Resolve.list", text)
        self.assertIn("ChinaMaxNoIP_Domain.list", text)
        text, _ = generate_and_verify([LINK_NODE], core="loon",
                                      profile="split",
                                      platform="ios")
        self.assertIn("ChinaMaxNoIP_Domain.list", text)


if __name__ == "__main__":
    unittest.main()
