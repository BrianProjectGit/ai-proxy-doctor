"""Native-client rule-type registry audit (v0.58.0).

QX and mihomo already warned on unknown rule types; Surge / Loon /
Shadowrocket / Stash silently passed typos and cross-client
spellings (MATCH in an INI client, FINAL in Stash). No official
kernel binaries exist for these clients, so the sets come from
documentation only (Surge/Stash official rule-type indexes;
Loon/Shadowrocket generous documented unions, grade B) and the
severity stays warn. Also wires up stash/egern policy-undefined,
which was defined but never emitted.
"""
import unittest
from pathlib import Path

from ai_proxy_doctor.cli import parse_config_text as load_config
from ai_proxy_doctor.checks import audit_config
from ai_proxy_doctor.native_clients import (
    CLIENT_CHECK_DEFS, audit_client, parse_ini_client)

ROOT = Path(__file__).resolve().parent.parent

INI_HEAD = ("[General]\n"
            "encrypted-dns-server = https://223.5.5.5/dns-query\n"
            "doh-server = https://223.5.5.5/dns-query\n"
            "dns-server = https://223.5.5.5/dns-query\n"
            "real-ip = *.apple.com\n"
            "[Proxy]\nA = ss, 1.2.3.4, 8388\n"
            "[Proxy Group]\nProxy = select, A\n[Rule]\n")


def codes(findings):
    return [f.code for f in findings]


class TestUnknownRuleType(unittest.TestCase):
    def test_ini_typo_and_foreign_catchall(self):
        for client, prefix in (("surge", "surge"), ("loon", "loon"),
                               ("shadowrocket", "sr")):
            text = (INI_HEAD + "DOMAIN-SUFIX,example.com,Proxy\n"
                    "MATCH,Proxy\nFINAL,Proxy\n")
            found = audit_client(parse_ini_client(text, client),
                                 client)
            unknown = [f.detail for f in found
                       if f.code == f"{prefix}/unknown-rule-type"]
            self.assertEqual(unknown, ["DOMAIN-SUFIX", "MATCH"],
                             client)

    def test_ini_documented_types_quiet(self):
        # Surge official index + Loon/SR generous union members.
        rules = ("DOMAIN,example.com,Proxy\n"
                 "DOMAIN-WILDCARD,*.example.com,Proxy\n"
                 "USER-AGENT,Example*,Proxy\n"
                 "URL-REGEX,^https://example\\.com,Proxy\n"
                 "PROCESS-NAME,Example,Proxy\n"
                 "DEST-PORT,443,Proxy\n"
                 "PROTOCOL,UDP,Proxy\n"
                 "AND,((DOMAIN-SUFFIX,example.com),"
                 "(DEST-PORT,443)),Proxy\n"
                 "FINAL,Proxy\n")
        for client, prefix in (("surge", "surge"), ("loon", "loon"),
                               ("shadowrocket", "sr")):
            found = audit_client(
                parse_ini_client(INI_HEAD + rules, client), client)
            self.assertNotIn(f"{prefix}/unknown-rule-type",
                             codes(found), client)
        # Loon/SR union-only spellings stay quiet there.
        extra = ("DOMAIN-REGEX,^example,Proxy\n"
                 "DST-PORT,443,Proxy\nFINAL,Proxy\n")
        for client, prefix in (("loon", "loon"),
                               ("shadowrocket", "sr")):
            found = audit_client(
                parse_ini_client(INI_HEAD + extra, client), client)
            self.assertNotIn(f"{prefix}/unknown-rule-type",
                             codes(found), client)

    def test_geosite_not_double_flagged(self):
        text = INI_HEAD + "GEOSITE,cn,DIRECT\nFINAL,Proxy\n"
        found = codes(audit_client(parse_ini_client(text, "surge"),
                                   "surge"))
        self.assertIn("surge/geosite-unsupported", found)
        self.assertNotIn("surge/unknown-rule-type", found)

    def test_loon_ruleset_not_double_flagged(self):
        text = (INI_HEAD + "RULE-SET,https://example.com/x.list,"
                "Proxy\nFINAL,Proxy\n")
        found = codes(audit_client(parse_ini_client(text, "loon"),
                                   "loon"))
        self.assertIn("loon/ruleset-in-rule", found)
        self.assertNotIn("loon/unknown-rule-type", found)

    def test_stash_typo_and_foreign_catchall(self):
        cfg = {"proxies": [{"name": "A"}],
               "proxy-groups": [{"name": "Proxy"}],
               "rules": ["DOMAIN-SUFIX,example.com,Proxy",
                         "FINAL,Proxy", "MATCH,Proxy"],
               "dns": {"nameserver": ["https://223.5.5.5/dns-query"],
                       "default-nameserver": ["223.5.5.5"]}}
        unknown = [f.detail for f in audit_client(cfg, "stash")
                   if f.code == "stash/unknown-rule-type"]
        self.assertEqual(unknown, ["DOMAIN-SUFIX", "FINAL"])

    def test_stash_documented_types_quiet(self):
        cfg = {"proxies": [{"name": "A"}],
               "proxy-groups": [{"name": "Proxy"}],
               "rules": ["DOMAIN-REGEX,^example,Proxy",
                         "GEOSITE,cn,DIRECT",
                         "NETWORK,udp,Proxy",
                         "DST-PORT,443,Proxy",
                         "SRC-IP,192.168.1.0/24,DIRECT",
                         "SCRIPT,quic,REJECT",
                         "AND,((DOMAIN-SUFFIX,example.com),"
                         "(DST-PORT,443)),Proxy",
                         "MATCH,Proxy"],
               "dns": {"nameserver": ["https://223.5.5.5/dns-query"],
                       "default-nameserver": ["223.5.5.5"]}}
        self.assertNotIn("stash/unknown-rule-type",
                         codes(audit_client(cfg, "stash")))

    def test_defs_bilingual_warn(self):
        for prefix in ("surge", "loon", "sr", "stash"):
            defn = CLIENT_CHECK_DEFS[f"{prefix}/unknown-rule-type"]
            self.assertEqual(defn[0], "warn", prefix)
            self.assertTrue(all(defn[i] for i in range(7)), prefix)


class TestPolicyUndefinedWiring(unittest.TestCase):
    def test_stash_undefined_policy(self):
        cfg = {"proxies": [{"name": "A"}],
               "proxy-groups": [{"name": "Proxy"}],
               "rules": ["DOMAIN-SUFFIX,example.com,Nope",
                         "MATCH,Proxy"],
               "dns": {"nameserver": ["https://223.5.5.5/dns-query"],
                       "default-nameserver": ["223.5.5.5"]}}
        found = [(f.code, f.detail)
                 for f in audit_client(cfg, "stash")]
        self.assertIn(("stash/policy-undefined", "Nope"), found)

    def test_stash_provider_and_fragment_suppress(self):
        base = {"rules": ["DOMAIN-SUFFIX,example.com,SubNode",
                          "MATCH,SubNode"],
                "dns": {"nameserver":
                        ["https://223.5.5.5/dns-query"],
                        "default-nameserver": ["223.5.5.5"]}}
        with_provider = dict(base, proxies=[{"name": "A"}],
                             **{"proxy-providers": {"p": {}}})
        self.assertNotIn(
            "stash/policy-undefined",
            codes(audit_client(with_provider, "stash")))
        # Fragment with no definitions at all: not judged.
        self.assertNotIn("stash/policy-undefined",
                         codes(audit_client(base, "stash")))

    def test_egern_undefined_policy(self):
        cfg = {"proxies": [{"vless": {"name": "A"}}],
               "policy_groups": [{"select": {"name": "Proxy"}}],
               "rules": [{"domain_suffix":
                          {"match": "example.com",
                           "policy": "Nope"}},
                         {"default": {"policy": "Proxy"}}],
               "dns": {"bootstrap": ["223.5.5.5"]}}
        found = [(f.code, f.detail)
                 for f in audit_client(cfg, "egern")]
        self.assertIn(("egern/policy-undefined", "Nope"), found)

    def test_egern_external_and_fragment_suppress(self):
        rules = [{"domain_suffix": {"match": "example.com",
                                    "policy": "SubNode"}},
                 {"default": {"policy": "Sub"}}]
        cfg = {"proxies": [{"vless": {"name": "A"}}],
               "policy_groups": [{"external": {"name": "Sub"}}],
               "rules": rules, "dns": {"bootstrap": ["223.5.5.5"]}}
        self.assertNotIn("egern/policy-undefined",
                         codes(audit_client(cfg, "egern")))
        fragment = {"rules": rules,
                    "dns": {"bootstrap": ["223.5.5.5"]}}
        self.assertNotIn("egern/policy-undefined",
                         codes(audit_client(fragment, "egern")))


class TestExamplesStillClean(unittest.TestCase):
    def test_good_examples_no_new_findings(self):
        for client, ext in (("surge", "conf"), ("loon", "conf"),
                            ("shadowrocket", "conf"),
                            ("stash", "yaml"), ("egern", "yaml")):
            text = (ROOT / f"examples/{client}-good.{ext}") \
                .read_text(encoding="utf-8")
            cfg, err, core = load_config(text, client, "x")
            self.assertIsNone(err, client)
            bad = [f.code for f in audit_config(cfg, core=core)
                   if f.severity.value in ("error", "warn")]
            self.assertEqual(bad, [], client)


if __name__ == "__main__":
    unittest.main()
