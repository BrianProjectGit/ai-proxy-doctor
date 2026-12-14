"""Purify lessons generalised to native clients (2026-12-15):
DNS bootstrap (QX qx/dns-bootstrap analogue), remote-vs-local
catch-all priority (QX inserted-resource analogue), and the
referenced-list audit registry. No network: script fetch is
mocked with fixtures."""
import contextlib
import importlib.util
import io
import unittest
from pathlib import Path

from ai_proxy_doctor.native_clients import (
    CLIENT_CHECK_DEFS, audit_client, parse_ini_client)

ROOT = Path(__file__).resolve().parent.parent
NEW_CODES = {
    "surge/dns-bootstrap", "loon/dns-bootstrap", "sr/dns-bootstrap",
    "stash/dns-bootstrap", "egern/dns-bootstrap",
    "surge/remote-shadowed-by-catchall",
    "sr/remote-shadowed-by-catchall",
    "stash/remote-shadowed-by-catchall",
    "egern/remote-shadowed-by-catchall",
    "loon/remote-priority-unverifiable",
}
BM7 = ("https://raw.githubusercontent.com/blackmatrix7/"
       "ios_rule_script/master/rule")


def codes(findings):
    return {f.code for f in findings}


def ini(client, general, rules, extra=""):
    text = (f"[General]\n{general}\n[Proxy]\n"
            "Tokyo = ss, 203.0.113.5, 8388, password=x\n"
            "[Proxy Group]\nProxy = select, Tokyo\n"
            f"{extra}[Rule]\n{rules}\n")
    return audit_client(parse_ini_client(text, client), client)


class TestDnsBootstrap(unittest.TestCase):
    def test_surge(self):
        found = ini("surge",
                    "dns-server = system\nencrypted-dns-server = "
                    "https://dns.alidns.com/dns-query",
                    "FINAL,Proxy")
        self.assertIn("surge/dns-bootstrap", codes(found))
        sev = {f.code: f.severity.value for f in found}
        self.assertEqual(sev["surge/dns-bootstrap"], "warn")
        # IP dns-server alongside = bootstrap (generator shape).
        found = ini("surge",
                    "dns-server = 223.5.5.5, 119.29.29.29\n"
                    "encrypted-dns-server = "
                    "https://dns.alidns.com/dns-query",
                    "FINAL,Proxy")
        self.assertNotIn("surge/dns-bootstrap", codes(found))
        # IP-form encrypted endpoint needs no bootstrap.
        found = ini("surge",
                    "encrypted-dns-server = "
                    "https://223.5.5.5/dns-query",
                    "FINAL,Proxy")
        self.assertNotIn("surge/dns-bootstrap", codes(found))

    def test_loon(self):
        found = ini("loon",
                    "dns-server = system\n"
                    "doh-server = https://dns.alidns.com/dns-query\n"
                    "real-ip = *.apple.com, *.icloud.com",
                    "FINAL,Proxy")
        self.assertIn("loon/dns-bootstrap", codes(found))
        found = ini("loon",
                    "dns-server = 223.5.5.5,119.29.29.29\n"
                    "doh-server = https://dns.alidns.com/dns-query\n"
                    "real-ip = *.apple.com, *.icloud.com",
                    "FINAL,Proxy")
        self.assertNotIn("loon/dns-bootstrap", codes(found))
        # [Host] server: IP binding bootstraps the DoH hostname.
        found = ini("loon",
                    "doh-server = https://dns.alidns.com/dns-query\n"
                    "real-ip = *.apple.com, *.icloud.com",
                    "FINAL,Proxy",
                    extra="[Host]\ndns.alidns.com = "
                          "server:223.5.5.5\n")
        self.assertNotIn("loon/dns-bootstrap", codes(found))

    def test_shadowrocket(self):
        # Generator shape today: domain DoH + domain fallback.
        found = ini("shadowrocket",
                    "dns-server = https://dns.alidns.com/dns-query,"
                    "https://doh.pub/dns-query\n"
                    "fallback-dns-server = "
                    "https://dns.alidns.com/dns-query",
                    "FINAL,PROXY")
        self.assertIn("sr/dns-bootstrap", codes(found))
        # IP-form DoH in both slots passes.
        found = ini("shadowrocket",
                    "dns-server = https://223.5.5.5/dns-query,"
                    "https://1.12.12.12/dns-query\n"
                    "fallback-dns-server = "
                    "https://223.5.5.5/dns-query",
                    "FINAL,PROXY")
        self.assertNotIn("sr/dns-bootstrap", codes(found))
        # Empty fallback: bootstrap warn alongside the existing
        # fallback-to-system warn (distinct mechanism).
        found = ini("shadowrocket",
                    "dns-server = https://dns.alidns.com/dns-query\n"
                    "fallback-dns-server =",
                    "FINAL,PROXY")
        self.assertIn("sr/dns-bootstrap", codes(found))
        self.assertIn("sr/fallback-system-dns", codes(found))
        # Plain-IP fallback is a bootstrap (plaintext trade-off is
        # a separate concern, not this check).
        found = ini("shadowrocket",
                    "dns-server = https://dns.alidns.com/dns-query\n"
                    "fallback-dns-server = 223.5.5.5",
                    "FINAL,PROXY")
        self.assertNotIn("sr/dns-bootstrap", codes(found))

    def test_stash(self):
        base = {"rules": ["MATCH,Proxy"]}
        cfg = dict(base, dns={"nameserver": [
            "https://dns.alidns.com/dns-query"]})
        self.assertIn("stash/dns-bootstrap",
                      codes(audit_client(cfg, "stash")))
        cfg = dict(base, dns={
            "nameserver": ["https://dns.alidns.com/dns-query"],
            "default-nameserver": ["223.5.5.5", "119.29.29.29"]})
        self.assertNotIn("stash/dns-bootstrap",
                         codes(audit_client(cfg, "stash")))
        cfg = dict(base, dns={"nameserver": [
            "https://223.5.5.5/dns-query"]})
        self.assertNotIn("stash/dns-bootstrap",
                         codes(audit_client(cfg, "stash")))
        # Plain nameserver only: plaintext check, not bootstrap.
        cfg = dict(base, dns={"nameserver": ["223.5.5.5"]})
        found = codes(audit_client(cfg, "stash"))
        self.assertNotIn("stash/dns-bootstrap", found)
        self.assertIn("stash/plaintext-dns", found)

    def test_egern(self):
        base = {"rules": [{"default": {"policy": "Proxy"}}]}
        for bootstrap in (["system"], []):
            cfg = dict(base, dns={
                "bootstrap": bootstrap,
                "upstreams": {"cn": [
                    "https://dns.alidns.com/dns-query"]},
                "forward": [{"domain_wildcard": {
                    "match": "*", "value": "cn"}}]})
            self.assertIn("egern/dns-bootstrap",
                          codes(audit_client(cfg, "egern")),
                          bootstrap)
        cfg = dict(base, dns={
            "bootstrap": ["223.5.5.5"],
            "upstreams": {"cn": [
                "https://dns.alidns.com/dns-query"]},
            "forward": [{"domain_wildcard": {
                "match": "*", "value": "cn"}}]})
        self.assertNotIn("egern/dns-bootstrap",
                         codes(audit_client(cfg, "egern")))
        # Encrypted bootstrap is the existing error; do not also
        # warn bootstrap (no duplicate for the same slot).
        cfg = dict(base, dns={
            "bootstrap": ["https://dns.alidns.com/dns-query"],
            "upstreams": {"cn": ["https://doh.pub/dns-query"]},
            "forward": [{"domain_wildcard": {
                "match": "*", "value": "cn"}}]})
        found = codes(audit_client(cfg, "egern"))
        self.assertIn("egern/bootstrap-encrypted", found)
        self.assertNotIn("egern/dns-bootstrap", found)


class TestRemotePriority(unittest.TestCase):
    def test_surge_shadowed(self):
        remote = (f"RULE-SET,{BM7}/Surge/Microsoft/"
                  "Microsoft.list,DIRECT")
        found = ini("surge", "dns-server = 223.5.5.5",
                    "DOMAIN-KEYWORD,.,Proxy\n" + remote +
                    "\nFINAL,Proxy")
        self.assertIn("surge/remote-shadowed-by-catchall",
                      codes(found))
        # Remote first: fine. Same policy: harmless, no warn.
        found = ini("surge", "dns-server = 223.5.5.5",
                    remote + "\nDOMAIN-KEYWORD,.,Proxy\nFINAL,Proxy")
        self.assertNotIn("surge/remote-shadowed-by-catchall",
                         codes(found))
        found = ini("surge", "dns-server = 223.5.5.5",
                    "DOMAIN-WILDCARD,*,DIRECT\n" + remote +
                    "\nFINAL,Proxy")
        self.assertNotIn("surge/remote-shadowed-by-catchall",
                         codes(found))
        # FINAL before remote is rules-after-final, not duplicated.
        found = ini("surge", "dns-server = 223.5.5.5",
                    "FINAL,Proxy\n" + remote)
        self.assertIn("surge/rules-after-final", codes(found))
        self.assertNotIn("surge/remote-shadowed-by-catchall",
                         codes(found))

    def test_shadowrocket_shadowed(self):
        remote = (f"DOMAIN-SET,{BM7}/Shadowrocket/ChinaMaxNoIP/"
                  "ChinaMaxNoIP_Domain.list,DIRECT")
        found = ini("shadowrocket",
                    "dns-server = https://223.5.5.5/dns-query",
                    "DOMAIN-KEYWORD,.,PROXY\n" + remote +
                    "\nFINAL,PROXY")
        self.assertIn("sr/remote-shadowed-by-catchall",
                      codes(found))

    def test_loon_unverifiable_info_only(self):
        remote = (f"[Remote Rule]\n{BM7}/Loon/ChinaMaxNoIP/"
                  "ChinaMaxNoIP.list, policy=DIRECT, tag=CN, "
                  "enabled=true\n")
        found = ini("loon",
                    "dns-server = 223.5.5.5\n"
                    "doh-server = https://223.5.5.5/dns-query\n"
                    "real-ip = *.apple.com",
                    "DOMAIN-KEYWORD,.,Proxy\nFINAL,Proxy",
                    extra=remote)
        hit = [f for f in found
               if f.code == "loon/remote-priority-unverifiable"]
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0].severity.value, "info")
        # No local catch-all: no note (FINAL alone is normal).
        found = ini("loon",
                    "dns-server = 223.5.5.5\n"
                    "doh-server = https://223.5.5.5/dns-query\n"
                    "real-ip = *.apple.com",
                    "FINAL,Proxy", extra=remote)
        self.assertNotIn("loon/remote-priority-unverifiable",
                         codes(found))

    def test_stash_and_egern_shadowed(self):
        cfg = {"rules": ["DOMAIN-KEYWORD,.,Proxy",
                         "RULE-SET,cn,DIRECT", "MATCH,Proxy"],
               "rule-providers": {"cn": {
                   "behavior": "domain",
                   "url": "https://example.com/cn.yaml"}},
               "dns": {"nameserver": [
                   "https://223.5.5.5/dns-query"]}}
        self.assertIn("stash/remote-shadowed-by-catchall",
                      codes(audit_client(cfg, "stash")))
        cfg = {"rules": [
                   {"domain_wildcard": {"match": "*",
                                        "policy": "Proxy"}},
                   {"rule_set": {"match": "https://example.com/"
                                          "cn.yaml",
                                 "policy": "DIRECT"}},
                   {"default": {"policy": "Proxy"}}],
               "dns": {"bootstrap": ["223.5.5.5"],
                       "upstreams": {"cn": [
                           "https://223.5.5.5/dns-query"]},
                       "forward": [{"domain_wildcard": {
                           "match": "*", "value": "cn"}}]}}
        self.assertIn("egern/remote-shadowed-by-catchall",
                      codes(audit_client(cfg, "egern")))

    def test_new_defs_bilingual_and_graded(self):
        self.assertTrue(NEW_CODES <= set(CLIENT_CHECK_DEFS))
        for code in NEW_CODES:
            sev, ten, tzh, pen, pzh, fen, fzh, _ex = \
                CLIENT_CHECK_DEFS[code]
            self.assertTrue(all((ten, tzh, pen, pzh, fen, fzh)),
                            code)
            self.assertEqual(
                sev,
                "info" if code.startswith("loon/remote") else "warn",
                code)


def load_script():
    spec = importlib.util.spec_from_file_location(
        "audit_client_lists", ROOT / "scripts/audit_client_lists.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestReferencedListRegistry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_script()
        cls.registry = cls.mod.build_registry()
        cls.referenced = cls.mod.generator_referenced_urls()

    def test_every_generator_url_registered_or_flagged(self):
        audited, flagged, missing = self.mod.coverage_report(
            self.referenced, self.registry)
        self.assertEqual(missing, [])
        self.assertEqual(len(audited) + len(flagged),
                         len(self.referenced))
        # Known audited + known flagged shapes stay visible.
        self.assertTrue(any("ChinaDomain.list" in u
                            for u in audited))
        self.assertTrue(any(u.endswith(".srs") for u in flagged))
        self.assertTrue(any("ProxyGFWlist" in u for u in flagged))
        self.assertTrue(any("Repcz" in u for u in flagged))
        for url in audited:
            entry = self.registry[url]
            self.assertTrue(entry["counts"], url)
            self.assertTrue(entry["date"], url)
        for url in flagged:
            self.assertTrue(self.registry[url]["note"], url)

    def test_unrecorded_egern_urls_flagged_not_guessed(self):
        labels = {row[0] for row in self.mod.FLAGGED_UNRECORDED}
        self.assertEqual(labels, {"egern/Google", "egern/Apple"})
        self.assertFalse(any("Repcz" in u and "Google" in u
                             for u in self.registry))

    def test_count_fixtures(self):
        text = ("# comment\nDOMAIN-SUFFIX,example.com,DIRECT\n"
                "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n"
                "GEOIP,CN,DIRECT\nbare.example.com\n")
        self.assertEqual(self.mod.count_list(text), (4, 2, 1))
        yaml_text = ("payload:\n  - 'DOMAIN-SUFFIX,example.com'\n"
                     "  - 'IP-CIDR,10.0.0.0/8,no-resolve'\n")
        self.assertEqual(self.mod.count_yaml_payload(yaml_text),
                         (2, 1, 1))

    def test_check_drift_fixture(self):
        entries = [("x/list", "https://example.com/a.list",
                    (2, 1, 1), "list")]
        rows, drift = self.mod.check_drift(
            entries,
            lambda url: "DOMAIN-SUFFIX,example.com,DIRECT\n"
                        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n")
        self.assertEqual(drift, [])
        self.assertEqual(len(rows), 1)
        _rows, drift = self.mod.check_drift(
            entries,
            lambda url: "DOMAIN-SUFFIX,example.com,DIRECT\n"
                        "IP-CIDR,10.0.0.0/8,DIRECT\n")
        self.assertEqual(len(drift), 1)
        self.assertIn("x/list", drift[0])

    def _fixture_text(self, expected, kind):
        total = expected[0]
        ip = expected[1] if len(expected) > 1 else 0
        ip_nr = expected[2] if len(expected) > 2 else 0
        # Repeated lines: counters only tally types, and the
        # registry holds 100k+ rule lists -- keep fixtures fast.
        lines = (["IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"] * ip_nr
                 + ["IP-CIDR,172.16.0.0/12,DIRECT"] * (ip - ip_nr)
                 + ["DOMAIN-SUFFIX,example.com,DIRECT"]
                 * (total - ip))
        if kind == "yaml":
            return "payload:\n" + "".join(
                f"  - '{line}'\n" for line in lines)
        return "\n".join(lines) + "\n"

    def test_main_check_mode_mocked_fetch(self):
        entries = {url: (expected, kind) for _label, url, expected,
                   kind in self.mod.drift_entries(self.registry)}

        def fake_fetch(url):
            expected, kind = entries[url]
            return self._fixture_text(expected, kind)

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = self.mod.main(["--check"], fetch_fn=fake_fetch)
        self.assertEqual(rc, 0, out.getvalue()[-2000:])
        self.assertIn("FLAGGED", out.getvalue())

        def drifted_fetch(url):
            text = fake_fetch(url)
            if url.endswith("Surge/Microsoft/Microsoft.list"):
                text += "DOMAIN-SUFFIX,drift.example.com,DIRECT\n"
            return text

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = self.mod.main(["--check"], fetch_fn=drifted_fetch)
        self.assertEqual(rc, 1)
        self.assertIn("surge/Microsoft", out.getvalue())
        # Without --check, drift is reported but exit stays 0
        # (pre-existing script semantics).
        with contextlib.redirect_stdout(io.StringIO()):
            rc = self.mod.main([], fetch_fn=drifted_fetch)
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
