import copy
import json
import unittest
from pathlib import Path

from ai_proxy_doctor import Severity, audit_config

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def load(name):
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


def codes(findings):
    return {f.code for f in findings}


class DnsDeepTest(unittest.TestCase):
    def base(self):
        return copy.deepcopy(load("good-config.json"))

    def test_dns_deep_example_is_clean(self):
        findings = audit_config(load("dns-deep-config.json"))
        self.assertEqual([f for f in findings if f.severity is Severity.ERROR], [])
        self.assertEqual([f for f in findings if f.severity is Severity.WARN], [])
        self.assertIn("dns/client-subnet-present", codes(findings))

    def test_rcode_invalid_and_detour(self):
        cfg = self.base()
        cfg["dns"]["servers"].append(
            {"tag": "block", "type": "rcode", "rcode": "banana", "detour": "proxy"})
        found = codes(audit_config(cfg))
        self.assertIn("dns/rcode-invalid", found)
        self.assertIn("dns/rcode-detour-useless", found)

    def test_rcode_legacy_valid_and_as_final(self):
        cfg = self.base()
        cfg["dns"]["servers"].append({"tag": "block", "address": "rcode://refused"})
        cfg["dns"]["final"] = "block"
        found = codes(audit_config(cfg))
        self.assertNotIn("dns/rcode-invalid", found)
        self.assertIn("dns/rcode-as-final", found)

    def test_dhcp_leak_and_final(self):
        cfg = self.base()
        cfg["dns"]["servers"].append({"tag": "isp", "address": "dhcp://auto"})
        cfg["dns"]["final"] = "isp"
        found = codes(audit_config(cfg))
        self.assertIn("dns/dhcp-leak", found)
        self.assertIn("dns/dhcp-as-final", found)

    def test_hosts_empty_and_invalid(self):
        cfg = self.base()
        cfg["dns"]["servers"].append({"tag": "h1", "type": "hosts"})
        cfg["dns"]["servers"].append(
            {"tag": "h2", "type": "hosts", "predefined": {"x.example": ["nope"]}})
        found = codes(audit_config(cfg))
        self.assertIn("dns/hosts-empty", found)
        self.assertIn("dns/hosts-invalid-address", found)

    def test_final_fakeip(self):
        cfg = self.base()
        cfg["dns"]["final"] = "dns-fakeip"
        self.assertIn("dns/final-special-server", codes(audit_config(cfg)))

    def test_client_subnet_variants(self):
        for value, code in [
            ("not-an-ip", "dns/client-subnet-invalid"),
            ("1.2.3.4", "dns/client-subnet-too-specific"),
            ("192.168.1.0/24", "dns/client-subnet-private"),
            ("1.2.3.0/24", "dns/client-subnet-present"),
        ]:
            cfg = self.base()
            cfg["dns"]["client_subnet"] = value
            self.assertIn(code, codes(audit_config(cfg)), value)

    def test_client_subnet_on_rule(self):
        cfg = self.base()
        cfg["dns"]["rules"][0]["client_subnet"] = "10.0.0.1/32"
        self.assertIn("dns/client-subnet-too-specific", codes(audit_config(cfg)))

    def test_cache_flags(self):
        cfg = self.base()
        cfg["dns"]["disable_cache"] = True
        cfg["dns"]["disable_expire"] = True
        found = codes(audit_config(cfg))
        self.assertIn("dns/disable-cache", found)
        self.assertIn("dns/disable-expire", found)
        self.assertIn("dns/cache-flags-conflict", found)

    def test_independent_cache_placement(self):
        cfg = self.base()
        cfg["dns"]["servers"][0]["independent_cache"] = True
        self.assertIn("dns/independent-cache-misplaced", codes(audit_config(cfg)))
        cfg = self.base()
        cfg["dns"]["servers"] = cfg["dns"]["servers"][:1]
        self.assertNotIn("dns/independent-cache-single-server",
                         codes(audit_config(cfg)))

    def test_cache_capacity(self):
        for value, code in [(0, "dns/cache-capacity-invalid"),
                            ("big", "dns/cache-capacity-invalid"),
                            (16, "dns/cache-capacity-tiny"),
                            (5_000_000, "dns/cache-capacity-huge")]:
            cfg = self.base()
            cfg["dns"]["cache_capacity"] = value
            self.assertIn(code, codes(audit_config(cfg)), value)

    def test_rewrite_ttl_variants(self):
        for value, code in [(-1, "dns/rewrite-ttl-invalid"),
                            (99999, "dns/rewrite-ttl-too-large"),
                            (0, "dns/rewrite-ttl-zero"),
                            (7200, "dns/rewrite-ttl-too-large")]:
            cfg = self.base()
            cfg["dns"]["rules"].append(
                {"domain_suffix": ["x.example"], "server": "dns-remote",
                 "rewrite_ttl": value})
            self.assertIn(code, codes(audit_config(cfg)), value)

    def test_rewrite_ttl_on_reject_and_fakeip_ttl(self):
        cfg = self.base()
        cfg["dns"]["rules"][0]["rewrite_ttl"] = 60
        self.assertIn("dns/rewrite-ttl-on-reject", codes(audit_config(cfg)))
        cfg = self.base()
        for rule in cfg["dns"]["rules"]:
            rule.pop("rewrite_ttl", None)
        self.assertIn("dns/fakeip-ttl-long", codes(audit_config(cfg)))

    def test_server_port_and_bootstrap(self):
        cfg = self.base()
        cfg["dns"]["servers"][0]["server_port"] = 70000
        cfg["dns"]["servers"][0]["server"] = "dns.example"
        del cfg["route"]["default_domain_resolver"]
        found = codes(audit_config(cfg))
        self.assertIn("dns/server-port-invalid", found)
        self.assertIn("dns/server-bootstrap", found)

    def test_rule_strategy_unknown(self):
        cfg = self.base()
        cfg["dns"]["rules"][0]["strategy"] = "ipv9_only"
        self.assertIn("dns/rule-strategy-unknown", codes(audit_config(cfg)))

    def test_good_config_stays_quiet(self):
        findings = audit_config(self.base())
        deep = [f for f in findings if f.code.startswith("dns/")
                and f.code not in {"dns/encrypted-via-direct"}]
        self.assertEqual(deep, [])


if __name__ == "__main__":
    unittest.main()
