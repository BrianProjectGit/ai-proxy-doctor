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


def clash_codes(findings):
    return {f.code for f in findings if f.code.startswith("clash/")}


class ClashModeTest(unittest.TestCase):
    def base(self):
        """Coherent Rule/Global/Direct config: zero clash findings."""
        return copy.deepcopy(load("clash-mode-config.json"))

    def route_clash(self, cfg, mode):
        return [r for r in cfg["route"]["rules"] if r.get("clash_mode") == mode]

    def dns_clash(self, cfg, mode):
        return [r for r in cfg["dns"]["rules"] if r.get("clash_mode") == mode]

    def drop_route_clash(self, cfg, mode):
        cfg["route"]["rules"] = [
            r for r in cfg["route"]["rules"] if r.get("clash_mode") != mode
        ]

    def drop_dns_clash(self, cfg, mode):
        cfg["dns"]["rules"] = [
            r for r in cfg["dns"]["rules"] if r.get("clash_mode") != mode
        ]

    # -- coherence ------------------------------------------------------- #
    def test_coherent_config_has_no_clash_findings(self):
        findings = audit_config(self.base())
        self.assertEqual(clash_codes(findings), set())
        self.assertFalse([f for f in findings if f.severity is Severity.ERROR])

    def test_good_config_without_clash_rules_is_quiet(self):
        findings = audit_config(load("good-config.json"))
        self.assertEqual(clash_codes(findings), set())

    # -- 1. default-mode-no-rules ---------------------------------------- #
    def test_default_mode_no_rules(self):
        cfg = load("good-config.json")
        # "Rule" with no clash_mode rules is the normal selector-only
        # setup and must stay quiet; a routing mode with no rules is not.
        cfg["experimental"]["clash_api"]["default_mode"] = "Rule"
        self.assertNotIn("clash/default-mode-no-rules", codes(audit_config(cfg)))
        cfg["experimental"]["clash_api"]["default_mode"] = "Global"
        self.assertIn("clash/default-mode-no-rules", codes(audit_config(cfg)))

    # -- 2. mode-name-case ------------------------------------------------ #
    def test_mode_name_case_mixed_rule_casing(self):
        cfg = self.base()
        self.dns_clash(cfg, "Global")[0]["clash_mode"] = "global"
        self.assertIn("clash/mode-name-case", codes(audit_config(cfg)))

    def test_mode_name_case_default_vs_rules(self):
        cfg = self.base()
        cfg["experimental"]["clash_api"]["default_mode"] = "RULE"
        cfg["route"]["rules"].insert(2, {"clash_mode": "Rule", "outbound": "proxy-select"})
        self.assertIn("clash/mode-name-case", codes(audit_config(cfg)))

    # -- 3. global-route-no-dns ------------------------------------------ #
    def test_global_route_no_dns(self):
        cfg = self.base()
        self.drop_dns_clash(cfg, "Global")
        found = codes(audit_config(cfg))
        self.assertIn("clash/global-route-no-dns", found)
        self.assertNotIn("clash/direct-route-no-dns", found)

    # -- 4. direct-route-no-dns ------------------------------------------ #
    def test_direct_route_no_dns(self):
        cfg = self.base()
        self.drop_dns_clash(cfg, "Direct")
        self.assertIn("clash/direct-route-no-dns", codes(audit_config(cfg)))

    # -- 5. dns-mode-no-route -------------------------------------------- #
    def test_dns_mode_no_route(self):
        cfg = self.base()
        self.drop_route_clash(cfg, "Global")
        self.assertIn("clash/dns-mode-no-route", codes(audit_config(cfg)))

    def test_dns_mode_no_route_custom_mode(self):
        cfg = self.base()
        cfg["dns"]["rules"].insert(1, {"clash_mode": "Streaming", "server": "dns-remote"})
        found = codes(audit_config(cfg))
        self.assertIn("clash/dns-mode-no-route", found)
        self.assertIn("clash/unknown-mode", found)

    # -- 6. direct-dns-via-proxy ----------------------------------------- #
    def test_direct_dns_via_proxy(self):
        cfg = self.base()
        self.dns_clash(cfg, "Direct")[0]["server"] = "dns-remote"  # detour: proxy
        findings = audit_config(cfg)
        self.assertIn("clash/direct-dns-via-proxy", codes(findings))
        hit = [f for f in findings if f.code == "clash/direct-dns-via-proxy"][0]
        self.assertIs(hit.severity, Severity.ERROR)

    # -- 7. global-dns-via-direct ---------------------------------------- #
    def test_global_dns_via_direct_detour(self):
        cfg = self.base()
        self.dns_clash(cfg, "Global")[0]["server"] = "dns-local"  # detour: direct
        self.assertIn("clash/global-dns-via-direct", codes(audit_config(cfg)))

    def test_global_dns_via_plaintext(self):
        cfg = self.base()
        cfg["dns"]["servers"].append(
            {"type": "udp", "tag": "dns-plain", "server": "8.8.8.8", "detour": "proxy"}
        )
        self.dns_clash(cfg, "Global")[0]["server"] = "dns-plain"
        self.assertIn("clash/global-dns-via-direct", codes(audit_config(cfg)))

    # -- 8. global-route-direct ------------------------------------------ #
    def test_global_route_direct(self):
        cfg = self.base()
        self.route_clash(cfg, "Global")[0]["outbound"] = "direct"
        findings = audit_config(cfg)
        self.assertIn("clash/global-route-direct", codes(findings))
        hit = [f for f in findings if f.code == "clash/global-route-direct"][0]
        self.assertIs(hit.severity, Severity.ERROR)

    # -- 9. direct-route-proxy ------------------------------------------- #
    def test_direct_route_proxy(self):
        cfg = self.base()
        self.route_clash(cfg, "Direct")[0]["outbound"] = "proxy-select"
        self.assertIn("clash/direct-route-proxy", codes(audit_config(cfg)))

    # -- 10. mode-rule-shadowed / mode-rule-late -------------------------- #
    def test_mode_rule_shadowed_by_catch_all(self):
        cfg = self.base()
        rules = cfg["route"]["rules"]
        clash = [r for r in rules if r.get("clash_mode")]
        rest = [r for r in rules if not r.get("clash_mode")]
        cfg["route"]["rules"] = rest + [{"outbound": "proxy-select"}] + clash
        self.assertIn("clash/mode-rule-shadowed", codes(audit_config(cfg)))

    def test_mode_rule_late_after_broad_rule(self):
        cfg = self.base()
        rules = cfg["route"]["rules"]
        clash = [r for r in rules if r.get("clash_mode")]
        rest = [r for r in rules if not r.get("clash_mode")]
        cfg["route"]["rules"] = rest + clash  # CN rule-set rule now precedes clash
        found = codes(audit_config(cfg))
        self.assertIn("clash/mode-rule-late", found)
        self.assertNotIn("clash/mode-rule-shadowed", found)

    # -- 11. fakeip-direct-conflict -------------------------------------- #
    def test_fakeip_direct_conflict_no_dns_rule(self):
        cfg = self.base()
        self.drop_dns_clash(cfg, "Direct")
        self.assertIn("clash/fakeip-direct-conflict", codes(audit_config(cfg)))

    def test_fakeip_direct_conflict_dns_points_at_fakeip(self):
        cfg = self.base()
        self.dns_clash(cfg, "Direct")[0]["server"] = "dns-fakeip"
        found = codes(audit_config(cfg))
        self.assertIn("clash/fakeip-direct-conflict", found)
        self.assertNotIn("clash/direct-route-no-dns", found)

    # -- 12. default-direct ---------------------------------------------- #
    def test_default_direct(self):
        cfg = self.base()
        cfg["experimental"]["clash_api"]["default_mode"] = "Direct"
        findings = audit_config(cfg)
        self.assertIn("clash/default-direct", codes(findings))
        hit = [f for f in findings if f.code == "clash/default-direct"][0]
        self.assertIs(hit.severity, Severity.INFO)

    # -- 13. api-no-controller ------------------------------------------- #
    def test_api_no_controller(self):
        cfg = self.base()
        del cfg["experimental"]["clash_api"]["external_controller"]
        self.assertIn("clash/api-no-controller", codes(audit_config(cfg)))

    # -- 14. unknown-mode ------------------------------------------------- #
    def test_unknown_mode_coherent_pair_still_info(self):
        cfg = self.base()
        cfg["route"]["rules"].insert(2, {"clash_mode": "Streaming", "outbound": "proxy-select"})
        cfg["dns"]["rules"].insert(1, {"clash_mode": "Streaming", "server": "dns-remote"})
        found = clash_codes(audit_config(cfg))
        self.assertEqual(found, {"clash/unknown-mode"})

    # -- generic collection ---------------------------------------------- #
    def test_clash_mode_list_and_logical_nesting(self):
        cfg = self.base()
        self.drop_route_clash(cfg, "Global")
        self.drop_dns_clash(cfg, "Global")
        cfg["route"]["rules"].insert(2, {
            "type": "logical", "mode": "and",
            "rules": [{"clash_mode": ["Global"]}],
            "outbound": "direct",
        })
        self.assertIn("clash/global-route-direct", codes(audit_config(cfg)))
        self.assertIn("clash/global-route-no-dns", codes(audit_config(cfg)))

    def test_bad_example_trips_clash_errors(self):
        found = clash_codes(audit_config(load("bad-config.json")))
        self.assertTrue({
            "clash/global-route-direct",
            "clash/direct-route-proxy",
            "clash/direct-dns-via-proxy",
        } <= found)


if __name__ == "__main__":
    unittest.main()
