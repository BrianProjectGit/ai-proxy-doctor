"""sing-box 1.14.10 strict action-field decoding (field finding
2026-12-19 + external sing-box#4792).

Evidence: official DNS/route rule-action pages for the field sets;
local sing-box 1.14.10 `check` matrix (single-variable configs) for
which misplaced fields the kernel rejects. Empty lists are exempt
(measured: "ns": [] on a reject rule is accepted), while "", false,
0 and null misplaced values are rejected.
"""
import json
import unittest

from ai_proxy_doctor import Severity, audit_config, fix_text
from ai_proxy_doctor.present import SEVERITIES, ZH


def dns_cfg(rules):
    return {"dns": {"servers": [{"type": "local", "tag": "local"}],
                    "rules": rules, "final": "local"},
            "outbounds": [{"type": "direct", "tag": "direct"}]}


def route_cfg(rules):
    return {"dns": {"servers": [{"type": "local", "tag": "local"}],
                    "final": "local"},
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"rules": rules, "final": "direct"}}


def errors(cfg):
    return {(f.code, f.path) for f in audit_config(cfg)
            if f.severity == Severity.ERROR}


def codes(cfg):
    return [f.code for f in audit_config(cfg)]


class StrictActionFieldTest(unittest.TestCase):
    def test_reject_dns_rule_with_server_is_error(self):
        cfg = dns_cfg([{"query_type": ["HTTPS"], "action": "reject",
                        "server": "local"}])
        self.assertIn(("dns/rule-server-on-reject",
                       "dns.rules[0].server"), errors(cfg))
        self.assertEqual(SEVERITIES["dns/rule-server-on-reject"],
                         "error")

    def test_reject_dns_rule_empty_server_still_error(self):
        cfg = dns_cfg([{"action": "reject", "server": ""}])
        self.assertIn("dns/rule-server-on-reject", codes(cfg))

    def test_misplaced_dns_fields(self):
        for rule in (
                {"action": "reject", "disable_cache": False},
                {"action": "respond", "timeout": "5s"},
                {"action": "predefined", "method": "drop"},
                {"action": "route", "server": "local",
                 "rcode": "NXDOMAIN"},
                {"action": "route-options", "server": "local",
                 "disable_cache": True},
                {"method": "drop", "server": "local"}):
            with self.subTest(rule=rule):
                self.assertIn("dns/rule-action-field-misplaced",
                              codes(dns_cfg([rule])))

    def test_misplaced_route_fields(self):
        for rule in (
                {"port": [853], "action": "reject",
                 "outbound": "direct"},
                {"port": [443], "action": "sniff", "server": "local"},
                {"port": [443], "action": "route-options",
                 "outbound": "direct", "override_port": 8443},
                {"port": [443], "method": "drop",
                 "outbound": "direct"}):
            with self.subTest(rule=rule):
                self.assertIn("route/rule-action-field-misplaced",
                              codes(route_cfg([rule])))

    def test_correct_action_fields_stay_quiet(self):
        good_dns = [
            {"query_type": ["HTTPS"], "action": "reject",
             "method": "drop", "no_drop": True},
            {"domain": ["example.com"], "action": "predefined",
             "rcode": "NXDOMAIN",
             "answer": ["example.com. IN A 127.0.0.1"],
             "ns": [], "extra": []},
            {"domain": ["example.com"], "action": "route",
             "server": "local", "disable_cache": True,
             "rewrite_ttl": 60, "speculative": True},
            {"domain": ["example.com"], "action": "route-options",
             "strategy": "prefer_ipv4"},
            # Empty list is accepted by the 1.14.10 decoder.
            {"query_type": ["HTTPS"], "action": "reject", "ns": []},
        ]
        for rule in good_dns:
            with self.subTest(rule=rule):
                self.assertNotIn("dns/rule-action-field-misplaced",
                                 codes(dns_cfg([rule])))
        good_route = [
            {"port": [443], "action": "route", "outbound": "direct",
             "override_port": 8443, "tls_fragment": True},
            {"port": [443], "action": "bypass", "outbound": "direct",
             "udp_timeout": "5s"},
            {"port": [443], "action": "sniff", "sniffer": ["tls"],
             "timeout": "300ms"},
            {"port": [443], "action": "resolve", "server": "local",
             "strategy": "prefer_ipv4"},
            {"port": [53], "action": "hijack-dns"},
        ]
        for rule in good_route:
            with self.subTest(rule=rule):
                self.assertNotIn("route/rule-action-field-misplaced",
                                 codes(route_cfg([rule])))

    def test_rewrite_ttl_on_reject_is_error_not_zero_warn(self):
        cfg = dns_cfg([{"action": "reject", "rewrite_ttl": 0}])
        found = codes(cfg)
        self.assertIn("dns/rewrite-ttl-on-reject", found)
        self.assertNotIn("dns/rewrite-ttl-zero", found)
        self.assertEqual(SEVERITIES["dns/rewrite-ttl-on-reject"],
                         "error")

    def test_hijack_dns_outbound_is_error(self):
        cfg = route_cfg([{"port": [53], "action": "hijack-dns",
                          "outbound": "direct"}])
        self.assertIn("route/hijack-dns-with-outbound", codes(cfg))
        self.assertNotIn("route/rule-action-field-misplaced",
                         codes(cfg))
        self.assertEqual(SEVERITIES["route/hijack-dns-with-outbound"],
                         "error")

    def test_nested_action_fields(self):
        cfg = dns_cfg([{"type": "logical", "mode": "and",
                        "rules": [{"domain": ["example.com"],
                                   "server": "local"}],
                        "action": "reject"}])
        self.assertIn("dns/rule-action-in-nested-rule", codes(cfg))
        cfg = route_cfg([{"type": "logical", "mode": "and",
                          "rules": [{"port": [853],
                                     "action": "reject"}],
                          "action": "reject"}])
        self.assertIn("route/rule-action-in-nested-rule", codes(cfg))
        # Match-only sub-rules stay quiet.
        cfg = dns_cfg([{"type": "logical", "mode": "and",
                        "rules": [{"domain": ["example.com"]}],
                        "action": "reject"}])
        self.assertNotIn("dns/rule-action-in-nested-rule", codes(cfg))

    def test_removed_services(self):
        for svc_type in ("ccm", "ocm"):
            cfg = {"services": [{"type": svc_type, "tag": "s"}],
                   "outbounds": [{"type": "direct", "tag": "direct"}]}
            with self.subTest(svc_type=svc_type):
                self.assertIn("service/removed-type", codes(cfg))
                self.assertNotIn("service/unknown-type", codes(cfg))

    def test_preferred_by_undefined(self):
        cfg = dns_cfg([{"preferred_by": "ghost", "action": "route",
                        "server": "local"}])
        self.assertIn("dns/rule-preferred-by-undefined", codes(cfg))
        cfg = dns_cfg([{"preferred_by": ["local"], "action": "route",
                        "server": "local"}])
        self.assertNotIn("dns/rule-preferred-by-undefined",
                         codes(cfg))

    def test_legacy_strategy_incompatible_only_with_new_dns(self):
        alone = dns_cfg([{"domain": ["example.com"],
                          "action": "route", "server": "local",
                          "strategy": "prefer_ipv4"}])
        self.assertNotIn("dns/strategy-legacy-incompatible",
                         codes(alone))
        for trigger in (
                {"domain": ["a.example"], "action": "evaluate",
                 "server": "local"},
                {"domain": ["a.example"], "query_type": ["A"],
                 "action": "route", "server": "local"},
                {"domain": ["a.example"], "ip_version": 4,
                 "action": "route", "server": "local"}):
            cfg = dns_cfg([trigger,
                           {"domain": ["example.com"],
                            "action": "route", "server": "local",
                            "strategy": "prefer_ipv4"}])
            with self.subTest(trigger=trigger):
                self.assertIn("dns/strategy-legacy-incompatible",
                              codes(cfg))

    def test_race_and_respond_and_match_tag(self):
        self.assertIn("dns/race-invalid", codes(dns_cfg(
            [{"action": "reject", "race": True}])))
        self.assertIn("dns/race-invalid", codes(dns_cfg(
            [{"domain": ["o.example"], "action": "evaluate",
              "server": "local"},
             {"action": "route-options", "disable_cache": True,
              "race": True, "match_response": True}])))
        self.assertNotIn("dns/race-invalid", codes(dns_cfg(
            [{"domain": ["o.example"], "action": "evaluate",
              "server": "local"},
             {"action": "reject", "race": True,
              "match_response": True}])))
        self.assertIn("dns/respond-without-evaluate", codes(dns_cfg(
            [{"domain": ["example.com"], "action": "respond"}])))
        self.assertIn("dns/match-response-without-evaluate",
                      codes(dns_cfg(
                          [{"domain": ["o.example"],
                            "action": "evaluate", "server": "local",
                            "tag": "t1"},
                           {"match_response": "nope",
                            "action": "respond"}])))
        self.assertNotIn("dns/match-response-without-evaluate",
                         codes(dns_cfg(
                             [{"domain": ["o.example"],
                               "action": "evaluate",
                               "server": "local", "tag": "t1"},
                              {"match_response": "t1",
                               "action": "respond"}])))

    def test_fix_removes_misplaced_fields(self):
        cfg = dns_cfg([{"query_type": ["HTTPS"], "action": "reject",
                        "server": "local", "disable_cache": True}])
        cfg["route"] = {"rules": [{"port": [853],
                                   "action": "reject",
                                   "outbound": "direct"}],
                        "final": "direct"}
        result = fix_text(json.dumps(cfg))
        self.assertFalse(result.aborted)
        fixed = json.loads(result.text)
        self.assertNotIn("server", fixed["dns"]["rules"][0])
        self.assertNotIn("disable_cache", fixed["dns"]["rules"][0])
        self.assertNotIn("outbound", fixed["route"]["rules"][0])
        self.assertEqual(
            {f.code for f in result.fixes},
            {"dns/rule-server-on-reject",
             "dns/rule-action-field-misplaced",
             "route/rule-action-field-misplaced"})

    def test_new_codes_have_zh(self):
        for code in ("dns/rule-action-field-misplaced",
                     "route/rule-action-field-misplaced",
                     "dns/rule-action-in-nested-rule",
                     "route/rule-action-in-nested-rule",
                     "service/removed-type",
                     "dns/rule-preferred-by-undefined",
                     "dns/strategy-legacy-incompatible",
                     "dns/race-invalid",
                     "dns/respond-without-evaluate"):
            with self.subTest(code=code):
                self.assertEqual(SEVERITIES[code], "error")
                self.assertTrue(all(ZH[code]))


if __name__ == "__main__":
    unittest.main()
