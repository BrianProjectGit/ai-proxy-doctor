import copy
import json
import unittest
from pathlib import Path

from ai_proxy_doctor import Severity, audit_config, score_findings
from ai_proxy_doctor.cli import strip_json_comments

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def load(name):
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


def codes(findings):
    return {f.code for f in findings}


class V2ChecksTest(unittest.TestCase):
    def base(self):
        return copy.deepcopy(load("good-config.json"))

    # -- outbound -------------------------------------------------------- #
    def test_reality_no_server_name(self):
        cfg = self.base()
        del cfg["outbounds"][0]["tls"]["server_name"]
        self.assertIn("outbound/reality-no-server-name", codes(audit_config(cfg)))

    def test_uuid_malformed_and_missing(self):
        cfg = self.base()
        cfg["outbounds"][0]["uuid"] = "nope"
        self.assertIn("outbound/uuid-malformed", codes(audit_config(cfg)))
        del cfg["outbounds"][0]["uuid"]
        self.assertIn("outbound/uuid-missing", codes(audit_config(cfg)))

    def test_bootstrap_dns(self):
        cfg = self.base()
        del cfg["route"]["default_domain_resolver"]
        self.assertIn("outbound/bootstrap-dns", codes(audit_config(cfg)))
        cfg["outbounds"][0]["server"] = "192.0.2.1"
        self.assertNotIn("outbound/bootstrap-dns", codes(audit_config(cfg)))

    def test_detour_cycle(self):
        cfg = self.base()
        cfg["outbounds"] += [
            {"type": "direct", "tag": "a", "detour": "b"},
            {"type": "direct", "tag": "b", "detour": "a"},
        ]
        self.assertIn("outbound/detour-cycle", codes(audit_config(cfg)))

    def test_selector_and_urltest(self):
        cfg = self.base()
        cfg["outbounds"] += [
            {"type": "selector", "tag": "s", "outbounds": []},
            {"type": "urltest", "tag": "u", "outbounds": ["ghost"], "interval": "10s"},
            {"type": "urltest", "tag": "u2", "outbounds": ["proxy"]},
        ]
        found = codes(audit_config(cfg))
        self.assertIn("outbound/group-empty", found)
        self.assertIn("outbound/group-member-undefined", found)
        self.assertIn("outbound/urltest-interval-aggressive", found)
        self.assertIn("outbound/urltest-no-interval", found)

    # -- route ----------------------------------------------------------- #
    def test_unreachable_rule(self):
        cfg = self.base()
        cfg["route"]["rules"] = [
            {"action": "sniff"},
            {"outbound": "proxy"},
            {"domain_suffix": ["example.com"], "outbound": "direct"},
        ]
        found = [f for f in audit_config(cfg) if f.code == "route/unreachable-rule"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].path, "route.rules[2]")

    def test_invalid_cidr_and_leading_dot_is_official_style(self):
        cfg = self.base()
        cfg["route"]["rules"].append(
            {"ip_cidr": ["999.0.0.0/8"], "domain_suffix": [".cn"], "outbound": "direct"}
        )
        found = codes(audit_config(cfg))
        self.assertIn("route/invalid-cidr", found)
        # ".cn" is the documented domain_suffix style; never flag it.
        self.assertNotIn("route/domain-suffix-leading-dot", found)

    def test_process_rule_note(self):
        cfg = self.base()
        cfg["route"]["rules"].append({"process_name": ["chrome"], "outbound": "proxy"})
        self.assertIn("route/process-rule-platform", codes(audit_config(cfg)))

    def test_rule_set_download(self):
        cfg = self.base()
        del cfg["route"]["rule_set"][0]["download_detour"]
        cfg["route"]["rule_set"][0]["update_interval"] = "5m"
        found = codes(audit_config(cfg))
        self.assertIn("route/rule-set-no-download-detour", found)
        self.assertIn("route/rule-set-update-too-frequent", found)

    def test_rule_set_http_client_silent_and_conflict(self):
        # Real-device regression: http_client (or default_http_client)
        # already pins the download path; advising download_detour made
        # sing-box fail to start (deprecated-field conflict).
        for use_default in (False, True):
            cfg = self.base()
            rs = cfg["route"]["rule_set"][0]
            for item in cfg["route"]["rule_set"]:
                item.pop("download_detour", None)
            cfg["http_clients"] = [{"tag": "dl", "detour": "proxy"}]
            if use_default:
                cfg["route"]["default_http_client"] = "dl"
            else:
                for item in cfg["route"]["rule_set"]:
                    item["http_client"] = "dl"
            found = codes(audit_config(cfg))
            self.assertNotIn("route/rule-set-no-download-detour", found)
            self.assertNotIn("route/rule-set-download-conflict", found)
            rs["download_detour"] = "proxy"
            found = codes(audit_config(cfg))
            self.assertIn("route/rule-set-download-conflict", found)
            self.assertNotIn("route/rule-set-no-download-detour", found)

    # -- dns ------------------------------------------------------------- #
    def test_dns_strategy_and_cache_suggestions(self):
        cfg = self.base()
        cfg["dns"]["strategy"] = "sideways"
        cfg["dns"].pop("independent_cache", None)
        del cfg["dns"]["reverse_mapping"]
        found = codes(audit_config(cfg))
        self.assertIn("dns/unknown-strategy", found)
        # independent_cache deprecated in 1.14; must not be recommended.
        self.assertNotIn("dns/no-independent-cache", found)
        self.assertIn("dns/no-reverse-mapping", found)

    def test_fakeip_missing_family(self):
        cfg = self.base()
        for server in cfg["dns"]["servers"]:
            if server.get("type") == "fakeip":
                del server["inet6_range"]
        self.assertIn("fakeip/no-inet6-range", codes(audit_config(cfg)))

    def test_dns_tag_shadows_outbound(self):
        cfg = self.base()
        cfg["dns"]["servers"][0]["tag"] = "proxy"
        cfg["dns"]["final"] = "proxy"
        self.assertIn("dns/tag-shadows-outbound", codes(audit_config(cfg)))

    # -- inbound / experimental / security ------------------------------- #
    def test_tun_mtu_and_address(self):
        cfg = self.base()
        cfg["inbounds"][0]["mtu"] = 100
        del cfg["inbounds"][0]["address"]
        found = codes(audit_config(cfg))
        self.assertIn("tun/mtu-absurd", found)
        self.assertIn("tun/no-address", found)

    def test_lan_proxy_no_auth_and_tproxy(self):
        cfg = self.base()
        cfg["inbounds"][1]["listen"] = "192.168.1.10"
        cfg["inbounds"].append({"type": "tproxy", "tag": "tp", "listen_port": 12345})
        found = codes(audit_config(cfg))
        self.assertIn("exposure/lan-proxy-no-auth", found)
        self.assertIn("inbound/needs-firewall-rules", found)

    def test_log_and_clash_global_and_cache_temp(self):
        cfg = self.base()
        cfg["log"]["level"] = "debug"
        cfg["experimental"]["clash_api"]["default_mode"] = "Global"
        cfg["experimental"]["cache_file"]["path"] = "/tmp/cache.db"
        found = codes(audit_config(cfg))
        self.assertIn("log/verbose-level", found)
        self.assertIn("exposure/clash-default-global", found)
        self.assertIn("platform/cache-in-temp", found)

    def test_secrets(self):
        cfg = self.base()
        cfg["outbounds"][0]["tls"]["reality"]["private_key"] = "FAKE"
        cfg["outbounds"].append(
            {"type": "socks", "tag": "s", "server": "192.0.2.1",
             "server_port": 1080, "password": "hunter2"}
        )
        found = codes(audit_config(cfg))
        self.assertIn("security/private-key-in-config", found)
        self.assertIn("security/plaintext-secret", found)

    # -- score / jsonc --------------------------------------------------- #
    def test_score(self):
        self.assertEqual(score_findings([]), 100)
        self.assertEqual(score_findings(audit_config(load("bad-config.json"))), 0)
        good = score_findings(audit_config(self.base()))
        self.assertGreaterEqual(good, 90)

    def test_strip_json_comments(self):
        text = '{"a": "https://x//y", // comment\n "b": /* block */ 1}'
        self.assertEqual(json.loads(strip_json_comments(text)),
                         {"a": "https://x//y", "b": 1})


if __name__ == "__main__":
    unittest.main()
