"""mihomo UDP ip-version defeated by rule-stage pre-resolve (v0.63.0).

Archived external-mining candidate (mihomo#3404/#3545), settled by
controlled experiment against the official mihomo 1.19.35 kernel on
this VM, placeholder configs only: local TCP DNS answering
example.test with A=127.0.0.1 and AAAA=::1, a VLESS outbound
(ip-version: ipv6 / ipv6-prefer) to a local listener that records
the XUDP target address, UDP domain target via the mixed port.

Measured: DOMAIN rule and IP-CIDR,...,no-resolve send the UDP
target as IPv6 ::1; a resolving IP-CIDR rule before MATCH sends
it as IPv4 127.0.0.1 -- the rule-stage pre-resolve writes the
IPv4-preferring result into the destination and the outbound's
ip-version is never applied to UDP targets. dns.prefer-ipv6 and
enhanced-mode: fake-ip do not change this. TCP targets and the
proxy-server dial still honour ip-version, so the check is
scoped to UDP-capable proxies reachable at/after a resolving
IP rule.
"""
import unittest

from ai_proxy_doctor import Severity
from ai_proxy_doctor.cores import audit_mihomo

CODE = "mihomo/proxy-ip-version-udp-preresolve"


def cfg(rules, proxy=None, **extra):
    base = {
        "mixed-port": 7890,
        "mode": "rule",
        "dns": {"enable": True, "ipv6": True,
                "enhanced-mode": "redir-host",
                "nameserver": ["tcp://127.0.0.1:5353"]},
        "proxies": [proxy or {
            "name": "p6", "type": "vless", "server": "2001:db8::1",
            "port": 443, "uuid": "11111111-2222-3333-4444-555555555555",
            "udp": True, "ip-version": "ipv6"}],
        "rules": rules,
    }
    base.update(extra)
    return base


def found(config):
    return {f.code: f.severity for f in audit_mihomo(config)}


class IpVersionPreresolveTest(unittest.TestCase):
    def test_ipcidr_before_match_warns(self):
        got = found(cfg(["IP-CIDR,10.0.0.0/8,DIRECT", "MATCH,p6"]))
        self.assertEqual(got.get(CODE), Severity.WARN)

    def test_geoip_and_ipv6_prefer_warns(self):
        proxy = {"name": "p6", "type": "anytls", "server": "2001:db8::1",
                  "port": 443, "password": "placeholder-password",
                  "ip-version": "ipv6-prefer"}
        got = found(cfg(["GEOIP,CN,DIRECT", "MATCH,p6"], proxy=proxy))
        self.assertEqual(got.get(CODE), Severity.WARN)

    def test_reachable_via_group(self):
        got = found(cfg(
            ["IP-CIDR6,2001:db8::/32,DIRECT", "MATCH,G"],
            **{"proxy-groups": [
                {"name": "G", "type": "select", "proxies": ["p6"]}]}))
        self.assertEqual(got.get(CODE), Severity.WARN)

    def test_logical_rule_with_geoip_warns(self):
        got = found(cfg(
            ["AND,((GEOIP,CN),(NETWORK,UDP)),DIRECT", "MATCH,p6"]))
        self.assertEqual(got.get(CODE), Severity.WARN)

    def test_ruleset_ipcidr_warns_domain_behavior_does_not(self):
        providers = {"cnip": {"type": "http", "behavior": "ipcidr",
                              "url": "https://example.com/cnip.yaml",
                              "path": "./cnip.yaml"}}
        got = found(cfg(["RULE-SET,cnip,DIRECT", "MATCH,p6"],
                        **{"rule-providers": providers}))
        self.assertEqual(got.get(CODE), Severity.WARN)
        providers["cnip"]["behavior"] = "domain"
        got = found(cfg(["RULE-SET,cnip,DIRECT", "MATCH,p6"],
                        **{"rule-providers": providers}))
        self.assertNotIn(CODE, got)

    def test_provider_override_warns(self):
        got = found(cfg(
            ["IP-CIDR,10.0.0.0/8,DIRECT", "MATCH,G"],
            proxy={"name": "other", "type": "direct"},
            **{"proxy-groups": [
                {"name": "G", "type": "select", "use": ["sub"]}],
               "proxy-providers": {"sub": {
                   "type": "http", "url": "https://example.com/sub",
                   "path": "./sub.yaml",
                   "override": {"ip-version": "ipv6"}}}}))
        self.assertEqual(got.get(CODE), Severity.WARN)

    def test_no_resolve_does_not_warn(self):
        got = found(cfg(["IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
                         "GEOIP,CN,DIRECT,no-resolve", "MATCH,p6"]))
        self.assertNotIn(CODE, got)

    def test_proxy_matched_before_resolving_rule_only(self):
        got = found(cfg(["DOMAIN-SUFFIX,example.com,p6",
                         "IP-CIDR,10.0.0.0/8,DIRECT", "MATCH,DIRECT"]))
        self.assertNotIn(CODE, got)

    def test_udp_disabled_and_ipv4_and_dual_do_not_warn(self):
        for patch in ({"udp": False}, {"ip-version": "ipv4"},
                      {"ip-version": "ipv4-prefer"},
                      {"ip-version": "dual"}):
            proxy = {"name": "p6", "type": "vless",
                     "server": "2001:db8::1", "port": 443,
                     "uuid": "11111111-2222-3333-4444-555555555555",
                     "udp": True, "ip-version": "ipv6"}
            proxy.update(patch)
            got = found(cfg(["IP-CIDR,10.0.0.0/8,DIRECT", "MATCH,p6"],
                            proxy=proxy))
            self.assertNotIn(CODE, got, patch)

    def test_resolving_rule_after_match_and_global_mode(self):
        got = found(cfg(["MATCH,p6", "IP-CIDR,10.0.0.0/8,DIRECT"]))
        self.assertNotIn(CODE, got)
        got = found(cfg(["IP-CIDR,10.0.0.0/8,DIRECT", "MATCH,p6"],
                        mode="global"))
        self.assertNotIn(CODE, got)

    def test_src_ip_rule_does_not_warn(self):
        got = found(cfg(["SRC-IP-CIDR,192.168.0.0/16,DIRECT",
                         "MATCH,p6"]))
        self.assertNotIn(CODE, got)

    def test_unreachable_proxy_does_not_warn(self):
        got = found(cfg(["IP-CIDR,10.0.0.0/8,DIRECT", "MATCH,DIRECT"]))
        self.assertNotIn(CODE, got)


if __name__ == "__main__":
    unittest.main()
