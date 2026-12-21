"""mihomo domain-pattern literal grammar (v0.70.0).

External mining found partial-wildcard fake-ip-filter entries
refusing the whole mihomo start; kernel-measured against official
mihomo 1.19.35 ``-t`` with placeholder configs. One validator backs
dns.fake-ip-filter (non-rule mode), both nameserver-policy key sets,
dns.fallback-filter.domain and sniffer skip/force-domain:

- ``*``/``+`` must occupy an entire label; ``+`` only first and
  followed by another label;
- empty labels (except a single leading dot), trailing dot,
  leading/trailing whitespace and empty entries reject;
- ``geosite:``/``rule-set:`` selectors (case-insensitive) bypass,
  empty selector names reject;
- underscores, edge hyphens, uppercase, IDN text and other label
  punctuation load. hosts keys are load-lazy, unchecked.
"""
import unittest

from ai_proxy_doctor import audit_config
from ai_proxy_doctor.domain_pattern_literal import domain_pattern_error

VALID = ["*.lan", "+.lan", "example.com", ".foo.com", "*", "foo.*.com",
         "+.foo.com", "*.*.com", "+.foo.*", "localhost",
         "_dmarc.example.com", "-foo.com", "foo-.com", "FOO.COM",
         "xn--bcher-kva.example", "bücher.example", "foo_bar.com",
         "geosite:cn", "GEOSITE:cn", "rule-set:foo", "Rule-Set:foo",
         "geosite:cn,private"]
INVALID = ["*foo.com", "a*b.com", "foo+.com", "+.", "..com", "foo..com",
           "foo.com.", "+.foo.com.", " foo.com", "foo.com ", "*foo",
           "foo*", "++foo.com", "+foo.com", "", ".", "+", "foo.+.com",
           "+.+", "geosite:", "rule-set:", "\tfoo.com"]


def codes(cfg):
    return {f.code for f in audit_config(cfg)}


def base(**dns):
    d = {"enable": True, "enhanced-mode": "fake-ip",
         "fake-ip-range": "198.18.0.1/16",
         "nameserver": ["https://dns.example/dns-query"]}
    d.update(dns)
    return {"mixed-port": 7890, "mode": "rule", "dns": d,
            "rules": ["MATCH,DIRECT"]}


class GrammarTest(unittest.TestCase):
    def test_valid_patterns(self):
        for entry in VALID:
            with self.subTest(entry=entry):
                self.assertIsNone(domain_pattern_error(entry))

    def test_invalid_patterns(self):
        for entry in INVALID:
            with self.subTest(entry=entry):
                self.assertIsNotNone(domain_pattern_error(entry))


class SurfaceTest(unittest.TestCase):
    def test_fake_ip_filter(self):
        self.assertIn("mihomo/fake-ip-filter-domain-invalid",
                      codes(base(**{"fake-ip-filter": ["*foo.com"]})))
        self.assertNotIn("mihomo/fake-ip-filter-domain-invalid",
                         codes(base(**{"fake-ip-filter": VALID})))

    def test_fake_ip_filter_rule_mode_exempt(self):
        cfg = base(**{"fake-ip-filter-mode": "rule",
                      "fake-ip-filter": ["DOMAIN,*foo.com,real-ip"]})
        self.assertNotIn("mihomo/fake-ip-filter-domain-invalid",
                         codes(cfg))

    def test_policy_keys(self):
        cfg = base(**{"nameserver-policy": {"a*b.com": "223.5.5.5"},
                      "proxy-server-nameserver": ["223.5.5.5"],
                      "proxy-server-nameserver-policy":
                      {"foo.com.": "223.5.5.5"}})
        got = codes(cfg)
        self.assertIn("mihomo/nameserver-policy-domain-invalid", got)
        self.assertIn(
            "mihomo/proxy-server-nameserver-policy-domain-invalid", got)

    def test_fallback_filter_domain(self):
        cfg = base(fallback=["https://dns.example/dns-query"],
                   **{"fallback-filter": {"domain": ["*foo.com"]}})
        self.assertIn("mihomo/fallback-filter-domain-invalid",
                      codes(cfg))

    def test_sniffer_lists(self):
        cfg = base()
        cfg["sniffer"] = {"enable": True,
                          "sniff": {"TLS": {"ports": [443]}},
                          "skip-domain": ["*foo.com"],
                          "force-domain": ["foo..com"]}
        got = codes(cfg)
        self.assertIn("mihomo/sniffer-skip-domain-invalid", got)
        self.assertIn("mihomo/sniffer-force-domain-invalid", got)

    def test_hosts_keys_load_lazy_unchecked(self):
        cfg = base()
        cfg["hosts"] = {"*foo.com": "127.0.0.1"}
        self.assertFalse(any("domain-invalid" in c for c in codes(cfg)))


if __name__ == "__main__":
    unittest.main()
