"""Regex literal grammar per kernel engine (v0.71.0).

Truth audit measured with placeholder configs against sing-box
1.14.10 ``check``, Xray 26.11.9 ``run -test`` (both Go RE2 --
identical verdicts on every probed pattern) and mihomo 1.19.35
``-t`` (.NET-style regexp2 engine). The doctor previously
validated all of these surfaces with Python ``re``, diverging in
both directions: RE2-rejected lookahead/backreferences/
possessive quantifiers passed, RE2-valid ``\\Q...\\E`` and
``\\p{...}`` were reported as errors, and the sing-box DNS
``domain_regex`` / ``process_path_regex`` /
``package_name_regex`` fields (plus inline rule-set headless
rules) were not checked at all.
"""
import unittest

from ai_proxy_doctor import audit_config
from ai_proxy_doctor.present import SEVERITIES
from ai_proxy_doctor.regex_literal import regex_error

# (pattern, RE2 loads, regexp2 loads) -- kernel-measured.
CASES = [
    (r"example\.com", 1, 1), (r"(?=foo)bar", 0, 1),
    (r"(?!foo)bar", 0, 1), (r"(?<=foo)bar", 0, 1),
    (r"(?<!foo)bar", 0, 1), (r"(foo)\1", 0, 1),
    (r"(?P<n>a)(?P=n)", 0, 0), (r"\k<n>", 0, 0),
    (r"(?>a+)b", 0, 1), (r"(?(1)a|b)", 0, 0), (r"(?#c)a", 0, 1),
    (r"\Qa.b\E", 1, 0), (r"\Qa.b", 1, 0),
    (r"[[:alpha:]]+", 1, 1), (r"[^[:alpha:]]+", 1, 1),
    (r"[[:foo:]]+", 0, 1), (r"[[:^alpha:]]+", 1, 1),
    (r"\p{Han}+", 1, 1), (r"\pL+", 1, 1), (r"\P{L}+", 1, 1),
    (r"(?P<n>a)b", 1, 0), (r"(?<n>a)b", 1, 1),
    (r"(?'n'a)b", 0, 1), (r"(?P<n>a)(?P<n>b)", 1, 0),
    (r"(?U)a+", 1, 1), (r"(?i)EXAMPLE", 1, 1),
    (r"(?i-m)a", 1, 1), (r"(?x)a b", 0, 1), (r"\z", 1, 1),
    (r"\Z", 0, 1), (r"\Afoo", 1, 1), (r"\Gfoo", 0, 1),
    (r"\bfoo\b", 1, 1), (r"a++", 0, 0), (r"a+?", 1, 1),
    (r"a{2,1}", 0, 0), (r"a{,3}", 1, 1), (r"\x41", 1, 1),
    (r"\x{41}", 1, 1), (r"\x{110000}", 0, 0), (r"\101", 1, 1),
    (r"\0", 1, 1), (r"\e", 0, 1), (r"\y", 0, 0), (r"\C", 0, 0),
    (r"[\d]", 1, 1), (r"[a-\d]", 0, 0), (r"[]a]", 1, 1),
    (r"a**", 0, 0), (r"*a", 0, 0), (r"a|", 1, 1),
    (r"\p{Greek}", 1, 1), (r"[\p{L}]", 1, 1),
    (r"\Q(?=x)\E", 1, 0), (r"[(?=]", 1, 1),
    (r"a{100000}", 0, 1), (r"a{1000}", 1, 1), (r"a{1001}", 0, 1),
    (r"(?P<>a)", 0, 0), (r"(?<1>a)", 1, 1), (r"\u0041", 0, 1),
    (r"\U00000041", 0, 0), (r"[\Q]\E]", 0, 0),
    (r"\1", 0, 0), (r"\8", 0, 0), (r"\12", 1, 1),
    (r"(?<n>a)\k<n>", 0, 1), (r"(?<n>a)(?<n>b)", 1, 1),
    (r"(?n)a", 0, 1), (r"(?c)a", 0, 0), (r"(?-i)a", 1, 1),
    (r"(?U:a+)", 1, 1), (r"a+?+", 0, 0), (r"a*+", 0, 0),
    (r"a{1,2}+", 0, 0), (r"(a+)+", 1, 1), (r"[\b]", 0, 1),
    (r"[\z]", 0, 0), (r"[\d-\w]", 1, 1), (r"[a-z-[b]]", 1, 1),
    (r"\p{Lu}", 1, 1), (r"\p{^L}", 1, 0), (r"\p{}", 0, 0),
    (r"\x4", 0, 0), (r"a{0}", 1, 1), (r"{3}a", 0, 0),
    (r"a{}", 1, 1), (r"(?<n-1>a)", 0, 1), (r"\cA", 0, 1),
    (r"\h", 0, 0), (r"(?a)a", 0, 0), (r"(?<=a{1,3})b", 0, 1),
    (r"a{2}{3}", 0, 0), (r"[\d-a]", 1, 1), (r"[a-\w]", 0, 0),
    (r"[\pL-a]", 1, 1), (r"[a-\pL]", 0, 0),
    (r"(?<a-b>x)", 0, 0), (r"(?i-msxUn)a", 0, 1),
    (r"\ ", 1, 0), (r"\_", 1, 0), (r"[\e]", 0, 1),
    (r"[\u0041]", 0, 1), (r"[[:alpha:]-z]", 1, 1),
    (r"[a-[:alpha:]]", 0, 1), ("", 1, 1),
    (r"^.*\.example\.com$", 1, 1),
]


def codes(cfg):
    return {f.code for f in audit_config(cfg)}


def singbox_route(rule):
    return {"outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"rules": [rule], "final": "direct"}}


class GrammarTest(unittest.TestCase):
    def test_kernel_measured_table(self):
        for pattern, re2, regexp2 in CASES:
            for dialect, loads in (("re2", re2),
                                   ("regexp2", regexp2)):
                self.assertEqual(
                    regex_error(pattern, dialect) is None,
                    bool(loads), f"{pattern!r} {dialect}")

    def test_non_string_and_hostile_input(self):
        self.assertIsNone(regex_error(123, "re2"))
        self.assertIsNone(regex_error(None, "regexp2"))
        for pattern in ("\\" * 5000, "(" * 5000, "[" * 5000,
                        "(?P<" + "a" * 5000, "\\p{" + "a" * 5000):
            regex_error(pattern, "re2")  # must not crash/hang
            regex_error(pattern, "regexp2")


class WiringTest(unittest.TestCase):
    def test_singbox_route_domain_regex_re2(self):
        bad = singbox_route({"domain_regex": [r"(?=foo)bar"],
                             "outbound": "direct"})
        self.assertIn("route/domain-regex-invalid", codes(bad))
        good = singbox_route({"domain_regex": [r"\Qa.b\E"],
                              "outbound": "direct"})
        self.assertNotIn("route/domain-regex-invalid", codes(good))

    def test_singbox_process_and_package_regex(self):
        cfg = singbox_route({"process_path_regex": [r"(foo)\1"],
                             "outbound": "direct"})
        self.assertIn("route/process-path-regex-invalid", codes(cfg))
        cfg = singbox_route({"package_name_regex": [r"a++"],
                             "outbound": "direct"})
        self.assertIn("route/package-name-regex-invalid", codes(cfg))
        cfg = singbox_route(
            {"process_path_regex": [r"^/usr/bin/\p{L}+$"],
             "package_name_regex": [r"^com\.example\..*"],
             "outbound": "direct"})
        self.assertNotIn("route/process-path-regex-invalid",
                         codes(cfg))
        self.assertNotIn("route/package-name-regex-invalid",
                         codes(cfg))

    def test_singbox_dns_domain_regex(self):
        cfg = {"dns": {"servers": [{"type": "local", "tag": "l"}],
                       "rules": [{"domain_regex": [r"(?<=x)y"],
                                  "server": "l"}],
                       "final": "l"},
               "outbounds": [{"type": "direct", "tag": "direct"}]}
        self.assertIn("dns/domain-regex-invalid", codes(cfg))
        cfg["dns"]["rules"][0]["domain_regex"] = [r"\p{Han}+"]
        self.assertNotIn("dns/domain-regex-invalid", codes(cfg))

    def test_singbox_inline_ruleset_regex(self):
        cfg = singbox_route({"rule_set": ["rs"],
                             "outbound": "direct"})
        cfg["route"]["rule_set"] = [{
            "type": "inline", "tag": "rs",
            "rules": [{"type": "logical", "mode": "and", "rules": [
                {"domain_regex": [r"(?=foo)bar"]}]}]}]
        self.assertIn("route/domain-regex-invalid", codes(cfg))

    def test_mihomo_regexp2_engine(self):
        base = {"mixed-port": 7890, "mode": "rule"}
        good = dict(base, rules=[r"DOMAIN-REGEX,(?=foo)bar,DIRECT",
                                 "MATCH,DIRECT"])
        self.assertNotIn("mihomo/rule-regex-invalid", codes(good))
        bad = dict(base, rules=[r"DOMAIN-REGEX,\Qa.b\E,DIRECT",
                                "MATCH,DIRECT"])
        self.assertIn("mihomo/rule-regex-invalid", codes(bad))
        bad2 = dict(base, rules=[
            r"PROCESS-NAME-REGEX,(?P<n>a)b,DIRECT", "MATCH,DIRECT"])
        self.assertIn("mihomo/rule-regex-invalid", codes(bad2))

    def test_xray_regexp_re2(self):
        def xray(pattern):
            return {
                "inbounds": [{"port": 1080, "protocol": "socks",
                              "tag": "in"}],
                "outbounds": [{"protocol": "freedom",
                               "tag": "direct"}],
                "routing": {"rules": [{
                    "type": "field",
                    "domain": ["regexp:" + pattern],
                    "outboundTag": "direct"}]}}
        self.assertIn("xray/routing-domain-regexp-invalid",
                      codes(xray(r"(foo)\1")))
        self.assertNotIn("xray/routing-domain-regexp-invalid",
                         codes(xray(r"\Qa.b\E")))

    def test_severities_are_errors(self):
        for code in ("route/domain-regex-invalid",
                     "route/process-path-regex-invalid",
                     "route/package-name-regex-invalid",
                     "dns/domain-regex-invalid",
                     "mihomo/rule-regex-invalid",
                     "xray/routing-domain-regexp-invalid"):
            self.assertEqual(SEVERITIES[code], "error", code)


if __name__ == "__main__":
    unittest.main()
