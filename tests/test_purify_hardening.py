"""Purify hardening: Apple/TUN-exclude conflicts, Apple auth/push
split guidance, and the DNS-bootstrap gaps not covered elsewhere.

Precision contract under test: every check fires only on the
combination it names. Either half alone (17.0.0.0/8 exclusion with
Apple direct, Apple proxy with its exceptions, encrypted DNS with
a usable bootstrap) stays silent, and outbound class is determined
from the outbounds list, not from tag names.
"""

import copy
import unittest

from ai_proxy_doctor import audit_config
from ai_proxy_doctor.hardening import DEFS, classify, mihomo_extra, \
    singbox_extra
from ai_proxy_doctor.present import TITLES, ZH

NEW_CODES = {
    "leak/singbox-tun-exclude-defeats-apple-proxy": "warn",
    "leak/singbox-apple-auth-no-direct-exception": "info",
    "leak/singbox-apple-cable-ua5v-not-proxy": "info",
    "leak/singbox-apple-push-proxy-risk": "info",
    "leak/singbox-dns-bootstrap-resolver-unsafe": "warn",
    "leak/mihomo-dns-bootstrap-no-default-nameserver": "warn",
}


def sb(rules, final="proxy", exclude=None, dns_servers=None,
       outbounds=None, route_extra=None):
    tun = {"type": "tun", "tag": "tun-in",
           "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
           "auto_route": True}
    if exclude is not None:
        tun["route_exclude_address"] = exclude
    route = {"rules": [{"action": "sniff"},
                       {"protocol": "dns", "action": "hijack-dns"}]
             + rules,
             "final": final, "auto_detect_interface": True}
    route.update(route_extra or {})
    return {
        "dns": {"servers": dns_servers if dns_servers is not None else [
            {"type": "https", "tag": "dns-remote",
             "server": "1.1.1.1", "detour": "proxy"}],
            "final": "dns-remote"},
        "inbounds": [tun],
        "outbounds": outbounds if outbounds is not None else [
            {"type": "selector", "tag": "proxy",
             "outbounds": ["node-1"]},
            {"type": "vless", "tag": "node-1",
             "server": "192.0.2.1", "server_port": 443,
             "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
             "tls": {"enabled": True,
                     "server_name": "www.example.com"}},
            {"type": "direct", "tag": "direct"}],
        "route": route,
    }


APPLE_PROXY = {"domain_suffix": ["apple.com", "icloud.com"],
               "outbound": "proxy"}
MAINTAINER_PATTERN = [
    {"domain": ["cable.auth.com", "push.apple.com"],
     "outbound": "direct"},
    {"domain": ["cable.ua5v.com"], "outbound": "proxy"},
    dict(APPLE_PROXY),
]


def codes(extra):
    return {code for code, _path, _detail in extra}


class RegistryTest(unittest.TestCase):
    def test_new_codes_registered_bilingual(self):
        for code, severity in NEW_CODES.items():
            self.assertIn(code, DEFS)
            sev, title, ztitle, problem, zproblem, fix, zfix, \
                example = DEFS[code]
            self.assertEqual(sev, severity, code)
            for text in (title, problem, fix, example):
                self.assertTrue(text.strip(), code)
            for text in (ztitle, zproblem, zfix):
                self.assertTrue(
                    any("\u4e00" <= ch <= "\u9fff" for ch in text),
                    code)
            self.assertIn(code, TITLES)
            self.assertIn(code, ZH)
            self.assertIn("leak", classify(code))

    def test_apple_guidance_is_optional_not_forced(self):
        # Maintainer correction: Apple-to-proxy is a personal-machine
        # choice, never a project default. Guidance stays info,
        # framed optional / decide-by-situation; only the TUN
        # intent-conflict is warn, and it recommends neither side.
        for code in ("leak/singbox-apple-auth-no-direct-exception",
                     "leak/singbox-apple-cable-ua5v-not-proxy",
                     "leak/singbox-apple-push-proxy-risk"):
            sev, title, ztitle, problem, zproblem, fix, zfix, _ = \
                DEFS[code]
            self.assertEqual(sev, "info", code)
            self.assertIn("Optional", title, code)
            self.assertIn("可选", ztitle, code)
            self.assertIn("sensible default", problem, code)
            self.assertIn("合理默认", zproblem, code)
            self.assertIn("Optional", fix, code)
            self.assertIn("可选", zfix, code)
        _sev, _t, _zt, problem, zproblem, fix, zfix, _ = DEFS[
            "leak/singbox-tun-exclude-defeats-apple-proxy"]
        self.assertIn("consistency check", problem)
        self.assertIn("not a recommendation to proxy Apple", problem)
        self.assertIn("一致性检查", zproblem)
        self.assertIn("neither", fix)
        self.assertIn("不强制", zfix)
        # Apple direct remains the sensible-default tradeoff info.
        self.assertEqual(
            DEFS["leak/singbox-apple-direct-tradeoff"][0], "info")


class TunExcludeConflictTest(unittest.TestCase):
    def test_exclude_plus_apple_proxy_warns(self):
        cfg = sb([dict(APPLE_PROXY)], exclude=["17.0.0.0/8"])
        self.assertIn("leak/singbox-tun-exclude-defeats-apple-proxy",
                      codes(singbox_extra(cfg)))

    def test_geosite_apple_rule_set_and_icloud_only(self):
        cfg = sb([{"rule_set": ["geosite-apple"],
                   "outbound": "proxy"}],
                 exclude=["0.0.0.0/1"],
                 route_extra={"rule_set": [
                     {"type": "remote", "tag": "geosite-apple",
                      "format": "binary",
                      "url": "https://example.com/geosite-apple.srs"}]})
        self.assertIn("leak/singbox-tun-exclude-defeats-apple-proxy",
                      codes(singbox_extra(cfg)))
        cfg = sb([{"domain_suffix": ["icloud.com"],
                   "outbound": "node-1"}], exclude=["17.0.0.0/8"])
        self.assertIn("leak/singbox-tun-exclude-defeats-apple-proxy",
                      codes(singbox_extra(cfg)))

    def test_either_half_alone_is_silent(self):
        # Exclusion with Apple direct: deliberate APNs setup.
        cfg = sb([{"domain_suffix": ["apple.com"],
                   "outbound": "direct"}], final="direct",
                 exclude=["17.0.0.0/8"])
        self.assertNotIn(
            "leak/singbox-tun-exclude-defeats-apple-proxy",
            codes(singbox_extra(cfg)))
        # Apple proxy without exclusion: normal split.
        cfg = sb([dict(APPLE_PROXY)])
        self.assertNotIn(
            "leak/singbox-tun-exclude-defeats-apple-proxy",
            codes(singbox_extra(cfg)))
        # Narrow Apple subnet exclusion is not the /8 conflict.
        cfg = sb([dict(APPLE_PROXY)], exclude=["17.57.144.0/21"])
        self.assertNotIn(
            "leak/singbox-tun-exclude-defeats-apple-proxy",
            codes(singbox_extra(cfg)))

    def test_shadowed_or_unknown_proxy_is_silent(self):
        # Earlier Apple-direct rule shadows the proxy rule.
        cfg = sb([{"domain_suffix": ["apple.com", "icloud.com"],
                   "outbound": "direct"}, dict(APPLE_PROXY)],
                 exclude=["17.0.0.0/8"])
        self.assertNotIn(
            "leak/singbox-tun-exclude-defeats-apple-proxy",
            codes(singbox_extra(cfg)))
        # Tag named "proxy" but not in outbounds: class unknown,
        # never guessed from the name.
        cfg = sb([dict(APPLE_PROXY)], exclude=["17.0.0.0/8"],
                 outbounds=[{"type": "direct", "tag": "direct"}])
        self.assertNotIn(
            "leak/singbox-tun-exclude-defeats-apple-proxy",
            codes(singbox_extra(cfg)))
        # Selector whose members are all direct is direct.
        cfg = sb([dict(APPLE_PROXY)], exclude=["17.0.0.0/8"],
                 outbounds=[
                     {"type": "selector", "tag": "proxy",
                      "outbounds": ["direct"]},
                     {"type": "direct", "tag": "direct"}])
        self.assertNotIn(
            "leak/singbox-tun-exclude-defeats-apple-proxy",
            codes(singbox_extra(cfg)))


class AppleSplitGuidanceTest(unittest.TestCase):
    def test_maintainer_pattern_is_silent(self):
        cfg = sb(copy.deepcopy(MAINTAINER_PATTERN))
        got = codes(singbox_extra(cfg))
        for code in NEW_CODES:
            self.assertNotIn(code, got)

    def test_no_exceptions_final_proxy(self):
        cfg = sb([dict(APPLE_PROXY)], final="proxy")
        got = codes(singbox_extra(cfg))
        self.assertIn("leak/singbox-apple-auth-no-direct-exception",
                      got)
        self.assertIn("leak/singbox-apple-push-proxy-risk", got)
        # cable.ua5v.com follows the proxy final: no finding.
        self.assertNotIn("leak/singbox-apple-cable-ua5v-not-proxy",
                         got)

    def test_final_direct_covers_auth_but_not_ua5v_or_push(self):
        cfg = sb([dict(APPLE_PROXY)], final="direct")
        got = codes(singbox_extra(cfg))
        self.assertNotIn(
            "leak/singbox-apple-auth-no-direct-exception", got)
        self.assertIn("leak/singbox-apple-cable-ua5v-not-proxy", got)
        self.assertIn("leak/singbox-apple-push-proxy-risk", got)

    def test_exceptions_after_apple_rule_are_shadowed(self):
        # push.apple.com is covered by the apple.com suffix, so a
        # later direct exception is shadowed; cable.auth.com is
        # not covered by that suffix, so its later exception still
        # takes effect and must not fire.
        cfg = sb([dict(APPLE_PROXY)] + copy.deepcopy(MAINTAINER_PATTERN[:2]))
        got = codes(singbox_extra(cfg))
        self.assertNotIn("leak/singbox-apple-auth-no-direct-exception",
                         got)
        self.assertIn("leak/singbox-apple-push-proxy-risk", got)

    def test_explicit_cable_auth_proxy_fires(self):
        cfg = sb([{"domain": ["cable.auth.com"],
                   "outbound": "proxy"},
                  {"domain": ["push.apple.com"],
                   "outbound": "direct"},
                  {"domain": ["cable.ua5v.com"],
                   "outbound": "proxy"},
                  dict(APPLE_PROXY)])
        self.assertIn("leak/singbox-apple-auth-no-direct-exception",
                      codes(singbox_extra(cfg)))

    def test_no_apple_proxy_no_guidance(self):
        # Apple direct and global-proxy-by-final are both silent:
        # guidance only fires on an explicit Apple-proxy split.
        for cfg in (sb([{"domain_suffix": ["apple.com"],
                         "outbound": "direct"}], final="proxy"),
                    sb([], final="proxy")):
            got = codes(singbox_extra(cfg))
            self.assertNotIn(
                "leak/singbox-apple-auth-no-direct-exception", got)
            self.assertNotIn(
                "leak/singbox-apple-cable-ua5v-not-proxy", got)
            self.assertNotIn("leak/singbox-apple-push-proxy-risk",
                             got)

    def test_explicit_push_proxy_warns_even_if_apple_direct(self):
        cfg = sb([{"domain": ["push.apple.com"],
                   "outbound": "proxy"},
                  {"domain_suffix": ["apple.com"],
                   "outbound": "direct"}], final="direct")
        self.assertIn("leak/singbox-apple-push-proxy-risk",
                      codes(singbox_extra(cfg)))

    def test_push_suppressed_by_tun_exclude_and_port_scope(self):
        # 17/8 exclusion bypasses the tunnel: conflict check owns
        # this shape, push-risk must not double-fire.
        cfg = sb([dict(APPLE_PROXY)], exclude=["17.0.0.0/8"])
        got = codes(singbox_extra(cfg))
        self.assertNotIn("leak/singbox-apple-push-proxy-risk", got)
        self.assertIn("leak/singbox-tun-exclude-defeats-apple-proxy",
                      got)
        # Apple proxy scoped to 443 leaves APNs 5223 to final.
        cfg = sb([{"domain_suffix": ["apple.com"], "port": [443],
                   "outbound": "proxy"}], final="direct")
        self.assertNotIn("leak/singbox-apple-push-proxy-risk",
                         codes(singbox_extra(cfg)))

    def test_logical_or_apple_rule(self):
        cfg = sb([{"type": "logical", "mode": "or",
                   "rules": [{"domain_suffix": ["apple.com"]},
                             {"domain_suffix": ["icloud.com"]}],
                   "outbound": "proxy"}], final="proxy")
        self.assertIn("leak/singbox-apple-auth-no-direct-exception",
                      codes(singbox_extra(cfg)))


class SingboxBootstrapGapTest(unittest.TestCase):
    CODE = "leak/singbox-dns-bootstrap-resolver-unsafe"

    def extra(self, servers, route_extra=None):
        cfg = sb([], dns_servers=servers, route_extra=route_extra)
        return codes(singbox_extra(cfg))

    def test_self_and_cycle(self):
        self.assertIn(self.CODE, self.extra([
            {"type": "https", "tag": "dns-remote",
             "server": "dns.google", "detour": "proxy",
             "domain_resolver": "dns-remote"}]))
        self.assertIn(self.CODE, self.extra([
            {"type": "https", "tag": "a", "server": "dns.google",
             "domain_resolver": "b"},
            {"type": "tls", "tag": "b", "server": "dns.quad9.net",
             "domain_resolver": {"server": "a"}}]))

    def test_fakeip_and_hosts_without_entry(self):
        self.assertIn(self.CODE, self.extra([
            {"type": "https", "tag": "dns-remote",
             "server": "dns.google", "domain_resolver": "dns-fakeip"},
            {"type": "fakeip", "tag": "dns-fakeip",
             "inet4_range": "198.18.0.0/15"}]))
        self.assertIn(self.CODE, self.extra([
            {"type": "https", "tag": "dns-remote",
             "server": "dns.google", "domain_resolver": "dns-hosts"},
            {"type": "hosts", "tag": "dns-hosts",
             "predefined": {"example.com": ["192.0.2.1"]}}]))
        # A hosts entry for the DoH hostname is a real bootstrap.
        self.assertNotIn(self.CODE, self.extra([
            {"type": "https", "tag": "dns-remote",
             "server": "dns.google", "domain_resolver": "dns-hosts"},
            {"type": "hosts", "tag": "dns-hosts",
             "predefined": {"dns.google": ["8.8.8.8"]}}]))

    def test_per_server_plaintext_resolver(self):
        self.assertIn(self.CODE, self.extra([
            {"type": "https", "tag": "dns-remote",
             "server": "dns.google", "detour": "direct",
             "domain_resolver": "dns-plain"},
            {"type": "udp", "tag": "dns-plain",
             "server": "223.5.5.5"}]))

    def test_covered_shapes_do_not_double_fire(self):
        # No resolver at all: dns/server-bootstrap owns it.
        self.assertNotIn(self.CODE, self.extra([
            {"type": "https", "tag": "dns-remote",
             "server": "dns.google", "detour": "proxy"}]))
        # Plaintext default resolver: doh-bootstrap-local owns it.
        got = self.extra(
            [{"type": "https", "tag": "dns-remote",
              "server": "dns.google", "detour": "proxy"},
             {"type": "local", "tag": "dns-local"}],
            route_extra={"default_domain_resolver": "dns-local"})
        self.assertNotIn(self.CODE, got)
        self.assertIn("leak/singbox-doh-bootstrap-local", got)
        # IP-literal encrypted server / IP-addressed encrypted
        # resolver: usable bootstrap, silent.
        self.assertNotIn(self.CODE, self.extra([
            {"type": "https", "tag": "dns-remote",
             "server": "1.1.1.1", "detour": "proxy"}]))
        self.assertNotIn(self.CODE, self.extra([
            {"type": "https", "tag": "dns-remote",
             "server": "dns.google", "domain_resolver": "dns-boot"},
            {"type": "https", "tag": "dns-boot",
             "server": "223.5.5.5", "detour": "direct"}]))


class MihomoBootstrapGapTest(unittest.TestCase):
    CODE = "leak/mihomo-dns-bootstrap-no-default-nameserver"

    def test_domain_doh_without_default_nameserver(self):
        for dns in (
                {"enable": True,
                 "nameserver": ["https://dns.google/dns-query#PROXY"]},
                {"enable": True, "nameserver": ["https://1.1.1.1/dns-query"],
                 "proxy-server-nameserver": ["tls://dns.alidns.com"]},
                {"enable": True, "nameserver": ["https://1.1.1.1/dns-query"],
                 "nameserver-policy": {
                     "geosite:cn": ["https://doh.pub/dns-query"]}},
                {"enable": True, "default-nameserver": [],
                 "fallback": ["https://dns.quad9.net/dns-query"]}):
            self.assertIn(self.CODE,
                          codes(mihomo_extra({"dns": dns})), dns)

    def test_bootstrap_present_or_unneeded_is_silent(self):
        for cfg in (
                {"dns": {"enable": True,
                         "default-nameserver": ["223.5.5.5"],
                         "nameserver": ["https://dns.google/dns-query"]}},
                {"dns": {"enable": True,
                         "nameserver": ["https://1.1.1.1/dns-query#PROXY",
                                        "tls://8.8.8.8"]}},
                # Present-but-domain default is the existing
                # mihomo/default-nameserver-not-ip check's shape.
                {"dns": {"enable": True,
                         "default-nameserver": ["dns.example.com"],
                         "nameserver": ["https://dns.google/dns-query"]}},
                {"dns": {"enable": False,
                         "nameserver": ["https://dns.google/dns-query"]}},
                {"hosts": {"dns.google": "8.8.8.8"},
                 "dns": {"enable": True,
                         "nameserver": ["https://dns.google/dns-query"]}}):
            self.assertNotIn(self.CODE,
                             codes(mihomo_extra(cfg)), cfg)


class AuditIntegrationTest(unittest.TestCase):
    def test_audit_surfaces_new_codes_with_severity(self):
        cfg = sb([dict(APPLE_PROXY)], final="proxy",
                 exclude=["17.0.0.0/8"])
        findings = {f.code: f for f in audit_config(cfg, core="sing-box")}
        self.assertIn("leak/singbox-tun-exclude-defeats-apple-proxy",
                      findings)
        self.assertEqual(
            findings["leak/singbox-tun-exclude-defeats-apple-proxy"]
            .severity.value, "warn")
        self.assertIn("leak/singbox-apple-auth-no-direct-exception",
                      findings)


if __name__ == "__main__":
    unittest.main()
