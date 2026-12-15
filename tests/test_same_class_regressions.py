"""Same-class regressions for the 2026-12-15 real-device fixes.

Classes hunted:
1. Advice/examples recommending deprecated or conflicting fields
   (download_detour vs http_client; domain_strategy vs domain_resolver).
2. Unknown-key false positives on free-form / provider-keyed maps and
   on fields the project's own spec tables document.
3. Prefix/suffix-whitelist comparison bugs (+.lan class): suffixes
   without a dot boundary, substring country tokens, trailing dots,
   case.
4. YAML parser divergence on plausible real values that merely
   resemble numbers (underscore-led names, fullwidth digits, ...).
"""

import unittest

from ai_proxy_doctor import audit_config
from ai_proxy_doctor.cores import parse_yaml_subset
from ai_proxy_doctor.present import EXAMPLES


def codes(findings):
    return {f.code for f in findings}


def unknown_paths(findings):
    return [f.path for f in findings if "unknown-nested-key" in f.code]


SB_BASE = {
    "dns": {"servers": [
        {"type": "https", "tag": "dns-remote", "server": "1.1.1.1",
         "detour": "proxy"},
        {"type": "https", "tag": "dns-local", "server": "223.5.5.5",
         "detour": "direct"}],
        "final": "dns-remote"},
    "outbounds": [
        {"type": "vless", "tag": "proxy", "server": "example.com",
         "server_port": 443,
         "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
         "tls": {"enabled": True, "server_name": "example.com"}},
        {"type": "direct", "tag": "direct"}],
    "route": {"final": "proxy"},
}


class DeprecatedAdviceTest(unittest.TestCase):
    def test_rule_set_example_uses_http_client_not_download_detour(self):
        example = EXAMPLES["route/rule-set-no-download-detour"]
        self.assertIn("http_client", example)
        self.assertNotIn("download_detour", example)

    def test_direct_ipv6_example_uses_domain_resolver(self):
        example = EXAMPLES["leak/singbox-direct-ipv6-preference"]
        self.assertIn("domain_resolver", example)
        self.assertNotIn('"domain_strategy"', example)

    def test_direct_ipv6_detected_via_domain_resolver_strategy(self):
        cfg = dict(SB_BASE)
        cfg["outbounds"] = [
            SB_BASE["outbounds"][0],
            {"type": "direct", "tag": "direct",
             "domain_resolver": {"server": "dns-local",
                                 "strategy": "prefer_ipv6"}}]
        self.assertIn("leak/singbox-direct-ipv6-preference",
                      codes(audit_config(cfg)))

    def test_direct_ipv6_detected_via_default_domain_resolver(self):
        cfg = dict(SB_BASE)
        cfg["route"] = {"final": "proxy",
                        "default_domain_resolver": {
                            "server": "dns-local",
                            "strategy": "ipv6_only"}}
        self.assertIn("leak/singbox-direct-ipv6-preference",
                      codes(audit_config(cfg)))

    def test_direct_ipv4_domain_resolver_is_quiet(self):
        cfg = dict(SB_BASE)
        cfg["outbounds"] = [
            SB_BASE["outbounds"][0],
            {"type": "direct", "tag": "direct",
             "domain_resolver": {"server": "dns-local",
                                 "strategy": "prefer_ipv4"}}]
        cfg["route"] = {"final": "proxy",
                        "default_domain_resolver": {
                            "server": "dns-local",
                            "strategy": "prefer_ipv6"}}
        # The direct outbound's own resolver overrides the default.
        self.assertNotIn("leak/singbox-direct-ipv6-preference",
                         codes(audit_config(cfg)))


class UnknownKeyFreeFormTest(unittest.TestCase):
    def test_singbox_ssm_api_servers_map_keys_are_paths(self):
        cfg = {
            "inbounds": [{"type": "shadowsocks", "tag": "ss-in",
                          "listen": "127.0.0.1", "listen_port": 8388,
                          "method": "2022-blake3-aes-128-gcm",
                          "password": "AAAAAAAAAAAAAAAAAAAAAA==",
                          "managed": True}],
            "services": [{"type": "ssm-api", "tag": "ssm",
                          "listen": "127.0.0.1", "listen_port": 8080,
                          "servers": {"/": "ss-in",
                                      "/my-api": "ss-in"}}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "direct"}}
        self.assertEqual(unknown_paths(audit_config(cfg)), [])

    def test_singbox_dns01_provider_keys_not_unknown(self):
        cfg = dict(SB_BASE)
        cfg["certificate_providers"] = [{
            "type": "acme", "tag": "acme", "domain": ["example.com"],
            "email": "a@example.com",
            "dns01_challenge": {"provider": "route53",
                                "hosted_zone_id": "Z123",
                                "aws_access_key_id": "AKIA",
                                "aws_secret_access_key": "secret"}}]
        self.assertEqual(unknown_paths(audit_config(cfg)), [])

    def test_mihomo_documented_spec_fields_not_unknown(self):
        cfg = parse_yaml_subset("""
mixed-port: 7890
mode: rule
tun:
  enable: true
  auto-route: true
  auto-redirect: true
  auto-redirect-input-mark: 200
  auto-redirect-output-mark: 201
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver: [https://1.1.1.1/dns-query]
proxies:
  - name: wg1
    type: wireguard
    server: example.com
    port: 51820
    ip: 10.0.0.2/32
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    amnezia-wg-option:
      jc: 4
      jmin: 40
      jmax: 70
      s1: 0
      s2: 0
      h1: '1'
      h2: '2'
  - name: ss1
    type: ss
    server: example.com
    port: 8388
    cipher: aes-128-gcm
    password: secretsecret
    plugin: obfs
    plugin-opts:
      mode: http
      host: example.com
      obfs-host: example.com
proxy-groups:
  - name: G
    type: select
    proxies: [wg1, ss1]
    default-selected: wg1
rules:
  - MATCH,G
""")
        self.assertEqual(unknown_paths(audit_config(cfg, "mihomo")), [])

    def test_mihomo_bogus_nested_key_still_flagged(self):
        cfg = parse_yaml_subset("""
mixed-port: 7890
proxies:
  - name: ss1
    type: ss
    server: example.com
    port: 8388
    cipher: aes-128-gcm
    password: secretsecret
    bogus-key-xyz: 1
rules:
  - MATCH,DIRECT
""")
        self.assertIn("proxies[0].bogus-key-xyz",
                      unknown_paths(audit_config(cfg, "mihomo")))


class PrefixWhitelistTest(unittest.TestCase):
    def _apple_cfg(self, suffixes):
        cfg = dict(SB_BASE)
        cfg["route"] = {"final": "proxy", "rules": [
            {"domain_suffix": suffixes, "outbound": "direct"}]}
        return cfg

    def test_notapple_is_not_apple(self):
        found = codes(audit_config(
            self._apple_cfg(["notapple.com", "fakeicloud.com"])))
        self.assertNotIn("leak/singbox-apple-direct-tradeoff", found)

    def test_apple_suffix_forms_still_detected(self):
        for suffix in ("apple.com", ".apple.com", "icloud.com",
                       ".icloud.com", "apple.com."):
            found = codes(audit_config(self._apple_cfg([suffix])))
            self.assertIn("leak/singbox-apple-direct-tradeoff", found,
                          suffix)

    def _fake_ip_cfg(self, entries):
        return parse_yaml_subset(
            "mixed-port: 7890\ndns:\n  enable: true\n"
            "  enhanced-mode: fake-ip\n"
            "  fake-ip-range: 198.18.0.1/16\n"
            "  nameserver: [https://1.1.1.1/dns-query#disable-qtype-65]\n"
            "  fake-ip-filter:\n"
            + "".join(f"    - '{e}'\n" for e in entries)
            + "proxies:\n  - name: p\n    type: direct\n"
              "rules:\n  - MATCH,DIRECT\n")

    def test_fake_ip_filter_dot_forms(self):
        for entry in (".lan", ".local", "+.lan.", "*.local."):
            found = codes(audit_config(self._fake_ip_cfg([entry]),
                                       "mihomo"))
            self.assertNotIn("leak/mihomo-fake-ip-filter-broad", found,
                             entry)
        for entry in (".com", "+.com.", "*.com"):
            found = codes(audit_config(self._fake_ip_cfg([entry]),
                                       "mihomo"))
            self.assertIn("leak/mihomo-fake-ip-filter-broad", found,
                          entry)

    def test_fake_ip_filter_star_star_is_all(self):
        found = codes(audit_config(self._fake_ip_cfg(["*.*"]), "mihomo"))
        self.assertIn("mihomo/fake-ip-filter-all-blacklist", found)

    def test_cn_substring_in_rule_set_tag_is_not_cn(self):
        cfg = dict(SB_BASE)
        cfg["route"] = {
            "final": "proxy",
            "rule_set": [
                {"type": "remote", "tag": "geosite-cn",
                 "url": "https://example.com/geosite-cn.srs",
                 "download_detour": "direct"},
                {"type": "remote", "tag": "cname-rules",
                 "url": "https://example.com/cname.srs",
                 "download_detour": "direct"}],
            "rules": [{"rule_set": ["geosite-cn"],
                       "outbound": "proxy"},
                      {"rule_set": ["cname-rules"],
                       "outbound": "direct"}]}
        # geosite-cn is mentioned but only cname-rules goes direct:
        # the no-cn-direct info must still fire.
        self.assertIn("route/no-cn-direct", codes(audit_config(cfg)))

    def test_private_host_case_and_trailing_dot(self):
        cfg = dict(SB_BASE)
        cfg["dns"] = {"servers": [
            {"type": "udp", "tag": "dns-lan", "server": "Router.LAN."}],
            "final": "dns-lan"}
        # Plaintext to a LAN stub is INFO; to a public resolver it
        # would be WARN/ERROR.  Case/trailing-dot must not upgrade it.
        plaintext = [f for f in audit_config(cfg)
                     if f.code == "dns/plaintext"]
        self.assertTrue(plaintext)
        self.assertTrue(all(f.severity.value == "info"
                            for f in plaintext), plaintext)


class YamlNumericLikeTest(unittest.TestCase):
    def parse(self, token):
        return parse_yaml_subset(f"k: {token}\n")["k"]

    def test_underscore_led_or_trailing_is_string(self):
        for token in ("_100", "100_", "1__2", "+_1", "-_1",
                      "_1.5", "1_.5", "1._5", "1.5_", "1e_5",
                      "0x_1f"):
            self.assertEqual(self.parse(token), token, token)

    def test_unicode_digits_are_strings(self):
        for token in ("١٢٣", "１２３"):
            self.assertEqual(self.parse(token), token, token)

    def test_valid_underscore_numbers_still_parse(self):
        self.assertEqual(self.parse("1_000_000"), 1000000)
        self.assertEqual(self.parse("0x1_f"), 31)
        self.assertEqual(self.parse("1_000.5"), 1000.5)
        self.assertEqual(self.parse("1_0e1_0"), 1e11)

    def test_plain_numbers_still_parse(self):
        self.assertEqual(self.parse("443"), 443)
        self.assertEqual(self.parse("-1"), -1)
        self.assertEqual(self.parse("0x1f"), 31)
        self.assertEqual(self.parse("0o17"), 15)
        self.assertEqual(self.parse("017"), 15)
        self.assertEqual(self.parse("1.5"), 1.5)
        self.assertEqual(self.parse(".5"), 0.5)
        self.assertEqual(self.parse("5."), 5.0)
        self.assertEqual(self.parse("1e5"), 100000.0)
        # Hex-looking short-id overflow stays a string (0.25.2).
        self.assertEqual(self.parse("12345678e9012345"),
                         "12345678e9012345")


if __name__ == "__main__":
    unittest.main()
