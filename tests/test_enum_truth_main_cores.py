"""Enum severity/case truth audit for sing-box / mihomo / Xray.

v0.59.0: the v0.57.0 method applied to the three main cores.  Bogus
and case-variant enum values were probed against the official
kernels on this machine (sing-box 1.14.10 `check`, mihomo 1.19.35
`-t`, Xray 26.11.9 `run -test`; placeholder configs only) and the
doctor's severity/case handling corrected to match measurement:

Measured startup rejections that were warn or silent (now error):
- sing-box dns.strategy (case-sensitive), utls fingerprint
  (case-sensitive; versioned names like chrome_120 are rejected by
  1.14.10 too), certificate provider type (case-sensitive),
  log.level capitalisation (INFO rejected).
- mihomo ss cipher (case-sensitive), proxy-group type, DNS server
  entries with an unknown scheme or a space, default-nameserver
  hostnames ("default nameserver should be pure IP").
- Xray tls/reality fingerprint, log maskAddress.

Measured loads that were error (now warn -- value silently
defaulted/ignored, so the setting does not do what it says):
- sing-box tun stack (any value passes `check`), tuic
  udp_relay_mode.
- mihomo tun dns-hijack entries (not validated by `-t`).
- Xray loglevel, dns queryStrategy (top-level and per-server),
  routing domainStrategy, routing rule network, vmess user
  security, tls min/maxVersion.  (freedom/sockopt domainStrategy
  DO reject and stay error -- Xray is inconsistent here.)

False positives fixed: sing-box log.level "warning" loads;
Xray fingerprint "Chrome" loads (case-insensitive).

New warnings for silently-ignored values: mihomo per-proxy
client-fingerprint (unknown values load and apply no fingerprint),
Xray routing domainMatcher (a real field previously reported as
unknown; bogus values load silently).  mihomo
global-client-fingerprint is removed in current mihomo (kernel
logs the removal, value has no effect): info -> warn, wording
updated.
"""
import copy
import unittest

from ai_proxy_doctor import Severity
from ai_proxy_doctor.checks import audit_config
from ai_proxy_doctor.cores import audit_mihomo, audit_xray

E, W, I = Severity.ERROR, Severity.WARN, Severity.INFO
UUID = "11111111-2222-3333-4444-555555555555"


def sb(cfg):
    return {f.code: f.severity for f in audit_config(cfg, core="sing-box")}


def sb_base():
    return {"log": {"level": "info"},
            "outbounds": [{"type": "direct", "tag": "d"}],
            "route": {"final": "d"}}


def mi(cfg):
    return {f.code: f.severity for f in audit_mihomo(cfg)}


def xr(cfg):
    return {f.code: f.severity for f in audit_xray(cfg)}


class SingBoxEnumTruthTest(unittest.TestCase):
    def test_log_level_warning_loads(self):
        cfg = sb_base(); cfg["log"]["level"] = "warning"
        self.assertNotIn("log/level-unknown", sb(cfg))

    def test_log_level_case_rejected(self):
        cfg = sb_base(); cfg["log"]["level"] = "INFO"
        self.assertEqual(sb(cfg).get("log/level-unknown"), E)

    def test_dns_strategy_bogus_error(self):
        cfg = sb_base()
        cfg["dns"] = {"servers": [{"type": "local", "tag": "l"}],
                      "strategy": "bogus", "final": "l"}
        self.assertEqual(sb(cfg).get("dns/unknown-strategy"), E)

    def test_dns_strategy_case_rejected(self):
        cfg = sb_base()
        cfg["dns"] = {"servers": [{"type": "local", "tag": "l"}],
                      "strategy": "Prefer_IPv4", "final": "l"}
        self.assertEqual(sb(cfg).get("dns/unknown-strategy"), E)

    def test_tun_stack_bogus_warn_not_error(self):
        cfg = sb_base()
        cfg["inbounds"] = [{"type": "tun", "tag": "t",
                            "address": ["172.19.0.1/30"],
                            "stack": "bogus"}]
        self.assertEqual(sb(cfg).get("inbound/tun-stack-unknown"), W)

    def _trojan_utls(self, fp):
        cfg = sb_base()
        cfg["outbounds"].append({
            "type": "trojan", "tag": "t", "server": "example.com",
            "server_port": 443, "password": "a-long-password-1",
            "tls": {"enabled": True,
                    "utls": {"enabled": True, "fingerprint": fp}}})
        return sb(cfg)

    def test_utls_bogus_error(self):
        self.assertEqual(
            self._trojan_utls("bogus").get("tls/utls-fingerprint-unknown"),
            E)

    def test_utls_case_rejected(self):
        self.assertEqual(
            self._trojan_utls("Chrome").get("tls/utls-fingerprint-unknown"),
            E)

    def test_utls_versioned_rejected(self):
        self.assertEqual(
            self._trojan_utls("chrome_120").get(
                "tls/utls-fingerprint-unknown"), E)

    def test_utls_chrome_quiet(self):
        self.assertNotIn("tls/utls-fingerprint-unknown",
                         self._trojan_utls("chrome"))

    def test_cert_provider_bogus_error(self):
        cfg = sb_base()
        cfg["certificate_providers"] = [{"type": "bogus", "tag": "c"}]
        self.assertEqual(
            sb(cfg).get("certificate/provider-type-unknown"), E)

    def test_cert_provider_case_rejected(self):
        cfg = sb_base()
        cfg["certificate_providers"] = [
            {"type": "ACME", "tag": "c", "domain": ["example.com"]}]
        self.assertEqual(
            sb(cfg).get("certificate/provider-type-unknown"), E)

    def test_tuic_udp_relay_bogus_warn(self):
        cfg = sb_base()
        cfg["outbounds"].append({
            "type": "tuic", "tag": "t", "server": "example.com",
            "server_port": 443, "uuid": UUID,
            "password": "a-long-password-1",
            "udp_relay_mode": "bogus",
            "tls": {"enabled": True, "server_name": "example.com"}})
        self.assertEqual(
            sb(cfg).get("outbound/tuic-udp-relay-mode-unknown"), W)


class MihomoEnumTruthTest(unittest.TestCase):
    def test_ss_cipher_bogus_error(self):
        found = mi({"proxies": [{"name": "a", "type": "ss",
                                 "server": "example.com", "port": 443,
                                 "cipher": "bogus",
                                 "password": "a-long-password-1"}],
                    "rules": ["MATCH,a"]})
        self.assertEqual(found.get("mihomo/proxy-ss-cipher-unknown"), E)

    def test_ss_cipher_case_rejected(self):
        found = mi({"proxies": [{"name": "a", "type": "ss",
                                 "server": "example.com", "port": 443,
                                 "cipher": "AES-128-GCM",
                                 "password": "a-long-password-1"}],
                    "rules": ["MATCH,a"]})
        self.assertEqual(found.get("mihomo/proxy-ss-cipher-unknown"), E)

    def test_group_type_bogus_error(self):
        found = mi({"proxy-groups": [{"name": "g", "type": "bogus",
                                      "proxies": ["DIRECT"]}],
                    "rules": ["MATCH,g"]})
        self.assertEqual(found.get("mihomo/group-type-unknown"), E)

    def test_dns_hijack_bogus_warn(self):
        found = mi({"tun": {"enable": True, "dns-hijack": ["bogus"]},
                    "rules": ["MATCH,DIRECT"]})
        self.assertEqual(found.get("mihomo/tun-dns-hijack-invalid"), W)

    def test_nameserver_bogus_scheme_error(self):
        found = mi({"dns": {"enable": True,
                            "nameserver": ["bogus://1.1.1.1"]},
                    "rules": ["MATCH,DIRECT"]})
        self.assertEqual(found.get("mihomo/dns-nameserver-invalid"), E)

    def test_default_nameserver_hostname_error(self):
        found = mi({"dns": {"enable": True,
                            "default-nameserver": ["dns.example.com"],
                            "nameserver": ["1.1.1.1"]},
                    "rules": ["MATCH,DIRECT"]})
        self.assertEqual(found.get("mihomo/default-nameserver-hostname"), E)
        self.assertNotIn("mihomo/default-nameserver-not-ip", found)

    def test_default_nameserver_bad_ip_warn(self):
        # 999.999.999.999 loads in the kernel; keep warn.
        found = mi({"dns": {"enable": True,
                            "default-nameserver": ["999.999.999.999"],
                            "nameserver": ["1.1.1.1"]},
                    "rules": ["MATCH,DIRECT"]})
        self.assertEqual(found.get("mihomo/default-nameserver-not-ip"), W)

    def test_global_fingerprint_removed_warn(self):
        found = mi({"global-client-fingerprint": "chrome",
                    "rules": ["MATCH,DIRECT"]})
        self.assertEqual(found.get("mihomo/global-fingerprint-deprecated"),
                         W)

    def _trojan_fp(self, fp):
        return mi({"proxies": [{"name": "a", "type": "trojan",
                                "server": "example.com", "port": 443,
                                "password": "a-long-password-1",
                                "client-fingerprint": fp}],
                   "rules": ["MATCH,a"]})

    def test_client_fingerprint_bogus_warn(self):
        self.assertEqual(
            self._trojan_fp("bogus").get(
                "mihomo/proxy-client-fingerprint-unknown"), W)

    def test_client_fingerprint_known_quiet(self):
        for fp in ("chrome", "firefox", "safari", "ios", "android",
                   "edge", "360", "qq", "random", "randomized",
                   "chrome_120"):
            self.assertNotIn(
                "mihomo/proxy-client-fingerprint-unknown",
                self._trojan_fp(fp), fp)


class XrayEnumTruthTest(unittest.TestCase):
    def test_silently_defaulted_enums_warn(self):
        cases = [
            ({"log": {"loglevel": "bogus"}}, "xray/log-level-unknown"),
            ({"dns": {"queryStrategy": "bogus",
                      "servers": ["1.1.1.1"]}},
             "xray/dns-query-strategy-unknown"),
            ({"dns": {"servers": [{"address": "1.1.1.1",
                                   "queryStrategy": "bogus"}]}},
             "xray/dns-server-query-strategy-unknown"),
            ({"routing": {"domainStrategy": "bogus"}},
             "xray/routing-domain-strategy-unknown"),
            ({"routing": {"rules": [{"type": "field",
                                     "network": "bogus",
                                     "outboundTag": "d"}]}},
             "xray/routing-rule-network-unknown"),
        ]
        for extra, code in cases:
            cfg = {"outbounds": [{"protocol": "freedom", "tag": "d"}]}
            cfg.update(extra)
            self.assertEqual(xr(cfg).get(code), W, code)

    def test_vmess_security_bogus_warn(self):
        cfg = {"outbounds": [{"protocol": "vmess", "settings": {
            "vnext": [{"address": "example.com", "port": 443,
                       "users": [{"id": UUID, "security": "bogus"}]}]}}]}
        self.assertEqual(xr(cfg).get("xray/vmess-user-security-unknown"), W)

    def _tls(self, **kw):
        return {"outbounds": [{"protocol": "vless", "settings": {
            "vnext": [{"address": "example.com", "port": 443,
                       "users": [{"id": UUID,
                                  "encryption": "none"}]}]},
            "streamSettings": {"security": "tls",
                               "tlsSettings": kw}}]}

    def test_tls_version_bogus_warn(self):
        self.assertEqual(
            xr(self._tls(minVersion="bogus")).get(
                "xray/tls-min-version-unknown"), W)
        self.assertEqual(
            xr(self._tls(maxVersion="bogus")).get(
                "xray/tls-max-version-unknown"), W)

    def test_tls_fingerprint_bogus_error(self):
        self.assertEqual(
            xr(self._tls(fingerprint="bogus")).get(
                "xray/tls-fingerprint-unknown"), E)

    def test_tls_fingerprint_case_loads(self):
        self.assertNotIn("xray/tls-fingerprint-unknown",
                         xr(self._tls(fingerprint="Chrome")))

    def test_mask_address_bogus_error(self):
        cfg = {"log": {"maskAddress": "bogus"},
               "outbounds": [{"protocol": "freedom"}]}
        self.assertEqual(xr(cfg).get("xray/log-mask-address-unknown"), E)

    def test_domain_matcher_known_field(self):
        cfg = {"routing": {"domainMatcher": "hybrid"},
               "outbounds": [{"protocol": "freedom"}]}
        found = xr(cfg)
        self.assertNotIn("xray/unknown-field-routing", found)
        self.assertNotIn("xray/routing-domain-matcher-unknown", found)

    def test_domain_matcher_bogus_warn(self):
        cfg = {"routing": {"domainMatcher": "bogus"},
               "outbounds": [{"protocol": "freedom"}]}
        self.assertEqual(
            xr(cfg).get("xray/routing-domain-matcher-unknown"), W)

    def test_freedom_domain_strategy_stays_error(self):
        cfg = {"outbounds": [{"protocol": "freedom", "settings": {
            "domainStrategy": "bogus"}}]}
        self.assertEqual(
            xr(cfg).get("xray/freedom-domain-strategy-unknown"), E)


if __name__ == "__main__":
    unittest.main()
