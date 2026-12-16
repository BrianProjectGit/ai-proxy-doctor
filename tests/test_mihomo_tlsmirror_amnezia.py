"""mihomo tlsmirror-opts internals + AmneziaWG version gates (v0.29.0).

Semantics verified against the official wiki 2026-12-16:
proxies/tls (tlsmirror is VMess-only, requires tls: true, primary-key
is required base64 of 32 bytes, embedded-traffic-generator steps with
next-step weight/goto-location) and proxies/wg (AmneziaWG field
version gates; only version 3 uses the v3 implementation; h1-h4 are
single ints in v1.0/v1.5 and ranges in v2+).
"""
import unittest
from pathlib import Path

from ai_proxy_doctor import Severity, audit_config
from ai_proxy_doctor.cores import parse_yaml_subset

KEY = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
ROOT = Path(__file__).resolve().parent.parent


def codes(cfg):
    return [f.code for f in audit_config(cfg, "mihomo")]


def vmess(tm, **over):
    proxy = {"name": "v", "type": "vmess", "server": "example.com",
             "port": 443, "uuid": "11111111-2222-3333-4444-555555555555",
             "cipher": "auto", "tls": True, "servername": "example.com",
             "tlsmirror-opts": tm}
    proxy.update(over)
    return {"mixed-port": 7890, "mode": "rule", "proxies": [proxy],
            "rules": ["MATCH,DIRECT"]}


def wg(awg):
    return {"mixed-port": 7890, "mode": "rule", "proxies": [{
        "name": "wg", "type": "wireguard", "server": "162.159.192.1",
        "port": 2480, "ip": "172.16.0.2",
        "private-key": "eCtXsJZ27+4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU=",
        "public-key": "Cr8hWlKvtDt7nrvf+f0brNQQzabAqrjfBvas9pmowjo=",
        "allowed-ips": ["0.0.0.0/0"], "udp": True,
        "amnezia-wg-option": awg}], "rules": ["MATCH,DIRECT"]}


class TlsmirrorTest(unittest.TestCase):
    def test_official_shape_clean(self):
        cfg = vmess({
            "primary-key": KEY,
            "explicit-nonce-ciphersuites": [49195, 49196, 49200],
            "defer-instance-derived-write-time": {
                "base-nanoseconds": 0,
                "uniform-random-multiplier-nanoseconds": 0},
            "transport-layer-padding": {"enabled": False},
            "connection-enrolment": {"primary-egress-outbound": ""},
            "sequence-watermarking-enabled": False,
            "embedded-traffic-generator": {"steps": [{
                "name": "example", "host": "example.com", "path": "/",
                "method": "GET",
                "headers": [{"name": "User-Agent", "value": "mihomo"},
                            {"name": "Accept",
                             "values": ["text/html"]}],
                "connection-ready": True,
                "connection-recall-exit": True,
                "h2-do-not-wait-for-download-finish": False,
                "wait-time": {"base-nanoseconds": 1000000000,
                              "uniform-random-multiplier-nanoseconds": 0},
                "next-step": [{"weight": 1, "goto-location": 0}]}]}})
        bad = [c for c in codes(cfg) if "tlsmirror" in c]
        self.assertEqual(bad, [])

    def test_non_vmess_and_without_tls(self):
        cfg = vmess({"primary-key": KEY}, type="vless", tls=False)
        got = codes(cfg)
        self.assertIn("mihomo/proxy-tlsmirror-non-vmess", got)
        self.assertIn("mihomo/proxy-tlsmirror-without-tls", got)

    def test_primary_key_missing_and_malformed(self):
        self.assertIn(
            "mihomo/proxy-tlsmirror-opts-primary-key-missing",
            codes(vmess({})))
        self.assertIn(
            "mihomo/proxy-tlsmirror-primary-key-malformed",
            codes(vmess({"primary-key": "aGVsbG8="})))  # 5 bytes
        self.assertIn(
            "mihomo/proxy-tlsmirror-primary-key-malformed",
            codes(vmess({"primary-key": "not!!base64"})))

    def test_ciphersuite_invalid(self):
        for suites in ([49195, "49196"], [70000], [-1], [True]):
            self.assertIn(
                "mihomo/proxy-tlsmirror-ciphersuite-invalid",
                codes(vmess({"primary-key": KEY,
                             "explicit-nonce-ciphersuites": suites})),
                suites)

    def test_goto_out_of_range_and_header_ambiguous(self):
        cfg = vmess({"primary-key": KEY,
                     "embedded-traffic-generator": {"steps": [{
                         "host": "example.com",
                         "headers": [{"name": "Accept", "value": "a",
                                      "values": ["b"]}],
                         "next-step": [{"weight": 1,
                                        "goto-location": 3}]}]}})
        got = codes(cfg)
        self.assertIn("mihomo/proxy-tlsmirror-goto-out-of-range", got)
        self.assertIn("mihomo/proxy-tlsmirror-header-ambiguous", got)

    def test_field_type_specs(self):
        cfg = vmess({"primary-key": KEY,
                     "sequence-watermarking-enabled": "yes-please",
                     "transport-layer-padding": {"enabled": "no"}})
        got = codes(cfg)
        self.assertIn(
            "mihomo/proxy-tlsmirror-opts-sequence-watermarking-"
            "enabled-type", got)
        self.assertIn(
            "mihomo/proxy-tlsmirror-padding-enabled-type", got)


class AmneziaTest(unittest.TestCase):
    def test_official_v2_shape_clean(self):
        cfg = wg({"version": 2, "jc": 5, "jmin": 500, "jmax": 501,
                  "s1": 30, "s2": 40, "s3": 50, "s4": 8,
                  "h1": 123456, "h2": "100-200", "h3": 123123,
                  "h4": 32345, "i1": "<b 0xf6ab><t><r 10>",
                  "i3": "", "i4": "", "i5": ""})
        bad = [c for c in codes(cfg) if "amnezia" in c]
        self.assertEqual(bad, [])

    def test_removed_in_v2_fields(self):
        got = codes(wg({"version": 2, "j1": "<c>", "itime": 60}))
        self.assertEqual(
            got.count("mihomo/proxy-amnezia-version-field-mismatch"), 2)

    def test_v3_fields_below_v3(self):
        got = codes(wg({"version": 2, "header-protection-key": KEY,
                        "rekey-after-time": 120,
                        "random-trailers": True}))
        self.assertEqual(
            got.count("mihomo/proxy-amnezia-version-field-mismatch"), 3)
        # Same fields at v3 (int and string timing forms) stay quiet.
        got = codes(wg({"version": 3, "header-protection-key": KEY,
                        "rekey-after-time": "120",
                        "content-padding-addition": "0-32",
                        "random-trailers": True,
                        "disable-cookies": True}))
        bad = [c for c in got if "amnezia" in c]
        self.assertEqual(bad, [])

    def test_no_version_no_gate_judgement(self):
        got = codes(wg({"j1": "<c>", "header-protection-key": KEY}))
        self.assertNotIn(
            "mihomo/proxy-amnezia-version-field-mismatch", got)

    def test_jmin_jmax_inverted(self):
        self.assertIn("mihomo/proxy-amnezia-jmin-jmax-inverted",
                      codes(wg({"jmin": 600, "jmax": 500})))
        self.assertNotIn("mihomo/proxy-amnezia-jmin-jmax-inverted",
                         codes(wg({"jmin": 500, "jmax": 500})))

    def test_header_protection_key_malformed(self):
        self.assertIn(
            "mihomo/proxy-amnezia-header-protection-key-malformed",
            codes(wg({"version": 3, "header-protection-key": "aGVsbG8="})))


class SampleTest(unittest.TestCase):
    def test_sample_zero_errors(self):
        text = (ROOT / "examples" / "samples"
                / "mihomo-tlsmirror-amnezia.yaml").read_text(
                    encoding="utf-8")
        findings = audit_config(parse_yaml_subset(text), "mihomo")
        errors = [f for f in findings
                  if f.severity is Severity.ERROR]
        self.assertEqual(errors, [])
        bad = [f.code for f in findings
               if "tlsmirror" in f.code or "amnezia" in f.code]
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
