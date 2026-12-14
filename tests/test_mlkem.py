"""REALITY MLKEM checks (audit 2026-12-15 C2).

Evidence: Xray >= 26.9.8 REALITY server rejects ClientHellos without
X25519MLKEM768 before X25519 (XTLS/REALITY 8cdf7bf); mihomo strips the
share unless support-x25519mlkem768: true and its pinned utls only
carries it on chrome (MetaCubeX/mihomo#3193); upstream sing-box strips
it (SagerNet/sing-box#4520). Server version is unknown from a client
config, so severity is warn (config-fixable) / info (not fixable),
never error.
"""
import unittest

from ai_proxy_doctor.checks import audit_config
from ai_proxy_doctor.generate import generate_config, parse_link, render_config

PUB = "A" * 43
UUID = "11111111-2222-3333-4444-555555555555"


def codes(findings):
    return {f.code: f.severity.value for f in findings}


def mihomo(reality_opts, fingerprint="chrome"):
    return {"proxies": [{"name": "n", "type": "vless", "server": "1.2.3.4",
                         "port": 443, "uuid": UUID, "tls": True,
                         "servername": "www.example.com",
                         "client-fingerprint": fingerprint,
                         "reality-opts": reality_opts}]}


class MihomoMlkemTest(unittest.TestCase):
    def test_missing_flag_warns(self):
        got = codes(audit_config(mihomo({"public-key": PUB, "short-id": "0123abcd"}), "mihomo"))
        self.assertEqual(got.get("mihomo/reality-mlkem-not-enabled"), "warn")

    def test_false_flag_warns(self):
        got = codes(audit_config(mihomo(
            {"public-key": PUB, "support-x25519mlkem768": False}), "mihomo"))
        self.assertIn("mihomo/reality-mlkem-not-enabled", got)

    def test_true_chrome_clean(self):
        got = codes(audit_config(mihomo(
            {"public-key": PUB, "support-x25519mlkem768": True}), "mihomo"))
        self.assertNotIn("mihomo/reality-mlkem-not-enabled", got)
        self.assertNotIn("mihomo/reality-mlkem-fingerprint", got)

    def test_true_firefox_warns_fingerprint(self):
        got = codes(audit_config(mihomo(
            {"public-key": PUB, "support-x25519mlkem768": True},
            fingerprint="firefox"), "mihomo"))
        self.assertEqual(got.get("mihomo/reality-mlkem-fingerprint"), "warn")


class SingBoxMlkemTest(unittest.TestCase):
    def test_reality_info_not_error(self):
        cfg = {"outbounds": [{"type": "vless", "tag": "proxy",
                              "server": "1.2.3.4", "server_port": 443,
                              "uuid": UUID,
                              "tls": {"enabled": True,
                                      "server_name": "www.example.com",
                                      "reality": {"enabled": True,
                                                  "public_key": PUB,
                                                  "short_id": "0123abcd"}}}]}
        got = codes(audit_config(cfg))
        self.assertEqual(got.get("outbound/reality-mlkem-upstream"), "info")


class XrayMlkemTest(unittest.TestCase):
    def _cfg(self, fp):
        return {"outbounds": [{"protocol": "vless", "tag": "proxy",
                               "settings": {"vnext": [{
                                   "address": "1.2.3.4", "port": 443,
                                   "users": [{"id": UUID}]}]},
                               "streamSettings": {
                                   "network": "tcp", "security": "reality",
                                   "realitySettings": {
                                       "serverName": "www.example.com",
                                       "fingerprint": fp,
                                       "publicKey": PUB,
                                       "shortId": "0123abcd"}}}]}
    def test_ios_fingerprint_warns(self):
        got = codes(audit_config(self._cfg("ios"), core="xray"))
        self.assertEqual(got.get("xray/reality-mlkem-fingerprint"), "warn")

    def test_chrome_firefox_safari_clean(self):
        for fp in ("chrome", "firefox", "safari"):
            got = codes(audit_config(self._cfg(fp), core="xray"))
            self.assertNotIn("xray/reality-mlkem-fingerprint", got, fp)


class GeneratorMlkemTest(unittest.TestCase):
    LINK = (f"vless://{UUID}@1.2.3.4:443?security=reality&pbk={PUB}"
            "&sid=0123abcd&sni=www.example.com&fp=chrome#n")

    def test_generated_mihomo_enables_mlkem(self):
        cfg = generate_config([parse_link(self.LINK)], core="mihomo")
        self.assertIn("support-x25519mlkem768: true", render_config(cfg, "mihomo"))

    def test_link_false_preserved(self):
        node = parse_link(self.LINK.replace("#n", "&support-x25519mlkem768=false#n"))
        self.assertFalse(node.reality_mlkem)


if __name__ == "__main__":
    unittest.main()
