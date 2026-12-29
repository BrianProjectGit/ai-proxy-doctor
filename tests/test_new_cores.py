import base64
import io
import json
import random
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from ai_proxy_doctor import Severity, audit_config, detect_core
from ai_proxy_doctor.cli import main
from ai_proxy_doctor.cores import (looks_like_hysteria2_yaml,
                               looks_like_wireguard_ini,
                               parse_wireguard_ini, parse_yaml_subset)

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
KEY1 = base64.b64encode(bytes(range(32))).decode()
KEY2 = base64.b64encode(bytes(range(32, 64))).decode()


def codes(findings):
    return {f.code for f in findings}


def errors(findings):
    return {f.code for f in findings if f.severity is Severity.ERROR}


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


GOOD_HY2_SERVER = {
    "listen": ":443",
    "tls": {"cert": "/etc/hysteria/server.crt",
            "key": "/etc/hysteria/server.key"},
    "auth": {"type": "password", "password": "a-long-random-password-1"},
    "masquerade": {"type": "proxy",
                   "proxy": {"url": "https://example.com",
                             "rewriteHost": True}},
    "resolver": {"type": "https",
                 "https": {"addr": "1.1.1.1:443", "sni": "cloudflare-dns.com"}},
    "trafficStats": {"listen": "127.0.0.1:9999",
                     "secret": "a-long-random-secret-1"},
    "bandwidth": {"up": "100 mbps", "down": "100 mbps"},
}

GOOD_TUIC_CLIENT = {
    "relay": {"server": "example.com:443",
              "uuid": "11111111-2222-3333-4444-555555555555",
              "password": "a-long-random-password-1",
              "udp_relay_mode": "quic", "congestion_control": "bbr",
              "alpn": ["h3"], "zero_rtt_handshake": False,
              "heartbeat": "3s"},
    "local": {"server": "127.0.0.1:1080"},
}

GOOD_WG = f"""[Interface]
PrivateKey = {KEY1}
Address = 10.0.0.2/32, fd00::2/128
DNS = 10.0.0.1
MTU = 1420

[Peer]
PublicKey = {KEY2}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = example.com:51820
PersistentKeepalive = 25
"""


class DetectNewCoresTest(unittest.TestCase):
    def test_detect_hysteria2_server_and_client(self):
        self.assertEqual(detect_core(GOOD_HY2_SERVER), "hysteria2")
        self.assertEqual(detect_core(
            {"server": "example.com:443", "auth": "a-long-password-123",
             "socks5": {"listen": "127.0.0.1:1080"}}), "hysteria2")

    def test_detect_tuic_client_and_server(self):
        self.assertEqual(detect_core(GOOD_TUIC_CLIENT), "tuic")
        self.assertEqual(detect_core(
            {"server": "0.0.0.0:443",
             "users": {"11111111-2222-3333-4444-555555555555": "pw-long-12345"},
             "certificate": "/etc/tuic/cert.pem",
             "private_key": "/etc/tuic/key.pem"}), "tuic")

    def test_detect_wireguard(self):
        self.assertEqual(detect_core(parse_wireguard_ini(GOOD_WG)),
                         "wireguard")
        self.assertTrue(looks_like_wireguard_ini(GOOD_WG))
        self.assertTrue(looks_like_hysteria2_yaml("listen: :443\n"))
        self.assertFalse(looks_like_hysteria2_yaml(
            "mixed-port: 7890\nproxies: []\n"))

    def test_examples_score_100(self):
        for name, core in (("hysteria2-config.yaml", "hysteria2"),
                           ("tuic-config.json", "tuic"),
                           ("wireguard.conf", "wireguard")):
            code, out, _ = run("--format", "agent", str(EXAMPLES / name))
            data = json.loads(out)
            self.assertEqual(code, 0, name)
            self.assertEqual(data["core"], core, name)
            self.assertGreaterEqual(data["score"], 99, name)
            self.assertEqual(data["summary"]["errors"], 0, name)

    def test_core_flag(self):
        code, out, _ = run("--core", "wireguard", "--format", "agent",
                           str(EXAMPLES / "wireguard.conf"))
        self.assertEqual(json.loads(out)["core"], "wireguard")
        self.assertEqual(code, 0)


class Hysteria2Test(unittest.TestCase):
    def test_good_server_clean(self):
        self.assertEqual([f.code for f in audit_config(GOOD_HY2_SERVER) if f.severity.value != "info"], [])

    def test_good_client_clean(self):
        cfg = {"server": "example.com:443",
               "auth": "a-long-random-password-1",
               "tls": {"sni": "example.com"},
               "socks5": {"listen": "127.0.0.1:1080"},
               "bandwidth": {"up": "50 mbps", "down": "100 mbps"}}
        self.assertEqual([f.code for f in audit_config(cfg, "hysteria2") if f.severity.value != "info"], [])

    def test_no_auth_no_tls(self):
        found = codes(audit_config({"listen": ":443"}, "hysteria2"))
        self.assertIn("hysteria2/auth-missing", found)
        self.assertIn("hysteria2/tls-missing", found)

    def test_weak_auth_and_bad_type(self):
        cfg = dict(GOOD_HY2_SERVER, auth={"type": "password",
                                          "password": "123456"})
        self.assertIn("hysteria2/auth-weak", codes(audit_config(cfg)))
        cfg = dict(GOOD_HY2_SERVER, auth={"type": "oauth"})
        self.assertIn("hysteria2/auth-type-unknown",
                      codes(audit_config(cfg)))

    def test_obfs_no_password_and_conflict(self):
        cfg = dict(GOOD_HY2_SERVER, obfs={"type": "salamander"})
        found = codes(audit_config(cfg))
        self.assertIn("hysteria2/obfs-no-password", found)
        self.assertIn("hysteria2/obfs-masquerade-conflict", found)

    def test_tls_insecure_client(self):
        cfg = {"server": "example.com:443", "auth": "a-long-password-123",
               "tls": {"insecure": True}}
        self.assertIn("hysteria2/tls-insecure", errors(audit_config(cfg)))
        cfg["tls"]["pinSHA256"] = "AB" * 32
        found = audit_config(cfg)
        self.assertNotIn("hysteria2/tls-insecure", errors(found))
        self.assertIn("hysteria2/tls-insecure-pinned", codes(found))

    def test_traffic_stats_exposed(self):
        cfg = dict(GOOD_HY2_SERVER, trafficStats={"listen": ":9999"})
        self.assertIn("hysteria2/traffic-stats-exposed",
                      errors(audit_config(cfg)))

    def test_bandwidth_absurd_and_invalid(self):
        cfg = dict(GOOD_HY2_SERVER, bandwidth={"up": "100 gbps"})
        self.assertIn("hysteria2/bandwidth-absurd", codes(audit_config(cfg)))
        cfg = dict(GOOD_HY2_SERVER, bandwidth={"up": "fast"})
        self.assertIn("hysteria2/bandwidth-invalid", codes(audit_config(cfg)))

    def test_acl_undefined_outbound(self):
        cfg = dict(GOOD_HY2_SERVER,
                   acl={"inline": ["reject(all, udp, 443)",
                                   "myout(all)"]},
                   outbounds=[{"name": "direct", "type": "direct"}])
        self.assertIn("hysteria2/acl-outbound-undefined",
                      codes(audit_config(cfg)))

    def test_resolver_plaintext(self):
        cfg = dict(GOOD_HY2_SERVER,
                   resolver={"type": "udp", "udp": {"addr": "8.8.8.8:53"}})
        self.assertIn("hysteria2/resolver-plaintext",
                      codes(audit_config(cfg)))

    def test_local_listen_exposed(self):
        cfg = {"server": "example.com:443", "auth": "a-long-password-123",
               "socks5": {"listen": "0.0.0.0:1080"}}
        self.assertIn("hysteria2/local-listen-exposed",
                      errors(audit_config(cfg)))


class TuicTest(unittest.TestCase):
    def test_good_client_clean(self):
        self.assertEqual([f.code for f in audit_config(GOOD_TUIC_CLIENT) if f.severity.value != "info"], [])

    def test_good_server_clean(self):
        cfg = {"server": "0.0.0.0:443",
               "users": {"11111111-2222-3333-4444-555555555555":
                         "a-long-random-password-1"},
               "certificate": "/etc/tuic/cert.pem",
               "private_key": "/etc/tuic/key.pem",
               "congestion_control": "bbr", "alpn": ["h3"]}
        self.assertEqual([f.code for f in audit_config(cfg, "tuic") if f.severity.value != "info"], [])

    def test_bad_client(self):
        cfg = {"relay": {"server": "example.com:443", "uuid": "nope",
                         "password": "", "congestion_control": "fast",
                         "alpn": ["h2"], "udp_relay_mode": "tcp",
                         "zero_rtt_handshake": True},
               "local": {"server": "0.0.0.0:1080"}}
        found = codes(audit_config(cfg))
        for code in ("tuic/uuid-malformed", "tuic/password-weak",
                     "tuic/congestion-unknown", "tuic/alpn-no-h3",
                     "tuic/udp-relay-mode-unknown", "tuic/zero-rtt-replay",
                     "tuic/local-listen-exposed"):
            self.assertIn(code, found)

    def test_token_and_uuid(self):
        cfg = {"relay": {"server": "example.com:443", "token": "abc",
                         "uuid": "11111111-2222-3333-4444-555555555555",
                         "password": "a-long-random-password-1"}}
        self.assertIn("tuic/token-and-uuid", codes(audit_config(cfg)))

    def test_skip_verify(self):
        cfg = json.loads(json.dumps(GOOD_TUIC_CLIENT))
        cfg["relay"]["skip_cert_verify"] = True
        self.assertIn("tuic/tls-skip-verify", errors(audit_config(cfg)))


class WireGuardTest(unittest.TestCase):
    def test_good_clean(self):
        self.assertEqual([f.code for f in audit_config(parse_wireguard_ini(GOOD_WG)) if f.severity.value != "info"], [])

    def test_server_peer_without_endpoint_is_legitimate(self):
        text = f"""[Interface]
PrivateKey = {KEY1}
Address = 10.0.0.1/24
ListenPort = 51820

[Peer]
PublicKey = {KEY2}
AllowedIPs = 10.0.0.2/32
"""
        self.assertEqual([f.code for f in audit_config(parse_wireguard_ini(text)) if f.severity.value != "info"], [])

    def test_split_tunnel_no_dns_warning(self):
        text = GOOD_WG.replace("AllowedIPs = 0.0.0.0/0, ::/0",
                               "AllowedIPs = 10.0.0.0/24").replace(
            "DNS = 10.0.0.1\n", "")
        self.assertEqual([f.code for f in audit_config(parse_wireguard_ini(text)) if f.severity.value != "info"], [])

    def test_ipv6_leak_and_dns(self):
        text = GOOD_WG.replace("AllowedIPs = 0.0.0.0/0, ::/0",
                               "AllowedIPs = 0.0.0.0/0").replace(
            "DNS = 10.0.0.1\n", "")
        found = codes(audit_config(parse_wireguard_ini(text)))
        self.assertIn("wireguard/ipv6-leak", found)
        self.assertIn("wireguard/dns-missing-full-tunnel", found)

    def test_bad_keys(self):
        text = GOOD_WG.replace(KEY1, "short").replace(KEY2, "also-short")
        found = errors(audit_config(parse_wireguard_ini(text)))
        self.assertIn("wireguard/private-key-malformed", found)
        self.assertIn("wireguard/public-key-malformed", found)

    def test_overlap_and_keepalive_and_mtu(self):
        text = GOOD_WG.replace("PersistentKeepalive = 25",
                               "PersistentKeepalive = 99999").replace(
            "MTU = 1420", "MTU = 100")
        text += f"\n[Peer]\nPublicKey = {KEY2}\nAllowedIPs = 10.0.0.0/24\n"
        found = codes(audit_config(parse_wireguard_ini(text)))
        self.assertIn("wireguard/keepalive-absurd", found)
        self.assertIn("wireguard/mtu-absurd", found)
        self.assertIn("wireguard/allowed-ips-overlap", found)

    def test_ini_parse_errors(self):
        for bad in ("[Interface]\nPrivateKey\n",
                    "[Bogus]\nKey = value\n",
                    "[Interface]\nA = 1\n[Interface]\nB = 2\n",
                    "PrivateKey = x\n"):
            with self.assertRaises(ValueError):
                parse_wireguard_ini(bad)


class NewParserFuzzTest(unittest.TestCase):
    def test_ini_mutations_never_crash(self):
        rng = random.Random(20261214)
        alphabet = "[]=#\n abcXYZ0123./:,"
        for _ in range(600):
            text = list(GOOD_WG)
            for _ in range(rng.randint(1, 12)):
                op = rng.random()
                if not text:
                    break
                i = rng.randrange(len(text))
                if op < 0.4:
                    text[i] = rng.choice(alphabet)
                elif op < 0.7:
                    del text[i]
                else:
                    text.insert(i, rng.choice(alphabet))
            try:
                cfg = parse_wireguard_ini("".join(text))
            except ValueError:
                continue
            audit_config(cfg, "wireguard")  # must not raise

    def test_hy2_yaml_mutations_never_crash(self):
        rng = random.Random(20261215)
        base = (EXAMPLES / "hysteria2-config.yaml").read_text(encoding="utf-8")
        alphabet = ":#\n -abcXYZ0123.\"'"
        for _ in range(400):
            text = list(base)
            for _ in range(rng.randint(1, 10)):
                if not text:
                    break
                i = rng.randrange(len(text))
                op = rng.random()
                if op < 0.4:
                    text[i] = rng.choice(alphabet)
                elif op < 0.7:
                    del text[i]
                else:
                    text.insert(i, rng.choice(alphabet))
            try:
                cfg = parse_yaml_subset("".join(text))
            except (ValueError, RecursionError):
                continue
            if isinstance(cfg, dict):
                audit_config(cfg, "hysteria2")  # must not raise

    def test_garbage_configs_never_crash(self):
        for core in ("hysteria2", "tuic", "wireguard"):
            for cfg in (None, 42, "x", [], {"a": [1, {"b": None}]},
                        {"relay": "x", "users": [], "Interface": "x",
                         "Peer": [{"AllowedIPs": 5}]}):
                audit_config(cfg, core)  # must not raise


if __name__ == "__main__":
    unittest.main()
