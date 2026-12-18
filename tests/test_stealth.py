"""Anti-leak / protocol-robustness checks, sub-scores, hardened profiles."""

import copy
import io
import json
import random
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from ai_proxy_doctor import Severity, audit_config, sub_scores
from ai_proxy_doctor.cli import main
from ai_proxy_doctor.generate import generate_and_verify, parse_link
from ai_proxy_doctor.hardening import DEFS, classify
from ai_proxy_doctor.present import TITLES, ZH

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "examples" / "samples"
LINK = ("vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443"
        "?security=reality&sni=www.example.com&fp=chrome"
        "&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "&sid=0123456789abcdef&flow=xtls-rprx-vision#node1")


def codes(findings):
    return {f.code for f in findings}


SB = {
    "log": {"level": "info"},
    "dns": {"servers": [
        {"type": "https", "tag": "dns-remote", "server": "1.1.1.1",
         "detour": "proxy"},
        {"type": "https", "tag": "dns-local", "server": "223.5.5.5",
         "detour": "direct"},
        {"type": "fakeip", "tag": "dns-fakeip",
         "inet4_range": "198.18.0.0/15", "inet6_range": "2001:2::/48"}],
        "rules": [{"query_type": ["HTTPS", "SVCB"], "action": "reject"},
                  {"query_type": ["A", "AAAA"], "server": "dns-fakeip",
                   "rewrite_ttl": 1}],
        "final": "dns-remote", "reverse_mapping": True},
    "inbounds": [{"type": "tun", "tag": "tun-in",
                  "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                  "auto_route": True}],
    "outbounds": [
        {"type": "vless", "tag": "proxy", "server": "example.com",
         "server_port": 443,
         "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
         "flow": "xtls-rprx-vision",
         "tls": {"enabled": True, "server_name": "www.example.com",
                 "utls": {"enabled": True, "fingerprint": "chrome"},
                 "reality": {"enabled": True,
                             "public_key": "A" * 43,
                             "short_id": "0123456789abcdef"}}},
        {"type": "direct", "tag": "direct"}],
    "route": {"rules": [{"action": "sniff"},
                        {"protocol": "dns", "action": "hijack-dns"},
                        {"network": "udp", "port": 443,
                         "action": "reject"},
                        {"network": "udp", "port": [3478, 5349],
                         "action": "reject"}],
              "final": "proxy", "auto_detect_interface": True,
              "default_domain_resolver": "dns-local"},
}


class RegistryTest(unittest.TestCase):
    def test_defs_bilingual_and_registered(self):
        self.assertGreaterEqual(len(DEFS), 80)
        for code in DEFS:
            self.assertIn(code, TITLES)
            self.assertIn(code, ZH)
            self.assertTrue(code.startswith(("leak/", "censor/")), code)
        leak = [c for c in DEFS if c.startswith("leak/")]
        censor = [c for c in DEFS if c.startswith("censor/")]
        self.assertGreaterEqual(len(leak), 35)
        self.assertGreaterEqual(len(censor), 35)

    def test_classify_and_sub_scores(self):
        self.assertEqual(classify("leak/x"), {"leak"})
        self.assertIn("censorship", classify("censor/x"))
        clean = audit_config(copy.deepcopy(SB), "sing-box")
        scores = sub_scores(clean)
        self.assertGreaterEqual(scores["leak"], 90)
        self.assertGreaterEqual(scores["censorship"], 90)
        bad = copy.deepcopy(SB)
        bad["outbounds"][0]["tls"] = {"enabled": False}
        bad_scores = sub_scores(audit_config(bad, "sing-box"))
        self.assertLess(bad_scores["censorship"], scores["censorship"])


class SingboxHardeningTest(unittest.TestCase):
    def test_clean_base_no_hardening_warn(self):
        findings = audit_config(copy.deepcopy(SB), "sing-box")
        bad = [f for f in findings if f.code in DEFS
               and f.severity is not Severity.INFO]
        self.assertEqual(bad, [])

    def test_tun_leaks(self):
        cfg = copy.deepcopy(SB)
        cfg["route"]["rules"] = []
        cfg["inbounds"][0]["address"] = ["172.19.0.1/30"]
        cfg["inbounds"][0]["route_exclude_address"] = ["0.0.0.0/1"]
        got = codes(audit_config(cfg, "sing-box"))
        self.assertIn("leak/singbox-tun-no-dns-hijack", got)
        self.assertIn("leak/singbox-tun-ipv4-only", got)
        self.assertIn("leak/singbox-route-exclude-public", got)
        self.assertIn("leak/singbox-quic-not-blocked", got)
        self.assertIn("leak/singbox-stun-not-blocked", got)

    def test_dns_leaks(self):
        cfg = copy.deepcopy(SB)
        cfg["dns"]["servers"].append({"type": "local", "tag": "dns-local"})
        cfg["dns"]["final"] = "dns-local"
        cfg["dns"]["rules"] = [{"query_type": ["A"], "server": "dns-fakeip"}]
        cfg["experimental"] = {"cache_file": {"enabled": True,
                                              "store_dns": True}}
        got = codes(audit_config(cfg, "sing-box"))
        self.assertIn("leak/singbox-dns-final-local", got)
        self.assertIn("leak/singbox-fakeip-a-only", got)
        self.assertIn("leak/singbox-store-dns-privacy", got)

    def test_censor_outbounds(self):
        cfg = copy.deepcopy(SB)
        cfg["outbounds"] = [
            {"type": "vmess", "tag": "a", "server": "example.com",
             "server_port": 10086,
             "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
             "alter_id": 4, "security": "none"},
            {"type": "shadowsocks", "tag": "b", "server": "example.com",
             "server_port": 8388, "method": "aes-256-cfb",
             "password": "long-random-password-42"},
            {"type": "trojan", "tag": "c", "server": "example.com",
             "server_port": 8443, "password": "short",
             "tls": {"enabled": True, "server_name": "www.example.com",
                     "min_version": "1.0",
                     "utls": {"enabled": True,
                              "fingerprint": "randomized"}}},
            {"type": "direct", "tag": "direct"}]
        cfg["route"]["final"] = "a"
        got = codes(audit_config(cfg, "sing-box"))
        for code in ("censor/plain-vless-vmess-no-tls",
                     "censor/vmess-legacy-alterid",
                     "censor/vmess-security-none",
                     "censor/ss-non-aead-cipher",
                     "censor/ss-no-plugin-obfs",
                     "censor/trojan-weak-password",
                     "censor/tls-min-version-old",
                     "censor/utls-fingerprint-unusual"):
            self.assertIn(code, got)


class MihomoHardeningTest(unittest.TestCase):
    def test_mihomo_leak_and_censor(self):
        cfg = {
            "mixed-port": 7890, "mode": "rule", "ipv6": True,
            "tun": {"enable": True, "dns-hijack": ["any:53"]},
            "dns": {"enable": True, "enhanced-mode": "fake-ip",
                    "nameserver": ["https://1.1.1.1/dns-query"],
                    "fallback": ["8.8.8.8"],
                    "proxy-server-nameserver": ["223.5.5.5"],
                    "direct-nameserver": ["system"]},
            "proxies": [
                {"name": "a", "type": "vmess", "server": "example.com",
                 "port": 10086, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
                 "alterId": 2, "cipher": "none"},
                {"name": "b", "type": "ss", "server": "example.com",
                 "port": 8388, "cipher": "rc4-md5",
                 "password": "long-random-password-42"},
                {"name": "c", "type": "wireguard", "server": "example.com",
                 "port": 51820}],
            "proxy-groups": [{"name": "PROXY", "type": "select",
                              "proxies": ["a", "b", "c"]}],
            "rules": ["DST-PORT,53,DIRECT", "MATCH,PROXY"],
        }
        got = codes(audit_config(cfg, "mihomo"))
        for code in ("leak/mihomo-fallback-plaintext",
                     "leak/mihomo-proxy-server-nameserver-plaintext",
                     "leak/mihomo-direct-nameserver-system",
                     "leak/mihomo-dst-port-53-direct",
                     "leak/mihomo-no-disable-qtype-65",
                     "censor/plain-vless-vmess-no-tls",
                     "censor/vmess-legacy-alterid",
                     "censor/ss-non-aead-cipher",
                     "censor/wireguard-plain-fingerprint",
                     "censor/wireguard-default-port"):
            self.assertIn(code, got)


class XrayHardeningTest(unittest.TestCase):
    def test_xray_leak_and_censor(self):
        cfg = {
            "log": {"loglevel": "warning"},
            "dns": {"servers": ["https+local://1.1.1.1/dns-query",
                                "localhost"],
                    "clientIp": "203.0.113.0",
                    "queryStrategy": "UseIPv6"},
            "inbounds": [{"tag": "socks-in", "protocol": "socks",
                          "listen": "127.0.0.1", "port": 10808,
                          "settings": {"udp": False},
                          "sniffing": {"enabled": True,
                                       "destOverride": ["tls"]}}],
            "outbounds": [
                {"tag": "proxy", "protocol": "vless",
                 "settings": {"vnext": [{
                     "address": "example.com", "port": 10086,
                     "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}]}]},
                 "streamSettings": {"network": "ws", "security": "none",
                                    "wsSettings": {"path": "/"}}},
                {"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [
                {"type": "field", "port": 53, "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp",
                 "outboundTag": "proxy"}]},
        }
        got = codes(audit_config(cfg, "xray"))
        for code in ("leak/xray-dns-plus-local", "leak/xray-dns-localhost",
                     "leak/xray-dns-client-ip-ecs",
                     "leak/xray-dns-query-strategy-ipv6",
                     "leak/xray-sniffing-rewrite-destination",
                     "leak/xray-socks-udp-disabled",
                     "leak/xray-rule-port53-direct",
                     "censor/plain-vless-vmess-no-tls",
                     "censor/ws-path-root"):
            self.assertIn(code, got)


class OtherCoresTest(unittest.TestCase):
    def test_hy2_tuic_wg_ss(self):
        hy2 = {"server": "example.com:443", "auth": "long-random-auth-42",
               "tls": {"sni": "example.com"},
               "socks5": {"listen": "127.0.0.1:1080", "disableUDP": True}}
        got = codes(audit_config(hy2, "hysteria2"))
        self.assertIn("censor/hysteria2-no-obfs", got)
        self.assertIn("censor/hysteria2-no-port-hopping", got)
        self.assertIn("leak/hysteria2-socks5-udp-disabled", got)

        server = {"listen": ":443",
                  "tls": {"cert": "c.pem", "key": "k.pem"},
                  "auth": {"type": "password",
                           "password": "long-random-auth-42"}}
        got = codes(audit_config(server, "hysteria2"))
        self.assertIn("censor/hysteria2-no-masquerade", got)

        tuic = {"relay": {"server": "example.com", "port": 443,
                          "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
                          "password": "long-random-password-42"},
                "local": {"server": "127.0.0.1", "port": 1080},
                "zero_rtt_handshake": True, "udp_relay_mode": "quic"}
        got = codes(audit_config(tuic, "tuic"))
        self.assertIn("censor/tuic-zero-rtt", got)
        self.assertIn("leak/tuic-udp-relay-quic", got)

        wg = {"Interface": {"PrivateKey": "A" * 43 + "=",
                            "Address": "10.0.0.2/32", "DNS": "8.8.8.8"},
              "Peer": [{"PublicKey": "B" * 43 + "=",
                        "Endpoint": "example.com:51820",
                        "AllowedIPs": "0.0.0.0/0, ::/0"}]}
        got = codes(audit_config(wg, "wireguard"))
        self.assertIn("censor/wireguard-plain-fingerprint", got)
        self.assertIn("censor/wireguard-default-port", got)
        self.assertIn("censor/wireguard-no-preshared-key", got)
        self.assertIn("leak/wireguard-dns-public-plaintext", got)

        ss = {"server": "example.com", "server_port": 8388,
              "password": "long-random-password-42",
              "method": "aes-256-cfb", "mode": "tcp_only",
              "local_address": "127.0.0.1", "local_port": 1080}
        got = codes(audit_config(ss, "shadowsocks"))
        self.assertIn("censor/ss-non-aead-cipher", got)
        self.assertIn("leak/shadowsocks-tcp-only-udp-leak", got)


class SamplesGateTest(unittest.TestCase):
    def test_samples_zero_errors_and_sub_scores_present(self):
        for path in sorted(SAMPLES.iterdir()):
            if path.suffix not in (".json", ".yaml", ".conf"):
                continue
            with self.subTest(sample=path.name):
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    main(["--format", "agent", str(path)])
                data = json.loads(out.getvalue())
                self.assertEqual(data["summary"]["errors"], 0, path.name)
                self.assertIn("leak", data["sub_scores"])
                self.assertIn("censorship", data["sub_scores"])
                for finding in data["findings"]:
                    if finding["code"] in DEFS:
                        self.assertNotEqual(finding["severity"], "error")


class HardenedProfilesTest(unittest.TestCase):
    def test_stealth_and_anti_leak_matrix(self):
        nodes = [parse_link(LINK)]
        for core in ("sing-box", "mihomo", "xray"):
            for profile in ("stealth", "anti-leak"):
                for platform in ("ios", "android", "desktop"):
                    with self.subTest(core=core, profile=profile,
                                      platform=platform):
                        _text, findings = generate_and_verify(
                            nodes, core, profile, platform)
                        errors = [f for f in findings
                                  if f.severity is Severity.ERROR]
                        self.assertEqual(errors, [])
                        scores = sub_scores(findings)
                        self.assertGreaterEqual(scores["leak"], 95)
                        self.assertGreaterEqual(scores["censorship"], 95)


class FuzzTest(unittest.TestCase):
    def test_mutated_configs_never_crash(self):
        rng = random.Random(20261215)
        bases = [(copy.deepcopy(SB), "sing-box"),
                 ({"dns": {"enable": True}, "proxies": [],
                   "rules": []}, "mihomo"),
                 ({"dns": {"servers": []}, "outbounds": [],
                   "inbounds": []}, "xray")]
        junk = [None, True, 0, -1, 3.5, "", "x", [], {}, [None],
                {"a": [1, {"b": None}]}, "0.0.0.0/0", 65536]
        for base, core in bases:
            for _ in range(200):
                cfg = copy.deepcopy(base)
                for _ in range(rng.randint(1, 4)):
                    key = rng.choice(list(cfg.keys()) + ["junk"])
                    cfg[key] = copy.deepcopy(rng.choice(junk))
                findings = audit_config(cfg, core)
                json.dumps([f.to_dict() for f in findings])
                sub_scores(findings)


if __name__ == "__main__":
    unittest.main()
