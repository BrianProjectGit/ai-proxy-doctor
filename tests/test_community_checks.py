"""Community-pitfall checks (docs/COMMUNITY-PITFALLS.md).

Every code in community_checks.DEFS must fire on a minimal trigger
config, carry en+zh beginner text, and keep every sanitized sample at
zero errors.
"""
import base64
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from ai_proxy_doctor import Severity, audit_config
from ai_proxy_doctor.cli import main
from ai_proxy_doctor.community_checks import DEFS
from ai_proxy_doctor.cores import parse_wireguard_ini
from ai_proxy_doctor.present import EXAMPLES, TITLES, ZH

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "examples" / "samples"
KEY1 = base64.b64encode(bytes(range(32))).decode()
KEY2 = base64.b64encode(bytes(range(32, 64))).decode()
UUID1 = "11111111-2222-3333-4444-555555555555"

SB_BASE = {
    "inbounds": [{"type": "tun", "tag": "tun-in",
                  "address": ["172.19.0.1/30"], "auto_route": True}],
    "outbounds": [
        {"type": "vless", "tag": "proxy", "server": "203.0.113.10",
         "server_port": 443, "uuid": UUID1,
         "tls": {"enabled": True, "server_name": "example.com"}},
        {"type": "direct", "tag": "direct"}],
    "dns": {"servers": [
        {"type": "https", "tag": "dns-remote", "server": "1.1.1.1",
         "detour": "proxy"},
        {"type": "fakeip", "tag": "dns-fakeip",
         "inet4_range": "198.18.0.0/15"}],
        "final": "dns-remote"},
    "route": {"rules": [{"action": "sniff"},
                        {"protocol": "dns", "action": "hijack-dns"}],
              "final": "proxy", "auto_detect_interface": True},
}


def sb(**over):
    import copy
    cfg = copy.deepcopy(SB_BASE)
    cfg.update(over)
    return cfg


TRIGGERS = {
    "route/dns-hijack-after-private-direct": (sb(route={
        "rules": [{"action": "sniff"},
                  {"ip_is_private": True, "outbound": "direct"},
                  {"protocol": "dns", "action": "hijack-dns"}],
        "final": "proxy", "auto_detect_interface": True}), "sing-box"),
    "route/protocol-dns-without-sniff": (sb(route={
        "rules": [{"protocol": "dns", "action": "hijack-dns"}],
        "final": "proxy", "auto_detect_interface": True}), "sing-box"),
    "dns/detour-urltest": (sb(outbounds=SB_BASE["outbounds"] + [
        {"type": "urltest", "tag": "auto", "outbounds": ["proxy"]}],
        dns={"servers": [{"type": "https", "tag": "dns-remote",
                          "server": "1.1.1.1", "detour": "auto"}],
             "final": "dns-remote"}), "sing-box"),
    "outbound/server-is-fakeip": (sb(outbounds=[
        dict(SB_BASE["outbounds"][0], server="198.18.0.5"),
        SB_BASE["outbounds"][1]]), "sing-box"),
    "experimental/clash-controller-port-conflict": (sb(
        inbounds=[{"type": "mixed", "tag": "in", "listen": "127.0.0.1",
                   "listen_port": 9090}],
        experimental={"clash_api": {
            "external_controller": "127.0.0.1:9090",
            "secret": "a-long-random-secret"}}), "sing-box"),
    "outbound/shadowsocks-2022-key-length": (sb(outbounds=[
        {"type": "shadowsocks", "tag": "proxy", "server": "203.0.113.10",
         "server_port": 8388, "method": "2022-blake3-aes-128-gcm",
         "password": "not-a-16-byte-key"},
        SB_BASE["outbounds"][1]]), "sing-box"),
    "inbound/shadowsocks-2022-psk-required": (sb(inbounds=[
        {"type": "shadowsocks", "listen": "127.0.0.1",
          "listen_port": 8388, "method": "2022-blake3-aes-128-gcm",
          "users": [{"name": "u", "password": "AAAAAAAAAAAAAAAAAAAAAA=="}]}]),
        "sing-box"),
    "inbound/shadowsocks-2022-chacha-multi-user": (sb(inbounds=[
        {"type": "shadowsocks", "listen": "127.0.0.1",
          "listen_port": 8388,
          "method": "2022-blake3-chacha20-poly1305",
          "password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
          "users": [{"name": "u", "password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]}]),
        "sing-box"),
    "inbound/shadowsocks-2022-key-oversize": (sb(inbounds=[
        {"type": "shadowsocks", "listen": "127.0.0.1",
          "listen_port": 8388, "method": "2022-blake3-aes-128-gcm",
          "password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]), "sing-box"),
    "inbound/managed-users-unsupported": (sb(inbounds=[
        {"type": "shadowsocks", "listen": "127.0.0.1",
          "listen_port": 8388, "method": "2022-blake3-aes-128-gcm",
          "managed": True, "password": "AAAAAAAAAAAAAAAAAAAAAA==",
          "users": [{"name": "u", "password": "AAAAAAAAAAAAAAAAAAAAAA=="}]}]),
        "sing-box"),
    "dns/bootstrap-detour-loop": (sb(
        outbounds=[dict(SB_BASE["outbounds"][0],
                        server="proxy.example.com"),
                   SB_BASE["outbounds"][1]],
        route={"rules": [{"action": "sniff"},
                         {"protocol": "dns", "action": "hijack-dns"}],
               "final": "proxy", "auto_detect_interface": True,
               "default_domain_resolver": "dns-remote"}), "sing-box"),
    "tun/address-overlaps-fakeip": (sb(inbounds=[
        {"type": "tun", "tag": "tun-in", "address": ["198.18.0.1/30"],
         "auto_route": True}]), "sing-box"),
    "fakeip/range-public": (sb(dns={"servers": [
        {"type": "https", "tag": "dns-remote", "server": "1.1.1.1",
         "detour": "proxy"},
        {"type": "fakeip", "tag": "dns-fakeip",
         "inet4_range": "28.0.0.0/8"}], "final": "dns-remote"}),
        "sing-box"),
    "mihomo/fake-ip-filter-all-blacklist": ({
        "mixed-port": 7890,
        "dns": {"enable": True, "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.18.0.1/16",
                "fake-ip-filter": ["*"],
                "nameserver": ["https://1.1.1.1/dns-query"]},
        "proxies": [], "rules": ["MATCH,DIRECT"]}, "mihomo"),
    "mihomo/fake-ip-filter-stun-exempt": ({
        "mixed-port": 7890,
        "dns": {"enable": True, "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.18.0.1/16",
                "fake-ip-filter": ["stun.*.*"],
                "nameserver": ["https://1.1.1.1/dns-query"]},
        "proxies": [], "rules": ["MATCH,DIRECT"]}, "mihomo"),
    "mihomo/tun-dns-hijack-udp-only": ({
        "mixed-port": 7890,
        "tun": {"enable": True, "auto-route": True,
                "strict-route": True, "dns-hijack": ["any:53"]},
        "dns": {"enable": True, "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.18.0.1/16",
                "nameserver": ["https://1.1.1.1/dns-query"]},
        "proxies": [], "rules": ["MATCH,DIRECT"]}, "mihomo"),
    "mihomo/geoip-rule-resolves-dns": ({
        "mixed-port": 7890, "proxies": [],
        "rules": ["GEOIP,CN,DIRECT", "MATCH,DIRECT"]}, "mihomo"),
    "mihomo/proxy-reality-no-fingerprint": ({
        "mixed-port": 7890,
        "proxies": [{"name": "node", "type": "vless",
                     "server": "203.0.113.10", "port": 443,
                     "uuid": UUID1, "tls": True,
                     "reality-opts": {"public-key": KEY1,
                                      "short-id": "abcd1234"}}],
        "rules": ["MATCH,node"]}, "mihomo"),
    "mihomo/proxy-ss-plugin-udp": ({
        "mixed-port": 7890,
        "proxies": [{"name": "node", "type": "ss",
                     "server": "203.0.113.10", "port": 8388,
                     "cipher": "aes-256-gcm",
                     "password": "a-long-random-password",
                     "udp": True, "plugin": "obfs",
                     "plugin-opts": {"mode": "tls",
                                     "host": "example.com"}}],
        "rules": ["MATCH,node"]}, "mihomo"),
    "mihomo/provider-url-plaintext": ({
        "mixed-port": 7890, "proxies": [],
        "proxy-providers": {"sub": {"type": "http",
                                    "url": "http://example.com/sub",
                                    "path": "./sub.yaml"}},
        "rules": ["MATCH,DIRECT"]}, "mihomo"),
    "mihomo/tun-route-exclude-fakeip": ({
        "mixed-port": 7890,
        "tun": {"enable": True, "auto-route": True,
                "strict-route": True,
                "dns-hijack": ["any:53", "tcp://any:53"],
                "route-exclude-address": ["198.18.0.0/15"]},
        "dns": {"enable": True, "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.18.0.1/16",
                "nameserver": ["https://1.1.1.1/dns-query"]},
        "proxies": [], "rules": ["MATCH,DIRECT"]}, "mihomo"),
    "mihomo/fake-ip-range-public": ({
        "mixed-port": 7890,
        "dns": {"enable": True, "enhanced-mode": "fake-ip",
                "fake-ip-range": "28.0.0.1/8",
                "nameserver": ["https://1.1.1.1/dns-query"]},
        "proxies": [], "rules": ["MATCH,DIRECT"]}, "mihomo"),
    "mihomo/fakeip6-ula-pool": ({
        "mixed-port": 7890,
        "dns": {"enable": True, "ipv6": True, "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.18.0.1/16",
                "fake-ip-range6": "fdfe:dcba:9876::1/64",
                "nameserver": ["https://1.1.1.1/dns-query"]},
        "tun": {"enable": True, "inet6-address": ["fdfe:dcba:9876::2/126"]},
        "proxies": [], "rules": ["MATCH,DIRECT"]}, "mihomo"),
    "dns/fakeip6-ula-pool": (sb(dns={"servers": [
        {"type": "https", "tag": "dns-remote", "server": "1.1.1.1",
         "detour": "proxy"},
        {"type": "fakeip", "tag": "dns-fakeip",
         "inet4_range": "198.18.0.0/15",
         "inet6_range": "fdfe:dcba:9876::/64"}],
        "final": "dns-remote"}), "sing-box"),
    "mihomo/tun-inet6-system-check": ({
        "mixed-port": 7890,
        "dns": {"enable": True, "ipv6": True, "enhanced-mode": "fake-ip",
                "fake-ip-range6": "2001:2::1/64",
                "nameserver": ["https://1.1.1.1/dns-query"]},
        "tun": {"enable": True, "inet6-address": ["2001:2:0:1::1/126"]},
        "proxies": [], "rules": ["MATCH,DIRECT"]}, "mihomo"),
    "mihomo/fakeip6-without-tun-inet6": ({
        "mixed-port": 7890,
        "dns": {"enable": True, "ipv6": True, "enhanced-mode": "fake-ip",
                "fake-ip-range6": "2001:2::1/64",
                "nameserver": ["https://1.1.1.1/dns-query"]},
        "tun": {"enable": True},
        "proxies": [], "rules": ["MATCH,DIRECT"]}, "mihomo"),
    "mihomo/ipv6-disabled-tun": ({
        "mixed-port": 7890, "ipv6": False,
        "tun": {"enable": True},
        "proxies": [], "rules": ["MATCH,DIRECT"]}, "mihomo"),
    "mihomo/geox-url-github-direct": ({
        "mixed-port": 7890,
        "geox-url": {"geoip": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat"},
        "proxies": [], "rules": ["MATCH,DIRECT"]}, "mihomo"),
    "mihomo/group-empty-fallback-fail-open": ({
        "mixed-port": 7890,
        "proxy-providers": {"sub": {"type": "http",
                                    "url": "https://example.com/sub"}},
        "proxy-groups": [{"name": "PROXY", "type": "select",
                          "use": ["sub"], "filter": "HK"}],
        "rules": ["MATCH,PROXY"]}, "mihomo"),
    "mihomo/sniffer-fakeip-proxy-hostname": ({
        "mixed-port": 7890,
        "dns": {"enable": True, "enhanced-mode": "fake-ip",
                "nameserver": ["https://1.1.1.1/dns-query"]},
        "sniffer": {"enable": True,
                    "sniff": {"TLS": {"ports": [443]}}},
        "proxies": [{"name": "node", "type": "vless",
                     "server": "node.example.com", "port": 443,
                     "uuid": UUID1, "tls": True,
                     "client-fingerprint": "chrome"}],
        "rules": ["MATCH,node"]}, "mihomo"),
    "mihomo/log-level-hides-startup": ({
        "mixed-port": 7890, "log-level": "warning",
        "tun": {"enable": True},
        "proxies": [], "rules": ["MATCH,DIRECT"]}, "mihomo"),
    "mihomo/vision-quic-not-blocked": ({
        "mixed-port": 7890,
        "proxies": [{"name": "node", "type": "vless",
                     "server": "203.0.113.10", "port": 443,
                     "uuid": UUID1, "tls": True,
                     "flow": "xtls-rprx-vision",
                     "client-fingerprint": "chrome"}],
        "rules": ["MATCH,node"]}, "mihomo"),
    "mihomo/reality-xray-compat": ({
        "mixed-port": 7890,
        "proxies": [{"name": "node", "type": "vless",
                     "server": "203.0.113.10", "port": 443,
                     "uuid": UUID1, "tls": True,
                     "client-fingerprint": "chrome",
                     "reality-opts": {"public-key": KEY1,
                                      "short-id": "abcd1234"}}],
        "rules": ["MATCH,node"]}, "mihomo"),
    "mihomo/respect-rules-implicit": ({
        "mixed-port": 7890,
        "dns": {"enable": True,
                "nameserver": ["https://1.1.1.1/dns-query#PROXY",
                               "https://dns.alidns.com/dns-query#DIRECT"]},
        "proxies": [], "rules": ["MATCH,DIRECT"]}, "mihomo"),
    "xray/routing-asis-ip-rules": ({
        "outbounds": [{"tag": "proxy", "protocol": "vless",
                       "settings": {"vnext": [{
                           "address": "203.0.113.10", "port": 443,
                           "users": [{"id": UUID1}]}]}},
                      {"tag": "direct", "protocol": "freedom"}],
        "routing": {"domainStrategy": "AsIs", "rules": [
            {"type": "field", "ip": ["geoip:cn"],
             "outboundTag": "direct"}]}}, "xray"),
    "xray/reality-no-fingerprint": ({
        "outbounds": [{"tag": "proxy", "protocol": "vless",
                       "settings": {"vnext": [{
                           "address": "203.0.113.10", "port": 443,
                           "users": [{"id": UUID1,
                                      "flow": "xtls-rprx-vision"}]}]},
                       "streamSettings": {
                           "network": "tcp", "security": "reality",
                           "realitySettings": {
                               "serverName": "www.example.com",
                               "publicKey": KEY1,
                               "shortId": "abcd1234"}}}]}, "xray"),
    "xray/sniffing-fakedns-without-pool": ({
        "inbounds": [{"tag": "in", "protocol": "socks",
                      "listen": "127.0.0.1", "port": 1080,
                      "sniffing": {"enabled": True,
                                   "destOverride": ["http", "fakedns"]}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}]},
        "xray"),
    "xray/balancer-only-direct": ({
        "outbounds": [{"tag": "direct", "protocol": "freedom"},
                      {"tag": "block", "protocol": "blackhole"}],
        "routing": {"balancers": [{"tag": "bal",
                                   "selector": ["direct", "block"]}],
                    "rules": [{"type": "field", "port": "443",
                               "balancerTag": "bal"}]}}, "xray"),
    "xray/outbound-server-is-fakedns": ({
        "fakedns": {"ipPool": "198.18.0.0/15", "poolSize": 65535},
        "dns": {"servers": ["fakedns"]},
        "outbounds": [{"tag": "proxy", "protocol": "vless",
                       "settings": {"vnext": [{
                           "address": "198.18.0.5", "port": 443,
                           "users": [{"id": UUID1}]}]}}]}, "xray"),
    "xray/dns-outbound-unrouted": ({
        "outbounds": [{"tag": "proxy", "protocol": "vless",
                       "settings": {"vnext": [{
                           "address": "203.0.113.10", "port": 443,
                           "users": [{"id": UUID1}]}]}},
                      {"tag": "dns-out", "protocol": "dns"}],
        "routing": {"rules": [{"type": "field", "port": "443",
                               "outboundTag": "proxy"}]}}, "xray"),
    "hysteria2/tls-sni-server-mismatch": ({
        "server": "example.com:443", "auth": "a-long-random-password",
        "tls": {"sni": "other.example.net"},
        "socks5": {"listen": "127.0.0.1:1080"}}, "hysteria2"),
    "hysteria2/obfs-password-reuses-auth": ({
        "listen": ":443",
        "tls": {"cert": "/etc/hysteria/server.crt",
                "key": "/etc/hysteria/server.key"},
        "auth": {"type": "password",
                 "password": "a-long-random-password"},
        "obfs": {"type": "salamander",
                 "salamander": {"password":
                                "a-long-random-password"}}},
        "hysteria2"),
    "hysteria2/masquerade-proxy-loop": ({
        "listen": ":443",
        "tls": {"cert": "/etc/hysteria/server.crt",
                "key": "/etc/hysteria/server.key"},
        "auth": {"type": "password",
                 "password": "a-long-random-password"},
        "masquerade": {"type": "proxy",
                       "proxy": {"url": "https://127.0.0.1:443",
                                 "rewriteHost": True}}}, "hysteria2"),
    "tuic/alpn-http-extra": ({
        "relay": {"server": "example.com:443", "uuid": UUID1,
                  "password": "a-long-random-password",
                  "alpn": ["h3", "http/1.1"]},
        "local": {"server": "127.0.0.1:1080"}}, "tuic"),
    "tuic/disable-native-certs-no-certs": ({
        "relay": {"server": "example.com:443", "uuid": UUID1,
                  "password": "a-long-random-password",
                  "alpn": ["h3"], "disable_native_certs": True},
        "local": {"server": "127.0.0.1:1080"}}, "tuic"),
    "tuic/local-auth-reuses-relay-password": ({
        "relay": {"server": "example.com:443", "uuid": UUID1,
                  "password": "a-long-random-password",
                  "alpn": ["h3"]},
        "local": {"server": "127.0.0.1:1080", "username": "me",
                  "password": "a-long-random-password"}}, "tuic"),
    "wireguard/server-no-nat-hooks": (parse_wireguard_ini(f"""
[Interface]
PrivateKey = {KEY1}
Address = 10.8.0.1/24
ListenPort = 51820
PostUp = sysctl -w net.ipv4.ip_forward=1

[Peer]
PublicKey = {KEY2}
AllowedIPs = 10.8.0.2/32
"""), "wireguard"),
    "wireguard/dns-equals-endpoint": (parse_wireguard_ini(f"""
[Interface]
PrivateKey = {KEY1}
Address = 10.8.0.2/32
DNS = 203.0.113.10

[Peer]
PublicKey = {KEY2}
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"""), "wireguard"),
    "wireguard/presharedkey-reuse": (parse_wireguard_ini(f"""
[Interface]
PrivateKey = {KEY1}
Address = 10.8.0.1/24
ListenPort = 51820
PostUp = iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE

[Peer]
PublicKey = {KEY2}
PresharedKey = {KEY1}
AllowedIPs = 10.8.0.2/32

[Peer]
PublicKey = {KEY1}
PresharedKey = {KEY1}
AllowedIPs = 10.8.0.3/32
"""), "wireguard"),
}


def codes(findings):
    return {f.code for f in findings}


class CommunityChecksTest(unittest.TestCase):
    def test_every_def_has_trigger_and_text(self):
        self.assertEqual(set(DEFS), set(TRIGGERS))
        self.assertGreaterEqual(len(DEFS), 30)
        for code in DEFS:
            self.assertIn(code, TITLES, code)
            self.assertIn(code, ZH, code)
            self.assertIn(code, EXAMPLES, code)
            title, problem, fix = ZH[code]
            self.assertRegex(title + problem, r"[\u4e00-\u9fff]", code)
            self.assertLessEqual(len(EXAMPLES[code].splitlines()), 6, code)

    def test_each_trigger_fires(self):
        for code, (cfg, core) in sorted(TRIGGERS.items()):
            with self.subTest(code=code):
                self.assertIn(code, codes(audit_config(cfg, core)))

    def test_no_secret_echoed(self):
        cfg, core = TRIGGERS["hysteria2/obfs-password-reuses-auth"]
        for finding in audit_config(cfg, core):
            self.assertNotIn("a-long-random-password",
                             finding.message + finding.hint)

    def test_negative_cases_stay_quiet(self):
        # Correct order: sniff -> hijack -> private direct.
        self.assertNotIn("route/dns-hijack-after-private-direct",
                         codes(audit_config(SB_BASE, "sing-box")))
        self.assertNotIn("route/protocol-dns-without-sniff",
                         codes(audit_config(SB_BASE, "sing-box")))
        # Whitelist '*' is the intended "everything fake" spelling.
        cfg = {"mixed-port": 7890,
               "dns": {"enable": True, "enhanced-mode": "fake-ip",
                       "fake-ip-range": "198.18.0.1/16",
                       "fake-ip-filter-mode": "whitelist",
                       "fake-ip-filter": ["*"],
                       "nameserver": ["https://1.1.1.1/dns-query"]},
               "proxies": [], "rules": ["MATCH,DIRECT"]}
        self.assertNotIn("mihomo/fake-ip-filter-all-blacklist",
                         codes(audit_config(cfg, "mihomo")))
        # Field findings negative cases (2026-12-18): reserved pool,
        # explicit respect-rules, UDP443 reject, info log level.
        cfg3 = {"mixed-port": 7890, "log-level": "info",
                "dns": {"enable": True, "ipv6": True,
                        "enhanced-mode": "fake-ip",
                        "fake-ip-range6": "2001:2::1/64",
                        "respect-rules": True,
                        "nameserver": ["https://1.1.1.1/dns-query#PROXY"]},
                "tun": {"enable": True,
                        "inet6-address": ["2001:2:0:1::1/126"]},
                "proxies": [{"name": "node", "type": "vless",
                             "server": "203.0.113.10", "port": 443,
                             "uuid": UUID1, "tls": True,
                             "flow": "xtls-rprx-vision",
                             "client-fingerprint": "chrome"}],
                "rules": ["AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
                          "MATCH,node"]}
        got = codes(audit_config(cfg3, "mihomo"))
        for code in ("mihomo/fakeip6-ula-pool",
                     "mihomo/fakeip6-without-tun-inet6",
                     "mihomo/log-level-hides-startup",
                     "mihomo/vision-quic-not-blocked",
                     "mihomo/respect-rules-implicit"):
            self.assertNotIn(code, got)
        # Xray: unset domainStrategy defaults to AsIs and must fire;
        # IPIfNonMatch stays quiet.
        xray_cfg = {"outbounds": [{"tag": "direct", "protocol": "freedom"},
                                  {"tag": "block",
                                   "protocol": "blackhole"}],
                    "routing": {"rules": [
                        {"type": "field", "ip": ["geoip:private"],
                         "outboundTag": "block"}]}}
        self.assertIn("xray/routing-asis-ip-rules",
                      codes(audit_config(xray_cfg, "xray")))
        xray_cfg["routing"]["domainStrategy"] = "IPIfNonMatch"
        self.assertNotIn("xray/routing-asis-ip-rules",
                         codes(audit_config(xray_cfg, "xray")))
        # GEOIP with no-resolve, SS2022 with a correct 16-byte key.
        cfg["rules"] = ["GEOIP,CN,DIRECT,no-resolve", "MATCH,DIRECT"]
        self.assertNotIn("mihomo/geoip-rule-resolves-dns",
                         codes(audit_config(cfg, "mihomo")))
        good_key = base64.b64encode(bytes(range(16))).decode()
        cfg2 = sb(outbounds=[
            {"type": "shadowsocks", "tag": "proxy",
             "server": "203.0.113.10", "server_port": 8388,
             "method": "2022-blake3-aes-128-gcm", "password": good_key},
            SB_BASE["outbounds"][1]])
        self.assertNotIn("outbound/shadowsocks-2022-key-length",
                         codes(audit_config(cfg2, "sing-box")))


class SamplesGateTest(unittest.TestCase):
    def test_all_samples_zero_errors(self):
        for path in sorted(SAMPLES.iterdir()):
            if path.suffix not in (".json", ".yaml", ".conf"):
                continue
            with self.subTest(sample=path.name):
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    main(["--format", "agent", "--lang", "en", str(path)])
                data = json.loads(out.getvalue())
                self.assertEqual(data["summary"]["errors"], 0, path.name)

    def test_community_codes_never_error_on_samples(self):
        for path in sorted(SAMPLES.iterdir()):
            if path.suffix not in (".json", ".yaml", ".conf"):
                continue
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                main(["--format", "agent", "--lang", "zh", str(path)])
            data = json.loads(out.getvalue())
            for finding in data["findings"]:
                if finding["code"] in DEFS:
                    self.assertNotEqual(finding["severity"],
                                        Severity.ERROR.value,
                                        (path.name, finding["code"]))


if __name__ == "__main__":
    unittest.main()
