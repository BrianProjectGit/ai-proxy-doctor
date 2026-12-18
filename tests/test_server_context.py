"""Server-context detection (field finding 2026-12-18).

A proxy server config audited with client-context checks produced
info findings for correct server behaviour: freedom/direct egress,
no TUN inbound, no DNS servers, client implicit defaults. Strong
server signals (authenticated proxy inbound, no TUN capture) now
suppress those; client and hybrid configs keep every warning.
"""
import unittest

from ai_proxy_doctor.checks import audit_config, is_server_config
from ai_proxy_doctor.clients import audit_client

UUID = "11111111-2222-3333-4444-555555555555"
KEY = "A" * 43

XRAY_SERVER = {
    "inbounds": [{
        "tag": "in", "port": 443, "protocol": "vless",
        "settings": {"clients": [{"id": UUID,
                                  "flow": "xtls-rprx-vision"}],
                     "decryption": "none"},
        "streamSettings": {
            "network": "tcp", "security": "reality",
            "realitySettings": {"dest": "www.example.com:443",
                                "serverNames": ["www.example.com"],
                                "privateKey": KEY,
                                "shortIds": ["abcd1234"]}},
    }],
    "outbounds": [{"tag": "direct", "protocol": "freedom"},
                  {"tag": "block", "protocol": "blackhole"}],
    "routing": {"domainStrategy": "IPIfNonMatch",
                "rules": [{"type": "field", "ip": ["geoip:private"],
                           "outboundTag": "block"}]},
}

SINGBOX_SERVER = {
    "inbounds": [{
        "type": "vless", "tag": "in", "listen": "::",
        "listen_port": 443,
        "users": [{"uuid": UUID, "flow": "xtls-rprx-vision"}],
        "tls": {"enabled": True, "server_name": "www.example.com",
                "reality": {"enabled": True,
                            "handshake": {"server": "www.example.com",
                                          "server_port": 443},
                            "private_key": KEY,
                            "short_id": ["abcd1234"]}},
    }],
    "outbounds": [{"type": "direct", "tag": "direct"}],
    "route": {"rules": [{"ip_is_private": True, "action": "reject"}],
              "final": "direct"},
}


def codes(findings):
    return {f.code for f in findings}


class DetectionTest(unittest.TestCase):
    def test_xray_server(self):
        self.assertTrue(is_server_config(XRAY_SERVER, "xray"))
        self.assertTrue(is_server_config(XRAY_SERVER))

    def test_singbox_server(self):
        self.assertTrue(is_server_config(SINGBOX_SERVER, "sing-box"))

    def test_client_configs_are_not_servers(self):
        xray_client = {
            "inbounds": [{"protocol": "socks", "listen": "127.0.0.1",
                          "port": 1080}],
            "outbounds": [{"protocol": "vless", "tag": "proxy",
                           "streamSettings": {"security": "reality",
                               "realitySettings": {
                                   "serverName": "www.example.com",
                                   "publicKey": KEY,
                                   "shortId": "abcd1234"}}}],
        }
        self.assertFalse(is_server_config(xray_client, "xray"))
        sb_client = {"inbounds": [{"type": "tun", "auto_route": True},
                                  {"type": "mixed",
                                   "listen": "127.0.0.1"}],
                     "outbounds": [{"type": "vless", "tag": "proxy",
                                    "users": []}]}
        self.assertFalse(is_server_config(sb_client, "sing-box"))

    def test_hybrid_tun_plus_server_inbound_not_suppressed(self):
        hybrid = dict(SINGBOX_SERVER)
        hybrid["inbounds"] = SINGBOX_SERVER["inbounds"] + [
            {"type": "tun", "auto_route": True}]
        self.assertFalse(is_server_config(hybrid, "sing-box"))

    def test_unauthenticated_inbound_is_not_strong_signal(self):
        cfg = {"inbounds": [{"type": "vless", "listen_port": 443}],
               "outbounds": [{"type": "direct", "tag": "direct"}]}
        self.assertFalse(is_server_config(cfg, "sing-box"))

    def test_garbage_never_crashes(self):
        for cfg in (None, [], "x", 42, {"inbounds": "x"},
                    {"inbounds": [None, 1, {"protocol": ["vless"],
                                            "settings": "x"}]}):
            self.assertFalse(is_server_config(cfg))
            self.assertFalse(is_server_config(cfg, "xray"))


class SuppressionTest(unittest.TestCase):
    def test_xray_server_no_client_context_infos(self):
        got = codes(audit_config(XRAY_SERVER, core="xray"))
        self.assertNotIn("xray/freedom-first-outbound", got)
        got = codes(audit_client(XRAY_SERVER, "xray", "linux"))
        self.assertNotIn("client/desktop-no-tun", got)
        self.assertNotIn("client/implicit-defaults", got)

    def test_xray_client_still_warns(self):
        cfg = {"inbounds": [{"protocol": "socks", "listen": "127.0.0.1",
                             "port": 1080}],
               "outbounds": [{"protocol": "freedom", "tag": "direct"}]}
        self.assertIn("xray/freedom-first-outbound",
                      codes(audit_config(cfg, core="xray")))
        self.assertIn("client/desktop-no-tun",
                      codes(audit_client(cfg, "xray", "linux")))

    def test_singbox_server_no_client_context_infos(self):
        got = codes(audit_config(SINGBOX_SERVER, core="sing-box"))
        self.assertNotIn("route/final-direct", got)
        self.assertNotIn("dns/no-servers", got)
        got = codes(audit_client(SINGBOX_SERVER, "sing-box", "linux"))
        self.assertNotIn("client/desktop-no-tun", got)
        self.assertNotIn("client/implicit-defaults", got)

    def test_singbox_client_still_warns(self):
        cfg = {"inbounds": [{"type": "mixed", "listen": "127.0.0.1",
                             "listen_port": 7890}],
               "outbounds": [{"type": "direct", "tag": "direct"}],
               "route": {"final": "direct"}}
        got = codes(audit_config(cfg, core="sing-box"))
        self.assertIn("route/final-direct", got)
        self.assertIn("dns/no-servers", got)
        self.assertIn("client/desktop-no-tun",
                      codes(audit_client(cfg, "sing-box", "linux")))


if __name__ == "__main__":
    unittest.main()
