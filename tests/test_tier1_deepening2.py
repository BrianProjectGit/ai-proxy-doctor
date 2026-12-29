"""Tier1 deepening round 2, 2026-12-15: upstream latest releases
diffed live against the field inventories.

Evidence (fetched 2026-12-15):
- mihomo v1.19.35 (2026-12-12): fake-ip-disable-mapping (PR #3496),
  gost-relay WebSocket ws/ws-opts (PR #3507), Snell v6 userkey
  gating (PR #3460); v1.19.34: multi-user Shadowsocks listener.
  Field names from the PR diffs + official docs/config.yaml.
- Hysteria2 app/v2.14.0 (2026-11-15, repo now HyNetworks/hysteria):
  expr ACL engine -- acl.rules[].hijack, {legacy}/{legacyFile}
  entries mixed into rules, built-in default outbound,
  case-insensitive outbound names (official ACL docs page).
- Xray v26.11.9 (2026-11-09): XDRIVE transport -- VLESS only,
  security none/tls, VLESS Encryption required (official transport
  docs, llms-full.txt).
- sing-box v1.14.9 (2026-12-11): iOS/tvOS App Store builds reject
  tun.loopback_address. Official schema diff unchanged (2995
  path-fields / 624 leaves, gap 0); 1.15.0-beta.1 IKEv2/MASQUE
  endpoint shapes are already in the schema.
- Clients: ClashMetaForAndroid v2.11.38 (2026-12-12), OpenClash
  v0.48.002 (2026-10-12), Clash Party v2.0.5 (2026-11-20),
  sing-box MT 1.14.12 App Store (2026-12-10), sing-box official
  1.14.9. Setting names confirmed in locale/resource files at the
  tag (CMFA strings.xml, Clash Party en-US.json, OpenClash .po).
"""
import unittest
from pathlib import Path

from ai_proxy_doctor import audit_config
from ai_proxy_doctor.clients import CLIENTS, audit_client

SAMPLES = Path(__file__).resolve().parent.parent / "examples" / "samples"


def codes(cfg, core):
    return {f.code for f in audit_config(cfg, core)}


def errors(cfg, core):
    return [f.code for f in audit_config(cfg, core)
            if f.severity.value == "error"]


class MihomoV11935Test(unittest.TestCase):
    def test_gost_relay_ws_shape_clean(self):
        cfg = {"proxies": [{
            "name": "g", "type": "gost-relay",
            "server": "relay.example.com", "port": 443, "udp": True,
            "tls": True, "mux": True, "ws": True,
            "ws-opts": {"path": "/ws",
                        "headers": {"Host": "relay.example.com"}},
            "sni": "relay.example.com", "username": "u",
            "password": "dummy-relay-password"}],
            "rules": ["MATCH,g"]}
        got = codes(cfg, "mihomo")
        self.assertNotIn("mihomo/proxy-type-unknown", got)
        self.assertNotIn("mihomo/unknown-nested-key", got)
        self.assertEqual(errors(cfg, "mihomo"), [])

    def test_fake_ip_disable_mapping_known(self):
        cfg = {"dns": {"enable": True, "enhanced-mode": "fake-ip",
                       "fake-ip-range": "198.18.0.1/16",
                       "fake-ip-disable-mapping": True,
                       "default-nameserver": ["223.5.5.5"],
                       "nameserver": ["https://dns.example.com/dns-query"]},
               "proxies": [{"name": "d", "type": "direct"}],
               "rules": ["MATCH,d"]}
        self.assertNotIn("mihomo/unknown-nested-key",
                         codes(cfg, "mihomo"))
        bad = dict(cfg, dns=dict(cfg["dns"],
                                 **{"fake-ip-disable-mapping": "yes"}))
        self.assertIn("mihomo/dns-fake-ip-disable-mapping-type",
                      codes(bad, "mihomo"))

    def test_snell_v6_userkey_mode_clean_and_gated(self):
        base = {"name": "s", "type": "snell",
                "server": "snell.example.com", "port": 44046,
                "psk": "dummy-snell-psk-123456", "udp": True}
        ok = {"proxies": [dict(base, version=6, userkey="alice",
                               mode="unshaped")],
              "rules": ["MATCH,s"]}
        self.assertEqual(errors(ok, "mihomo"), [])
        old = {"proxies": [dict(base, version=4, userkey="alice",
                                mode="default")],
               "rules": ["MATCH,s"]}
        got = codes(old, "mihomo")
        self.assertIn("mihomo/proxy-snell-userkey-version", got)
        self.assertIn("mihomo/proxy-snell-mode-version", got)
        long = {"proxies": [dict(base, version=6,
                                 userkey="x" * 256)],
                "rules": ["MATCH,s"]}
        self.assertIn("mihomo/proxy-snell-userkey-too-long",
                      codes(long, "mihomo"))

    def test_ss_listener_users_map_clean(self):
        cfg = {"listeners": [{
            "name": "ss-in", "type": "shadowsocks", "port": 10813,
            "listen": "127.0.0.1",
            "cipher": "2022-blake3-aes-256-gcm",
            "password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "users": {"alice":
                      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}],
            "rules": ["MATCH,DIRECT"]}
        self.assertNotIn("mihomo/unknown-nested-key",
                         codes(cfg, "mihomo"))
        self.assertEqual(errors(cfg, "mihomo"), [])


class Hysteria2AclExprTest(unittest.TestCase):
    BASE = {"listen": ":443",
            "tls": {"cert": "c.pem", "key": "k.pem"},
            "auth": {"type": "password",
                     "password": "dummy-long-password-123"}}

    def cfg(self, rules, **kw):
        return dict(self.BASE, acl={"rules": rules}, **kw)

    def test_legacy_mixed_default_and_case_clean(self):
        cfg = self.cfg(
            [{"outbound": "some_proxy", "match": 'auth.id == "alice"'},
             {"legacy": "reject(geoip:cn)"},
             {"legacyFile": "/etc/hysteria/acl.txt"},
             {"outbound": "default",
              "match": 'proto == "udp" && dst.port == 53',
              "hijack": "1.1.1.1"},
             {"outbound": "Direct"}],
            outbounds=[{"name": "some_proxy", "type": "socks5",
                        "socks5": {"addr": "127.0.0.1:1080"}}])
        self.assertEqual(errors(cfg, "hysteria2"), [])

    def test_hijack_must_be_ip(self):
        cfg = self.cfg([{"outbound": "default",
                         "hijack": "dns.example.com"},
                        {"outbound": "direct"}])
        self.assertIn("hysteria2/acl-rule-hijack-not-ip",
                      codes(cfg, "hysteria2"))

    def test_legacy_line_undefined_outbound_still_errors(self):
        cfg = self.cfg([{"legacy": "nope(geoip:cn)"},
                        {"outbound": "direct"}])
        self.assertIn("hysteria2/acl-outbound-undefined",
                      codes(cfg, "hysteria2"))


class XrayXdriveTest(unittest.TestCase):
    def vless(self, security, encryption="none", **stream):
        return {"outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{
                "address": "www.google.com", "port": 443,
                "users": [{
                    "id": "11111111-2222-3333-4444-555555555555",
                    "encryption": encryption}]}]},
            "streamSettings": dict(network="xdrive",
                                   security=security, **stream)}]}

    def test_xdrive_good_shape_clean(self):
        cfg = self.vless(
            "tls", encryption="mlkem768x25519plus.native.0rtt.BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
            tlsSettings={"serverName": "www.google.com",
                         "fingerprint": "chrome"})
        self.assertEqual(errors(cfg, "xray"), [])

    def test_xdrive_reality_and_no_encryption_error(self):
        cfg = self.vless(
            "reality",
            realitySettings={
                "serverName": "www.google.com",
                "fingerprint": "chrome",
                "password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "shortId": "aa"})
        got = codes(cfg, "xray")
        self.assertIn("xray/xdrive-reality-security", got)
        self.assertIn("xray/xdrive-without-encryption", got)

    def test_xdrive_non_vless_errors(self):
        cfg = {"outbounds": [{
            "protocol": "trojan",
            "settings": {"servers": [{
                "address": "example.com", "port": 443,
                "password": "dummy-long-password"}]},
            "streamSettings": {
                "network": "xdrive", "security": "tls",
                "tlsSettings": {"serverName": "www.google.com"}}}]}
        self.assertIn("xray/xdrive-non-vless", codes(cfg, "xray"))


class SingBoxClientTest(unittest.TestCase):
    def test_ios_loopback_address_warns(self):
        cfg = {"inbounds": [{"type": "tun", "tag": "tun-in",
                             "address": ["172.19.0.1/30"],
                             "loopback_address": ["10.7.0.1"],
                             "auto_route": True, "stack": "mixed"}],
               "dns": {"servers": [{"type": "https", "tag": "d",
                                    "server": "1.1.1.1"}],
                       "final": "d", "strategy": "prefer_ipv4"},
               "route": {"final": "direct"},
               "outbounds": [{"type": "direct", "tag": "direct"}]}
        got = {f.code for f in audit_client(
            cfg, "sing-box", "ios", "sing-box-mt", "1.14.12")}
        self.assertIn("client/ios-loopback-address", got)
        got = {f.code for f in audit_client(
            cfg, "sing-box", "android", "sing-box", "1.14.9")}
        self.assertNotIn("client/ios-loopback-address", got)


class Tier1VerifiedRound2Test(unittest.TestCase):
    EXPECTED = {
        "clash-meta-android": "2.11.38",
        "openclash": "0.48.002",
        "clash-party": "2.0.5",
        "sing-box-mt": "1.14.12",
        "sing-box": "1.14.9",
    }

    def test_verified_up_to(self):
        for name, version in self.EXPECTED.items():
            with self.subTest(client=name):
                self.assertEqual(CLIENTS[name].verified_up_to, version)
                self.assertTrue(
                    CLIENTS[name].changelog_url.startswith("https://"))

    def test_official_setting_names(self):
        def names(client):
            return {s.name_en for s in CLIENTS[client].settings}
        self.assertIn("Bypass Private Network",
                      names("clash-meta-android"))
        self.assertIn("Age Secret Key", names("clash-meta-android"))
        self.assertTrue(any("DNS Override" in n
                            for n in names("clash-party")))
        self.assertIn("Auto-Switch Profile by WiFi SSID",
                      names("clash-party"))
        self.assertTrue(any("Proxy IPv6 Traffic" in n
                            for n in names("openclash")))

    def test_new_samples_zero_errors(self):
        import json as _json
        from ai_proxy_doctor.cli import _load_config
        for name in ("mihomo-gost-snell.yaml",
                     "hysteria2-server-acl-expr.yaml",
                     "xray-xdrive-client.json",
                     "singbox-ikev2-masque-endpoints.json"):
            with self.subTest(sample=name):
                config, error, core = _load_config(
                    str(SAMPLES / name), "auto")
                self.assertIsNone(error, name)
                self.assertEqual(errors(config, core), [], name)
                self.assertIn(name,
                              (SAMPLES / "README.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
