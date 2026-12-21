"""Enum severity/case truth audit for Shadowsocks / V2Ray.

v0.60.0: the v0.57.0/v0.59.0 method applied to the remaining engines
with official binaries.  Bogus and case-variant enum values were
probed against shadowsocks-rust 1.25.0 (sslocal config load) and
V2Ray 5.53.0 (``v2ray test``), placeholder configs only, release
digests verified against the GitHub release assets.  WireGuard has
no comparable official config-test binary and stays docs-evidence.

Measured startup rejections that were warn or silent (now error):
- shadowsocks-rust: mode capitalisation (TCP_ONLY), plugin_mode
  values outside tcp_only/udp_only/tcp_and_udp (including the
  previously accepted tcp/udp spellings and capitalisation),
  locals protocol outside socks/http/tunnel/redir/dns/tun
  (including socks5 and capitalisation), a bare hostname in the
  rust ``dns`` field (only IPs, schemes or predefined names load).
- V2Ray + Xray both reject an unknown inbound/outbound protocol
  and a routing rule type other than field (warn -> error).
- V2Ray rejects the httpupgrade transport (was silent) and the
  mtproto protocol in both directions -- removed from current
  V2Ray, previously only secret-shape checks fired.

Measured loads that were error (now warn in the V2Ray engine only;
the Xray engine keeps its measured severities): VMess user
security, stream security, TLS fingerprint, sockopt/freedom
domainStrategy, REALITY stream settings and xtls flow are all
silently ignored by V2Ray 5.53.0, and the quic transport still
loads there (the Xray removed-transport error is suppressed;
the V2Ray deprecation warning remains).

False positives fixed: shadowsocks-rust methods table,
aes-*-cfb1/cfb8, camellia-*-ctr/cfb1/cfb8/ofb load but drew
method-unknown errors (table is now the broken-cipher error,
the rest stream-cipher warnings); Xray/V2Ray loglevel
capitalisation (WARNING) loads in both kernels.
"""
import copy
import unittest

from ai_proxy_doctor import Severity
from ai_proxy_doctor.cores import audit_xray
from ai_proxy_doctor.shadowsocks import audit_shadowsocks, audit_v2ray

E, W = Severity.ERROR, Severity.WARN
UUID = "11111111-2222-3333-4444-555555555555"


def ss(cfg):
    return {f.code: f.severity for f in audit_shadowsocks(cfg)}


def ss_base():
    return {"server": "node.example.com", "server_port": 8388,
            "local_address": "127.0.0.1", "local_port": 18080,
            "password": "placeholder-pass-123", "method": "aes-256-gcm"}


def v2(cfg):
    return {f.code: f.severity for f in audit_v2ray(cfg)}


def xr(cfg):
    return {f.code: f.severity for f in audit_xray(cfg)}


def v2_base():
    return {"inbounds": [{"port": 18080, "listen": "127.0.0.1",
                          "protocol": "socks", "settings": {"udp": True}}],
            "outbounds": [{"protocol": "freedom"}]}


class ShadowsocksTruthTest(unittest.TestCase):
    def test_rust_methods_not_unknown(self):
        for method in ("aes-256-cfb1", "aes-128-cfb8",
                       "camellia-256-ctr", "camellia-128-cfb1",
                       "camellia-192-cfb8", "camellia-256-ofb"):
            cfg = ss_base(); cfg["method"] = method
            got = ss(cfg)
            self.assertNotIn("shadowsocks/method-unknown", got, method)
            self.assertEqual(got.get("shadowsocks/method-stream-cipher"),
                             W, method)

    def test_table_is_broken_cipher_not_unknown(self):
        cfg = ss_base(); cfg["method"] = "table"
        got = ss(cfg)
        self.assertNotIn("shadowsocks/method-unknown", got)
        self.assertEqual(got.get("shadowsocks/method-broken-cipher"), E)

    def test_mode_case_rejected(self):
        cfg = ss_base(); cfg["mode"] = "TCP_ONLY"
        self.assertEqual(ss(cfg).get("shadowsocks/mode-unknown"), E)
        cfg = ss_base(); cfg["mode"] = "tcp_and_udp"
        self.assertNotIn("shadowsocks/mode-unknown", ss(cfg))

    def test_plugin_mode_exact_set_error(self):
        for value in ("tcp", "udp", "TCP_ONLY", "bogus"):
            cfg = ss_base()
            cfg["plugin"] = "v2ray-plugin"; cfg["plugin_mode"] = value
            self.assertEqual(
                ss(cfg).get("shadowsocks/plugin-mode-unknown"), E, value)
        cfg = ss_base()
        cfg["plugin"] = "v2ray-plugin"; cfg["plugin_mode"] = "tcp_only"
        self.assertNotIn("shadowsocks/plugin-mode-unknown", ss(cfg))

    def test_local_protocol_exact_set_error(self):
        for value in ("socks5", "SOCKS", "bogus"):
            cfg = ss_base()
            cfg["locals"] = [{"local_address": "127.0.0.1",
                              "local_port": 18081, "protocol": value}]
            self.assertEqual(
                ss(cfg).get("shadowsocks/local-protocol-unknown"), E, value)
        cfg = ss_base()
        cfg["locals"] = [{"local_address": "127.0.0.1",
                          "local_port": 18081, "protocol": "socks"}]
        self.assertNotIn("shadowsocks/local-protocol-unknown", ss(cfg))

    def test_dns_bare_hostname_rejected(self):
        for value in ("bogusname", "dns.example.com"):
            cfg = ss_base(); cfg["dns"] = value
            self.assertEqual(
                ss(cfg).get("shadowsocks/nameserver-invalid"), E, value)
        for value in ("google", "8.8.8.8", "udp://8.8.8.8"):
            cfg = ss_base(); cfg["dns"] = value
            self.assertNotIn("shadowsocks/nameserver-invalid", ss(cfg),
                             value)


class V2RayTruthTest(unittest.TestCase):
    def test_protocol_unknown_error_both_engines(self):
        cfg = v2_base(); cfg["inbounds"][0]["protocol"] = "bogus"
        self.assertEqual(v2(cfg).get("xray/inbound-protocol-unknown"), E)
        self.assertEqual(xr(cfg).get("xray/inbound-protocol-unknown"), E)
        cfg = v2_base(); cfg["outbounds"][0]["protocol"] = "bogus"
        self.assertEqual(v2(cfg).get("xray/outbound-protocol-unknown"), E)
        self.assertEqual(xr(cfg).get("xray/outbound-protocol-unknown"), E)

    def test_routing_rule_type_error_both_engines(self):
        cfg = v2_base()
        cfg["routing"] = {"rules": [{"type": "bogus",
                                     "outboundTag": "direct"}]}
        self.assertEqual(v2(cfg).get("xray/routing-rule-type-unknown"), E)
        self.assertEqual(xr(cfg).get("xray/routing-rule-type-unknown"), E)

    def test_loglevel_case_loads(self):
        cfg = v2_base(); cfg["log"] = {"loglevel": "WARNING"}
        self.assertNotIn("xray/log-level-unknown", v2(cfg))
        self.assertNotIn("xray/log-level-unknown", xr(cfg))
        cfg["log"] = {"loglevel": "bogus"}
        self.assertEqual(v2(cfg).get("xray/log-level-unknown"), W)

    def test_httpupgrade_rejected_by_v2ray_only(self):
        cfg = v2_base()
        cfg["outbounds"][0]["streamSettings"] = {"network": "httpupgrade"}
        self.assertEqual(v2(cfg).get("v2ray/httpupgrade-xray-only"), E)
        self.assertNotIn("v2ray/httpupgrade-xray-only", xr(cfg))

    def test_mtproto_removed(self):
        cfg = v2_base()
        cfg["inbounds"].append(
            {"port": 18081, "listen": "127.0.0.1", "protocol": "mtproto",
             "settings": {"users": [
                 {"secret": "a1b2c3d4e5f60718293a4b5c6d7e8f90"}]}})
        self.assertEqual(v2(cfg).get("v2ray/mtproto-removed"), E)

    def test_quic_loads_in_v2ray_no_removed_error(self):
        cfg = v2_base()
        cfg["outbounds"][0]["streamSettings"] = {"network": "quic"}
        got = v2(cfg)
        self.assertNotIn("xray/stream-network-removed", got)
        self.assertEqual(got.get("v2ray/quic-transport-deprecated"), W)

    def test_silently_ignored_values_warn_in_v2ray(self):
        cfg = v2_base()
        cfg["outbounds"][0] = {
            "protocol": "vmess",
            "settings": {"vnext": [{"address": "node.example.com",
                                    "port": 443, "users": [
                                        {"id": UUID, "alterId": 0,
                                         "security": "bogus"}]}]},
            "streamSettings": {"network": "tcp", "security": "bogus",
                               "sockopt": {"domainStrategy": "bogus"}}}
        got = v2(cfg)
        self.assertEqual(got.get("v2ray/vmess-security-unknown"), W)
        self.assertEqual(got.get("xray/stream-security-unknown"), W)
        self.assertEqual(
            got.get("xray/sockopt-domain-strategy-unknown"), W)
        # Xray engine keeps its measured error severities.
        self.assertEqual(xr(cfg).get("xray/stream-security-unknown"), E)

    def test_fingerprint_and_freedom_strategy_warn_in_v2ray(self):
        cfg = v2_base()
        cfg["outbounds"][0] = {
            "protocol": "vless",
            "settings": {"vnext": [{"address": "node.example.com",
                                    "port": 443, "users": [
                                        {"id": UUID,
                                         "encryption": "none",
                                         "flow": "xtls-rprx-vision"}]}]},
            "streamSettings": {"network": "tcp", "security": "tls",
                               "tlsSettings": {
                                   "serverName": "www.example.com",
                                   "fingerprint": "bogus"}}}
        got = v2(cfg)
        self.assertEqual(got.get("xray/tls-fingerprint-unknown"), W)
        self.assertEqual(got.get("v2ray/flow-xray-only"), W)
        cfg = v2_base()
        cfg["outbounds"][0]["settings"] = {"domainStrategy": "bogus"}
        self.assertEqual(
            v2(cfg).get("xray/freedom-domain-strategy-unknown"), W)
        self.assertEqual(
            xr(cfg).get("xray/freedom-domain-strategy-unknown"), E)

    def test_reality_ignored_warn_in_v2ray(self):
        cfg = v2_base()
        cfg["outbounds"][0] = {
            "protocol": "vless",
            "settings": {"vnext": [{"address": "node.example.com",
                                    "port": 443, "users": [
                                        {"id": UUID,
                                         "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp", "security": "reality",
                               "realitySettings": {
                                   "serverName": "www.example.com",
                                   "fingerprint": "chrome",
                                   "publicKey": "A" * 43,
                                   "shortId": "abcd"}}}
        self.assertEqual(v2(cfg).get("v2ray/reality-xray-only"), W)


if __name__ == "__main__":
    unittest.main()
