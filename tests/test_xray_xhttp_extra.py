"""XHTTP extra/xmux/downloadSettings internals (v0.28.0).

Semantics verified against the official XHTTP page
(xtls.github.io/en/config/transports/xhttp.html, 2026-12-16):
extra holds everything except host/path/mode and shadows flat
fields; xmux maxConcurrency conflicts with maxConnections and
partial xmux loses rotation defaults; downloadSettings is the
downstream streamSettings plus address/port, network must be
"xhttp", downstream path must match the upload path.
"""
import unittest

from ai_proxy_doctor import Severity, audit_config

UUID = "11111111-2222-3333-4444-555555555555"


def cfg(xhttp, side="out"):
    stream = {"network": "xhttp", "security": "tls",
              "tlsSettings": {"serverName": "example.com",
                              "alpn": ["h2"]},
              "xhttpSettings": xhttp}
    if side == "out":
        node = {"protocol": "vless", "tag": "proxy",
                "settings": {"vnext": [{
                    "address": "203.0.113.10", "port": 443,
                    "users": [{"id": UUID, "encryption": "none"}]}]},
                "streamSettings": stream}
        return {"inbounds": [{"protocol": "socks",
                              "listen": "127.0.0.1", "port": 1080}],
                "outbounds": [node,
                              {"protocol": "freedom", "tag": "direct"}]}
    node = {"protocol": "vless", "listen": "127.0.0.1", "port": 443,
            "settings": {"clients": [{"id": UUID}],
                         "decryption": "none"},
            "streamSettings": stream}
    return {"inbounds": [node],
            "outbounds": [{"protocol": "freedom", "tag": "direct"}]}


def codes(config):
    return {f.code: f for f in audit_config(config, core="xray")}


FULL_XMUX = {"maxConcurrency": "16-32", "maxConnections": 0,
             "cMaxReuseTimes": 0, "hMaxRequestTimes": "600-900",
             "hMaxReusableSecs": "1800-3000", "hKeepAlivePeriod": 0}


class XhttpExtraTest(unittest.TestCase):
    def test_official_extra_shape_is_clean(self):
        findings = codes(cfg({
            "host": "example.com", "path": "/yourpath",
            "mode": "stream-up",
            "extra": {
                "headers": {"X-Test": "1"},
                "xPaddingBytes": "100-1000",
                "scMaxEachPostBytes": 1000000,
                "scMinPostsIntervalMs": 30,
                "scMaxBufferedPosts": 30,
                "scStreamUpServerSecs": "20-80",
                "xmux": dict(FULL_XMUX),
                "downloadSettings": {
                    "address": "203.0.113.10", "port": 443,
                    "network": "xhttp", "security": "tls",
                    "tlsSettings": {"serverName": "example.com"},
                    "xhttpSettings": {"path": "/yourpath"},
                    "sockopt": {}}}}))
        xhttp = {c for c in findings if "xhttp" in c}
        self.assertEqual(xhttp, set())

    def test_flat_legacy_shape_is_clean(self):
        findings = codes(cfg({
            "path": "/yourpath", "mode": "stream-up",
            "xPaddingBytes": "100-1000",
            "xmux": dict(FULL_XMUX)}))
        self.assertNotIn("xray/unknown-field-xhttpSettings", findings)
        self.assertNotIn("xray/xhttp-extra-shadows-flat", findings)

    def test_xmux_conflict_is_error(self):
        findings = codes(cfg({"path": "/x", "extra": {"xmux": {
            "maxConcurrency": "16-32", "maxConnections": 4,
            "hMaxRequestTimes": "600-900",
            "hMaxReusableSecs": "1800-3000"}}}))
        f = findings["xray/xhttp-xmux-conflict"]
        self.assertIs(f.severity, Severity.ERROR)

    def test_xmux_zero_fields_do_not_conflict(self):
        findings = codes(cfg({"path": "/x", "extra": {
            "xmux": dict(FULL_XMUX)}}))
        self.assertNotIn("xray/xhttp-xmux-conflict", findings)
        self.assertNotIn("xray/xhttp-xmux-partial-defaults", findings)

    def test_partial_xmux_warns_about_defaults(self):
        findings = codes(cfg({"path": "/x", "extra": {"xmux": {
            "maxConcurrency": 1}}}))
        self.assertIn("xray/xhttp-xmux-partial-defaults", findings)

    def test_extra_shadows_flat_fields(self):
        findings = codes(cfg({
            "path": "/x", "xPaddingBytes": "100-1000",
            "extra": {"noGRPCHeader": True}}))
        self.assertIn("xray/xhttp-extra-shadows-flat", findings)

    def test_download_path_mismatch(self):
        findings = codes(cfg({"path": "/up", "extra": {
            "downloadSettings": {
                "network": "xhttp", "security": "tls",
                "xhttpSettings": {"path": "/down"}}}}))
        self.assertIn("xray/xhttp-download-path-mismatch", findings)

    def test_download_network_missing_is_error(self):
        findings = codes(cfg({"path": "/x", "extra": {
            "downloadSettings": {"security": "tls"}}}))
        f = findings["xray/xhttp-download-network-missing"]
        self.assertIs(f.severity, Severity.ERROR)

    def test_download_different_entry_is_legitimate(self):
        # Different address/SNI/security downstream is explicitly
        # allowed by the docs; only path must match.
        findings = codes(cfg({"path": "/x", "extra": {
            "downloadSettings": {
                "address": "198.51.100.7", "port": 8443,
                "network": "xhttp", "security": "reality",
                "realitySettings": {
                    "serverName": "www.microsoft.com",
                    "fingerprint": "chrome",
                    "publicKey":
                        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "shortId": "abcd1234"},
                "xhttpSettings": {"path": "/x"}}}}))
        self.assertNotIn("xray/xhttp-download-path-mismatch", findings)
        self.assertNotIn("xray/xhttp-download-network-missing",
                         findings)

    def test_client_only_options_on_inbound(self):
        findings = codes(cfg(
            {"path": "/x", "extra": {"xmux": dict(FULL_XMUX)}},
            side="in"))
        self.assertIn("xray/xhttp-client-only-on-inbound", findings)

    def test_hkeepalive_negative_is_valid(self):
        findings = codes(cfg({"path": "/x", "extra": {"xmux": dict(
            FULL_XMUX, hKeepAlivePeriod=-1)}}))
        self.assertNotIn("xray/xhttp-xmux-h-keep-alive-invalid",
                         findings)

    def test_unknown_extra_field_is_info(self):
        findings = codes(cfg({"path": "/x", "extra": {
            "brandNewOption": 1}}))
        f = findings["xray/unknown-field-xhttp-extra"]
        self.assertIs(f.severity, Severity.INFO)


if __name__ == "__main__":
    unittest.main()
