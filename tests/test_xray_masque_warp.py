"""Xray MASQUE/WARP internals (v0.30.0).

Semantics verified against the official pages 2026-12-17:
transports/masque (host/path/user/pass/headers/warp, inbound only
uses path, headers cannot contain Host/Capsule-Protocol, nor
Authorization with user/pass; warp excludes user/pass), inbounds/
masque (users required, email unique case-insensitive, address at
most one prefix per family, <=/30 and <=/126, mtu 1280-65535),
outbounds/masque (address/port required, remoteDNS IPs, no mux),
level-2/warp WarpObject (P-256 privateKey PEM/base64 PKCS#8/SEC1,
SPKI publicKey pin ignored when pinnedPeerCertSha256/
verifyPeerCertByName set, address /32+/128, ECH rejected by edge).

The P-256 keys below are a throwaway pair generated for this repo;
they are not a registered WARP device.
"""
import json
import unittest
from pathlib import Path

from ai_proxy_doctor import Severity, audit_config

ROOT = Path(__file__).resolve().parent.parent
PRIV_PKCS8 = ("MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgqQ8P"
              "9KvNeM5RySdMyaq/74Z8AVUOYbvlp2o2q6EaIXqhRANCAARUwabl8"
              "ptjRwNB7SYrZZlDfRNnjaUxyxtRY64a8Qv3kuvGU7qFTy7SH3ioX"
              "Ow22iTt5uPGaZ8fU4jTy1zuPdAg")
PRIV_SEC1 = ("MHcCAQEEIKkPD/SrzXjOUcknTMmqv++GfAFVDmG75adqNquhGiF6oAo"
             "GCCqGSM49AwEHoUQDQgAEVMGm5fKbY0cDQe0mK2WZQ30TZ42lMcsb"
             "UWOuGvEL95LrxlO6hU8u0h94qFzsNtok7ebjxmmfH1OI08tc7j3QIA==")
PRIV_PEM = ("-----BEGIN EC PRIVATE KEY-----\n"
            "MHcCAQEEIKkPD/SrzXjOUcknTMmqv++GfAFVDmG75adqNquhGiF6oAo\n"
            "GCCqGSM49AwEHoUQDQgAEVMGm5fKbY0cDQe0mK2WZQ30TZ42lMcsb\n"
            "UWOuGvEL95LrxlO6hU8u0h94qFzsNtok7ebjxmmfH1OI08tc7j3QIA==\n"
            "-----END EC PRIVATE KEY-----")
PUB = ("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEVMGm5fKbY0cDQe0mK2WZQ"
       "30TZ42lMcsbUWOuGvEL95LrxlO6hU8u0h94qFzsNtok7ebjxmmfH1OI08t"
       "c7j3QIA==")
WG_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
SOCKS = {"protocol": "socks", "listen": "127.0.0.1", "port": 1080,
         "tag": "socks-in"}


def warp_out(warp=None, masque=None, tls=None, stream=None,
             settings=None):
    warp = {"privateKey": PRIV_PKCS8, "publicKey": PUB,
            "address": ["172.16.0.2/32",
                        "2606:4700:110:8a36::2/128"]} \
        if warp is None else warp
    masque = {"warp": warp} if masque is None else masque
    tls = {"serverName": "consumer-masque.cloudflareclient.com",
           "alpn": ["h2"]} if tls is None else tls
    stream = {"method": "masque", "security": "tls",
              "tlsSettings": tls, "masqueSettings": masque} \
        if stream is None else stream
    return {"inbounds": [SOCKS], "outbounds": [{
        "protocol": "masque", "tag": "warp",
        "settings": settings or {"address": "162.159.198.2",
                                 "port": 443},
        "streamSettings": stream},
        {"protocol": "freedom", "tag": "direct"}]}


def codes(cfg):
    return [f.code for f in audit_config(cfg, core="xray")]


class WarpOutboundTest(unittest.TestCase):
    def test_official_warp_shape_clean(self):
        self.assertEqual(codes(warp_out()), [])

    def test_private_key_forms_clean(self):
        for key in (PRIV_PKCS8, PRIV_SEC1, PRIV_PEM):
            with self.subTest(form=key[:12]):
                cfg = warp_out(warp={"privateKey": key,
                                     "publicKey": PUB,
                                     "address": ["172.16.0.2/32"]})
                self.assertEqual(
                    [c for c in codes(cfg) if "masque" in c], [])

    def test_wireguard_key_gets_own_code(self):
        cfg = warp_out(warp={"privateKey": WG_KEY, "publicKey": PUB,
                             "address": ["172.16.0.2/32"]})
        got = codes(cfg)
        self.assertIn("xray/masque-warp-wireguard-key", got)
        self.assertNotIn("xray/masque-warp-private-key-invalid", got)

    def test_garbage_keys_invalid(self):
        cfg = warp_out(warp={"privateKey": "not-a-key",
                             "publicKey": "also-not",
                             "address": ["172.16.0.2/32"]})
        got = codes(cfg)
        self.assertIn("xray/masque-warp-private-key-invalid", got)
        self.assertIn("xray/masque-warp-public-key-invalid", got)

    def test_public_key_ignored_when_pinned(self):
        cfg = warp_out(tls={"serverName": "www.cloudflare.com",
                            "alpn": ["h2"],
                            "pinnedPeerCertSha256": "ab" * 32})
        got = codes(cfg)
        self.assertIn("xray/masque-warp-public-key-ignored", got)
        self.assertNotIn("xray/masque-warp-public-key-invalid", got)

    def test_warp_with_user_pass_and_ech(self):
        cfg = warp_out(
            masque={"user": "u", "pass": "fake-pass-123456",
                    "warp": {"privateKey": PRIV_PKCS8,
                             "address": ["172.16.0.2/32"]}},
            tls={"serverName": "consumer-masque.cloudflareclient.com",
                 "alpn": ["h2"], "echConfigList": "fake-ech"})
        got = codes(cfg)
        self.assertIn("xray/masque-warp-with-user-pass", got)
        self.assertIn("xray/masque-warp-ech-rejected", got)

    def test_warp_address_shape_and_missing_fields(self):
        cfg = warp_out(warp={"address": ["172.16.0.0/24"]})
        got = codes(cfg)
        self.assertIn("xray/masque-warp-address-shape", got)
        self.assertIn("xray/masque-warp-private-key-type", got)

    def test_h2_quic_params_ignored_h3_clean(self):
        stream = {"method": "masque", "security": "tls",
                  "tlsSettings": {"serverName": "example.com",
                                  "alpn": ["h2"]},
                  "masqueSettings": {"user": "u",
                                     "pass": "fake-pass-123456"},
                  "finalmask": {"quicParams": {"congestion": "bbr"}}}
        self.assertIn("xray/masque-h2-quic-params-ignored",
                      codes(warp_out(stream=stream)))
        stream["tlsSettings"]["alpn"] = ["h3"]
        self.assertNotIn("xray/masque-h2-quic-params-ignored",
                         codes(warp_out(stream=stream)))


class MasqueTransportTest(unittest.TestCase):
    def plain(self, masque, **kw):
        return warp_out(masque=masque, **kw)

    def test_path_template(self):
        for path in ("/.well-known/masque/ip/{target}/{ipproto}/",
                     "/masque/{?target,ipproto}", "/plain/path"):
            with self.subTest(path=path):
                got = codes(self.plain({"path": path, "user": "u",
                                        "pass": "fake-pass-123456"}))
                self.assertNotIn("xray/masque-path-template-invalid",
                                 got)
        for path in ("/masque/{host}/", "/masque/{target", "/{}"):
            with self.subTest(path=path):
                got = codes(self.plain({"path": path, "user": "u",
                                        "pass": "fake-pass-123456"}))
                self.assertIn("xray/masque-path-template-invalid", got)

    def test_headers_forbidden(self):
        got = codes(self.plain(
            {"user": "u", "pass": "fake-pass-123456",
             "headers": {"Host": "example.com",
                         "Authorization": "Bearer x"}}))
        self.assertIn("xray/masque-headers-forbidden", got)
        # Authorization alone (no user/pass) is the documented
        # alternative authentication method: clean.
        got = codes(self.plain(
            {"headers": {"Authorization": "Bearer x",
                         "User-Agent": "chrome"}}))
        self.assertNotIn("xray/masque-headers-forbidden", got)

    def test_host_not_authority(self):
        got = codes(self.plain({"host": "https://example.com/x",
                                "user": "u",
                                "pass": "fake-pass-123456"}))
        self.assertIn("xray/masque-host-not-authority", got)

    def test_transport_mismatch_both_directions(self):
        cfg = warp_out(stream={"method": "tcp", "security": "tls",
                               "tlsSettings": {
                                   "serverName": "example.com"}})
        self.assertIn("xray/masque-transport-mismatch", codes(cfg))
        cfg = {"inbounds": [SOCKS], "outbounds": [{
            "protocol": "vless", "tag": "proxy",
            "settings": {"vnext": [{
                "address": "example.com", "port": 443,
                "users": [{"id": "11111111-2222-4333-8444-"
                                  "555555555555"}]}]},
            "streamSettings": {"method": "masque",
                               "security": "tls",
                               "tlsSettings": {
                                   "serverName": "example.com"}}}]}
        self.assertIn("xray/masque-transport-mismatch", codes(cfg))


def masque_in(settings=None, masque=None):
    return {"inbounds": [{
        "protocol": "masque", "listen": "0.0.0.0", "port": 443,
        "tag": "masque-in",
        "settings": settings if settings is not None else {
            "users": [{"email": "user@example.com",
                       "pass": "fake-pass-123456", "level": 0}],
            "address": ["10.0.0.1/24", "fd00::1/64"], "mtu": 1280},
        "streamSettings": {
            "method": "masque", "security": "tls",
            "tlsSettings": {"certificates": [{
                "certificateFile": "/etc/xray/cert.pem",
                "keyFile": "/etc/xray/key.pem"}]},
            "masqueSettings": masque if masque is not None else {
                "path": "/.well-known/masque/ip/{target}/"
                        "{ipproto}/"}}}],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
        "routing": {"rules": [{"inboundTag": ["masque-in"],
                               "outboundTag": "direct"}]}}


class MasqueInboundTest(unittest.TestCase):
    def test_official_inbound_shape_clean(self):
        # freedom-first-outbound is unrelated to the MASQUE shape.
        self.assertEqual(
            [c for c in codes(masque_in()) if "masque" in c], [])

    def test_no_users_and_duplicate_user(self):
        got = codes(masque_in(settings={
            "users": [], "address": ["10.0.0.1/24"]}))
        self.assertIn("xray/masque-inbound-no-users", got)
        got = codes(masque_in(settings={
            "users": [{"email": "User@example.com",
                       "pass": "fake-pass-123456"},
                      {"email": "user@example.com",
                       "pass": "fake-pass-654321"}],
            "address": ["10.0.0.1/24"]}))
        self.assertIn("xray/masque-inbound-duplicate-user", got)

    def test_address_shape_and_required(self):
        for address in (["10.0.0.1/32"], ["10.0.0.1/24",
                                           "10.0.1.1/24"],
                        ["fd00::1/128"], ["10.0.0.1"]):
            with self.subTest(address=address):
                got = codes(masque_in(settings={
                    "users": [{"email": "u@example.com",
                               "pass": "fake-pass-123456"}],
                    "address": address}))
                self.assertIn("xray/masque-inbound-address-shape", got)
        got = codes(masque_in(settings={
            "users": [{"email": "u@example.com",
                       "pass": "fake-pass-123456"}]}))
        self.assertIn("xray/masque-inbound-address-invalid", got)

    def test_client_fields_ignored_on_inbound(self):
        got = codes(masque_in(masque={"path": "/x", "user": "u",
                                      "pass": "fake-pass-123456"}))
        self.assertIn("xray/masque-inbound-client-fields-ignored", got)


class SampleTest(unittest.TestCase):
    def test_masque_sample_zero_findings(self):
        path = (ROOT / "examples" / "samples"
                / "xray-masque-warp.json")
        cfg = json.loads(path.read_text(encoding="utf-8"))
        findings = audit_config(cfg, core="xray")
        self.assertEqual(
            [(f.severity, f.code) for f in findings], [])
        self.assertFalse(any(f.severity is Severity.ERROR
                             for f in findings))


if __name__ == "__main__":
    unittest.main()
