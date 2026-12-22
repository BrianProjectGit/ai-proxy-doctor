"""32-byte key / cert-pin literal grammar per kernel (v0.73.0).

Truth audit measured with placeholder configs against sing-box
1.14.10 ``check``, Xray 26.11.9 ``run -test`` and mihomo 1.19.35
``-t``. Before this version one lenient decoder (strip, either
alphabet, padding optional) validated every key: padded/std
Reality keys and raw-url WireGuard keys that refuse the start
passed, standard-alphabet mihomo Reality keys and loadable
Xray WireGuard keys were errors, and an empty sing-box WG peer
public_key (loads) was an error.
"""
import base64
import unittest

from ai_proxy_doctor import audit_config
from ai_proxy_doctor.cores import audit_mihomo, audit_xray
from ai_proxy_doctor.key32_literal import (normalize_reality_key,
                                           parse_key32, parse_pin,
                                           parse_xray_wg_key)

RAW_URL = "JtAmAMY9_ehkZ1GD-M7SfQ97RwnkFO2VRZqC7LFIoS0"
_raw = base64.urlsafe_b64decode(RAW_URL + "=")
PAD_URL = base64.urlsafe_b64encode(_raw).decode()
PAD_STD = base64.b64encode(_raw).decode()
RAW_STD = PAD_STD.rstrip("=")
WG_STD = "o7ra0vIdSYRz6MdZaIoejv95iFynftyFtA/feZobQXU="
WG_RAW_URL = base64.urlsafe_b64encode(
    base64.b64decode(WG_STD)).decode().rstrip("=")
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"


def codes(findings):
    return {f.code for f in findings}


def severities(findings, code):
    return {f.severity.value for f in findings if f.code == code}


class DialectTest(unittest.TestCase):
    def test_raw_url(self):
        self.assertTrue(parse_key32(RAW_URL, "raw-url"))
        self.assertTrue(parse_key32(RAW_URL[:20] + "\n" + RAW_URL[20:],
                                    "raw-url"))
        for bad in (PAD_URL, PAD_STD, RAW_STD, " " + RAW_URL,
                    RAW_URL + " ", RAW_URL[:42], "", None, 42):
            self.assertFalse(parse_key32(bad, "raw-url"), bad)

    def test_raw_any(self):
        self.assertTrue(parse_key32(RAW_URL, "raw-any"))
        self.assertTrue(parse_key32(RAW_STD, "raw-any"))
        mixed = "+" + RAW_URL[1:20] + "_" + RAW_URL[21:]
        for bad in (PAD_URL, PAD_STD, mixed, " " + RAW_URL, ""):
            self.assertFalse(parse_key32(bad, "raw-any"), bad)

    def test_std_padded(self):
        self.assertTrue(parse_key32(WG_STD, "std-padded"))
        self.assertTrue(parse_key32(WG_STD[:20] + "\n" + WG_STD[20:],
                                    "std-padded"))
        for bad in (WG_RAW_URL, RAW_STD, " " + WG_STD, WG_STD.rstrip("=")):
            self.assertFalse(parse_key32(bad, "std-padded"), bad)

    def test_any32(self):
        for good in (RAW_URL, RAW_STD, PAD_URL, PAD_STD):
            self.assertTrue(parse_key32(good, "any32"), good)
        self.assertFalse(parse_key32(RAW_URL[:42], "any32"))

    def test_xray_wg_lenient(self):
        for good in (WG_STD, WG_RAW_URL, "A" * 42, "A" * 10, "=",
                     "ab" * 32, "A" * 44):
            self.assertTrue(parse_xray_wg_key(good), good)
        for bad in ("", "A", "not a key!", " " + WG_STD,
                    "+" + "A" * 20 + "_" + "A" * 21,
                    "A" * 20 + "=" + "A" * 22, None):
            self.assertFalse(parse_xray_wg_key(bad), bad)

    def test_pin(self):
        self.assertEqual(parse_pin(PAD_STD), 32)
        self.assertEqual(parse_pin(PAD_URL), 32)
        self.assertEqual(parse_pin(bytes(range(32)).hex()), 48)
        self.assertEqual(parse_pin(""), 0)
        self.assertEqual(parse_pin(base64.b64encode(b"x" * 31).decode()),
                         31)
        for bad in (RAW_URL, RAW_STD, " " + PAD_STD, "xyz!!", None):
            self.assertIsNone(parse_pin(bad), bad)

    def test_normalize(self):
        self.assertEqual(normalize_reality_key(RAW_URL), RAW_URL)
        self.assertEqual(normalize_reality_key(PAD_URL), RAW_URL)
        self.assertEqual(normalize_reality_key(PAD_STD), RAW_URL)
        self.assertEqual(normalize_reality_key(RAW_STD), RAW_URL)
        self.assertIsNone(normalize_reality_key("not-a-key"))
        self.assertIsNone(normalize_reality_key(""))


def sb_reality(pub):
    return {"outbounds": [{"type": "vless", "tag": "o",
            "server": "example.com", "server_port": 443, "uuid": UUID,
            "tls": {"enabled": True, "server_name": "example.com",
                    "utls": {"enabled": True, "fingerprint": "chrome"},
                    "reality": {"enabled": True, "public_key": pub,
                                "short_id": "abcd1234"}}}]}


def sb_wg(priv=WG_STD, pub=WG_STD):
    peer = {"address": "example.com", "port": 51820,
            "allowed_ips": ["0.0.0.0/0"]}
    if pub is not None:
        peer["public_key"] = pub
    return {"endpoints": [{"type": "wireguard", "tag": "wg",
            "address": ["172.16.0.2/32"], "private_key": priv,
            "peers": [peer]}],
            "outbounds": [{"type": "direct", "tag": "d"}]}


class SingBoxAuditTest(unittest.TestCase):
    def test_reality_padded_key_is_error(self):
        for pub in (PAD_URL, PAD_STD, RAW_STD, " " + RAW_URL):
            found = audit_config(sb_reality(pub))
            self.assertIn("tls/reality-public-key-malformed",
                          codes(found), pub)
        found = audit_config(sb_reality(RAW_URL))
        self.assertNotIn("tls/reality-public-key-malformed", codes(found))

    def test_wg_raw_url_key_is_error(self):
        found = audit_config(sb_wg(priv=WG_RAW_URL))
        self.assertIn("endpoint/wireguard-key-malformed", codes(found))
        found = audit_config(sb_wg(pub=WG_RAW_URL))
        self.assertIn("endpoint/wireguard-key-malformed", codes(found))
        found = audit_config(sb_wg())
        self.assertNotIn("endpoint/wireguard-key-malformed", codes(found))

    def test_wg_peer_without_key_is_warn_not_error(self):
        found = audit_config(sb_wg(pub=None))
        self.assertEqual(
            severities(found,
                       "endpoint/wireguard-peer-public-key-required"),
            {"warn"})

    def test_pin_grammar(self):
        def cfg(pin):
            return {"outbounds": [{"type": "trojan", "tag": "o",
                    "server": "example.com", "server_port": 443,
                    "password": "x",
                    "tls": {"enabled": True,
                            "server_name": "example.com",
                            "certificate_public_key_sha256": [pin]}}]}
        found = audit_config(cfg(RAW_URL))
        self.assertIn("tls/certificate-pin-malformed", codes(found))
        found = audit_config(cfg(bytes(range(32)).hex()))
        self.assertNotIn("tls/certificate-pin-malformed", codes(found))
        self.assertEqual(
            severities(found, "tls/certificate-pin-length"), {"warn"})
        found = audit_config(cfg(PAD_STD))
        self.assertNotIn("tls/certificate-pin-malformed", codes(found))
        self.assertNotIn("tls/certificate-pin-length", codes(found))


def xr_reality(pub):
    return {"outbounds": [{"protocol": "vless", "tag": "o",
            "settings": {"vnext": [{"address": "example.com",
                         "port": 443,
                         "users": [{"id": UUID,
                                    "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp", "security": "reality",
             "realitySettings": {"serverName": "example.com",
                                 "fingerprint": "chrome",
                                 "publicKey": pub,
                                 "shortId": "abcd1234"}}}]}


def xr_wg(secret, side="out"):
    if side == "out":
        return {"outbounds": [{"protocol": "wireguard", "tag": "wg",
                "settings": {"secretKey": secret,
                             "address": ["172.16.0.2/32"],
                             "peers": [{"publicKey": WG_STD,
                                        "endpoint": "example.com:51820",
                                        "allowedIPs": ["0.0.0.0/0"]}]}}]}
    return {"inbounds": [{"protocol": "wireguard", "port": 51820,
            "listen": "127.0.0.1",
            "settings": {"secretKey": secret,
                         "peers": [{"publicKey": WG_STD,
                                    "allowedIPs": ["172.16.0.2/32"]}]}}],
            "outbounds": [{"protocol": "freedom", "tag": "d"}]}


class XrayAuditTest(unittest.TestCase):
    def test_reality_client_key_raw_any(self):
        for pub in (PAD_URL, PAD_STD, " " + RAW_URL):
            found = audit_xray(xr_reality(pub))
            self.assertIn("xray/reality-public-key-invalid",
                          codes(found), pub)
        for pub in (RAW_URL, RAW_STD):
            found = audit_xray(xr_reality(pub))
            self.assertNotIn("xray/reality-public-key-invalid",
                             codes(found), pub)

    def test_wg_outbound_lenient_shape_warn(self):
        found = audit_xray(xr_wg("A" * 42))
        self.assertNotIn("xray/wg-outbound-secret-key-invalid",
                         codes(found))
        self.assertEqual(severities(found, "xray/wg-key-shape"),
                         {"warn"})
        found = audit_xray(xr_wg(WG_STD))
        self.assertNotIn("xray/wg-key-shape", codes(found))
        found = audit_xray(xr_wg("not a key!"))
        self.assertIn("xray/wg-outbound-secret-key-invalid",
                      codes(found))

    def test_wg_inbound_strict_any32(self):
        found = audit_xray(xr_wg("A" * 42, side="in"))
        self.assertIn("xray/wg-inbound-secret-key-invalid",
                      codes(found))
        for secret in (WG_STD, WG_RAW_URL):
            found = audit_xray(xr_wg(secret, side="in"))
            self.assertNotIn("xray/wg-inbound-secret-key-invalid",
                             codes(found), secret)


def mh_reality(pub):
    return {"proxies": [{"name": "o", "type": "vless",
            "server": "example.com", "port": 443, "uuid": UUID,
            "tls": True, "servername": "example.com",
            "client-fingerprint": "chrome",
            "reality-opts": {"public-key": pub,
                             "short-id": "abcd1234"}}],
            "rules": ["MATCH,DIRECT"]}


class MihomoAuditTest(unittest.TestCase):
    def test_reality_key_raw_any_no_strip(self):
        for pub in (RAW_URL, RAW_STD):
            found = audit_mihomo(mh_reality(pub))
            self.assertNotIn("mihomo/proxy-reality-public-key-malformed",
                             codes(found), pub)
        for pub in (PAD_URL, " " + RAW_URL):
            found = audit_mihomo(mh_reality(pub))
            self.assertIn("mihomo/proxy-reality-public-key-malformed",
                          codes(found), pub)

    def test_wg_key_std_padded_no_strip(self):
        def cfg(priv):
            return {"proxies": [{"name": "wg", "type": "wireguard",
                    "server": "example.com", "port": 51820,
                    "ip": "172.16.0.2", "private-key": priv,
                    "public-key": WG_STD}],
                    "rules": ["MATCH,DIRECT"]}
        found = audit_mihomo(cfg(WG_STD))
        self.assertNotIn("mihomo/proxy-wireguard-private-key-invalid",
                         codes(found))
        for priv in (WG_RAW_URL, " " + WG_STD):
            found = audit_mihomo(cfg(priv))
            self.assertTrue(
                any("private-key" in c for c in codes(found)),
                (priv, codes(found)))


class GenerateTest(unittest.TestCase):
    def test_padded_pbk_normalized(self):
        from urllib.parse import quote
        from ai_proxy_doctor.generate import (generate_config,
                                              parse_link)
        for pbk in (PAD_URL, PAD_STD, RAW_STD):
            link = (f"vless://{UUID}@example.com:443"
                    f"?security=reality&pbk={quote(pbk, safe='')}"
                    f"&sid=abcd1234&sni=example.com&fp=chrome#o")
            node = parse_link(link)
            self.assertEqual(node.reality_public_key, RAW_URL, pbk)
            text = str(generate_config([node], "sing-box", "split",
                                       "desktop"))
            self.assertIn(RAW_URL, text)


if __name__ == "__main__":
    unittest.main()
