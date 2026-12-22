"""SS2022 PSK literal grammar per kernel (v0.74.0).

Kernel-measured with placeholder configs: sing-box 1.14.10 check,
Xray 26.11.9 run -test, mihomo 1.19.35 -t, shadowsocks-rust
1.25.0 sslocal start-or-refuse, V2Ray 5.53.0 test, plus a live
sing-box handshake for the oversize inbound key.  See
ss2022_literal.py for the measured dialects.
"""
import base64
import unittest

from ai_proxy_doctor import audit_config


def b64(n, byte=0):
    return base64.b64encode(bytes([byte]) * n).decode()


K16, K32 = b64(16), b64(32)
URL16 = base64.urlsafe_b64encode(bytes([0xFB, 0xFF]) * 8).decode()
AES128 = "2022-blake3-aes-128-gcm"
AES256 = "2022-blake3-aes-256-gcm"
CHACHA = "2022-blake3-chacha20-poly1305"


def codes(cfg, core="auto"):
    return {f.code: f.severity.value for f in audit_config(cfg, core)}


def sb_out(method, pw):
    return {"outbounds": [{"type": "shadowsocks", "tag": "o",
                           "server": "127.0.0.1", "server_port": 8388,
                           "method": method, "password": pw},
                          {"type": "direct", "tag": "d"}],
            "route": {"final": "o"}}


def sb_in(method, pw=None, users=None, **extra):
    ib = {"type": "shadowsocks", "listen": "127.0.0.1",
          "listen_port": 18388, "method": method, **extra}
    if pw is not None:
        ib["password"] = pw
    if users is not None:
        ib["users"] = users
    return {"inbounds": [ib], "outbounds": [{"type": "direct"}]}


def xr_out(method, pw):
    return {"outbounds": [{"protocol": "shadowsocks", "settings": {
        "servers": [{"address": "127.0.0.1", "port": 8388,
                     "method": method, "password": pw}]}}]}


def xr_in(method, pw=None, clients=None):
    settings = {"method": method, "network": "tcp,udp"}
    if pw is not None:
        settings["password"] = pw
    if clients is not None:
        settings["clients"] = clients
    return {"inbounds": [{"protocol": "shadowsocks", "port": 18388,
                          "listen": "127.0.0.1",
                          "settings": settings}],
            "outbounds": [{"protocol": "freedom"}]}


class SingBoxTest(unittest.TestCase):
    def test_outbound_chain_grammar(self):
        err = "outbound/shadowsocks-2022-key-length"
        self.assertNotIn(err, codes(sb_out(AES128, K16)))
        self.assertNotIn(err, codes(sb_out(AES128, K16 + ":" + K16)))
        self.assertNotIn(err, codes(sb_out(
            AES128, ":".join([K16] * 4))))
        # Go decoder ignores CR/LF anywhere.
        self.assertNotIn(err, codes(sb_out(
            AES128, K16[:8] + "\r\n" + K16[8:])))
        for bad in (K16.rstrip("="), URL16, " " + K16, b64(15),
                    b64(17), K32, "hunter2hunter2", K16 + "==",
                    K16 + ":", ":" + K16, K16 + ":" + b64(15)):
            self.assertEqual(codes(sb_out(AES128, bad)).get(err),
                             "error", bad)
        # chacha20 has no multi-user chain.
        self.assertEqual(
            codes(sb_out(CHACHA, K32 + ":" + K32)).get(err), "error")
        self.assertNotIn(err, codes(sb_out(CHACHA, K32)))

    def test_inbound_single_and_oversize(self):
        err = "outbound/shadowsocks-2022-key-length"
        over = "inbound/shadowsocks-2022-key-oversize"
        self.assertNotIn(err, codes(sb_in(AES128, K16)))
        # Oversize loads but cannot handshake: warn, not error.
        found = codes(sb_in(AES128, K32))
        self.assertEqual(found.get(over), "warn")
        self.assertNotIn(err, found)
        for bad in (b64(15), K16.rstrip("="), K16 + ":" + K16,
                    "hunter2hunter2"):
            self.assertEqual(codes(sb_in(AES128, bad)).get(err),
                             "error", bad)

    def test_inbound_users_need_server_psk(self):
        found = codes(sb_in(AES128, users=[{"name": "u",
                                            "password": K16}]))
        self.assertEqual(
            found.get("inbound/shadowsocks-2022-psk-required"),
            "error")
        ok = codes(sb_in(AES128, K16,
                         users=[{"name": "u", "password": K16}]))
        self.assertNotIn("inbound/shadowsocks-2022-psk-required", ok)
        # Non-2022 users-only inbound loads: no such finding.
        plain = codes(sb_in("aes-256-gcm",
                            users=[{"name": "u",
                                    "password": "hunter2"}]))
        self.assertNotIn("inbound/shadowsocks-2022-psk-required",
                         plain)

    def test_inbound_chacha_users_and_managed_users(self):
        found = codes(sb_in(CHACHA, K32,
                            users=[{"name": "u", "password": K32}]))
        self.assertEqual(
            found.get("inbound/shadowsocks-2022-chacha-multi-user"),
            "error")
        managed = codes(sb_in(AES128, K16, managed=True,
                              users=[{"name": "u", "password": K16}]))
        self.assertEqual(
            managed.get("inbound/managed-users-unsupported"),
            "error")
        self.assertNotIn(
            "inbound/managed-users-unsupported",
            codes(sb_in(AES128, K16, managed=True)))


class XrayTest(unittest.TestCase):
    def test_outbound_chain_grammar(self):
        err = "xray/ss-2022-key-length"
        self.assertNotIn(err, codes(xr_out(AES128, K16 + ":" + K16)))
        self.assertNotIn(err, codes(xr_out(
            AES128, K16[:8] + "\n" + K16[8:])))
        for bad in (K16.rstrip("="), " " + K16 + " ", URL16,
                    b64(15), K32):
            self.assertEqual(codes(xr_out(AES128, bad)).get(err),
                             "error", bad)
        self.assertEqual(
            codes(xr_out(CHACHA, K32 + ":" + K32)).get(err), "error")

    def test_inbound_single_and_psk_required(self):
        err = "xray/ss-2022-key-length"
        self.assertNotIn(err, codes(xr_in(AES128, K16)))
        # Server PSK is single: a chain refuses the start.
        self.assertEqual(
            codes(xr_in(AES128, K16 + ":" + K16)).get(err), "error")
        self.assertEqual(codes(xr_in(AES128, K32)).get(err), "error")
        found = codes(xr_in(AES128, clients=[{"password": K16}]))
        self.assertEqual(found.get("xray/ss-2022-psk-required"),
                         "error")
        ok = codes(xr_in(AES128, K16, clients=[{"password": K16}]))
        self.assertNotIn("xray/ss-2022-psk-required", ok)
        self.assertNotIn(err, ok)
        bad_client = codes(xr_in(AES128, K16,
                                 clients=[{"password": K32}]))
        self.assertEqual(bad_client.get(err), "error")


class MihomoTest(unittest.TestCase):
    def proxy(self, cipher, pw):
        return {"mixed-port": 17890,
                "proxies": [{"name": "p", "type": "ss",
                             "server": "127.0.0.1", "port": 8388,
                             "cipher": cipher, "password": pw}],
                "rules": ["MATCH,p"]}

    def test_proxy_chain_is_error(self):
        err = "mihomo/proxy-ss-2022-key-length"
        self.assertNotIn(err, codes(self.proxy(AES128, K16), "mihomo"))
        self.assertNotIn(err, codes(
            self.proxy(AES128, K16 + ":" + K16), "mihomo"))
        # Wrong-length identity key: previously only the last
        # part was checked, and only as a warning.
        self.assertEqual(codes(
            self.proxy(AES128, b64(15) + ":" + K16), "mihomo"
        ).get(err), "error")
        for bad in (K16.rstrip("="), " " + K16, URL16):
            self.assertEqual(
                codes(self.proxy(AES128, bad), "mihomo").get(err),
                "error", bad)
        self.assertEqual(codes(
            self.proxy(CHACHA, K32 + ":" + K32), "mihomo"
        ).get(err), "error")

    def test_listener_credential_and_lazy_key(self):
        base = {"mixed-port": 17890,
                "proxies": [{"name": "p", "type": "direct"}],
                "rules": ["MATCH,p"]}
        listener = {"name": "i", "type": "shadowsocks",
                    "port": 18388, "listen": "127.0.0.1",
                    "cipher": AES128}
        found = codes({**base, "listeners": [listener]}, "mihomo")
        self.assertEqual(
            found.get("mihomo/listener-ss-no-credential"), "error")
        lazy = codes({**base, "listeners": [
            {**listener, "users": {"u1": b64(15)}}]}, "mihomo")
        self.assertEqual(
            lazy.get("mihomo/listener-ss-2022-key-length"), "warn")
        self.assertNotIn("mihomo/listener-ss-no-credential", lazy)
        ok = codes({**base, "listeners": [
            {**listener, "users": {"u1": K16}}]}, "mihomo")
        self.assertNotIn("mihomo/listener-ss-2022-key-length", ok)
        self.assertNotIn("mihomo/listener-ss-no-credential", ok)


class NativeAndV2RayTest(unittest.TestCase):
    def native(self, method, pw):
        return {"server": "127.0.0.1", "server_port": 8388,
                "local_port": 11080, "method": method, "password": pw}

    def test_rust_grammar(self):
        # Padding optional in shadowsocks-rust.
        ok = codes(self.native(AES128, K16.rstrip("=")),
                   "shadowsocks")
        self.assertNotIn("shadowsocks/ss2022-password-not-base64", ok)
        self.assertNotIn("shadowsocks/ss2022-password-length", ok)
        # URL alphabet / surrounding space refuse the start.
        for bad in (URL16, " " + K16 + " ", K16[:8] + "\n" + K16[8:]):
            found = codes(self.native(AES128, bad), "shadowsocks")
            self.assertEqual(
                found.get("shadowsocks/ss2022-password-not-base64"),
                "error", bad)
        chain = codes(self.native(CHACHA, K32 + ":" + K32),
                      "shadowsocks")
        self.assertEqual(
            chain.get("shadowsocks/ss2022-password-length"), "error")
        aes_chain = codes(self.native(AES128, K16 + ":" + K16),
                          "shadowsocks")
        self.assertNotIn("shadowsocks/ss2022-password-length",
                         aes_chain)

    def test_v2ray_method_unsupported(self):
        found = codes(xr_out(AES128, K16), "v2ray")
        self.assertEqual(
            found.get("v2ray/ss2022-method-unsupported"), "error")
        self.assertNotIn("xray/ss-2022-key-length", found)
        ok = codes(xr_out("chacha20-ietf-poly1305", "hunter2hunter2"),
                   "v2ray")
        self.assertNotIn("v2ray/ss2022-method-unsupported", ok)


if __name__ == "__main__":
    unittest.main()
