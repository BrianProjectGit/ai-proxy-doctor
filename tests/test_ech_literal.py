"""ECH config/key literal grammar per kernel (v0.75.0).

Kernel-measured with placeholder configs: sing-box 1.14.10
``check``, Xray 26.11.9 ``run -test``, mihomo 1.19.35 ``-t``
plus start-or-refuse for load-lazy surfaces.  See ech_literal.py
for the measured dialects.  Before this version the audit
accepted every envelope on every core: bare base64 in sing-box
(refuses the start), PEM in mihomo/Xray (refuses the start),
wrong-side sing-box fields (strict-decode refusal), and a
server with ECH on but no key (refuses the start).
"""
import unittest

from ai_proxy_doctor import audit_config
from ai_proxy_doctor.ech_literal import (ech_config_list_ok,
                                         pem_block_ok, std_padded_b64)
from ai_proxy_doctor.present import SEVERITIES

VALID = ("AEb+DQBCAAAgACC0Yr1DQrHVgSteoVvofSA1QPqYlkdl7xaxO1z9GY88E"
         "QAMAAEAAQABAAIAAQADAAtleGFtcGxlLmNvbQAA")
PEM = f"-----BEGIN ECH CONFIGS-----\n{VALID}\n-----END ECH CONFIGS-----"
KEYS = ("AEj+DQBEAAAgACB/2OrcxPukf5HQHH8H6dGymy3oMYkEZHkDj6IS0vLTdAA"
        "MAAEAAQABAAIAAQADAA1hLmV4YW1wbGUuY29tAAA=")
KEY_PEM = f"-----BEGIN ECH KEYS-----\n{KEYS}\n-----END ECH KEYS-----"


def codes(cfg, core="auto"):
    return {f.code: f.severity.value for f in audit_config(cfg, core)}


def sb_out(ech, tls_enabled=True):
    return {"outbounds": [{"type": "trojan", "tag": "o",
                           "server": "example.com", "server_port": 443,
                           "password": "x",
                           "tls": {"enabled": tls_enabled,
                                   "server_name": "example.com",
                                   "ech": ech}}],
            "route": {"final": "o"}}


def sb_in(ech, tls_enabled=True):
    return {"inbounds": [{"type": "trojan", "tag": "i",
                          "listen": "127.0.0.1", "listen_port": 18444,
                          "users": [{"password": "x"}],
                          "tls": {"enabled": tls_enabled,
                                  "certificate_path": "cert.pem",
                                  "key_path": "key.pem", "ech": ech}}],
            "outbounds": [{"type": "direct"}]}


def mh_proxy(ech_opts):
    return {"mixed-port": 17891,
            "proxies": [{"name": "p", "type": "trojan",
                         "server": "example.com", "port": 443,
                         "password": "x", "ech-opts": ech_opts}],
            "rules": ["MATCH,DIRECT"]}


def xr(tls_settings, side="out"):
    node = {"protocol": "trojan",
            "streamSettings": {"network": "tcp", "security": "tls",
                               "tlsSettings": tls_settings}}
    if side == "out":
        node["settings"] = {"servers": [{"address": "example.com",
                                         "port": 443, "password": "x"}]}
        return {"outbounds": [node]}
    node.update(port=18445, listen="127.0.0.1",
                settings={"clients": [{"password": "x"}]})
    tls_settings.setdefault("certificates", [{
        "certificateFile": "cert.pem", "keyFile": "key.pem"}])
    return {"inbounds": [node], "outbounds": [{"protocol": "freedom"}]}


class SingBoxClientEchTest(unittest.TestCase):
    def test_pem_config_ok(self):
        got = codes(sb_out({"enabled": True, "config": PEM}))
        self.assertNotIn("tls/ech-config-not-pem", got)

    def test_pem_list_and_trailing_newline_ok(self):
        for config in (PEM.split("\n"), PEM + "\n", [PEM], [""]):
            got = codes(sb_out({"enabled": True, "config": config}))
            self.assertNotIn("tls/ech-config-not-pem", got, config)

    def test_bare_base64_refuses_start(self):
        got = codes(sb_out({"enabled": True, "config": VALID}))
        self.assertEqual(got.get("tls/ech-config-not-pem"), "error")

    def test_wrong_type_and_junk_refuse_start(self):
        for config in (KEY_PEM, "!!!", PEM + "\n\n", PEM + "\njunk",
                       PEM.replace("ECH CONFIGS", "ECH CONFIG"),
                       123, [123]):
            got = codes(sb_out({"enabled": True, "config": config}))
            self.assertEqual(got.get("tls/ech-config-not-pem"),
                             "error", config)

    def test_garbage_inside_pem_loads(self):
        # Kernel does not structure-check the decoded bytes.
        cfg = sb_out({"enabled": True, "config":
                      "-----BEGIN ECH CONFIGS-----\nAAAA\n"
                      "-----END ECH CONFIGS-----"})
        self.assertNotIn("tls/ech-config-not-pem", codes(cfg))

    def test_disabled_or_tls_off_never_parsed(self):
        for cfg in (sb_out({"enabled": False, "config": "!!!"}),
                    sb_out({"config": "!!!"}),
                    sb_out({"enabled": True, "config": "!!!"},
                           tls_enabled=False)):
            self.assertNotIn("tls/ech-config-not-pem", codes(cfg))

    def test_empty_config_is_query_mode(self):
        got = codes(sb_out({"enabled": True, "config": ""}))
        self.assertNotIn("tls/ech-config-not-pem", got)
        self.assertNotIn("tls/ech-no-config", got)

    def test_no_config_warns_query_mode(self):
        got = codes(sb_out({"enabled": True}))
        self.assertEqual(got.get("tls/ech-no-config"), "warn")

    def test_server_fields_on_client_refuse_start(self):
        for field in ("key", "key_path"):
            got = codes(sb_out({"enabled": False, field: "x"}))
            self.assertEqual(got.get("tls/ech-field-wrong-side"),
                             "error", field)

    def test_dns_server_ech_checked(self):
        cfg = {"dns": {"servers": [
            {"type": "udp", "tag": "r", "server": "8.8.8.8"},
            {"type": "https", "tag": "d", "server": "example.com",
             "domain_resolver": "r",
             "tls": {"enabled": True,
                     "ech": {"enabled": True, "config": VALID}}}],
            "final": "d"},
            "outbounds": [{"type": "direct"}]}
        self.assertEqual(codes(cfg).get("tls/ech-config-not-pem"),
                         "error")


class SingBoxServerEchTest(unittest.TestCase):
    def test_key_pem_ok(self):
        got = codes(sb_in({"enabled": True, "key": KEY_PEM}))
        self.assertNotIn("tls/ech-key-not-pem", got)
        self.assertNotIn("tls/ech-key-required", got)

    def test_bare_and_empty_key_refuse_start(self):
        for key in (KEYS, "", "!!!", PEM):
            got = codes(sb_in({"enabled": True, "key": key}))
            self.assertEqual(got.get("tls/ech-key-not-pem"),
                             "error", key)

    def test_no_key_refuses_start(self):
        got = codes(sb_in({"enabled": True}))
        self.assertEqual(got.get("tls/ech-key-required"), "error")
        self.assertNotIn("tls/ech-no-config", got)

    def test_key_path_only_ok_and_tls_off_quiet(self):
        got = codes(sb_in({"enabled": True, "key_path": "ech.pem"}))
        self.assertNotIn("tls/ech-key-required", got)
        got = codes(sb_in({"enabled": True}, tls_enabled=False))
        self.assertNotIn("tls/ech-key-required", got)

    def test_client_fields_on_server_refuse_start(self):
        for field in ("config", "config_path", "query_server_name"):
            got = codes(sb_in({"enabled": False, field: "x"}))
            self.assertEqual(got.get("tls/ech-field-wrong-side"),
                             "error", field)


class MihomoEchTest(unittest.TestCase):
    def test_bare_padded_ok(self):
        got = codes(mh_proxy({"enable": True, "config": VALID}),
                    "mihomo")
        self.assertNotIn("mihomo/proxy-ech-config-not-base64", got)

    def test_pem_unpadded_url_space_refuse(self):
        for config in (PEM, "AQI", " " + VALID, "!!!", 123):
            got = codes(mh_proxy({"enable": True, "config": config}),
                        "mihomo")
            self.assertEqual(
                got.get("mihomo/proxy-ech-config-not-base64"),
                "error", config)

    def test_disabled_never_parsed(self):
        for opts in ({"enable": False, "config": "!!!"},
                     {"config": "!!!"},
                     {"enable": True, "config": ""},
                     {"enable": True,
                      "query-server-name": "example.com"}):
            got = codes(mh_proxy(opts), "mihomo")
            self.assertNotIn("mihomo/proxy-ech-config-not-base64", got)

    def test_listener_and_top_tls_ech_key_warn(self):
        cfg = {"mixed-port": 17891,
               "listeners": [{"name": "in1", "type": "trojan",
                              "port": 18446, "listen": "127.0.0.1",
                              "users": [{"username": "u",
                                         "password": "x"}],
                              "certificate": "cert.pem",
                              "private-key": "key.pem",
                              "ech-key": "garbage"}],
               "rules": ["MATCH,DIRECT"]}
        self.assertEqual(codes(cfg, "mihomo").get(
            "mihomo/ech-key-malformed"), "warn")
        cfg["listeners"][0]["ech-key"] = KEY_PEM
        self.assertNotIn("mihomo/ech-key-malformed",
                         codes(cfg, "mihomo"))
        top = {"mixed-port": 17891, "tls": {"ech-key": KEYS},
               "rules": ["MATCH,DIRECT"]}
        self.assertEqual(codes(top, "mihomo").get(
            "mihomo/ech-key-malformed"), "warn")


class XrayEchTest(unittest.TestCase):
    def test_server_keys_bare_padded_ok(self):
        for side in ("out", "in"):
            got = codes(xr({"serverName": "example.com",
                            "echServerKeys": KEYS}, side), "xray")
            self.assertNotIn("xray/ech-server-keys-not-base64", got)

    def test_server_keys_pem_url_space_unpadded_refuse(self):
        for keys in (KEY_PEM, KEYS.replace("/", "_"),
                     " " + KEYS, KEYS.rstrip("="), KEYS + "="):
            got = codes(xr({"serverName": "example.com",
                            "echServerKeys": keys}), "xray")
            self.assertEqual(got.get("xray/ech-server-keys-not-base64"),
                             "error", keys)

    def test_config_list_forms_ok(self):
        for value in (VALID, VALID + "==",
                      "example.com+udp://8.8.8.8",
                      "example.com+https://dns.example/dns-query"):
            got = codes(xr({"serverName": "example.com",
                            "echConfigList": value}), "xray")
            self.assertNotIn("xray/ech-config-list-malformed", got,
                             value)

    def test_config_list_garbage_warns(self):
        for value in ("!!!", PEM):
            got = codes(xr({"serverName": "example.com",
                            "echConfigList": value}), "xray")
            self.assertEqual(got.get("xray/ech-config-list-malformed"),
                             "warn", value)


class ValidatorUnitTest(unittest.TestCase):
    def test_std_padded_b64(self):
        self.assertTrue(std_padded_b64("AAAA"))
        self.assertTrue(std_padded_b64("AA==\n"))
        self.assertFalse(std_padded_b64("AAA"))
        self.assertFalse(std_padded_b64("AA==="))
        self.assertFalse(std_padded_b64("A A="))
        self.assertFalse(std_padded_b64(""))
        self.assertFalse(std_padded_b64(None))

    def test_pem_block_ok(self):
        self.assertTrue(pem_block_ok(PEM, "ECH CONFIGS"))
        self.assertTrue(pem_block_ok("text\n" + PEM, "ECH CONFIGS"))
        self.assertFalse(pem_block_ok(PEM, "ECH KEYS"))
        self.assertFalse(pem_block_ok(PEM + "\n" + PEM, "ECH CONFIGS"))
        self.assertFalse(pem_block_ok(" " + PEM, "ECH CONFIGS"))

    def test_ech_config_list_ok(self):
        self.assertTrue(ech_config_list_ok(VALID))
        self.assertFalse(ech_config_list_ok("!!!"))

    def test_severities_registered(self):
        self.assertEqual(SEVERITIES["tls/ech-config-not-pem"], "error")
        self.assertEqual(SEVERITIES["tls/ech-key-required"], "error")
        self.assertEqual(
            SEVERITIES["mihomo/proxy-ech-config-not-base64"], "error")
        self.assertEqual(SEVERITIES["mihomo/ech-key-malformed"], "warn")
        self.assertEqual(
            SEVERITIES["xray/ech-server-keys-not-base64"], "error")
        self.assertEqual(SEVERITIES["xray/ech-config-list-malformed"],
                         "warn")


if __name__ == "__main__":
    unittest.main()
