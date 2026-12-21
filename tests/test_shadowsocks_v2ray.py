import base64
import copy
import io
import json
import random
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from ai_proxy_doctor import Severity, audit_config, detect_core
from ai_proxy_doctor.cli import main
from ai_proxy_doctor.present import TITLES, ZH
from ai_proxy_doctor.shadowsocks import SS_CODES, V2RAY_CODES

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
SAMPLES = EXAMPLES / "samples"
KEY32 = base64.b64encode(bytes(
    [7, 19, 42, 3, 99, 128, 200, 55, 12, 240, 88, 31, 64, 170, 5, 23,
     91, 140, 210, 17, 66, 101, 33, 77, 190, 44, 9, 120, 250, 60, 130,
     15])).decode()
KEY16 = base64.b64encode(bytes(
    [9, 80, 3, 200, 44, 17, 99, 130, 55, 210, 6, 71, 160, 28, 240,
     111])).decode()

GOOD_CLIENT = {
    "server": "example.com", "server_port": 8388,
    "local_address": "127.0.0.1", "local_port": 1080,
    "password": "dummy-long-random-password-42",
    "method": "chacha20-ietf-poly1305", "mode": "tcp_and_udp",
    "timeout": 300, "fast_open": True,
}
VMESS0 = {
    "inbounds": [{"protocol": "socks", "listen": "127.0.0.1",
                  "port": 1080, "settings": {"udp": True}}],
    "outbounds": [{
        "tag": "proxy", "protocol": "vmess",
        "settings": {"vnext": [{
            "address": "example.com", "port": 443,
            "users": [{"id": "11111111-2222-3333-4444-555555555555",
                       "alterId": 0, "security": "auto"}]}]},
        "streamSettings": {"network": "tcp", "security": "tls",
                           "tlsSettings": {"serverName": "example.com"}}}],
}


def codes(findings):
    return {f.code for f in findings}


def errors(findings):
    return {f.code for f in findings if f.severity is Severity.ERROR}


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def mutated(**changes):
    cfg = copy.deepcopy(GOOD_CLIENT)
    for key, value in changes.items():
        if value is ...:
            cfg.pop(key, None)
        else:
            cfg[key] = value
    return cfg


class DetectTest(unittest.TestCase):
    def test_detect_shadowsocks_shapes(self):
        self.assertEqual(detect_core(GOOD_CLIENT), "shadowsocks")
        self.assertEqual(detect_core(
            {"server": "::", "server_port": 8388, "password": KEY32,
             "method": "2022-blake3-aes-256-gcm"}), "shadowsocks")
        self.assertEqual(detect_core(
            {"servers": [{"server": "example.com", "server_port": 8388,
                          "password": "x-long-password",
                          "method": "aes-256-gcm"}],
             "locals": [{"local_port": 1080}]}), "shadowsocks")
        self.assertEqual(detect_core(
            {"server": "0.0.0.0", "method": "aes-256-gcm",
             "port_password": {"8388": "x-long-password"}}),
            "shadowsocks")

    def test_detection_does_not_steal_other_cores(self):
        self.assertEqual(detect_core(
            {"server": "example.com:443", "auth": "a-long-password-123",
             "socks5": {"listen": "127.0.0.1:1080"}}), "hysteria2")
        self.assertEqual(detect_core({"outbounds": [{
            "type": "shadowsocks", "tag": "p", "server": "example.com",
            "server_port": 8388, "method": "aes-256-gcm",
            "password": "x"}]}), "sing-box")
        self.assertEqual(detect_core({"proxies": []}), "mihomo")

    def test_v2ray_markers_and_ambiguity(self):
        # Ambiguous VMess/VLESS: treated as Xray (documented).
        self.assertEqual(detect_core(VMESS0), "xray")
        alter = copy.deepcopy(VMESS0)
        alter["outbounds"][0]["settings"]["vnext"][0]["users"][0][
            "alterId"] = 64
        self.assertEqual(detect_core(alter), "v2ray")
        self.assertEqual(detect_core(
            {"inbounds": [{"protocol": "mtproto", "listen": "127.0.0.1",
                           "port": 8443, "settings": {"users": [
                               {"secret": "a" * 32}]}}]}), "v2ray")
        self.assertEqual(detect_core(
            {"inbound": {"protocol": "socks", "port": 1080},
             "outbound": {"protocol": "freedom"}}), "v2ray")
        # Xray-only markers veto a legacy marker.
        reality = copy.deepcopy(alter)
        reality["outbounds"][0]["streamSettings"] = {
            "network": "tcp", "security": "reality",
            "realitySettings": {"serverName": "www.microsoft.com"}}
        self.assertEqual(detect_core(reality), "xray")


class ShadowsocksTest(unittest.TestCase):
    def test_check_count_and_registry(self):
        self.assertGreaterEqual(len(SS_CODES), 40)
        self.assertGreaterEqual(len(V2RAY_CODES), 10)
        for code in SS_CODES + V2RAY_CODES:
            self.assertIn(code, TITLES)
            self.assertIn(code, ZH)
            self.assertRegex(ZH[code][0] + ZH[code][1],
                             r"[\u4e00-\u9fff]", code)

    def test_good_client_and_server_clean(self):
        self.assertEqual([f.code for f in audit_config(GOOD_CLIENT) if f.severity.value != "info"], [])
        server = {"server": "::", "server_port": 8388, "password": KEY32,
                  "method": "2022-blake3-aes-256-gcm",
                  "mode": "tcp_and_udp", "timeout": 300}
        self.assertEqual([f.code for f in audit_config(server) if f.severity.value != "info"], [])
        # EIH colon-joined PSKs, env placeholder, bind-address list.
        eih = dict(server, password=f"{KEY32}:{KEY32}")
        self.assertEqual(errors(audit_config(eih)), set())
        placeholder = mutated(password="${SS_PASSWORD}")
        self.assertNotIn("shadowsocks/password-weak",
                         codes(audit_config(placeholder)))
        multi_bind = dict(server, server=["0.0.0.0", "::"])
        self.assertEqual(errors(audit_config(multi_bind)), set())

    def test_samples_zero_errors(self):
        for name, core in (("shadowsocks-client.json", "shadowsocks"),
                           ("shadowsocks-server-2022.json", "shadowsocks"),
                           ("shadowsocks-multi.json", "shadowsocks"),
                           ("v2ray-client.json", "v2ray")):
            code, out, _ = run("--format", "agent", str(SAMPLES / name))
            data = json.loads(out)
            self.assertEqual(code, 0, name)
            self.assertEqual(data["core"], core, name)
            self.assertEqual(data["summary"]["errors"], 0, name)
            # v2ray-client carries alterId > 0 as its V2Ray marker
            # (mtproto was removed from current V2Ray, v0.60.0);
            # the legacy-handshake warnings cap its score at 90.
            floor = 90 if name == "v2ray-client.json" else 99
            self.assertGreaterEqual(data["score"], floor, name)
            code, out, _ = run("--lang", "zh", str(SAMPLES / name))
            self.assertEqual(code, 0, name)

    def test_method_and_password_checks(self):
        cases = [
            (mutated(method="aes-999-gcm"), "shadowsocks/method-unknown"),
            (mutated(method="none"), "shadowsocks/method-none"),
            (mutated(method="rc4-md5"),
             "shadowsocks/method-broken-cipher"),
            (mutated(method="aes-256-cfb"),
             "shadowsocks/method-stream-cipher"),
            (mutated(method="AES-256-GCM"), "shadowsocks/method-case"),
            (mutated(method=...), "shadowsocks/method-missing"),
            (mutated(method=256), "shadowsocks/method-type"),
            (mutated(password=...), "shadowsocks/password-missing"),
            (mutated(password=""), "shadowsocks/password-empty"),
            (mutated(password=123456), "shadowsocks/password-type"),
            (mutated(password="123456"), "shadowsocks/password-weak"),
            (mutated(password=" dummy-long-password "),
             "shadowsocks/password-whitespace"),
            (mutated(method="2022-blake3-aes-256-gcm",
                     password="not!base64!"),
             "shadowsocks/ss2022-password-not-base64"),
            (mutated(method="2022-blake3-aes-256-gcm", password=KEY16),
             "shadowsocks/ss2022-password-length"),
            (mutated(method="2022-blake3-aes-128-gcm", password=KEY32),
             "shadowsocks/ss2022-password-length"),
            (mutated(method="2022-blake3-aes-128-gcm",
                     password=base64.b64encode(bytes(16)).decode()),
             "shadowsocks/ss2022-password-weak-key"),
            (mutated(key="not-base64!!"), "shadowsocks/key-invalid"),
            (mutated(key=KEY32), "shadowsocks/key-and-password"),
        ]
        for cfg, expected in cases:
            self.assertIn(expected, codes(audit_config(cfg)), expected)
        good2022 = mutated(method="2022-blake3-aes-128-gcm",
                           password=KEY16)
        self.assertEqual([f.code for f in audit_config(good2022) if f.severity.value != "info"], [])

    def test_address_port_local_checks(self):
        cases = [
            (mutated(server=...), "shadowsocks/server-missing"),
            (mutated(server=123), "shadowsocks/server-type"),
            (mutated(server="https://example.com"),
             "shadowsocks/server-invalid"),
            (mutated(server="example.com:8388"),
             "shadowsocks/server-contains-port"),
            (mutated(server_port=...),
             "shadowsocks/server-port-missing"),
            (mutated(server_port="8388"),
             "shadowsocks/server-port-type"),
            (mutated(server_port=70000),
             "shadowsocks/server-port-out-of-range"),
            (mutated(server_port=443),
             "shadowsocks/server-port-privileged"),
            (mutated(local_address=123),
             "shadowsocks/local-address-type"),
            (mutated(local_address="not a host!!"),
             "shadowsocks/local-address-invalid"),
            (mutated(local_address="0.0.0.0"),
             "shadowsocks/local-address-public"),
            (mutated(local_port="1080"), "shadowsocks/local-port-type"),
            (mutated(local_port=0),
             "shadowsocks/local-port-out-of-range"),
            (mutated(local_port=...),
             "shadowsocks/local-address-without-port"),
            (mutated(server="127.0.0.1", local_port=8388),
             "shadowsocks/local-server-port-collision"),
            (mutated(local_udp_port="x"),
             "shadowsocks/local-udp-port-invalid"),
            (mutated(unknown_key_xyz=1), "shadowsocks/unknown-field"),
        ]
        for cfg, expected in cases:
            self.assertIn(expected, codes(audit_config(cfg)), expected)
        # Server-side bind 0.0.0.0 without a local listener is normal.
        server = {"server": "0.0.0.0", "server_port": 8388,
                  "local_address": "0.0.0.0",
                  "password": "dummy-long-random-password-42",
                  "method": "aes-256-gcm"}
        self.assertNotIn("shadowsocks/local-address-public",
                         codes(audit_config(server)))

    def test_timeout_mode_bool_dns_checks(self):
        cases = [
            (mutated(timeout="300"), "shadowsocks/timeout-type"),
            (mutated(timeout=0), "shadowsocks/timeout-out-of-range"),
            (mutated(timeout=5), "shadowsocks/timeout-too-small"),
            (mutated(timeout=7200), "shadowsocks/timeout-huge"),
            (mutated(udp_timeout=-1), "shadowsocks/udp-timeout-invalid"),
            (mutated(udp_timeout=7200), "shadowsocks/udp-timeout-huge"),
            (mutated(mode="tcp"), "shadowsocks/mode-unknown"),
            (mutated(mode="udp_only"), "shadowsocks/mode-udp-only"),
            (mutated(mode="udp_only", fast_open=True),
             "shadowsocks/fast-open-udp-only"),
            (mutated(fast_open="true"), "shadowsocks/fast-open-type"),
            (mutated(reuse_port="yes"), "shadowsocks/reuse-port-type"),
            (mutated(no_delay=1), "shadowsocks/no-delay-type"),
            (mutated(mptcp="no"), "shadowsocks/mptcp-type"),
            (mutated(ipv6_first="yes"), "shadowsocks/ipv6-first-type"),
            (mutated(ipv6_only="yes"), "shadowsocks/ipv6-only-type"),
            (mutated(ipv6_first=True, ipv6_only=True),
             "shadowsocks/ipv6-flags-redundant"),
            (mutated(nameserver=123), "shadowsocks/nameserver-type"),
            (mutated(nameserver="bad host!!"),
             "shadowsocks/nameserver-invalid"),
            (mutated(nameserver="8.8.8.8"),
             "shadowsocks/nameserver-plaintext"),
            (mutated(dns="cloudflare"),
             "shadowsocks/nameserver-plaintext"),
        ]
        for cfg, expected in cases:
            self.assertIn(expected, codes(audit_config(cfg)), expected)
        self.assertEqual([f.code for f in audit_config(mutated(dns="cloudflare_tls")) if f.severity.value != "info"], [])
        self.assertEqual([f.code for f in audit_config(mutated(nameserver="127.0.0.1")) if f.severity.value != "info"], [])

    def test_plugin_checks(self):
        cases = [
            (mutated(plugin=123), "shadowsocks/plugin-type"),
            (mutated(plugin=""), "shadowsocks/plugin-empty"),
            (mutated(plugin_opts="obfs=http"),
             "shadowsocks/plugin-opts-without-plugin"),
            (mutated(plugin="obfs-local", plugin_opts={"obfs": "http"}),
             "shadowsocks/plugin-opts-type"),
            (mutated(plugin="obfs-local", plugin_opts=";;obfs=http;"),
             "shadowsocks/plugin-opts-malformed"),
            (mutated(plugin="mystery-plugin"),
             "shadowsocks/plugin-unknown"),
            (mutated(plugin="obfs-local", plugin_opts="obfs-host=x.com"),
             "shadowsocks/plugin-obfs-mode-missing"),
            (mutated(plugin="v2ray-plugin", plugin_opts="tls"),
             "shadowsocks/plugin-tls-no-host"),
            (mutated(plugin="v2ray-plugin", plugin_args="-v"),
             "shadowsocks/plugin-args-type"),
            (mutated(plugin="v2ray-plugin", plugin_mode="sctp"),
             "shadowsocks/plugin-mode-unknown"),
        ]
        for cfg, expected in cases:
            self.assertIn(expected, codes(audit_config(cfg)), expected)
        good = mutated(plugin="obfs-local",
                       plugin_opts="obfs=http;obfs-host=example.com")
        self.assertEqual([f.code for f in audit_config(good) if f.severity.value != "info"], [])

    def test_manager_acl_port_password_checks(self):
        cases = [
            (mutated(acl=123), "shadowsocks/acl-type"),
            (mutated(acl=""), "shadowsocks/acl-empty"),
            (mutated(manager_address="bad host"),
             "shadowsocks/manager-address-invalid"),
            (mutated(manager_address="0.0.0.0", manager_port=6100),
             "shadowsocks/manager-address-public"),
            (mutated(manager_address="127.0.0.1", manager_port="x"),
             "shadowsocks/manager-port-invalid"),
            (mutated(manager_port=6100),
             "shadowsocks/manager-port-without-address"),
            (mutated(user=0), "shadowsocks/user-type"),
            (mutated(user="root"), "shadowsocks/user-root"),
            (mutated(interface=""), "shadowsocks/interface-type"),
            (mutated(nofile=-1), "shadowsocks/nofile-invalid"),
            (mutated(tcp_keep_alive=-5),
             "shadowsocks/keep-alive-invalid"),
            (mutated(tunnel_address="example.com"),
             "shadowsocks/tunnel-address-invalid"),
            (mutated(remarks=123), "shadowsocks/remarks-type"),
        ]
        for cfg, expected in cases:
            self.assertIn(expected, codes(audit_config(cfg)), expected)
        self.assertEqual([f.code for f in audit_config(mutated(
            manager_address="/run/shadowsocks-manager.sock"))
            if f.severity.value != "info"], [])
        pp = {"server": "0.0.0.0", "method": "aes-256-gcm",
              "port_password": {"8388": "dummy-long-random-password-1",
                                "8389": "short"}}
        self.assertIn("shadowsocks/port-password-weak",
                      codes(audit_config(pp)))
        self.assertNotIn("shadowsocks/server-port-missing",
                         codes(audit_config(pp)))
        self.assertIn("shadowsocks/port-password-empty", codes(
            audit_config(dict(pp, port_password={}))))
        self.assertIn("shadowsocks/port-password-port-invalid", codes(
            audit_config(dict(pp, port_password={"99999": "x" * 20}))))
        self.assertIn("shadowsocks/port-password-type", codes(
            audit_config(dict(pp, port_password=[]))))

    def test_extended_servers_locals_checks(self):
        entry = {"server": "example.com", "server_port": 8388,
                 "password": "dummy-long-random-password-1",
                 "method": "aes-256-gcm"}
        cases = [
            ({"servers": {}}, "shadowsocks/servers-type"),
            ({"servers": []}, "shadowsocks/servers-empty"),
            ({"servers": ["x"]}, "shadowsocks/servers-entry-type"),
            ({"servers": [entry, dict(entry)]},
             "shadowsocks/servers-duplicate"),
            ({"servers": [dict(entry, disabled=True)]},
             "shadowsocks/servers-all-disabled"),
            ({"servers": [dict(entry, disabled="yes")]},
             "shadowsocks/disabled-type"),
            ({"servers": [entry], "locals": {}},
             "shadowsocks/locals-type"),
            ({"servers": [entry], "locals": []},
             "shadowsocks/locals-empty"),
            ({"servers": [entry], "locals": ["x"]},
             "shadowsocks/locals-entry-type"),
            ({"servers": [entry], "locals": [
                {"local_address": "127.0.0.1", "local_port": 1080,
                 "protocol": "carrier-pigeon"}]},
             "shadowsocks/local-protocol-unknown"),
            ({"servers": [entry], "locals": [
                {"local_address": "127.0.0.1", "local_port": 1080},
                {"local_address": "127.0.0.1", "local_port": 1080}]},
             "shadowsocks/local-listen-duplicate"),
            ({"servers": [entry], "locals": [
                {"local_address": "0.0.0.0", "local_port": 1080,
                 "protocol": "socks"}]},
             "shadowsocks/local-address-public"),
        ]
        for cfg, expected in cases:
            self.assertIn(expected, codes(audit_config(cfg)), expected)

    def test_no_secret_echo_and_zh(self):
        cfg = mutated(password="weaksecretmarker")
        for finding in audit_config(cfg):
            self.assertNotIn("weaksecretmarker",
                             finding.message + finding.hint)
        code, out, _ = run("--core", "shadowsocks", "--lang", "zh",
                           str(SAMPLES / "shadowsocks-client.json"))
        self.assertEqual(code, 0)
        self.assertIn("总结", out)


class V2RayTest(unittest.TestCase):
    def test_forced_v2ray_clean_and_shared_checks(self):
        self.assertEqual([f.code for f in audit_config(VMESS0, core="v2ray") if f.severity.value != "info"], [])
        open_proxy = copy.deepcopy(VMESS0)
        open_proxy["inbounds"][0]["listen"] = "0.0.0.0"
        self.assertIn("xray/open-proxy-inbound",
                      codes(audit_config(open_proxy, core="v2ray")))

    def test_alter_id_and_security(self):
        cfg = copy.deepcopy(VMESS0)
        user = cfg["outbounds"][0]["settings"]["vnext"][0]["users"][0]
        user["alterId"] = 64
        self.assertIn("v2ray/alter-id-nonzero",
                      codes(audit_config(cfg)))
        self.assertNotIn("xray/vmess-alter-id-deprecated",
                         codes(audit_config(cfg)))
        user["alterId"] = "64"
        self.assertIn("v2ray/alter-id-invalid",
                      codes(audit_config(cfg, core="v2ray")))
        user["alterId"] = 0
        user["security"] = "rot13"
        self.assertIn("v2ray/vmess-security-unknown",
                      codes(audit_config(cfg, core="v2ray")))
        user["security"] = "none"
        cfg["outbounds"][0]["streamSettings"] = {"network": "tcp"}
        self.assertIn("v2ray/vmess-security-none",
                      codes(audit_config(cfg, core="v2ray")))

    def test_mtproto_quic_legacy(self):
        mt = {"inbounds": [{"protocol": "mtproto", "listen": "127.0.0.1",
                            "port": 8443, "settings": {"users": [{}]}}],
              "outbounds": [{"tag": "proxy", "protocol": "freedom"}]}
        self.assertIn("v2ray/mtproto-secret-missing",
                      codes(audit_config(mt)))
        mt["inbounds"][0]["settings"]["users"][0]["secret"] = "xyz"
        self.assertIn("v2ray/mtproto-secret-invalid",
                      codes(audit_config(mt)))
        mt["inbounds"][0]["settings"]["users"][0]["secret"] = "a" * 32
        self.assertIn("v2ray/mtproto-secret-weak",
                      codes(audit_config(mt)))
        quic = copy.deepcopy(VMESS0)
        quic["outbounds"][0]["streamSettings"] = {
            "network": "quic", "quicSettings": {"security": "none"}}
        found = codes(audit_config(quic))
        self.assertIn("v2ray/quic-transport-deprecated", found)
        self.assertIn("v2ray/quic-security-none", found)
        self.assertNotIn("xray/stream-network-unknown", found)
        legacy = {"inbound": {"protocol": "socks", "port": 1080},
                  "outbound": {"protocol": "freedom"},
                  "inboundDetour": []}
        found = codes(audit_config(legacy, core="v2ray"))
        self.assertIn("v2ray/legacy-singular-inbound", found)
        self.assertIn("v2ray/legacy-detour", found)

    def test_xray_only_features_and_vless_decryption(self):
        cfg = {"inbounds": [{
            "protocol": "vless", "listen": "127.0.0.1", "port": 443,
            "settings": {"clients": [{
                "id": "11111111-2222-3333-4444-555555555555",
                "flow": "xtls-rprx-vision"}], "decryption": "aes"},
            "streamSettings": {"network": "xhttp", "security": "reality",
                               "realitySettings": {
                                   "dest": "www.microsoft.com:443",
                                   "serverNames": ["www.microsoft.com"],
                                   "privateKey": "x",
                                   "shortIds": ["ab"]}}}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]}
        found = codes(audit_config(cfg, core="v2ray"))
        for expected in ("v2ray/reality-xray-only", "v2ray/flow-xray-only",
                         "v2ray/xhttp-xray-only",
                         "v2ray/vless-decryption-not-none"):
            self.assertIn(expected, found)
        cfg["inbounds"][0]["settings"].pop("decryption")
        self.assertIn("v2ray/vless-decryption-missing",
                      codes(audit_config(cfg, core="v2ray")))


class FuzzTest(unittest.TestCase):
    def test_garbage_never_crashes(self):
        rng = random.Random(20261214)
        atoms = [None, True, 0, -1, 3.5, "", "x", "8388", [], {},
                 ["a"], {"a": 1}, "2022-blake3-aes-256-gcm", "0.0.0.0"]
        keys = ["server", "server_port", "password", "method",
                "local_address", "local_port", "mode", "plugin",
                "plugin_opts", "timeout", "servers", "locals",
                "port_password", "manager_address", "nameserver",
                "inbounds", "outbounds", "protocol", "settings"]
        for _ in range(400):
            cfg = {rng.choice(keys): rng.choice(atoms)
                   for _ in range(rng.randrange(0, 8))}
            for core in ("shadowsocks", "v2ray", "auto"):
                findings = audit_config(copy.deepcopy(cfg), core=core)
                for finding in findings:
                    self.assertIn(finding.code, TITLES)
                    json.dumps(finding.to_dict())
        for junk in (None, 42, "text", [], [{}]):
            self.assertTrue(audit_config(junk, core="shadowsocks"))
            self.assertTrue(audit_config(junk, core="v2ray"))


if __name__ == "__main__":
    unittest.main()
