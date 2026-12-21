"""External-mining batch 2026-12-21 (v0.61.0), second batch.

Failure shapes mined read-only from upstream issue trackers
(sing-box / mihomo / Xray, Oct-Dec 2026), deduped against the
registry and prior mining records, then reproduced locally with
placeholder configs against the official kernels (Xray 26.11.9
``run -test``, mihomo 1.19.35 ``-t``):

- Xray dns.servers string form has no working explicit-port
  syntax: bare ``8.8.8.8:53`` fails startup, ``udp://host:5353``
  loads but is misparsed as a hostname with ``:53`` appended.
- VLESS ``mlkem768x25519plus`` encryption/decryption with a
  missing/truncated final key segment crashes or rejects at
  load; 32- and 1184-byte keys load, a 100-byte key rejects.
- Xray WireGuard ``remoteDNS`` hostname entry crashes the loader;
  literal IPs load. ``remoteDNS``/``noKernelTun`` were also
  unknown-field false positives.
- Vision ``testseed`` [1]/[3] = 0 passes config test but panics
  at first write (random-range bound); negative/non-integer
  entries reject at load. ``testseed`` was an unknown-field
  false positive.
- Shadowsocks 2022 chacha20 + ``clients`` rejects at startup
  (only blake3-aes-*-gcm supports multi-user), and inbound
  client key length was never checked against the settings-level
  method (32-byte client key under aes-128 rejects).
- mihomo only reads the misspelled ``tls.custom-certifactes``;
  correctly spelled ``custom-certificates`` is silently dropped.
- mihomo ``rule-set:`` keys in proxy-server-nameserver-policy
  cannot match during startup proxy-provider health checks
  (rule-providers load later); wrong answers get cached.
- sing-box ws/httpupgrade with absent Host and endpoint != SNI:
  default Host is not the SNI and some providers answer 403
  (existing robust/cdn-host-mismatch only fired on present-but-
  different Host).
"""
import base64
import unittest

from ai_proxy_doctor import Severity
from ai_proxy_doctor.checks import audit_config
from ai_proxy_doctor.cores import audit_mihomo, audit_xray

E, W, I = Severity.ERROR, Severity.WARN, Severity.INFO
UUID = "11111111-2222-3333-4444-555555555555"


def xr(cfg):
    return {f.code: f.severity for f in audit_xray(cfg)}


def mh(cfg):
    return {f.code: f.severity for f in audit_mihomo(cfg)}


def sb(cfg):
    return {f.code: f.severity
            for f in audit_config(cfg, core="sing-box")}


def vless_user(**kw):
    user = {"id": UUID, "encryption": "none"}
    user.update(kw)
    return {"outbounds": [{
        "protocol": "vless",
        "settings": {"vnext": [{"address": "192.0.2.1", "port": 443,
                                "users": [user]}]},
        "streamSettings": {"network": "tcp", "security": "tls",
                           "tlsSettings": {
                               "serverName": "example.com"}}}]}


class XrayDnsStringPortTest(unittest.TestCase):
    def cfg(self, server):
        return {"dns": {"servers": [server]},
                "inbounds": [{"protocol": "socks", "port": 1080,
                              "listen": "127.0.0.1"}],
                "outbounds": [{"protocol": "freedom"}]}

    def test_bare_host_port_error(self):
        self.assertEqual(
            xr(self.cfg("8.8.8.8:53")).get(
                "xray/dns-server-string-port"), E)

    def test_udp_scheme_port_error(self):
        self.assertEqual(
            xr(self.cfg("udp://192.0.2.53:5353")).get(
                "xray/dns-server-string-port"), E)

    def test_object_form_quiet(self):
        cfg = self.cfg({"address": "192.0.2.53", "port": 5353})
        self.assertNotIn("xray/dns-server-string-port", xr(cfg))

    def test_plain_and_url_forms_quiet(self):
        for server in ("8.8.8.8", "udp://192.0.2.53",
                       "https://dns.example/dns-query",
                       "tcp://192.0.2.53", "localhost"):
            self.assertNotIn("xray/dns-server-string-port",
                             xr(self.cfg(server)), server)


class MlkemKeyTest(unittest.TestCase):
    def enc(self, value):
        return vless_user(encryption=value)

    def test_truncated_error(self):
        for value in ("mlkem768x25519plus.native.0rtt.",
                      "mlkem768x25519plus.native.0rtt.abc"):
            self.assertEqual(
                xr(self.enc(value)).get(
                    "xray/vless-mlkem-key-invalid"), E, value)

    def test_wrong_length_error(self):
        seg = base64.urlsafe_b64encode(bytes([7]) * 100)
        value = ("mlkem768x25519plus.native.0rtt."
                 + seg.decode().rstrip("="))
        self.assertEqual(
            xr(self.enc(value)).get("xray/vless-mlkem-key-invalid"),
            E)

    def test_valid_lengths_quiet(self):
        for n in (32, 1184):
            seg = base64.urlsafe_b64encode(bytes([7]) * n)
            value = ("mlkem768x25519plus.native.0rtt."
                     + seg.decode().rstrip("="))
            self.assertNotIn("xray/vless-mlkem-key-invalid",
                             xr(self.enc(value)), n)

    def test_decryption_truncated_error(self):
        cfg = {"inbounds": [{
            "protocol": "vless", "port": 443, "listen": "127.0.0.1",
            "settings": {"clients": [{"id": UUID}],
                         "decryption":
                             "mlkem768x25519plus.native.0rtt."}}],
            "outbounds": [{"protocol": "freedom"}]}
        self.assertEqual(
            xr(cfg).get("xray/vless-mlkem-key-invalid"), E)

    def test_none_quiet(self):
        self.assertNotIn("xray/vless-mlkem-key-invalid",
                         xr(vless_user()))


class WireguardRemoteDnsTest(unittest.TestCase):
    def cfg(self, remote):
        return {"outbounds": [{
            "protocol": "wireguard",
            "settings": {
                "secretKey": "A" * 43 + "=",
                "address": ["10.0.0.2/32"], "remoteDNS": remote,
                "noKernelTun": True,
                "peers": [{"publicKey": "A" * 43 + "=",
                           "endpoint": "192.0.2.1:51820"}]}}]}

    def test_hostname_error(self):
        found = xr(self.cfg(["dns.example.com"]))
        self.assertEqual(
            found.get("xray/wireguard-remote-dns-invalid"), E)

    def test_ip_quiet_and_no_unknown_field(self):
        found = xr(self.cfg(["192.0.2.53", "2001:db8::53"]))
        self.assertNotIn("xray/wireguard-remote-dns-invalid", found)
        self.assertNotIn("xray/unknown-field-out-wireguard", found)


class TestseedTest(unittest.TestCase):
    def test_zero_bounds_error(self):
        found = xr(vless_user(flow="xtls-rprx-vision",
                              testseed=[0, 0, 0, 0]))
        self.assertEqual(found.get("xray/vision-testseed-invalid"),
                         E)
        self.assertNotIn("xray/unknown-field-user-vless", found)

    def test_negative_and_nonint_error(self):
        for ts in ([1, -5, 3, 4], ["a", 1, 2, 3], [True, 1, 2, 3]):
            self.assertEqual(
                xr(vless_user(testseed=ts)).get(
                    "xray/vision-testseed-invalid"), E, ts)

    def test_positive_quiet(self):
        self.assertNotIn(
            "xray/vision-testseed-invalid",
            xr(vless_user(flow="xtls-rprx-vision",
                          testseed=[100, 200, 300, 400])))

    def test_absent_quiet(self):
        self.assertNotIn("xray/vision-testseed-invalid",
                         xr(vless_user()))


class Ss2022Test(unittest.TestCase):
    K16 = base64.b64encode(b"0" * 16).decode()
    K32 = base64.b64encode(b"0" * 32).decode()

    def cfg(self, method, password, clients=None):
        settings = {"method": method, "password": password}
        if clients is not None:
            settings["clients"] = clients
        return {"inbounds": [{"protocol": "shadowsocks",
                              "port": 8388, "listen": "127.0.0.1",
                              "settings": settings}],
                "outbounds": [{"protocol": "freedom"}]}

    def test_chacha_clients_error(self):
        cfg = self.cfg("2022-blake3-chacha20-poly1305", self.K32,
                       [{"password": self.K32, "email": "u1"}])
        self.assertEqual(
            xr(cfg).get("xray/ss-2022-chacha-multi-user"), E)

    def test_chacha_single_quiet(self):
        cfg = self.cfg("2022-blake3-chacha20-poly1305", self.K32)
        self.assertNotIn("xray/ss-2022-chacha-multi-user", xr(cfg))

    def test_aes_clients_quiet(self):
        cfg = self.cfg("2022-blake3-aes-128-gcm", self.K16,
                       [{"password": self.K16, "email": "u1"}])
        found = xr(cfg)
        self.assertNotIn("xray/ss-2022-chacha-multi-user", found)
        self.assertNotIn("xray/ss-2022-key-length", found)

    def test_client_key_length_uses_settings_method(self):
        cfg = self.cfg("2022-blake3-aes-128-gcm", self.K16,
                       [{"password": self.K32, "email": "u1"}])
        self.assertEqual(xr(cfg).get("xray/ss-2022-key-length"), E)


class MihomoCertSpellingTest(unittest.TestCase):
    def test_correct_spelling_warns(self):
        found = mh({"tls": {"custom-certificates": ["cert"]},
                    "rules": ["MATCH,DIRECT"]})
        self.assertEqual(
            found.get("mihomo/custom-certificates-spelling"), W)

    def test_kernel_spelling_quiet(self):
        found = mh({"tls": {"custom-certifactes": ["cert"]},
                    "rules": ["MATCH,DIRECT"]})
        self.assertNotIn("mihomo/custom-certificates-spelling",
                         found)


class MihomoPolicyHealthCheckTest(unittest.TestCase):
    def cfg(self, key, health):
        return {
            "dns": {"enable": True,
                    "proxy-server-nameserver": ["udp://192.0.2.53"],
                    "proxy-server-nameserver-policy":
                        {key: "udp://198.51.100.53"}},
            "proxy-providers": {"p1": {
                "type": "file", "path": "./p1.yaml",
                "health-check": {"enable": health,
                                 "url": "http://cp.example.test/",
                                 "interval": 600}}},
            "rule-providers": {"node-domains": {
                "type": "file", "behavior": "domain",
                "format": "yaml", "path": "./nd.yaml"}},
            "rules": ["MATCH,DIRECT"]}

    def test_ruleset_key_with_health_check_warns(self):
        found = mh(self.cfg("rule-set:node-domains", True))
        self.assertEqual(
            found.get(
                "mihomo/proxy-server-policy-ruleset-health-check"),
            W)

    def test_domain_key_quiet(self):
        found = mh(self.cfg("+.example.test", True))
        self.assertNotIn(
            "mihomo/proxy-server-policy-ruleset-health-check", found)

    def test_no_health_check_quiet(self):
        found = mh(self.cfg("rule-set:node-domains", False))
        self.assertNotIn(
            "mihomo/proxy-server-policy-ruleset-health-check", found)


class SingboxWsHostAbsentTest(unittest.TestCase):
    def cfg(self, server, sni, host=None):
        transport = {"type": "ws", "path": "/ws"}
        if host is not None:
            transport["headers"] = {"Host": host}
        return {"outbounds": [{
            "type": "trojan", "tag": "proxy", "server": server,
            "server_port": 443, "password": "pw12345678",
            "tls": {"enabled": True, "server_name": sni},
            "transport": transport}]}

    def test_absent_host_endpoint_differs_info(self):
        found = sb(self.cfg("endpoint.example", "cdn.example"))
        self.assertEqual(found.get("robust/cdn-host-mismatch"), I)

    def test_absent_host_same_endpoint_quiet(self):
        found = sb(self.cfg("cdn.example", "cdn.example"))
        self.assertNotIn("robust/cdn-host-mismatch", found)

    def test_absent_host_ip_endpoint_quiet(self):
        found = sb(self.cfg("192.0.2.1", "cdn.example"))
        self.assertNotIn("robust/cdn-host-mismatch", found)

    def test_host_equals_sni_quiet(self):
        found = sb(self.cfg("endpoint.example", "cdn.example",
                            host="cdn.example"))
        self.assertNotIn("robust/cdn-host-mismatch", found)


if __name__ == "__main__":
    unittest.main()
