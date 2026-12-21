"""OpenVPN/OpenConnect endpoint internals (v0.52.0).

Semantics from the official openvpn-client / openvpn-server /
openconnect endpoint pages; every error shape was A/B-tested against
the official sing-box 1.14.10 kernel check (rejected at startup),
warn shapes load but cannot work as written.  These tests pin the
false-positive side: coherent configs -- including version-drift
field names (remote_address, compress) and the bare-host OpenConnect
server form whose https:// scheme is added when omitted -- stay
quiet.
"""
import unittest

from ai_proxy_doctor import Severity, audit_config


def codes(cfg):
    return {f.code for f in audit_config(cfg)
            if f.code.startswith("endpoint/")}


def ep(**kw):
    return {"endpoints": [dict(tag="e", **kw)],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "e"}}


CLIENT_TLS = dict(type="openvpn-client", server="server.example.com",
                  server_port=1194, tls={"certificate_path": "ca.pem"})
SERVER_TLS = dict(type="openvpn-server", listen="127.0.0.1",
                  listen_port=1194, address=["10.8.0.1/24"],
                  tls={"certificate_path": "s.pem", "key_path": "s.key"})


class ValidShapesStayQuietTest(unittest.TestCase):
    def assertQuiet(self, cfg):
        bad = [f for f in audit_config(cfg)
               if f.code.startswith("endpoint/")
               and f.severity in (Severity.ERROR, Severity.WARN)]
        self.assertEqual(bad, [])

    def test_client_tls(self):
        self.assertQuiet(ep(**CLIENT_TLS, username="alice",
                            password="secret", topology="subnet",
                            network="udp", compression="none",
                            data_ciphers=["AES-256-GCM"],
                            auth_retry="nointeract"))

    def test_client_servers_list(self):
        cfg = ep(type="openvpn-client",
                 servers=[{"server": "a.example.com", "server_port": 1194,
                           "network": "udp"},
                          {"server": "b.example.com", "server_port": 443,
                           "network": "tcp"}],
                 tls={"peer_fingerprint": "ab" * 32})
        self.assertQuiet(cfg)

    def test_client_static_key_dual_stack(self):
        cfg = ep(type="openvpn-client", mode="static_key",
                 server="server.example.com", server_port=1194,
                 address=["10.8.0.2/24", "fd00::2/64"],
                 peer_address="10.8.0.1", peer_address_ipv6="fd00::1",
                 static_key_path="static.key", key_direction="client",
                 cipher="AES-256-CBC")
        self.assertQuiet(cfg)

    def test_server_tls_users_push(self):
        cfg = ep(**{**SERVER_TLS, "address": ["10.8.0.1/24", "fd00::1/64"]},
                 users=[{"username": "alice", "password": "secret"}],
                 push={"routes": ["192.168.1.0/24"],
                       "dns": ["1.1.1.1", "2606:4700:4700::1111"]},
                 topology="subnet", max_clients=100)
        cfg["endpoints"][0]["tls"]["verify_client_certificate"] = "none"
        self.assertQuiet(cfg)

    def test_server_static_key_tcp_needs_no_remote(self):
        cfg = ep(type="openvpn-server", mode="static_key", network="tcp",
                 listen="127.0.0.1", listen_port=1194,
                 address=["10.8.0.1/24"], peer_address="10.8.0.2",
                 static_key_path="static.key", max_clients=1)
        self.assertQuiet(cfg)

    def test_server_static_key_remote_address_drift_name(self):
        # Newer docs name the fixed peer remote_address; either
        # spelling satisfies the requirement.
        cfg = ep(type="openvpn-server", mode="static_key",
                 listen="127.0.0.1", listen_port=1194,
                 address=["10.8.0.1/24"], peer_address="10.8.0.2",
                 static_key_path="static.key",
                 remote_address="203.0.113.10", remote_port=1194)
        self.assertQuiet(cfg)

    def test_server_certificate_provider(self):
        cfg = ep(type="openvpn-server", listen="127.0.0.1",
                 listen_port=1194, address=["10.8.0.1/24"],
                 tls={"certificate_provider": "acme-main"})
        self.assertQuiet(cfg)

    def test_openconnect_bare_host_and_group_path(self):
        # Regression: the https:// scheme is added when omitted, so a
        # bare host (optionally with group path/port) is valid and
        # must not draw the not-https warning.
        for server in ("vpn.example.com", "vpn.example.com/group",
                       "https://vpn.example.com:8443/group"):
            with self.subTest(server=server):
                self.assertQuiet(ep(type="openconnect", server=server,
                                    flavor="anyconnect",
                                    username="alice", password="secret"))

    def test_openconnect_token(self):
        cfg = ep(type="openconnect", server="vpn.example.com",
                 flavor="gp",
                 token={"mode": "totp", "secret_path": "token.txt"})
        self.assertQuiet(cfg)


class NoCascadeTest(unittest.TestCase):
    def test_unknown_mode_skips_mode_dependent_checks(self):
        found = codes(ep(type="openvpn-client", mode="bogus",
                         server="server.example.com", server_port=1194))
        self.assertIn("endpoint/openvpn-mode-unknown", found)
        self.assertNotIn("endpoint/openvpn-tls-required", found)
        self.assertNotIn("endpoint/openvpn-static-key-required", found)

    def test_explicit_http_still_flagged(self):
        found = codes(ep(type="openconnect",
                         server="http://vpn.example.com"))
        self.assertIn("endpoint/openconnect-server-not-https", found)
        self.assertNotIn("endpoint/openconnect-server-url-parts", found)


if __name__ == "__main__":
    unittest.main()
