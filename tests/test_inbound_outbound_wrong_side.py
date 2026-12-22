"""sing-box inbound/outbound wrong-side fields (v0.78.0).

Kernel-measured with placeholder configs against sing-box
1.14.10 ``check``: every candidate field probed on every
inbound/outbound type.  Outbound-only fields on an inbound
(server/server_port, dial fields, uuid/username/flow/
packet_encoding/plugin and friends) and inbound-only fields
on an outbound (listen/listen_port, udp_timeout, users,
handshake, fallback, masquerade and friends) are strict-decode
unknown fields refusing the start.  Measured exceptions:
domain_resolver on socks/http/mixed inbounds, top-level
password on shadowsocks/shadowtls inbounds, up/down_mbps+obfs
on hysteria/hysteria2 inbounds, congestion_control/
zero_rtt_handshake/heartbeat on tuic inbounds, padding_scheme
on anytls inbounds, brutal_debug/bbr_profile on hysteria2
outbounds.  An empty list/object value is elided and loads;
false/null/""/0 refuse.  Before this version the audit passed
all of these.  Unmeasured types (snell inbound, tailcat beta,
removed dns/wireguard outbounds) stay silent.
"""
import unittest

from ai_proxy_doctor import audit_config
from ai_proxy_doctor.present import SEVERITIES

U = "123e4567-e89b-12d3-a456-426614174000"


def wrong(cfg):
    return {(f.code, f.path): f.severity.value
            for f in audit_config(cfg) if "wrong-side" in f.code}


def sb_in(typ, **extra):
    ib = {"type": typ, "tag": "i", "listen": "127.0.0.1",
          "listen_port": 1080}
    ib.update(extra)
    return {"inbounds": [ib], "outbounds": [{"type": "direct"}]}


def sb_out(typ, **extra):
    ob = {"type": typ, "tag": "o", "server": "192.0.2.1",
          "server_port": 443}
    ob.update(extra)
    return {"outbounds": [ob]}


class InboundWrongSideTest(unittest.TestCase):
    def test_outbound_fields_on_inbound(self):
        got = wrong(sb_in("vless", uuid=U, flow="xtls-rprx-vision",
                          packet_encoding="xudp",
                          users=[{"uuid": U}]))
        self.assertEqual(
            got, {("inbound/field-wrong-side", "inbounds[0].uuid"):
                  "error",
                  ("inbound/field-wrong-side", "inbounds[0].flow"):
                  "error",
                  ("inbound/field-wrong-side",
                   "inbounds[0].packet_encoding"): "error"})

    def test_server_and_dial_fields_on_inbound(self):
        got = wrong(sb_in("trojan", server="192.0.2.1",
                          server_port=443, connect_timeout="5s",
                          network_strategy="default",
                          inet4_bind_address="192.0.2.2",
                          users=[{"password": "x"}]))
        self.assertEqual(len(got), 5)
        self.assertTrue(all(c == "inbound/field-wrong-side"
                            for c, _ in got))

    def test_credential_fields_on_inbound(self):
        self.assertIn(("inbound/field-wrong-side",
                       "inbounds[0].password"),
                      wrong(sb_in("hysteria2", password="x",
                                  users=[{"password": "x"}])))
        self.assertIn(("inbound/field-wrong-side",
                       "inbounds[0].username"),
                      wrong(sb_in("socks", username="a")))
        self.assertIn(("inbound/field-wrong-side",
                       "inbounds[0].plugin"),
                      wrong(sb_in("shadowsocks", method="aes-128-gcm",
                                  password="x", plugin="obfs-local")))

    def test_measured_exceptions_silent(self):
        for typ in ("socks", "http", "mixed"):
            self.assertEqual(wrong(sb_in(typ, domain_resolver="d")),
                             {}, typ)
        self.assertEqual(wrong(sb_in("shadowsocks",
                                     method="aes-128-gcm",
                                     password="x")), {})
        self.assertEqual(wrong(sb_in("shadowtls", password="x",
                                     handshake={"server": "192.0.2.1",
                                                "server_port": 443})),
                         {})
        self.assertEqual(wrong(sb_in("hysteria2", up_mbps=10,
                                     down_mbps=10,
                                     obfs={"type": "salamander",
                                           "password": "x"},
                                     users=[{"password": "x"}])), {})
        self.assertEqual(wrong(sb_in("tuic",
                                     congestion_control="bbr",
                                     zero_rtt_handshake=True,
                                     heartbeat="10s",
                                     users=[{"uuid": U,
                                             "password": "x"}])), {})
        self.assertEqual(wrong(sb_in("anytls",
                                     padding_scheme=["stop=8"],
                                     users=[{"password": "x"}])), {})

    def test_exception_is_type_scoped(self):
        # domain_resolver exists on socks/http/mixed inbounds
        # only; on vless it refuses the start.
        self.assertIn(("inbound/field-wrong-side",
                       "inbounds[0].domain_resolver"),
                      wrong(sb_in("vless", domain_resolver="d",
                                  users=[{"uuid": U}])))


class OutboundWrongSideTest(unittest.TestCase):
    def test_inbound_fields_on_outbound(self):
        got = wrong(sb_out("trojan", password="x",
                           listen="127.0.0.1", listen_port=1080,
                           udp_timeout="5m",
                           users=[{"password": "x"}]))
        self.assertEqual(len(got), 4)
        self.assertTrue(all(c == "outbound/field-wrong-side"
                            for c, _ in got))

    def test_users_on_outbound(self):
        self.assertIn(("outbound/field-wrong-side",
                       "outbounds[0].users"),
                      wrong(sb_out("vless", uuid=U,
                                   users=[{"uuid": U}])))

    def test_server_side_fields_on_outbound(self):
        got = wrong(sb_out("hysteria2", password="x",
                           masquerade="https://example.com",
                           ignore_client_bandwidth=True,
                           auth_timeout="5s", strict_mode=True))
        self.assertEqual(len(got), 4)

    def test_measured_exceptions_silent(self):
        self.assertEqual(wrong(sb_out("hysteria2", password="x",
                                      brutal_debug=True,
                                      bbr_profile="standard")), {})

    def test_unmeasured_types_silent(self):
        # Removed/beta/unmeasured types are not guessed at.
        for typ in ("dns", "wireguard", "snell", "tailcat"):
            self.assertEqual(wrong(sb_out(typ, listen="127.0.0.1",
                                          users=[{"password": "x"}])),
                             {}, typ)
        for typ in ("snell", "tailcat"):
            self.assertEqual(wrong(sb_in(typ, server="192.0.2.1")),
                             {}, typ)


class WrongSideValueTest(unittest.TestCase):
    def test_empty_list_object_elided(self):
        self.assertEqual(wrong(sb_out("socks", listen=[],
                                      users={})), {})
        self.assertEqual(wrong(sb_in("socks", server=[],
                                     uuid={})), {})

    def test_zero_values_refuse(self):
        for value in (False, None, "", 0):
            self.assertIn(("outbound/field-wrong-side",
                           "outbounds[0].listen"),
                          wrong(sb_out("socks", listen=value)), value)
            self.assertIn(("inbound/field-wrong-side",
                           "inbounds[0].server"),
                          wrong(sb_in("socks", server=value)), value)

    def test_registered_error(self):
        self.assertEqual(SEVERITIES["inbound/field-wrong-side"],
                         "error")
        self.assertEqual(SEVERITIES["outbound/field-wrong-side"],
                         "error")


if __name__ == "__main__":
    unittest.main()
