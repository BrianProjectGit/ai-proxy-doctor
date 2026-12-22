"""sing-box DNS server fields on the wrong server type (v0.79.0).

Kernel-measured with placeholder configs against sing-box
1.14.10 ``check``: every candidate field probed on every stable
DNS server type.  A field belonging to another type (server on
local, inet4_range on https, path on udp, endpoint on resolved,
dial fields such as detour on hosts/fakeip/tailscale, and the
DNS-rule route-options strategy/timeout/client_subnet on any
server) is a strict-decode unknown field refusing the start.
An empty list/object value is elided and loads; false/null/""/0
refuse.  ikev2 (1.15 beta) stays silent.  The same audit found
dhcp takes no ``server`` field at all: a correct dhcp server was
previously reported as missing its address.
"""
import unittest

from ai_proxy_doctor import audit_config
from ai_proxy_doctor.present import SEVERITIES


def wrong(srv):
    cfg = {"dns": {"servers": [srv], "final": srv.get("tag", "d")},
           "outbounds": [{"type": "direct", "tag": "direct"}]}
    return {(f.code, f.path): f.severity.value
            for f in audit_config(cfg)
            if f.code == "dns/server-field-wrong-type"}


def srv(typ, **extra):
    base = {"type": typ, "tag": "d"}
    base.update(extra)
    return base


class WrongTypeTest(unittest.TestCase):
    def test_address_fields_on_local(self):
        got = wrong(srv("local", server="8.8.8.8", server_port=53))
        self.assertEqual(got, {
            ("dns/server-field-wrong-type",
             "dns.servers[0].server"): "error",
            ("dns/server-field-wrong-type",
             "dns.servers[0].server_port"): "error"})

    def test_fakeip_range_on_https_and_route_options(self):
        got = wrong(srv("https", server="1.1.1.1",
                        inet4_range="198.18.0.0/15",
                        strategy="prefer_ipv4", timeout="5s",
                        client_subnet="1.2.3.0/24"))
        self.assertEqual(len(got), 4)

    def test_dial_fields_on_non_dial_types(self):
        for typ, extra in (("hosts", {}),
                           ("fakeip",
                            {"inet4_range": "198.18.0.0/15"}),
                           ("tailscale", {"endpoint": "ep"}),
                           ("resolved", {"service": "svc"})):
            got = wrong(srv(typ, detour="direct",
                            connect_timeout="5s", **extra))
            self.assertEqual(len(got), 2, typ)

    def test_type_specific_fields(self):
        self.assertEqual(len(wrong(srv(
            "udp", server="1.1.1.1", path="/dns-query",
            headers={"X": "y"}, tls={"enabled": True}))), 3)
        self.assertEqual(len(wrong(srv(
            "resolved", service="svc", endpoint="ep",
            accept_search_domain=True))), 2)
        self.assertEqual(len(wrong(srv(
            "https", server="1.1.1.1", interface="eth0",
            prefer_go=True, predefined={}))), 2)

    def test_legal_fields_stay_silent(self):
        self.assertEqual(wrong(srv(
            "https", server="1.1.1.1", server_port=443,
            path="/dns-query", headers={"X": "y"},
            tls={"enabled": True}, detour="direct",
            connect_timeout="5s")), {})
        self.assertEqual(wrong(srv(
            "hosts", path="/etc/hosts",
            predefined={"example.com": ["1.2.3.4"]})), {})
        self.assertEqual(wrong(srv(
            "fakeip", inet4_range="198.18.0.0/15",
            inet6_range="fc00::/18")), {})
        self.assertEqual(wrong(srv(
            "dhcp", interface="eth0", prefer_go=True,
            detour="direct")), {})
        self.assertEqual(wrong(srv(
            "tailscale", endpoint="ep",
            accept_default_resolvers=True,
            accept_search_domain=True)), {})
        self.assertEqual(wrong(srv(
            "local", prefer_go=True, detour="direct")), {})

    def test_empty_values_elided(self):
        self.assertEqual(wrong(srv("udp", server="1.1.1.1",
                                   path=[])), {})
        self.assertEqual(wrong(srv("udp", server="1.1.1.1",
                                   headers={})), {})
        for value in (False, None, "", 0):
            self.assertEqual(len(wrong(srv(
                "udp", server="1.1.1.1", path=value))), 1, value)

    def test_beta_and_unknown_types_silent(self):
        self.assertEqual(wrong(srv("ikev2", endpoint="ep",
                                   server="1.1.1.1")), {})
        self.assertEqual(wrong(srv("bogus", server="1.1.1.1")), {})

    def test_dhcp_needs_no_server(self):
        cfg = {"dns": {"servers": [srv("dhcp")], "final": "d"},
               "outbounds": [{"type": "direct"}]}
        codes = {f.code for f in audit_config(cfg)}
        self.assertNotIn("dns/server-address-required", codes)
        self.assertEqual(len(wrong(srv("dhcp",
                                       server="1.1.1.1"))), 1)

    def test_severity_registered(self):
        self.assertEqual(SEVERITIES["dns/server-field-wrong-type"],
                         "error")


if __name__ == "__main__":
    unittest.main()
