"""sing-box endpoint/service fields on the wrong type (v0.80.0).

Kernel-measured with placeholder configs against sing-box
1.14.10 ``check``: every candidate field probed on every stable
endpoint type (wireguard/tailscale/openvpn-client/
openvpn-server/openconnect) and service type (api/derp/
resolved/ssm-api/hysteria-realm/oom-killer/usbip-client/
usbip-server).  A field belonging to another type in the same
section is a strict-decode unknown field refusing the start.
Measured shared sets stay silent (detour/udp_timeout and the
listen/dial option subsets on endpoints; listen options on
every service except oom-killer).  An empty list/object value
is elided and loads; false/null/""/0 refuse.  Beta types
(ikev2/masque endpoints, removed ccm/ocm services) and fields
unknown on every stable type stay silent.
"""
import unittest

from ai_proxy_doctor import audit_config
from ai_proxy_doctor.present import SEVERITIES

KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="


def wrong(section, item, code):
    cfg = {section: [item],
           "outbounds": [{"type": "direct", "tag": "direct"}]}
    return {(f.code, f.path): f.severity.value
            for f in audit_config(cfg) if f.code == code}


def ep(typ, **extra):
    base = {"type": typ, "tag": "e"}
    base.update(extra)
    return base


def svc(typ, **extra):
    base = {"type": typ, "tag": "s"}
    base.update(extra)
    return base


EP = "endpoint/field-wrong-type"
SVC = "service/field-wrong-type"


class EndpointWrongTypeTest(unittest.TestCase):
    def test_wireguard_fields_on_tailscale(self):
        got = wrong("endpoints", ep(
            "tailscale", state_directory="/tmp/x",
            private_key=KEY,
            peers=[{"public_key": KEY,
                    "allowed_ips": ["0.0.0.0/0"]}],
            mtu=1400, system=True, name="x"), EP)
        self.assertEqual(len(got), 5)
        self.assertTrue(all(v == "error" for v in got.values()))

    def test_tailscale_and_server_fields_on_wireguard(self):
        got = wrong("endpoints", ep(
            "wireguard", address=["10.0.0.2/32"], private_key=KEY,
            peers=[{"public_key": KEY,
                    "allowed_ips": ["0.0.0.0/0"]}],
            auth_key="k", control_url="https://example.com",
            server="192.0.2.1", flavor="anyconnect"), EP)
        self.assertEqual(len(got), 4)

    def test_openvpn_server_dial_fields_no_misdiagnosis(self):
        item = ep("openvpn-server", listen="127.0.0.1",
                  listen_port=1194, address=["10.8.0.1/24"],
                  domain_resolver="ghost",
                  connect_timeout="5s",
                  network_strategy="default")
        got = wrong("endpoints", item, EP)
        self.assertEqual(len(got), 3)
        cfg = {"endpoints": [item],
               "outbounds": [{"type": "direct", "tag": "direct"}]}
        dial = [f.code for f in audit_config(cfg)
                if f.code.startswith("dial/")]
        self.assertEqual(dial, [])

    def test_client_server_cross_fields(self):
        self.assertEqual(len(wrong("endpoints", ep(
            "openvpn-client", server="192.0.2.1", server_port=1194,
            listen="127.0.0.1", users=[{"username": "u"}],
            max_clients=10), EP)), 3)
        self.assertEqual(len(wrong("endpoints", ep(
            "openvpn-server", listen="127.0.0.1", listen_port=1194,
            address=["10.8.0.1/24"], server="192.0.2.1",
            username="u", compression="none"), EP)), 3)
        self.assertEqual(len(wrong("endpoints", ep(
            "openconnect", server="https://192.0.2.1",
            server_port=443, listen_port=1194), EP)), 2)

    def test_legal_fields_stay_silent(self):
        self.assertEqual(wrong("endpoints", ep(
            "wireguard", address=["10.0.0.2/32"], private_key=KEY,
            listen_port=51820, mtu=1400, detour="direct",
            domain_resolver="dns", connect_timeout="5s",
            peers=[{"public_key": KEY,
                    "allowed_ips": ["0.0.0.0/0"]}]), EP), {})
        self.assertEqual(wrong("endpoints", ep(
            "tailscale", state_directory="/tmp/x", auth_key="k",
            listen_port=41641, udp_timeout="5m",
            detour="direct"), EP), {})
        self.assertEqual(wrong("endpoints", ep(
            "openvpn-server", listen="127.0.0.1", listen_port=1194,
            address=["10.8.0.1/24"], users=[{"username": "u"}],
            push={"routes": ["192.168.1.0/24"]}, max_clients=10,
            detour="direct", routing_mark=1), EP), {})
        self.assertEqual(wrong("endpoints", ep(
            "openconnect", server="https://192.0.2.1",
            flavor="anyconnect", username="u",
            token={"mode": "totp", "secret": "s"}), EP), {})

    def test_empty_elided_beta_and_unknown_silent(self):
        self.assertEqual(wrong("endpoints", ep(
            "tailscale", state_directory="/tmp/x",
            private_key=[], peers={}), EP), {})
        for value in (False, None, "", 0):
            self.assertEqual(len(wrong("endpoints", ep(
                "tailscale", state_directory="/tmp/x",
                private_key=value), EP)), 1, value)
        self.assertEqual(wrong("endpoints", ep(
            "ikev2-client", private_key=KEY), EP), {})
        # Newer-docs names unknown on every stable type: not
        # guessed, stays silent.
        self.assertEqual(wrong("endpoints", ep(
            "openvpn-server", listen="127.0.0.1", listen_port=1194,
            address=["10.8.0.1/24"],
            remote_address="192.0.2.2"), EP), {})


class ServiceWrongTypeTest(unittest.TestCase):
    def test_listen_fields_on_oom_killer(self):
        got = wrong("services", svc(
            "oom-killer", listen="127.0.0.1", listen_port=9090,
            secret="x", detour="direct", udp_timeout="5m"), SVC)
        self.assertEqual(len(got), 5)
        self.assertTrue(all(v == "error" for v in got.values()))

    def test_type_specific_fields(self):
        self.assertEqual(len(wrong("services", svc(
            "api", listen="127.0.0.1", listen_port=9090,
            secret="x", memory_limit="1GB",
            devices=[{"bus_id": "1-1"}],
            config_path="/tmp/x.json"), SVC)), 3)
        self.assertEqual(len(wrong("services", svc(
            "usbip-client", server="192.0.2.1", server_port=3240,
            listen="127.0.0.1", listen_port=3240,
            provider="default"), SVC)), 3)
        self.assertEqual(len(wrong("services", svc(
            "resolved", listen="127.0.0.1", listen_port=53,
            tls={"enabled": True}, secret="x"), SVC)), 2)
        self.assertEqual(len(wrong("services", svc(
            "derp", listen="127.0.0.1", listen_port=8443,
            config_path="/tmp/x.json", dashboard={"enabled": True},
            servers={"/": "in"}), SVC)), 2)

    def test_legal_fields_stay_silent(self):
        self.assertEqual(wrong("services", svc(
            "api", listen="127.0.0.1", listen_port=9090,
            secret="x", dashboard={"enabled": True},
            access_control_allow_origin=["https://example.com"],
            tls={"enabled": True}, detour="direct"), SVC), {})
        self.assertEqual(wrong("services", svc(
            "oom-killer", memory_limit="1GB",
            safety_margin="100MB", min_interval="1s",
            max_interval="10s"), SVC), {})
        self.assertEqual(wrong("services", svc(
            "usbip-client", server="192.0.2.1", server_port=3240,
            devices=[{"bus_id": "1-1"}], detour="direct",
            domain_resolver="dns", connect_timeout="5s"), SVC), {})
        self.assertEqual(wrong("services", svc(
            "hysteria-realm", listen="127.0.0.1", listen_port=8444,
            users=[{"name": "u", "token": "t"}],
            idle_timeout="30s", max_concurrent_streams=100,
            tls={"enabled": True}), SVC), {})

    def test_empty_elided_removed_silent(self):
        self.assertEqual(wrong("services", svc(
            "oom-killer", listen=[], secret={}), SVC), {})
        for value in (False, None, "", 0):
            self.assertEqual(len(wrong("services", svc(
                "oom-killer", listen=value), SVC)), 1, value)
        self.assertEqual(wrong("services", svc(
            "ccm", listen="127.0.0.1"), SVC), {})

    def test_registered_error(self):
        self.assertEqual(SEVERITIES[EP], "error")
        self.assertEqual(SEVERITIES[SVC], "error")


if __name__ == "__main__":
    unittest.main()
