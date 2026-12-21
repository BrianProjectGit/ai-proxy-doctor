"""USB/IP + OOM-killer service internals (v0.53.0).

Semantics from the official service pages and the 1.14.10 JSON
schema; every error shape was A/B-tested against the official
sing-box 1.14.10 kernel check (rejected at startup), warn shapes
load but cannot work as written.  These tests pin the
false-positive side: coherent configs -- including a dynamic
provider with no devices, a client {} match (imports every
exported device), port 0 (the 3240 default) and oom size strings
in every accepted unit -- stay quiet.
"""
import unittest

from ai_proxy_doctor import Severity, audit_config


def codes(cfg):
    return {f.code for f in audit_config(cfg)
            if f.code.startswith(("service/", "dial/"))}


def svc(*services, **kw):
    cfg = {"outbounds": [{"type": "direct", "tag": "direct"}],
           "services": list(services)}
    cfg.update(kw)
    return cfg


SERVER = {"type": "usbip-server", "tag": "usb-out",
          "listen": "127.0.0.1", "listen_port": 3240,
          "devices": [{"bus_id": "1-1"}]}
CLIENT = {"type": "usbip-client", "tag": "usb-in",
          "server": "192.0.2.10", "server_port": 3240,
          "devices": [{"vendor_id": 3034, "product_id": 25783}]}
OOM = {"type": "oom-killer", "tag": "oom", "memory_limit": "50MB",
       "safety_margin": "5MB", "min_interval": "100ms",
       "max_interval": "10s"}


class ValidShapesStayQuietTest(unittest.TestCase):
    def assertQuiet(self, cfg):
        bad = [f for f in audit_config(cfg)
               if f.code.startswith(("service/", "dial/"))
               and f.severity in (Severity.ERROR, Severity.WARN)]
        self.assertEqual(bad, [])

    def test_server_default_provider(self):
        self.assertQuiet(svc(SERVER))

    def test_server_dynamic_provider_no_devices(self):
        self.assertQuiet(svc({"type": "usbip-server",
                              "provider": "dynamic",
                              "listen": "127.0.0.1"}))

    def test_server_match_by_serial_and_product_only(self):
        self.assertQuiet(svc({**SERVER, "devices": [
            {"serial": "ABC123"}, {"product_id": 4660}]}))

    def test_server_port_zero_is_default(self):
        self.assertQuiet(svc({**SERVER, "listen_port": 0}))

    def test_server_detour_to_defined_inbound(self):
        self.assertQuiet(svc(
            {**SERVER, "detour": "mixed-in"},
            inbounds=[{"type": "mixed", "tag": "mixed-in",
                       "listen": "127.0.0.1", "listen_port": 2080}]))

    def test_client_full_and_empty_match_imports_all(self):
        self.assertQuiet(svc(CLIENT))
        self.assertQuiet(svc({**CLIENT, "devices": [{}]}))
        self.assertQuiet(svc({**CLIENT, "devices": []}))
        self.assertQuiet(svc({"type": "usbip-client"}))

    def test_client_dialer_fields_valid(self):
        self.assertQuiet(svc({**CLIENT, "detour": "direct",
                              "network_strategy": "fallback",
                              "network_type": ["wifi"],
                              "fallback_delay": "300ms",
                              "connect_timeout": "5s"}))

    def test_oom_coherent_and_size_units(self):
        self.assertQuiet(svc(OOM))
        for limit in ("1GB", "50mb", "50 MB", "50M",
                      52428800, 0, "0MB"):
            with self.subTest(limit=limit):
                self.assertQuiet(svc({"type": "oom-killer",
                                      "memory_limit": limit}))

    def test_oom_bare_and_zero_intervals(self):
        self.assertQuiet(svc({"type": "oom-killer"}))
        self.assertQuiet(svc({"type": "oom-killer",
                              "min_interval": "0s",
                              "max_interval": "0s"}))


class ErrorShapesTest(unittest.TestCase):
    def test_server_provider_unknown(self):
        self.assertIn("service/usbip-server-provider-unknown",
                      codes(svc({**SERVER, "provider": "bogus"})))

    def test_server_dynamic_with_devices(self):
        self.assertIn(
            "service/usbip-server-dynamic-devices",
            codes(svc({"type": "usbip-server", "provider": "dynamic",
                       "devices": [{"bus_id": "1-1"}]})))

    def test_server_devices_required(self):
        for shape in ({"type": "usbip-server"},
                      {"type": "usbip-server", "provider": "default"},
                      {"type": "usbip-server", "devices": []}):
            with self.subTest(shape=shape):
                self.assertIn("service/usbip-server-devices-required",
                              codes(svc(shape)))

    def test_server_empty_match(self):
        for match in ({}, {"bus_id": ""}, {"vendor_id": 0},
                      {"serial": ""}):
            with self.subTest(match=match):
                self.assertIn(
                    "service/usbip-server-device-match-empty",
                    codes(svc({**SERVER, "devices": [match]})))

    def test_client_zeroed_match_but_not_empty_object(self):
        self.assertIn(
            "service/usbip-client-device-match-empty",
            codes(svc({**CLIENT, "devices": [{"vendor_id": 0}]})))
        self.assertNotIn(
            "service/usbip-client-device-match-empty",
            codes(svc({**CLIENT, "devices": [{}]})))

    def test_device_id_out_of_uint16(self):
        for shape in ({**SERVER, "devices": [{"vendor_id": 70000}]},
                      {**CLIENT, "devices": [{"product_id": -1}]}):
            with self.subTest(shape=shape):
                self.assertIn("service/usbip-device-id-invalid",
                              codes(svc(shape)))

    def test_ports_out_of_range(self):
        self.assertIn("service/usbip-server-listen-port-invalid",
                      codes(svc({**SERVER, "listen_port": 70000})))
        self.assertIn("service/usbip-client-server-port-invalid",
                      codes(svc({**CLIENT, "server_port": 70000})))

    def test_server_detour_undefined(self):
        self.assertIn("service/usbip-server-detour-undefined",
                      codes(svc({**SERVER, "detour": "nope"})))

    def test_client_dialer_reuse(self):
        found = codes(svc({**CLIENT, "detour": "nope",
                           "network_strategy": "bogus",
                           "network_type": "bogus"}))
        self.assertIn("dial/detour-undefined", found)
        self.assertIn("dial/network-strategy-unknown", found)
        self.assertIn("dial/network-type-unknown", found)

    def test_oom_size_format_rejected_by_kernel(self):
        for limit in ("bogus", "50", "50MiB", "1.5GB", "-50MB", 1.5):
            with self.subTest(limit=limit):
                self.assertIn(
                    "service/oom-killer-memory-limit-invalid",
                    codes(svc({"type": "oom-killer",
                               "memory_limit": limit})))
        self.assertIn(
            "service/oom-killer-safety-margin-invalid",
            codes(svc({"type": "oom-killer",
                       "safety_margin": "bogus"})))

    def test_oom_interval_shapes(self):
        for shape in ({"min_interval": "bogus"},
                      {"min_interval": "-5s"},
                      {"max_interval": 5}):
            with self.subTest(shape=shape):
                self.assertIn(
                    "service/oom-killer-interval-invalid",
                    codes(svc({"type": "oom-killer", **shape})))
        self.assertIn(
            "service/oom-killer-interval-order",
            codes(svc({"type": "oom-killer", "min_interval": "10s",
                       "max_interval": "1s"})))


class WarnShapesTest(unittest.TestCase):
    def test_server_exposed(self):
        self.assertIn("service/usbip-server-exposed",
                      codes(svc({**SERVER, "listen": "0.0.0.0"})))

    def test_oom_margin_exceeds_limit(self):
        self.assertIn(
            "service/oom-killer-margin-exceeds-limit",
            codes(svc({"type": "oom-killer", "memory_limit": "50MB",
                       "safety_margin": "60MB"})))

    def test_oom_tiny_limit(self):
        for limit in (1024, "512KB", -1):
            with self.subTest(limit=limit):
                self.assertIn(
                    "service/oom-killer-memory-limit-tiny",
                    codes(svc({"type": "oom-killer",
                               "memory_limit": limit})))

    def test_oom_duplicate(self):
        found = codes(svc(OOM, {**OOM, "tag": "oom-2"}))
        self.assertIn("service/oom-killer-duplicate", found)


if __name__ == "__main__":
    unittest.main()
