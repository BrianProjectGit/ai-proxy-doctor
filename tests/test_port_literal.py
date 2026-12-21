"""Port / port-range literal grammar vs official kernels (v0.67.0).

Measured 2026-12-21 with placeholder configs:
- sing-box 1.14.10 `check`: route/DNS rule `port_range` and
  `source_port_range` accept open-ended bounds (`:3000`, `4000:`,
  bare `:`), explicit 0 bounds and leading zeros; spaces, `+`,
  `-`, a missing colon, `:100:200` and bounds above 65535 reject
  at load. Rule `port` is a uint16 list (0 loads, 65536 and
  string entries reject). Hysteria `server_ports` entries must
  be range form: a single `"1000"` rejects at load, while
  `:2000` / `1000:` / `0:100` load.
- Xray 26.11.9 `run -test`: inbound/routing port specs reject
  leading-zero single ports (`"0443"`, `"00"`, also inside comma
  lists) but accept leading zeros in range bounds
  (`"00080-00100"`), empty comma segments (`"443,,80"`), 0 and
  `0-100`; bounds above 65535 reject.
- mihomo 1.19.35 `-t`: DST-PORT payloads and hysteria2 `ports`
  accept spaces around the hyphen (`1000 - 2000`) and empty
  slash segments (`443/`, `/443`); `+443` and open hyphen ends
  reject. mihomo loads 0 / reversed / above-65535 ports (load-
  lazy), so those stay semantic errors in the doctor.

Before v0.67.0 the doctor errored on kernel-valid sing-box
open-ended ranges, Xray empty comma segments and mihomo spaced
ranges, was silent on kernel-rejected sing-box spaced ranges,
single `server_ports` entries and Xray leading-zero ports, and
did not check DNS-rule port fields at all.
"""
import unittest

from ai_proxy_doctor.checks import audit_config


def _codes(findings):
    return {f.code for f in findings}


def _route(key, value):
    cfg = {"outbounds": [{"type": "direct", "tag": "d"}],
           "route": {"rules": [{key: value, "outbound": "d"}],
                     "final": "d"}}
    return _codes(audit_config(cfg))


def _dns(key, value):
    cfg = {"dns": {"servers": [{"type": "local", "tag": "l"}],
                   "rules": [{key: value, "server": "l"}],
                   "final": "l"},
           "outbounds": [{"type": "direct", "tag": "d"}]}
    return _codes(audit_config(cfg))


def _server_ports(value):
    cfg = {"outbounds": [{"type": "hysteria2", "tag": "h",
                          "server": "example.com",
                          "server_ports": value, "password": "x",
                          "tls": {"enabled": True,
                                  "server_name": "example.com"}}]}
    return _codes(audit_config(cfg))


def _xray_rule_port(value):
    cfg = {"inbounds": [{"port": 1080, "protocol": "socks",
                         "listen": "127.0.0.1"}],
           "outbounds": [{"protocol": "freedom", "tag": "d"}],
           "routing": {"rules": [{"type": "field", "port": value,
                                  "outboundTag": "d"}]}}
    return _codes(audit_config(cfg, core="xray"))


def _xray_inbound_port(value):
    cfg = {"inbounds": [{"port": value, "protocol": "socks",
                         "listen": "127.0.0.1"}],
           "outbounds": [{"protocol": "freedom", "tag": "d"}]}
    return _codes(audit_config(cfg, core="xray"))


def _mihomo_rule(rule):
    cfg = {"mixed-port": 7890, "mode": "rule",
           "rules": [rule, "MATCH,DIRECT"]}
    return _codes(audit_config(cfg, "mihomo"))


class SingboxPortRangeTest(unittest.TestCase):
    def test_kernel_valid_ranges_not_invalid(self):
        for key in ("port_range", "source_port_range"):
            for value in ("1000:2000", ":3000", "4000:", ":", ":0",
                          "0:100", "0:0", "0100:0200", "1:65535"):
                with self.subTest(key=key, value=value):
                    self.assertNotIn("route/port-range-invalid",
                                     _route(key, [value]))

    def test_kernel_rejected_ranges_invalid(self):
        for value in (" 100:200 ", "100 : 200", ":100:200", "+100:200",
                      "100-200", "100", "", "1:65536", "65536:65537",
                      "0x10:0x20", 100, True, None):
            with self.subTest(value=value):
                self.assertIn("route/port-range-invalid",
                              _route("port_range", [value]))

    def test_reversed_range_still_invalid_semantically(self):
        # Loads in the kernel but matches nothing; kept as error.
        self.assertIn("route/port-range-invalid",
                      _route("port_range", ["9000:8000"]))

    def test_rule_port_uint16(self):
        for value in (0, 80, 65535):
            with self.subTest(value=value):
                self.assertNotIn("route/port-invalid",
                                 _route("port", [value]))
        for value in (65536, -1, "443", True):
            with self.subTest(value=value):
                self.assertIn("route/port-invalid",
                              _route("port", [value]))


class SingboxDnsRulePortTest(unittest.TestCase):
    def test_dns_port_range_checked(self):
        self.assertNotIn("dns/port-range-invalid",
                         _dns("port_range", [":3000"]))
        self.assertNotIn("dns/port-range-invalid",
                         _dns("source_port_range", ["4000:"]))
        for value in ("garbage", " 100:200 ", "1:65536"):
            with self.subTest(value=value):
                self.assertIn("dns/port-range-invalid",
                              _dns("port_range", [value]))

    def test_dns_port_checked(self):
        self.assertNotIn("dns/port-invalid", _dns("port", [0, 443]))
        for value in (65536, "443"):
            with self.subTest(value=value):
                self.assertIn("dns/port-invalid", _dns("port", [value]))
                self.assertIn("dns/port-invalid",
                              _dns("source_port", [value]))


class SingboxServerPortsTest(unittest.TestCase):
    def test_kernel_valid_ranges_not_invalid(self):
        for value in ("1000:2000", ":2000", "1000:", ":", "0:100",
                      "01000:02000", "65535:65535"):
            with self.subTest(value=value):
                self.assertNotIn("outbound/server-ports-invalid",
                                 _server_ports([value]))

    def test_kernel_rejected_forms_invalid(self):
        # Single ports, spaces, comma lists and >65535 all reject
        # at kernel load.
        for value in ("1000", "0", "65536", " 1000:2000 ",
                      "1000:2000 ", "1000,2000", "1000-2000",
                      "1000:65536", "+1000", 1000):
            with self.subTest(value=value):
                self.assertIn("outbound/server-ports-invalid",
                              _server_ports([value]))

    def test_reversed_range_still_invalid_semantically(self):
        self.assertIn("outbound/server-ports-invalid",
                      _server_ports(["2000:1000"]))


class XrayPortSpecTest(unittest.TestCase):
    def test_kernel_valid_specs_not_invalid(self):
        for value in ("443", "80,443", "1000-2000", "00080-00100",
                      "443,,80", "443,", ",443", "0", "0-100",
                      " 443 ", 443, 0):
            with self.subTest(value=value):
                self.assertNotIn("xray/routing-rule-port-invalid",
                                 _xray_rule_port(value))

    def test_kernel_rejected_specs_invalid(self):
        for value in ("0443", "00", "08", "443,0443", "65536",
                      "1-65536", "+443", "443-", "-443"):
            with self.subTest(value=value):
                self.assertIn("xray/routing-rule-port-invalid",
                              _xray_rule_port(value))

    def test_inbound_leading_zero_invalid(self):
        self.assertIn("xray/inbound-port-spec-invalid",
                      _xray_inbound_port("01080"))
        self.assertNotIn("xray/inbound-port-spec-invalid",
                         _xray_inbound_port("01080-02000"))
        self.assertNotIn("xray/inbound-port-spec-invalid",
                         _xray_inbound_port("1080,1081"))

    def test_reversed_range_still_invalid_semantically(self):
        self.assertIn("xray/routing-rule-port-invalid",
                      _xray_rule_port("2000-1000"))


class MihomoPortRangeTest(unittest.TestCase):
    def test_kernel_valid_payloads_not_invalid(self):
        for payload in ("443", "80/443", "1000-2000", "1000 - 2000",
                        "443/", "/443", "0443"):
            with self.subTest(payload=payload):
                self.assertNotIn(
                    "mihomo/rule-port-invalid",
                    _mihomo_rule(f"DST-PORT,{payload},DIRECT"))

    def test_kernel_rejected_payloads_invalid(self):
        for payload in ("+443", "443-", "-443"):
            with self.subTest(payload=payload):
                self.assertIn(
                    "mihomo/rule-port-invalid",
                    _mihomo_rule(f"DST-PORT,{payload},DIRECT"))

    def test_load_lazy_semantics_kept(self):
        # mihomo -t loads these; they can never match a real port,
        # so the doctor keeps flagging them.
        for payload in ("0", "65536", "2000-1000"):
            with self.subTest(payload=payload):
                self.assertIn(
                    "mihomo/rule-port-invalid",
                    _mihomo_rule(f"DST-PORT,{payload},DIRECT"))


if __name__ == "__main__":
    unittest.main()
