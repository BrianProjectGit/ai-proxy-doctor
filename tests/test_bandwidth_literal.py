"""Bandwidth literal grammar vs official kernels (v0.68.0).

Measured 2026-12-21 with placeholder configs:
- sing-box 1.14.10 `check`, hysteria (v1) outbound/inbound
  `up`/`down`: a bare JSON integer is bytes/sec; a string is an
  integer plus a unit. Units are decimal (K=1000 B/s, Kbps=125
  B/s, KiB=1024 B/s) with a case-sensitive suffix ("Mbps",
  "MBps", "mb", "100M", "100 Pbps" load; "mbps", "kBps",
  "100 bps" reject at decode), as do decimals ("100.5 Mbps"),
  signs, leading space, empty string and uint64 overflow.
  Trailing space and inner tabs load. The outbound refuses an
  effective speed below 16384 B/s ("invalid upload speed",
  boundary measured) and zero/absent ("missing upload speed");
  either form may supply the speed (`up="0 Mbps"` with
  `up_mbps=100` loads, and vice versa). The inbound has no
  minimum but still requires a non-zero speed per direction,
  and its bandwidth fields were not checked at all before.
  Hysteria2 inbound `up_mbps`/`down_mbps` reject float/string
  at decode; 0 loads (BBR), negative loads but stays a semantic
  error, mirroring the outbound.
- mihomo 1.19.35 `-t` loads every hysteria2 `up` form tried
  (load-lazy, parsed at dial), so its bandwidth format stays a
  warning; the unit table now also accepts p/e and KiB-style
  units instead of warning on them.

Before v0.68.0 the doctor errored on kernel-valid "100M",
"100 Mb", "100 Pbps" and bare-integer speeds, was silent on
kernel-rejected "100.5 Mbps", "100 bps", " 100 Mbps", zero and
sub-minimum speeds, and did not check inbound bandwidth.
"""
import unittest

from ai_proxy_doctor.checks import audit_config

TLS = {"enabled": True, "server_name": "example.com"}


def _codes(findings):
    return {f.code for f in findings}


def _hy1_out(**kw):
    ob = {"type": "hysteria", "tag": "o", "server": "example.com",
          "server_port": 443, "tls": TLS, "down": "100 Mbps"}
    ob.update(kw)
    return _codes(audit_config({"outbounds": [ob]}))


def _hy1_in(**kw):
    ib = {"type": "hysteria", "tag": "i", "listen": "127.0.0.1",
          "listen_port": 8443, "tls": TLS,
          "users": [{"auth_str": "x"}], "down": "100 Mbps"}
    ib.update(kw)
    return _codes(audit_config({"inbounds": [ib]}))


class SingboxHysteriaBandwidthTest(unittest.TestCase):
    def test_kernel_valid_forms_not_invalid(self):
        for value in ("100 Mbps", "100Mbps", "100 MBps", "100 Mb",
                      "100 M", "100M", "100m",
                      "10000 Kbps", "100 Gbps", "100 Tbps",
                      "100 Pbps", "100 Ebps", "100000 Bps",
                      "16 KiB", "100  Mbps", "100\tMbps",
                      "100 Mbps ", "0100 Mbps", 16384, 100000,
                      "18446744073709551615 Bps"):
            with self.subTest(value=value):
                self.assertNotIn(
                    "outbound/hysteria-bandwidth-invalid",
                    _hy1_out(up=value))

    def test_kernel_rejected_forms_invalid(self):
        for value in ("100 mbps", "100 MBPS", "100 bps",
                      "100 kbps", "100 kBps", "100.5 Mbps",
                      ".5 Mbps", "5. Mbps", "+100 Mbps",
                      " 100 Mbps", "-100 Mbps", "100", "1e2 Mbps",
                      "100 mb/s", "", "fast", 100.5, True,
                      "18446744073709551616 Bps"):
            with self.subTest(value=value):
                self.assertIn(
                    "outbound/hysteria-bandwidth-invalid",
                    _hy1_out(up=value))

    def test_zero_and_sub_minimum_invalid(self):
        # Kernel: zero is "missing", below 16384 B/s is "invalid".
        for value in ("0 Mbps", 0, 16383, "100 Bps", "100 Kbps",
                      "16 KBps", "131 Kbps", "15 KiB"):
            with self.subTest(value=value):
                self.assertIn(
                    "outbound/hysteria-bandwidth-invalid",
                    _hy1_out(up=value))

    def test_either_form_supplies_speed(self):
        self.assertNotIn("outbound/hysteria-bandwidth-invalid",
                         _hy1_out(up="0 Mbps", up_mbps=100))
        self.assertNotIn("outbound/hysteria-bandwidth-invalid",
                         _hy1_out(up="100 Mbps", up_mbps=0))
        self.assertNotIn("outbound/hysteria-bandwidth-invalid",
                         _hy1_out(up_mbps=1))
        self.assertIn("outbound/hysteria-bandwidth-invalid",
                      _hy1_out(up_mbps=0))
        self.assertIn("outbound/hysteria-bandwidth-invalid",
                      _hy1_out(up_mbps="100"))
        self.assertIn("outbound/hysteria-bandwidth-required",
                      _hy1_out())

    def test_negative_stays_semantic_error(self):
        # Loads in the kernel (wraps); meaningless as a speed.
        self.assertIn("outbound/hysteria-bandwidth-invalid",
                      _hy1_out(up=-5))
        self.assertIn("outbound/hysteria-bandwidth-invalid",
                      _hy1_out(up_mbps=-1))


class SingboxInboundBandwidthTest(unittest.TestCase):
    def test_hysteria_inbound_checked(self):
        self.assertNotIn("inbound/hysteria-bandwidth-invalid",
                         _hy1_in(up="100M"))
        self.assertNotIn("inbound/hysteria-bandwidth-invalid",
                         _hy1_in(up=100))  # no inbound minimum
        for value in ("100.5 Mbps", "100 bps", "", "0 Mbps", 0):
            with self.subTest(value=value):
                self.assertIn("inbound/hysteria-bandwidth-invalid",
                              _hy1_in(up=value))
        self.assertIn("inbound/hysteria-bandwidth-required",
                      _hy1_in())

    def test_hysteria2_inbound_mbps_checked(self):
        def codes(**kw):
            ib = {"type": "hysteria2", "tag": "i",
                  "listen": "127.0.0.1", "listen_port": 8443,
                  "tls": TLS,
                  "users": [{"name": "u", "password": "pw"}]}
            ib.update(kw)
            return _codes(audit_config({"inbounds": [ib]}))
        self.assertNotIn("inbound/hysteria2-bandwidth-invalid",
                         codes(up_mbps=100, down_mbps=0))
        for value in ("100", 100.5, True, -1):
            with self.subTest(value=value):
                self.assertIn("inbound/hysteria2-bandwidth-invalid",
                              codes(up_mbps=value))


class MihomoBandwidthUnitsTest(unittest.TestCase):
    def test_p_e_kib_units_not_warned(self):
        for value in ("100 Pbps", "1 Ebps", "100 MiB", "100 Mbps"):
            cfg = {"mixed-port": 7890, "proxies": [{
                "name": "o", "type": "hysteria2",
                "server": "example.com", "port": 443,
                "password": "x", "up": value, "down": 100}],
                "rules": ["MATCH,o"]}
            with self.subTest(value=value):
                codes = _codes(audit_config(cfg, "mihomo"))
                self.assertFalse(
                    [c for c in codes if "bandwidth" in c], codes)


if __name__ == "__main__":
    unittest.main()
