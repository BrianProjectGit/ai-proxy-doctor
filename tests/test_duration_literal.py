"""Duration literal grammar vs official kernels (v0.66.0).

Measured 2026-12-21 with placeholder configs:
- sing-box 1.14.10 `check` (urltest interval, rule-set
  update_interval, ntp interval, dial connect_timeout): Go
  duration grammar plus a `d` unit (compound `1d12h` loads);
  `.5s`, `5.s`, `+5s`, `-5s`, `0`, `1m30s`, `1us` load;
  `30S`, ` 30s `, `90`, `1w`, `` and bare JSON numbers reject.
- Xray 26.11.9 `run -test` (observatory probeInterval,
  burstObservatory pingConfig interval): pure Go grammar, no
  `d`; same accept/reject shape otherwise, numbers reject.

Before v0.66.0 the doctor errored on kernel-valid `.5s`/`5.s`/
`+5s`/`1m30s`(xray)/`1us`(xray), and was silent on kernel-
rejected `30S`, ` 30s ` and bare numbers (sing-box/xray).
"""
import unittest

from ai_proxy_doctor.checks import audit_config


def _codes(findings):
    return {f.code for f in findings}


def _singbox_interval(value):
    cfg = {"outbounds": [
        {"type": "direct", "tag": "d"},
        {"type": "urltest", "tag": "u", "outbounds": ["d"],
         "url": "https://example.com", "interval": value}]}
    return _codes(audit_config(cfg))


def _xray_interval(value):
    cfg = {"observatory": {"subjectSelector": ["a"],
                           "probeURL": "https://example.com",
                           "probeInterval": value},
           "outbounds": [{"protocol": "freedom", "tag": "a"}]}
    return _codes(audit_config(cfg, core="xray"))


class SingboxDurationTest(unittest.TestCase):
    def test_kernel_valid_forms_not_invalid(self):
        for value in ("30s", "1m30s", "1d", "1d12h", ".5s", "5.s",
                      "+5s", "300ms", "1us", "1µs", "1ns", "1.5m"):
            with self.subTest(value=value):
                self.assertNotIn("outbound/urltest-interval-invalid",
                                 _singbox_interval(value))

    def test_kernel_rejected_forms_invalid(self):
        for value in ("30S", " 30s ", "90", "1w", "1y", "", "5 s",
                      "1m30", "1.5.2s", 30, 1.5,
                      "999999999999999999999h"):
            with self.subTest(value=value):
                self.assertIn("outbound/urltest-interval-invalid",
                              _singbox_interval(value))

    def test_nonpositive_still_invalid_semantically(self):
        # Loads in the kernel, but a non-positive probe interval
        # cannot work; the existing <= 0 rule keeps flagging it.
        for value in ("0", "0s", "-5s", "-0"):
            with self.subTest(value=value):
                self.assertIn("outbound/urltest-interval-invalid",
                              _singbox_interval(value))


class XrayDurationTest(unittest.TestCase):
    def test_kernel_valid_forms_not_invalid(self):
        for value in ("30s", "1m30s", ".5s", "5.s", "+5s", "-5s",
                      "0", "300ms", "1us", "1ns"):
            with self.subTest(value=value):
                self.assertNotIn(
                    "xray/observatory-probe-interval-invalid",
                    _xray_interval(value))

    def test_kernel_rejected_forms_invalid(self):
        for value in ("1d", "30S", " 30s ", "90", "1w", "", 30, 0):
            with self.subTest(value=value):
                self.assertIn(
                    "xray/observatory-probe-interval-invalid",
                    _xray_interval(value))


if __name__ == "__main__":
    unittest.main()
