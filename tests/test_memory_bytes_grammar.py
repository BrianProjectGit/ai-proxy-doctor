"""Byte-size (MemoryBytes) literal grammar (v0.69.0).

Kernel-measured against official sing-box 1.14.10 ``check`` with
placeholder configs, on TUIC outbound/inbound
``stream_receive_window`` / ``connection_receive_window`` and the
oom-killer ``memory_limit`` / ``safety_margin`` (same decoder):

- a bare JSON integer loads (0 = default/unset, negatives wrap);
- a string must be an integer plus a decimal unit, case-insensitive
  (``8MB``, ``8 MB``, ``8M``, ``8mb``, ``1PB``, ``1EB`` load;
  trailing space loads);
- bare numeric strings, decimals (``8.5MB``), binary units
  (``8MiB``), signs, a leading space and a numeric part past
  uint64 reject at decode.

The doctor previously accepted the rejected string forms on QUIC
windows while erroring on kernel-valid ``8M``/``1PB``/0, and
accepted a leading space / uint64 overflow on oom-killer sizes.
"""
import unittest

from ai_proxy_doctor import audit_config

UUID = "00000000-0000-4000-8000-000000000000"


def codes(cfg):
    return {f.code for f in audit_config(cfg)}


def tuic(**kw):
    ob = {"type": "tuic", "tag": "o", "server": "example.com",
          "server_port": 443, "uuid": UUID, "password": "x",
          "tls": {"enabled": True, "server_name": "example.com"}}
    ob.update(kw)
    return {"outbounds": [ob], "route": {"final": "o"}}


def oom(**kw):
    svc = {"type": "oom-killer", "tag": "oom"}
    svc.update(kw)
    return {"outbounds": [{"type": "direct", "tag": "direct"}],
            "services": [svc]}


class QuicWindowGrammarTest(unittest.TestCase):
    def test_kernel_valid_windows_stay_quiet(self):
        for value in (8388608, 0, "8MB", "8 MB", "8M", "8mb", "8B",
                      "8KB", "1PB", "1EB", "0MB", "8MB ", "08MB"):
            with self.subTest(value=value):
                self.assertNotIn(
                    "quic/window-invalid",
                    codes(tuic(stream_receive_window=value)))
                self.assertNotIn(
                    "quic/window-invalid",
                    codes(tuic(connection_receive_window=value)))

    def test_kernel_rejected_windows_error(self):
        for value in ("8388608", "8.5MB", "8MiB", "8KiB", "-8MB",
                      "+8MB", " 8MB", "1ZB", "8e6", 1.5, True,
                      "18446744073709551616B", 2 ** 63):
            with self.subTest(value=value):
                self.assertIn(
                    "quic/window-invalid",
                    codes(tuic(stream_receive_window=value)))

    def test_negative_window_is_semantic_error(self):
        # Loads in the kernel (wraps to a huge uint64) but can never
        # be the intended window.
        self.assertIn("quic/window-invalid",
                      codes(tuic(stream_receive_window=-1)))


class OomSizeGrammarTest(unittest.TestCase):
    def test_leading_space_and_overflow_reject(self):
        for limit in (" 50MB", "18446744073709551616B"):
            with self.subTest(limit=limit):
                self.assertIn(
                    "service/oom-killer-memory-limit-invalid",
                    codes(oom(memory_limit=limit)))
        self.assertIn(
            "service/oom-killer-safety-margin-invalid",
            codes(oom(safety_margin=" 5MB")))

    def test_kernel_valid_sizes_stay_quiet(self):
        for limit in ("50MB", "50M", "50mb", "50MB ", "1PB",
                      50_000_000):
            with self.subTest(limit=limit):
                self.assertNotIn(
                    "service/oom-killer-memory-limit-invalid",
                    codes(oom(memory_limit=limit)))


if __name__ == "__main__":
    unittest.main()
