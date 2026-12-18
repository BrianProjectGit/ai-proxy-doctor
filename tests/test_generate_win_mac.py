"""Windows/macOS generation: TUN full capture + platform fields.

Field finding 2026-12-18: windows/macos used to collapse into the
desktop mixed-inbound template, so generated configs had no TUN and
Win/mac outputs were byte-identical despite different platform
requirements (Windows strict-route WFP DNS guard, macOS utun names).
"""
import unittest

from ai_proxy_doctor.clients import audit_client
from ai_proxy_doctor.generate import generate_and_verify, parse_link

LINK = ("vless://00000000-0000-4000-8000-000000000001@example.com:443"
        "?encryption=none&flow=xtls-rprx-vision&security=reality"
        "&sni=www.example.com&fp=chrome"
        "&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "&sid=0123456789abcdef&type=tcp#placeholder")


def gen(core, platform):
    return generate_and_verify([parse_link(LINK)], core=core,
                               profile="split", platform=platform)


class WinMacGeneration(unittest.TestCase):
    def test_mihomo_windows_tun_strict(self):
        text, findings = gen("mihomo", "windows")
        self.assertIn("tun:", text)
        self.assertIn("strict-route: true", text)
        self.assertIn("fake-ip-range6: \"2001:2::1/64\"", text)
        self.assertIn("disable-qtype-65=true", text)
        self.assertIn("geox-url:", text)
        self.assertFalse([f for f in findings
                          if f.code == "client/desktop-no-tun"])

    def test_mihomo_macos_utun(self):
        text, _ = gen("mihomo", "macos")
        self.assertIn("device: utun123", text)
        self.assertNotIn("strict-route: true", text)

    def test_singbox_windows_tun_strict(self):
        text, _ = gen("sing-box", "windows")
        self.assertIn('"type": "tun"', text)
        self.assertIn('"strict_route": true', text)
        self.assertIn("cdn.jsdelivr.net", text)

    def test_singbox_macos_tun_no_strict(self):
        text, _ = gen("sing-box", "macos")
        self.assertIn('"type": "tun"', text)
        self.assertNotIn('"strict_route": true', text)

    def test_win_mac_differ(self):
        for core in ("mihomo", "sing-box"):
            win, _ = gen(core, "windows")
            mac, _ = gen(core, "macos")
            self.assertNotEqual(win, mac, core)


class WinMacClientChecks(unittest.TestCase):
    def codes(self, cfg, core, plat):
        return {f.code for f in audit_client(cfg, core, plat)}

    def test_windows_singbox_no_strict_warns(self):
        cfg = {"inbounds": [{"type": "tun", "auto_route": True}]}
        self.assertIn("client/windows-tun-no-strict-route",
                      self.codes(cfg, "sing-box", "windows"))
        cfg["inbounds"][0]["strict_route"] = True
        self.assertNotIn("client/windows-tun-no-strict-route",
                         self.codes(cfg, "sing-box", "windows"))

    def test_windows_mihomo_no_strict_warns(self):
        cfg = {"tun": {"enable": True, "auto-route": True}}
        self.assertIn("client/windows-tun-no-strict-route",
                      self.codes(cfg, "mihomo", "windows"))

    def test_macos_device_name(self):
        cfg = {"tun": {"enable": True, "device": "Mihomo"}}
        self.assertIn("client/macos-tun-device-name",
                      self.codes(cfg, "mihomo", "macos"))
        cfg["tun"]["device"] = "utun123"
        self.assertNotIn("client/macos-tun-device-name",
                         self.codes(cfg, "mihomo", "macos"))


if __name__ == "__main__":
    unittest.main()
