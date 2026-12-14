"""Guide cross-platform leakage filter (audit 2026-12-15: 30/99)."""
import unittest

from ai_proxy_doctor.clients import CLIENTS, client_guidance, render_guide

IOS_KEYS = {"enforce-routes", "include-all-networks", "exclude-apns",
            "exclude-local", "on-demand"}
ANDROID_KEYS = {"android-per-app", "android-per-app-generic",
                "flclash-per-app", "neko-per-app"}
DESKTOP_KEYS = {"desktop-tun", "desktop-override"}
ROUTER_KEYS = {"router-access-control", "router-dns-control",
               "router-transparent-mode"}


class GuidePlatformFilterTest(unittest.TestCase):
    def test_all_99_combos_no_cross_platform_settings(self):
        combos = 0
        for client in CLIENTS.values():
            for plat in client.platforms:
                combos += 1
                keys = {g["key"] for g in
                        client_guidance(plat, client.name)}
                if plat not in ("ios", "macos"):
                    self.assertFalse(keys & IOS_KEYS,
                                     f"{client.name}/{plat}: {keys & IOS_KEYS}")
                if plat != "android":
                    self.assertFalse(keys & ANDROID_KEYS,
                                     f"{client.name}/{plat}")
                if plat not in ("windows", "macos", "linux"):
                    self.assertFalse(keys & DESKTOP_KEYS,
                                     f"{client.name}/{plat}")
                if plat != "router":
                    self.assertFalse(keys & ROUTER_KEYS,
                                     f"{client.name}/{plat}")
        self.assertEqual(combos, 99)

    def test_troubleshooting_filtered(self):
        for plat in ("windows", "android", "linux", "router"):
            guide = render_guide(None, "sing-box", plat, None, "en")
            self.assertNotIn("APNs", guide, plat)
            self.assertNotIn("enforceRoutes", guide, plat)
        ios = render_guide(None, "sing-box", "ios", "sing-box-mt", "en")
        self.assertIn("APNs", ios)

    def test_mismatched_pair_warns(self):
        guide = render_guide(None, "xray", "ios", "v2rayn", "en")
        self.assertIn("does not run on ios", guide)
        self.assertNotIn("Enforce Routes", guide)


if __name__ == "__main__":
    unittest.main()
