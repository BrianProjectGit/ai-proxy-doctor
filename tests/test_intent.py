"""Intent layer v1: rule-derived profile, trade-offs, leak guard."""

import unittest

from ai_proxy_doctor.generate import generate_and_verify, parse_link
from ai_proxy_doctor.intent import Intent, IntentError, resolve_intent

LINK = ("vless://11111111-2222-3333-4444-555555555555@node.example.com"
        ":443?security=reality&pbk="
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd"
        "&sni=www.example.com&fp=chrome&flow=xtls-rprx-vision#node1")


class ResolveIntentTests(unittest.TestCase):
    def test_default_is_anti_leak_apple_direct(self):
        plan = resolve_intent(Intent())
        self.assertEqual(plan.profile, "anti-leak")
        self.assertTrue(plan.apple_direct)
        self.assertTrue(plan.hardened)

    def test_no_domestic_direct_is_robust(self):
        plan = resolve_intent(Intent(domestic_direct=False))
        self.assertEqual(plan.profile, "robust")

    def test_apple_via_proxy_trade_off(self):
        plan = resolve_intent(Intent(apple_via_proxy=True))
        self.assertFalse(plan.apple_direct)
        self.assertTrue(any(t.key == "apple" for t in plan.trade_offs))

    def test_video_call_surfaces_webrtc_trade_off_keeps_guards(self):
        plan = resolve_intent(Intent(use="video-call"))
        self.assertEqual(plan.profile, "anti-leak")
        self.assertTrue(any(t.key == "webrtc" for t in plan.trade_offs))

    def test_allow_webrtc_reduces_guards_with_warning(self):
        plan = resolve_intent(Intent(use="gaming", allow_webrtc=True))
        self.assertEqual(plan.profile, "split")
        self.assertFalse(plan.hardened)
        self.assertTrue(plan.warnings)

    def test_disable_guards_needs_acknowledgement(self):
        with self.assertRaises(IntentError):
            resolve_intent(Intent(disable_leak_guards=True))
        plan = resolve_intent(Intent(disable_leak_guards=True,
                                     acknowledge_leak_risk=True))
        self.assertEqual(plan.profile, "split")
        self.assertTrue(plan.warnings)

    def test_unknown_use_rejected(self):
        with self.assertRaises(IntentError):
            resolve_intent(Intent(use="streaming"))


class IntentGenerateTests(unittest.TestCase):
    def setUp(self):
        self.nodes = [parse_link(LINK)]

    def test_intent_combos_generate_zero_errors(self):
        for core in ("sing-box", "mihomo", "xray"):
            for intent in (Intent(), Intent(domestic_direct=False),
                           Intent(apple_via_proxy=True),
                           Intent(use="video-call", allow_webrtc=True)):
                plan = resolve_intent(intent)
                text, findings = generate_and_verify(
                    self.nodes, core, plan.profile, "ios",
                    apple_direct=plan.apple_direct)
                self.assertTrue(text)
                self.assertFalse(
                    [f for f in findings if f.severity.name == "ERROR"],
                    (core, intent))

    def test_apple_via_proxy_removes_apple_direct_rules(self):
        text, _ = generate_and_verify(
            self.nodes, "sing-box", "anti-leak", "ios",
            apple_direct=False)
        self.assertNotIn('"apple.com"', text)
        text2, _ = generate_and_verify(
            self.nodes, "sing-box", "anti-leak", "ios")
        self.assertIn('"apple.com"', text2)


if __name__ == "__main__":
    unittest.main()
