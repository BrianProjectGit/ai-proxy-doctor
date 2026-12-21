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


class IntentSchemaTests(unittest.TestCase):
    def test_round_trip(self):
        from ai_proxy_doctor.intent import intent_to_dict, parse_intent
        for intent in (Intent(), Intent(use="gaming", allow_webrtc=True),
                       Intent(domestic_direct=False),
                       Intent(disable_leak_guards=True,
                              acknowledge_leak_risk=True)):
            self.assertEqual(parse_intent(intent_to_dict(intent)), intent)

    def test_unknown_field_rejected(self):
        from ai_proxy_doctor.intent import parse_intent
        with self.assertRaises(IntentError):
            parse_intent({"domestic_direkt": True})

    def test_wrong_types_not_coerced(self):
        from ai_proxy_doctor.intent import parse_intent
        for bad in ({"domestic_direct": "true"}, {"domestic_direct": 1},
                    {"use": 3}, {"schema_version": "1"},
                    {"schema_version": True}):
            with self.assertRaises(IntentError, msg=str(bad)):
                parse_intent(bad)

    def test_unsupported_schema_version(self):
        from ai_proxy_doctor.intent import parse_intent
        with self.assertRaises(IntentError):
            parse_intent({"schema_version": 99})

    def test_non_object_rejected(self):
        from ai_proxy_doctor.intent import parse_intent
        for bad in ([], "general", None, 1):
            with self.assertRaises(IntentError):
                parse_intent(bad)

    def test_stale_acknowledgement_rejected(self):
        with self.assertRaises(IntentError):
            resolve_intent(Intent(acknowledge_leak_risk=True))

    def test_noop_flags_warn_instead_of_silent(self):
        plan = resolve_intent(Intent(domestic_direct=False,
                                     apple_via_proxy=True))
        self.assertTrue(any("no effect" in w for w in plan.warnings))
        plan = resolve_intent(Intent(allow_webrtc=True,
                                     disable_leak_guards=True,
                                     acknowledge_leak_risk=True))
        self.assertTrue(any("redundant" in w for w in plan.warnings))

    def test_cli_intent_json_and_conflict(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from ai_proxy_doctor.generate import generate_main
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = generate_main(["--from", LINK, "--core", "sing-box",
                                "--intent-json",
                                '{"use":"video-call",'
                                '"apple_via_proxy":true}'])
        self.assertEqual(rc, 0, err.getvalue())
        self.assertIn('"outbounds"', out.getvalue())
        with redirect_stdout(io.StringIO()), \
                redirect_stderr(io.StringIO()):
            rc = generate_main(["--from", LINK,
                                "--intent-json", "{}",
                                "--intent-use", "gaming"])
        self.assertEqual(rc, 2)
