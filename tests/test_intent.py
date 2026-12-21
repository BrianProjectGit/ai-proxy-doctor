"""Intent layer v1: rule-derived profile, trade-offs, leak guard."""

import unittest

from ai_proxy_doctor.generate import generate_and_verify, parse_link
from ai_proxy_doctor.intent import (Intent, IntentError, intent_to_dict,
                                    parse_intent, resolve_intent)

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


class ServerVersionSeverityTests(unittest.TestCase):
    MIHOMO = {"proxies": [{"name": "n", "type": "vless",
                           "server": "node.example.com", "port": 443,
                           "uuid": "11111111-2222-3333-4444-"
                                   "555555555555",
                           "tls": True, "servername": "www.example.com",
                           "reality-opts": {
                               "public-key": "A" * 43,
                               "short-id": "abcd"}}],
              "rules": ["MATCH,DIRECT"]}

    def _sev(self, findings, code):
        return [f.severity.name for f in findings if f.code == code]

    def test_mlkem_warn_without_version_error_with_new_server(self):
        from ai_proxy_doctor.checks import audit_config
        base = audit_config(self.MIHOMO, core="mihomo")
        self.assertEqual(
            self._sev(base, "mihomo/reality-mlkem-not-enabled"),
            ["WARN"])
        new = audit_config(self.MIHOMO, core="mihomo",
                           server_version="26.11.9")
        self.assertEqual(
            self._sev(new, "mihomo/reality-mlkem-not-enabled"),
            ["ERROR"])
        old = audit_config(self.MIHOMO, core="mihomo",
                           server_version="26.9.7")
        self.assertEqual(
            self._sev(old, "mihomo/reality-mlkem-not-enabled"),
            ["WARN"])

    def test_intent_carries_server_version(self):
        from ai_proxy_doctor.intent import parse_intent
        intent = parse_intent({"server_version": "26.11.9"})
        self.assertEqual(resolve_intent(intent).server_version,
                         "26.11.9")
        with self.assertRaises(IntentError):
            parse_intent({"server_version": "latest"})
        with self.assertRaises(IntentError):
            resolve_intent(Intent(server_version="26.x"))

    def test_generate_fails_closed_when_node_lacks_mlkem(self):
        from ai_proxy_doctor.generate import AuditFailed
        nodes = [parse_link(LINK.replace(
            "flow=xtls-rprx-vision",
            "flow=xtls-rprx-vision&support-x25519mlkem768=false"))]
        with self.assertRaises(AuditFailed):
            generate_and_verify(nodes, "mihomo", "anti-leak", "windows",
                                server_version="26.11.9")
        # Same node, old/unknown server: warning only, emitted.
        text, _ = generate_and_verify(nodes, "mihomo", "anti-leak",
                                      "windows")
        self.assertTrue(text)


class PlatformClientIntentTests(unittest.TestCase):
    def test_client_implies_platform_and_guide(self):
        plan = resolve_intent(Intent(client="sing-box-mt"))
        self.assertEqual(plan.platform, "ios")
        self.assertTrue(plan.guide_required)

    def test_unknown_client_and_platform_mismatch(self):
        with self.assertRaises(IntentError):
            resolve_intent(Intent(client="no-such-client"))
        with self.assertRaises(IntentError):
            resolve_intent(Intent(platform="windows",
                                  client="sing-box-mt"))
        with self.assertRaises(IntentError):
            resolve_intent(Intent(platform="plan9"))

    def test_kb_stale_warning(self):
        plan = resolve_intent(Intent(client="sing-box-mt",
                                     client_version="99.0.0"))
        self.assertTrue(any("newer than the verified" in w
                            for w in plan.warnings))
        plan = resolve_intent(Intent(client="sing-box-mt",
                                     client_version="1.0.0"))
        self.assertFalse(any("newer than the verified" in w
                             for w in plan.warnings))

    def test_cli_conflict_and_guide_hint(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from ai_proxy_doctor.generate import generate_main
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = generate_main(["--from", LINK, "--core", "sing-box",
                                "--intent-client", "sing-box-mt"])
        self.assertEqual(rc, 0, err.getvalue())
        self.assertIn("guide required", err.getvalue())
        with redirect_stdout(io.StringIO()), \
                redirect_stderr(io.StringIO()):
            rc = generate_main(["--from", LINK, "--platform",
                                "windows", "--intent-client",
                                "sing-box-mt"])
        self.assertEqual(rc, 2)


class IntentDriftTests(unittest.TestCase):
    def setUp(self):
        self.nodes = [parse_link(LINK)]

    def test_generated_matches_declared_intent(self):
        from ai_proxy_doctor.generate import generate_config
        from ai_proxy_doctor.intent import audit_intent_drift
        for core, plat in (("sing-box", "ios"),
                           ("mihomo", "windows"),
                           ("xray", "desktop")):
            cfg = generate_config(self.nodes, core, "anti-leak", plat)
            self.assertEqual(
                audit_intent_drift(cfg, core, Intent()), [], core)

    def test_drift_detected_each_direction(self):
        from ai_proxy_doctor.generate import generate_config
        from ai_proxy_doctor.intent import audit_intent_drift
        cfg = generate_config(self.nodes, "sing-box", "anti-leak",
                              "ios")
        codes = [f.code for f in audit_intent_drift(
            cfg, "sing-box", Intent(domestic_direct=False))]
        self.assertIn("intent/domestic-direct-unexpected", codes)
        codes = [f.code for f in audit_intent_drift(
            cfg, "sing-box", Intent(apple_via_proxy=True))]
        self.assertIn("intent/apple-direct-mismatch", codes)
        codes = [f.code for f in audit_intent_drift(
            cfg, "sing-box", Intent(use="gaming",
                                    allow_webrtc=True))]
        self.assertIn("intent/webrtc-blocked", codes)
        bare = {"route": {"rules": [], "final": "proxy"}}
        codes = [f.code for f in audit_intent_drift(
            bare, "sing-box", Intent())]
        self.assertIn("intent/domestic-direct-missing", codes)
        self.assertIn("intent/leak-guards-missing", codes)

    def test_drift_codes_registered_bilingual(self):
        from ai_proxy_doctor.present import SEVERITIES, TITLES, ZH
        for code in ("intent/domestic-direct-missing",
                     "intent/domestic-direct-unexpected",
                     "intent/apple-direct-mismatch",
                     "intent/leak-guards-missing",
                     "intent/webrtc-blocked"):
            self.assertIn(code, TITLES)
            self.assertIn(code, ZH)
            self.assertEqual(SEVERITIES[code], "warn")


class TradeOffQATests(unittest.TestCase):
    def test_unresolved_webrtc_question(self):
        from ai_proxy_doctor.intent import questions_for_intent
        qs = questions_for_intent(Intent(use="video-call"))
        webrtc = [q for q in qs if q.key == "webrtc"]
        self.assertEqual(len(webrtc), 1)
        self.assertFalse(webrtc[0].resolved)
        qs = questions_for_intent(Intent(use="video-call",
                                         allow_webrtc=True))
        self.assertTrue([q for q in qs
                         if q.key == "webrtc"][0].resolved)
        self.assertEqual(
            [q.key for q in questions_for_intent(
                Intent(domestic_direct=False))], ["fail-closed"])

    def test_apply_answers_and_validation(self):
        from ai_proxy_doctor.intent import apply_answers
        intent = apply_answers(Intent(use="gaming"),
                               {"webrtc": "allow",
                                "apple": "proxy"})
        self.assertTrue(intent.allow_webrtc)
        self.assertTrue(intent.apple_via_proxy)
        with self.assertRaises(IntentError):
            apply_answers(Intent(), {"webrtc": "maybe"})
        with self.assertRaises(IntentError):
            apply_answers(Intent(), {"dns": "plain"})

    def test_acknowledgement_record_in_plan(self):
        plan = resolve_intent(Intent(disable_leak_guards=True,
                                     acknowledge_leak_risk=True))
        self.assertEqual([a["key"] for a in plan.acknowledgements],
                         ["leak-guards-off"])
        self.assertTrue(plan.to_dict()["acknowledgements"][0]
                        ["accepted"])
        plan = resolve_intent(Intent(use="gaming",
                                     allow_webrtc=True))
        self.assertEqual([a["key"] for a in plan.acknowledgements],
                         ["webrtc-allowed"])
        self.assertEqual(resolve_intent(Intent()).acknowledgements,
                         ())

    def test_intent_subcommand(self):
        import io, json
        from contextlib import redirect_stdout
        from ai_proxy_doctor.cli import main
        out = io.StringIO()
        with redirect_stdout(out):
            rc = main(["intent", "questions", "--intent-json",
                       '{"use":"video-call"}'])
        self.assertEqual(rc, 0)
        data = json.loads(out.getvalue())
        self.assertIn("webrtc", data["unresolved"])
        out = io.StringIO()
        with redirect_stdout(out):
            rc = main(["intent", "plan", "--intent-json",
                       '{"use":"gaming"}', "--answers",
                       '{"webrtc":"allow"}'])
        self.assertEqual(rc, 0)
        data = json.loads(out.getvalue())
        self.assertEqual(data["plan"]["profile"], "split")
        self.assertEqual(
            data["plan"]["acknowledgements"][0]["key"],
            "webrtc-allowed")


class NativeIntentGenerateTests(unittest.TestCase):
    """v0.41: intent mode covers native clients, honestly."""

    def setUp(self):
        self.nodes = [parse_link(LINK)]

    def test_native_intent_combos_zero_errors_no_warnings(self):
        from ai_proxy_doctor.intent import INTENT_CORES
        self.assertEqual(len(INTENT_CORES), 9)
        for core in INTENT_CORES[3:]:
            for intent in (Intent(), Intent(apple_via_proxy=True),
                           Intent(domestic_direct=False),
                           Intent(disable_leak_guards=True,
                                  acknowledge_leak_risk=True)):
                plan = resolve_intent(intent)
                text, findings = generate_and_verify(
                    self.nodes, core, plan.profile, "ios",
                    apple_direct=plan.apple_direct)
                self.assertTrue(text, core)
                self.assertFalse(
                    [f for f in findings
                     if f.severity.name in ("ERROR", "WARN")],
                    (core, intent,
                     [f.code for f in findings]))

    def test_hardened_native_rejects_quic_stun_split_does_not(self):
        markers = {
            "quantumultx": "udp_drop_list = QUIC, STUN",
            "surge": "PROTOCOL,QUIC,REJECT",
            "loon": "PROTOCOL,STUN,REJECT",
            "shadowrocket": "AND,((PROTOCOL,UDP),(DEST-PORT,443))",
            "stash": "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
            "egern": "dest_port",
        }
        for core, marker in markers.items():
            hardened, _ = generate_and_verify(
                self.nodes, core, "anti-leak", "ios")
            plain, _ = generate_and_verify(
                self.nodes, core, "split", "ios")
            self.assertIn(marker, hardened, core)
            if core != "egern":
                self.assertNotIn(marker, plain, core)
            self.assertNotEqual(hardened, plain, core)

    def test_apple_via_proxy_native_removes_direct_rules(self):
        for core in ("quantumultx", "surge", "loon",
                     "shadowrocket", "stash", "egern"):
            via, _ = generate_and_verify(
                self.nodes, core, "anti-leak", "ios",
                apple_direct=False)
            direct, _ = generate_and_verify(
                self.nodes, core, "anti-leak", "ios")
            self.assertIn("apple.com", direct, core)
            # No Apple *direct* rule remains (DNS real-ip hints may
            # stay: they do not route traffic direct).
            for line in via.splitlines():
                low = line.lower()
                if "apple" in low:
                    self.assertNotIn("direct", low, (core, line))

    def test_logical_rule_policy_parsed(self):
        from ai_proxy_doctor.native_clients import _parse_rule
        rtype, _value, policy, _opts = _parse_rule(
            "AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT")
        self.assertEqual((rtype, policy), ("AND", "REJECT"))


class IntentPresetTests(unittest.TestCase):
    """v0.42: named presets with provenance and evidence grades."""

    def test_presets_expand_with_provenance(self):
        from ai_proxy_doctor.intent import apply_preset
        intent, provenance, warnings = apply_preset("call-ready")
        self.assertEqual(intent.use, "video-call")
        self.assertTrue(intent.allow_webrtc)
        self.assertEqual(provenance["allow_webrtc"],
                         "preset:call-ready")
        self.assertEqual(provenance["domestic_direct"], "default")
        self.assertFalse(warnings)
        plan = resolve_intent(intent, provenance)
        self.assertEqual(plan.to_dict()["provenance"]["use"],
                         "preset:call-ready")
        self.assertTrue(plan.acknowledgements)

    def test_explicit_override_wins_and_warns(self):
        from ai_proxy_doctor.intent import apply_preset
        intent, provenance, warnings = apply_preset(
            "global-privacy", {"domestic_direct": True})
        self.assertTrue(intent.domestic_direct)
        self.assertEqual(provenance["domestic_direct"], "user")
        self.assertTrue(any("overrides preset" in w
                            for w in warnings))

    def test_unknown_preset_and_field_rejected(self):
        from ai_proxy_doctor.intent import apply_preset
        with self.assertRaises(IntentError):
            apply_preset("nope")
        with self.assertRaises(IntentError):
            apply_preset("gaming", {"bogus": True})
        with self.assertRaises(IntentError):
            apply_preset("gaming", {"use": "streaming"})

    def test_every_preset_generates_zero_errors_all_cores(self):
        from ai_proxy_doctor.intent import (INTENT_CORES,
                                            INTENT_PRESETS,
                                            apply_preset)
        nodes = [parse_link(LINK)]
        for name in INTENT_PRESETS:
            intent, provenance, _ = apply_preset(name)
            plan = resolve_intent(intent, provenance)
            for core in INTENT_CORES:
                _text, findings = generate_and_verify(
                    nodes, core, plan.profile, "ios",
                    apple_direct=plan.apple_direct)
                self.assertFalse(
                    [f for f in findings
                     if f.severity.name == "ERROR"], (name, core))

    def test_preset_cli(self):
        import contextlib
        import io
        import json
        from ai_proxy_doctor.intent import intent_main
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = intent_main(["presets"])
        self.assertEqual(rc, 0)
        data = json.loads(out.getvalue())
        self.assertEqual(len(data["presets"]), 5)
        self.assertTrue(all(p["evidence"]
                            for p in data["presets"]))


class IntentExplainDiffTests(unittest.TestCase):
    """v0.43: plain-language explain and consequence diff."""

    def test_explain_bilingual_and_unresolved(self):
        from ai_proxy_doctor.intent import explain_intent
        en = explain_intent(Intent(use="gaming"))
        self.assertTrue(any("unresolved trade-off" in line
                            for line in en))
        zh = explain_intent(Intent(apple_via_proxy=True), "zh")
        self.assertTrue(any("Apple 服务走代理" in line
                            for line in zh))

    def test_diff_flags_risk_increase(self):
        from ai_proxy_doctor.intent import diff_intents
        result = diff_intents(
            Intent(), Intent(allow_webrtc=True, use="video-call"))
        self.assertTrue(result["risk_increased"])
        self.assertEqual(result["profile_from"], "anti-leak")
        self.assertEqual(result["profile_to"], "split")
        webrtc = [c for c in result["changes"]
                  if c["field"] == "allow_webrtc"][0]
        self.assertEqual(webrtc["risk"], "increase")
        self.assertIn("暴露", webrtc["consequence_zh"])

    def test_diff_requires_acknowledgement_not_crash(self):
        from ai_proxy_doctor.intent import diff_intents
        result = diff_intents(
            Intent(), Intent(disable_leak_guards=True))
        self.assertTrue(result["requires_acknowledgement"])
        self.assertTrue(result["profile_to"].startswith("invalid"))

    def test_diff_identical_and_risk_decrease(self):
        from ai_proxy_doctor.intent import diff_intents
        same = diff_intents(Intent(), Intent())
        self.assertEqual(same["changes"], [])
        self.assertFalse(same["risk_increased"])
        down = diff_intents(Intent(allow_webrtc=True), Intent())
        self.assertFalse(down["risk_increased"])
        self.assertEqual(down["changes"][0]["risk"], "decrease")

    def test_explain_diff_cli(self):
        import contextlib
        import io
        from ai_proxy_doctor.intent import intent_main
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = intent_main(["explain", "--preset", "apple-push",
                              "--format", "text"])
        self.assertEqual(rc, 0)
        self.assertIn("Apple services via proxy", out.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = intent_main(
                ["diff", "--preset", "domestic-split",
                 "--against-preset", "global-privacy",
                 "--format", "text"])
        self.assertEqual(rc, 0)
        self.assertIn("anti-leak -> robust", out.getvalue())


class IntentSchemaAndFuzzTest(unittest.TestCase):
    def test_schema_matches_parser_and_published_file(self):
        import json
        from pathlib import Path
        from ai_proxy_doctor.intent import intent_json_schema
        schema = intent_json_schema()
        self.assertFalse(schema["additionalProperties"])
        published = json.loads(
            Path("docs/intent-schema.json").read_text(
                encoding="utf-8"))
        self.assertEqual(published, schema)
        # Every schema default must parse to that default.
        doc = {k: v["default"] for k, v in
               schema["properties"].items() if "default" in v}
        self.assertEqual(parse_intent(doc), Intent())

    def test_schema_cli(self):
        import contextlib
        import io
        import json
        from ai_proxy_doctor.intent import intent_main
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(intent_main(["schema"]), 0)
        self.assertEqual(json.loads(out.getvalue())["title"],
                         "ai-proxy-doctor intent document")

    def test_round_trip_all_boolean_combinations(self):
        import itertools
        for use in ("general", "gaming"):
            for bits in itertools.product((False, True), repeat=5):
                intent = Intent(
                    use=use, domestic_direct=bits[0],
                    apple_via_proxy=bits[1], allow_webrtc=bits[2],
                    disable_leak_guards=bits[3],
                    acknowledge_leak_risk=bits[4],
                    server_version="26.11.9", platform="ios")
                self.assertEqual(
                    parse_intent(intent_to_dict(intent)), intent)

    def test_fuzz_never_crashes_and_never_coerces(self):
        import random
        rng = random.Random(20261221)
        atoms = [None, True, False, 0, 1, 1.5, "", "true", "ios",
                 "general", [], {}, ["x"], {"a": 1}, -1, "26.11.9"]
        fields = ["schema_version", "use", "domestic_direct",
                  "apple_via_proxy", "allow_webrtc",
                  "disable_leak_guards", "acknowledge_leak_risk",
                  "server_version", "platform", "client",
                  "client_version", "typo_field"]
        for _ in range(3000):
            doc = {rng.choice(fields): rng.choice(atoms)
                   for _ in range(rng.randrange(0, 6))}
            try:
                intent = parse_intent(doc)
            except IntentError:
                continue
            # Anything accepted must round-trip exactly.
            self.assertEqual(
                parse_intent(intent_to_dict(intent)), intent)
        for junk in (None, 0, "x", [], [{}], 1.5, True):
            with self.assertRaises(IntentError):
                parse_intent(junk)


class FailClosedTest(unittest.TestCase):
    def test_default_fail_closed_and_question(self):
        from ai_proxy_doctor.intent import questions_for_intent
        self.assertTrue(Intent().fail_closed)
        plan = resolve_intent(Intent())
        self.assertTrue(plan.fail_closed)
        q = [q for q in questions_for_intent(Intent())
             if q.key == "fail-closed"][0]
        self.assertTrue(q.resolved)
        self.assertEqual(q.current, "fail-closed")

    def test_answers_and_diff_risk(self):
        from ai_proxy_doctor.intent import apply_answers, diff_intents
        intent = apply_answers(Intent(),
                               {"fail-closed": "fallback-direct"})
        self.assertFalse(intent.fail_closed)
        result = diff_intents(Intent(), intent)
        self.assertTrue(result["risk_increased"])
        change = [c for c in result["changes"]
                  if c["field"] == "fail_closed"][0]
        self.assertEqual(change["risk"], "increase")

    def test_drift_direct_fallback(self):
        from ai_proxy_doctor.intent import audit_intent_drift
        config = {"proxy-groups": [{"name": "PROXY",
                                    "type": "select",
                                    "proxies": ["node", "DIRECT"]}],
                  "rules": ["GEOSITE,cn,DIRECT", "MATCH,PROXY"]}
        codes = [f.code for f in audit_intent_drift(
            config, "mihomo", Intent())]
        self.assertIn("intent/direct-fallback-present", codes)
        codes = [f.code for f in audit_intent_drift(
            config, "mihomo", Intent(fail_closed=False))]
        self.assertNotIn("intent/direct-fallback-present", codes)

    def test_mihomo_generation_fail_closed(self):
        from ai_proxy_doctor.generate import parse_link
        nodes = [parse_link(LINK)]
        text, findings = generate_and_verify(
            nodes, core="mihomo", profile="anti-leak",
            fail_closed=True)
        self.assertNotIn("- DIRECT\nrules:", text)
        group_section = text.split("proxy-groups:")[1].split(
            "rules:")[0]
        self.assertNotIn("DIRECT", group_section)
        text, _ = generate_and_verify(
            nodes, core="mihomo", profile="anti-leak",
            fail_closed=False)
        group_section = text.split("proxy-groups:")[1].split(
            "rules:")[0]
        self.assertIn("DIRECT", group_section)


class FakeIpFilterStunTest(unittest.TestCase):
    def test_stun_exemption_flagged_info(self):
        from ai_proxy_doctor import audit_config
        cfg = {"mixed-port": 7890,
               "dns": {"enable": True, "enhanced-mode": "fake-ip",
                       "fake-ip-range": "198.18.0.1/16",
                       "fake-ip-filter": ["*.lan", "stun.*.*",
                                          "+.stun.example.com"],
                       "nameserver": ["https://dns.example.com/dns-query#PROXY"]},
               "proxies": [{"name": "n", "type": "ss",
                            "server": "example.com", "port": 8388,
                            "cipher": "aes-256-gcm",
                            "password": "dummy-password"}],
               "rules": ["MATCH,n"]}
        codes = {f.code: f for f in audit_config(cfg, core="mihomo")}
        self.assertIn("mihomo/fake-ip-filter-stun-exempt", codes)
        self.assertEqual(
            codes["mihomo/fake-ip-filter-stun-exempt"].severity.value,
            "info")
        cfg["dns"]["fake-ip-filter"] = ["*.lan", "ntp.*.*"]
        codes = {f.code for f in audit_config(cfg, core="mihomo")}
        self.assertNotIn("mihomo/fake-ip-filter-stun-exempt", codes)


class NativeDriftTest(unittest.TestCase):
    def test_generated_native_matches_intent(self):
        from ai_proxy_doctor.cli import parse_config_text
        from ai_proxy_doctor.intent import audit_intent_drift
        nodes = [parse_link(LINK)]
        for core in ("quantumultx", "surge", "loon",
                     "shadowrocket", "stash", "egern"):
            text, _ = generate_and_verify(
                nodes, core=core, profile="anti-leak")
            cfg, err, resolved = parse_config_text(text, core)
            self.assertIsNone(err, core)
            self.assertEqual(
                audit_intent_drift(cfg, resolved, Intent()), [],
                core)
            codes = [f.code for f in audit_intent_drift(
                cfg, resolved, Intent(domestic_direct=False))]
            self.assertIn("intent/domestic-direct-unexpected",
                          codes, core)


class BrowserWebrtcGuideTest(unittest.TestCase):
    def test_desktop_guide_has_webrtc_ios_does_not(self):
        from ai_proxy_doctor.clients import render_guide
        for plat in ("windows", "macos", "linux"):
            guide = render_guide(None, "mihomo", plat, None, "en")
            self.assertIn("WebRTC host candidates", guide, plat)
            self.assertIn("disable non-proxied", guide, plat)
        guide = render_guide(None, "sing-box", "ios", None, "en")
        self.assertNotIn("WebRTC host candidates", guide)


class FreedomFragmentNoiseTest(unittest.TestCase):
    def test_invalid_fragment_and_noise(self):
        from ai_proxy_doctor import audit_config
        cfg = {"inbounds": [{"port": 10808, "protocol": "socks",
                             "settings": {"udp": True}}],
               "outbounds": [{"protocol": "freedom", "tag": "direct",
                              "settings": {
                                  "fragment": {
                                      "packets": "bogus",
                                      "length": "0-0",
                                      "interval": "10-20"},
                                  "noises": [
                                      {"type": "hex",
                                       "packet": "zz"}]}}]}
        codes = {f.code for f in audit_config(cfg, core="xray")}
        self.assertIn("xray/freedom-fragment-packets-invalid", codes)
        self.assertIn(
            "xray/freedom-fragment-length-nonpositive", codes)
        self.assertIn("xray/freedom-noise-packet-invalid", codes)
        cfg["outbounds"][0]["settings"] = {
            "fragment": {"packets": "tlshello",
                         "length": "100-200",
                         "interval": "10-20"},
            "noises": [{"type": "rand", "packet": "50-150",
                        "delay": "10-16"}]}
        codes = {f.code for f in audit_config(cfg, core="xray")}
        self.assertFalse(
            [c for c in codes if "freedom-fragment" in c
             or "freedom-noise" in c])
