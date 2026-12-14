"""Tests for --format agent (AI-first P1) and agent-facing files."""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from ai_proxy_doctor import __version__
from ai_proxy_doctor.cli import AGENT_SCHEMA_VERSION, agent_payload, main
from ai_proxy_doctor.checks import Finding, Severity

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class AgentFormatTests(unittest.TestCase):
    def test_schema_fields_on_bad_config(self):
        code, out, _ = run_cli(
            ["--format", "agent", "--lang", "en",
             str(EXAMPLES / "bad-config.json")])
        self.assertEqual(code, 1)
        doc = json.loads(out)
        self.assertEqual(doc["schema_version"], AGENT_SCHEMA_VERSION)
        self.assertEqual(doc["tool"],
                         {"name": "ai-proxy-doctor", "version": __version__})
        self.assertIs(doc["ok"], False)
        self.assertIsInstance(doc["score"], int)
        for key in ("errors", "warnings", "info", "next_actions"):
            self.assertIn(key, doc["summary"])
        self.assertGreater(doc["summary"]["errors"], 0)
        for finding in doc["findings"]:
            self.assertEqual(
                set(finding),
                {"code", "severity", "path", "title", "problem", "fix",
                 "example", "docs_url", "evidence_grade"})
            self.assertIn(finding["severity"], ("error", "warn", "info"))
            self.assertTrue(finding["title"])
            self.assertTrue(finding["problem"])

    def test_next_actions_ordered_capped_deduped(self):
        _, out, _ = run_cli(
            ["--format", "agent", "--lang", "en",
             str(EXAMPLES / "bad-config.json")])
        actions = json.loads(out)["summary"]["next_actions"]
        self.assertLessEqual(len(actions), 10)
        self.assertEqual([a["priority"] for a in actions],
                         list(range(1, len(actions) + 1)))
        rank = {"error": 0, "warn": 1, "info": 2}
        ranks = [rank[a["severity"]] for a in actions]
        self.assertEqual(ranks, sorted(ranks))  # errors first
        keys = [(a["code"], a["path"]) for a in actions]
        self.assertEqual(len(keys), len(set(keys)))  # de-duplicated
        for action in actions:
            self.assertTrue(action["action"])

    def test_good_config_ok_exit_zero(self):
        code, out, _ = run_cli(
            ["--format", "agent", "--lang", "en",
             str(EXAMPLES / "good-config.json")])
        self.assertEqual(code, 0)
        doc = json.loads(out)
        self.assertIs(doc["ok"], True)
        self.assertEqual(doc["summary"]["errors"], 0)
        self.assertGreaterEqual(doc["score"], 90)

    def test_unreadable_config_still_parses_exit_two(self):
        code, out, _ = run_cli(
            ["--format", "agent", str(EXAMPLES / "does-not-exist.json")])
        self.assertEqual(code, 2)
        doc = json.loads(out)
        self.assertIs(doc["ok"], False)
        self.assertIn("error", doc)
        self.assertEqual(doc["findings"], [])
        self.assertEqual(doc["summary"]["next_actions"], [])

    def test_zh_localizes_values_not_keys(self):
        _, out, _ = run_cli(
            ["--format", "agent", "--lang", "zh", "--only",
             "dns/plaintext-via-direct", str(EXAMPLES / "bad-config.json")])
        doc = json.loads(out)
        finding = doc["findings"][0]
        self.assertEqual(finding["code"], "dns/plaintext-via-direct")
        self.assertIn("泄漏", finding["title"] + finding["problem"])
        self.assertIn("怎么改", "怎么改")  # labels stay out of JSON keys
        self.assertNotIn("问题", finding)  # keys are English

    def test_legacy_json_unchanged_shape(self):
        code, out, _ = run_cli(
            ["--json", str(EXAMPLES / "bad-config.json")])
        self.assertEqual(code, 1)
        doc = json.loads(out)
        self.assertNotIn("schema_version", doc)
        self.assertEqual(set(doc["summary"]),
                         {"errors", "warnings", "info"})
        self.assertIn("message", doc["findings"][0])
        self.assertIn("hint", doc["findings"][0])

    def test_exit_codes_match_text_and_json(self):
        for name in ("good-config.json", "bad-config.json",
                     "clash-mode-config.json", "dns-deep-config.json"):
            codes = set()
            for fmt in ([], ["--json"], ["--format", "agent"]):
                code, _, _ = run_cli(fmt + [str(EXAMPLES / name)])
                codes.add(code)
            self.assertEqual(len(codes), 1, name)

    def test_payload_pure_function(self):
        findings = [
            Finding(Severity.WARN, "dns/plaintext", "m", "dns.servers[0]",
                    hint="h", title="t", example="e"),
            Finding(Severity.ERROR, "dns/plaintext", "m", "dns.servers[0]",
                    hint="h2", title="t", example="e"),
            Finding(Severity.ERROR, "dns/plaintext", "m", "dns.servers[0]",
                    hint="dup", title="t", example="e"),
        ]
        doc = agent_payload("x.json", findings, ok=False)
        # error before warn; duplicate (code, path) collapsed in actions
        self.assertEqual(
            [(a["severity"], a["action"])
             for a in doc["summary"]["next_actions"]],
            [("error", "h2")])
        self.assertEqual(len(doc["findings"]), 3)  # findings keep all


class AgentFilesTests(unittest.TestCase):
    def test_agent_facing_files_exist(self):
        for rel in ("AGENTS.md", "llms.txt", "SKILL.md",
                    "docs/AI-FIRST-PLAN.md",
                    "docs/agent-output-schema.md",
                    "examples/agent-workflow.md"):
            self.assertTrue((ROOT / rel).is_file(), rel)

    def test_skill_frontmatter(self):
        text = (ROOT / "SKILL.md").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("---"))
        self.assertIn("name: ai-proxy-doctor", text)
        self.assertIn("description:", text)

    def test_agents_md_covers_loop_and_donts(self):
        text = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        for needle in ("--format agent", "next_actions", "5 iterations",
                       "Do not", "exit"):
            self.assertIn(needle, text)

    def test_readmes_repositioned_with_switcher(self):
        en = (ROOT / "README.md").read_text(encoding="utf-8")
        zh = (ROOT / "README.zh-CN.md").read_text(encoding="utf-8")
        self.assertIn("deterministic verifier for AI-generated", en)
        self.assertIn("For AI agents", en)
        self.assertIn("For humans", en)
        self.assertIn("README.zh-CN.md", en)  # language switcher
        self.assertIn("给 AI 生成的", zh)
        self.assertIn("给 AI agent", zh)
        self.assertIn("README.md", zh)


if __name__ == "__main__":
    unittest.main()
