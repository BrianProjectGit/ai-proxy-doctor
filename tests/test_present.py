import io
import json
import os
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from ai_proxy_doctor import audit_config
from ai_proxy_doctor.cli import main, resolve_lang
from ai_proxy_doctor.present import EXAMPLES, TITLES, ZH

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"
ESC = "\033["


def run(*argv, env=None):
    out = io.StringIO()
    base = {"LANG": "C", "LC_ALL": ""}
    base.update(env or {})
    with mock.patch.dict(os.environ, base, clear=False):
        if env is None or "NO_COLOR" not in env:
            os.environ.pop("NO_COLOR", None)
        with redirect_stdout(out):
            code = main(list(argv))
    return code, out.getvalue()


class PresentTest(unittest.TestCase):
    def test_registry_sizes(self):
        self.assertGreaterEqual(len(EXAMPLES), 30)
        self.assertGreaterEqual(len(ZH), 30)
        self.assertGreaterEqual(len(TITLES), 100)
        for snippet in EXAMPLES.values():
            self.assertLessEqual(len(snippet.splitlines()), 6)

    def test_findings_enriched(self):
        cfg = json.loads((EXAMPLES_DIR / "bad-config.json").read_text(encoding="utf-8"))
        findings = audit_config(cfg)
        self.assertTrue(all(f.title for f in findings))
        self.assertTrue(any(f.example for f in findings))
        self.assertTrue(all(f.hint for f in findings if f.code in EXAMPLES))

    def test_color_always_and_never(self):
        bad = str(EXAMPLES_DIR / "bad-config.json")
        _, out = run("--color", "always", "--quiet", bad)
        self.assertIn(ESC + "31m", out)   # red errors
        self.assertIn(ESC + "32m", out)   # green fix/example
        _, out = run("--color", "never", bad)
        self.assertNotIn(ESC, out)
        _, out = run("--no-color", bad)
        self.assertNotIn(ESC, out)

    def test_no_color_env_and_pipe_auto(self):
        bad = str(EXAMPLES_DIR / "bad-config.json")
        _, out = run("--color", "always", bad, env={"NO_COLOR": "1"})
        self.assertNotIn(ESC, out)
        # auto + not a TTY (StringIO) => no color
        _, out = run(bad)
        self.assertNotIn(ESC, out)

    def test_beginner_structure_and_example(self):
        _, out = run("--quiet", str(EXAMPLES_DIR / "bad-config.json"))
        for label in ("Where:", "Problem:", "Fix:", "Example:"):
            self.assertIn(label, out)

    def test_zh_labels_and_text(self):
        _, out = run("--lang", "zh", "--quiet",
                     str(EXAMPLES_DIR / "bad-config.json"))
        for label in ("位置:", "问题:", "怎么改:", "示例:", "总结:"):
            self.assertIn(label, out)

    def test_json_never_colored_and_additive_fields(self):
        _, out = run("--json", "--color", "always",
                     str(EXAMPLES_DIR / "bad-config.json"))
        self.assertNotIn(ESC, out)
        payload = json.loads(out)
        finding = payload["findings"][0]
        for key in ("severity", "code", "message", "path", "hint",
                    "title", "example"):
            self.assertIn(key, finding)


class LanguageTest(unittest.TestCase):
    def test_every_code_has_full_zh(self):
        # TITLES is the registry of all check codes.
        self.assertEqual(set(TITLES), set(ZH))
        for code, (title, problem, fix) in ZH.items():
            self.assertTrue(title.strip(), code)
            self.assertTrue(problem.strip(), code)
            self.assertTrue(fix.strip(), code)
            # Chinese text must actually contain Chinese characters.
            self.assertRegex(title + problem, r"[\u4e00-\u9fff]", code)

    def test_auto_detect_from_env(self):
        bad = str(EXAMPLES_DIR / "bad-config.json")
        _, out = run("--quiet", bad, env={"LANG": "zh_CN.UTF-8"})
        self.assertIn("总结:", out)
        _, out = run("--quiet", bad, env={"LC_ALL": "zh_TW.UTF-8", "LANG": "en_US.UTF-8"})
        self.assertIn("总结:", out)  # LC_ALL wins over LANG
        _, out = run("--quiet", bad, env={"LANG": "en_US.UTF-8"})
        self.assertIn("Summary:", out)
        _, out = run("--quiet", bad, env={"LANG": "", "LC_ALL": ""})
        self.assertIn("Summary:", out)

    def test_explicit_lang_overrides_env(self):
        bad = str(EXAMPLES_DIR / "bad-config.json")
        _, out = run("--lang", "en", "--quiet", bad, env={"LANG": "zh_CN.UTF-8"})
        self.assertIn("Summary:", out)
        _, out = run("--lang", "zh", "--quiet", bad, env={"LANG": "en_US.UTF-8"})
        self.assertIn("总结:", out)
        _, out = run("--lang", "auto", "--quiet", bad, env={"LANG": "zh_CN.UTF-8"})
        self.assertIn("总结:", out)

    def test_invalid_lang_is_error_exit_2(self):
        with self.assertRaises(SystemExit) as ctx:
            run("--lang", "fr", str(EXAMPLES_DIR / "good-config.json"))
        self.assertEqual(ctx.exception.code, 2)

    def test_resolve_lang_unit(self):
        with mock.patch.dict(os.environ, {"LANG": "zh_CN.UTF-8"}, clear=False):
            os.environ.pop("LC_ALL", None)
            self.assertEqual(resolve_lang("auto"), "zh")
            self.assertEqual(resolve_lang("en"), "en")
        with mock.patch.dict(os.environ, {"LANG": "ja_JP.UTF-8", "LC_ALL": ""}, clear=False):
            self.assertEqual(resolve_lang("auto"), "en")
            self.assertEqual(resolve_lang("zh"), "zh")

    def test_zh_output_no_english_fallback_labels(self):
        _, out = run("--lang", "zh", str(EXAMPLES_DIR / "bad-config.json"))
        for label in ("Where:", "Problem:", "Fix:", "Summary:"):
            self.assertNotIn(label, out)


if __name__ == "__main__":
    unittest.main()
