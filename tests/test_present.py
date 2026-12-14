import io
import json
import os
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from sing_box_doctor import audit_config
from sing_box_doctor.cli import main
from sing_box_doctor.present import EXAMPLES, TITLES, ZH

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"
ESC = "\033["


def run(*argv, env=None):
    out = io.StringIO()
    with mock.patch.dict(os.environ, env or {}, clear=False):
        if env is None:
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
        cfg = json.loads((EXAMPLES_DIR / "bad-config.json").read_text())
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


if __name__ == "__main__":
    unittest.main()
