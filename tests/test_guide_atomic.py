"""Guide output must never destroy a config (audit 2026-12-15 H1).

Probed defects: guide --output overwrote the input config,
generate --guide-output == -o replaced the secret config with the
guide, symlink targets were written through, unwritable guide paths
raised tracebacks after the config was emitted, and
generate-server --guide-output was silently ignored.
"""
import io
import json
import os
import pathlib
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from ai_proxy_doctor.clients import guide_main
from ai_proxy_doctor.generate import generate_main, generate_server_main

UUID = "11111111-2222-3333-4444-555555555555"
LINK = (f"vless://{UUID}@1.2.3.4:443?security=reality&pbk={'A' * 43}"
        "&sid=0123abcd&sni=www.example.com&fp=chrome#n")
CONFIG = {"outbounds": [{"type": "direct", "tag": "direct"}]}


class GuideAtomicTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.dir.name)
        self.config = self.root / "config.json"
        self.config.write_text(json.dumps(CONFIG), encoding="utf-8", newline="\n")

    def tearDown(self):
        self.dir.cleanup()

    def run_quiet(self, fn, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = fn(argv)
        return code, out.getvalue(), err.getvalue()

    def test_guide_refuses_to_overwrite_input(self):
        before = self.config.read_bytes()
        code, _, err = self.run_quiet(
            guide_main, ["--platform", "ios", "--client", "sing-box-mt",
                         str(self.config), "-o", str(self.config)])
        self.assertEqual(code, 2)
        self.assertEqual(self.config.read_bytes(), before)
        self.assertIn("same file", err)

    def test_guide_refuses_symlink(self):
        link = self.root / "guide.md"
        try:
            os.symlink(self.config, link)
        except OSError:
            self.skipTest("symlink creation not permitted here")
        before = self.config.read_bytes()
        code, _, _ = self.run_quiet(
            guide_main, [str(self.config), "-o", str(link)])
        self.assertEqual(code, 2)
        self.assertEqual(self.config.read_bytes(), before)

    def test_guide_atomic_write_keeps_backup(self):
        target = self.root / "guide.md"
        target.write_text("old guide\n", encoding="utf-8", newline="\n")
        code, _, _ = self.run_quiet(
            guide_main, ["--platform", "ios", "--client", "sing-box-mt",
                         str(self.config), "-o", str(target)])
        self.assertEqual(code, 0)
        self.assertIn("sing-box", target.read_text(encoding="utf-8"))
        self.assertEqual((self.root / "guide.md.bak").read_text(encoding="utf-8"),
                         "old guide\n")

    def test_generate_guide_same_as_output_refused_before_write(self):
        target = self.root / "out.json"
        code, out, _ = self.run_quiet(generate_main, [
            "--from", LINK, "--core", "sing-box",
            "-o", str(target), "--guide-output", str(target)])
        self.assertEqual(code, 2)
        self.assertFalse(target.exists())
        self.assertEqual(out, "")

    def test_generate_guide_unwritable_no_config_emitted(self):
        code, out, err = self.run_quiet(generate_main, [
            "--from", LINK, "--core", "sing-box",
            "--guide-output", str(self.root / "nope" / "guide.md")])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertNotIn("Traceback", err)

    def test_generate_server_guide_output_written(self):
        target = self.root / "server.json"
        guide = self.root / "guide.md"
        code, _, _ = self.run_quiet(generate_server_main, [
            "--core", "sing-box", "--server-address", "server.example.com",
            "-o", str(target), "--guide-output", str(guide)])
        self.assertEqual(code, 0)
        self.assertTrue(target.exists())
        self.assertTrue(guide.exists())
        self.assertGreater(len(guide.read_text(encoding="utf-8")), 200)

    def test_generate_server_guide_same_as_output_refused(self):
        target = self.root / "server.json"
        code, _, _ = self.run_quiet(generate_server_main, [
            "--core", "sing-box", "-o", str(target),
            "--guide-output", str(target)])
        self.assertEqual(code, 2)
        self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
