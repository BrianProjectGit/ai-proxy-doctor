"""Exit-code false passes and read caps (audit 2026-12-15)."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from ai_proxy_doctor import cli
from ai_proxy_doctor.mcp_server import _catalog
from ai_proxy_doctor.present import SEVERITIES, TITLES

BAD = '{"outbounds":[{"type":"vless","tag":"x","server":"1.2.3.4",'
BAD += '"server_port":443,"uuid":"bad"}]}'


class ExitAndLimitsTest(unittest.TestCase):
    def _run(self, cfg_text, *extra):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "c.json"
            p.write_text(cfg_text, encoding="utf-8", newline="\n")
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = cli.main([str(p), *extra])
            return rc, out.getvalue(), err.getvalue()

    def test_only_typo_is_error_not_pass(self):
        rc, _out, err = self._run(BAD, "--only", "typo/code")
        self.assertEqual(rc, 2)
        self.assertIn("unknown code", err)

    def test_ignore_typo_is_error(self):
        rc, _o, _e = self._run(BAD, "--ignore", "nope/")
        self.assertEqual(rc, 2)

    def test_only_known_prefix_works(self):
        rc, _o, _e = self._run(BAD, "--only", "outbound/")
        self.assertIn(rc, (0, 1))

    def test_oversized_config_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "big.json"
            p.write_bytes(b" " * (cli.MAX_CONFIG_BYTES + 1))
            with self.assertRaises(ValueError):
                cli.read_config_bytes(str(p))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no mkfifo on Windows")
    def test_fifo_refused(self):
        with tempfile.TemporaryDirectory() as d:
            fifo = Path(d) / "fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                cli.read_config_bytes(str(fifo))

    def test_catalog_severity_complete(self):
        catalog = _catalog()
        self.assertTrue(all(e["severity"] for e in catalog.values()))
        self.assertEqual(set(SEVERITIES), set(TITLES))


if __name__ == "__main__":
    unittest.main()
