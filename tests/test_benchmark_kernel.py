"""Benchmark kernel secondary scoring (run_benchmark.py).

The doctor is the treatment in the pass-rate benchmark, so a
second, independent scorer -- each core's own validator --
must be able to re-score recorded configs.  Kernel results
are pass / fail / unavailable / timeout; unavailable (no
kernel supplied for that core, e.g. Quantumult X, or a missing
binary) is never counted as a pass and never enters the
kernel pass-rate denominator.  Fake kernel scripts stand in
for the real binaries so the suite stays offline.
"""
import importlib.util
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "run_benchmark", ROOT / "benchmark" / "run_benchmark.py")
rb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rb)


def fake_kernel(directory, name, exit_code, output=""):
    # Windows CreateProcess has no shebang: use a .bat there.
    if os.name == "nt":
        path = Path(directory) / (name + ".bat")
        path.write_text(
            (f"@echo {output}\r\n" if output else "")
            + f"@exit /b {exit_code}\r\n", encoding="utf-8", newline="\n")
        return str(path)
    path = Path(directory) / name
    path.write_text(
        "#!/bin/sh\n"
        + (f"echo '{output}'\n" if output else "")
        + f"exit {exit_code}\n", encoding="utf-8", newline="\n")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


class KernelScoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg = Path(self.tmp.name) / "cfg.json"
        self.cfg.write_text("{}", encoding="utf-8", newline="\n")

    def test_pass_and_fail(self):
        ok = fake_kernel(self.tmp.name, "ok", 0)
        bad = fake_kernel(self.tmp.name, "bad", 1, "decode failed")
        self.assertEqual(
            rb.score_kernel(self.cfg, "sing-box",
                            {"sing-box": ok})["kernel"], "pass")
        result = rb.score_kernel(self.cfg, "sing-box",
                                 {"sing-box": bad})
        self.assertEqual(result["kernel"], "fail")
        self.assertIn("decode failed", result["kernel_note"])

    def test_no_kernel_for_core_is_unavailable_not_pass(self):
        result = rb.score_kernel(self.cfg, "quantumultx", {})
        self.assertEqual(result["kernel"], "unavailable")

    def test_missing_binary_is_unavailable(self):
        result = rb.score_kernel(
            self.cfg, "xray",
            {"xray": str(Path(self.tmp.name) / "nope")})
        self.assertEqual(result["kernel"], "unavailable")

    def test_unknown_core_has_no_command(self):
        ok = fake_kernel(self.tmp.name, "ok", 0)
        result = rb.score_kernel(self.cfg, "quantumultx",
                                 {"quantumultx": ok})
        self.assertEqual(result["kernel"], "unavailable")

    def test_timeout_is_not_a_pass(self):
        if os.name == "nt":
            slow = Path(self.tmp.name) / "slow.bat"
            slow.write_text("@ping -n 6 127.0.0.1 >nul\r\n",
                            encoding="utf-8", newline="\n")
        else:
            slow = Path(self.tmp.name) / "slow"
            slow.write_text("#!/bin/sh\nsleep 5\n", encoding="utf-8", newline="\n")
            slow.chmod(slow.stat().st_mode | stat.S_IEXEC)
        result = rb.score_kernel(self.cfg, "sing-box",
                                 {"sing-box": str(slow)}, timeout=1)
        self.assertEqual(result["kernel"], "timeout")


class KernelAggregateTest(unittest.TestCase):
    def test_unavailable_excluded_from_denominator(self):
        with tempfile.TemporaryDirectory() as tmp:
            arm = Path(tmp) / "arm"
            arm.mkdir()
            (arm / "a.json").write_text("{}", encoding="utf-8", newline="\n")
            (arm / "b.conf").write_text("x", encoding="utf-8", newline="\n")
            ok = fake_kernel(tmp, "ok", 0)
            tasks = [{"id": "a", "core": "sing-box", "ext": "json"},
                     {"id": "b", "core": "quantumultx",
                      "ext": "conf"}]
            result = rb.score_arm("arm", arm, tasks,
                                  kernels={"sing-box": ok})
            self.assertEqual(result["kernel_passed"], 1)
            self.assertEqual(result["kernel_scored"], 1)
            self.assertEqual(result["kernel_unavailable"], 1)
            rows = {r["task"]: r for r in result["rows"]}
            self.assertEqual(rows["a"]["kernel"], "pass")
            self.assertEqual(rows["b"]["kernel"], "unavailable")

    def test_no_kernels_means_no_kernel_claim(self):
        with tempfile.TemporaryDirectory() as tmp:
            arm = Path(tmp) / "arm"
            arm.mkdir()
            (arm / "a.json").write_text("{}", encoding="utf-8", newline="\n")
            tasks = [{"id": "a", "core": "sing-box", "ext": "json"}]
            result = rb.score_arm("arm", arm, tasks)
            self.assertEqual(result["kernel_scored"], 0)
            self.assertIsNone(result["kernel_pass_rate"])


if __name__ == "__main__":
    unittest.main()
