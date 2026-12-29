"""GitHub Action wrapper (v0.83.0, AI-first P4 / v1.0 distribution).

Before this version the repo shipped CI *formats* (v0.82.0) but no
action: gating a dotfiles repo meant hand-written pip-install glue
in every workflow.  ``action.yml`` at the repo root is a composite
action (syntax per the official GitHub docs: ``runs.using:
composite``, every ``run`` step declares ``shell``, outputs map
from a step's outputs via ``value:``).  It runs the doctor from
the action's own checkout (``PYTHONPATH=<action>/src``), so the
doctor version is exactly the ref the caller pinned -- no pip, no
network, zero dependencies to install.

Injection safety is the design constraint: every input reaches
the shell only through ``env:`` (never ``${{ }}`` interpolation
inside ``run:``, which GitHub's own docs warn executes untrusted
input), enum inputs are allowlist-validated in the script, and
config paths are passed as single argv entries, so a path like
``$(touch pwned)`` is a literal filename, not a command.

These tests simulate the action's single step locally: they run
``scripts/github-action.sh`` with the same environment the
composite step sets, against placeholder configs.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACTION_YML = os.path.join(REPO, "action.yml")
SCRIPT = os.path.join(REPO, "scripts", "github-action.sh")

WARN_ONLY = {"log": {"level": "debug"},
             "outbounds": [{"type": "direct", "tag": "direct"}],
             "route": {"final": "direct"}}


def _find_real_bash():
    """A bash that can actually run the action script.

    On Windows, ``bash`` on PATH is usually the WSL launcher stub
    (System32\\bash.exe): with no distro installed it exits with an
    error instead of running anything, which is a harness fact,
    not an action failure.  Prefer Git Bash when present, reject
    the WSL stub locations, and probe the candidate before use.
    Returns None when no real bash exists (behaviour tests skip).
    """
    candidates = []
    for var in ("ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(var)
        if base:
            candidates.append(os.path.join(
                base, "Git", "bin", "bash.exe"))
            candidates.append(os.path.join(
                base, "Git", "usr", "bin", "bash.exe"))
    found = shutil.which("bash")
    if found:
        candidates.append(found)
    seen = set()
    for cand in candidates:
        if not cand or cand in seen or not os.path.isfile(cand):
            continue
        seen.add(cand)
        lowered = cand.replace("/", "\\").lower()
        if "\\windows\\system32\\" in lowered \
                or "\\windowsapps\\" in lowered:
            continue  # WSL launcher stub, not a shell
        try:
            probe = subprocess.run(
                [cand, "-c", "printf ok"], capture_output=True,
                text=True, encoding="utf-8", errors="replace",
                timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if probe.returncode == 0 and probe.stdout == "ok":
            return cand
    return None


BASH = _find_real_bash()


def run_action(cwd, **inputs):
    env = dict(os.environ)
    env.update({
        "ACTION_PATH": REPO,
        "INPUT_PATHS": "",
        "INPUT_FORMAT": "github",
        "INPUT_FAIL_ON": "error",
        "INPUT_SARIF_FILE": "ai-proxy-doctor.sarif",
        "INPUT_CORE": "",
        "INPUT_PLATFORM": "",
        "INPUT_LANG": "",
        "INPUT_IGNORE": "",
        "INPUT_MIN_SEVERITY": "",
        "GITHUB_OUTPUT": os.path.join(cwd, "github-output.txt"),
    })
    env.update(inputs)
    # Git Bash on Windows wants forward slashes in argv/env paths.
    env["ACTION_PATH"] = REPO.replace("\\", "/")
    script = SCRIPT.replace("\\", "/")
    proc = subprocess.run([BASH, script], cwd=cwd, env=env,
                          capture_output=True, text=True,
                          encoding="utf-8", errors="replace",
                          timeout=120)
    outputs = {}
    out_file = env["GITHUB_OUTPUT"]
    if os.path.exists(out_file):
        with open(out_file, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        i = 0
        while i < len(lines):
            if "<<" in lines[i]:
                key, delim = lines[i].split("<<", 1)
                vals = []
                i += 1
                while i < len(lines) and lines[i] != delim:
                    vals.append(lines[i])
                    i += 1
                outputs[key] = "\n".join(vals)
            elif "=" in lines[i]:
                key, val = lines[i].split("=", 1)
                outputs[key] = val
            i += 1
    return proc, outputs


class ActionYmlStructure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(ACTION_YML, encoding="utf-8") as fh:
            cls.text = fh.read()

    def test_composite_with_shell(self):
        self.assertIn("using: composite", self.text)
        self.assertIn("shell: bash", self.text)

    def test_inputs_declared(self):
        for name in ("paths", "format", "fail-on", "sarif-file",
                     "core", "platform", "lang", "ignore",
                     "min-severity"):
            self.assertRegex(self.text, rf"(?m)^  {re.escape(name)}:")

    def test_outputs_map_from_step(self):
        self.assertIn(
            "value: ${{ steps.audit.outputs.exit-code }}", self.text)
        self.assertIn(
            "value: ${{ steps.audit.outputs.sarif-files }}", self.text)

    def test_no_interpolation_inside_run(self):
        # Inputs must reach the shell via env: only; a ${{ }} inside
        # run: would splice untrusted text into the script.
        for line in self.text.splitlines():
            stripped = line.strip()
            if stripped.startswith("run:"):
                self.assertNotIn("${{", stripped)

    def test_every_input_passed_via_env(self):
        for name in ("paths", "format", "fail-on", "sarif-file",
                     "core", "platform", "lang", "ignore",
                     "min-severity"):
            self.assertIn(f"${{{{ inputs.{name} }}}}", self.text)


@unittest.skipUnless(
    BASH, "no real bash on this host (only the WSL launcher stub); "
          "action script behaviour is covered on POSIX CI and by "
          "the action-self-test job")
class ActionBehaviour(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        for name in ("good-config.json", "bad-config.json"):
            shutil.copy(os.path.join(REPO, "examples", name),
                        os.path.join(self.tmp, name))
        with open(os.path.join(self.tmp, "warn.json"), "w",
                  encoding="utf-8") as fh:
            json.dump(WARN_ONLY, fh)

    def test_good_config_passes(self):
        proc, outputs = run_action(self.tmp,
                                   INPUT_PATHS="good-config.json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(outputs.get("exit-code"), "0")

    def test_bad_config_annotates_and_fails(self):
        proc, outputs = run_action(self.tmp,
                                   INPUT_PATHS="bad-config.json")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("::error", proc.stdout)
        self.assertEqual(outputs.get("exit-code"), "1")

    def test_fail_on_never_suppresses_findings_failure(self):
        proc, outputs = run_action(self.tmp,
                                   INPUT_PATHS="bad-config.json",
                                   INPUT_FAIL_ON="never")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("::error", proc.stdout)  # still annotated
        self.assertEqual(outputs.get("exit-code"), "1")

    def test_fail_on_warn(self):
        proc, _ = run_action(self.tmp, INPUT_PATHS="warn.json")
        self.assertEqual(proc.returncode, 0, proc.stdout)
        proc, _ = run_action(self.tmp, INPUT_PATHS="warn.json",
                             INPUT_FAIL_ON="warn")
        self.assertEqual(proc.returncode, 1)

    def test_unreadable_config_fails_even_with_never(self):
        proc, outputs = run_action(self.tmp, INPUT_PATHS="missing.json",
                                   INPUT_FAIL_ON="never")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(outputs.get("exit-code"), "2")

    def test_multiple_paths_aggregate_worst(self):
        proc, outputs = run_action(
            self.tmp, INPUT_PATHS="good-config.json\nbad-config.json\n")
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(outputs.get("exit-code"), "1")

    def test_sarif_file_written_and_parseable(self):
        proc, outputs = run_action(self.tmp,
                                   INPUT_PATHS="bad-config.json",
                                   INPUT_FORMAT="sarif")
        self.assertEqual(proc.returncode, 1)
        sarif_path = os.path.join(self.tmp, "ai-proxy-doctor.sarif")
        self.assertTrue(os.path.exists(sarif_path))
        with open(sarif_path, encoding="utf-8") as fh:
            payload = json.load(fh)
        self.assertEqual(payload["version"], "2.1.0")
        self.assertTrue(payload["runs"][0]["results"])
        self.assertEqual(outputs.get("sarif-files"),
                         "ai-proxy-doctor.sarif")

    def test_sarif_multiple_paths_one_file_each(self):
        proc, outputs = run_action(
            self.tmp,
            INPUT_PATHS="good-config.json\nbad-config.json",
            INPUT_FORMAT="sarif", INPUT_SARIF_FILE="results.sarif")
        self.assertEqual(proc.returncode, 1)
        listed = outputs.get("sarif-files", "").splitlines()
        self.assertEqual(listed, ["results-1.sarif", "results-2.sarif"])
        for name in listed:
            with open(os.path.join(self.tmp, name),
                      encoding="utf-8") as fh:
                json.load(fh)  # parseable

    def test_path_with_space(self):
        shutil.copy(os.path.join(self.tmp, "good-config.json"),
                    os.path.join(self.tmp, "my config.json"))
        proc, _ = run_action(self.tmp, INPUT_PATHS="my config.json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_shell_metacharacters_in_path_are_literal(self):
        proc, _ = run_action(
            self.tmp,
            INPUT_PATHS="$(touch pwned)\nx.json; touch pwned2")
        self.assertEqual(proc.returncode, 2)  # literal missing files
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "pwned")))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "pwned2")))

    def test_enum_inputs_allowlist_validated(self):
        for inputs in ({"INPUT_FORMAT": "github; touch pwned"},
                       {"INPUT_FAIL_ON": "sometimes"},
                       {"INPUT_CORE": "--fix"},
                       {"INPUT_PLATFORM": "plan9"},
                       {"INPUT_LANG": "fr"},
                       {"INPUT_MIN_SEVERITY": "fatal"}):
            proc, _ = run_action(self.tmp,
                                 INPUT_PATHS="good-config.json", **inputs)
            self.assertEqual(proc.returncode, 2, inputs)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "pwned")))

    def test_empty_paths_is_an_error(self):
        proc, _ = run_action(self.tmp, INPUT_PATHS="\n  \n")
        self.assertEqual(proc.returncode, 2)

    def test_text_format(self):
        proc, _ = run_action(self.tmp, INPUT_PATHS="bad-config.json",
                             INPUT_FORMAT="text")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("ERROR", proc.stdout)


if __name__ == "__main__":
    unittest.main()
