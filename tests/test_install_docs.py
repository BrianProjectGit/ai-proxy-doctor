"""Regression: install docs / CLI name must never point at the
stranger's PyPI package (audit 2026-12-15 C1).

PyPI `proxy-doctor` belongs to an unrelated project, so both the
distribution and the console command are `ai-proxy-doctor`; there is
no `proxy-doctor` command alias. Until publication, docs install
from GitHub.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ["README.md", "README.zh-CN.md", "AGENTS.md", "SKILL.md", "llms.txt"]
GIT_INSTALL = "pip install git+https://github.com/BrianProjectGit/proxy-doctor.git"


class InstallDocsTest(unittest.TestCase):
    def test_no_bare_pypi_install_instruction(self):
        # Bare proxy-doctor (not ai-proxy-doctor) install/run is banned.
        pattern = re.compile(
            r"(pip|pipx|uvx|uv tool)\s+(install|run)\s+"
            r"(?<!ai-)proxy-doctor\b")
        for name in DOCS + [str(p.relative_to(ROOT))
                            for p in (ROOT / "docs").glob("*.md")
                            if p.name != "AUDIT-20261215.md"]:
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertIsNone(
                pattern.search(text),
                f"{name} instructs installing the unrelated PyPI package")

    def test_github_install_path_present(self):
        for name in DOCS:
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn(GIT_INSTALL, text,
                          f"{name} lacks the GitHub install path")

    def test_distribution_and_command_are_ai_proxy_doctor(self):
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('name = "ai-proxy-doctor"', pyproject)
        self.assertIn('ai-proxy-doctor = "proxy_doctor.cli:main"', pyproject)
        self.assertNotIn('\nproxy-doctor = ', pyproject)
        self.assertNotIn('sing-box-doctor = ', pyproject)
        for name in ("README.md", "README.zh-CN.md"):
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn("ai-proxy-doctor", text, name)
            self.assertIn("`proxy-doctor`", text,
                          f"{name} must warn about the bare PyPI name")

    def test_no_old_command_invocations_in_docs(self):
        pattern = re.compile(
            r"(?m)^\s*(?:\$\s*)?proxy-doctor\s+"
            r"(--|check|generate|generate-server|live|guide|mcp|"
            r"convert|explain|diff|config)")
        for name in DOCS + ["examples/agent-workflow.md"] + [
                str(p.relative_to(ROOT))
                for p in (ROOT / "docs").glob("*.md")
                if p.name != "AUDIT-20261215.md"]:
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertIsNone(pattern.search(text),
                              f"{name} still invokes the old command")


if __name__ == "__main__":
    unittest.main()
