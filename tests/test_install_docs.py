"""Regression: install docs / CLI name must never point at the
stranger's PyPI package (audit 2026-12-15 C1, full rename).

The bare PyPI name in OLD_NAME below belongs to an unrelated
project, so distribution, console command and import package are
all the ai- prefixed name; no old-name alias or shim exists. Until
publication, docs install from GitHub. OLD_NAME occurrences in this
file are the warning/pattern referent, not instructions.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ["README.md", "README.zh-CN.md", "AGENTS.md", "SKILL.md", "llms.txt"]
OLD_NAME = "proxy" + "-doctor"          # stranger's PyPI package
OLD_PKG = "proxy" + "_doctor"           # removed import package
NEW_NAME = "ai-" + OLD_NAME
GIT_INSTALL = ("pip install git+https://github.com/BrianProjectGit/"
               + NEW_NAME + ".git")


class InstallDocsTest(unittest.TestCase):
    def test_no_bare_pypi_install_instruction(self):
        pattern = re.compile(
            r"(pip|pipx|uvx|uv tool)\s+(install|run)\s+"
            r"(?<!ai-)" + OLD_NAME + r"\b")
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

    def test_distribution_and_command_renamed(self):
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn(f'name = "{NEW_NAME}"', pyproject)
        self.assertIn(f'{NEW_NAME} = "ai_{OLD_PKG}.cli:main"', pyproject)
        self.assertNotIn(f"\n{OLD_NAME} = ", pyproject)
        self.assertNotIn("sing-box-doctor = ", pyproject)
        for name in ("README.md", "README.zh-CN.md"):
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn(NEW_NAME, text, name)
            self.assertIn(f"`{OLD_NAME}`", text,
                          f"{name} must warn about the bare PyPI name")

    def test_no_old_command_invocations_in_docs(self):
        pattern = re.compile(
            r"(?m)^\s*(?:\$\s*)?" + OLD_NAME + r"\s+"
            r"(--|check|generate|generate-server|live|guide|mcp|"
            r"convert|explain|diff|config)")
        for name in DOCS + ["examples/agent-workflow.md"] + [
                str(p.relative_to(ROOT))
                for p in (ROOT / "docs").glob("*.md")
                if p.name != "AUDIT-20261215.md"]:
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertIsNone(pattern.search(text),
                              f"{name} still invokes the old command")

    def test_old_package_dir_gone(self):
        self.assertFalse((ROOT / "src" / OLD_PKG).exists())
        self.assertTrue((ROOT / "src" / ("ai_" + OLD_PKG)).is_dir())


if __name__ == "__main__":
    unittest.main()
