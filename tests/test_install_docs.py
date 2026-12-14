"""Regression: install docs must never point at the stranger's PyPI package.

Audit 2026-12-15 C1: PyPI `proxy-doctor` belongs to an unrelated project.
Every user-facing doc must give the GitHub install path instead.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ["README.md", "README.zh-CN.md", "AGENTS.md", "SKILL.md", "llms.txt"]
GIT_INSTALL = "pip install git+https://github.com/BrianProjectGit/proxy-doctor.git"


class InstallDocsTest(unittest.TestCase):
    def test_no_bare_pypi_install_instruction(self):
        pattern = re.compile(r"(pip|pipx|uvx|uv tool)\s+(install|run)\s+proxy-doctor\b")
        for name in DOCS + [str(p.relative_to(ROOT)) for p in (ROOT / "docs").glob("*.md")
                            if p.name != "AUDIT-20261215.md"]:
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertIsNone(pattern.search(text),
                              f"{name} instructs installing the unrelated PyPI package")

    def test_github_install_path_present(self):
        for name in DOCS:
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn(GIT_INSTALL, text, f"{name} lacks the GitHub install path")


if __name__ == "__main__":
    unittest.main()
