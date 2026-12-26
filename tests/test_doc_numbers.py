"""Doc-number drift guard (v0.88.0, external audit 2026-12-25).

A tool that sells determinism cannot ship docs whose numbers
disagree with the tool.  These tests re-derive the headline
numbers from the code/examples and fail when README (en/zh),
llms.txt, pyproject or the trust hash file drift from them:

- registry finding-code count in README.md / README.zh-CN.md /
  llms.txt equals len(present.TITLES);
- the bad/good example counts quoted in both READMEs equal a
  fresh audit of examples/bad-config.json / good-config.json;
- the 14-engine list is stated consistently (llms.txt header,
  pyproject description, package docstring all name the same
  engines the READMEs claim);
- install docs lead with the published PyPI package and no
  longer claim it is unpublished;
- agent-trust-hashes.json covers the executable surface beyond
  src/*.py: action.yml, scripts/* and agent-trust.json itself;
- CI dogfoods the composite action on a real runner
  (uses: ./ against the examples, good passes / bad fails).
"""
import hashlib
import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

ENGINES = ["sing-box", "mihomo", "Xray", "Hysteria2", "TUIC",
           "WireGuard", "Shadowsocks", "V2Ray", "Quantumult X",
           "Surge", "Loon", "Shadowrocket", "Stash", "Egern"]


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


class RegistryCountTest(unittest.TestCase):
    def test_headline_count_matches_registry(self):
        from ai_proxy_doctor import present
        count = f"{len(present.TITLES):,}"
        for rel in ("README.md", "README.zh-CN.md", "llms.txt"):
            self.assertIn(count, read(rel),
                          f"{rel} does not state registry count {count}")


class ExampleCountsTest(unittest.TestCase):
    def _audit(self, name):
        from ai_proxy_doctor.checks import audit_config
        config = json.loads(read(f"examples/{name}"))
        findings = audit_config(config)
        sev = [f.severity.value if hasattr(f.severity, "value")
               else str(f.severity) for f in findings]
        return (sev.count("error"), sev.count("warn"),
                sev.count("info"))

    def test_bad_example_counts_in_readmes(self):
        errors, warnings, info = self._audit("bad-config.json")
        self.assertIn(f"{errors} errors, {warnings} warnings, "
                      f"{info} info", read("README.md"))
        self.assertIn(f"{errors} 个错误、{warnings} 个警告、"
                      f"{info} 条提示", read("README.zh-CN.md"))

    def test_good_example_counts_in_readmes(self):
        errors, warnings, info = self._audit("good-config.json")
        self.assertIn(f"{errors} errors, {warnings} warnings, "
                      f"{info} info", read("README.md"))


class EngineListTest(unittest.TestCase):
    def test_fourteen_engines_named_consistently(self):
        self.assertEqual(len(ENGINES), 14)
        for rel in ("README.md", "README.zh-CN.md"):
            text = read(rel)
            for engine in ENGINES:
                self.assertIn(engine, text, f"{rel} missing {engine}")
        header = read("llms.txt").split("## For AI agents")[0]
        for engine in ENGINES:
            self.assertIn(engine, header,
                          f"llms.txt header missing {engine}")
        pyproject = read("pyproject.toml")
        description = re.search(r'description = "([^"]+)"',
                                pyproject).group(1)
        for engine in ENGINES:
            self.assertIn(engine, description,
                          f"pyproject description missing {engine}")
        docstring = read("src/ai_proxy_doctor/__init__.py") \
            .split('"""')[1]
        for engine in ENGINES:
            self.assertIn(engine, docstring,
                          f"package docstring missing {engine}")


class InstallDocsPublishedTest(unittest.TestCase):
    def test_pypi_install_is_primary(self):
        for rel in ("README.md", "README.zh-CN.md"):
            self.assertIn("pip install ai-proxy-doctor", read(rel),
                          f"{rel} lacks PyPI install")
        for rel in ("README.md", "README.zh-CN.md", "AGENTS.md",
                    "SKILL.md", "llms.txt"):
            text = read(rel).lower()
            self.assertNotIn("not published yet", text, rel)
            self.assertNotIn("not yet published", text, rel)
            self.assertNotIn("尚未发布", read(rel), rel)


class TrustHashesCoverageTest(unittest.TestCase):
    def test_hashes_cover_executable_surface(self):
        data = json.loads(read("agent-trust-hashes.json"))
        expected = {f"src/ai_proxy_doctor/{p.name}"
                    for p in (ROOT / "src/ai_proxy_doctor")
                    .glob("*.py")}
        expected.add("pyproject.toml")
        expected.add("action.yml")
        expected.add("agent-trust.json")
        expected.add("AGENTS.md")
        expected.add("SKILL.md")
        for p in (ROOT / "scripts").iterdir():
            if p.suffix in (".sh", ".py"):
                expected.add(f"scripts/{p.name}")
        self.assertEqual(set(data["files"]), expected)
        for rel, digest in data["files"].items():
            actual = hashlib.sha256(
                (ROOT / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"stale hash {rel}")


class ActionSelfTestCiTest(unittest.TestCase):
    def test_ci_dogfoods_action_on_runner(self):
        ci = read(".github/workflows/ci.yml")
        self.assertIn("uses: ./", ci)
        self.assertIn("examples/good-config.json", ci)
        self.assertIn("examples/bad-config.json", ci)
        # bad config must be expected to fail, not silently pass
        self.assertIn("fail-on: never", ci)


if __name__ == "__main__":
    unittest.main()
