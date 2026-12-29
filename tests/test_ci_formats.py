"""CI output formats: SARIF 2.1.0 and GitHub Actions annotations
(v0.82.0, AI-first P4 / v1.0 distribution criterion).

Before this version ``--format sarif`` and ``--format github``
were rejected by argparse, so findings could not reach GitHub
code scanning or PR annotations without hand-written glue.

Format rules verified against the official GitHub docs:
- SARIF support for code scanning: SARIF 2.1.0 subset,
  ``ruleId`` stable across runs, ``partialFingerprints`` to
  prevent duplicate alerts, rules under
  ``tool.driver.rules``, results under ``runs[].results``.
- Workflow commands: ``::error|warning|notice
  file=...,line=...,title=...::message``; message data escapes
  ``%``/CR/LF, property values additionally escape ``:``/``,``
  (the actions/toolkit escaping the runner implements).

Config-derived text is untrusted: a node name containing a
newline plus ``::add-mask::`` must not become a second
workflow command, and SARIF text goes through the same
sanitize/truncate path as ``--format agent``.
"""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from ai_proxy_doctor.checks import Finding, Severity
from ai_proxy_doctor.ci_formats import (_escape_data, _escape_property,
                                        github_annotations, sarif_payload)
from ai_proxy_doctor.cli import main


def finding(sev=Severity.ERROR, code="dns/plaintext-leak",
            path="dns.servers[0]", title="Plaintext DNS",
            message="DNS queries go out in plaintext.",
            hint="Use a DoH/DoT server via the proxy."):
    return Finding(severity=sev, code=code, message=message,
                   path=path, hint=hint, title=title)


class SarifShape(unittest.TestCase):
    def test_top_level_and_driver(self):
        doc = sarif_payload("config.json", [finding()])
        self.assertEqual(doc["version"], "2.1.0")
        self.assertIn("sarif", doc["$schema"])
        self.assertEqual(len(doc["runs"]), 1)
        driver = doc["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "ai-proxy-doctor")
        self.assertTrue(driver["version"])
        self.assertTrue(driver["informationUri"].startswith("https://"))

    def test_rules_deduped_and_results_linked(self):
        findings = [finding(), finding(path="dns.servers[1]"),
                    finding(sev=Severity.WARN, code="tls/insecure",
                            path="outbounds[0].tls", title="TLS verify off")]
        run = sarif_payload("config.json", findings)["runs"][0]
        rules = run["tool"]["driver"]["rules"]
        self.assertEqual([r["id"] for r in rules],
                         ["dns/plaintext-leak", "tls/insecure"])
        self.assertEqual(rules[0]["defaultConfiguration"]["level"],
                         "error")
        self.assertEqual(rules[1]["defaultConfiguration"]["level"],
                         "warning")
        self.assertTrue(rules[0]["shortDescription"]["text"])
        self.assertTrue(rules[0]["help"]["text"])
        self.assertTrue(rules[0]["helpUri"].startswith("https://"))
        results = run["results"]
        self.assertEqual(len(results), 3)
        for res, f in zip(results, findings):
            self.assertEqual(res["ruleId"], f.code)
            self.assertEqual(rules[res["ruleIndex"]]["id"], f.code)
            self.assertTrue(res["message"]["text"])
            loc = res["locations"][0]["physicalLocation"]
            self.assertEqual(loc["artifactLocation"]["uri"],
                             "config.json")
            self.assertGreaterEqual(loc["region"]["startLine"], 1)
            self.assertEqual(res["properties"]["path"], f.path)
        self.assertEqual([r["level"] for r in results],
                         ["error", "error", "warning"])

    def test_info_maps_to_note(self):
        run = sarif_payload("c.json", [finding(sev=Severity.INFO)]
                            )["runs"][0]
        self.assertEqual(run["results"][0]["level"], "note")

    def test_no_findings_empty_results(self):
        run = sarif_payload("c.json", [])["runs"][0]
        self.assertEqual(run["results"], [])
        self.assertEqual(run["tool"]["driver"]["rules"], [])

    def test_fingerprints_stable_and_disambiguated(self):
        findings = [finding(), finding()]
        a = sarif_payload("c.json", findings)["runs"][0]["results"]
        b = sarif_payload("c.json", findings)["runs"][0]["results"]
        fa = [r["partialFingerprints"]["aiProxyDoctor/v1"] for r in a]
        fb = [r["partialFingerprints"]["aiProxyDoctor/v1"] for r in b]
        self.assertEqual(fa, fb)          # stable across runs
        self.assertNotEqual(fa[0], fa[1])  # duplicates disambiguated

    def test_absolute_path_made_relative_to_cwd(self):
        src = os.path.join(os.getcwd(), "sub", "config.json")
        run = sarif_payload(src, [finding()])["runs"][0]
        uri = run["results"][0]["locations"][0][
            "physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri, "sub/config.json")

    def test_stdin_uri_not_empty(self):
        run = sarif_payload("-", [finding()])["runs"][0]
        uri = run["results"][0]["locations"][0][
            "physicalLocation"]["artifactLocation"]["uri"]
        self.assertTrue(uri)
        self.assertNotEqual(uri, "-")

    def test_unreadable_config_is_failed_invocation(self):
        run = sarif_payload("bad.json", [],
                            error="invalid JSON")["runs"][0]
        self.assertEqual(run["results"], [])
        inv = run["invocations"][0]
        self.assertFalse(inv["executionSuccessful"])
        note = inv["toolExecutionNotifications"][0]
        self.assertEqual(note["level"], "error")
        self.assertIn("invalid JSON", note["message"]["text"])


class GithubAnnotations(unittest.TestCase):
    def test_levels_and_shape(self):
        lines = github_annotations("config.json", [
            finding(),
            finding(sev=Severity.WARN, code="tls/insecure"),
            finding(sev=Severity.INFO, code="route/no-final"),
        ]).splitlines()
        self.assertEqual(len(lines), 3)
        self.assertTrue(lines[0].startswith(
            "::error file=config.json,line=1,title="))
        self.assertTrue(lines[1].startswith("::warning "))
        self.assertTrue(lines[2].startswith("::notice "))
        self.assertIn("dns/plaintext-leak", lines[0])

    def test_no_findings_no_output(self):
        self.assertEqual(github_annotations("c.json", []), "")

    def test_workflow_command_injection_escaped(self):
        evil = finding(
            title="x",
            message="name 'a\n::add-mask::secret' 100%, done")
        out = github_annotations("c.json", [evil])
        lines = out.splitlines()
        self.assertEqual(len(lines), 1)  # no second command line
        self.assertFalse(lines[0].startswith("::add-mask"))
        self.assertIn("100%25", lines[0])

    def test_escape_functions(self):
        # Defense in depth: even if a newline reaches the
        # renderer, it cannot start a second workflow command.
        self.assertEqual(_escape_data("a\n::add-mask::x\r%"),
                         "a%0A::add-mask::x%0D%25")
        self.assertEqual(_escape_property("a:b,c"), "a%3Ab%2Cc")

    def test_property_escaping(self):
        out = github_annotations("dir/a,b:c.json", [finding()])
        self.assertIn("file=dir/a%2Cb%3Ac.json", out)

    def test_unreadable_config_annotation(self):
        out = github_annotations("bad.json", [], error="invalid JSON")
        self.assertTrue(out.startswith("::error "))
        self.assertIn("invalid JSON", out)


class CliWiring(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def _config(self, text):
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        self.addCleanup(os.unlink, path)
        return path

    def test_sarif_cli_exit_codes(self):
        bad = self._config('{"outbounds": [{"type": "direct",'
                           ' "tag": "d"}]}')
        code, out, _ = self._run(["--format", "sarif", bad])
        doc = json.loads(out)
        self.assertEqual(doc["version"], "2.1.0")
        self.assertIn(code, (0, 1))
        broken = self._config("{not json")
        code, out, _ = self._run(["--format", "sarif", broken])
        self.assertEqual(code, 2)
        doc = json.loads(out)  # still parseable on exit 2
        self.assertFalse(doc["runs"][0]["invocations"][0]
                         ["executionSuccessful"])

    def test_github_cli(self):
        broken = self._config("{not json")
        code, out, _ = self._run(["--format", "github", broken])
        self.assertEqual(code, 2)
        self.assertTrue(out.startswith("::error "))

    def test_fix_rejects_ci_formats(self):
        cfg = self._config('{"outbounds": []}')
        for fmt in ("sarif", "github"):
            code, _out, err = self._run(
                ["check", "--fix", "--format", fmt, cfg])
            self.assertEqual(code, 2, fmt)
            self.assertIn(fmt, err)


class SarifLineLocation(unittest.TestCase):
    """v0.89.0: real startLine + index-stable fingerprints."""

    JSON_TEXT = (
        '{\n'
        '  "dns": {\n'
        '    "servers": [\n'
        '      {"type": "udp", "tag": "plain",'
        ' "server": "8.8.8.8"},\n'
        '      {"type": "https", "tag": "doh",'
        ' "server": "dns.example"}\n'
        '    ]\n'
        '  },\n'
        '  "outbounds": [\n'
        '    {"type": "direct", "tag": "d"}\n'
        '  ]\n'
        '}\n')

    def _line(self, doc):
        return doc["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"]["region"]["startLine"]

    def test_json_path_locates_real_line(self):
        doc = sarif_payload("c.json", [finding()],
                            text=self.JSON_TEXT)
        self.assertEqual(self._line(doc), 4)  # servers[0] line

    def test_json_nested_key_line(self):
        f = finding(path="outbounds[0].tag")
        doc = sarif_payload("c.json", [f], text=self.JSON_TEXT)
        self.assertEqual(self._line(doc), 9)

    def test_yaml_path_locates_real_line(self):
        text = ("dns:\n  enable: true\nproxies:\n"
                "  - name: a\n    type: ss\n"
                "  - name: b\n    type: vmess\n")
        f = finding(path="proxies[1].type")
        doc = sarif_payload("c.yaml", [f], text=text)
        self.assertEqual(self._line(doc), 7)

    def test_unknown_path_falls_back_to_line_1(self):
        f = finding(path="nope.missing[3]")
        doc = sarif_payload("c.json", [f], text=self.JSON_TEXT)
        self.assertEqual(self._line(doc), 1)

    def test_no_text_falls_back_to_line_1(self):
        doc = sarif_payload("c.json", [finding()])
        self.assertEqual(self._line(doc), 1)

    def test_github_annotation_uses_real_line(self):
        out = github_annotations("c.json", [finding()],
                                 text=self.JSON_TEXT)
        self.assertIn("file=c.json,line=4", out)

    def test_fingerprint_stable_when_node_inserted_before(self):
        config_a = {"outbounds": [
            {"type": "vless", "tag": "node-a",
             "tls": {"insecure": True}}]}
        config_b = {"outbounds": [
            {"type": "direct", "tag": "new-first"},
            {"type": "vless", "tag": "node-a",
             "tls": {"insecure": True}}]}
        fa = sarif_payload(
            "c.json",
            [finding(code="tls/insecure",
                     path="outbounds[0].tls.insecure")],
            config=config_a)["runs"][0]["results"][0]
        fb = sarif_payload(
            "c.json",
            [finding(code="tls/insecure",
                     path="outbounds[1].tls.insecure")],
            config=config_b)["runs"][0]["results"][0]
        self.assertEqual(
            fa["partialFingerprints"]["aiProxyDoctor/v1"],
            fb["partialFingerprints"]["aiProxyDoctor/v1"])

    def test_fingerprint_differs_for_different_nodes(self):
        config = {"outbounds": [
            {"tag": "a", "tls": {"insecure": True}},
            {"tag": "b", "tls": {"insecure": True}}]}
        results = sarif_payload("c.json", [
            finding(code="tls/insecure",
                    path="outbounds[0].tls.insecure"),
            finding(code="tls/insecure",
                    path="outbounds[1].tls.insecure"),
        ], config=config)["runs"][0]["results"]
        fps = [r["partialFingerprints"]["aiProxyDoctor/v1"]
               for r in results]
        self.assertNotEqual(fps[0], fps[1])

    def test_uri_percent_encoded(self):
        doc = sarif_payload("my config/配置.json", [finding()])
        uri = doc["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"]["artifactLocation"]["uri"]
        self.assertNotIn(" ", uri)
        self.assertTrue(all(ord(c) < 128 for c in uri))

if __name__ == "__main__":
    unittest.main()
