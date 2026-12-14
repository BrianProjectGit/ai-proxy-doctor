import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from ai_proxy_doctor.cli import main

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliTest(unittest.TestCase):
    def test_good_config_exits_zero(self):
        code, out, _ = run(str(EXAMPLES / "good-config.json"))
        self.assertEqual(code, 0)
        self.assertIn("Summary:", out)

    def test_bad_config_exits_one(self):
        code, out, _ = run(str(EXAMPLES / "bad-config.json"))
        self.assertEqual(code, 1)
        self.assertIn("dns/plaintext", out)

    def test_json_output_is_parseable(self):
        code, out, _ = run("--json", str(EXAMPLES / "bad-config.json"))
        payload = json.loads(out)
        self.assertEqual(code, 1)
        self.assertFalse(payload["ok"])
        self.assertGreater(payload["summary"]["errors"], 0)
        self.assertTrue(payload["findings"])

    def test_missing_file_exits_two(self):
        code, _, err = run(str(EXAMPLES / "does-not-exist.json"))
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_strict_promotes_warnings(self):
        # good-config has an info finding only, so --strict still passes;
        # bad-config fails either way. Use a warnings-only config inline.
        import tempfile

        cfg = {"dns": {"servers": [
            {"tag": "p", "type": "udp", "server": "8.8.8.8"}]}}
        with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False
        ) as handle:
            json.dump(cfg, handle)
            path = handle.name
        self.assertEqual(run(path)[0], 0)
        self.assertEqual(run("--strict", path)[0], 1)


    def test_only_ignore_and_min_severity(self):
        bad = str(EXAMPLES / "bad-config.json")
        code, out, _ = run("--json", "--only", "dns/plaintext", bad)
        payload = json.loads(out)
        self.assertTrue(all(f["code"] == "dns/plaintext" for f in payload["findings"]))
        self.assertIn("score", payload)
        code, out, _ = run("--json", "--ignore", "dns/,fakeip/,route/,outbound/,"
                           "exposure/,platform/,tags/,tun/,log/,security/,inbound/,clash/,"
                           "tls/,dial/,config/,experimental/,endpoint/,"
                           "service/,certificate/,http-client/,transport/,"
                           "multiplex/,quic/,udp-over-tcp/,ntp/", bad)
        self.assertEqual(code, 0)
        code, out, _ = run("--json", "--min-severity", "error", bad)
        payload = json.loads(out)
        self.assertTrue(all(f["severity"] == "error" for f in payload["findings"]))

    def test_format_json_and_jsonc(self):
        import tempfile

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            handle.write('{// comment\n "dns": {"servers": '
                         '[{"tag": "l", "type": "local"}]}}')
            path = handle.name
        code, out, _ = run("--format", "json", path)
        self.assertEqual(code, 0)
        self.assertIn("score", json.loads(out))


if __name__ == "__main__":
    unittest.main()
