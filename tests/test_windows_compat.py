"""Windows compatibility regressions (v0.96.0, first 3-OS CI run).

The Windows matrix jobs failed 47 tests.  Root causes fixed here
are simulated on POSIX so the tests prove the behaviour without a
Windows machine: ``os.utime`` rejecting an fd with TypeError,
``os.fchmod`` not existing, and case-insensitive current-directory
comparison for the live binary trust check.
"""
import os
import pathlib
import tempfile
import unittest
from unittest import mock

from ai_proxy_doctor import atomic_write, live

ROOT = pathlib.Path(__file__).resolve().parent.parent


class AtomicWriteWindowsTest(unittest.TestCase):
    def test_backup_survives_utime_fd_typeerror(self):
        # Windows: os.utime(fd, ...) raises TypeError, not OSError.
        real_utime = os.utime

        def windows_utime(path, *args, **kwargs):
            if isinstance(path, int):
                raise TypeError(
                    "utime: path should be string, bytes or "
                    "os.PathLike, not int")
            return real_utime(path, *args, **kwargs)

        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d) / "config.json"
            target.write_bytes(b"old\n")
            with mock.patch.object(os, "utime", windows_utime):
                backup = atomic_write.atomic_write_bytes(
                    target, b"new\n")
            self.assertEqual(target.read_bytes(), b"new\n")
            self.assertIsNotNone(backup)
            self.assertEqual(backup.read_bytes(), b"old\n")

    def test_write_survives_missing_fchmod(self):
        # Windows: os.fchmod does not exist.
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d) / "config.json"
            target.write_bytes(b"old\n")
            real_fchmod = os.fchmod
            delattr(os, "fchmod")
            try:
                backup = atomic_write.atomic_write_bytes(
                    target, b"new\n")
            finally:
                os.fchmod = real_fchmod
            self.assertEqual(target.read_bytes(), b"new\n")
            self.assertEqual(backup.read_bytes(), b"old\n")


class LiveBinaryTrustWindowsTest(unittest.TestCase):
    def test_cwd_binary_case_insensitive_on_windows(self):
        self.assertTrue(live._binary_in_cwd(
            r"C:\Users\ci\repo\sing-box.exe", r"c:\users\ci\repo",
            windows=True))
        self.assertFalse(live._binary_in_cwd(
            r"C:\Program Files\sing-box\sing-box.exe",
            r"c:\users\ci\repo", windows=True))

    def test_cwd_binary_posix_exact(self):
        self.assertTrue(live._binary_in_cwd(
            "/home/ci/repo/sing-box", "/home/ci/repo",
            windows=False))
        self.assertFalse(live._binary_in_cwd(
            "/usr/bin/sing-box", "/home/ci/repo", windows=False))
        self.assertTrue(live._binary_in_cwd(
            "sing-box", "/home/ci/repo", windows=False))


class GithubActionScriptWindowsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = (ROOT / "scripts" / "github-action.sh") \
            .read_text(encoding="utf-8")

    def test_python_fallback_when_no_python3(self):
        # Windows runners may provide `python` without `python3`.
        self.assertIn("PYTHON_BIN", self.script)

    def test_backslash_paths_normalized_for_bash(self):
        self.assertIn('ACTION_PATH="${ACTION_PATH//', self.script)


class GitattributesTest(unittest.TestCase):
    def test_lf_checkout_pinned(self):
        # CRLF checkout breaks the bash action script and the
        # sha256 trust-hash binding on Windows.
        text = (ROOT / ".gitattributes").read_text(encoding="utf-8")
        self.assertIn("eol=lf", text)



class StreamAndLocaleWindowsTest(unittest.TestCase):
    def test_streams_pinned_utf8_lf(self):
        # Redirected output on Windows otherwise uses the locale
        # encoding (cp1252/cp936) and CRLF: SARIF/JSON become
        # invalid UTF-8 and text output turns into \uXXXX garbage.
        from ai_proxy_doctor import cli
        calls = []

        class FakeStream:
            def reconfigure(self, **kwargs):
                calls.append(kwargs)

        cli._configure_streams(FakeStream(), FakeStream())
        self.assertEqual(len(calls), 2)
        for kwargs in calls:
            self.assertEqual(kwargs.get("encoding"), "utf-8")
            self.assertEqual(kwargs.get("newline"), "\n")
            self.assertEqual(kwargs.get("errors"), "backslashreplace")

    def test_resolve_lang_windows_locale_fallback(self):
        # zh Windows installs set no LANG/LC_ALL.
        import locale as locale_mod
        from ai_proxy_doctor import cli
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(
                    locale_mod, "getlocale",
                    return_value=("Chinese (Simplified)_China", "936")):
            self.assertEqual(cli.resolve_lang("auto"), "zh")


class CiFormatsWindowsTest(unittest.TestCase):
    def test_annotation_uri_not_double_encoded(self):
        from ai_proxy_doctor import ci_formats
        from ai_proxy_doctor.checks import Finding, Severity
        finding = Finding(Severity.ERROR, "x/y", "title", "msg", "hint")
        out = ci_formats.github_annotations("my config.json", [finding])
        self.assertIn("file=my config.json", out)
        self.assertNotIn("%2520", out)

    def test_artifact_uri_windows_forms(self):
        from ai_proxy_doctor import ci_formats
        self.assertEqual(
            ci_formats._artifact_uri(r"C:config.json"), "config.json")
        self.assertEqual(
            ci_formats._artifact_uri("../config.json"), "config.json")
        self.assertEqual(
            ci_formats._artifact_uri(r"C:\Users\a\repo\config.json"),
            "config.json")

    def test_sarif_automation_id_separator_stable(self):
        from ai_proxy_doctor import ci_formats
        a = ci_formats.sarif_payload(r"sub\config.json", [])
        b = ci_formats.sarif_payload("sub/config.json", [])
        self.assertEqual(
            a["runs"][0]["automationDetails"]["id"],
            b["runs"][0]["automationDetails"]["id"])


class PathEqualityWindowsTest(unittest.TestCase):
    def test_case_variants_same_on_windows(self):
        with tempfile.TemporaryDirectory() as d:
            a = pathlib.Path(d) / "Out.json"
            b = pathlib.Path(d) / "out.json"
            self.assertTrue(
                atomic_write._resolved_equal(a, b, windows=True))
            self.assertFalse(
                atomic_write._resolved_equal(a, b, windows=False))


class WindowsPathGrammarTest(unittest.TestCase):
    def test_absolute_path_helper(self):
        from ai_proxy_doctor.checks import _is_absolute_path
        for good in ("/usr/bin/curl", r"C:\Apps\curl.exe",
                     "C:/Apps/curl.exe", r"\\srv\share\curl.exe",
                     r"\Apps\curl.exe"):
            self.assertTrue(_is_absolute_path(good), good)
        for bad in ("curl.exe", "Apps/curl.exe", r"C:curl.exe", ""):
            self.assertFalse(_is_absolute_path(bad), bad)

    def test_tuic_windows_cert_paths(self):
        from ai_proxy_doctor import audit_config
        cfg = {
            "server": "[::]:443",
            "users": {"11111111-2222-3333-4444-555555555555":
                      "a-long-random-password-1"},
            "certificate": r"C:\certs\same.pem",
            "private_key": "c:/certs/same.pem",
            "congestion_control": "bbr", "alpn": ["h3"],
        }
        found = {f.code for f in audit_config(cfg, core="tuic")}
        self.assertIn("tuic/cert-key-same-path", found)
        self.assertNotIn("tuic/cert-path-relative", found)

    def test_windows_temp_cache_flagged(self):
        from ai_proxy_doctor import audit_config
        cfg = {
            "log": {"level": "info"},
            "experimental": {"cache_file": {
                "path": r"C:\Users\u\AppData\Local\Temp\cache.db"}},
            "inbounds": [{"type": "mixed", "tag": "in",
                          "listen": "127.0.0.1", "listen_port": 1080}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "direct"},
        }
        found = {f.code for f in audit_config(cfg)}
        self.assertIn("platform/cache-in-temp", found)


class IntentBomTest(unittest.TestCase):
    def test_intent_file_with_bom_accepted(self):
        # Notepad writes a UTF-8 BOM by default.
        import io
        import json as json_mod
        from contextlib import redirect_stdout
        from ai_proxy_doctor.cli import main
        with tempfile.TemporaryDirectory() as d:
            cfg = pathlib.Path(d) / "config.json"
            cfg.write_text(json_mod.dumps({
                "inbounds": [{"type": "mixed", "tag": "in",
                              "listen": "127.0.0.1",
                              "listen_port": 1080}],
                "outbounds": [{"type": "direct", "tag": "direct"}],
                "route": {"final": "direct"}}), encoding="utf-8")
            intent = pathlib.Path(d) / "intent.json"
            intent.write_bytes(b"\xef\xbb\xbf" + json_mod.dumps(
                {"use": "general"}).encode("utf-8"))
            with redirect_stdout(io.StringIO()):
                code = main([str(cfg), "--intent-file", str(intent)])
            self.assertNotEqual(code, 2)


class FixDiffLabelWindowsTest(unittest.TestCase):
    def test_windows_source_label(self):
        from ai_proxy_doctor.fix import fix_text
        result = fix_text(
            '{"log": {"level": "debug"},'
            ' "inbounds": [{"type": "mixed", "tag": "in",'
            ' "listen": "127.0.0.1", "listen_port": 1080}],'
            ' "outbounds": [{"type": "direct", "tag": "direct"}],'
            ' "route": {"final": "direct"}}')
        diff = result.diff(source=r"C:\repo\config.json")
        self.assertIn("a/repo/config.json", diff)
        self.assertNotIn("C:", diff)


if __name__ == "__main__":
    unittest.main()
