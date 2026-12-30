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

from ai_proxy_doctor import atomic_write, ci_formats, live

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
            real_fchmod = getattr(os, "fchmod", None)
            if real_fchmod is not None:
                delattr(os, "fchmod")
            try:
                backup = atomic_write.atomic_write_bytes(
                    target, b"new\n")
            finally:
                if real_fchmod is not None:
                    os.fchmod = real_fchmod
            self.assertEqual(target.read_bytes(), b"new\n")
            self.assertEqual(backup.read_bytes(), b"old\n")



    def test_apply_mode_never_uses_fchmod_on_windows(self):
        # Python 3.13 added os.fchmod on Windows; applying a
        # read-only backup mode (0o400) through it before the
        # bytes are written can make the write itself fail.
        # The Windows path must stay chmod(path, mode|write).
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d) / "config.json.bak"
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_BINARY", 0), 0o600)
            try:
                with mock.patch.object(os, "name", "nt"), \
                        mock.patch.object(
                            os, "fchmod",
                            side_effect=AssertionError("fchmod used"),
                            create=True):
                    atomic_write._apply_mode(fd, target, 0o400)
                os.write(fd, b"old\n")
            finally:
                os.close(fd)
            self.assertEqual(target.read_bytes(), b"old\n")


class IdentityWindowsTest(unittest.TestCase):
    """Windows 3.12+ stat: st_ctime_ns is deprecated there and its
    value depends on the query path (creation time via path,
    metadata-change time via handle), and uid/gid are always 0.
    A file this module just replaced therefore failed its own
    identity re-check on the next write (CI run 52442134312,
    windows 3.12/3.13) even though nothing had changed."""

    def _st(self, **kw):
        # SimpleNamespace, not os.stat_result: a hand-built
        # stat_result has st_*_ns = None, hiding the fields
        # under test.
        import types
        base = dict(st_mode=0o100666, st_ino=42, st_dev=7,
                    st_nlink=1, st_uid=0, st_gid=0, st_size=3,
                    st_mtime_ns=2000, st_ctime_ns=3000)
        for k, v in kw.items():
            base["st_" + k + ("_ns" if k in ("mtime", "ctime")
                              else "")] = v
        return types.SimpleNamespace(**base)

    def test_windows_identity_ignores_ctime_and_owner(self):
        a = self._st()
        b = self._st(ctime=9999, uid=5, gid=6)
        self.assertEqual(atomic_write._identity(a, windows=True),
                         atomic_write._identity(b, windows=True))

    def test_windows_identity_still_detects_real_change(self):
        a = self._st()
        for kw in ({"ino": 43}, {"dev": 8}, {"nlink": 2},
                   {"size": 4}, {"mtime": 2001}, {"mode": 0o100444}):
            self.assertNotEqual(
                atomic_write._identity(a, windows=True),
                atomic_write._identity(self._st(**kw), windows=True),
                kw)

    def test_posix_identity_keeps_ctime_and_owner(self):
        a = self._st()
        self.assertNotEqual(
            atomic_write._identity(a, windows=False),
            atomic_write._identity(self._st(ctime=9999), windows=False))
        self.assertNotEqual(
            atomic_write._identity(a, windows=False),
            atomic_write._identity(self._st(uid=5), windows=False))


class ArtifactUriRootRelativeTest(unittest.TestCase):
    """Python 3.13 ntpath.isabs('/elsewhere/x') is False (rooted
    but drive-relative), so the cross-drive fallback never ran
    and the machine path leaked into the SARIF URI (CI run
    52442134312, windows 3.13)."""

    def test_root_relative_falls_back_to_basename(self):
        with mock.patch("os.path.isabs", return_value=False), \
                mock.patch("os.path.relpath",
                           side_effect=ValueError("different drive")):
            self.assertEqual(
                ci_formats._artifact_uri("/elsewhere/config.json"),
                "config.json")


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
                "route": {"final": "direct"}}), encoding="utf-8", newline="\n")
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
        self.assertIn("--- a/config.json", diff)
        self.assertNotIn("C:", diff)
        self.assertNotIn("repo", diff.splitlines()[0])


class AtomicWriteBinaryModeTest(unittest.TestCase):
    """v0.96.1: Windows os.open without O_BINARY is text mode."""

    def test_open_name_requests_binary_mode(self):
        # Simulated: pretend the platform has an O_BINARY bit and
        # verify _open_name ORs it into every open.  On a real
        # Windows host _BINARY is os.O_BINARY itself.
        self.assertEqual(atomic_write._BINARY,
                         getattr(os, "O_BINARY", 0))
        seen = {}

        def fake_open(path, flags, mode, dir_fd=None):
            seen["flags"] = flags
            return 4242

        with mock.patch.object(atomic_write, "_BINARY", 0x4000), \
                mock.patch.object(os, "open", fake_open):
            fd = atomic_write._open_name(
                pathlib.Path("."), "config.json", os.O_RDONLY, 0,
                None)
        self.assertEqual(fd, 4242)
        self.assertTrue(seen["flags"] & 0x4000)

    def test_crlf_original_matches_expected_bytes(self):
        # A config saved with CRLF (Notepad) must not abort the
        # apply as a phantom concurrent edit, and the new content
        # must land byte-exact (no LF->CRLF translation).
        with tempfile.TemporaryDirectory() as d:
            target = pathlib.Path(d) / "config.json"
            target.write_bytes(b"old\r\n")
            backup = atomic_write.atomic_write_bytes(
                target, b"new\n", expected=b"old\r\n")
            self.assertEqual(target.read_bytes(), b"new\n")
            self.assertEqual(backup.read_bytes(), b"old\r\n")


class FixDiffAbsoluteSourceTest(unittest.TestCase):
    """v0.96.1: macOS temp paths mangled the dry-run diff header.

    The header carried the absolute source path; a long
    /var/folders/... path matches the secret redactor's long-token
    pattern, so '--- a/...' became '--- <long value redacted>'.
    """

    def _result(self):
        from ai_proxy_doctor.fix import fix_text
        return fix_text(
            '{"log": {"level": "debug"},'
            ' "inbounds": [{"type": "mixed", "tag": "in",'
            ' "listen": "127.0.0.1", "listen_port": 1080}],'
            ' "outbounds": [{"type": "direct", "tag": "direct"}],'
            ' "route": {"final": "direct"}}')

    def test_absolute_posix_source_collapses_to_basename(self):
        diff = self._result().diff(
            source="/var/folders/ab/cdefghijklmnop/T/"
                   "tmp12345678/sb.json")
        self.assertIn("--- a/sb.json", diff)
        self.assertIn("+++ b/sb.json", diff)
        self.assertNotIn("/var/folders", diff)
        self.assertNotIn("redacted", diff.splitlines()[0])

    def test_symlinked_tmp_dir_source_header_stable(self):
        with tempfile.TemporaryDirectory() as d:
            real = pathlib.Path(d) / "real"
            real.mkdir()
            link = pathlib.Path(d) / "link"
            try:
                link.symlink_to(real, target_is_directory=True)
            except OSError:
                self.skipTest("symlink creation not permitted here")
            diff = self._result().diff(
                source=str(link / "sb.json"))
            self.assertIn("--- a/sb.json", diff)

    def test_relative_source_kept(self):
        diff = self._result().diff(source="sub/config.json")
        self.assertIn("--- a/sub/config.json", diff)


class LiveBinaryCwdPosixSemanticsTest(unittest.TestCase):
    def test_posix_forms_host_independent(self):
        # windows=False must mean POSIX path semantics even when
        # the host's os.path is ntpath.
        self.assertTrue(live._binary_in_cwd(
            "/home/ci/repo/sing-box", "/home/ci/repo/",
            windows=False))
        self.assertFalse(live._binary_in_cwd(
            "/home/ci/other/sing-box", "/home/ci/repo",
            windows=False))


if __name__ == "__main__":
    unittest.main()
