"""Audit-backlog regressions: atomic-write TOCTOU/metadata, docs_url,
schema leaf-match wording, nested unknown-field gap.

Scope note: docs_url lives in present.py; wiring it into
cli.agent_payload findings[] is a separate one-line change outside
this file set, so these tests pin the mapping/function contract
(every registered prefix covered, additive-field ready) rather than
the agent JSON shape.
"""
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ai_proxy_doctor import atomic_write
from ai_proxy_doctor.atomic_write import (
    atomic_write_bytes, atomic_write_text, guide_target_error)
from ai_proxy_doctor.checks import audit_config
from ai_proxy_doctor.fix import apply_fix, fix_text
from ai_proxy_doctor.present import (
    DOCS_URL_BY_PREFIX, FIXES, TITLES, docs_url, render_zh)

POSIX = os.name == "posix"


class AtomicWriteHardeningTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name)

    def tearDown(self):
        self.dir.cleanup()

    @unittest.skipUnless(POSIX, "hard links are a POSIX concept here")
    def test_hardlinked_target_refused_and_untouched(self):
        target = self.root / "config.json"
        target.write_text("secret\n", encoding="utf-8", newline="\n")
        alias = self.root / "alias.json"
        os.link(target, alias)
        with self.assertRaises(OSError) as caught:
            atomic_write_text(target, "new\n")
        self.assertIn("hard link", str(caught.exception))
        # Neither name changed, no backup/temp left behind.
        self.assertEqual(target.read_text(encoding="utf-8"), "secret\n")
        self.assertEqual(alias.read_text(encoding="utf-8"), "secret\n")
        self.assertEqual(sorted(p.name for p in self.root.iterdir()),
                         ["alias.json", "config.json"])

    @unittest.skipUnless(POSIX, "fifo is POSIX")
    def test_non_regular_target_refused(self):
        fifo = self.root / "config.json"
        os.mkfifo(fifo)
        with self.assertRaises(OSError) as caught:
            atomic_write_text(fifo, "new\n")
        self.assertIn("not a regular file", str(caught.exception))
        self.assertTrue(stat.S_ISFIFO(fifo.stat().st_mode))

    def test_expected_mismatch_refused_no_backup(self):
        target = self.root / "config.json"
        target.write_text("current\n", encoding="utf-8", newline="\n")
        with self.assertRaises(OSError) as caught:
            atomic_write_bytes(target, b"new\n", expected=b"stale\n")
        self.assertIn("changed since it was read",
                      str(caught.exception))
        self.assertEqual(target.read_text(encoding="utf-8"), "current\n")
        self.assertEqual([p.name for p in self.root.iterdir()],
                         ["config.json"])

    def test_expected_match_writes(self):
        target = self.root / "config.json"
        target.write_bytes(b"old\n")  # write_text would add CRLF on Windows
        backup = atomic_write_bytes(target, b"new\n", expected=b"old\n")
        self.assertEqual(target.read_text(encoding="utf-8"), "new\n")
        self.assertEqual(backup.read_text(encoding="utf-8"), "old\n")

    def test_expected_but_file_vanished_refused(self):
        target = self.root / "config.json"
        with self.assertRaises(OSError):
            atomic_write_bytes(target, b"new\n", expected=b"old\n")
        self.assertFalse(target.exists())

    def test_concurrent_edit_during_write_aborts(self):
        # Simulate a writer racing us: mutate the target after the
        # backup is made (hooked via the temp-file write) and expect
        # the pre-rename identity check to abort, keeping the
        # concurrent edit and removing backup+temp.
        target = self.root / "config.json"
        target.write_text("original\n", encoding="utf-8", newline="\n")
        real_write_all = atomic_write._write_all
        calls = []

        def racing(fd, data):
            calls.append(data)
            real_write_all(fd, data)
            if len(calls) == 2:  # backup done, temp written
                target.write_text("concurrent edit\n", encoding="utf-8", newline="\n")

        with mock.patch.object(atomic_write, "_write_all", racing):
            with self.assertRaises(OSError) as caught:
                atomic_write_text(target, "new\n")
        self.assertIn("changed during the write", str(caught.exception))
        self.assertEqual(target.read_text(encoding="utf-8"), "concurrent edit\n")
        self.assertEqual([p.name for p in self.root.iterdir()],
                         ["config.json"])

    def test_new_file_appearing_during_write_not_clobbered(self):
        target = self.root / "config.json"
        real_write_all = atomic_write._write_all

        def racing(fd, data):
            real_write_all(fd, data)
            target.write_text("someone else\n", encoding="utf-8", newline="\n")

        with mock.patch.object(atomic_write, "_write_all", racing):
            with self.assertRaises(OSError):
                atomic_write_text(target, "new\n")
        self.assertEqual(target.read_text(encoding="utf-8"), "someone else\n")

    @unittest.skipUnless(POSIX, "symlink swap test is POSIX")
    def test_symlink_swapped_during_write_aborts(self):
        real = self.root / "real.json"
        real.write_text("old\n", encoding="utf-8", newline="\n")
        other = self.root / "other.json"
        other.write_text("victim\n", encoding="utf-8", newline="\n")
        link = self.root / "link.json"
        link.symlink_to(real)
        real_write_all = atomic_write._write_all
        calls = []

        def racing(fd, data):
            calls.append(data)
            real_write_all(fd, data)
            if len(calls) == 2:
                link.unlink()
                link.symlink_to(other)

        with mock.patch.object(atomic_write, "_write_all", racing):
            with self.assertRaises(OSError) as caught:
                atomic_write_text(link, "new\n")
        self.assertIn("symlink", str(caught.exception))
        self.assertEqual(real.read_text(encoding="utf-8"), "old\n")
        self.assertEqual(other.read_text(encoding="utf-8"), "victim\n")
        self.assertFalse((self.root / "real.json.bak").exists())

    @unittest.skipUnless(POSIX, "mode bits are POSIX")
    def test_preserve_mode_and_backup_timestamps(self):
        target = self.root / "config.json"
        target.write_text("old\n", encoding="utf-8", newline="\n")
        os.chmod(target, 0o640)
        os.utime(target, ns=(1_600_000_000_000_000_000,
                             1_600_000_100_000_000_000))
        backup = atomic_write_text(target, "new\n", preserve_mode=True)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o640)
        # Backup: capped at 0600 (secret-bearing config), original
        # timestamps preserved.
        self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o600)
        self.assertEqual(backup.stat().st_mtime_ns,
                         1_600_000_100_000_000_000)
        # New file mtime is fresh on purpose (watchers key on it).
        self.assertGreater(target.stat().st_mtime_ns,
                           1_600_000_100_000_000_000)

    @unittest.skipUnless(POSIX, "mode bits are POSIX")
    def test_backup_never_wider_than_original_or_requested(self):
        target = self.root / "guide.md"
        target.write_text("old\n", encoding="utf-8", newline="\n")
        os.chmod(target, 0o600)
        backup = atomic_write_text(target, "new\n", mode=0o644)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o600)

    @unittest.skipUnless(POSIX, "mode bits are POSIX")
    def test_special_mode_bits_stripped(self):
        target = self.root / "config.json"
        target.write_text("old\n", encoding="utf-8", newline="\n")
        os.chmod(target, 0o4755)  # setuid; may be cleared by fs, ok
        atomic_write_text(target, "new\n", preserve_mode=True)
        mode = stat.S_IMODE(target.stat().st_mode)
        self.assertEqual(mode & 0o7000, 0)
        self.assertEqual(mode & 0o777, 0o755)

    @unittest.skipUnless(POSIX, "ownership is POSIX")
    def test_ownership_preserved_when_permitted(self):
        target = self.root / "config.json"
        target.write_text("old\n", encoding="utf-8", newline="\n")
        before = target.stat()
        backup = atomic_write_text(target, "new\n", preserve_mode=True)
        self.assertEqual((target.stat().st_uid, target.stat().st_gid),
                         (before.st_uid, before.st_gid))
        self.assertEqual((backup.stat().st_uid, backup.stat().st_gid),
                         (before.st_uid, before.st_gid))

    @unittest.skipUnless(POSIX, "directory fsync is POSIX")
    def test_directory_fsynced_after_rename(self):
        target = self.root / "config.json"
        target.write_text("old\n", encoding="utf-8", newline="\n")
        fsynced = []
        real_fsync = os.fsync

        def spy(fd):
            fsynced.append(stat.S_ISDIR(os.fstat(fd).st_mode))
            return real_fsync(fd)

        with mock.patch.object(atomic_write.os, "fsync", spy):
            atomic_write_text(target, "new\n")
        # Backup file, directory (backup), temp file, directory
        # (rename): at least the final directory fsync must happen.
        self.assertIn(True, fsynced)
        self.assertTrue(fsynced[-1])

    @unittest.skipUnless(POSIX, "hard links are POSIX")
    def test_guide_target_error_refuses_hardlink(self):
        guide = self.root / "guide.md"
        guide.write_text("old\n", encoding="utf-8", newline="\n")
        os.link(guide, self.root / "alias.md")
        error = guide_target_error(guide, [])
        self.assertIsNotNone(error)
        self.assertIn("hard links", error)


class ApplyFixRaceTest(unittest.TestCase):
    def test_apply_fix_refuses_concurrent_edit(self):
        bad = ('{"log": {"level": "debug"}, "outbounds": '
               '[{"type": "direct", "tag": "direct"}], '
               '"route": {"final": "direct"}}')
        result = fix_text(bad)
        self.assertTrue(result.changed)
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "config.json"
            target.write_bytes((bad + "\n").encode())  # changed since read
            with self.assertRaises(OSError):
                apply_fix(target, result)
            self.assertEqual(target.read_text(encoding="utf-8"), bad + "\n")
            self.assertEqual([p.name for p in Path(tmp).iterdir()],
                             ["config.json"])


class DocsUrlTest(unittest.TestCase):
    def test_every_registered_prefix_covered(self):
        prefixes = {code.split("/", 1)[0] for code in TITLES}
        self.assertEqual(prefixes - set(DOCS_URL_BY_PREFIX), set())
        for code in TITLES:
            url = docs_url(code)
            self.assertTrue(url.startswith("https://"), code)

    def test_prefix_mapping_spot_checks(self):
        self.assertEqual(docs_url("dns/plaintext"),
                         "https://sing-box.sagernet.org/"
                         "configuration/dns/")
        self.assertTrue(docs_url("mihomo/rules-no-match")
                        .startswith("https://wiki.metacubex.one/"))
        self.assertTrue(docs_url("xray/tls-allow-insecure")
                        .startswith("https://xtls.github.io/"))
        self.assertIn("QUANTUMULTX-GEOSITE", docs_url("qx/geoip-dns-leak"))
        for prefix in ("surge", "loon", "sr", "stash", "egern"):
            self.assertIn("CLIENT-RULE-LISTS",
                          docs_url(f"{prefix}/anything"))
        self.assertIn("ANTI-LEAK", docs_url("leak/anything"))
        self.assertIn("PROTOCOL-ROBUSTNESS", docs_url("robust/anything"))

    def test_unknown_prefix_falls_back_not_empty(self):
        self.assertTrue(docs_url("future-core/whatever")
                        .startswith("https://"))
        self.assertTrue(docs_url("").startswith("https://"))


class SchemaLeafMatchWordingTest(unittest.TestCase):
    CODES = ("schema/field-type-invalid", "schema/field-enum-unknown",
             "mihomo/schema-field-type-invalid",
             "mihomo/schema-field-enum-unknown")

    def test_wording_admits_name_only_match_bilingual(self):
        for code in self.CODES:
            self.assertIn("matched by name only", TITLES[code], code)
            self.assertIn("matches the field name only", FIXES[code],
                          code)
            title, problem, fix = render_zh(
                code, detail="x", params={"field": "store",
                                          "value": "bogus",
                                          "type": "string"})
            self.assertIn("只按字段名匹配", title + problem, code)
            self.assertIn("先确认", fix, code)
            self.assertNotIn("{", problem + fix, code)


class NestedUnknownFieldGapTest(unittest.TestCase):
    """Nested unknown keys are flagged INFO (possible typo), capped,
    free-form maps skipped; top-level unknown keys flagged too."""

    def test_singbox_nested_unknown_flagged(self):
        cfg = {
            "dns": {"servers": [{"tag": "r", "type": "https",
                                 "server": "1.1.1.1",
                                 "detourr": "proxy"}],
                    "final": "r", "bogus_nested": 1},
            "outbounds": [{"type": "direct", "tag": "direct",
                           "bogus_nested": 2}],
            "route": {"final": "direct", "bogus_nested": 3},
            "bogus_top": 4,
        }
        codes = [(f.code, f.path)
                 for f in audit_config(cfg, core="sing-box")]
        self.assertIn(("config/unknown-top-level-key", "bogus_top"),
                      codes)
        self.assertIn(("config/unknown-nested-key", "dns.bogus_nested"),
                      codes)
        self.assertIn(("config/unknown-nested-key",
                       "dns.servers[0].detourr"), codes)

    def test_mihomo_nested_unknown_flagged(self):
        cfg = {
            "proxies": [{"name": "p", "type": "ss",
                         "server": "example.com", "port": 443,
                         "cipher": "aes-128-gcm", "password": "x",
                         "bogus-nested": 1}],
            "dns": {"enable": True, "bogus-nested": 2},
            "bogus-top": 3,
            "rules": ["MATCH,p"],
        }
        codes = [(f.code, f.path)
                 for f in audit_config(cfg, core="mihomo")]
        self.assertIn(("mihomo/unknown-top-level-key", "bogus-top"),
                      codes)
        self.assertIn(("mihomo/unknown-nested-key", "dns.bogus-nested"),
                      codes)
        self.assertIn(("mihomo/unknown-nested-key",
                       "proxies[0].bogus-nested"), codes)


if __name__ == "__main__":
    unittest.main()
