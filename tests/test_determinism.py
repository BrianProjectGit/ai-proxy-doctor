"""Cross-interpreter determinism (v0.91.0).

Same config, same verdict, on Python 3.10-3.13 -- patch releases
included.  The stdlib behaviours below were measured to drift
between those interpreters (docs/DETERMINISM.md); these tests lock
the explicit-table/grammar answers so a future interpreter, or a
future edit reintroducing a drifting stdlib call, fails here
instead of silently changing verdicts.
"""
import ast
import ipaddress
import json
import os
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "ai_proxy_doctor"


def ip(text):
    return ipaddress.ip_address(text)


class IpClassificationTest(unittest.TestCase):
    def test_private_table_frozen(self):
        from ai_proxy_doctor.determinism import is_private_ip
        # 3fff::/20: private on 3.10.22/3.11.18/3.13.18, global on
        # 3.12.3 -- the frozen table says private everywhere.
        for text in ("10.0.0.1", "172.16.0.1", "192.168.1.1",
                     "127.0.0.1", "169.254.1.1", "192.0.2.1",
                     "198.18.0.1", "240.0.0.1", "0.0.0.0",
                     "::1", "::", "fc00::1", "fe80::1",
                     "2001:db8::1", "3fff::1", "2001::1",
                     "2001:5::1", "64:ff9b:1::1", "::ffff:10.0.0.1"):
            self.assertTrue(is_private_ip(ip(text)), text)
        for text in ("8.8.8.8", "192.0.0.9", "192.0.0.10",
                     "100.64.0.1",  # CGNAT: neither private nor global
                     "224.0.0.1", "2001:4860:4860::8888",
                     "2001:1::1", "2001:3::1", "2001:20::1",
                     "fec0::1", "ff02::1", "::ffff:8.8.8.8"):
            self.assertFalse(is_private_ip(ip(text)), text)

    def test_global_and_friends(self):
        from ai_proxy_doctor.determinism import (
            is_global_ip, is_link_local_ip, is_local_host_ip,
            is_loopback_ip, is_multicast_ip, is_reserved_ip,
            is_unspecified_ip)
        self.assertTrue(is_global_ip(ip("8.8.8.8")))
        self.assertFalse(is_global_ip(ip("100.64.0.1")))
        self.assertFalse(is_global_ip(ip("10.0.0.1")))
        self.assertTrue(is_loopback_ip(ip("127.5.0.1")))
        self.assertTrue(is_loopback_ip(ip("::1")))
        self.assertTrue(is_loopback_ip(ip("::ffff:127.0.0.1")))
        self.assertTrue(is_link_local_ip(ip("fe80::1")))
        self.assertTrue(is_multicast_ip(ip("224.0.0.1")))
        self.assertTrue(is_multicast_ip(ip("ff02::1")))
        self.assertTrue(is_unspecified_ip(ip("0.0.0.0")))
        self.assertTrue(is_unspecified_ip(ip("::")))
        # ::ffff:10.0.0.1 is_reserved flipped on 3.12.3 only.
        self.assertFalse(is_reserved_ip(ip("::ffff:10.0.0.1")))
        self.assertTrue(is_reserved_ip(ip("240.0.0.1")))
        self.assertTrue(is_reserved_ip(ip("4000::1")))
        # Local-host table: CGNAT local, documentation not local.
        self.assertTrue(is_local_host_ip(ip("100.64.0.1")))
        self.assertFalse(is_local_host_ip(ip("192.0.2.1")))

    def test_network_classification_broad_nets(self):
        from ai_proxy_doctor.determinism import (
            is_global_net, is_loopback_net, is_multicast_net,
            is_private_net, is_reserved_net)
        net = ipaddress.ip_network
        # 0.0.0.0/0 and /1 flipped is_private between 3.10/3.11.
        self.assertFalse(is_private_net(net("0.0.0.0/0")))
        self.assertTrue(is_global_net(net("0.0.0.0/0")))
        self.assertTrue(is_private_net(net("198.18.0.0/15")))
        self.assertFalse(is_global_net(net("198.18.0.0/15")))
        self.assertFalse(is_global_net(net("100.64.0.0/10")))
        self.assertTrue(is_global_net(net("8.8.8.0/24")))
        self.assertFalse(is_private_net(net("2001:20::/28")))
        self.assertTrue(is_private_net(net("3fff::/20")))
        self.assertTrue(is_loopback_net(net("127.0.0.0/8")))
        self.assertTrue(is_multicast_net(net("224.0.0.0/4")))
        self.assertTrue(is_reserved_net(net("240.0.0.0/4")))

    def test_fetch_policy_explicit(self):
        from ai_proxy_doctor.generate import fetch_ip_allowed
        for text in ("8.8.8.8", "192.31.196.1",
                     "2001:4860:4860::8888", "2001:1::1",
                     "2001:3::1", "2001:30::1"):
            self.assertTrue(fetch_ip_allowed(text), text)
        for text in ("100.64.0.1", "169.254.169.254",
                     "192.0.0.9", "2001:5::1", "2001:20::1",
                     "3fff::1", "fec0::1", "4000::1",
                     "::ffff:8.8.8.8", "64:ff9b::8.8.8.8",
                     "fd00:ec2::254", "fe80::1", "ff02::1"):
            self.assertFalse(fetch_ip_allowed(text), text)
            self.assertFalse(
                fetch_ip_allowed(text, allow_private=True), text)
        self.assertTrue(fetch_ip_allowed("10.0.0.1",
                                         allow_private=True))
        self.assertTrue(fetch_ip_allowed("fd00::1",
                                         allow_private=True))


class Base64Test(unittest.TestCase):
    def test_tolerant(self):
        from ai_proxy_doctor.determinism import decode_b64_tolerant
        self.assertEqual(decode_b64_tolerant("QQ"), b"A")
        self.assertEqual(decode_b64_tolerant("QQ=="), b"A")
        self.assertEqual(decode_b64_tolerant("QQ===="), b"A")
        self.assertEqual(decode_b64_tolerant("-w"), b"\xfb")
        self.assertEqual(decode_b64_tolerant("+/"), b"\xfb\xff"[:1])
        # Interior padding / junk: stdlib discards these on some
        # versions; we reject on all of them.
        self.assertIsNone(decode_b64_tolerant("QQ==QQ=="))
        self.assertIsNone(decode_b64_tolerant("Q!Q"))
        self.assertIsNone(decode_b64_tolerant("Q"))
        self.assertIsNone(decode_b64_tolerant(""))

    def test_strict(self):
        from ai_proxy_doctor.determinism import decode_b64_strict
        self.assertEqual(decode_b64_strict("QQ=="), b"A")
        self.assertEqual(decode_b64_strict("QUE="), b"AA")
        self.assertEqual(decode_b64_strict("QUJD"), b"ABC")
        # Excess/missing padding: accepted by some interpreters.
        for text in ("QQ", "QQ=", "QQ===", "QUE==", "QUJD=",
                     "QUJD==", "=", "==", "-w==", "QQ==QQ=="):
            self.assertIsNone(decode_b64_strict(text), text)


class JsonTest(unittest.TestCase):
    def test_non_standard_constants_rejected(self):
        from ai_proxy_doctor.determinism import loads_strict_json
        for text in ('{"a": NaN}', '{"a": Infinity}',
                     '{"a": -Infinity}'):
            with self.assertRaises(ValueError):
                loads_strict_json(text)
        self.assertEqual(loads_strict_json('{"a": 1}'), {"a": 1})

    def test_config_with_nan_is_unreadable(self):
        from ai_proxy_doctor.cli import _load_config
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "c.json"
            path.write_text('{"outbounds": [], "x": NaN}',
                            encoding="utf-8", newline="\n")
            config, error, _core = _load_config(str(path), "auto")
        self.assertIsNone(config)
        self.assertIn("non-standard JSON constant", error)


class AsciiDigitsTest(unittest.TestCase):
    def test_unicode_digits_rejected(self):
        from ai_proxy_doctor.determinism import is_ascii_digits
        self.assertTrue(is_ascii_digits("443"))
        self.assertFalse(is_ascii_digits("٤٤٣"))   # Arabic-Indic
        self.assertFalse(is_ascii_digits("４４３"))  # fullwidth
        self.assertFalse(is_ascii_digits("4_43"))
        self.assertFalse(is_ascii_digits(""))
        self.assertFalse(is_ascii_digits("9" * 5000))
        self.assertTrue(is_ascii_digits("9" * 63, max_len=63))


class UrlGuardTest(unittest.TestCase):
    def test_masquerade_bad_port_does_not_crash(self):
        from ai_proxy_doctor import audit_config
        cfg = {"listen": ":8443",
               "masquerade": {"type": "proxy", "proxy": {
                   "url": "https://127.0.0.1:99999/"}}}
        findings = audit_config(cfg, core="hysteria2")
        self.assertNotIn("hysteria2/masquerade-proxy-loop",
                         [f.code for f in findings])

    def test_live_display_bad_port(self):
        from ai_proxy_doctor.live import DohEndpoint, _display_url
        self.assertIn("127.0.0.1",
                      _display_url("https://127.0.0.1:99999/x"))
        self.assertTrue(DohEndpoint(
            url="https://[::1/dns-query").display)


class StaticScanTest(unittest.TestCase):
    """No drifting stdlib call may creep back in."""

    def _trees(self):
        for path in sorted(SRC.glob("*.py")):
            yield path, ast.parse(path.read_text(encoding="utf-8"))

    def test_no_ipaddress_classification_attributes(self):
        banned = {"is_private", "is_global", "is_reserved",
                  "is_loopback", "is_link_local", "is_multicast",
                  "is_unspecified", "is_site_local"}
        for path, tree in self._trees():
            if path.name == "determinism.py":
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) \
                        and node.attr in banned:
                    self.fail(f"{path.name}:{node.lineno} "
                              f".{node.attr} -- use determinism.py")

    def test_no_hash_or_locale_or_datetime(self):
        for path, tree in self._trees():
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) \
                        and isinstance(node.func, ast.Name) \
                        and node.func.id == "hash":
                    self.fail(f"{path.name}:{node.lineno} hash() "
                              "is PYTHONHASHSEED-randomised")
                if isinstance(node, ast.Import):
                    names = [a.name.split(".")[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module.split(".")[0]]
                else:
                    continue
                for name in names:
                    # Sole exception: cli.resolve_lang reads the OS
                    # locale name for --lang auto presentation
                    # language only (Windows sets no LANG); no
                    # verdict depends on it.  See DETERMINISM.md.
                    if path.name == "cli.py" and name == "locale":
                        continue
                    self.assertNotIn(
                        name, {"locale", "datetime", "calendar"},
                        f"{path.name} imports {name}: verdicts must "
                        "not depend on locale/timezone")

    def test_no_set_iteration(self):
        for path, tree in self._trees():
            for node in ast.walk(tree):
                if isinstance(node, (ast.For, ast.comprehension)):
                    it = node.iter
                    if isinstance(it, (ast.Set, ast.SetComp)) or (
                            isinstance(it, ast.Call)
                            and getattr(it.func, "id", "") == "set"):
                        self.fail(f"{path.name}:{node.lineno} "
                                  "iterates a set (hash order)")

    def test_b64decode_only_behind_normalisation(self):
        # Modules whose decoders are regex-gated + re-padded before
        # the call (kernel-measured grammars); everything else must
        # go through determinism.decode_b64_*.
        allowed = {"determinism.py", "ech_literal.py",
                   "ss2022_literal.py", "key32_literal.py"}
        for path, tree in self._trees():
            if path.name in allowed:
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) \
                        and node.attr in ("b64decode",
                                          "urlsafe_b64decode"):
                    self.fail(f"{path.name}:{node.lineno} "
                              f".{node.attr} -- use determinism.py")


    def test_no_unicode_regex_classes(self):
        # \\d/\\s/\\w match Unicode digits/space/word chars,
        # whose sets grow with each interpreter's Unicode version;
        # grammars use explicit ASCII classes.  Allowlisted: the
        # intent JSON-Schema pattern strings (ECMA dialect, where
        # \\d is ASCII) and three text-collapse substitutions
        # where Unicode space -> space is the intent.
        allowed = {
            ("intent.py", '"pattern": r"^\\d+(\\.\\d+){1,3}$",'),
            ("generate.py", 're.sub(r"\\s+", " ", name)'),
            ("present.py", '_re.sub(r"\\s+", " ", out)'),
            ("cores.py", 're.sub(r"\\s+", " ", message)'),
        }
        for path in sorted(SRC.glob("*.py")):
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.lstrip().startswith("#"):
                    continue
                for esc in (r"\d", r"\s", r"\w"):
                    if esc in line and not any(
                            path.name == name and frag in line
                            for name, frag in allowed):
                        self.fail(f"{path.name}: {line.strip()}")


class HashSeedTest(unittest.TestCase):
    def test_agent_output_independent_of_hash_seed(self):
        outputs = []
        for seed in ("0", "1", "42"):
            env = dict(os.environ, PYTHONHASHSEED=seed,
                       PYTHONPATH=str(ROOT / "src"))
            proc = subprocess.run(
                [sys.executable, "-m", "ai_proxy_doctor",
                 "--format", "agent",
                 str(ROOT / "examples" / "bad-config.json")],
                capture_output=True, env=env, timeout=60)
            self.assertEqual(proc.returncode, 1)
            outputs.append(proc.stdout)
        self.assertEqual(outputs[0], outputs[1])
        self.assertEqual(outputs[1], outputs[2])
        json.loads(outputs[0])


if __name__ == "__main__":
    unittest.main()
