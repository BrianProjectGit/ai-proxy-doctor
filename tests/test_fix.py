"""Auto-fix (--fix dry-run diff / --fix=apply) tests.

Every fixer is tied to a check code; the invariants asserted
throughout are: fix(fix(x)) == fix(x), re-audit after fixing never
adds a new error, and on a config with fixable errors the error
count strictly drops.
"""

import io
import json
import os
import stat
import tempfile
import unittest
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from ai_proxy_doctor import Severity, apply_fix, fix_text
from ai_proxy_doctor.cli import main

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def run(*argv, stdin=None):
    out, err = io.StringIO(), io.StringIO()
    old_stdin = None
    if stdin is not None:
        import sys
        old_stdin, sys.stdin = sys.stdin, io.StringIO(stdin)
    try:
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv))
    finally:
        if old_stdin is not None:
            sys.stdin = old_stdin
    return code, out.getvalue(), err.getvalue()


def errors(findings):
    return Counter((f.code, f.path) for f in findings
                   if f.severity is Severity.ERROR)


class FixInvariant:
    def assert_fix_invariants(self, result, original):
        self.assertFalse(result.aborted, result.notes)
        # No new errors, ever.
        self.assertEqual(errors(result.after) - errors(result.before),
                         Counter())
        self.assertLessEqual(sum(errors(result.after).values()),
                             sum(errors(result.before).values()))
        # Idempotent: fixing the fixed text changes nothing.
        again = fix_text(result.text, core=result.core)
        self.assertEqual(again.text, result.text)
        self.assertEqual(again.fixes, [])
        if result.fixes:
            self.assertTrue(result.changed)
            self.assertNotEqual(result.text, original)
            self.assertIn("--- a/", result.diff("config.json"))
            self.assertIn("+++ b/", result.diff("config.json"))
        else:
            self.assertFalse(result.changed)
            self.assertEqual(result.text, original)


SINGBOX_BAD = """{
  "log": {"level": "debug"},
  "dns": {
    "servers": [
      {"tag": "fakeip", "type": "fakeip",
       "inet4_range": "192.168.0.0/16"},
      {"tag": "remote", "type": "https", "server": "1.1.1.1",
       "detour": "proxy"}
    ],
    "rules": [{"query_type": ["A", "AAAA"], "server": "fakeip"}],
    "final": "remote"
  },
  "inbounds": [{"type": "tun", "tag": "tun-in",
                "address": ["172.19.0.1/30"], "auto_route": true,
                "strict_route": true}],
  "outbounds": [
    {"type": "vless", "tag": "proxy", "server": "example.com",
     "server_port": 443,
     "uuid": "00000000-0000-4000-8000-000000000000",
     "tls": {"enabled": true, "server_name": "example.com",
             "insecure": true}},
    {"type": "direct", "tag": "direct"}
  ],
  "route": {"rules": [{"domain_suffix": [".cn"],
                       "outbound": "direct"}]},
  "experimental": {
    "cache_file": {"enabled": true, "store_fakeip": true},
    "clash_api": {"external_controller": "0.0.0.0:9090"}
  }
}
"""

MIHOMO_BAD = """\
# keep this comment
mixed-port: 7890
allow-lan: false
mode: rule
log-level: debug
external-controller: 0.0.0.0:9090
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 192.168.0.0/16
  fake-ip-filter:
    - DOMAIN-SUFFIX,.qq.com,real-ip
  nameserver:
    - https://1.1.1.1/dns-query#PROXY
  default-nameserver:
    - 223.5.5.5
tun:
  enable: true
  auto-route: true
  strict-route: true
proxies:
  - name: node-1
    type: vless
    server: example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000000
    tls: true
    servername: example.com
    skip-cert-verify: true  # was on for testing
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - node-1
      - DIRECT
rules:
  - DOMAIN-SUFFIX,.example.com,DIRECT
  - GEOIP,CN,DIRECT
"""

WIREGUARD_BAD = """\
[Interface]
PrivateKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
Address = 10.0.0.2/32, fd00::2/128
DNS = 10.0.0.1

[Peer]
PublicKey = ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=
AllowedIPs = 0.0.0.0/0  # full tunnel
Endpoint = example.com:51820
PersistentKeepalive = 25
"""


class SingBoxFixTest(FixInvariant, unittest.TestCase):
    def test_combined_fixes_reduce_errors(self):
        result = fix_text(SINGBOX_BAD)
        self.assert_fix_invariants(result, SINGBOX_BAD)
        codes = {f.code for f in result.fixes}
        self.assertEqual(codes, {
            "dns/fakeip-ttl-long", "fakeip/overlaps-lan",
            "exposure/clash-api-no-secret", "log/verbose-level",
            "outbound/tls-insecure", "route/no-final",
        })
        self.assertLess(sum(errors(result.after).values()),
                        sum(errors(result.before).values()))
        fixed = json.loads(result.text)
        self.assertEqual(fixed["dns"]["rules"][0]["rewrite_ttl"], 1)
        self.assertEqual(fixed["dns"]["servers"][0]["inet4_range"],
                         "198.18.0.0/15")
        self.assertEqual(
            fixed["experimental"]["clash_api"]["external_controller"],
            "127.0.0.1:9090")
        self.assertEqual(fixed["log"]["level"], "info")
        self.assertNotIn("insecure", fixed["outbounds"][0]["tls"])
        self.assertEqual(fixed["route"]["final"], "proxy")
        # sing-box wants the leading dot in domain_suffix: untouched.
        self.assertEqual(
            fixed["route"]["rules"][0]["domain_suffix"], [".cn"])
        # Key order preserved.
        self.assertEqual(list(fixed), list(json.loads(SINGBOX_BAD)))

    def test_insecure_without_server_name_is_skipped(self):
        cfg = json.loads(SINGBOX_BAD)
        del cfg["outbounds"][0]["tls"]["server_name"]
        text = json.dumps(cfg, indent=2)
        result = fix_text(text)
        self.assert_fix_invariants(result, text)
        self.assertIn("insecure",
                      json.loads(result.text)["outbounds"][0]["tls"])
        self.assertTrue(any(
            s.code == "outbound/tls-insecure"
            and "server_name" in s.reason for s in result.skipped))

    def test_insecure_with_ip_server_name_or_pin_is_skipped(self):
        for tls_extra in ({"server_name": "192.0.2.1"},
                          {"server_name": "example.com",
                           "certificate_public_key_sha256": ["AAAA"]}):
            cfg = {"outbounds": [{
                "type": "vless", "tag": "proxy", "server": "example.com",
                "server_port": 443,
                "uuid": "00000000-0000-4000-8000-000000000000",
                "tls": {"enabled": True, "insecure": True, **tls_extra}}],
                "route": {"final": "proxy"}}
            text = json.dumps(cfg)
            result = fix_text(text)
            self.assertIn("insecure",
                          json.loads(result.text)["outbounds"][0]["tls"])

    def test_final_ambiguous_or_undefined_is_skipped(self):
        ambiguous = {"outbounds": [
            {"type": "vless", "tag": "a", "server": "a.example.com",
             "server_port": 443,
             "uuid": "00000000-0000-4000-8000-000000000000"},
            {"type": "vless", "tag": "b", "server": "b.example.com",
             "server_port": 443,
             "uuid": "00000000-0000-4000-8000-000000000000"},
            {"type": "direct", "tag": "direct"}],
            "route": {"rules": []}}
        result = fix_text(json.dumps(ambiguous))
        self.assertNotIn("final", json.loads(result.text)["route"])
        self.assertTrue(any(s.code == "route/no-final"
                            for s in result.skipped))
        undefined = dict(ambiguous, route={"final": "ghost"})
        result = fix_text(json.dumps(undefined))
        self.assertEqual(json.loads(result.text)["route"]["final"],
                         "ghost")
        self.assertTrue(any(s.code == "route/final-undefined"
                            for s in result.skipped))

    def test_final_selector_is_obvious(self):
        cfg = {"outbounds": [
            {"type": "selector", "tag": "select", "outbounds": ["proxy"]},
            {"type": "vless", "tag": "proxy", "server": "example.com",
             "server_port": 443,
             "uuid": "00000000-0000-4000-8000-000000000000"},
            {"type": "direct", "tag": "direct"}],
            "route": {"rules": []}}
        result = fix_text(json.dumps(cfg))
        self.assertEqual(json.loads(result.text)["route"]["final"],
                         "select")

    def test_explicit_rewrite_ttl_is_not_overwritten(self):
        cfg = json.loads(SINGBOX_BAD)
        cfg["dns"]["rules"][0]["rewrite_ttl"] = 300
        result = fix_text(json.dumps(cfg, indent=2))
        self.assertEqual(
            json.loads(result.text)["dns"]["rules"][0]["rewrite_ttl"],
            300)
        self.assertTrue(any(s.code == "dns/fakeip-ttl-long"
                            for s in result.skipped))

    def test_controller_empty_host_and_trace_log(self):
        cfg = {"log": {"level": "trace"},
               "experimental": {"clash_api": {
                   "external_controller": ":9090", "secret": "x"}},
               "outbounds": [{"type": "direct", "tag": "direct"}],
               "route": {"final": "direct"}}
        result = fix_text(json.dumps(cfg))
        fixed = json.loads(result.text)
        self.assertEqual(
            fixed["experimental"]["clash_api"]["external_controller"],
            "127.0.0.1:9090")
        # Only debug -> info; trace is a deliberate choice, left alone.
        self.assertEqual(fixed["log"]["level"], "trace")

    def test_jsonc_comments_noted_and_indent_preserved(self):
        text = ('{\n    // a comment\n    "log": {\n'
                '        "level": "debug"\n    },\n'
                '    "outbounds": [{"type": "direct", "tag": "direct"}],\n'
                '    "route": {"final": "direct"}\n}\n')
        result = fix_text(text)
        self.assertTrue(any("comments" in n for n in result.notes))
        self.assertIn('\n    "log": {', result.text)
        self.assertNotIn("// a comment", result.text)
        self.assertIn("-    // a comment", result.diff("c.json"))


class MihomoFixTest(FixInvariant, unittest.TestCase):
    def test_combined_yaml_fixes(self):
        result = fix_text(MIHOMO_BAD)
        self.assert_fix_invariants(result, MIHOMO_BAD)
        self.assertEqual({f.code for f in result.fixes}, {
            "mihomo/log-debug", "mihomo/controller-public-no-secret",
            "mihomo/fake-ip-range-overlap", "mihomo/tun-no-dns-hijack",
            "mihomo/proxy-skip-cert-verify",
            "mihomo/rule-domain-payload-invalid", "mihomo/rules-no-match",
        })
        self.assertLess(sum(errors(result.after).values()),
                        sum(errors(result.before).values()))
        text = result.text
        self.assertIn("# keep this comment", text)
        self.assertIn("log-level: info", text)
        self.assertIn("external-controller: 127.0.0.1:9090", text)
        self.assertIn("fake-ip-range: 198.18.0.0/15", text)
        self.assertIn('  dns-hijack:\n    - "any:53"\n'
                      '    - "tcp://any:53"', text)
        self.assertNotIn("skip-cert-verify: true", text)
        self.assertIn("# was on for testing", text)
        self.assertIn("- DOMAIN-SUFFIX,example.com,DIRECT", text)
        # fake-ip-filter is not a routing rule: left exactly as-is.
        self.assertIn("- DOMAIN-SUFFIX,.qq.com,real-ip", text)
        self.assertTrue(text.rstrip().endswith("- MATCH,PROXY"))

    def test_match_ambiguous_is_skipped(self):
        text = MIHOMO_BAD.replace("name: PROXY", "name: AUTO").replace(
            "#PROXY", "#AUTO") + """\
"""
        # Add a second group so no target is obvious.
        text = text.replace(
            "rules:", "  - name: OTHER\n    type: select\n"
            "    proxies: [node-1]\nrules:")
        result = fix_text(text)
        self.assertNotIn("MATCH,", result.text)
        self.assertTrue(any(s.code == "mihomo/rules-no-match"
                            for s in result.skipped))

    def test_match_flow_and_empty_rules(self):
        base = ("mixed-port: 7890\nproxies:\n  - name: node-1\n"
                "    type: ss\n    server: example.com\n    port: 8388\n"
                "    cipher: aes-128-gcm\n    password: long-password-1\n"
                "proxy-groups:\n  - name: PROXY\n    type: select\n"
                "    proxies: [node-1]\n")
        flow = fix_text(base + "rules: [GEOIP,CN,DIRECT]\n"
                        if False else
                        base + "rules: ['GEOIP,CN,DIRECT']\n")
        self.assertIn("'MATCH,PROXY']", flow.text)
        self.assert_fix_invariants(flow, base)
        empty = fix_text(base + "rules: []\n")
        self.assertIn("rules: ['MATCH,PROXY']", empty.text)
        # `rules:` with no value parses as null, which no check
        # flags; the fixer stays tied to its codes and does nothing.
        null_rules = fix_text(base + "rules:\n")
        self.assertNotIn("MATCH", null_rules.text)
        self.assert_fix_invariants(empty, base)

    def test_skip_cert_without_servername_is_skipped(self):
        text = MIHOMO_BAD.replace("    servername: example.com\n", "")
        result = fix_text(text)
        self.assertIn("skip-cert-verify: true", result.text)
        self.assertTrue(any(
            s.code == "mihomo/proxy-skip-cert-verify"
            for s in result.skipped))

    def test_flow_tun_is_skipped_with_note(self):
        text = MIHOMO_BAD.replace(
            "tun:\n  enable: true\n  auto-route: true\n"
            "  strict-route: true\n",
            "tun: {enable: true, auto-route: true, "
            "strict-route: true}\n")
        result = fix_text(text)
        self.assertNotIn("dns-hijack", result.text)
        self.assertTrue(any(s.code == "mihomo/tun-no-dns-hijack"
                            for s in result.skipped))

    def test_empty_dns_hijack_is_replaced(self):
        text = MIHOMO_BAD.replace(
            "  strict-route: true\n",
            "  strict-route: true\n  dns-hijack: []\n")
        result = fix_text(text)
        self.assertIn('dns-hijack:\n    - "any:53"', result.text)
        self.assert_fix_invariants(result, text)

    def test_domain_suffix_in_sub_rules_and_quoted(self):
        text = MIHOMO_BAD.replace(
            "  - DOMAIN-SUFFIX,.example.com,DIRECT\n",
            '  - "DOMAIN-SUFFIX,.example.com,DIRECT"\n') + (
            "sub-rules:\n  sub1:\n"
            "    - DOMAIN-SUFFIX,.other.example,DIRECT\n"
            "    - MATCH,DIRECT\n")
        result = fix_text(text)
        self.assertIn('"DOMAIN-SUFFIX,example.com,DIRECT"', result.text)
        self.assertIn("- DOMAIN-SUFFIX,other.example,DIRECT",
                      result.text)
        self.assert_fix_invariants(result, text)


class OtherCoresFixTest(FixInvariant, unittest.TestCase):
    def test_xray(self):
        cfg = {
            "log": {"loglevel": "debug"},
            "inbounds": [{"tag": "socks-in", "protocol": "socks",
                          "listen": "127.0.0.1", "port": 10808}],
            "outbounds": [
                {"tag": "proxy", "protocol": "vless",
                 "settings": {"vnext": [{
                     "address": "example.com", "port": 443,
                     "users": [{"id":
                                "00000000-0000-4000-8000-000000000000",
                                "encryption": "none"}]}]},
                 "streamSettings": {
                     "network": "tcp", "security": "tls",
                     "tlsSettings": {"serverName": "example.com",
                                     "allowInsecure": True}}},
                {"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [{"type": "field",
                                   "network": "tcp,udp",
                                   "outboundTag": "proxy"}]},
            "dns": {"servers": ["fakedns"]},
            "fakedns": {"ipPool": "192.168.0.0/16", "poolSize": 100},
        }
        text = json.dumps(cfg, indent=2)
        result = fix_text(text)
        self.assert_fix_invariants(result, text)
        fixed = json.loads(result.text)
        self.assertEqual(fixed["log"]["loglevel"], "info")
        self.assertNotIn(
            "allowInsecure",
            fixed["outbounds"][0]["streamSettings"]["tlsSettings"])
        self.assertEqual(fixed["fakedns"]["ipPool"], "198.18.0.0/15")
        self.assertLess(sum(errors(result.after).values()),
                        sum(errors(result.before).values()))
        # No serverName -> allowInsecure stays.
        del cfg["outbounds"][0]["streamSettings"]["tlsSettings"][
            "serverName"]
        result = fix_text(json.dumps(cfg))
        self.assertIn("allowInsecure", result.text)
        # poolSize larger than the /15 pool -> pool left alone.
        cfg["fakedns"]["poolSize"] = 200000
        result = fix_text(json.dumps(cfg))
        self.assertEqual(json.loads(result.text)["fakedns"]["ipPool"],
                         "192.168.0.0/16")

    def test_hysteria2_yaml(self):
        text = ("server: server.example.com:443\n"
                "auth: \"alice-long-random-password-1\"\n"
                "tls:\n  sni: server.example.com\n  insecure: true\n"
                "socks5:\n  listen: 127.0.0.1:1080\n")
        result = fix_text(text)
        self.assert_fix_invariants(result, text)
        self.assertNotIn("insecure", result.text)
        no_sni = text.replace("  sni: server.example.com\n", "")
        result = fix_text(no_sni)
        self.assertIn("insecure: true", result.text)
        self.assertTrue(result.skipped)

    def test_tuic_json(self):
        cfg = {"relay": {
                   "server": "example.com:443",
                   "uuid": "11111111-2222-3333-4444-555555555555",
                   "password": "replace-with-a-long-random-password",
                   "udp_relay_mode": "quic", "congestion_control": "bbr",
                   "alpn": ["h3"], "sni": "example.com",
                   "skip_cert_verify": True},
               "local": {"server": "127.0.0.1:1080"},
               "log_level": "debug"}
        text = json.dumps(cfg, indent=2)
        result = fix_text(text)
        self.assert_fix_invariants(result, text)
        fixed = json.loads(result.text)
        self.assertEqual(fixed["log_level"], "info")
        self.assertNotIn("skip_cert_verify", fixed["relay"])

    def test_wireguard(self):
        result = fix_text(WIREGUARD_BAD)
        self.assert_fix_invariants(result, WIREGUARD_BAD)
        self.assertIn("AllowedIPs = 0.0.0.0/0, ::/0  # full tunnel",
                      result.text)
        # Another peer already routing IPv6: adding ::/0 would overlap.
        two_peers = WIREGUARD_BAD + (
            "\n[Peer]\n"
            "PublicKey = ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=\n"
            "AllowedIPs = fd00::/8\nEndpoint = example.com:51821\n")
        result = fix_text(two_peers)
        self.assertNotIn("::/0", result.text)
        self.assertTrue(any(s.code == "wireguard/ipv6-leak"
                            for s in result.skipped))

    def test_examples_invariant(self):
        for path in sorted(EXAMPLES.rglob("*")):
            if path.suffix not in (".json", ".yaml", ".yml", ".conf"):
                continue
            text = path.read_text(encoding="utf-8")
            with self.subTest(path=str(path)):
                self.assert_fix_invariants(fix_text(text), text)

    def test_bad_example_errors_drop(self):
        text = (EXAMPLES / "bad-config.json").read_text(encoding="utf-8")
        result = fix_text(text)
        self.assert_fix_invariants(result, text)
        self.assertLess(sum(errors(result.after).values()),
                        sum(errors(result.before).values()))


    def test_indentless_yaml_and_single_label_suffix(self):
        text = ("mixed-port: 7890\nlog-level: debug\n"
                "proxies:\n- name: node-1\n  type: vless\n"
                "  server: example.com\n  port: 443\n"
                "  uuid: 00000000-0000-4000-8000-000000000000\n"
                "  tls: true\n  sni: example.com\n"
                "  skip-cert-verify: true\n"
                "proxy-groups:\n- name: PROXY\n  type: select\n"
                "  proxies: [node-1]\n"
                "rules:\n- DOMAIN-SUFFIX,.cn,DIRECT\n")
        result = fix_text(text)
        self.assert_fix_invariants(result, text)
        self.assertIn("- DOMAIN-SUFFIX,cn,DIRECT", result.text)
        self.assertIn("- MATCH,PROXY", result.text)
        self.assertNotIn("skip-cert-verify", result.text)

    def test_hysteria2_server_resolver_insecure(self):
        text = ("listen: :443\ntls:\n"
                "  cert: /etc/hysteria/server.crt\n"
                "  key: /etc/hysteria/server.key\n"
                "auth:\n  type: password\n"
                "  password: long-random-password-1\n"
                "resolver:\n  type: https\n  https:\n"
                "    addr: 1.1.1.1:443\n"
                "    sni: cloudflare-dns.com\n"
                "    insecure: true\n")
        result = fix_text(text)
        self.assert_fix_invariants(result, text)
        self.assertNotIn("insecure", result.text)

    def test_lone_surrogate_json_still_applies(self):
        text = ('{"log": {"level": "debug"}, "note": "\\ud800", '
                '"outbounds": [{"type": "direct", "tag": "direct"}], '
                '"route": {"final": "direct"}}')
        result = fix_text(text)
        self.assertTrue(result.changed)
        result.text.encode("utf-8")  # must not raise
        self.assertIn("\\ud800", result.text)


    def test_mutated_examples_never_crash_or_add_errors(self):
        import random
        rng = random.Random(20261214)
        texts = [path.read_text(encoding="utf-8") for path in EXAMPLES.rglob("*")
                 if path.suffix in (".json", ".yaml", ".conf")]
        for _ in range(200):
            chars = list(rng.choice(texts))
            for _ in range(rng.randint(1, 8)):
                if not chars:
                    break
                i = rng.randrange(len(chars))
                op = rng.random()
                if op < 0.4:
                    chars[i] = rng.choice('{}[]",:.-/0123456789true\n ')
                elif op < 0.7:
                    del chars[i]
                else:
                    chars.insert(i, rng.choice('{}[]",:.-/true\n'))
            try:
                result = fix_text("".join(chars))
            except ValueError:
                continue  # unparsable mutation: CLI maps this to exit 2
            self.assertEqual(
                errors(result.after) - errors(result.before), Counter())
            again = fix_text(result.text, core=result.core)
            self.assertEqual(again.text, result.text)
            self.assertEqual(again.fixes, [])

class CliFixTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def write(self, name, text, mode=None):
        path = self.dir / name
        path.write_text(text, encoding="utf-8", newline="\n")
        if mode is not None:
            os.chmod(path, mode)
        return path

    def test_dry_run_shows_diff_and_writes_nothing(self):
        path = self.write("sb.json", SINGBOX_BAD)
        for argv in (("check", "--fix", str(path)),
                     ("--fix", str(path)),
                     (str(path), "--fix"),
                     ("check", str(path), "--fix=dry-run")):
            code, out, _ = run(*argv)
            self.assertEqual(code, 1, argv)  # diff pending
            self.assertIn("--- a/", out)
            self.assertIn("rewrite_ttl", out)
            self.assertEqual(path.read_text(encoding="utf-8"), SINGBOX_BAD)
            self.assertFalse(Path(str(path) + ".bak").exists())

    def test_apply_writes_backup_and_preserves_mode(self):
        path = self.write("sb.json", SINGBOX_BAD, mode=0o600)
        code, out, _ = run("check", "--fix=apply", str(path))
        self.assertEqual(code, 0, out)  # all errors fixed
        backup = Path(str(path) + ".bak")
        self.assertEqual(backup.read_text(encoding="utf-8"), SINGBOX_BAD)
        if os.name == "posix":  # no mode bits on Windows
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        if os.name == "posix":  # no mode bits on Windows
            self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o600)
        self.assertIn('"final": "proxy"', path.read_text(encoding="utf-8"))
        # Second apply: nothing to do, no new backup, exit 0.
        code, out, _ = run("check", "--fix=apply", str(path))
        self.assertEqual(code, 0, out)
        self.assertIn("no safe fixes", out)
        self.assertFalse(Path(str(path) + ".bak.1").exists())

    def test_apply_aliases_and_existing_backup_not_clobbered(self):
        path = self.write("mihomo.yaml", MIHOMO_BAD)
        Path(str(path) + ".bak").write_text("old backup", encoding="utf-8", newline="\n")
        code, out, _ = run("check", "--fix", "apply", str(path))
        self.assertEqual(code, 0, out)
        self.assertEqual(Path(str(path) + ".bak").read_text(encoding="utf-8"),
                         "old backup")
        self.assertEqual(Path(str(path) + ".bak.1").read_text(encoding="utf-8"),
                         MIHOMO_BAD)
        self.assertIn("- MATCH,PROXY", path.read_text(encoding="utf-8"))
        path2 = self.write("wg.conf", WIREGUARD_BAD)
        code, _out, _ = run("--fix", "--write", str(path2))
        self.assertIn("::/0", path2.read_text(encoding="utf-8"))

    def test_apply_through_symlink_keeps_symlink(self):
        target = self.write("real.json", SINGBOX_BAD)
        link = self.dir / "link.json"
        try:
            link.symlink_to(target)
        except OSError:
            self.skipTest("symlink creation not permitted here")
        code, _out, _ = run("check", "--fix=apply", str(link))
        self.assertEqual(code, 0)
        self.assertTrue(link.is_symlink())
        self.assertIn('"final": "proxy"', target.read_text(encoding="utf-8"))
        self.assertTrue(Path(str(target) + ".bak").exists())

    def test_stdin_dry_run_and_apply_refused(self):
        code, out, _ = run("check", "--fix", "-", stdin=SINGBOX_BAD)
        self.assertEqual(code, 1)
        self.assertIn("--- a/stdin", out)
        code, _out, err = run("check", "--fix=apply", "-",
                              stdin=SINGBOX_BAD)
        self.assertEqual(code, 2)
        self.assertIn("stdin", err)

    def test_json_format_and_filters(self):
        path = self.write("sb.json", SINGBOX_BAD)
        code, out, _ = run("check", "--fix", "--format", "agent",
                           str(path))
        payload = json.loads(out)
        self.assertEqual(payload["fix_mode"], "dry-run")
        self.assertTrue(payload["changed"])
        self.assertGreater(payload["before"]["errors"],
                           payload["after"]["errors"])
        self.assertIn("rewrite_ttl", payload["diff"])
        # --only restricts which fixers run.
        code, out, _ = run("check", "--fix", "--json", "--only",
                           "log/verbose-level", str(path))
        payload = json.loads(out)
        self.assertEqual([f["code"] for f in payload["fixes"]],
                         ["log/verbose-level"])
        # --ignore drops a fixer.
        code, out, _ = run("check", "--fix", "--json", "--ignore",
                           "log/", str(path))
        payload = json.loads(out)
        self.assertNotIn("log/verbose-level",
                         [f["code"] for f in payload["fixes"]])
        # --min-severity error: warn/info fixers do not run.
        code, out, _ = run("check", "--fix", "--json",
                           "--min-severity", "error", str(path))
        payload = json.loads(out)
        self.assertNotIn("log/verbose-level",
                         [f["code"] for f in payload["fixes"]])
        self.assertIn("fakeip/overlaps-lan",
                      [f["code"] for f in payload["fixes"]])

    def test_no_safe_fixes_and_bad_input(self):
        good = EXAMPLES / "good-config.json"
        code, out, _ = run("check", "--fix", str(good))
        self.assertEqual(code, 0, out)
        self.assertIn("no safe fixes", out)
        bad = self.write("bad.json", "{not json")
        code, _out, _err = run("check", "--fix", str(bad))
        self.assertEqual(code, 2)
        with self.assertRaises(SystemExit) as caught:
            run("check", "--fix=bogus", str(good))
        self.assertEqual(caught.exception.code, 2)

    def test_check_subcommand_plain_audit_still_works(self):
        code, out, _ = run("check", str(EXAMPLES / "good-config.json"))
        self.assertEqual(code, 0)
        self.assertIn("Summary:", out)


    def test_apply_refuses_if_file_changed_since_read(self):
        path = self.write("sb.json", SINGBOX_BAD)
        result = fix_text(path.read_text(encoding="utf-8"))
        path.write_text(SINGBOX_BAD + "\n", encoding="utf-8", newline="\n")
        with self.assertRaises(OSError):
            apply_fix(path, result)
        self.assertFalse(Path(str(path) + ".bak").exists())

if __name__ == "__main__":
    unittest.main()
