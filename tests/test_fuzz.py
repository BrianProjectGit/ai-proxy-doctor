"""Crash-proofing: seeded fuzz mutations + hardening regressions.

The auditor must never raise on malformed input: audit_config returns
findings, the CLI exits 0/1/2 with a readable message, never a traceback.
"""

import copy
import io
import json
import random
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from ai_proxy_doctor import Severity, audit_config
from ai_proxy_doctor.cli import main, strip_json_comments

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
SEED = 20261214
ITERATIONS = 600

JUNK = [
    None, True, False, 0, -1, 3.5, float("nan"), "", "x", "direct",
    "Global", [], {}, [1, [2, [3]]], {"tag": ["unhashable"]},
    "999.0.0.0/8", ".cn", "1h30m", 10**30, "\ud800surrogate",
]


def _paths(node, prefix=()):
    yield prefix, node
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _paths(value, prefix + (key,))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _paths(value, prefix + (index,))


def _mutate(cfg, rng):
    cfg = copy.deepcopy(cfg)
    for _ in range(rng.randint(1, 6)):
        paths = [p for p, _ in _paths(cfg) if p]
        if not paths:
            break
        path = rng.choice(paths)
        parent = cfg
        for step in path[:-1]:
            parent = parent[step]
        key = path[-1]
        action = rng.random()
        try:
            if action < 0.35:
                parent[key] = copy.deepcopy(rng.choice(JUNK))
            elif action < 0.55:
                del parent[key]
            elif action < 0.75 and isinstance(parent[key], list):
                parent[key] = parent[key] * rng.randint(2, 20)
            elif isinstance(parent[key], dict):
                parent[key][rng.choice(["tag", "type", "clash_mode", "rules"])] = \
                    copy.deepcopy(rng.choice(JUNK))
            else:
                parent[key] = copy.deepcopy(rng.choice(JUNK))
        except (TypeError, KeyError, IndexError):
            pass
    return cfg


class FuzzTest(unittest.TestCase):
    def test_seeded_mutations_never_crash(self):
        rng = random.Random(SEED)
        bases = [
            json.loads((EXAMPLES / name).read_text(encoding="utf-8"))
            for name in ("good-config.json", "bad-config.json",
                         "clash-mode-config.json", "dns-deep-config.json")
        ]
        for i in range(ITERATIONS):
            cfg = _mutate(rng.choice(bases), rng)
            findings = audit_config(cfg)  # must not raise
            self.assertIsInstance(findings, list)
            for finding in findings:
                # Findings must always be encodable / JSON-serialisable.
                json.dumps(finding.to_dict(), ensure_ascii=False).encode("utf-8")

    def test_seeded_text_mutations_cli_never_crashes(self):
        rng = random.Random(SEED + 1)
        text = (EXAMPLES / "good-config.json").read_text(encoding="utf-8")
        for _ in range(200):
            mutated = list(text)
            for _ in range(rng.randint(1, 20)):
                pos = rng.randrange(len(mutated))
                mutated[pos] = rng.choice('{}[]",:0123456789truefalsn\\/ ')
            if rng.random() < 0.3:
                mutated = mutated[: rng.randrange(len(mutated))]
            data = "".join(mutated)
            try:
                parsed = json.loads(strip_json_comments(data))
            except (json.JSONDecodeError, RecursionError, ValueError):
                continue
            audit_config(parsed)  # must not raise

    def test_cli_malformed_files_exit_0_1_2(self):
        cases = [
            b"", b"   \n", b"\xef\xbb\xbf{\"dns\":{}}", b'{"dns":"\xff"}',
            b'{"a":' * 5000 + b"1" + b"}" * 5000,
            b'{"dns":{},"dns":{"servers":[{"type":"udp","tag":"a",'
            b'"server":"8.8.8.8","detour":"direct"}]}}',
            b"[1,2,3]", b'"hello"', b"null", b'{"dns":{},}',
            b'{"outbounds":[{"type":"vless","tag":"p","uuid":"\\ud800x",'
            b'"server":"1.2.3.4"}]}',
            b'{"dns":{"cache_capacity":1' + b"0" * 5000 + b"}}",
        ]
        for data in cases:
            with tempfile.NamedTemporaryFile(
                    "wb", suffix=".json", delete=False) as handle:
                handle.write(data)
                path = handle.name
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = main([path])
                code_json = main(["--json", path])
            self.assertIn(code, (0, 1, 2), data[:40])
            self.assertIn(code_json, (0, 1, 2), data[:40])
            self.assertNotIn("Traceback", out.getvalue() + err.getvalue())


class CrashRegressionTest(unittest.TestCase):
    def test_unhashable_tags(self):
        cfg = {"outbounds": [{"type": "direct", "tag": ["x"]},
                             {"type": "direct", "tag": {"a": 1}}],
               "dns": {"servers": [{"type": "https", "tag": [1]}]},
               "route": {"final": ["direct"]}}
        audit_config(cfg)  # must not raise

    def test_deeply_nested(self):
        node = {"clash_mode": "Global", "outbound": "direct"}
        for _ in range(5000):
            node = {"type": "logical", "mode": "and",
                    "rules": [node], "outbound": "direct"}
        audit_config({"route": {"rules": [node]},
                      "outbounds": [{"type": "direct", "tag": "direct"}]})
        deep, cur = {}, None
        cur = deep
        for _ in range(5000):
            cur["a"] = {}
            cur = cur["a"]
        audit_config(deep)

    def test_cyclic_python_object(self):
        cfg = {"dns": {"servers": []}}
        cfg["self"] = cfg
        audit_config(cfg)  # library API fed a cycle must not hang/crash

    def test_huge_rule_list_findings_capped(self):
        cfg = {"route": {"rules": [
            {"ip_cidr": ["999.0.0.0/8"], "outbound": "direct"}
        ] * 5000}}
        findings = audit_config(cfg)
        self.assertLessEqual(len(findings), 2001)


class FalsePositiveRegressionTest(unittest.TestCase):
    """Legitimate configs that used to be flagged wrongly."""

    def codes(self, cfg):
        return {f.code: f.severity for f in audit_config(cfg)}

    def test_official_domain_suffix_leading_dot(self):
        cfg = {"route": {"rules": [
            {"domain_suffix": [".cn"], "outbound": "direct"}],
            "final": "direct"},
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "dns": {"rules": [
                {"domain_suffix": [".cn"], "server": "local"}],
                "servers": [{"type": "local", "tag": "local"}],
                "final": "local"}}
        found = self.codes(cfg)
        self.assertNotIn("route/domain-suffix-leading-dot", found)
        self.assertNotIn("dns/domain-suffix-leading-dot", found)

    def test_plaintext_dns_via_proxy_and_local_stub(self):
        cfg = {"dns": {"servers": [
            {"type": "udp", "tag": "tunneled", "server": "8.8.8.8",
             "detour": "proxy"},
            {"type": "udp", "tag": "stub", "server": "127.0.0.1",
             "detour": "direct"},
        ], "final": "tunneled"},
            "outbounds": [{"type": "direct", "tag": "direct"},
                          {"type": "socks", "tag": "proxy",
                           "server": "127.0.0.1", "server_port": 1080}]}
        severities = [f.severity for f in audit_config(cfg)
                      if f.code in ("dns/plaintext", "dns/plaintext-via-direct")]
        self.assertTrue(all(s is Severity.INFO for s in severities))

    def test_minimal_server_config_is_quiet(self):
        # Server-side config: no DNS section, no final, no cache file.
        cfg = {"inbounds": [{"type": "vless", "tag": "in",
                             "listen": "0.0.0.0", "listen_port": 443,
                             "users": [{"uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}]}],
               "outbounds": [{"type": "direct", "tag": "direct"}]}
        bad = [f for f in audit_config(cfg)
               if f.severity in (Severity.ERROR, Severity.WARN)]
        self.assertEqual(bad, [])

    def test_fakeip_as_dns_final_is_info(self):
        cfg = {"dns": {"servers": [
            {"type": "fakeip", "tag": "fakeip",
             "inet4_range": "198.18.0.0/15"}],
            "final": "fakeip"}}
        self.assertIs(self.codes(cfg)["dns/final-special-server"],
                      Severity.INFO)

    def test_wireguard_private_key_is_info(self):
        cfg = {"endpoints": [{"type": "wireguard", "tag": "wg",
                              "private_key": "abc123"}]}
        self.assertIs(self.codes(cfg)["security/private-key-in-config"],
                      Severity.INFO)

    def test_tun_mtu_zero_is_auto(self):
        cfg = {"inbounds": [{"type": "tun", "tag": "tun", "mtu": 0,
                             "address": ["172.19.0.1/30"],
                             "auto_route": True}]}
        self.assertNotIn("tun/mtu-absurd", self.codes(cfg))

    def test_group_member_may_be_endpoint(self):
        cfg = {"outbounds": [
            {"type": "selector", "tag": "sel", "outbounds": ["wg", "direct"]},
            {"type": "direct", "tag": "direct"}],
            "endpoints": [{"type": "wireguard", "tag": "wg"}],
            "route": {"final": "sel"}}
        self.assertNotIn("outbound/group-member-undefined", self.codes(cfg))

    def test_tls_domain_server_needs_no_server_name(self):
        cfg = {"outbounds": [{"type": "trojan", "tag": "p",
                              "server": "example.com", "server_port": 443,
                              "password": "x",
                              "tls": {"enabled": True}}]}
        self.assertNotIn("outbound/tls-no-server-name", self.codes(cfg))

    def test_inverted_and_new_field_rules_are_not_catch_all(self):
        cfg = {"route": {"rules": [
            {"invert": True, "outbound": "direct"},
            {"wifi_ssid": ["Home"], "outbound": "direct"},
            {"domain_suffix": ["example.com"], "outbound": "direct"},
        ], "final": "direct"},
            "outbounds": [{"type": "direct", "tag": "direct"}]}
        self.assertNotIn("route/unreachable-rule", self.codes(cfg))

    def test_hijack_dns_catch_all_shadows(self):
        cfg = {"route": {"rules": [
            {"action": "hijack-dns"},
            {"domain_suffix": ["example.com"], "outbound": "direct"},
        ], "final": "direct"},
            "outbounds": [{"type": "direct", "tag": "direct"}]}
        self.assertIn("route/unreachable-rule", self.codes(cfg))


if __name__ == "__main__":
    unittest.main()
