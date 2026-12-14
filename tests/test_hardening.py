"""Hardening: seeded property/fuzz across every surface + perf/memory.

Everything here is deterministic (fixed seeds): a failure reproduces
byte-for-byte. Invariants under test:

* audit/summarize/explain/diff never raise on mutated configs of any
  core, and their outputs are JSON-serialisable and UTF-8 encodable
  (lone surrogates from JSON ``\\ud800`` must not leak through).
* parse/convert/fix/generate/MCP boundaries raise only their typed
  errors; fix is idempotent and never adds errors; generated configs
  either pass the doctor with 0 errors or raise GenerateError.
* dump_yaml -> parse_yaml_subset round-trips random structures.
* A 10k-rule config audits in <2s per core; memory stays bounded.
"""

import copy
import json
import random
import time
import tracemalloc
import unittest
from pathlib import Path

from ai_proxy_doctor import (ConvertError, Severity, audit_config,
                          convert_text, diff_configs, explain_config,
                          score_findings, summarize_config)
from ai_proxy_doctor.cli import parse_config_text
from ai_proxy_doctor.cores import parse_yaml_subset
from ai_proxy_doctor.fix import fix_text
from ai_proxy_doctor.generate import (GenerateError, Node, dump_yaml,
                                   generate_and_verify, parse_link)
from ai_proxy_doctor.mcp_server import TOOL_NAMES, call_tool, handle_line

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
SEED = 20261214

JUNK = [None, True, False, 0, -1, 3.5, float("nan"), "", "x", "direct",
        "Global", [], {}, [1, [2, [3]]], {"tag": ["unhashable"]},
        "999.0.0.0/8", ".cn", "1h30m", 10**30, "\ud800surrogate",
        "a" * 5000]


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
        try:
            for step in path[:-1]:
                parent = parent[step]
            key, action = path[-1], rng.random()
            if action < 0.4:
                parent[key] = copy.deepcopy(rng.choice(JUNK))
            elif action < 0.6:
                del parent[key]
            elif action < 0.8 and isinstance(parent[key], list):
                parent[key] = parent[key] * rng.randint(2, 10)
            elif isinstance(parent[key], dict):
                parent[key][rng.choice(
                    ["tag", "type", "rules", "protocol", "name"])] = \
                    copy.deepcopy(rng.choice(JUNK))
            else:
                parent[key] = copy.deepcopy(rng.choice(JUNK))
        except (TypeError, KeyError, IndexError):
            pass
    return cfg


def _bases():
    bases = {}
    for name in ("good-config.json", "bad-config.json",
                 "clash-mode-config.json", "mihomo-config.yaml",
                 "xray-config.json", "hysteria2-config.yaml",
                 "tuic-config.json", "wireguard.conf"):
        config, error, core = parse_config_text(
            (EXAMPLES / name).read_text(encoding="utf-8"))
        assert error is None, name
        bases.setdefault(core, config)
    for name in ("shadowsocks-client.json", "v2ray-client.json"):
        config, error, core = parse_config_text(
            (EXAMPLES / "samples" / name).read_text(encoding="utf-8"))
        assert error is None, name
        bases[core] = config
    return bases


class AllCoreFuzzTest(unittest.TestCase):
    def test_mutated_configs_never_crash_any_surface(self):
        rng = random.Random(SEED)
        bases = _bases()
        self.assertEqual(
            set(bases),
            {"sing-box", "mihomo", "xray", "hysteria2", "tuic",
             "wireguard", "shadowsocks", "v2ray"})
        for core, base in sorted(bases.items()):
            for _ in range(200):
                cfg = _mutate(base, rng)
                findings = audit_config(cfg, core=core)
                json.dumps([f.to_dict() for f in findings],
                           ensure_ascii=False).encode("utf-8")
                self.assertTrue(0 <= score_findings(findings) <= 100)
                # Deterministic: same input, same verdict.
                again = audit_config(cfg, core=core)
                self.assertEqual(
                    [(f.code, f.path) for f in findings],
                    [(f.code, f.path) for f in again])
                summary = summarize_config(cfg, core=core)
                json.dumps(summary, ensure_ascii=False).encode("utf-8")
                diff = diff_configs(cfg, base, core_before=core,
                                    core_after=core)
                json.dumps(diff, ensure_ascii=False).encode("utf-8")
                explain_config(cfg, core=core, lang="zh") \
                    .encode("utf-8")
                # Self-diff is always identical.
                self.assertTrue(diff_configs(
                    cfg, cfg, core_before=core,
                    core_after=core)["identical"])

    def test_random_text_boundaries(self):
        rng = random.Random(SEED + 1)
        alphabet = '{}[]",:0123456789truefalsn\\/ \nabcXYZ.-#'
        cores = ("auto", "sing-box", "mihomo", "xray", "hysteria2",
                 "tuic", "wireguard", "shadowsocks", "v2ray")
        for _ in range(400):
            text = "".join(rng.choice(alphabet)
                           for _ in range(rng.randrange(0, 400)))
            for core in cores:
                config, error, resolved = parse_config_text(text, core)
                if error is None:
                    audit_config(config, core=resolved)
                    summarize_config(config, core=resolved)
            try:
                convert_text(text, rng.choice(
                    ["sing-box", "mihomo", "xray"]))
            except ConvertError:
                pass


class GeneratorPropertyTest(unittest.TestCase):
    def test_random_links_only_typed_errors(self):
        rng = random.Random(SEED + 2)
        schemes = ["vless", "vmess", "trojan", "ss", "hysteria2",
                   "hy2", "tuic", "http", ""]
        alphabet = "abcXYZ012-._~:/?#[]@!$&'()*+,;=%"
        for _ in range(800):
            link = rng.choice(schemes) + "://" + "".join(
                rng.choice(alphabet)
                for _ in range(rng.randrange(0, 120)))
            try:
                parse_link(link)
            except GenerateError:
                pass

    def test_random_nodes_generate_verified_or_typed_error(self):
        rng = random.Random(SEED + 3)
        generated = refused = 0
        for i in range(400):
            proto = rng.choice(["vless", "vmess", "trojan", "ss",
                                "hysteria2", "tuic"])
            node = Node(
                proto, f"s{i}.example.com",
                rng.choice([443, 8443, 8388]), name=f"n{i}",
                uuid="00000000-0000-4000-8000-000000000000",
                password="correct-horse-battery",
                method="aes-256-gcm", cipher="auto",
                security=rng.choice(["none", "tls", "reality"]),
                sni="cdn.example.com",
                reality_public_key="A" * 43, reality_short_id="abcd1234",
                transport=rng.choice(["tcp", "ws", "grpc", "http",
                                      "httpupgrade", "xhttp"]),
                host="cdn.example.com", path="/p", service_name="Gun",
                alpn=["h3"] if proto in ("hysteria2", "tuic") else [],
                congestion_control="bbr", udp_relay_mode="native")
            if proto in ("trojan", "hysteria2", "tuic") \
                    and node.security == "none":
                node.security = "tls"
            if proto == "ss":
                node.security, node.transport = "none", "tcp"
            if proto in ("hysteria2", "tuic"):
                node.transport, node.security = "tcp", "tls"
            if node.security == "reality" and proto != "vless":
                node.security = "tls"
            core = rng.choice(["sing-box", "mihomo", "xray"])
            try:
                _text, findings = generate_and_verify([node], core)
            except GenerateError:
                refused += 1
                continue
            generated += 1
            self.assertEqual(
                [f for f in findings if f.severity is Severity.ERROR],
                [], (proto, core, node.transport, node.security))
        self.assertGreater(generated, 200)
        self.assertGreater(refused, 0)   # incompatible combos exist

    def test_yaml_round_trip_random_structures(self):
        rng = random.Random(SEED + 4)
        atoms = ["plain", "x: y", "#hash", "- dash", "true", "123",
                 "1.5", "", "a,b", "ünï ✓", "trailing ", "'q'",
                 'say "hi"', "a#b", "*a", "&a", "!t", "%p", "@a",
                 "`t", "a|b", "2026-01-01", "null", "~", "yes",
                 "a/b", "https://x.example/p?q=1", 0, 1, -5, 3.14,
                 True, False, None, 1000000]

        def rand_val(depth):
            roll = rng.random()
            if depth > 3 or roll < 0.45:
                return rng.choice(atoms)
            if roll < 0.7:
                return [rand_val(depth + 1)
                        for _ in range(rng.randrange(0, 4))]
            return {rng.choice(["a", "b", "key-1", "x.y", "k ey",
                                "geosite:cn"]) + str(rng.randrange(100)):
                    rand_val(depth + 1)
                    for _ in range(rng.randrange(0, 4))}

        for i in range(500):
            data = {"root": rand_val(0), "n": i}
            self.assertEqual(parse_yaml_subset(dump_yaml(data)), data)

    def test_yaml_empty_and_flow_containers(self):
        # Regressions: emitter wrote "- \"{}\"" for empty containers in
        # lists; parser read "- {name: x}" flow proxies as map lines.
        for data in ({"root": [{}, "x"]}, {"root": [[], "x"]},
                     {"a": [{"b": 1}, {}]}):
            self.assertEqual(parse_yaml_subset(dump_yaml(data)), data)
        parsed = parse_yaml_subset(
            "proxies:\n"
            "  - {name: n1, type: ss, server: example.com, "
            "port: 8388}\n")
        self.assertEqual(parsed["proxies"][0]["name"], "n1")
        self.assertEqual(parsed["proxies"][0]["port"], 8388)


class FixAndMcpFuzzTest(unittest.TestCase):
    def test_fix_fuzz_idempotent_never_adds_errors(self):
        rng = random.Random(SEED + 5)
        texts = [(EXAMPLES / name).read_text(encoding="utf-8")
                 for name in ("good-config.json", "bad-config.json",
                              "mihomo-config.yaml", "xray-config.json",
                              "hysteria2-config.yaml", "tuic-config.json",
                              "wireguard.conf")]
        for _ in range(300):
            chars = list(rng.choice(texts))
            for _ in range(rng.randint(0, 8)):
                if chars:
                    chars[rng.randrange(len(chars))] = rng.choice(
                        '{}[]",:0123456789truefalsn ')
            try:
                result = fix_text("".join(chars))
            except ValueError:
                continue
            if result.changed:
                again = fix_text(result.text, core=result.core)
                self.assertFalse(again.changed)
                self.assertEqual(again.text, result.text)
            errors_before = sum(
                1 for f in result.before
                if f.severity is Severity.ERROR)
            errors_after = sum(
                1 for f in result.after
                if f.severity is Severity.ERROR)
            self.assertLessEqual(errors_after, errors_before)

    def test_mcp_fuzz_all_tools(self):
        rng = random.Random(SEED + 6)
        atoms = [None, True, 0, 1.5, "", "ping", [], {}, [1],
                 {"x": 1}, "x" * 100]
        keys = ["text", "core", "lang", "code", "prefix", "to", "from",
                "before", "after", "profile", "platform", "strict"]
        for _ in range(250):
            args = {rng.choice(keys): rng.choice(atoms)
                    for _ in range(rng.randrange(0, 5))}
            for name in TOOL_NAMES:
                try:
                    structured, _is_error = call_tool(name, args)
                    json.dumps(structured, ensure_ascii=False) \
                        .encode("utf-8")
                except ValueError:
                    pass        # _InvalidParams: expected shape error
            line = "".join(rng.choice('{}[]",:0123456789truefalsn ')
                           for _ in range(rng.randrange(0, 200)))
            response = handle_line(line)
            if response is not None:
                json.dumps(response)


def _big_configs(n=10000):
    sing = {
        "dns": {"servers": [
            {"type": "https", "tag": "dns-remote", "server": "1.1.1.1",
             "detour": "proxy"},
            {"type": "fakeip", "tag": "dns-fakeip",
             "inet4_range": "198.18.0.0/15",
             "inet6_range": "2001:2::/48"}],
            "rules": [{"domain_suffix": [f"d{i}.example.com"],
                       "server": "dns-remote"} for i in range(n)],
            "final": "dns-remote"},
        "inbounds": [{"type": "mixed", "tag": "in",
                      "listen": "127.0.0.1", "listen_port": 2080}],
        "outbounds": [
            {"type": "selector", "tag": "proxy",
             "outbounds": ["node-1"]},
            {"type": "vless", "tag": "node-1", "server": "example.com",
             "server_port": 443,
             "uuid": "00000000-0000-4000-8000-000000000000",
             "tls": {"enabled": True, "server_name": "example.com"}},
            {"type": "direct", "tag": "direct"}],
        "route": {"rules": [{"domain_suffix": [f"d{i}.example.com"],
                             "outbound": "direct"} for i in range(n)],
                  "final": "proxy", "auto_detect_interface": True}}
    mihomo = {
        "mixed-port": 7890, "mode": "rule",
        "dns": {"enable": True, "enhanced-mode": "fake-ip",
                "nameserver": ["https://1.1.1.1/dns-query#PROXY"],
                "default-nameserver": ["223.5.5.5"]},
        "proxies": [{"name": "node-1", "type": "vless",
                     "server": "example.com", "port": 443,
                     "uuid": "00000000-0000-4000-8000-000000000000",
                     "tls": True, "servername": "example.com"}],
        "proxy-groups": [{"name": "PROXY", "type": "select",
                          "proxies": ["node-1"]}],
        "rules": [f"DOMAIN-SUFFIX,d{i}.example.com,DIRECT"
                  for i in range(n)] + ["MATCH,PROXY"]}
    xray = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "socks-in", "protocol": "socks",
                      "listen": "127.0.0.1", "port": 10808}],
        "outbounds": [
            {"tag": "proxy", "protocol": "vless",
             "settings": {"vnext": [{
                 "address": "example.com", "port": 443,
                 "users": [{"id": "00000000-0000-4000-8000-"
                                   "000000000000",
                            "encryption": "none"}]}]},
             "streamSettings": {"network": "tcp", "security": "tls",
                                "tlsSettings": {
                                    "serverName": "example.com"}}},
            {"tag": "direct", "protocol": "freedom"}],
        "routing": {"rules": [
            {"type": "field",
             "domain": [f"domain:d{i}.example.com"],
             "outboundTag": "direct"} for i in range(n)] + [
            {"type": "field", "network": "tcp,udp",
             "outboundTag": "proxy"}]},
        "dns": {"servers": ["https://1.1.1.1/dns-query"]}}
    return {"sing-box": sing, "mihomo": mihomo, "xray": xray}


class PerfMemoryTest(unittest.TestCase):
    def test_10k_rule_audit_under_2s_each_core(self):
        for core, config in _big_configs().items():
            start = time.perf_counter()
            findings = audit_config(config, core=core)
            elapsed = time.perf_counter() - start
            self.assertLess(elapsed, 2.0,
                            f"{core} 10k-rule audit took {elapsed:.2f}s")
            self.assertEqual(
                [f for f in findings if f.severity is Severity.ERROR],
                [], core)

    def test_10k_invalid_rules_bounded(self):
        config = {"route": {"rules": [
            {"ip_cidr": ["999.0.0.0/8"], "outbound": "missing"}
            for _ in range(10000)], "final": "missing"},
            "outbounds": [{"type": "direct", "tag": "direct"}]}
        start = time.perf_counter()
        findings = audit_config(config, core="sing-box")
        self.assertLess(time.perf_counter() - start, 2.0)
        self.assertLessEqual(len(findings), 2001)   # findings cap

    def test_10k_explain_diff_and_yaml_parse(self):
        configs = _big_configs()
        start = time.perf_counter()
        explain_config(configs["sing-box"], core="sing-box")
        self.assertLess(time.perf_counter() - start, 2.0)
        changed = copy.deepcopy(configs["sing-box"])
        changed["route"]["rules"].append(
            {"domain_suffix": ["new.example.com"], "outbound": "direct"})
        start = time.perf_counter()
        diff = diff_configs(configs["sing-box"], changed)
        self.assertLess(time.perf_counter() - start, 2.0)
        self.assertEqual(len(diff["routing"]["rules"]["added"]), 1)
        yaml_text = dump_yaml(configs["mihomo"])
        start = time.perf_counter()
        _config, error, _core = parse_config_text(yaml_text, "mihomo")
        self.assertLess(time.perf_counter() - start, 2.0)
        self.assertIsNone(error)

    def test_memory_sanity_10k(self):
        for core, config in _big_configs().items():
            tracemalloc.start()
            try:
                audit_config(config, core=core)
                _current, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            self.assertLess(peak, 64 * 1024 * 1024,
                            f"{core} peak {peak / 1e6:.1f}MB")

    def test_convert_many_nodes_fast(self):
        nodes = [Node("vless", f"n{i}.example.com", 443,
                      name=f"node-{i}",
                      uuid="00000000-0000-4000-8000-000000000000",
                      security="tls", sni=f"n{i}.example.com")
                 for i in range(500)]
        text, _ = generate_and_verify(nodes, "sing-box")
        start = time.perf_counter()
        result = convert_text(text, "mihomo")
        self.assertLess(time.perf_counter() - start, 2.0)
        self.assertEqual(len(result.nodes), 500)


if __name__ == "__main__":
    unittest.main()
