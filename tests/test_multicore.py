import io
import json
import random
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from ai_proxy_doctor import Severity, audit_config, detect_core
from ai_proxy_doctor.cli import main
from ai_proxy_doctor.cores import parse_yaml_subset

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def codes(findings):
    return {f.code for f in findings}


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class RenameCompatTest(unittest.TestCase):
    def test_old_packages_gone(self):
        # No import shims: old names must not resolve (rename 2026-12-15).
        import importlib.util
        self.assertIsNone(importlib.util.find_spec("sing_box_doctor"))
        self.assertIsNone(importlib.util.find_spec("proxy_doctor"))

    def test_version_matches_package(self):
        import pathlib
        import re

        import ai_proxy_doctor
        pyproject = (pathlib.Path(__file__).resolve().parent.parent
                     / "pyproject.toml").read_text(encoding="utf-8")
        declared = re.search(r'^version = "([^"]+)"', pyproject,
                             re.M).group(1)
        self.assertEqual(ai_proxy_doctor.__version__, declared)


class DetectTest(unittest.TestCase):
    def test_detect_each_core(self):
        self.assertEqual(detect_core({"outbounds": [{"type": "direct"}],
                                      "dns": {"servers": []}}), "sing-box")
        self.assertEqual(detect_core({"inbounds": [{"protocol": "socks"}]}),
                         "xray")
        self.assertEqual(detect_core({"routing": {"rules": [
            {"outboundTag": "direct"}]}}), "xray")
        self.assertEqual(detect_core({"proxies": [], "rules": []}), "mihomo")
        self.assertEqual(detect_core({"mixed-port": 7890}), "mihomo")
        self.assertEqual(detect_core("junk"), "sing-box")
        self.assertEqual(detect_core({}), "sing-box")

    def test_unknown_core_raises(self):
        with self.assertRaises(ValueError):
            audit_config({}, core="clash")


class XrayTest(unittest.TestCase):
    def test_open_proxy_and_freedom(self):
        cfg = {"inbounds": [{"protocol": "socks", "listen": "0.0.0.0",
                             "port": 1080}],
               "outbounds": [{"protocol": "freedom", "tag": "direct"}]}
        found = codes(audit_config(cfg))
        self.assertIn("xray/open-proxy-inbound", found)
        self.assertIn("xray/freedom-first-outbound", found)

    def test_listen_default_warns_not_errors(self):
        cfg = {"inbounds": [{"protocol": "http", "port": 8080}],
               "outbounds": [{"protocol": "vless", "tag": "proxy"}]}
        findings = audit_config(cfg)
        match = [f for f in findings if f.code == "xray/inbound-listen-default"]
        self.assertEqual(len(match), 1)
        self.assertIs(match[0].severity, Severity.WARN)

    def test_auth_and_loopback_clean(self):
        cfg = {"inbounds": [{"protocol": "socks", "listen": "127.0.0.1",
                             "port": 1080}],
               "outbounds": [{"protocol": "vless", "tag": "proxy"}]}
        self.assertEqual(audit_config(cfg), [])

    def test_reality_server_checks(self):
        cfg = {"inbounds": [{"protocol": "vless", "port": 443,
                             "streamSettings": {"security": "reality",
                                                "realitySettings": {
                                                    "privateKey": "x"}}}],
               "outbounds": [{"protocol": "freedom", "tag": "direct"}]}
        found = codes(audit_config(cfg))
        self.assertIn("xray/reality-no-dest", found)
        self.assertIn("xray/reality-no-server-names", found)
        self.assertIn("xray/reality-no-short-ids", found)

    def test_tls_insecure_and_routing_and_dns_and_log(self):
        cfg = {
            "log": {"loglevel": "debug"},
            "inbounds": [{"protocol": "socks", "listen": "127.0.0.1",
                          "port": 1080}],
            "outbounds": [{"protocol": "vless", "tag": "proxy",
                           "streamSettings": {"security": "tls",
                                              "tlsSettings": {
                                                  "allowInsecure": True}}}],
            "routing": {"rules": [{"type": "field", "outboundTag": "ghost"},
                                  {"type": "field", "balancerTag": "nope"}]},
            "dns": {"servers": ["8.8.8.8", "https://1.1.1.1/dns-query"]},
        }
        found = codes(audit_config(cfg))
        self.assertTrue({"xray/tls-allow-insecure",
                         "xray/routing-outbound-undefined",
                         "xray/routing-balancer-undefined",
                         "xray/dns-plaintext", "xray/log-debug"} <= found)

    def test_api_exposed_and_duplicate_tag(self):
        cfg = {"api": {"tag": "api", "services": ["HandlerService"]},
               "inbounds": [
                   {"tag": "api", "protocol": "dokodemo-door",
                    "listen": "0.0.0.0", "port": 10085},
                   {"tag": "api", "protocol": "socks",
                    "listen": "127.0.0.1", "port": 1080}],
               "outbounds": [{"protocol": "vless", "tag": "proxy"}]}
        found = codes(audit_config(cfg))
        self.assertIn("xray/api-exposed", found)
        self.assertIn("xray/duplicate-tag", found)

    def test_example_clean(self):
        cfg = json.loads((EXAMPLES / "xray-config.json").read_text(encoding="utf-8"))
        self.assertEqual(audit_config(cfg), [])


class MihomoTest(unittest.TestCase):
    def test_exposure_and_groups_and_rules(self):
        cfg = {"allow-lan": True, "external-controller": "0.0.0.0:9090",
               "proxies": [{"name": "a"}, {"name": "a"}],
               "proxy-groups": [{"name": "PROXY", "proxies": ["a", "ghost"]},
                                {"name": "EMPTY", "proxies": []}],
               "rules": ["DOMAIN,example.com,NOPE"]}
        found = codes(audit_config(cfg))
        self.assertTrue({"mihomo/allow-lan-no-auth",
                         "mihomo/controller-public-no-secret",
                         "mihomo/duplicate-name",
                         "mihomo/group-member-undefined",
                         "mihomo/group-empty",
                         "mihomo/rule-target-undefined",
                         "mihomo/rules-no-match"} <= found)

    def test_dns_and_tun(self):
        cfg = {"dns": {"enable": True, "enhanced-mode": "fake-ip",
                       "fake-ip-range": "192.168.0.0/16",
                       "nameserver": ["8.8.8.8"]},
               "tun": {"enable": True},
               "rules": ["MATCH,DIRECT"]}
        found = codes(audit_config(cfg))
        self.assertTrue({"mihomo/fake-ip-range-overlap",
                         "mihomo/dns-plaintext",
                         "mihomo/tun-no-auto-route",
                         "mihomo/tun-no-strict-route"} <= found)

    def test_yaml_example_clean_via_cli(self):
        code, out, _ = run(str(EXAMPLES / "mihomo-config.yaml"))
        self.assertEqual(code, 0)
        self.assertIn("ai-proxy-doctor:", out)
        self.assertIn("score 100/100", out)

    def test_yaml_parser_shapes(self):
        parsed = parse_yaml_subset(
            "mixed-port: 7890\nallow-lan: true\n"
            "dns:\n  enable: true\n  nameserver:\n    - https://1.1.1.1/dns-query\n"
            "proxies:\n  - name: a # comment\n    type: ss\n    port: 8388\n"
            "rules:\n  - MATCH,PROXY\nempty:\nquoted: \"x: y\"\nflow: [1, two]\n")
        self.assertEqual(parsed["mixed-port"], 7890)
        self.assertIs(parsed["allow-lan"], True)
        self.assertEqual(parsed["dns"]["nameserver"],
                         ["https://1.1.1.1/dns-query"])
        self.assertEqual(parsed["proxies"][0]["name"], "a")
        self.assertEqual(parsed["proxies"][0]["port"], 8388)
        self.assertEqual(parsed["rules"], ["MATCH,PROXY"])
        self.assertIsNone(parsed["empty"])
        self.assertEqual(parsed["quoted"], "x: y")
        self.assertEqual(parsed["flow"], [1, "two"])

    def test_yaml_parser_never_crashes(self):
        rng = random.Random(20261214)
        base = (EXAMPLES / "mihomo-config.yaml").read_text(encoding="utf-8")
        alphabet = "abcxyz:-\n #[]{}'\"0123456789.,|>"
        for _ in range(600):
            text = list(base)
            for _ in range(rng.randint(1, 30)):
                op = rng.random()
                if not text:
                    break
                i = rng.randrange(len(text))
                if op < 0.4:
                    text[i] = rng.choice(alphabet)
                elif op < 0.7:
                    del text[i]
                else:
                    text.insert(i, rng.choice(alphabet))
            try:
                result = parse_yaml_subset("".join(text))
                audit_config(result, core="mihomo")
            except ValueError:
                pass  # documented failure mode; anything else is a bug


class CliCoreTest(unittest.TestCase):
    def test_agent_format_has_core(self):
        code, out, _ = run("--format", "agent",
                           str(EXAMPLES / "xray-config.json"))
        payload = json.loads(out)
        self.assertEqual(payload["core"], "xray")
        self.assertEqual(payload["tool"]["name"], "ai-proxy-doctor")
        self.assertEqual(code, 0)

    def test_explicit_core_override(self):
        code, out, _ = run("--core", "mihomo", "--format", "agent",
                           str(EXAMPLES / "mihomo-config.yaml"))
        self.assertEqual(json.loads(out)["core"], "mihomo")
        self.assertEqual(code, 0)

    def test_sing_box_still_default(self):
        code, out, _ = run("--format", "agent",
                           str(EXAMPLES / "good-config.json"))
        self.assertEqual(json.loads(out)["core"], "sing-box")


if __name__ == "__main__":
    unittest.main()
