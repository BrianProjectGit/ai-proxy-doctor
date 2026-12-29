"""Convert / explain / diff: cross-core round-trips and semantics."""

import copy
import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict
from pathlib import Path

from ai_proxy_doctor import (ConvertError, Severity, audit_config,
                          convert_config, convert_text, diff_configs,
                          explain_config, extract_nodes,
                          summarize_config)
from ai_proxy_doctor.cli import main, parse_config_text
from ai_proxy_doctor.generate import generate_and_verify, parse_link

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
UUID = "00000000-0000-4000-8000-000000000000"
PBK = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
PW = "correct-horse-battery-staple"

LINKS = {
    "vless-reality": (
        f"vless://{UUID}@example.com:443?security=reality&pbk={PBK}"
        "&sid=0123456789abcdef&sni=www.microsoft.com"
        "&flow=xtls-rprx-vision&fp=chrome#Reality"),
    "vless-ws": (
        f"vless://{UUID}@ws.example.com:8443?security=tls"
        "&sni=cdn.example.com&type=ws&host=cdn.example.com"
        "&path=%2Fws-path&alpn=h2,http/1.1#WS"),
    "vless-grpc": (
        f"vless://{UUID}@grpc.example.com:443?security=tls"
        "&sni=grpc.example.com&type=grpc&serviceName=GunService#GRPC"),
    "vless-httpupgrade": (
        f"vless://{UUID}@up.example.com:443?security=tls"
        "&sni=up.example.com&type=httpupgrade&host=up.example.com"
        "&path=%2Fup#Upgrade"),
    "vmess-ws": (
        f"vmess://{UUID}@vm.example.com:443?security=tls"
        "&sni=vm.example.com&type=ws&host=vm.example.com&path=%2Fvm#VM"),
    "vmess-plain": f"vmess://{UUID}@vm2.example.com:10086#VMPlain",
    "trojan-ws": (
        f"trojan://{PW}@tr.example.com:443?sni=tr.example.com"
        "&type=ws&host=tr.example.com&path=%2Ftrojan#Trojan"),
    "trojan-tcp": f"trojan://{PW}@tr2.example.com:443"
                  "?sni=tr2.example.com#TrojanTCP",
    "ss": "ss://YWVzLTI1Ni1nY206Y29ycmVjdC1ob3JzZS1iYXR0ZXJ5"
          "@ss.example.com:8388#SS",
    "ss-plugin": (
        "ss://YWVzLTEyOC1nY206Y29ycmVjdC1ob3JzZS1iYXR0ZXJ5"
        "@plugin.example.com:443/?plugin=obfs-local%3Bobfs%3Dhttp"
        "%3Bobfs-host%3Dcdn.example.com#SSPlugin"),
    "hy2": (f"hysteria2://{PW}@hy.example.com:443?sni=hy.example.com"
            "&obfs=salamander&obfs-password=obfs-secret-value"
            "&mport=20000-30000&hop-interval=30&up=50&down=100#HY2"),
    "tuic": (f"tuic://{UUID}:{PW}@tuic.example.com:443"
             "?sni=tuic.example.com&congestion_control=bbr"
             "&udp_relay_mode=native&alpn=h3#TUIC"),
}
CORES = ("sing-box", "mihomo", "xray")
# (link, target) pairs that must fail loudly instead of emitting.
INCOMPATIBLE = {
    ("hy2", "xray"), ("tuic", "xray"), ("ss-plugin", "xray"),
}


def normalised(node):
    """Node dict modulo documented template normalisations."""
    data = asdict(node)
    if data["security"] == "reality" and not data["fingerprint"]:
        data["fingerprint"] = "chrome"      # mihomo template default
    if data["protocol"] in ("hysteria2", "tuic") and not data["alpn"]:
        data["alpn"] = ["h3"]
    for key in ("up", "down"):              # "50" vs "50 Mbps"
        digits = "".join(ch for ch in str(data[key]) if ch.isdigit())
        data[key] = digits
    data["ports"] = data["ports"].replace(":", "-")
    data["hop_interval"] = data["hop_interval"].rstrip("s")
    return data


def errors(findings):
    return [f for f in findings if f.severity is Severity.ERROR]


class ConvertMatrixTest(unittest.TestCase):
    def test_every_node_every_core_pair(self):
        checked = 0
        for name, link in LINKS.items():
            node = parse_link(link)
            for source in CORES:
                if (name, source) in INCOMPATIBLE:
                    continue
                text, _ = generate_and_verify([node], source)
                config, error, resolved = parse_config_text(text, source)
                self.assertIsNone(error, (name, source))
                for target in CORES:
                    if (name, target) in INCOMPATIBLE:
                        with self.assertRaises(ConvertError,
                                               msg=(name, target)):
                            convert_config(config, target,
                                           source_core=resolved)
                        continue
                    result = convert_config(config, target,
                                            source_core=resolved)
                    self.assertEqual(errors(result.findings), [],
                                     (name, source, target))
                    # Re-audit the emitted text independently.
                    parsed, error, core = parse_config_text(
                        result.text, target)
                    self.assertIsNone(error)
                    self.assertEqual(
                        errors(audit_config(parsed, core=core)), [],
                        (name, source, target))
                    extracted, _, _ = extract_nodes(parsed, target)
                    self.assertEqual(len(extracted), 1)
                    self.assertEqual(normalised(extracted[0]),
                                     normalised(node),
                                     (name, source, target))
                    checked += 1
        # 12 nodes x up to 9 pairs, minus incompatible: guard against
        # the matrix silently shrinking.
        self.assertGreaterEqual(checked, 90)

    def test_xhttp_to_singbox_fails_but_mihomo_xray_round_trip(self):
        node = parse_link(
            f"vless://{UUID}@xh.example.com:443?security=tls"
            "&sni=xh.example.com&type=xhttp&host=xh.example.com"
            "&path=%2Fxh#XH")
        text, _ = generate_and_verify([node], "xray")
        config, _, _ = parse_config_text(text, "xray")
        with self.assertRaises(ConvertError):
            convert_config(config, "sing-box", source_core="xray")
        result = convert_config(config, "mihomo", source_core="xray")
        parsed, _, _ = parse_config_text(result.text, "mihomo")
        extracted, _, _ = extract_nodes(parsed, "mihomo")
        self.assertEqual(normalised(extracted[0]), normalised(node))

    def test_multi_node_names_and_protocols_preserved(self):
        nodes = [parse_link(LINKS[k]) for k in
                 ("vless-reality", "trojan-ws", "ss", "hy2", "tuic")]
        for source in ("sing-box", "mihomo"):
            text, _ = generate_and_verify(nodes, source)
            for target in ("sing-box", "mihomo"):
                result = convert_text(text, target)
                self.assertEqual([n.name for n in result.nodes],
                                 [n.name for n in nodes])
                parsed, _, _ = parse_config_text(result.text, target)
                extracted, _, _ = extract_nodes(parsed, target)
                self.assertEqual([normalised(n) for n in extracted],
                                 [normalised(n) for n in nodes])

    def test_examples_convert_with_zero_errors(self):
        for filename, source in (("good-config.json", "sing-box"),
                                 ("mihomo-config.yaml", "mihomo"),
                                 ("xray-config.json", "xray"),
                                 ("clash-mode-config.json", "sing-box")):
            text = (EXAMPLES / filename).read_text(encoding="utf-8")
            for target in CORES:
                result = convert_text(text, target)
                self.assertEqual(errors(result.findings), [],
                                 (filename, target))
                self.assertEqual(result.source_core, source)

    def test_profiles_and_platforms(self):
        text = (EXAMPLES / "good-config.json").read_text(encoding="utf-8")
        for profile in ("split", "global", "minimal"):
            for platform in ("ios", "android", "desktop"):
                for target in CORES:
                    result = convert_text(text, target, profile=profile,
                                          platform=platform)
                    self.assertEqual(errors(result.findings), [])


class ConvertHonestyTest(unittest.TestCase):
    def test_skipped_and_warnings_are_reported(self):
        config = {
            "outbounds": [
                {"type": "vless", "tag": "node", "server": "example.com",
                 "server_port": 443, "uuid": UUID, "detour": "other",
                 "tls": {"enabled": True, "server_name": "example.com"}},
                {"type": "wireguard", "tag": "wg",
                 "server": "wg.example.com", "server_port": 51820},
                {"type": "selector", "tag": "proxy",
                 "outbounds": ["node"]},
                {"type": "direct", "tag": "direct"},
            ]}
        result = convert_config(config, "mihomo", source_core="sing-box")
        self.assertTrue(any("wireguard" in s for s in result.skipped))
        self.assertFalse(any("selector" in s for s in result.skipped))
        self.assertTrue(any("detour" in w for w in result.warnings))
        self.assertTrue(any("regenerated" in w
                            for w in result.warnings))

    def test_spiderx_and_packet_encoding_warnings(self):
        config = {"outbounds": [{
            "tag": "node", "protocol": "vless",
            "settings": {"vnext": [{
                "address": "example.com", "port": 443,
                "users": [{"id": UUID, "encryption": "none",
                           "flow": "xtls-rprx-vision"}]}]},
            "streamSettings": {
                "network": "tcp", "security": "reality",
                "realitySettings": {
                    "serverName": "www.microsoft.com",
                    "publicKey": PBK, "shortId": "abcd",
                    "fingerprint": "chrome", "spiderX": "/spider"}}}]}
        result = convert_config(config, "sing-box", source_core="xray")
        self.assertTrue(any("spiderX" in w for w in result.warnings))
        # ...but preserved into xray.
        back = convert_config(config, "xray", source_core="xray")
        self.assertIn("/spider", back.text)
        self.assertFalse(any("spiderX" in w for w in back.warnings))

    def test_xray_multi_vnext_users_expand(self):
        config = {"outbounds": [{
            "tag": "pool", "protocol": "vless",
            "settings": {"vnext": [
                {"address": "a.example.com", "port": 443,
                 "users": [{"id": UUID, "encryption": "none"}]},
                {"address": "b.example.com", "port": 8443,
                 "users": [{"id": UUID, "encryption": "none"},
                           {"id": UUID, "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp", "security": "tls",
                               "tlsSettings": {
                                   "serverName": "a.example.com"}}}]}
        nodes, _, _ = extract_nodes(config, "xray")
        self.assertEqual([n.name for n in nodes],
                         ["pool", "pool-2", "pool-3"])
        self.assertEqual([n.server for n in nodes],
                         ["a.example.com", "b.example.com",
                          "b.example.com"])

    def test_insecure_and_malformed_refused_secret_free(self):
        canary = "canary-password-value"
        insecure = {"proxies": [{
            "name": "n", "type": "trojan", "server": "example.com",
            "port": 443, "password": canary, "skip-cert-verify": True}]}
        with self.assertRaises(ConvertError) as ctx:
            convert_config(insecure, "sing-box", source_core="mihomo")
        self.assertNotIn(canary, str(ctx.exception))
        malformed = {"outbounds": [{
            "type": "trojan", "tag": "n", "server": "example.com",
            "server_port": "not-a-port", "password": canary}]}
        with self.assertRaises(ConvertError) as ctx:
            convert_config(malformed, "xray", source_core="sing-box")
        self.assertNotIn(canary, str(ctx.exception))

    def test_no_nodes_and_bad_cores(self):
        with self.assertRaises(ConvertError):
            convert_config({"outbounds": [{"type": "direct",
                                           "tag": "direct"}]},
                           "mihomo", source_core="sing-box")
        with self.assertRaises(ConvertError):
            convert_config({}, "wireguard", source_core="sing-box")
        with self.assertRaises(ConvertError):
            convert_config({}, "mihomo", source_core="hysteria2")
        with self.assertRaises(ConvertError):
            convert_text("{not json", "mihomo")
        with self.assertRaises(ConvertError):
            convert_config({}, "mihomo", profile="bogus")

    def test_proxy_providers_skipped_note(self):
        config = {
            "proxies": [{"name": "n", "type": "ss",
                         "server": "ss.example.com", "port": 8388,
                         "cipher": "aes-256-gcm", "password": PW}],
            "proxy-providers": {"airport": {"type": "http",
                                            "url": "https://x.example"}}}
        result = convert_config(config, "sing-box",
                                source_core="mihomo")
        self.assertTrue(any("proxy-providers" in s
                            for s in result.skipped))


class ConvertCliTest(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_convert_cli_text_json_output_file(self):
        source = str(EXAMPLES / "good-config.json")
        code, out, err = self.run_cli(
            ["convert", source, "--to", "xray"])
        self.assertEqual(code, 0)
        json.loads(out)                       # config on stdout
        self.assertIn("sing-box -> xray", err)
        self.assertIn("regenerated", err)
        code, out, _ = self.run_cli(
            ["convert", source, "--to", "mihomo", "--format", "json"])
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["nodes"], 1)
        self.assertIn("proxies:", payload["config"])
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "out.yaml")
            code, out, _ = self.run_cli(
                ["convert", source, "--to", "mihomo", "-o", target])
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
            if os.name == "posix":  # mode bits do not exist on Windows
                self.assertEqual(stat.S_IMODE(os.stat(target).st_mode),
                                 0o600)

    def test_convert_cli_failures(self):
        hy2 = {"outbounds": [{
            "type": "hysteria2", "tag": "n", "server": "hy.example.com",
            "server_port": 443, "password": PW,
            "tls": {"enabled": True, "server_name": "hy.example.com"}}]}
        with tempfile.NamedTemporaryFile(
                "w", suffix=".json", delete=False) as handle:
            json.dump(hy2, handle)
            path = handle.name
        code, out, err = self.run_cli(["convert", path, "--to", "xray"])
        self.assertEqual(code, 2)  # invalid input, unified exit code
        self.assertEqual(out, "")             # nothing emitted
        self.assertIn("Xray does not support", err)
        code, _, _ = self.run_cli(
            ["convert", "/nonexistent.json", "--to", "xray"])
        self.assertEqual(code, 2)


class ExplainTest(unittest.TestCase):
    def test_examples_en_and_zh(self):
        for filename in ("good-config.json", "mihomo-config.yaml",
                         "xray-config.json", "hysteria2-config.yaml",
                         "tuic-config.json", "wireguard.conf"):
            text = (EXAMPLES / filename).read_text(encoding="utf-8")
            config, error, core = parse_config_text(text)
            self.assertIsNone(error, filename)
            en = explain_config(config, core=core, lang="en")
            zh = explain_config(config, core=core, lang="zh")
            self.assertIn(core, en)
            self.assertIn("配置", zh)
            self.assertNotIn("00000000-0000", en + zh)

    def test_plain_language_interpretation(self):
        good = json.loads((EXAMPLES / "good-config.json")
                          .read_text(encoding="utf-8"))
        text = explain_config(good, lang="en")
        self.assertIn("FakeIP is on", text)
        self.assertIn("Split routing", text)
        self.assertIn("proxy path", text)
        leaky = copy.deepcopy(good)
        leaky["route"]["final"] = "direct"
        self.assertIn("leaks by default",
                      explain_config(leaky, lang="en"))
        self.assertIn("泄漏", explain_config(leaky, lang="zh"))
        global_cfg = {"mode": "global", "proxies": [],
                      "rules": ["MATCH,PROXY"]}
        self.assertIn("GLOBAL", explain_config(global_cfg,
                                               core="mihomo"))
        clash = json.loads((EXAMPLES / "clash-mode-config.json")
                           .read_text(encoding="utf-8"))
        self.assertIn("Clash modes present",
                      explain_config(clash, lang="en"))

    def test_secrets_never_shown(self):
        canary = "canary-secret-value"
        config = {"outbounds": [
            {"type": "trojan", "tag": "n", "server": "example.com",
             "server_port": 443, "password": canary,
             "tls": {"enabled": True, "server_name": "example.com"}},
            {"type": "direct", "tag": "direct"}]}
        for lang in ("en", "zh"):
            self.assertNotIn(canary, explain_config(config, lang=lang))
        summary = summarize_config(config)
        self.assertNotIn(canary, json.dumps(summary))
        self.assertTrue(summary["nodes"][0]["credential"])

    def test_malformed_never_crashes_and_caps_lists(self):
        for junk in (None, [], "x", 42, {"outbounds": "nope"},
                     {"dns": [1, 2], "route": {"rules": [None, 3]}},
                     {"proxies": [{"type": ["x"]}]}):
            summary = summarize_config(junk)
            json.dumps(summary)
            explain_config(junk, lang="zh")
        big = {"route": {"rules": [
            {"domain_suffix": [f"d{i}.example.com"],
             "outbound": "direct"} for i in range(10000)],
            "final": "direct"},
            "outbounds": [{"type": "direct", "tag": "direct"}]}
        text = explain_config(big)
        self.assertIn("more", text)
        self.assertLess(len(text.splitlines()), 60)

    def test_explain_cli(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["explain", "--lang", "zh",
                         str(EXAMPLES / "good-config.json")])
        self.assertEqual(code, 0)
        self.assertIn("这个 sing-box 配置", out.getvalue())
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["explain", "--format", "json",
                         str(EXAMPLES / "mihomo-config.yaml")])
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["core"], "mihomo")
        self.assertEqual(payload["counts"]["nodes"], 1)
        with redirect_stdout(io.StringIO()), \
                redirect_stderr(io.StringIO()):
            self.assertEqual(main(["explain", "/nonexistent"]), 2)


class DiffTest(unittest.TestCase):
    def base(self):
        return json.loads((EXAMPLES / "good-config.json")
                          .read_text(encoding="utf-8"))

    def test_identical_despite_reformat_and_key_order(self):
        before = self.base()
        after = json.loads(json.dumps(before, sort_keys=True))
        diff = diff_configs(before, after)
        self.assertTrue(diff["identical"])
        self.assertTrue(diff_configs(before, before)["identical"])

    def test_node_added_removed_changed_credentials_hidden(self):
        before = self.base()
        after = copy.deepcopy(before)
        after["outbounds"][0]["server"] = "other.example.com"
        after["outbounds"][0]["server_port"] = 8443
        after["outbounds"][0]["uuid"] = \
            "11111111-1111-4111-8111-111111111111"
        after["outbounds"].append(
            {"type": "trojan", "tag": "extra", "server": "t.example.com",
             "server_port": 443, "password": "canary-secret-value",
             "tls": {"enabled": True, "server_name": "t.example.com"}})
        diff = diff_configs(before, after)
        self.assertFalse(diff["identical"])
        self.assertEqual([n["name"] for n in diff["nodes"]["added"]],
                         ["extra"])
        changed = diff["nodes"]["changed"][0]["changes"]
        fields = {c["field"] for c in changed}
        self.assertTrue({"server", "port", "credentials"} <= fields)
        blob = json.dumps(diff)
        self.assertNotIn("canary-secret-value", blob)
        self.assertNotIn("11111111-1111", blob)
        # Antisymmetry: swapping swaps added/removed.
        reverse = diff_configs(after, before)
        self.assertEqual([n["name"] for n in reverse["nodes"]["removed"]],
                         ["extra"])

    def test_rules_added_removed_reordered(self):
        before = self.base()
        after = copy.deepcopy(before)
        after["route"]["rules"] = list(
            reversed(after["route"]["rules"]))
        diff = diff_configs(before, after)
        self.assertTrue(diff["routing"]["rules"]["reordered"])
        self.assertEqual(diff["routing"]["rules"]["added"], [])
        after["route"]["rules"].append(
            {"domain_suffix": ["new.example.com"],
             "outbound": "direct"})
        after["dns"]["final"] = "dns-local"
        after["route"]["final"] = "direct"
        diff = diff_configs(before, after)
        self.assertEqual(len(diff["routing"]["rules"]["added"]), 1)
        self.assertEqual(diff["dns"]["final"],
                         {"from": "dns-remote", "to": "dns-local"})
        self.assertEqual(diff["routing"]["final"]["to"], "direct")

    def test_cross_core_converted_nodes_unchanged(self):
        nodes = [parse_link(LINKS[k]) for k in
                 ("vless-reality", "trojan-ws", "ss")]
        text, _ = generate_and_verify(nodes, "sing-box")
        source, _, _ = parse_config_text(text, "sing-box")
        converted = convert_text(text, "mihomo")
        target, _, _ = parse_config_text(converted.text, "mihomo")
        diff = diff_configs(source, target)
        self.assertEqual(diff["nodes"]["added"], [])
        self.assertEqual(diff["nodes"]["removed"], [])
        self.assertEqual(diff["nodes"]["changed"], [])
        self.assertEqual(diff["core"],
                         {"from": "sing-box", "to": "mihomo"})

    def test_diff_cli_exit_codes_and_zh(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = os.path.join(tmp, "a.json")
            b = os.path.join(tmp, "b.json")
            Path(a).write_text(json.dumps(self.base()), encoding="utf-8", newline="\n")
            changed = self.base()
            changed["route"]["final"] = "direct"
            Path(b).write_text(json.dumps(changed), encoding="utf-8", newline="\n")
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(["diff", a, a]), 0)
            self.assertIn("No semantic differences", out.getvalue())
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(["diff", "--lang", "zh", a, b]), 1)
            self.assertIn("语义差异", out.getvalue())
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(
                    main(["diff", "--format", "json", a, b]), 1)
            self.assertFalse(json.loads(out.getvalue())["identical"])
            with redirect_stdout(io.StringIO()), \
                    redirect_stderr(io.StringIO()):
                self.assertEqual(main(["diff", a, "/nonexistent"]), 2)


class McpDeepenToolsTest(unittest.TestCase):
    def test_convert_explain_diff_tools(self):
        from ai_proxy_doctor.mcp_server import call_tool

        text = (EXAMPLES / "good-config.json").read_text(encoding="utf-8")
        payload, is_error = call_tool(
            "convert_config", {"text": text, "to": "mihomo"})
        self.assertFalse(is_error)
        self.assertTrue(payload["ok"])
        self.assertIn("proxies:", payload["config"])
        with self.assertRaises(ValueError):
            call_tool("convert_config", {"text": text, "to": "wireguard"})
        payload, is_error = call_tool(
            "explain_config", {"text": text, "lang": "zh"})
        self.assertFalse(is_error)
        self.assertIn("配置", payload["explanation"])
        self.assertNotIn("00000000-0000",
                         json.dumps(payload["summary"]))
        payload, is_error = call_tool(
            "diff_configs", {"before": text, "after": text})
        self.assertFalse(is_error)
        self.assertTrue(payload["identical"])


if __name__ == "__main__":
    unittest.main()
