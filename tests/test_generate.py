import base64
import io
import json
import os
import random
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from ai_proxy_doctor.checks import Severity, audit_config
from ai_proxy_doctor.cli import main
from ai_proxy_doctor.cores import parse_yaml_subset
from ai_proxy_doctor.generate import (
    GenerateError,
    dump_yaml,
    fetch_subscription,
    generate_and_verify,
    generate_config,
    load_nodes,
    parse_link,
    parse_subscription_text,
    validate_fetch_url,
)

UUID = "00000000-0000-4000-8000-000000000000"
PBK = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

VLESS_REALITY = (
    f"vless://{UUID}@example.com:443?security=reality&pbk={PBK}"
    "&sid=0123456789abcdef&sni=www.microsoft.com"
    "&flow=xtls-rprx-vision&fp=chrome&type=tcp#Tokyo%20Reality")
VLESS_WS_TLS = (
    f"vless://{UUID}@ws.example.com:8443?security=tls&sni=cdn.example.com"
    "&type=ws&host=cdn.example.com&path=%2Fws-path&alpn=h2%2Chttp%2F1.1#WS")
VLESS_GRPC = (
    f"vless://{UUID}@grpc.example.com:443?security=tls"
    "&sni=grpc.example.com&type=grpc&serviceName=GunService#GRPC")
VMESS_JSON = {
    "v": "2", "ps": "VM Node", "add": "vm.example.com", "port": "443",
    "id": UUID, "aid": "0", "scy": "auto", "net": "ws",
    "host": "cdn.example.com", "path": "/vmess", "tls": "tls",
    "sni": "cdn.example.com",
}
VMESS = "vmess://" + base64.b64encode(
    json.dumps(VMESS_JSON).encode()).decode()
TROJAN = ("trojan://p%40ss%3Aword@tr.example.com:443?sni=tr.example.com"
          "&type=ws&host=tr.example.com&path=%2Ftrojan#Trojan%20Node")
SS_SIP002 = ("ss://" + base64.urlsafe_b64encode(
    b"aes-256-gcm:secretpass").decode().rstrip("=")
    + "@ss.example.com:8388#SS%20Node")
SS_LEGACY = "ss://" + base64.b64encode(
    b"chacha20-ietf-poly1305:legacypass@legacy.example.com:1080").decode() \
    + "#Legacy"
SS_PLUGIN = ("ss://" + base64.urlsafe_b64encode(
    b"aes-128-gcm:pluginpass").decode().rstrip("=")
    + "@plugin.example.com:443/?plugin=obfs-local%3Bobfs%3Dhttp"
      "%3Bobfs-host%3Dcdn.example.com#Plugin")
HY2 = ("hysteria2://hy2pass@hy.example.com:443?sni=hy.example.com"
       "&obfs=salamander&obfs-password=obfspass#HY2%20Node")
HY2_ALIAS_PORTS = "hy2://hy2pass@hy.example.com:20000-30000?sni=hy.example.com#HY2Ports"
TUIC = (f"tuic://{UUID}:tuicpass@tuic.example.com:443"
        "?sni=tuic.example.com&congestion_control=bbr"
        "&udp_relay_mode=native&alpn=h3#TUIC%20Node")
ALL_LINKS = [VLESS_REALITY, VMESS, TROJAN, SS_SIP002, HY2, TUIC]


def errors(findings):
    return [f for f in findings if f.severity is Severity.ERROR]


class LinkParserTest(unittest.TestCase):
    def test_vless_reality(self):
        node = parse_link(VLESS_REALITY)
        self.assertEqual(node.protocol, "vless")
        self.assertEqual(node.server, "example.com")
        self.assertEqual(node.port, 443)
        self.assertEqual(node.uuid, UUID)
        self.assertEqual(node.security, "reality")
        self.assertEqual(node.reality_public_key, PBK)
        self.assertEqual(node.reality_short_id, "0123456789abcdef")
        self.assertEqual(node.sni, "www.microsoft.com")
        self.assertEqual(node.flow, "xtls-rprx-vision")
        self.assertEqual(node.fingerprint, "chrome")
        self.assertEqual(node.name, "Tokyo Reality")

    def test_vless_ws_and_grpc(self):
        ws = parse_link(VLESS_WS_TLS)
        self.assertEqual((ws.transport, ws.host, ws.path),
                         ("ws", "cdn.example.com", "/ws-path"))
        self.assertEqual(ws.alpn, ["h2", "http/1.1"])
        grpc = parse_link(VLESS_GRPC)
        self.assertEqual((grpc.transport, grpc.service_name),
                         ("grpc", "GunService"))

    def test_vmess_base64_json(self):
        node = parse_link(VMESS)
        self.assertEqual(node.protocol, "vmess")
        self.assertEqual(node.server, "vm.example.com")
        self.assertEqual(node.transport, "ws")
        self.assertEqual(node.security, "tls")
        self.assertEqual(node.name, "VM Node")

    def test_vmess_aead_uri_form(self):
        node = parse_link(
            f"vmess://{UUID}@vm2.example.com:443?security=tls"
            "&sni=vm2.example.com&type=ws&host=vm2.example.com&path=%2Fx#V2")
        self.assertEqual(node.protocol, "vmess")
        self.assertEqual(node.transport, "ws")

    def test_trojan_percent_decoded_password(self):
        node = parse_link(TROJAN)
        self.assertEqual(node.password, "p@ss:word")
        self.assertEqual(node.security, "tls")
        self.assertEqual(node.transport, "ws")

    def test_ss_sip002_legacy_and_plugin(self):
        sip = parse_link(SS_SIP002)
        self.assertEqual((sip.method, sip.password, sip.port),
                         ("aes-256-gcm", "secretpass", 8388))
        legacy = parse_link(SS_LEGACY)
        self.assertEqual((legacy.method, legacy.server, legacy.port),
                         ("chacha20-ietf-poly1305",
                          "legacy.example.com", 1080))
        plugin = parse_link(SS_PLUGIN)
        self.assertIn("obfs-local", plugin.plugin)
        plain = parse_link("ss://aes-256-gcm:plainpass@plain.example.com:8388#P")
        self.assertEqual(plain.password, "plainpass")

    def test_hysteria2_and_alias_with_port_hopping(self):
        node = parse_link(HY2)
        self.assertEqual((node.protocol, node.obfs, node.obfs_password),
                         ("hysteria2", "salamander", "obfspass"))
        alias = parse_link(HY2_ALIAS_PORTS)
        self.assertEqual(alias.protocol, "hysteria2")
        self.assertEqual(alias.ports, "20000-30000")
        self.assertEqual(alias.port, 20000)

    def test_tuic(self):
        node = parse_link(TUIC)
        self.assertEqual((node.uuid, node.password), (UUID, "tuicpass"))
        self.assertEqual(node.congestion_control, "bbr")
        self.assertEqual(node.udp_relay_mode, "native")

    def test_ipv6_server(self):
        node = parse_link(f"vless://{UUID}@[2001:db8::1]:443"
                          "?security=tls&sni=example.com#V6")
        self.assertEqual(node.server, "2001:db8::1")

    def test_malformed_links_raise_generate_error(self):
        bad = [
            "", "not-a-link", "http://example.com/sub",
            "vless://", "vless://not-a-uuid@example.com:443",
            f"vless://{UUID}@example.com:notaport",
            f"vless://{UUID}@example.com:99999",
            f"vless://{UUID}@example.com:443?security=reality&sni=x.com",
            f"vless://{UUID}@example.com:443?security=reality&pbk={PBK}",
            f"vless://{UUID}@example.com:443?type=kcp",
            "vmess://!!!not-base64!!!",
            "vmess://" + base64.b64encode(b"not json").decode(),
            "vmess://" + base64.b64encode(b'{"add":"x"}').decode(),
            "trojan://@example.com:443",
            "trojan://pass@:443",
            "ss://", "ss://@@@", "ss://bm9jb2xvbg==@example.com:8388",
            "hysteria2://@example.com:443",
            "hysteria2://pass@example.com:443?obfs=salamander",
            f"tuic://{UUID}@example.com:443",
            f"tuic://{UUID}:pass@example.com:443?congestion_control=fast",
            "vless://has space@example.com:443",
        ]
        for link in bad:
            with self.subTest(link=link[:40]):
                with self.assertRaises(GenerateError):
                    parse_link(link)

    def test_error_messages_never_echo_secrets(self):
        secret = "TOPSECRET-password-value"
        for link in (f"trojan://{secret}@:443",
                     f"tuic://bad-uuid:{secret}@example.com:443",
                     f"hysteria2://{secret}@example.com:notaport"):
            with self.assertRaises(GenerateError) as ctx:
                parse_link(link)
            self.assertNotIn(secret, str(ctx.exception))

    def test_fuzz_mutations_never_crash(self):
        rng = random.Random(20261214)
        alphabet = "abcXYZ019:/@#?=&%.-_+~[]"
        for link in ALL_LINKS:
            for _ in range(120):
                mutated = list(link)
                for _ in range(rng.randint(1, 4)):
                    op = rng.random()
                    if not mutated:
                        break
                    pos = rng.randrange(len(mutated))
                    if op < 0.45:
                        mutated[pos] = rng.choice(alphabet)
                    elif op < 0.7:
                        del mutated[pos]
                    elif op < 0.9:
                        mutated.insert(pos, rng.choice(alphabet))
                    else:
                        mutated = mutated[:pos]
                try:
                    parse_link("".join(mutated))
                except GenerateError:
                    pass
                # Any other exception type fails the test by escaping.


class GenerateMatrixTest(unittest.TestCase):
    def test_every_core_profile_platform_passes_doctor(self):
        node = parse_link(VLESS_REALITY)
        for core in ("sing-box", "mihomo", "xray"):
            for profile in ("split", "global", "minimal"):
                for platform in ("ios", "android", "desktop"):
                    with self.subTest(core=core, profile=profile,
                                      platform=platform):
                        text, findings = generate_and_verify(
                            [node], core, profile, platform)
                        self.assertEqual(errors(findings), [])
                        self.assertTrue(text.strip())

    def test_every_protocol_for_supported_cores(self):
        for link in ALL_LINKS + [VLESS_WS_TLS, VLESS_GRPC, SS_PLUGIN]:
            node = parse_link(link)
            for core in ("sing-box", "mihomo"):
                with self.subTest(protocol=node.protocol, core=core):
                    _, findings = generate_and_verify(
                        [node], core, "split", "desktop")
                    self.assertEqual(errors(findings), [])
            if node.protocol in ("vless", "vmess", "trojan", "ss") \
                    and not node.plugin:
                _, findings = generate_and_verify(
                    [node], "xray", "split", "desktop")
                self.assertEqual(errors(findings), [])

    def test_xray_rejects_hysteria2_and_tuic(self):
        for link in (HY2, TUIC):
            with self.assertRaises(GenerateError):
                generate_and_verify([parse_link(link)], "xray")

    def test_insecure_link_is_refused(self):
        node = parse_link("trojan://pass@tr.example.com:443"
                          "?sni=tr.example.com&allowInsecure=1#T")
        with self.assertRaises(GenerateError):
            generate_and_verify([node], "sing-box")

    def test_multiple_nodes_selector_and_balancer(self):
        nodes = [parse_link(link) for link in ALL_LINKS]
        config = generate_config(nodes, "sing-box", "split", "desktop")
        selector = config["outbounds"][0]
        self.assertEqual(len(selector["outbounds"]), len(nodes))
        xray_nodes = [n for n in nodes
                      if n.protocol in ("vless", "vmess", "trojan", "ss")]
        xconfig = generate_config(xray_nodes, "xray", "split", "desktop")
        self.assertIn("balancers", xconfig["routing"])
        _, findings = generate_and_verify(xray_nodes, "xray", "split",
                                          "desktop")
        self.assertEqual(errors(findings), [])

    def test_duplicate_and_reserved_names_are_made_unique(self):
        nodes = [parse_link(VLESS_REALITY.replace("Tokyo%20Reality", "direct")),
                 parse_link(VLESS_WS_TLS.replace("#WS", "#direct"))]
        config = generate_config(nodes, "sing-box", "split", "desktop")
        tags = [o["tag"] for o in config["outbounds"]]
        self.assertEqual(len(tags), len(set(tags)))
        self.assertEqual(tags.count("direct"), 1)  # the real direct only


class ProfileSemanticsTest(unittest.TestCase):
    def setUp(self):
        self.node = parse_link(VLESS_REALITY)

    def test_singbox_split_dns_fakeip_and_direct_rules(self):
        config = generate_config([self.node], "sing-box", "split", "ios")
        dns_types = {s["tag"]: s["type"] for s in config["dns"]["servers"]}
        self.assertEqual(dns_types["dns-fakeip"], "fakeip")
        self.assertEqual(dns_types["dns-remote"], "https")
        route_text = json.dumps(config["route"])
        self.assertIn("geosite-cn", route_text)
        self.assertIn("apple.com", route_text)
        self.assertEqual(config["route"]["final"], "proxy")
        self.assertEqual(config["inbounds"][0]["type"], "tun")

    def test_singbox_ios_has_no_enforce_routes_or_clash_api(self):
        for profile in ("split", "global", "minimal"):
            text, _ = generate_and_verify([self.node], "sing-box",
                                          profile, "ios")
            self.assertNotIn("enforceRoutes", text)
            self.assertNotIn("enforce_routes", text)
            self.assertNotIn("clash_api", text)
            self.assertNotIn("external_controller", text)

    def test_desktop_mixed_inbound_loopback(self):
        config = generate_config([self.node], "sing-box", "split",
                                 "desktop")
        inbound = config["inbounds"][0]
        self.assertEqual((inbound["type"], inbound["listen"]),
                         ("mixed", "127.0.0.1"))
        mihomo = generate_config([self.node], "mihomo", "split", "desktop")
        self.assertEqual(mihomo["bind-address"], "127.0.0.1")
        self.assertFalse(mihomo["allow-lan"])
        self.assertNotIn("tun", mihomo)
        self.assertNotIn("external-controller", mihomo)

    def test_global_and_minimal_have_no_cn_split(self):
        for profile in ("global", "minimal"):
            config = generate_config([self.node], "sing-box", profile,
                                     "desktop")
            self.assertNotIn("geosite-cn", json.dumps(config))
            self.assertEqual(config["route"]["final"], "proxy")
            mihomo = generate_config([self.node], "mihomo", profile,
                                     "desktop")
            self.assertEqual(mihomo["rules"], ["MATCH,PROXY"])
        minimal = generate_config([self.node], "sing-box", "minimal",
                                  "ios")
        self.assertEqual(minimal["inbounds"][0]["type"], "mixed")
        self.assertNotIn("fakeip", json.dumps(minimal["dns"]))

    def test_mihomo_yaml_round_trips_through_doctor_parser(self):
        text, findings = generate_and_verify([self.node], "mihomo",
                                             "split", "ios")
        parsed = parse_yaml_subset(text)
        self.assertEqual(errors(audit_config(parsed, core="mihomo")), [])
        self.assertEqual(parsed["proxies"][0]["name"], "Tokyo Reality")
        self.assertEqual(parsed["dns"]["enhanced-mode"], "fake-ip")

    def test_yaml_emitter_quotes_ambiguous_scalars(self):
        data = {"a": "true", "b": "123", "c": "x: y", "d": "a#b",
                "e": ["MATCH,PROXY"], "f": {"g": "198.18.0.1/16"}}
        self.assertEqual(parse_yaml_subset(dump_yaml(data)), data)


CLASH_YAML = """\
mixed-port: 7890
proxies:
  - name: Clash VLESS
    type: vless
    server: clash.example.com
    port: 443
    uuid: %s
    network: tcp
    tls: true
    servername: www.microsoft.com
    flow: xtls-rprx-vision
    client-fingerprint: chrome
    reality-opts:
      public-key: %s
      short-id: 0123456789abcdef
  - name: Clash SS
    type: ss
    server: ss.example.com
    port: 8388
    cipher: aes-256-gcm
    password: clashpass
  - name: Clash HY2
    type: hysteria2
    server: hy.example.com
    port: 443
    password: hy2pass
    sni: hy.example.com
rules:
  - MATCH,DIRECT
""" % (UUID, PBK)

SINGBOX_JSON = json.dumps({"outbounds": [
    {"type": "vless", "tag": "SB VLESS", "server": "sb.example.com",
     "server_port": 443, "uuid": UUID, "flow": "xtls-rprx-vision",
     "tls": {"enabled": True, "server_name": "www.microsoft.com",
             "reality": {"enabled": True, "public_key": PBK,
                         "short_id": "0123456789abcdef"},
             "utls": {"enabled": True, "fingerprint": "chrome"}}},
    {"type": "shadowsocks", "tag": "SB SS", "server": "ss.example.com",
     "server_port": 8388, "method": "aes-256-gcm", "password": "sbpass"},
    {"type": "selector", "tag": "proxy", "outbounds": ["SB VLESS"]},
    {"type": "direct", "tag": "direct"},
]})


class SubscriptionTest(unittest.TestCase):
    def test_plain_link_list(self):
        nodes = parse_subscription_text("\n".join(ALL_LINKS) + "\n")
        self.assertEqual([n.protocol for n in nodes],
                         ["vless", "vmess", "trojan", "ss",
                          "hysteria2", "tuic"])

    def test_base64_link_list(self):
        blob = base64.b64encode("\n".join(ALL_LINKS).encode()).decode()
        nodes = parse_subscription_text(blob)
        self.assertEqual(len(nodes), len(ALL_LINKS))

    def test_clash_yaml_proxies_only(self):
        nodes = parse_subscription_text(CLASH_YAML)
        self.assertEqual([n.protocol for n in nodes],
                         ["vless", "ss", "hysteria2"])
        self.assertEqual(nodes[0].security, "reality")
        _, findings = generate_and_verify(nodes, "sing-box", "split",
                                          "desktop")
        self.assertEqual(errors(findings), [])

    def test_singbox_json_outbounds_only(self):
        nodes = parse_subscription_text(SINGBOX_JSON)
        self.assertEqual([n.protocol for n in nodes], ["vless", "ss"])
        _, findings = generate_and_verify(nodes, "mihomo", "split",
                                          "desktop")
        self.assertEqual(errors(findings), [])

    def test_bad_subscription_content(self):
        for text in ("", "hello world", '{"outbounds": []}',
                     "proxies:\n  - name: x\n    type: direct\n"):
            with self.subTest(text=text[:30]):
                with self.assertRaises(GenerateError):
                    parse_subscription_text(text)

    def test_load_nodes_from_file_and_stdin(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sub.txt"
            path.write_text(base64.b64encode(
                "\n".join(ALL_LINKS).encode()).decode(), encoding="utf-8", newline="\n")
            self.assertEqual(len(load_nodes(str(path))), len(ALL_LINKS))
        nodes = load_nodes("-", stdin_text="\n".join(ALL_LINKS))
        self.assertEqual(len(nodes), len(ALL_LINKS))
        with self.assertRaises(GenerateError):
            load_nodes("/nonexistent/definitely-not-here.txt")


class FetchGuardTest(unittest.TestCase):
    def test_scheme_and_local_hosts_blocked(self):
        for url in ("ftp://example.com/sub", "file:///etc/passwd",
                    "http://127.0.0.1/sub", "http://[::1]/sub",
                    "http://10.0.0.5/sub", "http://192.168.1.1/sub",
                    "http://169.254.169.254/latest/meta-data",
                    "http://localhost/sub", "http://nas.local/sub",
                    "https://user:pass@example.com/sub"):
            with self.subTest(url=url):
                with self.assertRaises(GenerateError):
                    validate_fetch_url(url)

    def test_hostname_resolving_to_private_is_blocked(self):
        with self.assertRaises(GenerateError):
            validate_fetch_url(
                "https://sub.example.com/x",
                resolver=lambda host, port: ["93.184.216.34", "10.1.2.3"])

    def test_public_fetch_and_redirect_revalidation(self):
        public = lambda host, port: ["93.184.216.34"]  # noqa: E731
        body = base64.b64encode(VLESS_REALITY.encode())
        ok = fetch_subscription(
            "https://sub.example.com/x", resolver=public,
            transport=lambda url, ips: (200, {"content-type": "text/plain"},
                                        body))
        self.assertEqual(len(parse_subscription_text(ok)), 1)
        # Redirect to a private address must be refused before fetching it.
        calls = []

        def redirecting(url, ips):
            calls.append(url)
            return 302, {"location": "http://127.0.0.1/admin"}, b""

        with self.assertRaises(GenerateError):
            fetch_subscription("https://sub.example.com/x",
                               resolver=public, transport=redirecting)
        self.assertEqual(len(calls), 1)
        # Redirect loop is capped.
        with self.assertRaises(GenerateError):
            fetch_subscription(
                "https://sub.example.com/x", resolver=public,
                transport=lambda url, ips: (
                    302, {"location": "https://sub.example.com/y"}, b""))

    def test_size_and_content_type_caps(self):
        public = lambda host, port: ["93.184.216.34"]  # noqa: E731
        with self.assertRaises(GenerateError):
            fetch_subscription(
                "https://sub.example.com/x", resolver=public,
                transport=lambda url, ips: (
                    200, {"content-type": "text/plain"},
                    b"x" * (2 * 1024 * 1024 + 1)))
        with self.assertRaises(GenerateError):
            fetch_subscription(
                "https://sub.example.com/x", resolver=public,
                transport=lambda url, ips: (
                    200, {"content-type": "image/png"}, b"PNG"))


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class GenerateCliTest(unittest.TestCase):
    def test_generate_to_stdout_summary_on_stderr(self):
        code, out, err = run_cli(
            "generate", "--from", VLESS_REALITY, "--core", "sing-box",
            "--profile", "split", "--platform", "ios")
        self.assertEqual(code, 0)
        config = json.loads(out)
        self.assertEqual(errors(audit_config(config, core="sing-box")), [])
        self.assertIn("score=", err)
        self.assertIn("errors=0", err)

    def test_generate_to_file_mode_600(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "config.yaml"
            code, out, err = run_cli(
                "generate", "--from", HY2, "--core", "mihomo",
                "-o", str(target))
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
            if os.name == "posix":  # no mode bits on Windows
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            parsed = parse_yaml_subset(target.read_text(encoding="utf-8"))
            self.assertEqual(errors(audit_config(parsed, core="mihomo")),
                             [])

    def test_generate_from_subscription_file_and_stdin(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "clash.yaml"
            path.write_text(CLASH_YAML, encoding="utf-8", newline="\n")
            code, out, _ = run_cli("generate", "--from", str(path),
                                   "--core", "sing-box")
            self.assertEqual(code, 0)
            self.assertIn("outbounds", json.loads(out))
        old_stdin = __import__("sys").stdin
        try:
            __import__("sys").stdin = io.StringIO("\n".join(ALL_LINKS))
            code, out, err = run_cli("generate", "--from", "-",
                                     "--core", "sing-box")
        finally:
            __import__("sys").stdin = old_stdin
        self.assertEqual(code, 0)
        self.assertIn("nodes=6", err)

    def test_malformed_input_exits_two_without_secret(self):
        secret = "TOPSECRET-password-value"
        code, out, err = run_cli(
            "generate", "--from", f"trojan://{secret}@:443")
        self.assertEqual(code, 2)
        self.assertNotIn(secret, out + err)
        code, _, _ = run_cli("generate", "--from", "https://127.0.0.1/sub")
        self.assertEqual(code, 2)

    def test_existing_check_cli_unchanged(self):
        examples = Path(__file__).resolve().parent.parent / "examples"
        code, out, _ = run_cli(str(examples / "good-config.json"))
        self.assertEqual(code, 0)
        self.assertIn("Summary:", out)


if __name__ == "__main__":
    unittest.main()
