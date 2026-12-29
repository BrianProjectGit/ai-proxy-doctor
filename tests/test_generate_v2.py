import io
import json
import os
import random
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from ai_proxy_doctor import atomic_write
from ai_proxy_doctor.atomic_write import atomic_write_text
from ai_proxy_doctor.checks import Severity, audit_config
from ai_proxy_doctor.cli import main
from ai_proxy_doctor.cores import parse_yaml_subset
from ai_proxy_doctor.fix import apply_fix, fix_text
from ai_proxy_doctor.generate import (
    ACL4SSR_GROUPS,
    GenerateError,
    _x25519,
    generate_and_verify,
    generate_config,
    generate_server,
    parse_link,
    parse_node_line,
    parse_subscription_text,
    reality_keypair,
)

UUID = "00000000-0000-4000-8000-000000000000"
PBK = "A" * 43
VLESS = (f"vless://{UUID}@example.com:443?security=reality&pbk={PBK}"
         "&sid=0123456789abcdef&sni=www.microsoft.com"
         "&flow=xtls-rprx-vision&fp=chrome#Tokyo")
TROJAN = "trojan://trojanpass@tr.example.com:443?sni=tr.example.com#Trojan"
HY2 = ("hysteria2://hy2pass@hy.example.com:443?sni=hy.example.com"
       "&obfs=salamander&obfs-password=obfspass#HY2")


def errors(findings):
    return [f for f in findings if f.severity is Severity.ERROR]


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class Acl4ssrProfileTest(unittest.TestCase):
    def setUp(self):
        self.nodes = [parse_link(VLESS), parse_link(TROJAN),
                      parse_link(HY2)]

    def test_matrix_zero_errors(self):
        for core in ("sing-box", "mihomo"):
            for platform in ("ios", "android", "desktop"):
                for nodes in (self.nodes, self.nodes[:1]):
                    with self.subTest(core=core, platform=platform,
                                      n=len(nodes)):
                        _, findings = generate_and_verify(
                            nodes, core, "acl4ssr", platform)
                        self.assertEqual(errors(findings), [])

    def test_mihomo_groups_providers_rules(self):
        config = generate_config(self.nodes, "mihomo", "acl4ssr",
                                 "desktop")
        groups = {g["name"]: g for g in config["proxy-groups"]}
        for name in ACL4SSR_GROUPS:
            self.assertIn(name, groups)
        self.assertEqual(groups["自动选择"]["type"], "url-test")
        self.assertEqual(groups["故障转移"]["type"], "fallback")
        self.assertEqual(groups["广告拦截"]["proxies"][0], "REJECT")
        self.assertIn("自动选择", groups["节点选择"]["proxies"])
        self.assertIn("故障转移", groups["节点选择"]["proxies"])
        providers = config["rule-providers"]
        for name, provider in providers.items():
            self.assertEqual(provider["behavior"], "classical")
            self.assertEqual(provider["format"], "text")
            self.assertTrue(provider["url"].endswith(f"/{name}.list"))
            self.assertIn("ACL4SSR/ACL4SSR", provider["url"])
            self.assertTrue(provider["path"].endswith(f"{name}.list"))
        self.assertIn("RULE-SET,BanAD,广告拦截", config["rules"])
        self.assertEqual(config["rules"][-1], "MATCH,漏网之鱼")
        # Every provider is used, every RULE-SET target exists.
        used = {r.split(",")[1] for r in config["rules"]
                if r.startswith("RULE-SET,")}
        self.assertEqual(used, set(providers))
        # YAML round-trip keeps Chinese group names and 0 errors.
        text, _ = generate_and_verify(self.nodes, "mihomo", "acl4ssr",
                                      "ios")
        parsed = parse_yaml_subset(text)
        self.assertEqual(errors(audit_config(parsed, core="mihomo")),
                         [])
        self.assertIn("漏网之鱼",
                      [g["name"] for g in parsed["proxy-groups"]])

    def test_singbox_groups_and_ads_reject(self):
        config = generate_config(self.nodes, "sing-box", "acl4ssr",
                                 "ios")
        tags = [o["tag"] for o in config["outbounds"]]
        for name in ("节点选择", "自动选择", "故障转移", "苹果服务",
                     "微软服务", "电报信息", "全球直连", "漏网之鱼"):
            self.assertIn(name, tags)
        # No deprecated block outbound; ads are a reject rule.
        self.assertNotIn("block",
                         [o["type"] for o in config["outbounds"]])
        route = config["route"]
        self.assertEqual(route["final"], "漏网之鱼")
        self.assertTrue(any(
            r.get("action") == "reject"
            and "geosite-category-ads-all" in r.get("rule_set", [])
            for r in route["rules"]))
        self.assertTrue(any(
            r.get("action") == "reject"
            and "geosite-category-ads-all" in r.get("rule_set", [])
            for r in config["dns"]["rules"]))
        rule_sets = {rs["tag"] for rs in route["rule_set"]}
        self.assertTrue({"geosite-cn", "geoip-cn",
                         "geosite-category-ads-all", "geosite-apple",
                         "geosite-microsoft", "geosite-telegram"}
                        <= rule_sets)
        # Remote DNS detours via 节点选择, not the old "proxy" tag.
        detours = {s.get("detour") for s in config["dns"]["servers"]}
        self.assertIn("节点选择", detours)
        self.assertNotIn("proxy", detours)

    def test_xray_rejected_and_group_name_collision(self):
        with self.assertRaises(GenerateError):
            generate_and_verify(self.nodes[:1], "xray", "acl4ssr")
        named = parse_link(VLESS.replace("#Tokyo", "#%E8%8A%82%E7%82%B9"
                                         "%E9%80%89%E6%8B%A9"))
        self.assertEqual(named.name, "节点选择")
        config = generate_config([named], "sing-box", "acl4ssr",
                                 "desktop")
        tags = [o["tag"] for o in config["outbounds"]]
        self.assertEqual(len(tags), len(set(tags)))
        self.assertEqual(tags.count("节点选择"), 1)


class AtomicWriteTest(unittest.TestCase):
    def test_new_file_mode_and_no_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "config.json"
            backup = atomic_write_text(target, "new\n")
            self.assertIsNone(backup)
            self.assertEqual(target.read_text(encoding="utf-8"), "new\n")
            if os.name == "posix":  # no mode bits on Windows
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            self.assertEqual(list(Path(tmp).iterdir()), [target])

    def test_overwrite_keeps_bak_and_never_clobbers(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "config.json"
            target.write_text("v1\n", encoding="utf-8", newline="\n")
            backup = atomic_write_text(target, "v2\n")
            self.assertEqual(backup.name, "config.json.bak")
            self.assertEqual(backup.read_text(encoding="utf-8"), "v1\n")
            self.assertEqual(target.read_text(encoding="utf-8"), "v2\n")
            backup2 = atomic_write_text(target, "v3\n")
            self.assertEqual(backup2.name, "config.json.bak.1")
            self.assertEqual(backup.read_text(encoding="utf-8"), "v1\n")  # untouched
            self.assertEqual(backup2.read_text(encoding="utf-8"), "v2\n")

    def test_replace_failure_leaves_original_and_no_temp(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "config.json"
            target.write_text("original\n", encoding="utf-8", newline="\n")
            with mock.patch.object(atomic_write.os, "replace",
                                   side_effect=OSError("boom")):
                with self.assertRaises(OSError):
                    atomic_write_text(target, "partial")
            self.assertEqual(target.read_text(encoding="utf-8"), "original\n")
            # No temp, no backup: directory exactly as before.
            self.assertEqual([p.name for p in Path(tmp).iterdir()],
                             ["config.json"])

    def test_fsync_failure_leaves_original(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "config.json"
            target.write_text("original\n", encoding="utf-8", newline="\n")
            with mock.patch.object(atomic_write.os, "fsync",
                                   side_effect=OSError("boom")):
                with self.assertRaises(OSError):
                    atomic_write_text(target, "new")
            self.assertEqual(target.read_text(encoding="utf-8"), "original\n")
            self.assertEqual([p.name for p in Path(tmp).iterdir()],
                             ["config.json"])

    def test_write_failure_never_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "config.json"
            target.write_text("original\n", encoding="utf-8", newline="\n")

            def partial(fd, data):
                os.write(fd, data[:3])
                raise OSError("disk full")

            with mock.patch.object(atomic_write, "_write_all", partial):
                with self.assertRaises(OSError):
                    atomic_write_text(target, "new content here")
            self.assertEqual(target.read_text(encoding="utf-8"), "original\n")
            self.assertEqual([p.name for p in Path(tmp).iterdir()],
                             ["config.json"])

    def test_new_file_failure_leaves_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "config.json"
            with mock.patch.object(atomic_write.os, "replace",
                                   side_effect=OSError("boom")):
                with self.assertRaises(OSError):
                    atomic_write_text(target, "new")
            self.assertFalse(target.exists())
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_symlink_written_through(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "real.json"
            real.write_text("old\n", encoding="utf-8", newline="\n")
            link = Path(tmp) / "link.json"
            try:
                link.symlink_to(real)
            except OSError:
                self.skipTest("symlink creation not permitted here")
            atomic_write_text(link, "new\n")
            self.assertTrue(link.is_symlink())
            self.assertEqual(real.read_text(encoding="utf-8"), "new\n")
            self.assertEqual((Path(tmp) / "real.json.bak").read_text(encoding="utf-8"),
                             "old\n")

    def test_generate_cli_overwrite_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "config.json"
            target.write_text("previous\n", encoding="utf-8", newline="\n")
            code, out, err = run_cli(
                "generate", "--from", VLESS, "--profile", "acl4ssr",
                "-o", str(target))
            self.assertEqual(code, 0, err)
            self.assertEqual((Path(tmp) / "config.json.bak")
                             .read_text(encoding="utf-8"), "previous\n")
            self.assertIn("backup=", err)
            config = json.loads(target.read_text(encoding="utf-8"))
            self.assertEqual(errors(audit_config(config,
                                                 core="sing-box")), [])
            if os.name == "posix":  # no mode bits on Windows
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)

    def test_fix_apply_failure_leaves_original(self):
        examples = Path(__file__).resolve().parent.parent / "examples"
        text = (examples / "bad-config.json").read_text(encoding="utf-8")
        result = fix_text(text)
        if not result.changed:
            self.skipTest("example produced no fixes")
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "config.json"
            target.write_bytes(text.encode())
            with mock.patch.object(atomic_write.os, "replace",
                                   side_effect=OSError("boom")):
                with self.assertRaises(OSError):
                    apply_fix(target, result)
            self.assertEqual(target.read_text(encoding="utf-8"), text)
            self.assertEqual([p.name for p in Path(tmp).iterdir()],
                             ["config.json"])


SURGE = """\
[General]
loglevel = notify
[Proxy]
HK Trojan = trojan, tr.example.com, 443, password=surgepass, sni=tr.example.com, skip-cert-verify=false, udp=true
JP SS = ss, ss.example.com, 8388, encrypt-method=aes-256-gcm, password=sspass, obfs=http, obfs-host=cdn.example.com
US VM = vmess, vm.example.com, 443, username=%s, encrypt-method=auto, tls=true, sni=cdn.example.com, ws=true, ws-path=/vm, ws-headers=Host:cdn.example.com
DIRECT = direct
[Proxy Group]
Auto = url-test, HK Trojan, JP SS
[Rule]
FINAL,Auto
""" % UUID

QUANTUMULTX = """\
[server_local]
shadowsocks=qx.example.com:8388, method=chacha20-ietf-poly1305, password=qxpass, obfs=http, obfs-host=cdn.example.com, tag=QX SS
vmess=qxvm.example.com:443, method=auto, password=%s, obfs=wss, obfs-host=cdn.example.com, obfs-uri=/qx, tls-verification=true, tag=QX VM
trojan=qxtr.example.com:443, password=qxtrpass, over-tls=true, tls-host=qxtr.example.com, tag=QX Trojan
[filter_local]
final, direct
""" % UUID

LOON = """\
[Proxy]
Loon SS = Shadowsocks, ss2.example.com, 443, aes-256-gcm, "loonpass", over-tls=false, udp=true
Loon VLESS = VLESS, vl.example.com, 443, "%s", transport=tcp, tls-name=www.microsoft.com, skip-cert-verify=false, flow=xtls-rprx-vision, public-key=%s, short-id=0123456789abcdef
Loon HY2 = Hysteria2, hy.example.com, 443, "hy2pass", tls-name=hy.example.com, skip-cert-verify=false, udp=true
""" % (UUID, PBK)


class NodeLineInputTest(unittest.TestCase):
    def test_surge_full_config(self):
        nodes = parse_subscription_text(SURGE)
        self.assertEqual([n.protocol for n in nodes],
                         ["trojan", "ss", "vmess"])
        self.assertEqual(nodes[1].plugin,
                         "obfs-local;obfs=http;obfs-host=cdn.example.com")
        self.assertEqual((nodes[2].transport, nodes[2].host,
                          nodes[2].path),
                         ("ws", "cdn.example.com", "/vm"))
        _, findings = generate_and_verify(nodes, "mihomo", "acl4ssr",
                                          "desktop")
        self.assertEqual(errors(findings), [])

    def test_quantumultx_full_config(self):
        nodes = parse_subscription_text(QUANTUMULTX)
        self.assertEqual([n.protocol for n in nodes],
                         ["ss", "vmess", "trojan"])
        self.assertEqual(nodes[0].name, "QX SS")
        self.assertEqual((nodes[1].transport, nodes[1].security),
                         ("ws", "tls"))
        _, findings = generate_and_verify(nodes, "sing-box", "split",
                                          "ios")
        self.assertEqual(errors(findings), [])

    def test_loon_positional_and_reality(self):
        nodes = parse_subscription_text(LOON)
        self.assertEqual([n.protocol for n in nodes],
                         ["ss", "vless", "hysteria2"])
        self.assertEqual(nodes[0].method, "aes-256-gcm")
        self.assertEqual(nodes[1].security, "reality")
        self.assertEqual(nodes[1].reality_public_key, PBK)
        _, findings = generate_and_verify(nodes, "sing-box", "acl4ssr",
                                          "desktop")
        self.assertEqual(errors(findings), [])

    def test_bare_and_mixed_lines(self):
        text = "\n".join([
            VLESS,
            "Bare Trojan = trojan, tr.example.com, 443, "
            "password=barepass, sni=tr.example.com",
            "trojan=qx.example.com:443, password=qxpass, "
            "tls-host=qx.example.com, tag=QX",
            "Auto = select, Bare Trojan",
        ])
        nodes = parse_subscription_text(text)
        self.assertEqual([n.protocol for n in nodes],
                         ["vless", "trojan", "trojan"])

    def test_unsupported_and_unknown_key_refused_without_secret(self):
        secret = "TOPSECRET-value"
        for line in (
                f"Bad = socks5, example.com, 1080, password={secret}",
                f"Bad = snell, example.com, 443, psk={secret}",
                "Bad = trojan, example.com, 443, "
                f"password={secret}, mystery-key=1",
                f"shadowsocks=example.com:8388, method=aes-256-gcm, "
                f"password={secret}, mystery=1, tag=X"):
            with self.subTest(line=line[:30]):
                with self.assertRaises(GenerateError) as ctx:
                    parse_node_line(line)
                self.assertNotIn(secret, str(ctx.exception))

    def test_skip_cert_verify_node_refused_at_generate(self):
        node = parse_node_line(
            "T = trojan, tr.example.com, 443, password=p, "
            "sni=tr.example.com, skip-cert-verify=true")
        self.assertTrue(node.insecure)
        with self.assertRaises(GenerateError):
            generate_and_verify([node], "sing-box")
        qx = parse_node_line(
            "trojan=tr.example.com:443, password=p, "
            "tls-host=tr.example.com, tls-verification=false, tag=T")
        self.assertTrue(qx.insecure)

    def test_no_proxy_section_errors(self):
        with self.assertRaises(GenerateError):
            parse_subscription_text("[General]\nloglevel=notify\n"
                                    "[Rule]\nFINAL,DIRECT\n")

    def test_fuzz_node_lines_never_crash(self):
        rng = random.Random(20261215)
        seeds = [ln for ln in (SURGE + QUANTUMULTX + LOON).splitlines()
                 if "=" in ln]
        alphabet = "abcXYZ019:/@#?=&%.-_+~[]\", "
        for seed in seeds:
            for _ in range(60):
                mutated = list(seed)
                for _ in range(rng.randint(1, 4)):
                    if not mutated:
                        break
                    pos = rng.randrange(len(mutated))
                    op = rng.random()
                    if op < 0.45:
                        mutated[pos] = rng.choice(alphabet)
                    elif op < 0.7:
                        del mutated[pos]
                    elif op < 0.9:
                        mutated.insert(pos, rng.choice(alphabet))
                    else:
                        mutated = mutated[:pos]
                try:
                    parse_node_line("".join(mutated))
                except GenerateError:
                    pass


CLASH_FULL = """\
mixed-port: 7890
allow-lan: false
mode: rule
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver: [https://1.1.1.1/dns-query]
proxy-providers:
  airport:
    type: http
    url: https://example.com/sub
    interval: 3600
proxies:
  - {name: Flow VLESS, type: vless, server: flow.example.com, port: 443, uuid: %s, tls: true, servername: www.microsoft.com, flow: xtls-rprx-vision, client-fingerprint: chrome, reality-opts: {public-key: %s, short-id: "0123456789abcdef"}}
  - name: Block SS
    type: ss
    server: ss.example.com
    port: 8388
    cipher: aes-256-gcm
    password: clashpass
proxy-groups:
  - name: PROXY
    type: select
    proxies: [Flow VLESS, Block SS]
rules:
  - GEOIP,CN,DIRECT
  - MATCH,PROXY
""" % (UUID, PBK)


class ClashFullConfigTest(unittest.TestCase):
    def test_extracts_only_proxies(self):
        nodes = parse_subscription_text(CLASH_FULL)
        self.assertEqual([n.name for n in nodes],
                         ["Flow VLESS", "Block SS"])
        self.assertEqual(nodes[0].security, "reality")
        for core in ("sing-box", "mihomo"):
            _, findings = generate_and_verify(nodes, core, "acl4ssr",
                                              "desktop")
            self.assertEqual(errors(findings), [])

    def test_proxy_providers_only_errors_clearly(self):
        with self.assertRaises(GenerateError) as ctx:
            parse_subscription_text(
                "proxy-providers:\n  airport:\n    type: http\n"
                "    url: https://example.com/sub\n")
        self.assertIn("proxy-providers", str(ctx.exception))


class ServerGenerateTest(unittest.TestCase):
    def test_x25519_rfc7748_vector(self):
        alice = bytes.fromhex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba5"
            "1db92c2a")
        self.assertEqual(
            _x25519(alice, (9).to_bytes(32, "little")).hex(),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98e"
            "aa9b4e6a")

    def test_reality_keypair_unique_and_consistent(self):
        import base64
        pairs = [reality_keypair() for _ in range(5)]
        self.assertEqual(len({p[0] for p in pairs}), 5)
        for private, public in pairs:
            self.assertEqual(len(private), 43)
            raw = base64.urlsafe_b64decode(private + "=")
            derived = _x25519(raw, (9).to_bytes(32, "little"))
            self.assertEqual(
                base64.urlsafe_b64encode(derived).decode().rstrip("="),
                public)

    def test_server_matrix_zero_errors(self):
        combos = [
            dict(core="sing-box"),
            dict(core="sing-box", users=3, flow=""),
            dict(core="xray", port=8443),
            dict(core="xray", users=2, listen="127.0.0.1"),
            dict(core="hysteria2", domain="server.example.com",
                 email="admin@example.com"),
            dict(core="hysteria2", cert="/etc/hy2/cert.pem",
                 key="/etc/hy2/key.pem", users=2, obfs="gecko",
                 up_mbps=100, down_mbps=200),
            dict(core="hysteria2", domain="server.example.com",
                 email="admin@example.com", obfs="salamander",
                 masquerade_url="https://example.com"),
        ]
        for kwargs in combos:
            with self.subTest(**kwargs):
                result = generate_server(**kwargs)
                self.assertEqual(errors(result.findings), [])
                self.assertTrue(result.text.strip())
                self.assertEqual(result.client_link, "")

    def test_client_link_round_trips_into_client_config(self):
        for kwargs in (
                dict(core="sing-box",
                     server_address="server.example.com"),
                dict(core="xray", server_address="203.0.113.7"),
                dict(core="hysteria2", domain="server.example.com",
                     email="admin@example.com", obfs="salamander",
                     server_address="server.example.com"),
                dict(core="hysteria2", cert="/etc/c.pem",
                     key="/etc/k.pem", users=2,
                     server_address="server.example.com")):
            with self.subTest(core=kwargs["core"]):
                result = generate_server(**kwargs)
                node = parse_link(result.client_link)
                for core in ("sing-box", "mihomo"):
                    _, findings = generate_and_verify(
                        [node], core, "acl4ssr", "desktop")
                    self.assertEqual(errors(findings), [])

    def test_secrets_module_is_the_randomness_source(self):
        import ai_proxy_doctor.generate as gen
        with mock.patch.object(gen.secrets, "token_bytes",
                               wraps=gen.secrets.token_bytes) as tb, \
                mock.patch.object(gen.secrets, "token_hex",
                                  wraps=gen.secrets.token_hex) as th:
            generate_server(core="sing-box")
        self.assertGreaterEqual(tb.call_count, 2)  # key + uuid
        self.assertGreaterEqual(th.call_count, 1)  # shortId

    def test_repr_and_warnings_never_leak_secrets(self):
        result = generate_server(core="sing-box",
                                 server_address="server.example.com")
        config = json.loads(result.text)
        private = config["inbounds"][0]["tls"]["reality"]["private_key"]
        uuid = config["inbounds"][0]["users"][0]["uuid"]
        self.assertNotIn(private, repr(result))
        self.assertNotIn(uuid, repr(result))
        self.assertNotIn(private, " ".join(result.warnings))
        node = parse_link(result.client_link)
        self.assertNotIn(uuid, repr(node))
        hy2 = generate_server(core="hysteria2",
                              domain="server.example.com",
                              email="a@example.com",
                              server_address="server.example.com")
        password = parse_yaml_subset(hy2.text)["auth"]["password"]
        self.assertNotIn(password, repr(hy2))
        self.assertNotIn(password, " ".join(hy2.warnings))

    def test_bad_requirements(self):
        for kwargs in (
                dict(core="mihomo"),
                dict(core="sing-box", protocol="hysteria2"),
                dict(core="hysteria2", protocol="reality",
                     domain="server.example.com", email="a@example.com"),
                dict(core="sing-box", dest="not a host"),
                dict(core="sing-box", users=0),
                dict(core="sing-box", port=70000),
                dict(core="hysteria2"),
                dict(core="hysteria2", domain="server.example.com"),
                dict(core="hysteria2", cert="/etc/c.pem"),
                dict(core="hysteria2", domain="server.example.com",
                     email="a@example.com", cert="/etc/c.pem",
                     key="/etc/k.pem"),
                dict(core="hysteria2", domain="server.example.com",
                     email="not-an-email"),
                dict(core="hysteria2", domain="server.example.com",
                     email="a@example.com", obfs="xor")):
            with self.subTest(**kwargs):
                with self.assertRaises(GenerateError):
                    generate_server(**kwargs)

    def test_cli_server_atomic_backup_and_no_secret_in_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "server.json"
            target.write_text("previous\n", encoding="utf-8", newline="\n")
            code, out, err = run_cli(
                "generate-server", "--core", "sing-box",
                "--server-address", "server.example.com",
                "--client-link", "-o", str(target))
            self.assertEqual(code, 0, err)
            config = json.loads(target.read_text(encoding="utf-8"))
            private = config["inbounds"][0]["tls"]["reality"][
                "private_key"]
            self.assertNotIn(private, out + err)
            self.assertTrue(out.startswith("vless://"))
            self.assertIn("store it safely", err)
            self.assertEqual((Path(tmp) / "server.json.bak")
                             .read_text(encoding="utf-8"), "previous\n")
            if os.name == "posix":  # no mode bits on Windows
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            self.assertEqual(errors(audit_config(config,
                                                 core="sing-box")), [])

    def test_cli_hysteria2_and_client_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "hy2.yaml"
            client = Path(tmp) / "client.txt"
            code, out, err = run_cli(
                "generate-server", "--core", "hysteria2",
                "--domain", "server.example.com",
                "--email", "admin@example.com",
                "--server-address", "server.example.com",
                "--client-output", str(client), "-o", str(target))
            self.assertEqual(code, 0, err)
            self.assertEqual(out, "")
            parsed = parse_yaml_subset(target.read_text(encoding="utf-8"))
            self.assertEqual(errors(audit_config(parsed,
                                                 core="hysteria2")), [])
            password = parsed["auth"]["password"]
            self.assertNotIn(password, err)
            link = client.read_text(encoding="utf-8").strip()
            self.assertTrue(link.startswith("hysteria2://"))
            if os.name == "posix":  # no mode bits on Windows
                self.assertEqual(stat.S_IMODE(client.stat().st_mode), 0o600)

    def test_cli_client_link_guards(self):
        code, _, _ = run_cli("generate-server", "--client-link")
        self.assertEqual(code, 2)
        code, _, _ = run_cli("generate-server", "--client-link",
                             "-o", "/tmp/never-written.json")
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
