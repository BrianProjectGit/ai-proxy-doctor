"""Live verification tests: every network/subprocess op is faked.

No test in this file touches the network: LiveDeps are injected with
recording fakes, default implementations are exercised against mock
sockets, and the only real subprocesses are fake core scripts in a
temp directory.
"""

import io
import json
import os
import socket
import ssl
import struct
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from ai_proxy_doctor import live
from ai_proxy_doctor.cli import main as cli_main
from ai_proxy_doctor.live import (
    DEFAULT_EGRESS_URL, LiveDeps, LiveOptions, LiveProbeError, Node,
    build_dns_query, build_plan, extract_doh_endpoints,
    extract_dns_inbound, extract_fake_ranges, extract_local_proxy,
    extract_nodes, live_main, parse_dns_response, parse_egress_ip,
    redact_output, run_live,
)

# A drive-relative "/usr/bin/..." is not absolute on Windows, so
# the binary trust check (correctly) refuses it there; fixtures
# must hand it a platform-shaped absolute path.
BIN_DIR = (r"C:\Program Files\ai-proxy-doctor-test"
           if os.name == "nt" else "/usr/bin")


def bin_path(name):
    return BIN_DIR + os.sep + name


SINGBOX = {
    "dns": {"servers": [
        {"tag": "remote", "type": "https", "server": "1.1.1.1",
         "detour": "proxy"},
        {"tag": "fakeip", "type": "fakeip",
         "inet4_range": "198.18.0.0/15", "inet6_range": "2001:2::/48"},
    ]},
    "inbounds": [
        {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1",
         "listen_port": 2080},
        {"type": "dns", "tag": "dns-in", "listen": "127.0.0.1",
         "listen_port": 5353},
    ],
    "outbounds": [
        {"type": "vless", "tag": "proxy", "server": "node.example.com",
         "server_port": 443,
         "uuid": "00000000-0000-4000-8000-000000000000",
         "tls": {"enabled": True, "server_name": "www.example.com"}},
        {"type": "direct", "tag": "direct"},
    ],
}


def dns_answer(ip="198.18.0.5", rcode=0):
    return {"rcode": rcode, "truncated": False, "answers": [
        {"name": "x", "type": "A", "ttl": 60, "data": ip}]}


class FakeDeps:
    """Recording LiveDeps; unexpected calls fail the test loudly."""

    def __init__(self, **overrides):
        self.calls = []
        tokens = iter(["aaaa1111bbbb", "cccc2222dddd", "eeee3333ffff"])
        defaults = dict(
            which=lambda name: None,
            run=self._run,
            probe_tcp=lambda node, timeout: self._record(
                "probe_tcp", node.host, node.port) or {"tcp_ms": 12.5,
                                                       "tls_ms": 30.0,
                                                       "tls_version": "TLSv1.3"},
            http_get=lambda url, timeout, proxy, **kw: self._record(
                "http_get", url, proxy.kind if proxy else None)
            or (200, b'{"ip": "203.0.113.9"}' if proxy
                else b'{"ip": "192.0.2.1"}'),
            dns_udp=lambda host, port, name, timeout: self._record(
                "dns_udp", host, port, name) or dns_answer(
                "114.114.114.114" if "gov.cn" in name else "198.18.0.5"),
            doh_query=lambda url, name, timeout, **kw: self._record(
                "doh_query", url, name) or dns_answer("142.250.0.1"),
            system_resolve=lambda name, timeout: self._record(
                "system_resolve", name) or ["142.250.0.2"],
            token=lambda: next(tokens),
        )
        defaults.update(overrides)
        self.deps = LiveDeps(**defaults)

    def _record(self, *call):
        self.calls.append(call)
        return None

    def _run(self, argv, **kwargs):
        self.calls.append(("run", tuple(argv)))
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    def called(self, name):
        return [c for c in self.calls if c[0] == name]


def make_plan(config=SINGBOX, core="sing-box", fake=None, **opt_kwargs):
    fake = fake or FakeDeps()
    options = LiveOptions(**opt_kwargs)
    plan = build_plan(config, core, "config.json", "config.json",
                      options, fake.deps)
    return plan, fake


def codes(report, section=None):
    return [f.code for c in report.checks
            if section is None or c.id == section for f in c.findings]


class ExtractionTest(unittest.TestCase):
    def test_singbox_extraction_and_no_secrets(self):
        nodes, invalid = extract_nodes(SINGBOX, "sing-box")
        self.assertEqual(invalid, [])
        self.assertEqual(len(nodes), 1)
        self.assertEqual((nodes[0].host, nodes[0].port, nodes[0].tls,
                          nodes[0].sni),
                         ("node.example.com", 443, True, "www.example.com"))
        proxy = extract_local_proxy(SINGBOX, "sing-box")
        self.assertEqual((proxy.kind, proxy.host, proxy.port,
                          proxy.auth_required),
                         ("mixed", "127.0.0.1", 2080, False))
        inbound = extract_dns_inbound(SINGBOX, "sing-box")
        self.assertEqual((inbound.host, inbound.port), ("127.0.0.1", 5353))
        self.assertEqual(extract_fake_ranges(SINGBOX, "sing-box"),
                         ["198.18.0.0/15", "2001:2::/48"])
        doh = extract_doh_endpoints(SINGBOX, "sing-box")
        self.assertEqual(doh[0].url, "https://1.1.1.1/dns-query")
        self.assertTrue(doh[0].via_proxy_hint)
        plan, _ = make_plan()
        self.assertNotIn("00000000-0000", repr(plan))

    def test_other_cores_extraction(self):
        mihomo = {"mixed-port": 7890,
                  "dns": {"enable": True, "listen": "0.0.0.0:1053",
                          "enhanced-mode": "fake-ip",
                          "fake-ip-range": "198.18.0.1/16",
                          "nameserver": ["https://1.1.1.1/dns-query#PROXY"]},
                  "proxies": [{"name": "n1", "type": "hysteria2",
                               "server": "hy.example.com", "port": 443},
                              {"name": "n2", "type": "vless",
                               "server": "v.example.com", "port": 8443,
                               "tls": True, "sni": "s.example.com"}]}
        nodes, _ = extract_nodes(mihomo, "mihomo")
        self.assertEqual([n.transport for n in nodes], ["udp", "tcp"])
        self.assertEqual(extract_local_proxy(mihomo, "mihomo").port, 7890)
        self.assertEqual(extract_dns_inbound(mihomo, "mihomo").host,
                         "127.0.0.1")
        self.assertEqual(extract_fake_ranges(mihomo, "mihomo"),
                         ["198.18.0.1/16"])
        self.assertTrue(extract_doh_endpoints(mihomo, "mihomo")[0]
                        .via_proxy_hint)

        xray = {"inbounds": [{"protocol": "socks", "listen": "127.0.0.1",
                              "port": 10808, "settings": {"udp": True}}],
                "outbounds": [{"tag": "proxy", "protocol": "vless",
                               "settings": {"vnext": [{
                                   "address": "x.example.com", "port": 443,
                                   "users": [{"id": "secret-uuid"}]}]},
                               "streamSettings": {
                                   "network": "tcp", "security": "reality",
                                   "realitySettings": {
                                       "serverName": "www.microsoft.com"}}}],
                "dns": {"servers": ["https://8.8.8.8/dns-query"]}}
        nodes, _ = extract_nodes(xray, "xray")
        self.assertEqual((nodes[0].host, nodes[0].tls, nodes[0].sni),
                         ("x.example.com", True, "www.microsoft.com"))
        self.assertEqual(extract_local_proxy(xray, "xray").kind, "socks")

        hy = {"server": "hy.example.com:443", "tls": {"sni": "hy.example.com"},
              "socks5": {"listen": "127.0.0.1:1080"}}
        nodes, _ = extract_nodes(hy, "hysteria2")
        self.assertEqual(nodes[0].transport, "udp")
        self.assertEqual(extract_local_proxy(hy, "hysteria2").port, 1080)
        # Server config: no node.
        self.assertEqual(extract_nodes({"listen": ":443"}, "hysteria2")[0],
                         [])

        tuic = {"relay": {"server": "t.example.com:443"},
                "local": {"server": "127.0.0.1:1080"}}
        self.assertEqual(extract_nodes(tuic, "tuic")[0][0].transport, "udp")
        self.assertEqual(extract_local_proxy(tuic, "tuic").kind, "socks")

        wg = {"_wireguard": True, "Interface": {},
              "Peer": [{"Endpoint": "wg.example.com:51820"}]}
        nodes, _ = extract_nodes(wg, "wireguard")
        self.assertEqual((nodes[0].host, nodes[0].port, nodes[0].transport),
                         ("wg.example.com", 51820, "udp"))

        ss = {"server": "ss.example.com", "server_port": 8388,
              "local_address": "127.0.0.1", "local_port": 1080}
        self.assertEqual(extract_nodes(ss, "shadowsocks")[0][0].port, 8388)
        self.assertEqual(extract_local_proxy(ss, "shadowsocks").port, 1080)

    def test_auth_inbound_detected_not_used(self):
        cfg = {"inbounds": [{"type": "mixed", "listen": "127.0.0.1",
                             "listen_port": 2080,
                             "users": [{"username": "u",
                                        "password": "p"}]}],
               "outbounds": []}
        proxy = extract_local_proxy(cfg, "sing-box")
        self.assertTrue(proxy.auth_required)
        self.assertNotIn("password", repr(proxy))


class DisclosureTest(unittest.TestCase):
    def test_disclosure_exact_and_egress_opt_in(self):
        plan, _ = make_plan()
        text = "\n".join(plan.disclosure)
        self.assertIn("node.example.com:443", text)
        self.assertIn("www.example.com", text)          # SNI
        self.assertIn("system-resolver lookup", text)
        self.assertIn("What does NOT leave this machine: your config contents, UUIDs, passwords", text)
        self.assertIn("Egress IP: not requested", text)
        self.assertNotIn("api.ipify.org?format=json direct", text)
        self.assertIn("limited", text)                  # DNS limited mode
        self.assertIn("www.gov.cn", text)               # fakeip spot check
        self.assertIn("en.wikipedia.org", text)

        plan, _ = make_plan(egress=True)
        text = "\n".join(plan.disclosure)
        self.assertIn(DEFAULT_EGRESS_URL.split("?")[0], text)
        self.assertIn("127.0.0.1:2080", text)

    def test_disclosure_dns_test_names_and_zh(self):
        plan, _ = make_plan(dns_test_domain="example.org", lang="zh")
        text = "\n".join(plan.disclosure)
        self.assertIn("pd-aaaa1111bbbb.example.org", text)
        self.assertIn("pd-cccc2222dddd.example.org", text)
        self.assertIn("权威服务器", text)
        self.assertNotIn("dnsleaktest", text.lower())
        self.assertEqual(plan.dns_test_names["config_path"],
                         "pd-aaaa1111bbbb.example.org")

    def test_ip_node_disclosure_has_no_resolver_lookup(self):
        cfg = {"outbounds": [{"type": "vless", "tag": "p",
                              "server": "203.0.113.7",
                              "server_port": 443}]}
        plan, _ = make_plan(cfg)
        text = "\n".join(plan.disclosure)
        self.assertIn("203.0.113.7:443", text)
        self.assertNotIn("system-resolver lookup of '203.0.113.7'", text)

    def test_doh_secret_path_redacted_in_disclosure(self):
        cfg = {"dns": {"servers": [{"tag": "d", "type": "https",
                                    "server": "dns.example.com",
                                    "path": "/secret-token-123/dns-query"}]},
               "outbounds": []}
        plan, _ = make_plan(cfg)
        text = "\n".join(plan.disclosure)
        self.assertNotIn("secret-token-123", text)
        self.assertIn("redacted", text)


class BinaryCheckTest(unittest.TestCase):
    def run_binary(self, core="sing-box", config=SINGBOX, **fake_kwargs):
        fake = FakeDeps(**fake_kwargs)
        plan = build_plan(config, core, "c", "c.json", LiveOptions(),
                          fake.deps)
        report = run_live(plan, fake.deps)
        return report, fake

    def test_absent_skips_gracefully(self):
        report, fake = self.run_binary()
        self.assertIn("live/binary-absent", codes(report, "binary"))
        self.assertEqual(fake.called("run"), [])

    def test_present_argv_per_core(self):
        cases = {
            "sing-box": (SINGBOX, ["sing-box", "check", "-c", "c.json"]),
            "xray": ({"outbounds": []}, ["xray", "run", "-test", "-c", "c.json"]),
            "mihomo": ({"proxies": []}, ["mihomo", "-t", "-f", "c.json"]),
            "wireguard": ({"Peer": []}, ["wg-quick", "strip", os.path.abspath("c.json")]),
            "v2ray": ({"outbounds": []}, ["v2ray", "test", "-c", "c.json"]),
        }
        for core, (cfg, argv) in cases.items():
            with self.subTest(core=core):
                report, fake = self.run_binary(
                    core=core, config=cfg,
                    which=lambda name, a=argv: bin_path(a[0])
                    if name == a[0] else None)
                self.assertIn("live/binary-ok", codes(report, "binary"))
                run_argv = list(fake.called("run")[0][1])
                self.assertEqual(run_argv[0], bin_path(argv[0]))
                self.assertEqual(run_argv[1:], argv[1:])

    def test_invalid_redacts_secrets(self):
        def bad_run(argv, **kwargs):
            return subprocess.CompletedProcess(
                argv, 1, stdout="",
                stderr="bad uuid 00000000-0000-4000-8000-000000000000 "
                       "password=hunter2secret")
        report, _ = self.run_binary(
            which=lambda name: bin_path("sing-box"), run=bad_run)
        self.assertIn("live/binary-invalid", codes(report, "binary"))
        blob = json.dumps(report.to_dict())
        self.assertNotIn("hunter2secret", blob)
        self.assertNotIn("00000000-0000-4000", blob)
        self.assertFalse(report.ok)

    def test_timeout_is_finding(self):
        def slow(argv, **kwargs):
            raise subprocess.TimeoutExpired(argv, kwargs.get("timeout"))
        report, _ = self.run_binary(which=lambda n: bin_path("sing-box"),
                                    run=slow)
        self.assertIn("live/binary-timeout", codes(report, "binary"))

    def test_unsupported_cores_never_started(self):
        for core, cfg in (("hysteria2", {"server": "h.example.com:443"}),
                          ("tuic", {"relay": {"server": "t.example.com:443"}}),
                          ("shadowsocks", {"server": "s.example.com",
                                           "server_port": 8388})):
            with self.subTest(core=core):
                report, fake = self.run_binary(
                    core=core, config=cfg, which=lambda n: bin_path(n))
                self.assertIn("live/binary-unsupported",
                              codes(report, "binary"))
                self.assertEqual(fake.called("run"), [])

    def test_stdin_skips_binary(self):
        fake = FakeDeps(which=lambda n: bin_path("sing-box"))
        plan = build_plan(SINGBOX, "sing-box", "-", None, LiveOptions(),
                          fake.deps)
        report = run_live(plan, fake.deps)
        self.assertIn("live/binary-skipped-stdin", codes(report, "binary"))
        self.assertEqual(fake.called("run"), [])

    def test_wireguard_stdout_discarded(self):
        def wg_run(argv, **kwargs):
            return subprocess.CompletedProcess(
                argv, 0, stdout="[Interface]\nPrivateKey = SECRETKEY\n",
                stderr="")
        report, _ = self.run_binary(
            core="wireguard", config={"Peer": []},
            which=lambda n: bin_path("wg-quick"), run=wg_run)
        self.assertNotIn("SECRETKEY", json.dumps(report.to_dict()))

    def test_real_fake_script_present_and_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            if os.name == "nt":
                script = Path(tmp) / "sing-box.bat"
                script.write_text("@echo ok\r\n@exit /b 0\r\n", encoding="utf-8", newline="\n")
            else:
                script = Path(tmp) / "sing-box"
                script.write_text("#!/bin/sh\necho ok\nexit 0\n", encoding="utf-8", newline="\n")
                script.chmod(0o755)
            cfg = Path(tmp) / "config.json"
            cfg.write_text(json.dumps(SINGBOX), encoding="utf-8", newline="\n")
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = live_main(
                    [str(cfg), "--yes", "--lang", "en",
                     "--core-binary", str(script),
                     "--skip", "node,dns,fakeip"],
                    deps=FakeDeps(run=subprocess.run).deps, isatty=lambda: True)
            self.assertEqual(code, 0)
            self.assertIn("live/binary-ok", out.getvalue())

            if os.name == "nt":
                script.write_text(
                    "@ping -n 6 127.0.0.1 >nul\r\n", encoding="utf-8", newline="\n")
            else:
                script.write_text("#!/bin/sh\nsleep 5\n", encoding="utf-8", newline="\n")
                script.chmod(0o755)
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = live_main(
                    [str(cfg), "--yes", "--lang", "en", "--timeout", "0.2",
                     "--core-binary", str(script),
                     "--skip", "node,dns,fakeip"],
                    deps=FakeDeps(run=subprocess.run).deps, isatty=lambda: True)
            self.assertEqual(code, 1)
            self.assertIn("live/binary-timeout", out.getvalue())


class NodeCheckTest(unittest.TestCase):
    def test_node_ok_latency(self):
        plan, fake = make_plan(skip=frozenset({"binary", "dns", "fakeip"}))
        report = run_live(plan, fake.deps)
        self.assertIn("live/node-ok", codes(report, "node"))
        node_data = report.checks[1].data["nodes"][0]
        self.assertEqual(node_data["tcp_ms"], 12.5)
        self.assertEqual(node_data["tls_version"], "TLSv1.3")

    def test_node_unreachable_and_tls_failed(self):
        def unreachable(node, timeout):
            raise LiveProbeError("connection refused", stage="tcp")
        fake = FakeDeps(probe_tcp=unreachable)
        plan = build_plan(SINGBOX, "sing-box", "c", "c.json",
                          LiveOptions(skip=frozenset(
                              {"binary", "dns", "fakeip"})), fake.deps)
        report = run_live(plan, fake.deps)
        self.assertIn("live/node-unreachable", codes(report, "node"))
        self.assertFalse(report.ok)

        def tls_fail(node, timeout):
            raise LiveProbeError("handshake failure", stage="tls",
                                 data={"tcp_ms": 9.0})
        fake = FakeDeps(probe_tcp=tls_fail)
        plan = build_plan(SINGBOX, "sing-box", "c", "c.json",
                          LiveOptions(skip=frozenset(
                              {"binary", "dns", "fakeip"})), fake.deps)
        report = run_live(plan, fake.deps)
        self.assertIn("live/node-tls-failed", codes(report, "node"))
        self.assertTrue(report.ok)  # warn, not error

    def test_udp_node_sends_nothing(self):
        cfg = {"server": "hy.example.com:443",
               "socks5": {"listen": "127.0.0.1:1080"}}
        fake = FakeDeps()
        plan = build_plan(cfg, "hysteria2", "c", "c.yaml",
                          LiveOptions(skip=frozenset({"dns", "fakeip"})),
                          fake.deps)
        report = run_live(plan, fake.deps)
        self.assertIn("live/node-udp-skipped", codes(report, "node"))
        self.assertEqual(fake.called("probe_tcp"), [])

    def test_no_nodes_invalid_and_truncated(self):
        fake = FakeDeps()
        plan = build_plan({"outbounds": [{"type": "direct", "tag": "d"}]},
                          "sing-box", "c", "c.json", LiveOptions(), fake.deps)
        report = run_live(plan, fake.deps)
        self.assertIn("live/node-none", codes(report, "node"))

        cfg = {"outbounds": [
            {"type": "vless", "tag": "bad", "server": "", "server_port": 0},
            *[{"type": "vless", "tag": f"n{i}", "server": f"h{i}.example.com",
               "server_port": 443} for i in range(5)]]}
        fake = FakeDeps()
        plan = build_plan(cfg, "sing-box", "c", "c.json",
                          LiveOptions(max_nodes=2), fake.deps)
        self.assertEqual(plan.nodes_truncated, 3)
        report = run_live(plan, fake.deps)
        self.assertIn("live/node-invalid", codes(report, "node"))
        self.assertIn("live/node-truncated", codes(report, "node"))
        self.assertEqual(len(fake.called("probe_tcp")), 2)


class EgressTest(unittest.TestCase):
    def run_egress(self, config=SINGBOX, core="sing-box", **kw):
        fake = kw.pop("fake", None) or FakeDeps()
        plan = build_plan(config, core, "c", "c.json",
                          LiveOptions(skip=frozenset(
                              {"binary", "node", "dns", "fakeip"}), **kw),
                          fake.deps)
        return run_live(plan, fake.deps), fake

    def test_not_requested_no_http(self):
        report, fake = self.run_egress()
        self.assertIn("live/egress-skipped", codes(report, "egress"))
        self.assertEqual(fake.called("http_get"), [])

    def test_default_endpoint_and_different_ips(self):
        report, fake = self.run_egress(egress=True)
        self.assertIn("live/egress-ok", codes(report, "egress"))
        urls = [c[1] for c in fake.called("http_get")]
        self.assertEqual(urls, [DEFAULT_EGRESS_URL, DEFAULT_EGRESS_URL])
        kinds = [c[2] for c in fake.called("http_get")]
        self.assertEqual(kinds, [None, "mixed"])

    def test_same_ip_warns(self):
        fake = FakeDeps(http_get=lambda url, t, p, **kw: (200, b"192.0.2.1"))
        report, _ = self.run_egress(egress=True, fake=fake)
        self.assertIn("live/egress-same", codes(report, "egress"))

    def test_custom_url_no_local_proxy_and_failures(self):
        cfg = {"outbounds": [{"type": "vless", "tag": "p",
                              "server": "n.example.com",
                              "server_port": 443}]}
        report, fake = self.run_egress(
            cfg, egress_url="https://example.net/ip")
        self.assertIn("live/egress-no-local-proxy", codes(report, "egress"))
        self.assertEqual(fake.called("http_get")[0][1],
                         "https://example.net/ip")

        def boom(url, timeout, proxy, **kw):
            raise OSError("network unreachable")
        fake = FakeDeps(http_get=boom)
        report, _ = self.run_egress(egress=True, fake=fake)
        self.assertIn("live/egress-direct-failed", codes(report, "egress"))
        self.assertIn("live/egress-proxy-failed", codes(report, "egress"))

        fake = FakeDeps(http_get=lambda u, t, p, **kw: (200, b"hello"))
        report, _ = self.run_egress(egress=True, fake=fake)
        self.assertIn("live/egress-direct-failed", codes(report, "egress"))

    def test_auth_proxy_skipped(self):
        cfg = dict(SINGBOX)
        cfg["inbounds"] = [{"type": "mixed", "listen": "127.0.0.1",
                            "listen_port": 2080,
                            "users": [{"username": "u", "password": "p"}]}]
        report, fake = self.run_egress(cfg, egress=True)
        self.assertIn("live/egress-proxy-auth", codes(report, "egress"))
        self.assertEqual(len(fake.called("http_get")), 1)  # direct only

    def test_parse_egress_ip_and_url_validation(self):
        self.assertEqual(parse_egress_ip(b'{"ip": "1.2.3.4"}'), "1.2.3.4")
        self.assertEqual(parse_egress_ip(
            b"fl=1\nh=1.1.1.1\nip=203.0.113.7\nloc=JP\n"), "203.0.113.7")
        self.assertEqual(DEFAULT_EGRESS_URL,
                         "https://1.1.1.1/cdn-cgi/trace")
        self.assertEqual(parse_egress_ip(b"2001:db8::1\n"), "2001:db8::1")
        self.assertIsNone(parse_egress_ip(b"<html>nope</html>"))
        self.assertIsNotNone(LiveOptions(
            egress_url="https://user:pass@example.com/").validate())
        self.assertIsNotNone(LiveOptions(timeout=0).validate())
        self.assertIsNotNone(LiveOptions(
            dns_test_domain="not a domain").validate())


class DnsCheckTest(unittest.TestCase):
    def run_dns(self, config=SINGBOX, core="sing-box", fake=None, **kw):
        fake = fake or FakeDeps()
        plan = build_plan(config, core, "c", "c.json",
                          LiveOptions(skip=frozenset(
                              {"binary", "node", "fakeip"}), **kw),
                          fake.deps)
        return run_live(plan, fake.deps), fake

    def test_leak_test_domain_flow(self):
        seen = []
        def system(name, timeout):
            seen.append(name)
            raise socket.gaierror("NXDOMAIN")
        fake = FakeDeps(system_resolve=system)
        report, fake = self.run_dns(fake=fake,
                                    dns_test_domain="example.org")
        self.assertIn("live/dns-test-sent", codes(report, "dns"))
        dns_calls = fake.called("dns_udp")
        self.assertEqual(dns_calls[0][3], "pd-aaaa1111bbbb.example.org")
        self.assertEqual((dns_calls[0][1], dns_calls[0][2]),
                         ("127.0.0.1", 5353))
        self.assertEqual(seen, ["pd-cccc2222dddd.example.org"])
        data = report.checks[3].data
        self.assertEqual(data["config_path"]["via"], "local-dns-inbound")

    def test_leak_test_system_resolved_and_no_path(self):
        fake = FakeDeps(system_resolve=lambda n, t: ["192.0.2.55"])
        report, _ = self.run_dns(fake=fake, dns_test_domain="example.org")
        self.assertIn("live/dns-test-system-resolved", codes(report, "dns"))

        cfg = {"outbounds": []}
        fake = FakeDeps(system_resolve=lambda n, t: (_ for _ in ()).throw(
            socket.gaierror("nx")))
        report, _ = self.run_dns(cfg, fake=fake,
                                 dns_test_domain="example.org")
        self.assertIn("live/dns-test-no-config-path", codes(report, "dns"))

    def test_limited_doh_comparison(self):
        report, fake = self.run_dns()
        dns_codes = codes(report, "dns")
        self.assertTrue(any(c in dns_codes for c in
                            ("live/dns-answers-differ",
                             "live/dns-answers-overlap")))
        self.assertTrue(report.checks[3].data["limited"])
        self.assertEqual(fake.called("doh_query")[0][2], "en.wikipedia.org")

        cfg = {"outbounds": []}
        report, fake = self.run_dns(cfg)
        # No config DoH: disclosed Cloudflare/Quad9 reference DoH.
        self.assertIn("live/dns-reference-doh", codes(report, "dns"))
        doh_urls = [c[1] for c in fake.called("doh_query")]
        self.assertEqual(doh_urls, ["https://cloudflare-dns.com/dns-query",
                                    "https://dns.quad9.net/dns-query"])

    def test_doh_failure_is_warn(self):
        def boom(url, name, timeout, **kw):
            raise OSError("tls reset")
        report, _ = self.run_dns(fake=FakeDeps(doh_query=boom))
        self.assertIn("live/dns-doh-failed", codes(report, "dns"))
        self.assertTrue(report.ok)


class FakeipCheckTest(unittest.TestCase):
    def run_fakeip(self, config=SINGBOX, fake=None, **kw):
        fake = fake or FakeDeps()
        plan = build_plan(config, "sing-box", "c", "c.json",
                          LiveOptions(skip=frozenset(
                              {"binary", "node", "dns"}), **kw), fake.deps)
        return run_live(plan, fake.deps), fake

    def test_ok_cn_real_foreign_fake(self):
        report, fake = self.run_fakeip()
        self.assertIn("live/fakeip-ok", codes(report, "fakeip"))
        self.assertIn("live/fakeip-cn-real", codes(report, "fakeip"))
        names = [c[3] for c in fake.called("dns_udp")]
        self.assertEqual(names, ["www.gov.cn", "en.wikipedia.org"])

    def test_foreign_real_and_cn_fake_warn(self):
        def dns(host, port, name, timeout):
            return dns_answer("198.18.0.9" if "gov.cn" in name
                              else "142.250.0.1")
        report, _ = self.run_fakeip(fake=FakeDeps(dns_udp=dns))
        self.assertIn("live/fakeip-cn-fake", codes(report, "fakeip"))
        self.assertIn("live/fakeip-foreign-real", codes(report, "fakeip"))

    def test_no_inbound_and_unreachable(self):
        cfg = {"outbounds": []}
        report, fake = self.run_fakeip(cfg)
        self.assertIn("live/fakeip-no-inbound", codes(report, "fakeip"))
        self.assertEqual(fake.called("dns_udp"), [])

        def boom(host, port, name, timeout):
            raise TimeoutError("no answer")
        report, _ = self.run_fakeip(fake=FakeDeps(dns_udp=boom))
        self.assertIn("live/fakeip-inbound-unreachable",
                      codes(report, "fakeip"))


class ConsentAndCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = Path(self.tmp.name) / "config.json"
        self.cfg.write_text(json.dumps(SINGBOX), encoding="utf-8", newline="\n")

    def tearDown(self):
        self.tmp.cleanup()

    def run_live_main(self, argv, fake=None, **kw):
        fake = fake or FakeDeps()
        out, err = io.StringIO(), io.StringIO()
        kw.setdefault("isatty", lambda: True)
        with redirect_stdout(out), redirect_stderr(err):
            code = live_main(argv, deps=fake.deps, **kw)
        return code, out.getvalue(), err.getvalue(), fake

    def test_yes_non_tty_refused_without_env(self):
        # Audit H2: an agent adding --yes non-interactively must not
        # self-authorise probes.
        import os
        from unittest.mock import patch
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AI_PROXY_DOCTOR_ALLOW_LIVE", None)
            code, out, err, fake = self.run_live_main(
                [str(self.cfg), "--yes", "--lang", "en"],
                isatty=lambda: False)
        self.assertEqual(code, 2)
        self.assertEqual(fake.calls, [])
        self.assertIn("does not", err)
        # Explicit user env opt-in allows it.
        with patch.dict(os.environ,
                        {"AI_PROXY_DOCTOR_ALLOW_LIVE": "1"}):
            code, out, err, fake = self.run_live_main(
                [str(self.cfg), "--yes", "--lang", "en",
                 "--skip", "binary,node,dns,fakeip"],
                isatty=lambda: False)
        self.assertEqual(code, 0)

    def test_decline_prompt_no_probes(self):
        code, out, err, fake = self.run_live_main(
            [str(self.cfg), "--lang", "en", "--egress"],
            input_fn=lambda prompt: "n", isatty=lambda: True)
        self.assertEqual(code, 2)
        self.assertIn("only the few probes listed below", out)
        self.assertEqual(fake.calls, [])

    def test_accept_prompt_runs(self):
        code, out, err, fake = self.run_live_main(
            [str(self.cfg), "--lang", "en",
             "--skip", "binary,dns,fakeip"],
            input_fn=lambda prompt: "y", isatty=lambda: True)
        self.assertEqual(code, 0)
        self.assertTrue(fake.called("probe_tcp"))

    def test_non_tty_without_yes_aborts_agent_json(self):
        code, out, err, fake = self.run_live_main(
            [str(self.cfg), "--lang", "en", "--format", "agent"],
            isatty=lambda: False)
        self.assertEqual(code, 2)
        payload = json.loads(out)
        self.assertFalse(payload["ok"])
        self.assertIn("consent-required", payload["error"])
        self.assertTrue(payload["disclosure"])
        self.assertIn("only the few probes", err)   # disclosure on stderr
        self.assertEqual(fake.calls, [])

    def test_yes_agent_json_stdout_parseable(self):
        code, out, err, fake = self.run_live_main(
            [str(self.cfg), "--lang", "en", "--format", "agent", "--yes",
             "--egress", "--dns-test-domain", "example.org"])
        payload = json.loads(out)
        self.assertEqual(payload["mode"], "live")
        self.assertEqual(set(payload["summary"]["checks"]),
                         {"binary", "node", "egress", "dns", "fakeip"})
        self.assertIn("disclosure", payload)
        self.assertIn("only the few probes", err)

    def test_zh_text_output(self):
        code, out, err, fake = self.run_live_main(
            [str(self.cfg), "--lang", "zh", "--yes",
             "--skip", "binary,dns,fakeip"])
        self.assertEqual(code, 0)
        self.assertIn("实时检查", out)
        self.assertIn("节点可达", out)

    def test_bad_options_and_unreadable(self):
        for argv in ([str(self.cfg), "--timeout", "0"],
                     [str(self.cfg), "--skip", "bogus"],
                     [str(self.cfg), "--dns-test-domain", "bad domain"],
                     [str(self.cfg), "--egress-url",
                      "https://u:p@example.com/"]):
            code, out, err, fake = self.run_live_main(argv)
            self.assertEqual(code, 2, argv)
            self.assertEqual(fake.calls, [])
        code, out, err, fake = self.run_live_main(
            ["/nonexistent/config.json", "--format", "agent", "--yes"])
        self.assertEqual(code, 2)
        self.assertIn("error", json.loads(out))

    def test_strict_promotes_warnings(self):
        def tls_fail(node, timeout):
            raise LiveProbeError("nope", stage="tls", data={"tcp_ms": 1})
        fake = FakeDeps(probe_tcp=tls_fail)
        code, *_ = self.run_live_main(
            [str(self.cfg), "--yes", "--skip", "binary,dns,fakeip"],
            fake=fake)
        self.assertEqual(code, 0)
        fake = FakeDeps(probe_tcp=tls_fail)
        code, *_ = self.run_live_main(
            [str(self.cfg), "--yes", "--strict",
             "--skip", "binary,dns,fakeip"], fake=fake)
        self.assertEqual(code, 1)

    def test_cli_dispatch_and_live_flag_pointer(self):
        import os
        from unittest.mock import patch
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ,
                        {"AI_PROXY_DOCTOR_ALLOW_LIVE": "1"}), \
                redirect_stdout(out), redirect_stderr(err):
            code = cli_main(["live", str(self.cfg), "--yes", "--lang", "en",
                             "--skip", "binary,node,dns,fakeip"])
        self.assertEqual(code, 0)
        self.assertIn("ai-proxy-doctor live:", out.getvalue())

        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli_main(["--live", str(self.cfg)])
        self.assertEqual(code, 2)
        self.assertIn("ai-proxy-doctor live", err.getvalue())

    def test_internal_error_becomes_finding(self):
        def explode(node, timeout):
            raise RuntimeError("boom")
        fake = FakeDeps(probe_tcp=explode)
        plan = build_plan(SINGBOX, "sing-box", "c", "c.json",
                          LiveOptions(skip=frozenset(
                              {"binary", "dns", "fakeip"})), fake.deps)
        report = run_live(plan, fake.deps)
        self.assertIn("live/internal-error", codes(report, "node"))
        self.assertFalse(report.ok)


class DefaultImplMockSocketTest(unittest.TestCase):
    """Default network code against mock sockets (still no network)."""

    class FakeSock:
        def __init__(self, stream=b""):
            self.stream = stream
            self.sent = b""
            self.closed = False

        def recv(self, size):
            out, self.stream = self.stream[:size], self.stream[size:]
            return out

        def sendall(self, data):
            self.sent += data

        def settimeout(self, timeout):
            pass

        def close(self):
            self.closed = True

        def getpeername(self):
            return ("203.0.113.7", 443)

        def version(self):
            return "TLSv1.3"

        def cipher(self):
            return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    def test_probe_tcp_plain_and_tls(self):
        node = Node("n", "node.example.com", 443)
        fake = self.FakeSock()
        with mock.patch.object(live.socket, "create_connection",
                               return_value=fake) as connect:
            result = live._probe_tcp(node, 1.0)
        connect.assert_called_once_with(("node.example.com", 443), timeout=1.0)
        self.assertIn("tcp_ms", result)
        self.assertTrue(fake.closed)
        self.assertEqual(fake.sent, b"")   # no credentials / app data

        tls_node = Node("n", "node.example.com", 443, tls=True,
                        sni="www.example.com")
        raw, wrapped = self.FakeSock(), self.FakeSock()
        context = mock.Mock()
        context.wrap_socket.return_value = wrapped
        with mock.patch.object(live.socket, "create_connection",
                               return_value=raw), \
                mock.patch.object(live.ssl, "SSLContext",
                                  return_value=context):
            result = live._probe_tcp(tls_node, 1.0)
        self.assertEqual(result["tls_version"], "TLSv1.3")
        _, kwargs = context.wrap_socket.call_args
        self.assertEqual(kwargs["server_hostname"], "www.example.com")
        self.assertFalse(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_NONE)

    def test_probe_tcp_tls_failure_stage(self):
        node = Node("n", "node.example.com", 443, tls=True)
        context = mock.Mock()
        context.wrap_socket.side_effect = ssl.SSLError("handshake failure")
        with mock.patch.object(live.socket, "create_connection",
                               return_value=self.FakeSock()), \
                mock.patch.object(live.ssl, "SSLContext",
                                  return_value=context):
            with self.assertRaises(LiveProbeError) as ctx:
                live._probe_tcp(node, 1.0)
        self.assertEqual(ctx.exception.stage, "tls")
        self.assertIn("tcp_ms", ctx.exception.data)

    def test_http_direct_and_via_mixed_connect(self):
        response = (b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n"
                    b"1.2.3.4")
        fake = self.FakeSock(response)
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                  ("93.184.216.34", 80))]
        with mock.patch.object(live.socket, "create_connection",
                               return_value=fake) as connect, \
                mock.patch.object(live.socket, "getaddrinfo",
                                  return_value=infos):
            status, body = live._http_get("http://example.net/ip", 1.0, None)
        # Pinned to the validated IP, never connected by name.
        connect.assert_called_once_with(("93.184.216.34", 80),
                                        timeout=1.0)
        self.assertEqual((status, body), (200, b"1.2.3.4"))
        self.assertIn(b"GET /ip HTTP/1.1", fake.sent)
        self.assertNotIn(b"Authorization", fake.sent)

        stream = (b"HTTP/1.1 200 Connection Established\r\n\r\n" + response)
        fake = self.FakeSock(stream)
        proxy = live.LocalProxy("mixed", "127.0.0.1", 2080)
        with mock.patch.object(live.socket, "create_connection",
                               return_value=fake) as connect:
            status, body = live._http_get("http://example.net/ip", 1.0, proxy)
        connect.assert_called_once_with(("127.0.0.1", 2080), timeout=1.0)
        self.assertIn(b"CONNECT example.net:80 HTTP/1.1", fake.sent)
        self.assertEqual(body, b"1.2.3.4")

    def test_http_via_socks_and_https_verifies(self):
        response = (b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n"
                    b"1.2.3.4")
        stream = b"\x05\x00" + b"\x05\x00\x00\x01\x7f\x00\x00\x01\x1f\x90" \
            + response
        fake = self.FakeSock(stream)
        proxy = live.LocalProxy("socks", "127.0.0.1", 1080)
        with mock.patch.object(live.socket, "create_connection",
                               return_value=fake):
            status, body = live._http_get("http://example.net/ip", 1.0, proxy)
        self.assertEqual(body, b"1.2.3.4")
        self.assertTrue(fake.sent.startswith(b"\x05\x01\x00"))  # no-auth

        fake = self.FakeSock(response)
        context = mock.Mock()
        context.wrap_socket.return_value = fake
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                  ("93.184.216.34", 443))]
        with mock.patch.object(live.socket, "create_connection",
                               return_value=self.FakeSock()), \
                mock.patch.object(live.socket, "getaddrinfo",
                                  return_value=infos), \
                mock.patch.object(live.ssl, "create_default_context",
                                  return_value=context) as make_ctx:
            status, body = live._http_get("https://example.net/ip", 1.0, None)
        make_ctx.assert_called_once()      # verified context for egress
        _, kwargs = context.wrap_socket.call_args
        self.assertEqual(kwargs["server_hostname"], "example.net")
        self.assertEqual(body, b"1.2.3.4")

    def test_dns_wire_roundtrip_and_udp(self):
        query = build_dns_query("www.google.com", "A", qid=0x1234)
        response = (struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
                    + query[12:]
                    + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4)
                    + socket.inet_aton("142.250.0.1"))
        parsed = parse_dns_response(response)
        self.assertEqual(parsed["rcode"], 0)
        self.assertEqual(parsed["answers"][0]["data"], "142.250.0.1")
        self.assertEqual(parsed["answers"][0]["name"], "www.google.com")
        with self.assertRaises(ValueError):
            parse_dns_response(b"\x00\x01")

        class FakeUdp:
            def __init__(self):
                self.query = None

            def settimeout(self, t):
                pass

            def sendto(self, data, addr):
                self.query = data
                self.addr = addr

            def recvfrom(self, size):
                qid = struct.unpack("!H", self.query[:2])[0]
                return (struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0)
                        + self.query[12:] + b"\xc0\x0c"
                        + struct.pack("!HHIH", 1, 1, 60, 4)
                        + socket.inet_aton("198.18.0.5")), self.addr

            def close(self):
                pass

        fake_udp = FakeUdp()
        with mock.patch.object(live.socket, "socket", return_value=fake_udp):
            result = live._dns_udp("127.0.0.1", 5353, "www.google.com", 1.0)
        self.assertEqual(result["answers"][0]["data"], "198.18.0.5")
        self.assertEqual(fake_udp.addr, ("127.0.0.1", 5353))

    def test_doh_and_system_resolve_mocked(self):
        query = build_dns_query("www.google.com", "A", qid=7)
        response = (struct.pack("!HHHHHH", 7, 0x8180, 1, 1, 0, 0)
                    + query[12:] + b"\xc0\x0c"
                    + struct.pack("!HHIH", 1, 1, 60, 4)
                    + socket.inet_aton("8.8.8.8"))
        # _doh_query builds its own query; answer parsing is what matters.
        with mock.patch.object(live, "_http_raw",
                               return_value=(200, response)) as raw:
            result = live._doh_query("https://1.1.1.1/dns-query",
                                     "www.google.com", 1.0)
        self.assertEqual(result["answers"][0]["data"], "8.8.8.8")
        args = raw.call_args[0]
        self.assertEqual(args[1], "POST")
        self.assertEqual(args[3]["Content-Type"], "application/dns-message")

        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                  ("192.0.2.1", 0))]
        with mock.patch.object(live.socket, "getaddrinfo",
                               return_value=infos):
            self.assertEqual(live._system_resolve("x.example.com", 1.0),
                             ["192.0.2.1"])

    def test_redact_output(self):
        out = redact_output("uuid 00000000-0000-4000-8000-000000000000 "
                            "password=abc123 https://user:pass@h.example/")
        self.assertNotIn("abc123", out)
        self.assertNotIn("user:pass", out)
        self.assertIn("redacted", out)


if __name__ == "__main__":
    unittest.main()
