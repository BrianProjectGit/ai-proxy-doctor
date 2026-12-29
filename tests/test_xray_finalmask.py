"""FinalMask per-mask settings internals (v0.27.0).

Field shapes from the official FinalMask page
(xtls.github.io/en/config/transports/finalmask.html, checked
2026-12-15). Legit shapes below mirror the official examples and
must stay clean; the sample file covers every mask type.
"""
import json
import unittest
from pathlib import Path

from ai_proxy_doctor import Severity, audit_config

ROOT = Path(__file__).resolve().parent.parent
UUID = "11111111-2222-3333-4444-555555555555"


def cfg_with_mask(direction, mask, network="tcp", side="out"):
    stream = {"network": network, "security": "tls",
              "tlsSettings": {"serverName": "www.example.com",
                              "fingerprint": "chrome"},
              "finalmask": {direction: [mask]}}
    if network == "kcp":
        stream["kcpSettings"] = {"mtu": 900, "tti": 200}
    node = {"protocol": "vless", "tag": "proxy",
            "settings": {"vnext": [{
                "address": "203.0.113.10", "port": 443,
                "users": [{"id": UUID, "encryption": "none"}]}]},
            "streamSettings": stream}
    socks = {"protocol": "socks", "listen": "127.0.0.1",
             "port": 10808, "tag": "socks-in",
             "settings": {"udp": True}}
    if side == "in":
        inbound = dict(socks, streamSettings=stream)
        return {"inbounds": [inbound],
                "outbounds": [{"protocol": "freedom", "tag": "direct"}]}
    return {"inbounds": [socks], "outbounds": [node]}


def codes(cfg):
    return {f.code for f in audit_config(cfg, core="xray")}


class FinalMaskSettingsTest(unittest.TestCase):
    def test_sample_all_masks_clean(self):
        cfg = json.loads((ROOT / "examples" / "samples" /
                          "xray-finalmask.json").read_text(encoding="utf-8"))
        self.assertEqual(audit_config(cfg, core="xray"), [])

    def test_official_shapes_clean(self):
        # Empty-string / empty-list forms from the official examples
        # must not false-positive.
        cases = [
            ("tcp", {"type": "sudoku", "settings": {
                "password": "", "ascii": "", "customTable": "",
                "customTables": [""], "paddingMin": 0,
                "paddingMax": 0}}, "tcp", "out"),
            ("udp", {"type": "mkcp-legacy", "settings": {
                "header": "", "value": ""}}, "tcp", "out"),
            ("udp", {"type": "salamander", "settings": {
                "password": "fake-pass-123456",
                "packetSize": ""}}, "tcp", "out"),
            ("udp", {"type": "udphop", "settings": {
                "mode": "intervallocal", "interval": "5-10",
                "remoteIPs": [""], "remotePorts": ""}},
             "tcp", "out"),
            ("tcp", {"type": "fragment", "settings": {
                "packets": "1-3", "lengths": [0, "10-20"],
                "delays": [0], "maxSplit": 0}}, "tcp", "out"),
            ("udp", {"type": "noise", "settings": {
                "reset": 0, "noise": [
                    {"type": "exp",
                     "packet": "<b 0d0a><rc 4><rd 2-4><c><n>"}]}},
             "tcp", "out"),
            ("tcp", {"type": "filter", "settings": {
                "allowedSourceIPs": [], "blockedSourceIPs": []}},
             "tcp", "in"),
        ]
        for direction, mask, network, side in cases:
            with self.subTest(mask=mask["type"]):
                findings = audit_config(
                    cfg_with_mask(direction, mask, network, side),
                    core="xray")
                fm = [f for f in findings
                      if "finalmask" in f.code or "/fm-" in f.code]
                self.assertEqual(fm, [])

    def test_bad_shapes_fire(self):
        cases = {
            "xray/fm-proxy-protocol-version-invalid":
                ("tcp", {"type": "proxy-protocol",
                         "settings": {"version": 3}}),
            "xray/fm-fragment-packets-invalid":
                ("tcp", {"type": "fragment",
                         "settings": {"packets": "all"}}),
            "xray/fm-salamander-packet-size-invalid":
                ("udp", {"type": "salamander", "settings": {
                    "password": "fake-pass-123456",
                    "packetSize": "512-4096"}}),
            "xray/fm-salamander-password-weak":
                ("udp", {"type": "salamander", "settings": {}}),
            "xray/fm-xdns-alphabet-invalid":
                ("udp", {"type": "xdns", "settings": {"domains": [
                    {"names": ["t.example.com"],
                     "alphabet": "abc"}]}}),
            "xray/fm-xdns-edns0-out-of-range":
                ("udp", {"type": "xdns", "settings": {"domains": [
                    {"names": ["t.example.com"], "edns0": 100}]}}),
            "xray/fm-xicmp-ips-invalid":
                ("udp", {"type": "xicmp",
                         "settings": {"ips": ["10.0.0.0/8"]}}),
            "xray/fm-realm-url-invalid":
                ("udp", {"type": "realm",
                         "settings": {"url": "https://example.com"}}),
            "xray/fm-udphop-mode-unknown":
                ("udp", {"type": "udphop",
                         "settings": {"mode": "bogus"}}),
            "xray/unknown-field-fm-fragment":
                ("tcp", {"type": "fragment",
                         "settings": {"length": "10-20"}}),
        }
        for code, (direction, mask) in cases.items():
            with self.subTest(code=code):
                network = "kcp" if mask["type"] == "xdns" else "tcp"
                self.assertIn(code, codes(cfg_with_mask(
                    direction, mask, network)))

    def test_kcp_tti_200_and_finalmask_obfs_no_false_positive(self):
        # Official xdns guide recommends TTI 200; FinalMask UDP
        # masks replace kcp header/seed obfuscation.
        cfg = cfg_with_mask(
            "udp", {"type": "xdns", "settings": {
                "domains": [{"names": ["t.example.com"]}],
                "resolvers": [{"addrs": ["udp://8.8.8.8:53"]}]}},
            network="kcp")
        found = codes(cfg)
        self.assertNotIn("xray/kcp-tti-invalid", found)
        self.assertNotIn("xray/kcp-no-seed", found)
        self.assertNotIn("robust/xray-kcp-no-header-obfs", found)

    def test_kcp_tti_outside_core_range_still_errors(self):
        cfg = cfg_with_mask(
            "udp", {"type": "noise", "settings": {"noise": []}},
            network="kcp")
        cfg["outbounds"][0]["streamSettings"]["kcpSettings"]["tti"] = \
            2000
        self.assertIn("xray/kcp-tti-invalid", codes(cfg))

    def test_secret_not_echoed(self):
        cfg = cfg_with_mask(
            "udp", {"type": "salamander",
                    "settings": {"password": "zxq9"}})
        for finding in audit_config(cfg, core="xray"):
            self.assertNotIn("zxq9", finding.message)


if __name__ == "__main__":
    unittest.main()
