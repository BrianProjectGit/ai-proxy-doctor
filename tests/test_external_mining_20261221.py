"""External-mining batch 2026-12-21 (v0.56.0).

Failure shapes mined read-only from upstream issue trackers
(sing-box / mihomo / Xray, last ~3 months), deduped against the
existing registry, then reproduced locally with placeholder configs
against the official kernels (mihomo 1.19.35, Xray 26.11.9):

- mihomo hosts domain->domain aliases are legal: the kernel accepts
  them and a chain ending in an IP entry dials that IP (measured).
  The doctor previously errored on every non-IP hosts value -- a
  false positive.  Garbage values are still kernel-rejected (error).
- mihomo tuic ech-opts is parsed but never applied on dial
  (upstream source report; config loads and connects, SNI stays
  plaintext) -- previously silent, now warn.
- Xray REALITY matches SNI against serverNames byte for byte with
  no case folding; uppercase entries / client serverName miss the
  lowercase other side (kernel accepts the config) -- previously
  only a misleading dest-not-in-server-names info, now warn, and
  the dest comparison itself is case-insensitive.
"""
import unittest

from ai_proxy_doctor import Severity
from ai_proxy_doctor.cores import audit_mihomo, audit_xray


def mihomo_codes(cfg):
    return {f.code: f.severity for f in audit_mihomo(cfg)}


def xray_codes(cfg):
    return {f.code: f.severity for f in audit_xray(cfg)}


def tuic(**kw):
    proxy = {"name": "t1", "type": "tuic", "server": "192.0.2.1",
             "port": 443,
             "uuid": "11111111-2222-3333-4444-555555555555",
             "password": "pw123456", "sni": "example.com",
             "alpn": ["h3"]}
    proxy.update(kw)
    return {"mixed-port": 7890, "proxies": [proxy],
            "rules": ["MATCH,t1"]}


class HostsAliasTest(unittest.TestCase):
    def test_domain_alias_quiet(self):
        found = mihomo_codes({
            "hosts": {"node.example.test": "real.example.test",
                      "real.example.test": "127.0.0.1"},
            "rules": ["MATCH,DIRECT"]})
        self.assertNotIn("mihomo/hosts-invalid-address", found)

    def test_mixed_list_quiet(self):
        found = mihomo_codes({
            "hosts": {"b.example.test": ["127.0.0.1",
                                         "other.example.test"]},
            "rules": ["MATCH,DIRECT"]})
        self.assertNotIn("mihomo/hosts-invalid-address", found)

    def test_garbage_still_error(self):
        found = mihomo_codes({
            "hosts": {"a.example.test": "not a host!!"},
            "rules": ["MATCH,DIRECT"]})
        self.assertEqual(found.get("mihomo/hosts-invalid-address"),
                         Severity.ERROR)


class TuicEchOptsTest(unittest.TestCase):
    def test_tuic_ech_enabled_warns(self):
        found = mihomo_codes(tuic(**{"ech-opts": {
            "enable": True, "config": "AA=="}}))
        self.assertEqual(found.get("mihomo/tuic-ech-opts-ignored"),
                         Severity.WARN)

    def test_tuic_ech_disabled_quiet(self):
        found = mihomo_codes(tuic(**{"ech-opts": {"enable": False}}))
        self.assertNotIn("mihomo/tuic-ech-opts-ignored", found)

    def test_tuic_without_ech_quiet(self):
        found = mihomo_codes(tuic())
        self.assertNotIn("mihomo/tuic-ech-opts-ignored", found)

    def test_other_type_ech_quiet(self):
        cfg = tuic(**{"ech-opts": {"enable": True, "config": "AA=="}})
        cfg["proxies"][0]["type"] = "hysteria2"
        cfg["proxies"][0].pop("uuid")
        found = mihomo_codes(cfg)
        self.assertNotIn("mihomo/tuic-ech-opts-ignored", found)


def reality_in(names, dest="example.com:443"):
    return {"inbounds": [{
        "protocol": "vless", "port": 443,
        "settings": {"clients": [{
            "id": "11111111-2222-3333-4444-555555555555"}],
            "decryption": "none"},
        "streamSettings": {"network": "tcp", "security": "reality",
                           "realitySettings": {
                               "dest": dest, "serverNames": names,
                               "privateKey": "x" * 43,
                               "shortIds": ["abcd"]}}}]}


class RealityServerNameCaseTest(unittest.TestCase):
    def test_uppercase_server_names_warn(self):
        found = xray_codes(reality_in(["EXAMPLE.COM"]))
        self.assertEqual(found.get("xray/reality-server-name-case"),
                         Severity.WARN)

    def test_dest_compare_case_insensitive(self):
        # dest host IS in serverNames modulo case: no misleading info.
        found = xray_codes(reality_in(["EXAMPLE.COM"]))
        self.assertNotIn("xray/reality-dest-not-in-server-names",
                         found)

    def test_lowercase_quiet(self):
        found = xray_codes(reality_in(["example.com"]))
        self.assertNotIn("xray/reality-server-name-case", found)
        self.assertNotIn("xray/reality-dest-not-in-server-names",
                         found)

    def test_uppercase_client_server_name_warns(self):
        cfg = {"outbounds": [{
            "protocol": "vless", "tag": "proxy",
            "settings": {"vnext": [{
                "address": "example.com", "port": 443,
                "users": [{"id":
                           "11111111-2222-3333-4444-555555555555",
                           "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp",
                               "security": "reality",
                               "realitySettings": {
                                   "serverName": "Example.COM",
                                   "publicKey": "x" * 43,
                                   "shortId": "abcd"}}}]}
        found = xray_codes(cfg)
        self.assertEqual(found.get("xray/reality-server-name-case"),
                         Severity.WARN)


if __name__ == "__main__":
    unittest.main()
