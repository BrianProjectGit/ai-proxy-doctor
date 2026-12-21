"""CIDR/IP literal truth audit (v0.64.0).

Measured 2026-12-21 against official kernels on this VM with
placeholder configs (sing-box 1.14.10 `check`, mihomo 1.19.35 `-t`,
Xray 26.11.9 `run -test`). Python's ipaddress module accepts several
literal forms the Go parsers in those kernels reject, so the doctor
was silent on configs that do not start:

- netmask form ``1.2.3.0/255.255.255.0``: rejected by all three
  kernels (route ip_cidr, DNS ip_cidr, fakeip ranges, tun
  route_exclude_address, mihomo IP-CIDR / fake-ip-range /
  route-exclude-address / lan-allowed-ips / skip-auth-prefixes,
  Xray routing ip); doctor accepted everywhere.
- leading-zero prefix bits ``1.2.3.0/024``: rejected by sing-box
  and mihomo, accepted by Xray; doctor accepted everywhere.
- bare IP where a prefix is required: rejected by mihomo rules,
  fake-ip-range, tun route-exclude-address, lan-allowed-ips,
  skip-auth-prefixes and sing-box fakeip ranges / tun address;
  accepted by sing-box route/DNS ip_cidr and Xray routing ip.
- IPv6 zone ``fe80::1%eth0/64``: accepted by sing-box route/DNS
  ip_cidr, rejected by sing-box fakeip ranges, mihomo rules /
  fake-ip-range6 / route-exclude-address / lan-allowed-ips and
  Xray routing ip (bare zone form too).
- IPv4-mapped ``::ffff:1.2.3.0/120``: accepted by sing-box
  ip_cidr and mihomo IP-CIDR, rejected by mihomo fake-ip-range
  and Xray routing ip (Xray caps mapped prefix bits at 32:
  /24 loads, /96 and /120 do not).
- sing-box inet4_range ``::ffff:198.18.0.0/111`` loads (mapped
  counts as IPv4) but the doctor reported a family-mismatch
  error: a false positive.
- mihomo fake-ip-range6 with an IPv4 range, IP-SUFFIX with a bare
  IP: kernel rejects, doctor was silent.

Xray fakedns ipPool is parsed lazily: `run -test` accepts even
``banana``. The doctor keeps its intent error there (unverified
runtime behaviour), only the literal grammar is aligned.
"""
import unittest

from ai_proxy_doctor import Severity
from ai_proxy_doctor.checks import audit_config
from ai_proxy_doctor.cores import audit_mihomo, audit_xray

E = Severity.ERROR


def sb(route_rules=None, dns_rules=None, servers=None, inbounds=None):
    cfg = {
        "log": {"level": "error"},
        "dns": {"servers": servers or [
            {"type": "udp", "tag": "dns", "server": "8.8.8.8"}],
            "final": "dns"},
        "inbounds": inbounds or [
            {"type": "mixed", "tag": "in", "listen": "127.0.0.1",
             "listen_port": 2080}],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct"},
    }
    if route_rules is not None:
        cfg["route"]["rules"] = route_rules
    if dns_rules is not None:
        cfg["dns"]["rules"] = dns_rules
    return cfg


def codes(findings):
    return {f.code: f.severity for f in findings}


def fakeip_servers(inet4="198.18.0.0/15", inet6="2001:db8::/32"):
    return [{"type": "udp", "tag": "dns", "server": "8.8.8.8"},
            {"type": "fakeip", "tag": "fake", "inet4_range": inet4,
             "inet6_range": inet6}]


class SingBoxLiteralTest(unittest.TestCase):
    def test_route_ip_cidr_netmask_and_leading_zero_bits(self):
        for v in ("1.2.3.0/255.255.255.0", "1.2.3.0/024"):
            got = codes(audit_config(sb(route_rules=[
                {"ip_cidr": [v], "outbound": "direct"}])))
            self.assertEqual(got.get("route/invalid-cidr"), E, v)

    def test_route_ip_cidr_legal_forms_stay_clean(self):
        for v in ("192.168.1.5/24", "1.2.3.4", "fe80::1%eth0/64",
                  "::ffff:1.2.3.0/120", "fd00::/64"):
            got = codes(audit_config(sb(route_rules=[
                {"ip_cidr": [v], "outbound": "direct"}])))
            self.assertNotIn("route/invalid-cidr", got, v)

    def test_dns_ip_cidr_validated(self):
        for v in ("1.2.3.0/255.255.255.0", "1.2.3.0/024"):
            got = codes(audit_config(sb(dns_rules=[
                {"ip_cidr": [v], "server": "dns"}])))
            self.assertEqual(got.get("dns/invalid-cidr"), E, v)
        got = codes(audit_config(sb(dns_rules=[
            {"ip_cidr": ["1.2.3.4", "fe80::1%eth0/64"],
             "server": "dns"}])))
        self.assertNotIn("dns/invalid-cidr", got)

    def test_fakeip_range_strict_prefix(self):
        for v in ("1.2.3.0/255.255.255.0", "1.2.3.4", "1.2.3.0/024"):
            got = codes(audit_config(sb(servers=fakeip_servers(inet4=v))))
            self.assertEqual(got.get("fakeip/range-invalid"), E, v)
        for v in ("fe80::1%eth0/64", "fc00::/018", "fc00::"):
            got = codes(audit_config(sb(servers=fakeip_servers(inet6=v))))
            self.assertEqual(got.get("fakeip/range-invalid"), E, v)

    def test_fakeip_inet4_mapped_is_ipv4(self):
        got = codes(audit_config(sb(servers=fakeip_servers(
            inet4="::ffff:198.18.0.0/111"))))
        self.assertNotIn("fakeip/range-family-mismatch", got)
        self.assertNotIn("fakeip/range-invalid", got)

    def test_tun_prefix_fields_strict(self):
        tun = [{"type": "tun", "tag": "tun-in",
                "address": ["172.19.0.1/30"], "auto_route": True,
                "route_exclude_address": ["1.2.3.0/255.255.255.0"]}]
        got = codes(audit_config(sb(inbounds=tun)))
        self.assertEqual(got.get("inbound/tun-route-exclude-invalid"), E)
        tun[0]["route_exclude_address"] = ["192.168.0.0/16"]
        tun[0]["address"] = ["172.19.0.1"]
        got = codes(audit_config(sb(inbounds=tun)))
        self.assertEqual(got.get("inbound/tun-address-invalid"), E)


def mh(rules=None, dns=None, **extra):
    cfg = {"mixed-port": 7890, "mode": "rule", "proxies": [],
           "rules": rules or ["MATCH,DIRECT"]}
    if dns is not None:
        cfg["dns"] = dns
    cfg.update(extra)
    return cfg


FAKE_DNS = {"enable": True, "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16"}


class MihomoLiteralTest(unittest.TestCase):
    def test_rule_payload_strict_prefix(self):
        for rule in ("IP-CIDR,1.2.3.0/255.255.255.0,DIRECT,no-resolve",
                     "IP-CIDR,1.2.3.4,DIRECT,no-resolve",
                     "IP-CIDR,1.2.3.0/024,DIRECT,no-resolve",
                     "IP-CIDR,fe80::1%eth0/64,DIRECT,no-resolve",
                     "IP-SUFFIX,8.8.8.8,DIRECT,no-resolve",
                     "SRC-IP-CIDR,1.2.3.4,DIRECT,no-resolve",
                     "IP-CIDR6,fe80::1%eth0/64,DIRECT,no-resolve"):
            got = codes(audit_mihomo(mh(rules=[rule, "MATCH,DIRECT"])))
            self.assertEqual(got.get("mihomo/rule-cidr-invalid"), E, rule)

    def test_rule_mapped_and_whitespace_legal(self):
        got = codes(audit_mihomo(mh(rules=[
            "IP-CIDR,::ffff:1.2.3.0/120,DIRECT,no-resolve",
            "IP-CIDR, 1.2.3.0/24 ,DIRECT,no-resolve",
            "IP-SUFFIX,8.8.0.0/16,DIRECT,no-resolve",
            "MATCH,DIRECT"])))
        self.assertNotIn("mihomo/rule-cidr-invalid", got)
        self.assertNotIn("mihomo/rule-cidr-family-mismatch", got)

    def test_fake_ip_range_strict_ipv4(self):
        for v in ("1.2.3.0/255.255.255.0", "1.2.3.4", "1.2.3.0/024",
                  "::ffff:1.2.3.0/120", "fd00::1/64", "fe80::1%eth0/64"):
            dns = dict(FAKE_DNS, **{"fake-ip-range": v})
            got = codes(audit_mihomo(mh(dns=dns)))
            self.assertEqual(got.get("mihomo/fake-ip-range-invalid"), E, v)

    def test_fake_ip_range6_strict_ipv6(self):
        for v in ("1.2.3.0/24", "fe80::1%eth0/64", "fc00::/018",
                  "fc00::"):
            dns = dict(FAKE_DNS, ipv6=True, **{"fake-ip-range6": v})
            got = codes(audit_mihomo(mh(dns=dns)))
            self.assertEqual(
                got.get("mihomo/fake-ip-range6-invalid"), E, v)
        dns = dict(FAKE_DNS, ipv6=True,
                   **{"fake-ip-range6": "::ffff:1.2.3.0/120"})
        got = codes(audit_mihomo(mh(dns=dns)))
        self.assertNotIn("mihomo/fake-ip-range6-invalid", got)

    def test_tun_route_exclude_and_lan_and_skip_auth(self):
        got = codes(audit_mihomo(mh(tun={
            "enable": True,
            "route-exclude-address": ["1.2.3.4"]})))
        self.assertEqual(got.get("mihomo/tun-route-exclude-invalid"), E)
        got = codes(audit_mihomo(mh(
            **{"allow-lan": True,
               "lan-allowed-ips": ["fe80::1%eth0/64"],
               "lan-disallowed-ips": ["1.2.3.4"],
               "skip-auth-prefixes": ["127.0.0.1"]})))
        self.assertEqual(got.get("mihomo/lan-allowed-ips-invalid"), E)
        self.assertEqual(got.get("mihomo/lan-disallowed-ips-invalid"), E)
        self.assertEqual(got.get("mihomo/skip-auth-prefix-invalid"), E)
        got = codes(audit_mihomo(mh(
            **{"allow-lan": True,
               "lan-allowed-ips": ["192.168.0.0/16", "fd00::/64"],
               "skip-auth-prefixes": ["127.0.0.1/8"]})))
        self.assertNotIn("mihomo/lan-allowed-ips-invalid", got)
        self.assertNotIn("mihomo/skip-auth-prefix-invalid", got)


def xr(ip):
    return {"log": {"loglevel": "warning"},
            "inbounds": [{"tag": "in", "port": 1080,
                          "protocol": "socks"}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [{"type": "field", "ip": ip,
                                   "outboundTag": "direct"}]}}


class XrayLiteralTest(unittest.TestCase):
    def test_routing_ip_strict(self):
        for v in ("1.2.3.0/255.255.255.0", "fe80::1%eth0/64",
                  "fe80::1%eth0", "::ffff:1.2.3.0/120",
                  "::ffff:0:0/96", "!1.2.3.0/255.255.255.0"):
            got = codes(audit_xray(xr([v])))
            self.assertEqual(
                got.get("xray/routing-rule-ip-invalid"), E, v)

    def test_routing_ip_legal_forms(self):
        for v in ("1.2.3.0/024", "1.2.3.4", "::ffff:1.2.3.4",
                  "::ffff:1.2.3.0/24", "fd00::/64", "geoip:private",
                  "192.168.1.5/24"):
            got = codes(audit_xray(xr([v])))
            self.assertNotIn("xray/routing-rule-ip-invalid", got, v)


if __name__ == "__main__":
    unittest.main()
