"""Remaining CIDR/IP literal surfaces (v0.65.0).

Measured 2026-12-21 against official kernels on this VM with
placeholder configs (sing-box 1.14.10 `check`, mihomo 1.19.35 `-t`).
The generic mihomo field-format check still used Python ipaddress,
which accepts netmask form, leading-zero prefix bits, bare IPs and
IPv6 zones that these surfaces reject at load:

- strict prefix (netmask//08/bare/zone all rejected): mihomo
  dns.fallback-filter.ipcidr, tun route-address,
  inet4/inet6-route-address, inet4/inet6-route-exclude-address,
  inet6-address, sniffer skip-src-address/skip-dst-address;
  sing-box WireGuard endpoint address/allowed_ips and Tailscale
  advertise_routes.
- bare-or-prefix, no netmask//08/zone: mihomo wireguard proxy
  ip/ipv6; sing-box dns client_subnet (zone also accepted there).
- lazy at load (`-t` accepts even garbage; runtime unverified, so
  the lenient intent check stays): mihomo tun inet4-address
  (asymmetric with inet6-address), wireguard allowed-ips,
  iptables bypass, listener loopback-address.
- double report: a garbage lan-allowed-ips entry produced both the
  generic field-format error and the dedicated v0.64.0 error.
"""
import unittest

from ai_proxy_doctor import Severity
from ai_proxy_doctor.checks import audit_config
from ai_proxy_doctor.cores import audit_mihomo

E = Severity.ERROR
BAD = ["10.0.0.0/255.0.0.0", "10.0.0.0/08", "10.0.0.1",
       "fe80::%eth0/64", "garbage"]


def mihomo(**kw):
    cfg = {"mixed-port": 7890, "mode": "rule",
           "rules": ["MATCH,DIRECT"]}
    cfg.update(kw)
    return {f.code: f.severity for f in audit_mihomo(cfg)}


def singbox(**kw):
    cfg = {"log": {"level": "error"},
           "dns": {"servers": [{"type": "udp", "tag": "dns",
                                 "server": "8.8.8.8"}], "final": "dns"},
           "inbounds": [{"type": "mixed", "tag": "in",
                         "listen": "127.0.0.1", "listen_port": 2080}],
           "outbounds": [{"type": "direct", "tag": "direct"}],
           "route": {"final": "direct"}}
    cfg.update(kw)
    return {f.code: f.severity for f in audit_config(cfg)}


class MihomoStrictSurfaces(unittest.TestCase):
    def test_fallback_filter_ipcidr(self):
        for v in BAD:
            got = mihomo(dns={"enable": True,
                              "nameserver": ["223.5.5.5"],
                              "fallback": ["8.8.8.8"],
                              "fallback-filter": {"geoip": False,
                                                  "ipcidr": [v]}})
            self.assertEqual(
                got.get("mihomo/dns-fallback-filter-ipcidr-invalid"),
                E, v)
        got = mihomo(dns={"enable": True, "nameserver": ["223.5.5.5"],
                          "fallback": ["8.8.8.8"],
                          "fallback-filter": {"geoip": False,
                                              "ipcidr": ["240.0.0.0/4"]}})
        self.assertNotIn("mihomo/dns-fallback-filter-ipcidr-invalid",
                         got)

    def test_tun_route_and_address_lists(self):
        cases = [
            ("route-address", "mihomo/tun-route-address-invalid"),
            ("inet4-route-address",
             "mihomo/tun-inet4-route-address-invalid"),
            ("inet6-route-address",
             "mihomo/tun-inet6-route-address-invalid"),
            ("inet4-route-exclude-address",
             "mihomo/tun-inet4-route-exclude-address-invalid"),
            ("inet6-route-exclude-address",
             "mihomo/tun-inet6-route-exclude-address-invalid"),
            ("inet6-address", "mihomo/tun-inet6-address-invalid"),
        ]
        for field, code in cases:
            for v in BAD:
                got = mihomo(tun={"enable": False, field: [v]})
                self.assertEqual(got.get(code), E, (field, v))
            got = mihomo(tun={"enable": False, field: ["10.0.0.0/8"]})
            self.assertNotIn(code, got, field)

    def test_sniffer_skip_address(self):
        for field in ("skip-src-address", "skip-dst-address"):
            code = f"mihomo/sniffer-{field}-invalid"
            for v in BAD:
                got = mihomo(sniffer={"enable": True, field: [v]})
                self.assertEqual(got.get(code), E, (field, v))
            got = mihomo(sniffer={"enable": True,
                                  field: ["10.0.0.0/8"]})
            self.assertNotIn(code, got, field)

    def test_wireguard_proxy_ip_bare_or_prefix(self):
        def wg(ip):
            return mihomo(proxies=[{
                "name": "wg", "type": "wireguard", "server": "1.2.3.4",
                "port": 51820, "ip": ip,
                "private-key": "A" * 43 + "=",
                "public-key": "A" * 43 + "="}])
        for v in ["10.0.0.0/255.0.0.0", "10.0.0.0/08",
                  "fe80::%eth0/64", "garbage"]:
            self.assertEqual(
                wg(v).get("mihomo/proxy-wireguard-ip-invalid"), E, v)
        for v in ["172.16.0.2", "172.16.0.2/32"]:
            self.assertNotIn("mihomo/proxy-wireguard-ip-invalid",
                             wg(v), v)

    def test_fake_ip_range_invalid_in_any_mode(self):
        # Kernel rejects it under redir-host too (measured).
        got = mihomo(dns={"enable": True,
                          "enhanced-mode": "redir-host",
                          "nameserver": ["223.5.5.5"],
                          "fake-ip-range": "198.18.0.1"})
        self.assertEqual(got.get("mihomo/fake-ip-range-invalid"), E)

    def test_lazy_surfaces_stay_lenient(self):
        # -t accepts garbage on these; only the intent error for
        # non-IP values stays, bare/netmask forms are not errors.
        got = mihomo(tun={"enable": True,
                          "inet4-address": ["198.18.0.1"]})
        self.assertNotIn("mihomo/tun-inet4-address-invalid", got)
        got = mihomo(tun={"enable": True,
                          "inet4-address": ["garbage"]})
        self.assertEqual(got.get("mihomo/tun-inet4-address-invalid"),
                         E)

    def test_no_double_report_on_dedicated_fields(self):
        got = mihomo(**{"lan-allowed-ips": ["garbage"]})
        self.assertEqual(got.get("mihomo/lan-allowed-ips-invalid"), E)
        self.assertNotIn("mihomo/general-lan-allowed-ips-invalid",
                         got)
        got = mihomo(dns={"enable": True, "enhanced-mode": "fake-ip",
                          "nameserver": ["223.5.5.5"],
                          "fake-ip-range": "garbage"})
        self.assertEqual(got.get("mihomo/fake-ip-range-invalid"), E)
        self.assertNotIn("mihomo/dns-fake-ip-range-invalid", got)


class SingBoxStrictSurfaces(unittest.TestCase):
    def _wg(self, address="172.16.0.2/32", allowed="0.0.0.0/0"):
        return singbox(endpoints=[{
            "type": "wireguard", "tag": "wg", "address": [address],
            "private_key": "A" * 43 + "=",
            "peers": [{"address": "1.2.3.4", "port": 51820,
                       "public_key": "A" * 43 + "=",
                       "allowed_ips": [allowed]}]}])

    def test_wireguard_address_and_allowed_ips(self):
        for v in BAD:
            self.assertEqual(
                self._wg(address=v).get(
                    "endpoint/wireguard-address-invalid"), E, v)
            self.assertEqual(
                self._wg(allowed=v).get(
                    "endpoint/wireguard-allowed-ips-invalid"), E, v)
        got = self._wg()
        self.assertNotIn("endpoint/wireguard-address-invalid", got)
        self.assertNotIn("endpoint/wireguard-allowed-ips-invalid", got)

    def test_tailscale_advertise_routes(self):
        for v in BAD:
            got = singbox(endpoints=[{"type": "tailscale", "tag": "ts",
                                      "advertise_routes": [v]}])
            self.assertEqual(
                got.get("endpoint/tailscale-advertise-routes-invalid"),
                E, v)

    def test_client_subnet_grammar(self):
        def cs(v):
            return singbox(dns={
                "servers": [{"type": "udp", "tag": "dns",
                             "server": "8.8.8.8"}],
                "final": "dns", "client_subnet": v})
        for v in ["10.0.0.0/255.0.0.0", "10.0.0.0/08", "garbage"]:
            self.assertEqual(cs(v).get("dns/client-subnet-invalid"),
                             E, v)
        for v in ["1.2.3.0/24", "1.2.3.4", "fe80::%eth0/64"]:
            self.assertNotIn("dns/client-subnet-invalid", cs(v), v)


if __name__ == "__main__":
    unittest.main()
