"""Expansion tests: data-driven mihomo checks (250+ target).

Covers: every field spec's generated checks are reachable, every
explicit cross-field check fires, legit samples produce 0 errors,
YAML anchors/merge keys, and crash-proofing fuzz.
"""
from __future__ import annotations

import glob
import os
import random
import unittest

from ai_proxy_doctor.checks import Severity
from ai_proxy_doctor.cores import audit_mihomo, parse_yaml_subset
from ai_proxy_doctor.mihomo_fields import CHECK_DEFS, EXPLICIT_CHECKS, SPECS
from ai_proxy_doctor.present import TITLES, ZH

ROOT = os.path.join(os.path.dirname(__file__), "..")
MISSING = object()


def codes(config) -> set[str]:
    return {f.code for f in audit_mihomo(config)}


def P(name="n1", ptype="ss", **kw):
    base = {"name": name, "type": ptype, "server": "example.com",
            "port": 443}
    base.update(kw)
    return base


def G(name="PROXY", gtype="select", **kw):
    base = {"name": name, "type": gtype, "proxies": ["DIRECT"]}
    base.update(kw)
    return base


BASE = {"mixed-port": 7890}


def cfg(**kw):
    out = dict(BASE)
    out.update(kw)
    return out


# --------------------------------------------------------------------- #
# Spec reachability
# --------------------------------------------------------------------- #

_BAD_TYPE = {
    "bool": "yes-please", "int": "abc", "number": "abc",
    "str": ["x"], "list": "abc", "list_str": "abc", "dict": "abc",
}
_BAD_FORMAT = {
    "cidr": "not-a-cidr", "cidr-lazy": "not-a-cidr", "ip": "999.1.1.1", "ip-or-star": "bad address!",
    "url": "not a url", "https-url": "http://example.com/x",
    "hostport": "host:notaport", "hijack": "any",
    "regex": "[unclosed", "uuid": "not-a-uuid", "mac": "not-a-mac",
    "domain": "bad domain!",
    "wgkey": "short", "fingerprint": "xyz", "port-range": "99999",
    "bandwidth": "fast", "auth-entry": "no-colon-here",
    "dns-server": "ftp://1.1.1.1", "geoip-code": "C1",
    "expected-status": "abc", "nonempty": "",
}


def place(spec, value=MISSING):
    """Minimal config containing spec's section, with field=value
    (or field omitted when value is MISSING)."""
    sec, field = spec.section, spec.field

    def item(base):
        out = dict(base)
        if value is MISSING:
            out.pop(field, None)
        else:
            out[field] = value
        return out

    if sec == "general":
        return item({})
    if sec in ("dns", "tun", "sniffer", "profile", "experimental",
               "ntp", "iptables", "tls", "geox-url", "clash-for-android"):
        return {sec: item({})}
    if sec == "controller-cors":
        return {"external-controller-cors": item({})}
    if sec == "dns-fallback-filter":
        return {"dns": {"fallback-filter": item({})}}
    if sec == "proxy":
        return {"proxies": [item({"name": "n1", "type": "direct"})]}
    if sec == "proxy-ws-opts":
        return {"proxies": [P(ptype="vless", network="ws",
                              uuid="11111111-2222-4333-8444-555555555555",
                              **{"ws-opts": item({})})]}
    if sec == "proxy-grpc-opts":
        return {"proxies": [P(ptype="vless", network="grpc",
                              uuid="11111111-2222-4333-8444-555555555555",
                              **{"grpc-opts": item({})})]}
    if sec == "proxy-reality-opts":
        return {"proxies": [P(ptype="vless", tls=True,
                              uuid="11111111-2222-4333-8444-555555555555",
                              **{"reality-opts": item({})})]}
    if sec == "proxy-provider":
        return {"proxy-providers": {"pp": item(
            {"type": "http", "url": "https://example.com/sub"})}}
    if sec in ("tuic-server",):
        return {sec: item({})}
    if sec == "sniffer-sniff":
        return {"sniffer": {"enable": True, "sniff": item({})}}
    if sec == "provider-override-proxy-name":
        return {"proxy-providers": {"pp": {
            "type": "http", "url": "https://example.com/sub",
            "override": {"proxy-name": [item(
                {"pattern": "a", "target": "b"})]}}}}
    if sec == "provider-override":
        return {"proxy-providers": {"pp": {
            "type": "http", "url": "https://example.com/sub",
            "override": item({})}}}
    _nested = {
        "proxy-http-opts": "http-opts", "proxy-h2-opts": "h2-opts",
        "proxy-xhttp-opts": "xhttp-opts", "proxy-mkcp-opts": "mkcp-opts",
        "proxy-mekya-opts": "mekya-opts", "proxy-ech-opts": "ech-opts",
        "proxy-shadow-tls-opts": "shadow-tls-opts",
        "proxy-restls-opts": "restls-opts", "proxy-jls-opts": "jls-opts",
        "proxy-smux": "smux", "proxy-ip-stack": "ip-stack",
        "proxy-httpmask": "httpmask", "proxy-realm-opts": "realm-opts",
        "proxy-amnezia": "amnezia-wg-option",
    }
    if sec in _nested:
        return {"proxies": [P(ptype="vless",
                              uuid="11111111-2222-4333-8444-555555555555",
                              **{_nested[sec]: item({})})]}
    if sec == "proxy-xhttp-reuse":
        return {"proxies": [P(ptype="vless",
                              uuid="11111111-2222-4333-8444-555555555555",
                              **{"xhttp-opts": {"reuse-settings": item({})}})]}
    if sec == "proxy-xhttp-download":
        return {"proxies": [P(ptype="vless",
                              uuid="11111111-2222-4333-8444-555555555555",
                              **{"xhttp-opts": {
                                  "download-settings": item({})}})]}
    if sec == "proxy-smux-brutal":
        return {"proxies": [P(ptype="vless",
                              uuid="11111111-2222-4333-8444-555555555555",
                              **{"smux": {"brutal-opts": item({})}})]}
    if sec.startswith("listener-"):
        return {"listeners": [item({"name": "in1",
                                    "type": sec[len("listener-"):],
                                    "port": 1080, "listen": "127.0.0.1"})]}
    if sec.startswith("proxy-"):
        return {"proxies": [item(P(ptype=sec[len("proxy-"):]))]}
    if sec == "group":
        return {"proxy-groups": [item(G())]}
    if sec == "rule-provider":
        return {"rule-providers": {"rp": item(
            {"type": "file", "behavior": "domain", "path": "./rp.yaml"})}}
    if sec == "provider-health-check":
        return {"proxy-providers": {"pp": {
            "type": "http", "url": "https://example.com/sub",
            "health-check": item({})}}}
    if sec == "listener":
        return {"listeners": [item({"name": "in1", "type": "socks",
                                    "port": 1080, "listen": "127.0.0.1"})]}
    if sec == "tunnel":
        return {"tunnels": [item({"network": ["tcp"],
                                  "address": "127.0.0.1:5353",
                                  "target": "8.8.8.8:53"})]}
    raise AssertionError(f"unplaced section {sec}")


class SpecReachabilityTest(unittest.TestCase):
    def test_field_and_check_counts(self):
        self.assertGreaterEqual(len(SPECS), 300)
        mihomo = [c for c in TITLES if c.startswith("mihomo/")]
        self.assertGreaterEqual(len(mihomo), 250)

    def test_every_generated_code_registered_bilingual(self):
        for code in CHECK_DEFS:
            self.assertIn(code, TITLES)
            self.assertIn(code, ZH)

    def test_type_checks_reachable(self):
        for spec in SPECS:
            if spec.kind == "any":
                continue
            with self.subTest(spec=f"{spec.section}.{spec.field}"):
                found = codes(place(spec, _BAD_TYPE[spec.kind]))
                self.assertIn(spec.code("type"), found)

    def test_enum_checks_reachable(self):
        for spec in SPECS:
            if not spec.enum:
                continue
            with self.subTest(spec=f"{spec.section}.{spec.field}"):
                bad = 99 if all(isinstance(v, int) for v in spec.enum) \
                    else "__bogus__"
                found = codes(place(spec, bad))
                self.assertIn(spec.code("unknown"), found)

    def test_range_checks_reachable(self):
        for spec in SPECS:
            if not spec.rng:
                continue
            lo, hi = spec.rng
            bad = hi + 1000 if hi is not None else lo - 1
            with self.subTest(spec=f"{spec.section}.{spec.field}"):
                found = codes(place(spec, bad))
                self.assertIn(spec.code("out-of-range"), found)

    # Fields whose grammar is owned by a dedicated semantic code
    # (v0.64.0/v0.65.0 dedupe): the generic code stays registered
    # but is not emitted alongside the dedicated one.
    _DEDICATED = {
        ("general", "lan-allowed-ips"): "mihomo/lan-allowed-ips-invalid",
        ("general", "lan-disallowed-ips"):
            "mihomo/lan-disallowed-ips-invalid",
        ("general", "skip-auth-prefixes"):
            "mihomo/skip-auth-prefix-invalid",
        ("dns", "fake-ip-range"): "mihomo/fake-ip-range-invalid",
        ("dns", "fake-ip-range6"): "mihomo/fake-ip-range6-invalid",
        ("tun", "route-exclude-address"):
            "mihomo/tun-route-exclude-invalid",
    }

    def test_format_checks_reachable(self):
        for spec in SPECS:
            if not spec.fmt:
                continue
            bad = _BAD_FORMAT[spec.fmt]
            if spec.kind == "list_str":
                bad = [bad]
            with self.subTest(spec=f"{spec.section}.{spec.field}"):
                found = codes(place(spec, bad))
                dedicated = self._DEDICATED.get(
                    (spec.section, spec.field))
                if dedicated:
                    self.assertIn(dedicated, found)
                    self.assertNotIn(spec.code("invalid"), found)
                else:
                    self.assertIn(spec.code("invalid"), found)

    def test_required_checks_reachable(self):
        for spec in SPECS:
            if not spec.required:
                continue
            with self.subTest(spec=f"{spec.section}.{spec.field}"):
                found = codes(place(spec, MISSING))
                self.assertIn(spec.code("missing"), found)


# --------------------------------------------------------------------- #
# Explicit cross-field checks
# --------------------------------------------------------------------- #

def SS(**kw):
    base = {"cipher": "aes-256-gcm", "password": "fake-password-1"}
    base.update(kw)
    return P(**base)
UUID = "11111111-2222-4333-8444-555555555555"
WGKEY = "A" * 43 + "="

EXPLICIT_CASES = {
    "mihomo/section-wrong-type": {"dns": "oops"},
    "mihomo/unknown-top-level-key": cfg(**{"bogus-key": 1}),
    "mihomo/unknown-nested-key": cfg(dns={"enable": True, "bogus-nested": 1}),
    "mihomo/schema-field-type-invalid": cfg(listeners=[
        {"name": "in1", "type": "tun", "kcp-tun": {"datashard": "x"}}]),
    "mihomo/schema-field-enum-unknown": cfg(listeners=[
        {"name": "in1", "type": "tun",
         "shadow-tls": {"wildcard-sni": "bogus"}}]),
    "mihomo/proxy-not-mapping": cfg(proxies=["just-a-string"]),
    "mihomo/group-not-mapping": cfg(**{"proxy-groups": ["x"]}),
    "mihomo/listener-not-mapping": cfg(listeners=["x"]),
    "mihomo/provider-not-mapping": cfg(**{"rule-providers": {"rp": "x"}}),
    "mihomo/rule-not-string": cfg(rules=[123]),
    "mihomo/mode-direct": cfg(mode="direct"),
    "mihomo/mode-global": cfg(mode="global"),
    "mihomo/log-debug": cfg(**{"log-level": "debug"}),
    "mihomo/log-silent": cfg(**{"log-level": "silent"}),
    "mihomo/secret-weak": cfg(**{"external-controller": "127.0.0.1:9090",
                                 "secret": "123456"}),
    "mihomo/secret-without-controller": cfg(secret="fake-secret-long"),
    "mihomo/external-ui-without-controller": cfg(**{"external-ui": "./ui"}),
    "mihomo/external-ui-url-without-ui": cfg(
        **{"external-ui-url": "https://example.com/ui.zip"}),
    "mihomo/controller-cors-open": cfg(**{
        "external-controller-cors": {"allow-origins": ["*"]}}),
    "mihomo/external-doh-no-secret": cfg(
        **{"external-doh-server": "/dns-query"}),
    "mihomo/port-conflict": {"mixed-port": 7890, "port": 7890},
    "mihomo/no-inbound": {},
    "mihomo/transparent-port-no-firewall": cfg(**{"tproxy-port": 7893}),
    "mihomo/ipv6-mismatch": cfg(ipv6=False, dns={"ipv6": True}),
    "mihomo/lan-ips-without-allow-lan": cfg(
        **{"lan-allowed-ips": ["192.168.1.0/24"]}),
    "mihomo/auth-weak-password": cfg(authentication=["user:123"]),
    "mihomo/auth-duplicate-user": cfg(authentication=[
        "user:fake-password-1", "user:fake-password-2"]),
    "mihomo/skip-auth-too-broad": cfg(
        authentication=["user:fake-password-1"],
        **{"skip-auth-prefixes": ["0.0.0.0/0"]}),
    "mihomo/skip-auth-without-auth": cfg(
        **{"skip-auth-prefixes": ["127.0.0.1/32"]}),
    "mihomo/global-fingerprint-deprecated": cfg(
        **{"global-client-fingerprint": "chrome"}),
    "mihomo/geo-auto-update-no-interval": cfg(**{"geo-auto-update": True}),
    "mihomo/geox-url-unknown-key": cfg(
        **{"geox-url": {"bogus": "https://example.com/x"}}),
    "mihomo/find-process-always": cfg(**{"find-process-mode": "always"}),
    "mihomo/tls-cert-key-incomplete": cfg(tls={"certificate": "cert.pem"}),
    "mihomo/controller-tls-without-controller": cfg(
        **{"external-controller-tls": "127.0.0.1:9443"}),
    "mihomo/dns-no-nameserver": cfg(dns={"enable": True}),
    "mihomo/dns-disabled-fake-ip": cfg(dns={
        "enable": False, "enhanced-mode": "fake-ip",
        "nameserver": ["https://1.1.1.1/dns-query"]}),
    "mihomo/dns-listen-public": cfg(dns={
        "enable": True, "listen": "0.0.0.0:53",
        "nameserver": ["https://1.1.1.1/dns-query"]}),
    "mihomo/default-nameserver-not-ip": cfg(dns={
        "enable": True, "default-nameserver": ["999.999.999.999"],
        "nameserver": ["https://1.1.1.1/dns-query"]}),
    "mihomo/default-nameserver-hostname": cfg(dns={
        "enable": True, "default-nameserver": ["dns.example.com"],
        "nameserver": ["https://1.1.1.1/dns-query"]}),
    "mihomo/fake-ip-range-too-small": cfg(dns={
        "enable": True, "enhanced-mode": "fake-ip",
        "fake-ip-range": "198.18.0.1/28",
        "nameserver": ["https://1.1.1.1/dns-query"]}),
    "mihomo/fake-ip-filter-without-fake-ip": cfg(dns={
        "enable": True, "enhanced-mode": "redir-host",
        "fake-ip-filter": ["*.lan"],
        "nameserver": ["https://1.1.1.1/dns-query"]}),
    "mihomo/fake-ip-filter-rule-syntax": cfg(dns={
        "enable": True, "enhanced-mode": "fake-ip",
        "fake-ip-range": "198.18.0.1/16",
        "fake-ip-filter-mode": "rule",
        "fake-ip-filter": ["DOMAIN-SUFFIX,qq.com"],
        "nameserver": ["https://1.1.1.1/dns-query"]}),
    "mihomo/fake-ip-filter-domain-invalid": cfg(dns={
        "enable": True, "enhanced-mode": "fake-ip",
        "fake-ip-range": "198.18.0.1/16",
        "fake-ip-filter": ["*foo.com"],
        "nameserver": ["https://1.1.1.1/dns-query"]}),
    "mihomo/nameserver-policy-domain-invalid": cfg(dns={
        "enable": True, "nameserver": ["https://1.1.1.1/dns-query"],
        "nameserver-policy": {"a*b.com": "223.5.5.5"}}),
    "mihomo/proxy-server-nameserver-policy-domain-invalid": cfg(dns={
        "enable": True, "nameserver": ["https://1.1.1.1/dns-query"],
        "proxy-server-nameserver": ["223.5.5.5"],
        "proxy-server-nameserver-policy": {"foo.com.": "223.5.5.5"}}),
    "mihomo/fallback-filter-domain-invalid": cfg(dns={
        "enable": True, "nameserver": ["https://1.1.1.1/dns-query"],
        "fallback": ["https://1.1.1.1/dns-query"],
        "fallback-filter": {"domain": ["*foo.com"]}}),
    "mihomo/sniffer-skip-domain-invalid": cfg(sniffer={
        "enable": True, "sniff": {"TLS": {"ports": [443]}},
        "skip-domain": ["*foo.com"]}),
    "mihomo/sniffer-force-domain-invalid": cfg(sniffer={
        "enable": True, "sniff": {"TLS": {"ports": [443]}},
        "force-domain": ["foo..com"]}),
    "mihomo/nameserver-policy-value-type": cfg(dns={
        "enable": True, "nameserver": ["https://1.1.1.1/dns-query"],
        "nameserver-policy": {"geosite:cn": 123}}),
    "mihomo/nameserver-policy-ruleset-undefined": cfg(dns={
        "enable": True, "nameserver": ["https://1.1.1.1/dns-query"],
        "nameserver-policy": {
            "rule-set:missing": ["https://1.1.1.1/dns-query"]}}),
    "mihomo/respect-rules-no-proxy-server-nameserver": cfg(dns={
        "enable": True, "respect-rules": True,
        "nameserver": ["https://1.1.1.1/dns-query"]}),
    "mihomo/prefer-h3-respect-rules": cfg(dns={
        "enable": True, "respect-rules": True, "prefer-h3": True,
        "proxy-server-nameserver": ["https://1.1.1.1/dns-query"],
        "nameserver": ["https://1.1.1.1/dns-query"]}),
    "mihomo/fallback-filter-without-fallback": cfg(dns={
        "enable": True, "nameserver": ["https://1.1.1.1/dns-query"],
        "fallback-filter": {"geoip": True}}),
    "mihomo/direct-nameserver-follow-policy-useless": cfg(dns={
        "enable": True, "direct-nameserver-follow-policy": True,
        "nameserver": ["https://1.1.1.1/dns-query"]}),
    "mihomo/proxy-server-policy-useless": cfg(dns={
        "enable": True, "nameserver": ["https://1.1.1.1/dns-query"],
        "proxy-server-nameserver-policy": {
            "geosite:cn": ["https://1.1.1.1/dns-query"]}}),
    "mihomo/use-hosts-off-with-hosts": cfg(
        hosts={"nas.lan": "192.168.1.10"},
        dns={"enable": True, "use-hosts": False,
             "nameserver": ["https://1.1.1.1/dns-query"]}),
    "mihomo/dns-fragment-proxy-undefined": cfg(dns={
        "enable": True,
        "nameserver": ["https://1.1.1.1/dns-query#NOPE"]}),
    "mihomo/hosts-invalid-address": cfg(hosts={"nas.lan": "not a host!!"}),
    "mihomo/hosts-empty": cfg(hosts={}),
    "mihomo/custom-certificates-spelling": cfg(
        tls={"custom-certificates": ["cert"]}),
    "mihomo/proxy-server-policy-ruleset-health-check": cfg(
        dns={"enable": True,
             "proxy-server-nameserver": ["udp://192.0.2.53"],
             "proxy-server-nameserver-policy":
                 {"rule-set:node-domains": "udp://198.51.100.53"}},
        **{"proxy-providers": {"p1": {
            "type": "file", "path": "./p1.yaml",
            "health-check": {"enable": True,
                             "url": "http://cp.example.test/",
                             "interval": 600}}},
           "rule-providers": {"node-domains": {
               "type": "file", "behavior": "domain",
               "format": "yaml", "path": "./nd.yaml"}}}),
    "mihomo/proxy-ip-version-udp-preresolve": cfg(
        proxies=[P(name="p6", ptype="vless", udp=True,
                   **{"ip-version": "ipv6",
                      "uuid": "11111111-2222-3333-4444-555555555555"})],
        rules=["GEOIP,CN,DIRECT", "MATCH,p6"]),
    "mihomo/tuic-ech-opts-ignored": cfg(proxies=[P(
        ptype="tuic", uuid="11111111-2222-3333-4444-555555555555",
        password="pw123456", sni="example.com", alpn=["h3"],
        **{"ech-opts": {"enable": True, "config": "AA=="}})]),
    "mihomo/proxy-ech-config-not-base64": cfg(proxies=[P(
        ptype="trojan", password="x",
        **{"ech-opts": {"enable": True, "config": "!!!"}})]),
    "mihomo/ech-key-malformed": cfg(tls={"ech-key": "garbage"}),
    "mihomo/certificate-not-pem": cfg(tls={"certificate": "hello"}),
    "mihomo/private-key-not-pem": cfg(tls={"private-key": "hello"}),
    "mihomo/cert-key-type-mismatch": cfg(tls={
        "certificate": '-----BEGIN CERTIFICATE-----\nMEAwLAIBATALBgkqhkiG9w0BAQEwADAAMAAwFDANBgkqhkiG9w0BAQEFAAMDAAECMAsGCSqGSIb3\nDQEBAQMDAAEC\n-----END CERTIFICATE-----\n', "private-key": '-----BEGIN EC PRIVATE KEY-----\nMAkCAQECAQECAQE=\n-----END EC PRIVATE KEY-----\n'}),
    "mihomo/tun-auto-redirect-without-auto-route": cfg(tun={
        "enable": True, "auto-redirect": True}),
    "mihomo/tun-strict-route-without-auto-route": cfg(tun={
        "enable": True, "strict-route": True}),
    "mihomo/tun-no-dns-hijack": cfg(
        tun={"enable": True, "auto-route": True, "strict-route": True},
        dns={"enable": True, "enhanced-mode": "fake-ip",
             "fake-ip-range": "198.18.0.1/16",
             "nameserver": ["https://1.1.1.1/dns-query"]}),
    "mihomo/tun-dns-hijack-dns-disabled": cfg(
        tun={"enable": True, "auto-route": True,
             "dns-hijack": ["any:53"]},
        dns={"enable": False}),
    "mihomo/tun-mtu-absurd": cfg(tun={"enable": True, "mtu": 100}),
    "mihomo/tun-interface-include-exclude": cfg(tun={
        "enable": True, "include-interface": ["eth0"],
        "exclude-interface": ["wlan0"]}),
    "mihomo/tun-endpoint-independent-nat": cfg(tun={
        "enable": True, "endpoint-independent-nat": True}),
    "mihomo/sniffer-no-sniff": cfg(sniffer={"enable": True}),
    "mihomo/sniffer-unknown-protocol": cfg(sniffer={
        "enable": True, "sniff": {"SMTP": {"ports": [25]}}}),
    "mihomo/sniffer-ports-invalid": cfg(sniffer={
        "enable": True, "sniff": {"TLS": {"ports": [99999]}}}),
    "mihomo/sniffer-force-skip-overlap": cfg(sniffer={
        "enable": True, "sniff": {"TLS": {"ports": [443]}},
        "force-domain": ["+.example.com"],
        "skip-domain": ["+.example.com"]}),
    "mihomo/profile-store-fake-ip-no-fake-ip": cfg(
        profile={"store-fake-ip": True}),
    "mihomo/experimental-fingerprints-deprecated": cfg(
        experimental={"fingerprints": ["abc"]}),
    "mihomo/ntp-write-to-system": cfg(ntp={
        "enable": True, "server": "time.apple.com",
        "write-to-system": True}),
    "mihomo/ntp-no-server": cfg(ntp={"enable": True}),
    "mihomo/ntp-dialer-proxy-undefined": cfg(ntp={
        "enable": True, "server": "time.apple.com",
        "dialer-proxy": "NOPE"}),
    "mihomo/iptables-no-transparent-port": cfg(
        iptables={"enable": True}),
    "mihomo/iptables-and-tun": cfg(
        **{"tproxy-port": 7893},
        iptables={"enable": True},
        tun={"enable": True, "auto-route": True}),
    "mihomo/proxy-type-unknown": cfg(proxies=[P(ptype="bogusproto")]),
    "mihomo/proxy-server-missing": cfg(proxies=[
        {"name": "n1", "type": "ss", "port": 8388,
         "cipher": "aes-256-gcm", "password": "fake-password-1"}]),
    "mihomo/proxy-port-missing": cfg(proxies=[
        {"name": "n1", "type": "ss", "server": "example.com",
         "cipher": "aes-256-gcm", "password": "fake-password-1"}]),
    "mihomo/proxy-name-collision": cfg(
        proxies=[SS()], **{"proxy-groups": [G(name="n1")]}),
    "mihomo/proxy-skip-cert-verify": cfg(proxies=[
        SS(**{"skip-cert-verify": True})]),
    "mihomo/proxy-skip-cert-verify-pinned": cfg(proxies=[
        SS(**{"skip-cert-verify": True, "fingerprint": "ab" * 32})]),
    "mihomo/proxy-dialer-proxy-undefined": cfg(proxies=[
        SS(**{"dialer-proxy": "NOPE"})]),
    "mihomo/proxy-dialer-proxy-self": cfg(proxies=[
        SS(**{"dialer-proxy": "n1"})]),
    "mihomo/proxy-dialer-cycle": cfg(proxies=[
        SS(name="a", **{"dialer-proxy": "b"}),
        SS(name="b", **{"dialer-proxy": "a"})]),
    "mihomo/proxy-password-weak": cfg(proxies=[SS(password="123")]),
    "mihomo/proxy-network-unknown": cfg(proxies=[
        P(ptype="vless", uuid=UUID, network="carrier-pigeon")]),
    "mihomo/proxy-ws-opts-missing": cfg(proxies=[
        P(ptype="vless", uuid=UUID, network="ws")]),
    "mihomo/proxy-ws-path-invalid": cfg(proxies=[
        P(ptype="vless", uuid=UUID, network="ws",
          **{"ws-opts": {"path": "no-slash"}})]),
    "mihomo/proxy-grpc-service-missing": cfg(proxies=[
        P(ptype="vless", uuid=UUID, network="grpc")]),
    "mihomo/proxy-reality-public-key-invalid": cfg(proxies=[
        P(ptype="vless", uuid=UUID, tls=True,
          **{"reality-opts": {"public-key": "short"}})]),
    "mihomo/proxy-reality-short-id-invalid": cfg(proxies=[
        P(ptype="vless", uuid=UUID, tls=True,
          **{"reality-opts": {"public-key": "A" * 43,
                              "short-id": "xyz"}})]),
    "mihomo/proxy-reality-without-tls": cfg(proxies=[
        P(ptype="vless", uuid=UUID,
          **{"reality-opts": {"public-key": "A" * 43}})]),
    "mihomo/reality-mlkem-not-enabled": cfg(proxies=[
        P(ptype="vless", uuid=UUID, tls=True,
          **{"client-fingerprint": "chrome",
             "reality-opts": {"public-key": "A" * 43}})]),
    "mihomo/reality-mlkem-fingerprint": cfg(proxies=[
        P(ptype="vless", uuid=UUID, tls=True,
          **{"client-fingerprint": "firefox",
             "reality-opts": {"public-key": "A" * 43,
                              "support-x25519mlkem768": True}})]),
    "mihomo/proxy-ss-cipher-unknown": cfg(proxies=[
        SS(cipher="aes-999-gcm")]),
    "mihomo/proxy-client-fingerprint-unknown": cfg(proxies=[
        P(**{"client-fingerprint": "bogus"})]),
    "mihomo/proxy-ss-cipher-none": cfg(proxies=[SS(cipher="none")]),
    "mihomo/proxy-ss-cipher-stream": cfg(proxies=[SS(cipher="rc4-md5")]),
    "mihomo/proxy-ss-2022-key-length": cfg(proxies=[
        SS(cipher="2022-blake3-aes-256-gcm", password="c2hvcnQ=")]),
    "mihomo/listener-ss-no-credential": cfg(listeners=[
        {"name": "i", "type": "shadowsocks", "port": 18388,
          "listen": "127.0.0.1",
          "cipher": "2022-blake3-aes-128-gcm"}]),
    "mihomo/listener-ss-2022-key-length": cfg(listeners=[
        {"name": "i", "type": "shadowsocks", "port": 18388,
          "listen": "127.0.0.1",
          "cipher": "2022-blake3-aes-128-gcm",
          "users": {"u1": "hunter2"}}]),
    "mihomo/proxy-ss-plugin-opts-missing": cfg(proxies=[
        SS(plugin="obfs")]),
    "mihomo/proxy-ssr-cipher-unknown": cfg(proxies=[
        P(ptype="ssr", cipher="bogus", password="fake-password-1",
          protocol="origin", obfs="plain")]),
    "mihomo/proxy-vmess-alterid-nonzero": cfg(proxies=[
        P(ptype="vmess", uuid=UUID, alterId=64)]),
    "mihomo/proxy-vmess-cipher-none": cfg(proxies=[
        P(ptype="vmess", uuid=UUID, cipher="none")]),
    "mihomo/proxy-vless-flow-without-tls": cfg(proxies=[
        P(ptype="vless", uuid=UUID, flow="xtls-rprx-vision")]),
    "mihomo/proxy-vless-flow-with-transport": cfg(proxies=[
        P(ptype="vless", uuid=UUID, tls=True, network="ws",
          flow="xtls-rprx-vision", **{"ws-opts": {"path": "/ws"}})]),
    "mihomo/proxy-trojan-tls-disabled": cfg(proxies=[
        P(ptype="trojan", password="fake-password-1", tls=False)]),
    "mihomo/proxy-hysteria-auth-missing": cfg(proxies=[
        P(ptype="hysteria", up="100 Mbps", down="100 Mbps")]),
    "mihomo/proxy-hysteria-bandwidth-missing": cfg(proxies=[
        P(ptype="hysteria", **{"auth-str": "fake-auth"})]),
    "mihomo/proxy-hysteria2-obfs-no-password": cfg(proxies=[
        P(ptype="hysteria2", password="fake-password-1",
          obfs="salamander")]),
    "mihomo/proxy-hysteria2-obfs-password-unused": cfg(proxies=[
        P(ptype="hysteria2", password="fake-password-1",
          **{"obfs-password": "fake-obfs"})]),
    "mihomo/proxy-tuic-credentials-conflict": cfg(proxies=[
        P(ptype="tuic", token="fake-token", uuid=UUID,
          password="fake-password-1")]),
    "mihomo/proxy-tuic-credentials-missing": cfg(proxies=[
        P(ptype="tuic")]),
    "mihomo/proxy-tuic-reduce-rtt": cfg(proxies=[
        P(ptype="tuic", uuid=UUID, password="fake-password-1",
          **{"reduce-rtt": True})]),
    "mihomo/proxy-tuic-disable-sni": cfg(proxies=[
        P(ptype="tuic", uuid=UUID, password="fake-password-1",
          **{"disable-sni": True})]),
    "mihomo/proxy-wireguard-public-key-missing": cfg(proxies=[
        P(ptype="wireguard", ip="172.16.0.2/32",
          **{"private-key": WGKEY})]),
    "mihomo/proxy-wireguard-ip-missing": cfg(proxies=[
        P(ptype="wireguard", **{"private-key": WGKEY,
                                "public-key": WGKEY})]),
    "mihomo/proxy-wireguard-allowed-ips-empty": cfg(proxies=[
        P(ptype="wireguard", ip="172.16.0.2/32",
          **{"private-key": WGKEY, "public-key": WGKEY,
             "allowed-ips": []})]),
    "mihomo/proxy-wireguard-reserved-invalid": cfg(proxies=[
        P(ptype="wireguard", ip="172.16.0.2/32",
          **{"private-key": WGKEY, "public-key": WGKEY,
             "reserved": [1, 2]})]),
    "mihomo/proxy-snell-udp-old-version": cfg(proxies=[
        P(ptype="snell", psk="fake-psk-sample", version=2, udp=True)]),
    "mihomo/proxy-snell-obfs-mode-unknown": cfg(proxies=[
        P(ptype="snell", psk="fake-psk-sample", version=4,
          **{"obfs-opts": {"mode": "bogus"}})]),
    "mihomo/proxy-snell-userkey-version": cfg(proxies=[
        P(ptype="snell", psk="fake-psk-sample", version=4,
          userkey="alice")]),
    "mihomo/proxy-snell-userkey-too-long": cfg(proxies=[
        P(ptype="snell", psk="fake-psk-sample", version=6,
          userkey="x" * 256)]),
    "mihomo/proxy-snell-mode-version": cfg(proxies=[
        P(ptype="snell", psk="fake-psk-sample", version=4,
          mode="default")]),
    "mihomo/proxy-username-password-pair": cfg(proxies=[
        P(ptype="socks5", username="user")]),
    "mihomo/proxy-ssh-no-credential": cfg(proxies=[
        P(ptype="ssh", username="user")]),
    "mihomo/proxy-ssh-passphrase-without-key": cfg(proxies=[
        P(ptype="ssh", username="user", password="fake-password-1",
          **{"private-key-passphrase": "fake-pass"})]),
    "mihomo/proxy-anytls-client-metadata": cfg(proxies=[
        P(ptype="anytls", password="fake-password-1",
          **{"client-metadata": "device-info"})]),
    "mihomo/group-duplicate-name": cfg(**{"proxy-groups": [G(), G()]}),
    "mihomo/group-relay-deprecated": cfg(**{
        "proxy-groups": [G(gtype="relay")]}),
    "mihomo/proxy-type-unsupported": cfg(proxies=[
        {"name": "n1", "type": "pass"}]),
    "mihomo/type-case-mismatch": cfg(proxies=[
        P(ptype="SS", cipher="aes-128-gcm", password="secret123456")]),
    "mihomo/listener-type-unsupported": cfg(listeners=[
        {"name": "l1", "type": "ss", "port": 8388,
         "cipher": "aes-128-gcm", "password": "secret123456"}]),
    "mihomo/dns-nameserver-scheme-unsupported": cfg(dns={
        "enable": True, "default-nameserver": ["223.5.5.5"],
        "nameserver": ["h3://dns.example.com/dns-query"]}),
    "mihomo/group-health-url-missing": cfg(**{
        "proxy-groups": [G(gtype="url-test", interval=300)]}),
    "mihomo/group-interval-too-small": cfg(**{
        "proxy-groups": [G(gtype="url-test", interval=5,
                           url="https://example.com/204")]}),
    "mihomo/group-interval-invalid": cfg(**{
        "proxy-groups": [G(gtype="url-test", interval=0,
                           url="https://example.com/204")]}),
    "mihomo/group-tolerance-invalid": cfg(**{
        "proxy-groups": [G(gtype="url-test", interval=300,
                           tolerance=5000,
                           url="https://example.com/204")]}),
    "mihomo/group-tolerance-unused": cfg(**{
        "proxy-groups": [G(tolerance=50)]}),
    "mihomo/group-strategy-unused": cfg(**{
        "proxy-groups": [G(strategy="round-robin")]}),
    "mihomo/group-use-undefined": cfg(**{
        "proxy-groups": [G(use=["missing-provider"])]}),
    "mihomo/group-empty-fallback-undefined": cfg(**{
        "proxy-groups": [G(**{"empty-fallback": "NOPE"})]}),
    "mihomo/group-self-reference": cfg(**{
        "proxy-groups": [G(proxies=["PROXY"])]}),
    "mihomo/group-cycle": cfg(**{"proxy-groups": [
        G(name="A", proxies=["B"]), G(name="B", proxies=["A"])]}),
    "mihomo/group-filter-without-source": cfg(**{
        "proxy-groups": [G(filter="HK")]}),
    "mihomo/group-exclude-type-unknown": cfg(**{
        "proxy-groups": [G(**{"exclude-type": "bogusproto"})]}),
    "mihomo/rule-malformed": cfg(rules=["DOMAIN-SUFFIX"]),
    "mihomo/rule-type-unknown": cfg(rules=["BOGUS-TYPE,x,DIRECT"]),
    "mihomo/rule-match-not-last": cfg(rules=[
        "MATCH,DIRECT", "DOMAIN-SUFFIX,example.com,DIRECT"]),
    "mihomo/rule-duplicate": cfg(rules=[
        "DOMAIN-SUFFIX,example.com,DIRECT",
        "DOMAIN-SUFFIX,example.com,DIRECT", "MATCH,DIRECT"]),
    "mihomo/rule-domain-payload-invalid": cfg(rules=[
        "DOMAIN-SUFFIX,https://example.com,DIRECT", "MATCH,DIRECT"]),
    "mihomo/rule-regex-invalid": cfg(rules=[
        "DOMAIN-REGEX,[unclosed,DIRECT", "MATCH,DIRECT"]),
    "mihomo/rule-cidr-invalid": cfg(rules=[
        "IP-CIDR,999.0.0.0/8,DIRECT,no-resolve", "MATCH,DIRECT"]),
    "mihomo/rule-cidr-family-mismatch": cfg(rules=[
        "IP-CIDR6,192.168.0.0/16,DIRECT,no-resolve", "MATCH,DIRECT"]),
    "mihomo/fake-ip-range6-invalid": cfg(dns={
        "enable": True, "ipv6": True, "enhanced-mode": "fake-ip",
        "fake-ip-range": "198.18.0.1/16",
        "fake-ip-range6": "1.2.3.0/24"}),
    "mihomo/tun-route-exclude-invalid": cfg(tun={
        "enable": True, "route-exclude-address": ["1.2.3.4"]}),
    "mihomo/lan-allowed-ips-invalid": cfg(**{
        "allow-lan": True, "lan-allowed-ips": ["1.2.3.4"]}),
    "mihomo/lan-disallowed-ips-invalid": cfg(**{
        "allow-lan": True, "lan-disallowed-ips": ["1.2.3.4"]}),
    "mihomo/skip-auth-prefix-invalid": cfg(**{
        "skip-auth-prefixes": ["127.0.0.1"]}),
    "mihomo/rule-geoip-payload-invalid": cfg(rules=[
        "GEOIP,not a code!,DIRECT", "MATCH,DIRECT"]),
    "mihomo/rule-geosite-payload-invalid": cfg(rules=[
        "GEOSITE,not a site!,DIRECT", "MATCH,DIRECT"]),
    "mihomo/rule-set-undefined": cfg(rules=[
        "RULE-SET,missing,DIRECT", "MATCH,DIRECT"]),
    "mihomo/rule-port-invalid": cfg(rules=[
        "DST-PORT,99999,DIRECT", "MATCH,DIRECT"]),
    "mihomo/rule-network-invalid": cfg(rules=[
        "NETWORK,ICMP,DIRECT", "MATCH,DIRECT"]),
    "mihomo/rule-process-empty": cfg(rules=[
        "PROCESS-NAME,,DIRECT", "MATCH,DIRECT"]),
    "mihomo/rule-in-name-undefined": cfg(rules=[
        "IN-NAME,nope,DIRECT", "MATCH,DIRECT"]),
    "mihomo/rule-uid-dscp-invalid": cfg(rules=[
        "DSCP,99,DIRECT", "MATCH,DIRECT"]),
    "mihomo/rule-asn-invalid": cfg(rules=[
        "IP-ASN,abc,DIRECT,no-resolve", "MATCH,DIRECT"]),
    "mihomo/rule-logical-malformed": cfg(rules=[
        "AND,(DOMAIN,example.com),DIRECT", "MATCH,DIRECT"]),
    "mihomo/rule-sub-rule-undefined": cfg(rules=[
        "SUB-RULE,(DOMAIN,example.com),missing", "MATCH,DIRECT"]),
    "mihomo/rule-no-resolve-useless": cfg(rules=[
        "DOMAIN-SUFFIX,example.com,DIRECT,no-resolve", "MATCH,DIRECT"]),
    "mihomo/rule-unknown-option": cfg(rules=[
        "DOMAIN-SUFFIX,example.com,DIRECT,bogus-option", "MATCH,DIRECT"]),
    "mihomo/rules-empty": cfg(rules=[]),
    "mihomo/rule-provider-http-no-url": cfg(**{
        "rule-providers": {"rp": {"type": "http", "behavior": "domain"}}}),
    "mihomo/rule-provider-file-no-path": cfg(**{
        "rule-providers": {"rp": {"type": "file", "behavior": "domain"}}}),
    "mihomo/rule-provider-inline-no-payload": cfg(**{
        "rule-providers": {"rp": {"type": "inline",
                                  "behavior": "classical"}}}),
    "mihomo/rule-provider-mrs-classical": cfg(**{
        "rule-providers": {"rp": {"type": "http", "behavior": "classical",
                                  "format": "mrs",
                                  "url": "https://example.com/r.mrs"}}}),
    "mihomo/rule-provider-interval-too-small": cfg(**{
        "rule-providers": {"rp": {"type": "http", "behavior": "domain",
                                  "interval": 10,
                                  "url": "https://example.com/r.yaml"}}}),
    "mihomo/rule-provider-proxy-undefined": cfg(**{
        "rule-providers": {"rp": {"type": "http", "behavior": "domain",
                                  "proxy": "NOPE",
                                  "url": "https://example.com/r.yaml"}}}),
    "mihomo/rule-provider-path-format-mismatch": cfg(**{
        "rule-providers": {"rp": {"type": "file", "behavior": "domain",
                                  "format": "yaml", "path": "./r.mrs"}}}),
    "mihomo/proxy-provider-http-no-url": cfg(**{
        "proxy-providers": {"pp": {"type": "http"}}}),
    "mihomo/proxy-provider-file-no-path": cfg(**{
        "proxy-providers": {"pp": {"type": "file"}}}),
    "mihomo/proxy-provider-inline-no-payload": cfg(**{
        "proxy-providers": {"pp": {"type": "inline"}}}),
    "mihomo/proxy-provider-interval-too-small": cfg(**{
        "proxy-providers": {"pp": {"type": "http", "interval": 10,
                                   "url": "https://example.com/sub"}}}),
    "mihomo/proxy-provider-proxy-undefined": cfg(**{
        "proxy-providers": {"pp": {"type": "http", "proxy": "NOPE",
                                   "url": "https://example.com/sub"}}}),
    "mihomo/provider-health-check-interval-too-small": cfg(**{
        "proxy-providers": {"pp": {
            "type": "http", "url": "https://example.com/sub",
            "health-check": {"enable": True, "interval": 5,
                             "url": "https://example.com/204"}}}}),
    "mihomo/provider-health-check-no-url": cfg(**{
        "proxy-providers": {"pp": {
            "type": "http", "url": "https://example.com/sub",
            "health-check": {"enable": True, "interval": 300}}}}),
    "mihomo/provider-unused": cfg(**{
        "proxy-providers": {"pp": {"type": "http",
                                   "url": "https://example.com/sub"}}}),
    "mihomo/listener-duplicate-name": cfg(listeners=[
        {"name": "in1", "type": "socks", "port": 1080,
         "listen": "127.0.0.1"},
        {"name": "in1", "type": "http", "port": 1081,
         "listen": "127.0.0.1"}]),
    "mihomo/listener-type-unknown": cfg(listeners=[
        {"name": "in1", "type": "bogusproto", "port": 1080}]),
    "mihomo/listener-port-missing": cfg(listeners=[
        {"name": "in1", "type": "socks", "listen": "127.0.0.1"}]),
    "mihomo/listener-port-invalid": cfg(listeners=[
        {"name": "in1", "type": "socks", "port": 99999,
         "listen": "127.0.0.1"}]),
    "mihomo/listener-public-no-auth": cfg(listeners=[
        {"name": "in1", "type": "socks", "port": 1080}]),
    "mihomo/listener-rule-undefined": cfg(listeners=[
        {"name": "in1", "type": "socks", "port": 1080,
         "listen": "127.0.0.1", "rule": "missing"}]),
    "mihomo/listener-proxy-undefined": cfg(listeners=[
        {"name": "in1", "type": "socks", "port": 1080,
         "listen": "127.0.0.1", "proxy": "NOPE"}]),
    "mihomo/listener-cert-key-incomplete": cfg(listeners=[
        {"name": "in1", "type": "http", "port": 1080,
         "listen": "127.0.0.1", "certificate": "cert.pem"}]),
    "mihomo/listener-users-type": cfg(listeners=[
        {"name": "in1", "type": "socks", "port": 1080,
         "listen": "127.0.0.1", "users": "user:pass"}]),
    "mihomo/listener-endpoint-duplicate": cfg(listeners=[
        {"name": "in1", "type": "socks", "port": 1080,
         "listen": "127.0.0.1"},
        {"name": "in2", "type": "http", "port": 1080,
         "listen": "127.0.0.1"}]),
    "mihomo/listener-client-auth-no-cert": cfg(listeners=[
        {"name": "in1", "type": "trojan", "port": 8443,
         "listen": "127.0.0.1",
         "users": [{"username": "u", "password": "p"}],
         "certificate": "cert.pem", "private-key": "key.pem",
         "client-auth-type": "require-and-verify"}]),
    "mihomo/listener-hysteria2-obfs-no-password": cfg(listeners=[
        {"name": "in1", "type": "hysteria2", "port": 8443,
         "listen": "127.0.0.1", "users": {"u": "p"},
         "certificate": "cert.pem", "private-key": "key.pem",
         "obfs": "salamander"}]),
    "mihomo/listener-hysteria2-obfs-password-unused": cfg(listeners=[
        {"name": "in1", "type": "hysteria2", "port": 8443,
         "listen": "127.0.0.1", "users": {"u": "p"},
         "certificate": "cert.pem", "private-key": "key.pem",
         "obfs-password": "a-long-password"}]),
    "mihomo/listener-sudoku-padding-order": cfg(listeners=[
        {"name": "in1", "type": "sudoku", "port": 8443,
         "listen": "127.0.0.1", "key": "secretkey123",
         "padding-min": 50, "padding-max": 10}]),
    "mihomo/tunnel-malformed": cfg(tunnels=["tcp,127.0.0.1:5353"]),
    "mihomo/tunnel-network-unknown": cfg(tunnels=[
        "icmp,127.0.0.1:5353,8.8.8.8:53,DIRECT"]),
    "mihomo/tunnel-address-public": cfg(tunnels=[
        "tcp,0.0.0.0:5353,8.8.8.8:53,DIRECT"]),
    "mihomo/tunnel-proxy-undefined": cfg(tunnels=[
        "tcp,127.0.0.1:5353,8.8.8.8:53,NOPE"]),
    "mihomo/tunnel-network-missing": cfg(tunnels=[
        {"address": "127.0.0.1:5353", "target": "8.8.8.8:53"}]),
    # coverage pass 2026-12-14: newer proxy types
    "mihomo/proxy-sudoku-padding-order": cfg(proxies=[
        P(ptype="sudoku", key="k", **{"padding-min": 50,
                                      "padding-max": 10})]),
    "mihomo/proxy-sudoku-custom-table-invalid": cfg(proxies=[
        P(ptype="sudoku", key="k", **{"custom-table": "abc"})]),
    "mihomo/proxy-trusttunnel-streams-conflict": cfg(proxies=[
        P(ptype="trusttunnel", **{"max-streams": 4,
                                  "max-connections": 2})]),
    "mihomo/proxy-smux-streams-conflict": cfg(proxies=[
        P(ptype="vless", uuid=UUID,
          smux={"enabled": True, "max-streams": 4,
                "max-connections": 2})]),
    "mihomo/proxy-openvpn-no-auth": cfg(proxies=[
        P(ptype="openvpn", ca="ca.pem")]),
    "mihomo/proxy-openvpn-tls-wrap-conflict": cfg(proxies=[
        P(ptype="openvpn", ca="ca.pem", username="u",
          password="fake-password-1",
          **{"tls-auth": "a", "tls-crypt": "b"})]),
    "mihomo/proxy-masque-h3-l4proxy-udp": cfg(proxies=[
        P(ptype="masque", udp=True, network="h3-l4proxy",
          **{"private-key": "k", "public-key": "k"})]),
    "mihomo/proxy-zerotier-network-invalid": cfg(proxies=[
        {"name": "zt", "type": "zerotier", "network": "not-hex"}]),
    # tlsmirror-opts + AmneziaWG (v0.29.0)
    "mihomo/proxy-tlsmirror-non-vmess": cfg(proxies=[
        P(ptype="vless", uuid=UUID, tls=True,
          **{"tlsmirror-opts": {
              "primary-key":
              "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="}})]),
    "mihomo/proxy-tlsmirror-without-tls": cfg(proxies=[
        P(ptype="vmess", uuid=UUID, cipher="auto",
          **{"tlsmirror-opts": {
              "primary-key":
              "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="}})]),
    "mihomo/proxy-tlsmirror-primary-key-malformed": cfg(proxies=[
        P(ptype="vmess", uuid=UUID, cipher="auto", tls=True,
          **{"tlsmirror-opts": {"primary-key": "aGVsbG8="}})]),
    "mihomo/proxy-tlsmirror-ciphersuite-invalid": cfg(proxies=[
        P(ptype="vmess", uuid=UUID, cipher="auto", tls=True,
          **{"tlsmirror-opts": {
              "primary-key":
              "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
              "explicit-nonce-ciphersuites": [70000]}})]),
    "mihomo/proxy-tlsmirror-goto-out-of-range": cfg(proxies=[
        P(ptype="vmess", uuid=UUID, cipher="auto", tls=True,
          **{"tlsmirror-opts": {
              "primary-key":
              "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
              "embedded-traffic-generator": {"steps": [{
                  "host": "example.com",
                  "next-step": [{"weight": 1,
                                 "goto-location": 3}]}]}}})]),
    "mihomo/proxy-tlsmirror-header-ambiguous": cfg(proxies=[
        P(ptype="vmess", uuid=UUID, cipher="auto", tls=True,
          **{"tlsmirror-opts": {
              "primary-key":
              "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
              "embedded-traffic-generator": {"steps": [{
                  "host": "example.com",
                  "headers": [{"name": "Accept", "value": "a",
                               "values": ["b"]}]}]}}})]),
    "mihomo/proxy-amnezia-version-field-mismatch": cfg(proxies=[
        P(ptype="wireguard", ip="10.0.0.2",
          **{"private-key": "eCtXsJZ27+4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU=",
             "public-key": "Cr8hWlKvtDt7nrvf+f0brNQQzabAqrjfBvas9pmowjo=",
             "amnezia-wg-option": {"version": 2, "j1": "<c>"}})]),
    "mihomo/proxy-amnezia-jmin-jmax-inverted": cfg(proxies=[
        P(ptype="wireguard", ip="10.0.0.2",
          **{"private-key": "eCtXsJZ27+4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU=",
             "public-key": "Cr8hWlKvtDt7nrvf+f0brNQQzabAqrjfBvas9pmowjo=",
             "amnezia-wg-option": {"jmin": 600, "jmax": 500}})]),
    "mihomo/proxy-amnezia-header-protection-key-malformed": cfg(proxies=[
        P(ptype="wireguard", ip="10.0.0.2",
          **{"private-key": "eCtXsJZ27+4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU=",
             "public-key": "Cr8hWlKvtDt7nrvf+f0brNQQzabAqrjfBvas9pmowjo=",
             "amnezia-wg-option": {"version": 3,
                                   "header-protection-key":
                                   "aGVsbG8="}})]),
    "mihomo/proxy-sni-not-hostname": cfg(proxies=[
        P(ptype="trojan", password="placeholder",
          sni="https://example.com")]),
    "mihomo/proxy-host-not-hostname": cfg(proxies=[
        P(ptype="vless", network="ws",
          **{"ws-opts": {"path": "/ws", "headers": {
              "Host": "https://example.com/path"}}})]),
    "mihomo/proxy-path-escape-invalid": cfg(proxies=[
        P(ptype="vless", network="ws",
          **{"ws-opts": {"path": "/ws%zz"}})]),
    "mihomo/proxy-http-method-invalid": cfg(proxies=[
        P(ptype="vless", network="http",
          **{"http-opts": {"method": "GE T", "path": ["/h"]}})]),
    "mihomo/proxy-header-name-invalid": cfg(proxies=[
        P(ptype="vless", network="ws",
          **{"ws-opts": {"path": "/ws", "headers": {
              "Bad Header": "v"}}})]),
    "mihomo/proxy-header-value-invalid": cfg(proxies=[
        P(ptype="vless", network="ws",
          **{"ws-opts": {"path": "/ws", "headers": {
              "X-Test": "a\nb"}}})]),
}


class ExplicitChecksTest(unittest.TestCase):
    def test_every_explicit_check_has_a_case(self):
        defined = {c[0] for c in EXPLICIT_CHECKS}
        self.assertEqual(defined, set(EXPLICIT_CASES))

    def test_explicit_checks_fire(self):
        for code, config in EXPLICIT_CASES.items():
            with self.subTest(code=code):
                self.assertIn(code, codes(config))


# --------------------------------------------------------------------- #
# Samples false-positive gate + anchors + fuzz
# --------------------------------------------------------------------- #

class SamplesTest(unittest.TestCase):
    def test_listener_endpoint_sharing_clean(self):
        # UDP hysteria2 + TCP trojan may share a port number;
        # same TCP port on different bind addresses is fine.
        config = cfg(listeners=[
            {"name": "hy", "type": "hysteria2", "port": 8443,
             "listen": "127.0.0.1", "users": {"u": "p"},
             "certificate": "cert.pem", "private-key": "key.pem"},
            {"name": "tj", "type": "trojan", "port": 8443,
             "listen": "127.0.0.1",
             "users": [{"username": "u", "password": "p"}],
             "certificate": "cert.pem", "private-key": "key.pem"},
            {"name": "s1", "type": "socks", "port": 1080,
             "listen": "127.0.0.1"},
            {"name": "s2", "type": "http", "port": 1080,
             "listen": "192.168.1.2"}])
        self.assertNotIn("mihomo/listener-endpoint-duplicate",
                         codes(config))

    def test_samples_zero_errors(self):
        files = sorted(glob.glob(os.path.join(
            ROOT, "examples", "samples", "mihomo-*.yaml")))
        self.assertGreaterEqual(len(files), 4)
        for path in files:
            with self.subTest(sample=os.path.basename(path)):
                with open(path, encoding="utf-8") as fh:
                    config = parse_yaml_subset(fh.read())
                errors = [f for f in audit_mihomo(config)
                          if f.severity is Severity.ERROR]
                self.assertEqual(errors, [])

    def test_anchor_merge_providers_resolve(self):
        text = """
mixed-port: 7890
rule-anchor:
  ip: &ip {type: http, interval: 86400, behavior: ipcidr, format: mrs}
rule-providers:
  cn-ip:
    <<: *ip
    url: https://example.com/cn-ip.mrs
proxy-groups:
  - name: PROXY
    type: select
    proxies: [DIRECT]
rules:
  - RULE-SET,cn-ip,DIRECT,no-resolve
  - MATCH,PROXY
"""
        found = codes(parse_yaml_subset(text))
        self.assertNotIn("mihomo/rule-provider-http-no-url", found)
        self.assertNotIn("mihomo/rule-provider-behavior-missing", found)
        self.assertNotIn("mihomo/rule-set-undefined", found)

    def test_unresolved_alias_does_not_crash_or_error(self):
        text = """
mixed-port: 7890
proxies:
  - *missing-anchor
proxy-groups:
  - name: PROXY
    type: select
    proxies: [DIRECT]
rules:
  - MATCH,PROXY
"""
        findings = audit_mihomo(parse_yaml_subset(text))
        self.assertEqual([f for f in findings
                          if f.severity is Severity.ERROR], [])


class FuzzTest(unittest.TestCase):
    def test_structured_fuzz_never_crashes(self):
        rng = random.Random(20261214)
        atoms = [None, True, False, 0, -1, 99999, 3.5, "", "x", "MATCH",
                 "0.0.0.0/0", [], {}, [1, "a"], {"a": 1}]

        def rand_value(depth):
            if depth > 3 or rng.random() < 0.4:
                return rng.choice(atoms)
            if rng.random() < 0.5:
                return [rand_value(depth + 1)
                        for _ in range(rng.randrange(4))]
            keys = ["name", "type", "server", "port", "proxies", "dns",
                    "tun", "rules", "enable", "url", "interval"]
            return {rng.choice(keys): rand_value(depth + 1)
                    for _ in range(rng.randrange(5))}

        top_keys = ["mixed-port", "mode", "dns", "tun", "sniffer",
                    "proxies", "proxy-groups", "rules", "rule-providers",
                    "proxy-providers", "listeners", "tunnels", "hosts",
                    "ntp", "iptables", "profile", "experimental"]
        for _ in range(800):
            config = {rng.choice(top_keys): rand_value(0)
                      for _ in range(rng.randrange(8))}
            findings = audit_mihomo(config)  # must not raise
            self.assertIsInstance(findings, list)
            self.assertNotIn("config/check-failed",
                             {f.code for f in findings})

    def test_sample_mutation_fuzz(self):
        rng = random.Random(42)
        files = sorted(glob.glob(os.path.join(
            ROOT, "examples", "samples", "mihomo-*.yaml")))
        for path in files:
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            for _ in range(150):
                chars = list(text)
                for _ in range(rng.randrange(1, 8)):
                    if chars:
                        i = rng.randrange(len(chars))
                        chars[i] = rng.choice(" :#-*&![]{},'\"0123456789ab")
                try:
                    config = parse_yaml_subset("".join(chars))
                except ValueError:
                    continue
                audit_mihomo(config)  # must not raise


class CoveragePassTest(unittest.TestCase):
    """2026-12-14 docs-coverage additions."""

    def test_overlay_types_need_no_server_or_port(self):
        for proxy in (
                {"name": "et", "type": "easytier",
                 "network-name": "net"},
                {"name": "zt", "type": "zerotier",
                 "network": "8056c2e21c000001"},
                {"name": "ts", "type": "tailscale"}):
            found = codes(cfg(proxies=[proxy]))
            self.assertNotIn("mihomo/proxy-server-missing", found, proxy)
            self.assertNotIn("mihomo/proxy-port-missing", found, proxy)

    def test_dns_fake_ip_range_format(self):
        found = codes(cfg(dns={"enable": True,
                               "fake-ip-range": "not-a-cidr",
                               "nameserver": ["223.5.5.5"]}))
        # v0.65.0 dedupe: dedicated code only, no generic twin.
        self.assertIn("mihomo/fake-ip-range-invalid", found)
        self.assertNotIn("mihomo/dns-fake-ip-range-invalid", found)

    def test_rematch_name_rule_type_known(self):
        found = codes(cfg(rules=["REMATCH-NAME,node-1,DIRECT",
                                 "MATCH,DIRECT"]))
        self.assertNotIn("mihomo/rule-type-unknown", found)


if __name__ == "__main__":
    unittest.main()
