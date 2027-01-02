import copy
import json
import random
import unittest
from pathlib import Path

from ai_proxy_doctor import Severity, audit_config
from ai_proxy_doctor.present import EXAMPLES, TITLES, ZH
from ai_proxy_doctor.xray_checks import (
    ALLOWLISTS, BAD_VALUES, CONTEXT_TEMPLATES, CROSS_CATALOG,
    FIELD_SPECS, all_xray_codes)

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "examples" / "samples"
UUID = "11111111-2222-3333-4444-555555555555"
ZERO_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
ZERO_KEY_RAW = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"  # Reality: no padding (v0.73.0)
# Throwaway P-256 pair for MASQUE/WARP cases (not a real device).
P256_PRIV = ("MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgqQ8P"
             "9KvNeM5RySdMyaq/74Z8AVUOYbvlp2o2q6EaIXqhRANCAARUwabl8"
             "ptjRwNB7SYrZZlDfRNnjaUxyxtRY64a8Qv3kuvGU7qFTy7SH3ioX"
             "Ow22iTt5uPGaZ8fU4jTy1zuPdAg")
P256_PUB = ("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEVMGm5fKbY0cDQe0mK"
            "2WZQ30TZ42lMcsbUWOuGvEL95LrxlO6hU8u0h94qFzsNtok7ebjxmm"
            "fH1OI08tc7j3QIA==")


def codes(cfg):
    return {f.code for f in audit_config(cfg, core="xray")}


def fill(template, obj):
    """Replace the {"__obj__": True} marker with obj (deep copy)."""
    template = copy.deepcopy(template)
    if template == {"__obj__": True}:
        return obj

    def walk(node):
        if isinstance(node, dict):
            if node == {"__obj__": True}:
                return obj
            return {k: walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v) for v in node]
        return node

    return walk(template)


class RegistryTest(unittest.TestCase):
    def test_xray_check_count_and_text(self):
        xray = {c for c in TITLES if c.startswith("xray/")}
        self.assertGreaterEqual(len(xray), 250)
        self.assertTrue(all_xray_codes() <= xray)
        for code in xray:
            self.assertIn(code, ZH)
            title, problem, fix = ZH[code]
            self.assertTrue(title and problem and fix, code)
            self.assertRegex(title + problem, r"[一-鿿]", code)

    def test_every_field_spec_fires(self):
        for ctx, field, suffix, sev, kind, params, *_ in FIELD_SPECS:
            with self.subTest(code=suffix, ctx=ctx, field=field):
                if kind == "required" or params.get("required"):
                    obj = {}
                else:
                    obj = {field: copy.deepcopy(BAD_VALUES[kind])}
                cfg = fill(CONTEXT_TEMPLATES[ctx], obj)
                self.assertIn(f"xray/{suffix}", codes(cfg))

    def test_every_unknown_field_context_fires(self):
        for ctx in ALLOWLISTS:
            if ctx == "top":
                continue
            with self.subTest(ctx=ctx):
                cfg = fill(CONTEXT_TEMPLATES[ctx],
                           {"__bogusField__": 1})
                self.assertIn(f"xray/unknown-field-{ctx}", codes(cfg))


SOCKS = {"protocol": "socks", "listen": "127.0.0.1", "port": 1080,
         "tag": "socks-in"}
FREEDOM = {"protocol": "freedom", "tag": "direct"}
VLESS_CLIENT = {"id": UUID, "flow": "xtls-rprx-vision"}


def vless_in(**kw):
    node = {"protocol": "vless", "listen": "127.0.0.1", "port": 443,
            "settings": {"clients": [dict(VLESS_CLIENT)],
                         "decryption": "none"}}
    node.update(kw)
    return node


def vless_out(address="203.0.113.10", stream=None, user=None):
    return {"protocol": "vless", "tag": "proxy",
            "settings": {"vnext": [{
                "address": address, "port": 443,
                "users": [user or {"id": UUID,
                                   "encryption": "none"}]}]},
            **({"streamSettings": stream} if stream else {})}


REALITY_SERVER = {"network": "tcp", "security": "reality",
                  "realitySettings": {
                      "dest": "www.microsoft.com:443",
                      "serverNames": ["www.microsoft.com"],
                      "privateKey": ZERO_KEY_RAW,
                      "shortIds": ["abcd1234"]}}
REALITY_CLIENT = {"network": "tcp", "security": "reality",
                  "realitySettings": {
                      "serverName": "www.microsoft.com",
                      "fingerprint": "chrome", "publicKey": ZERO_KEY_RAW,
                      "shortId": "abcd1234"}}

CROSS_CASES = {
    "dns-server-string-port": {"inbounds": [SOCKS],
        "outbounds": [FREEDOM],
        "dns": {"servers": ["8.8.8.8:53"]}},
    "vless-mlkem-key-invalid": {"inbounds": [SOCKS],
        "outbounds": [vless_out(user={
            "id": UUID,
            "encryption": "mlkem768x25519plus.native.0rtt."})]},
    "wireguard-remote-dns-invalid": {"inbounds": [SOCKS],
        "outbounds": [{"protocol": "wireguard", "settings": {
            "secretKey": ZERO_KEY, "address": ["10.0.0.2/32"],
            "remoteDNS": ["dns.example.com"],
            "peers": [{"publicKey": ZERO_KEY,
                       "endpoint": "192.0.2.1:51820"}]}}]},
    "wg-key-shape": {"inbounds": [SOCKS],
        "outbounds": [{"protocol": "wireguard", "settings": {
            "secretKey": "A" * 42, "address": ["10.0.0.2/32"],
            "peers": [{"publicKey": ZERO_KEY,
                       "endpoint": "192.0.2.1:51820",
                       "allowedIPs": ["0.0.0.0/0"]}]}}]},
    "vision-testseed-invalid": {"inbounds": [SOCKS],
        "outbounds": [vless_out(user={
            "id": UUID, "encryption": "none",
            "flow": "xtls-rprx-vision",
            "testseed": [0, 0, 0, 0]})]},
    "ss-2022-psk-required": {"inbounds": [{
        "protocol": "shadowsocks", "listen": "127.0.0.1",
        "port": 8388, "settings": {
            "method": "2022-blake3-aes-128-gcm",
            "clients": [{"password": "AAAAAAAAAAAAAAAAAAAAAA=="}]}}],
        "outbounds": [{"protocol": "freedom"}]},
    "ss-2022-chacha-multi-user": {"inbounds": [{
        "protocol": "shadowsocks", "listen": "127.0.0.1",
        "port": 8388, "settings": {
            "method": "2022-blake3-chacha20-poly1305",
            "password": "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=",
            "clients": [{
                "password":
                    "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=",
                "email": "u1"}]}}], "outbounds": [FREEDOM]},
    "no-inbounds": {"outbounds": [FREEDOM]},
    "no-outbounds": {"inbounds": [SOCKS]},
    "tag-collision-in-out": {
        "inbounds": [dict(SOCKS, tag="same")],
        "outbounds": [dict(FREEDOM, tag="same")]},
    "duplicate-listen-port": {
        "inbounds": [SOCKS, dict(SOCKS, tag="socks-2")],
        "outbounds": [FREEDOM]},
    "unknown-top-level-key": {"bogus": {}, "inbounds": [SOCKS],
                              "outbounds": [FREEDOM]},
    "legacy-transport-section": {"transport": {},
                                 "inbounds": [SOCKS],
                                 "outbounds": [FREEDOM]},
    "log-dns-log-on": {"log": {"dnsLog": True}},
    "log-access-none-error-none": {"log": {"loglevel": "none"}},
    "api-no-services": {"api": {"tag": "api",
                                "listen": "127.0.0.1:8080"}},
    "api-service-unknown": {"api": {"tag": "api",
                                    "listen": "127.0.0.1:8080",
                                    "services": ["NopeService"]}},
    "api-no-inbound-route": {"api": {"tag": "api",
                                     "services": ["StatsService"]}},
    "api-listen-public": {"api": {"tag": "api",
                                  "listen": "0.0.0.0:8080",
                                  "services": ["StatsService"]}},
    "stats-without-policy": {"stats": {}},
    "policy-level-key-invalid": {"policy": {"levels": {"admin": {}}}},
    "policy-buffer-huge": {"policy": {"levels": {
        "0": {"bufferSize": 99999}}}},
    "dns-localhost-server": {"dns": {"servers": ["localhost"]}},
    "dns-local-mode-server": {"dns": {"servers": [
        "https+local://1.1.1.1/dns-query"]}},
    "dns-h2c-plaintext": {"dns": {"servers": [
        "h2c://dns.google/dns-query"]}},
    "dns-hosts-value-invalid": {"dns": {"hosts": {"a.com": 123}}},
    "dns-hosts-ambiguous": {"dns": {"hosts": {
        "a.com": ["b.com", "c.com"]}}},
    "dns-query-strategy-conflict": {"dns": {
        "queryStrategy": "UseIPv4",
        "servers": [{"address": "https://1.1.1.1/dns-query",
                     "queryStrategy": "UseIPv6"}]}},
    "dns-disable-cache-on": {"dns": {"disableCache": True}},
    "dns-tag-collision": {"dns": {"tag": "direct",
                                  "servers": ["https://1.1.1.1/dns-query"]},
                          "outbounds": [FREEDOM]},
    "fakedns-not-used": {"fakedns": {"ipPool": "198.18.0.0/15",
                                     "poolSize": 100}},
    "fakedns-pool-overlaps-lan": {"fakedns": {
        "ipPool": "192.168.0.0/16", "poolSize": 100},
        "dns": {"servers": ["fakedns"]}},
    "fakedns-pool-size-too-big": {"fakedns": {
        "ipPool": "198.18.0.0/30", "poolSize": 100},
        "dns": {"servers": ["fakedns"]}},
    "routing-no-rules": {"routing": {"rules": []}},
    "routing-rule-no-target": {"routing": {"rules": [
        {"domain": ["geosite:cn"]}]}},
    "routing-rule-both-targets": {"routing": {"rules": [
        {"domain": ["geosite:cn"], "outboundTag": "direct",
         "balancerTag": "b"}]}},
    "routing-rule-no-matcher": {"routing": {"rules": [
        {"outboundTag": "direct"}]}, "outbounds": [FREEDOM]},
    "routing-rule-unreachable": {"routing": {"rules": [
        {"network": "tcp,udp", "outboundTag": "direct"},
        {"domain": ["geosite:cn"], "outboundTag": "direct"}]},
        "outbounds": [FREEDOM]},
    "routing-inbound-tag-undefined": {
        "inbounds": [SOCKS], "outbounds": [FREEDOM],
        "routing": {"rules": [{"inboundTag": ["ghost"],
                               "outboundTag": "direct"}]}},
    "routing-domain-regexp-invalid": {"routing": {"rules": [
        {"domain": ["regexp:["], "outboundTag": "direct"}]}},
    "routing-geosite-case": {"routing": {"rules": [
        {"domain": ["GeoSite:cn"], "outboundTag": "direct"}]}},
    "routing-attrs-no-sniffing": {
        "inbounds": [SOCKS], "outbounds": [FREEDOM],
        "routing": {"rules": [{"protocol": ["tls"],
                               "outboundTag": "direct"}]}},
    "balancer-selector-no-match": {
        "outbounds": [dict(FREEDOM, tag="proxy-1")],
        "routing": {"balancers": [{"tag": "b",
                                   "selector": ["zzz-"]}]}},
    "balancer-fallback-undefined": {
        "outbounds": [FREEDOM],
        "routing": {"balancers": [{"tag": "b", "selector": ["direct"],
                                   "fallbackTag": "ghost"}]}},
    "balancer-duplicate-tag": {"routing": {"balancers": [
        {"tag": "b", "selector": ["direct"]},
        {"tag": "b", "selector": ["direct"]}]}},
    "observatory-selector-no-match": {
        "outbounds": [FREEDOM],
        "observatory": {"subjectSelector": ["zzz-"]}},
    "metrics-tag-unrouted": {"metrics": {"tag": "metrics"}},
    "reverse-domain-collision": {"reverse": {"bridges": [
        {"tag": "r", "domain": "example.com"}]}},
    "inbound-no-clients": {"inbounds": [vless_in(
        settings={"clients": [], "decryption": "none"})]},
    "inbound-plaintext-public": {"inbounds": [
        vless_in(listen="0.0.0.0")]},
    "vmess-alter-id-deprecated": {"inbounds": [{
        "protocol": "vmess", "listen": "127.0.0.1", "port": 443,
        "settings": {"clients": [{"id": UUID, "alterId": 64}]}}]},
    "vmess-security-none": {"outbounds": [{
        "protocol": "vmess", "tag": "proxy",
        "settings": {"vnext": [{"address": "192.168.1.2",
                                "port": 443,
                                "users": [{"id": UUID,
                                           "security": "none"}]}]}}]},
    "ss-weak-method": {"inbounds": [{
        "protocol": "shadowsocks", "listen": "127.0.0.1", "port": 8388,
        "settings": {"method": "none",
                     "password": "a-long-random-password"}}]},
    "ss-2022-key-length": {"inbounds": [{
        "protocol": "shadowsocks", "listen": "127.0.0.1", "port": 8388,
        "settings": {"method": "2022-blake3-aes-128-gcm",
                     "password": "short-password"}}]},
    "socks-auth-password-no-accounts": {"inbounds": [{
        "protocol": "socks", "listen": "127.0.0.1", "port": 1080,
        "settings": {"auth": "password", "accounts": []}}]},
    "http-accounts-empty-public": {"inbounds": [{
        "protocol": "http", "listen": "192.168.1.10", "port": 8080,
        "settings": {}}]},
    "tunnel-no-destination": {"inbounds": [{
        "protocol": "tunnel", "listen": "127.0.0.1", "port": 10085,
        "settings": {}}]},
    "tunnel-public-forward": {"inbounds": [{
        "protocol": "tunnel", "listen": "0.0.0.0", "port": 25565,
        "settings": {"address": "example.com", "port": 443}}]},
    "dokodemo-door-legacy-name": {"inbounds": [{
        "protocol": "dokodemo-door", "listen": "127.0.0.1",
        "port": 10085, "settings": {"address": "127.0.0.1",
                                    "port": 10086}}]},
    "wg-inbound-no-peers": {"inbounds": [{
        "protocol": "wireguard", "listen": "127.0.0.1", "port": 51820,
        "settings": {"secretKey": ZERO_KEY, "peers": []}}]},
    "fallback-dest-loop": {"inbounds": [vless_in(settings={
        "clients": [dict(VLESS_CLIENT)], "decryption": "none",
        "fallbacks": [{"dest": 443}]})]},
    "sniffing-route-only-without-override": {"inbounds": [
        dict(SOCKS, sniffing={"enabled": True, "routeOnly": True})]},
    "sniffing-metadata-only-override": {"inbounds": [
        dict(SOCKS, sniffing={"enabled": True, "metadataOnly": True,
                              "destOverride": ["tls"]})]},
    "outbound-no-servers": {"outbounds": [
        {"protocol": "vless", "tag": "proxy", "settings": {}}]},
    "outbound-plaintext-public": {"outbounds": [vless_out()]},
    "blackhole-first-outbound": {"outbounds": [
        {"protocol": "blackhole", "tag": "block"}, FREEDOM]},
    "dns-outbound-first": {"outbounds": [
        {"protocol": "dns", "tag": "dns-out"}, FREEDOM]},
    "loopback-self-loop": {
        "outbounds": [{"protocol": "loopback", "tag": "loop",
                       "settings": {"inboundTag": "loop-in"}},
                      FREEDOM],
        "routing": {"rules": [{"inboundTag": ["loop-in"],
                               "outboundTag": "loop"}]}},
    "proxy-settings-tag-undefined": {"outbounds": [
        dict(FREEDOM, proxySettings={"tag": "ghost"})]},
    "proxy-settings-self": {"outbounds": [
        dict(FREEDOM, proxySettings={"tag": "direct"})]},
    "dialer-proxy-undefined": {"outbounds": [dict(
        FREEDOM, streamSettings={"sockopt": {"dialerProxy": "ghost"}})]},
    "dialer-proxy-self": {"outbounds": [dict(
        FREEDOM, streamSettings={"sockopt": {"dialerProxy": "direct"}})]},
    "mux-on-non-vless-vmess": {"outbounds": [
        dict(FREEDOM, mux={"enabled": True})]},
    "mux-vision-conflict": {"outbounds": [dict(
        vless_out(stream=REALITY_CLIENT,
                  user={"id": UUID, "encryption": "none",
                        "flow": "xtls-rprx-vision"}),
        mux={"enabled": True, "concurrency": 8})]},
    "wg-outbound-no-peers": {"outbounds": [{
        "protocol": "wireguard", "tag": "wg",
        "settings": {"secretKey": ZERO_KEY,
                     "address": ["172.16.0.2/32"], "peers": []}}]},
    "wg-allowed-ips-overlap": {"outbounds": [{
        "protocol": "wireguard", "tag": "wg",
        "settings": {"secretKey": ZERO_KEY, "peers": [
            {"publicKey": ZERO_KEY, "allowedIPs": ["10.0.0.0/8"]},
            {"publicKey": ZERO_KEY,
             "allowedIPs": ["10.1.0.0/16"]}]}}]},
    "stream-network-removed": {"outbounds": [vless_out(stream={
        "network": "http", "security": "tls"})]},
    "stream-security-removed": {"outbounds": [vless_out(stream={
        "network": "tcp", "security": "xtls"})]},
    "stream-settings-mismatch": {"outbounds": [vless_out(stream={
        "network": "tcp", "security": "none",
        "wsSettings": {"path": "/ws"}})]},
    "stream-security-settings-mismatch": {"outbounds": [vless_out(
        address="192.168.1.2",
        stream={"network": "tcp", "security": "none",
                "tlsSettings": {"serverName": "example.com"}})]},
    "reality-over-ws": {"outbounds": [vless_out(stream={
        "network": "ws", "security": "reality",
        "wsSettings": {"path": "/ws"},
        "realitySettings": REALITY_CLIENT["realitySettings"]})]},
    "vision-over-non-tcp": {"outbounds": [vless_out(
        stream={"network": "ws", "security": "tls",
                "wsSettings": {"path": "/ws"},
                "tlsSettings": {"serverName": "example.com",
                                "alpn": ["http/1.1"]}},
        user={"id": UUID, "encryption": "none",
              "flow": "xtls-rprx-vision"})]},
    "vision-without-tls-reality": {"outbounds": [vless_out(
        address="192.168.1.2",
        user={"id": UUID, "encryption": "none",
              "flow": "xtls-rprx-vision"})]},
    "tls-no-certificates-inbound": {"inbounds": [{
        "protocol": "trojan", "listen": "127.0.0.1", "port": 443,
        "settings": {"clients": [
            {"password": "a-long-random-password"}]},
        "streamSettings": {"network": "tcp", "security": "tls",
                           "tlsSettings": {
                               "serverName": "example.com"}}}]},
    "tls-cert-incomplete": {"outbounds": [vless_out(stream={
        "network": "tcp", "security": "tls",
        "tlsSettings": {"serverName": "example.com",
                        "certificates": [{
                            "certificateFile": "/path/cert.pem"}]}})]},
    "tls-min-greater-than-max": {"outbounds": [vless_out(stream={
        "network": "tcp", "security": "tls",
        "tlsSettings": {"serverName": "example.com",
                        "minVersion": "1.3", "maxVersion": "1.2"}})]},
    "tls-alpn-grpc-no-h2": {"outbounds": [vless_out(stream={
        "network": "grpc", "security": "tls",
        "grpcSettings": {"serviceName": "grpc"},
        "tlsSettings": {"serverName": "example.com",
                        "alpn": ["http/1.1"]}})]},
    "tls-alpn-ws-h2": {"outbounds": [vless_out(stream={
        "network": "ws", "security": "tls",
        "wsSettings": {"path": "/ws"},
        "tlsSettings": {"serverName": "example.com",
                        "alpn": ["h2", "http/1.1"]}})]},
    "tls-master-key-log": {"outbounds": [vless_out(stream={
        "network": "tcp", "security": "tls",
        "tlsSettings": {"serverName": "example.com",
                        "masterKeyLog": "/tmp/keys.log"}})]},
    "reality-dest-no-port": {"inbounds": [vless_in(streamSettings={
        "network": "tcp", "security": "reality",
        "realitySettings": {"dest": "www.microsoft.com",
                            "serverNames": ["www.microsoft.com"],
                            "privateKey": ZERO_KEY_RAW,
                            "shortIds": ["abcd1234"]}})]},
    "reality-dest-not-in-server-names": {"inbounds": [vless_in(
        streamSettings={"network": "tcp", "security": "reality",
                        "realitySettings": {
                            "dest": "other.example.com:443",
                            "serverNames": ["www.microsoft.com"],
                            "privateKey": ZERO_KEY_RAW,
                            "shortIds": ["abcd1234"]}})]},
    "reality-server-name-case": {"inbounds": [vless_in(
        streamSettings={"network": "tcp", "security": "reality",
                        "realitySettings": {
                            "dest": "www.microsoft.com:443",
                            "serverNames": ["WWW.MICROSOFT.COM"],
                            "privateKey": ZERO_KEY_RAW,
                            "shortIds": ["abcd1234"]}})]},
    "tls-server-name-not-hostname": {"inbounds": [vless_in(
        streamSettings={"network": "tcp", "security": "reality",
                        "realitySettings": {
                            "dest": "www.microsoft.com:443",
                            "serverNames": ["https://example.com"],
                            "privateKey": ZERO_KEY_RAW,
                            "shortIds": ["abcd1234"]}})]},
    "host-not-hostname": {"outbounds": [vless_out(
        stream={"network": "ws", "wsSettings": {
            "path": "/ws",
            "host": "https://example.com/path"}})]},
    "path-escape-invalid": {"outbounds": [vless_out(
        stream={"network": "ws", "wsSettings": {
            "path": "/ws%zz"}})]},
    "xhttp-uplink-method-invalid": {"outbounds": [vless_out(
        stream={"network": "xhttp", "xhttpSettings": {
            "path": "/x", "mode": "packet-up",
            "extra": {"uplinkHTTPMethod": "PO ST"}}})]},
    "header-name-invalid": {"outbounds": [vless_out(
        stream={"network": "ws", "wsSettings": {
            "path": "/ws",
            "headers": {"Bad Header": "v"}}})]},
    "header-value-invalid": {"outbounds": [vless_out(
        stream={"network": "ws", "wsSettings": {
            "path": "/ws",
            "headers": {"X-Test": "a\nb"}}})]},
    "reality-empty-short-id-allowed": {"inbounds": [vless_in(
        streamSettings={"network": "tcp", "security": "reality",
                        "realitySettings": dict(
                            REALITY_SERVER["realitySettings"],
                            shortIds=[""])})]},
    "reality-client-no-key": {"outbounds": [vless_out(stream={
        "network": "tcp", "security": "reality",
        "realitySettings": {"serverName": "www.microsoft.com",
                            "fingerprint": "chrome",
                            "shortId": "abcd1234"}})]},
    "reality-server-in-client-fields": {"inbounds": [vless_in(
        streamSettings={"network": "tcp", "security": "reality",
                        "realitySettings": dict(
                            REALITY_SERVER["realitySettings"],
                            publicKey=ZERO_KEY_RAW)})]},
    "sockopt-tproxy-on-outbound": {"outbounds": [dict(
        FREEDOM, streamSettings={"sockopt": {"tproxy": "tproxy"}})]},
    "sockopt-accept-proxy-protocol-public": {"inbounds": [
        dict(SOCKS, listen="0.0.0.0",
             streamSettings={"sockopt": {
                 "acceptProxyProtocol": True}})]},
    "xhttp-xmux-conflict": {"outbounds": [vless_out(
        stream={"network": "xhttp", "security": "tls",
                "xhttpSettings": {"path": "/xhttp", "extra": {
                    "xmux": {"maxConcurrency": "16-32",
                             "maxConnections": 4,
                             "hMaxRequestTimes": "600-900",
                             "hMaxReusableSecs": "1800-3000"}}},
                "tlsSettings": {"serverName": "example.com"}})]},
    "xhttp-xmux-partial-defaults": {"outbounds": [vless_out(
        stream={"network": "xhttp", "security": "tls",
                "xhttpSettings": {"path": "/xhttp", "extra": {
                    "xmux": {"maxConcurrency": 1}}},
                "tlsSettings": {"serverName": "example.com"}})]},
    "xhttp-extra-shadows-flat": {"outbounds": [vless_out(
        stream={"network": "xhttp", "security": "tls",
                "xhttpSettings": {"path": "/xhttp",
                                  "xPaddingBytes": "100-1000",
                                  "extra": {"noGRPCHeader": True}},
                "tlsSettings": {"serverName": "example.com"}})]},
    "xhttp-download-path-mismatch": {"outbounds": [vless_out(
        stream={"network": "xhttp", "security": "tls",
                "xhttpSettings": {"path": "/up", "extra": {
                    "downloadSettings": {
                        "network": "xhttp", "security": "tls",
                        "xhttpSettings": {"path": "/down"}}}},
                "tlsSettings": {"serverName": "example.com"}})]},
    "xhttp-download-network-missing": {"outbounds": [vless_out(
        stream={"network": "xhttp", "security": "tls",
                "xhttpSettings": {"path": "/xhttp", "extra": {
                    "downloadSettings": {"security": "tls"}}},
                "tlsSettings": {"serverName": "example.com"}})]},
    "xhttp-client-only-on-inbound": {
        "inbounds": [dict(
            vless_in(),
            streamSettings={
                "network": "xhttp", "security": "tls",
                "xhttpSettings": {
                    "path": "/xhttp",
                    "extra": {"xmux": {"maxConcurrency": 1}}},
                "tlsSettings": {"certificates": [{
                    "certificateFile": "/tmp/cert.pem",
                    "keyFile": "/tmp/key.pem"}]}})],
        "outbounds": [FREEDOM]},
    "grpc-no-service-name": {"outbounds": [vless_out(stream={
        "network": "grpc", "security": "tls",
        "tlsSettings": {"serverName": "example.com",
                        "alpn": ["h2"]}})]},
    "ws-no-path": {"outbounds": [vless_out(stream={
        "network": "ws", "security": "tls",
        "tlsSettings": {"serverName": "example.com",
                        "alpn": ["http/1.1"]}})]},
    "kcp-no-seed": {"outbounds": [vless_out(stream={
        "network": "kcp", "security": "none"})]},
    "header-type-http-legacy": {"outbounds": [vless_out(
        address="192.168.1.2",
        stream={"network": "tcp", "security": "none",
                "tcpSettings": {"header": {"type": "http"}}})]},
    # coverage pass 2026-12-14
    "env-not-mapping": {"env": "nope", "inbounds": [SOCKS],
                        "outbounds": [FREEDOM]},
    "env-value-not-string": {"env": {"XRAY_RAY_BUFFER_SIZE": 64},
                             "inbounds": [SOCKS],
                             "outbounds": [FREEDOM]},
    "env-ineffective-var": {"env": {"XRAY_LOCATION_CONFIG": "/x"},
                            "inbounds": [SOCKS],
                            "outbounds": [FREEDOM]},
    "geodata-outbound-undefined": {
        "geodata": {"outbound": "nope"}, "inbounds": [SOCKS],
        "outbounds": [FREEDOM]},
    "masque-without-tls": {"inbounds": [SOCKS], "outbounds": [
        {"protocol": "masque", "tag": "proxy",
         "settings": {"address": "example.com", "port": 443},
         "streamSettings": {"network": "masque",
                            "security": "none"}}]},
    "masque-with-mux": {"inbounds": [SOCKS], "outbounds": [
        {"protocol": "masque", "tag": "proxy",
         "settings": {"address": "example.com", "port": 443},
         "mux": {"enabled": True},
         "streamSettings": {"network": "masque",
                            "security": "tls"}}]},
    "masque-transport-mismatch": {"inbounds": [SOCKS], "outbounds": [{"protocol": "masque", "tag": "proxy", "settings": {"address": "example.com", "port": 443}, "streamSettings": {"method": "tcp", "security": "tls", "tlsSettings": {"serverName": "example.com"}}}]},
    "masque-path-template-invalid": {"inbounds": [SOCKS], "outbounds": [{"protocol": "masque", "tag": "proxy", "settings": {"address": "example.com", "port": 443}, "streamSettings": {"method": "masque", "security": "tls", "tlsSettings": {"serverName": "example.com", "alpn": ["h2"]}, "masqueSettings": {"path": "/masque/{host}/", "user": "u", "pass": "fake-pass-123456"}}}]},
    "masque-headers-forbidden": {"inbounds": [SOCKS], "outbounds": [{"protocol": "masque", "tag": "proxy", "settings": {"address": "example.com", "port": 443}, "streamSettings": {"method": "masque", "security": "tls", "tlsSettings": {"serverName": "example.com", "alpn": ["h2"]}, "masqueSettings": {"user": "u", "pass": "fake-pass-123456", "headers": {"Host": "example.com"}}}}]},
    "masque-host-not-authority": {"inbounds": [SOCKS], "outbounds": [{"protocol": "masque", "tag": "proxy", "settings": {"address": "example.com", "port": 443}, "streamSettings": {"method": "masque", "security": "tls", "tlsSettings": {"serverName": "example.com", "alpn": ["h2"]}, "masqueSettings": {"host": "https://example.com/x", "user": "u", "pass": "fake-pass-123456"}}}]},
    "masque-warp-with-user-pass": {"inbounds": [SOCKS], "outbounds": [{"protocol": "masque", "tag": "proxy", "settings": {"address": "example.com", "port": 443}, "streamSettings": {"method": "masque", "security": "tls", "tlsSettings": {"serverName": "example.com", "alpn": ["h2"]}, "masqueSettings": {"user": "u", "pass": "fake-pass-123456", "warp": {"privateKey": P256_PRIV, "publicKey": P256_PUB, "address": ["172.16.0.2/32"]}}}}]},
    "masque-warp-private-key-invalid": {"inbounds": [SOCKS], "outbounds": [{"protocol": "masque", "tag": "proxy", "settings": {"address": "example.com", "port": 443}, "streamSettings": {"method": "masque", "security": "tls", "tlsSettings": {"serverName": "example.com", "alpn": ["h2"]}, "masqueSettings": {"warp": {"privateKey": "not-a-key", "address": ["172.16.0.2/32"]}}}}]},
    "masque-warp-wireguard-key": {"inbounds": [SOCKS], "outbounds": [{"protocol": "masque", "tag": "proxy", "settings": {"address": "example.com", "port": 443}, "streamSettings": {"method": "masque", "security": "tls", "tlsSettings": {"serverName": "example.com", "alpn": ["h2"]}, "masqueSettings": {"warp": {"privateKey": ZERO_KEY_RAW, "address": ["172.16.0.2/32"]}}}}]},
    "masque-warp-public-key-invalid": {"inbounds": [SOCKS], "outbounds": [{"protocol": "masque", "tag": "proxy", "settings": {"address": "example.com", "port": 443}, "streamSettings": {"method": "masque", "security": "tls", "tlsSettings": {"serverName": "example.com", "alpn": ["h2"]}, "masqueSettings": {"warp": {"privateKey": P256_PRIV, "publicKey": "not-a-key", "address": ["172.16.0.2/32"]}}}}]},
    "masque-warp-public-key-ignored": {"inbounds": [SOCKS], "outbounds": [{"protocol": "masque", "tag": "proxy", "settings": {"address": "example.com", "port": 443}, "streamSettings": {"method": "masque", "security": "tls", "tlsSettings": {"serverName": "www.cloudflare.com", "alpn": ["h2"], "pinnedPeerCertSha256": "abab"}, "masqueSettings": {"warp": {"privateKey": P256_PRIV, "publicKey": P256_PUB, "address": ["172.16.0.2/32"]}}}}]},
    "masque-warp-address-shape": {"inbounds": [SOCKS], "outbounds": [{"protocol": "masque", "tag": "proxy", "settings": {"address": "example.com", "port": 443}, "streamSettings": {"method": "masque", "security": "tls", "tlsSettings": {"serverName": "example.com", "alpn": ["h2"]}, "masqueSettings": {"warp": {"privateKey": P256_PRIV, "address": ["172.16.0.0/24"]}}}}]},
    "masque-warp-ech-rejected": {"inbounds": [SOCKS], "outbounds": [{"protocol": "masque", "tag": "proxy", "settings": {"address": "example.com", "port": 443}, "streamSettings": {"method": "masque", "security": "tls", "tlsSettings": {"serverName": "consumer-masque.cloudflareclient.com", "alpn": ["h2"], "echConfigList": "fake"}, "masqueSettings": {"warp": {"privateKey": P256_PRIV, "publicKey": P256_PUB, "address": ["172.16.0.2/32"]}}}}]},
    "quic-force-brutal-up-required": {"inbounds": [SOCKS], "outbounds": [{"protocol": "vless", "tag": "proxy", "settings": {"vnext": [{"address": "192.0.2.1", "port": 443, "users": [{"id": UUID, "encryption": "none"}]}]}, "streamSettings": {"network": "xhttp", "security": "tls", "tlsSettings": {"serverName": "example.com", "alpn": ["h3"]}, "xhttpSettings": {"path": "/x"}, "finalmask": {"quicParams": {"congestion": "force-brutal"}}}}]},
    "masque-h2-quic-params-ignored": {"inbounds": [SOCKS], "outbounds": [{"protocol": "masque", "tag": "proxy", "settings": {"address": "example.com", "port": 443}, "streamSettings": {"method": "masque", "security": "tls", "tlsSettings": {"serverName": "example.com", "alpn": ["h2"]}, "masqueSettings": {"user": "u", "pass": "fake-pass-123456"}, "finalmask": {"quicParams": {"congestion": "bbr"}}}}]},
    "ech-server-keys-not-base64": {"inbounds": [SOCKS], "outbounds": [{"protocol": "trojan", "settings": {"servers": [{"address": "example.com", "port": 443, "password": "x"}]}, "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "example.com", "echServerKeys": "!!!"}}}]},
    "ech-config-list-malformed": {"inbounds": [SOCKS], "outbounds": [{"protocol": "trojan", "settings": {"servers": [{"address": "example.com", "port": 443, "password": "x"}]}, "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "example.com", "echConfigList": "!!!"}}}]},
    "certificate-not-pem": {"inbounds": [{"protocol": "trojan", "listen": "127.0.0.1", "port": 18444, "settings": {"clients": [{"password": "x"}]}, "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"certificates": [{"certificate": ["hello"], "keyFile": "k.pem"}]}}}], "outbounds": [FREEDOM]},
    "key-not-pem": {"inbounds": [{"protocol": "trojan", "listen": "127.0.0.1", "port": 18444, "settings": {"clients": [{"password": "x"}]}, "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"certificates": [{"certificateFile": "c.pem", "key": ["hello"]}]}}}], "outbounds": [FREEDOM]},
    "cert-key-type-mismatch": {"inbounds": [{"protocol": "trojan", "listen": "127.0.0.1", "port": 18444, "settings": {"clients": [{"password": "x"}]}, "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"certificates": [{"certificate": ['-----BEGIN CERTIFICATE-----', 'MEAwLAIBATALBgkqhkiG9w0BAQEwADAAMAAwFDANBgkqhkiG9w0BAQEFAAMDAAECMAsGCSqGSIb3', 'DQEBAQMDAAEC', '-----END CERTIFICATE-----'], "key": ['-----BEGIN EC PRIVATE KEY-----', 'MAkCAQECAQECAQE=', '-----END EC PRIVATE KEY-----']}]}}}], "outbounds": [FREEDOM]},
    "masque-inbound-client-fields-ignored": {"inbounds": [{"protocol": "masque", "listen": "0.0.0.0", "port": 443, "tag": "masque-in", "settings": {"users": [{"email": "u@example.com", "pass": "fake-pass-123456"}], "address": ["10.0.0.1/24"]}, "streamSettings": {"method": "masque", "security": "tls", "tlsSettings": {"certificates": [{"certificateFile": "c.pem", "keyFile": "k.pem"}]}, "masqueSettings": {"path": "/x", "user": "u"}}}], "outbounds": [FREEDOM]},
    "masque-inbound-no-users": {"inbounds": [{"protocol": "masque", "listen": "0.0.0.0", "port": 443, "tag": "masque-in", "settings": {"users": [], "address": ["10.0.0.1/24"]}, "streamSettings": {"method": "masque", "security": "tls", "tlsSettings": {"certificates": [{"certificateFile": "c.pem", "keyFile": "k.pem"}]}, "masqueSettings": {"path": "/x"}}}], "outbounds": [FREEDOM]},
    "masque-inbound-duplicate-user": {"inbounds": [{"protocol": "masque", "listen": "0.0.0.0", "port": 443, "tag": "masque-in", "settings": {"users": [{"email": "u@example.com", "pass": "fake-pass-123456"}, {"email": "U@example.com", "pass": "fake-pass-654321"}], "address": ["10.0.0.1/24"]}, "streamSettings": {"method": "masque", "security": "tls", "tlsSettings": {"certificates": [{"certificateFile": "c.pem", "keyFile": "k.pem"}]}, "masqueSettings": {"path": "/x"}}}], "outbounds": [FREEDOM]},
    "masque-inbound-address-shape": {"inbounds": [{"protocol": "masque", "listen": "0.0.0.0", "port": 443, "tag": "masque-in", "settings": {"users": [{"email": "u@example.com", "pass": "fake-pass-123456"}], "address": ["10.0.0.1/32"]}, "streamSettings": {"method": "masque", "security": "tls", "tlsSettings": {"certificates": [{"certificateFile": "c.pem", "keyFile": "k.pem"}]}, "masqueSettings": {"path": "/x"}}}], "outbounds": [FREEDOM]},
    "xdrive-non-vless": {"inbounds": [SOCKS], "outbounds": [
        {"protocol": "trojan", "tag": "proxy",
         "settings": {"servers": [{"address": "example.com",
                                   "port": 443,
                                   "password": "fake-password"}]},
         "streamSettings": {"network": "xdrive",
                            "security": "tls"}}]},
    "xdrive-reality-security": {"inbounds": [SOCKS], "outbounds": [
        {"protocol": "vless", "tag": "proxy",
         "settings": {"vnext": [{"address": "example.com",
                                 "port": 443, "users": [{
                                     "id": "11111111-2222-3333-4444-"
                                           "555555555555",
                                     "encryption": "fake-enc"}]}]},
         "streamSettings": {"network": "xdrive",
                            "security": "reality"}}]},
    "xdrive-without-encryption": {"inbounds": [SOCKS], "outbounds": [
        {"protocol": "vless", "tag": "proxy",
         "settings": {"vnext": [{"address": "example.com",
                                 "port": 443, "users": [{
                                     "id": "11111111-2222-3333-4444-"
                                           "555555555555",
                                     "encryption": "none"}]}]},
         "streamSettings": {"network": "xdrive",
                            "security": "tls"}}]},
    "hysteria-transport-mismatch": {"inbounds": [SOCKS],
        "outbounds": [{"protocol": "hysteria", "tag": "proxy",
                       "settings": {"version": 2,
                                    "address": "example.com",
                                    "port": 443},
                       "streamSettings": {"network": "tcp"}}]},
    "finalmask-mask-type-unknown": {"inbounds": [SOCKS],
        "outbounds": [vless_out(stream={
            "network": "tcp", "security": "tls",
            "finalmask": {"udp": [{"type": "bogus-mask",
                                   "settings": {}}]}})]},
    "finalmask-filter-not-last": {"inbounds": [
        {"protocol": "socks", "listen": "127.0.0.1", "port": 1080,
         "streamSettings": {"finalmask": {"tcp": [
             {"type": "filter", "settings": {}},
             {"type": "fragment", "settings": {}}]}}}],
        "outbounds": [FREEDOM]},
    "finalmask-filter-on-outbound": {"inbounds": [SOCKS],
        "outbounds": [vless_out(stream={
            "network": "tcp", "security": "tls",
            "finalmask": {"tcp": [
                {"type": "filter", "settings": {}}]}})]},
    "finalmask-fragment-last-length-zero": {"inbounds": [SOCKS],
        "outbounds": [vless_out(stream={
            "network": "tcp", "security": "tls",
            "finalmask": {"tcp": [{"type": "fragment", "settings": {
                "packets": "tlshello", "lengths": ["3-5", "0"],
                "delays": ["10-20"]}}]}})]},
    "finalmask-fragment-delay-zero-tlshello": {"inbounds": [SOCKS],
        "outbounds": [vless_out(stream={
            "network": "tcp", "security": "tls",
            "finalmask": {"tcp": [{"type": "fragment", "settings": {
                "packets": "tlshello", "lengths": ["3-5"],
                "delays": ["0"]}}]}})]},
    "finalmask-rand-packet-conflict": {"inbounds": [SOCKS],
        "outbounds": [vless_out(stream={
            "network": "tcp", "security": "tls",
            "finalmask": {"udp": [{"type": "noise", "settings": {
                "noise": [{"rand": "1-100", "packet": [1, 2]}]}}]}})]},
    "finalmask-sudoku-padding-order": {"inbounds": [SOCKS],
        "outbounds": [vless_out(stream={
            "network": "tcp", "security": "tls",
            "finalmask": {"tcp": [{"type": "sudoku", "settings": {
                "paddingMin": 100, "paddingMax": 0}}]}})]},
    "finalmask-xdns-non-mkcp": {"inbounds": [SOCKS],
        "outbounds": [vless_out(stream={
            "network": "tcp", "security": "tls",
            "finalmask": {"udp": [{"type": "xdns",
                                   "settings": {}}]}})]},
    "finalmask-xdns-https-no-tlsconfig": {"inbounds": [SOCKS],
        "outbounds": [vless_out(stream={
            "network": "kcp", "security": "tls",
            "kcpSettings": {"seed": "fake-seed-123456"},
            "finalmask": {"udp": [{"type": "xdns", "settings": {
                "resolvers": [{"addrs": [
                    "https://dns.google/dns-query"]}]}}]}})]},
    "finalmask-noise-exp-invalid": {"inbounds": [SOCKS],
        "outbounds": [vless_out(stream={
            "network": "tcp", "security": "tls",
            "finalmask": {"udp": [{"type": "noise", "settings": {
                "noise": [{"type": "exp",
                           "packet": "<bogus 3>"}]}}]}})]},
    "freedom-fragment-packets-invalid": {"inbounds": [SOCKS],
        "outbounds": [{"protocol": "freedom", "tag": "direct",
            "settings": {"fragment": {"packets": "bogus",
                "length": "100-200", "interval": "10-20"}}}]},
    "freedom-fragment-length-nonpositive": {"inbounds": [SOCKS],
        "outbounds": [{"protocol": "freedom", "tag": "direct",
            "settings": {"fragment": {"packets": "tlshello",
                "length": "0-0", "interval": "10-20"}}}]},
    "freedom-noise-packet-invalid": {"inbounds": [SOCKS],
        "outbounds": [{"protocol": "freedom", "tag": "direct",
            "settings": {"noises": [{"type": "hex",
                "packet": "zz"}]}}]},
    "happy-eyeballs-disabled": {"inbounds": [SOCKS],
        "outbounds": [{"protocol": "freedom", "tag": "direct",
            "streamSettings": {"sockopt": {
                "domainStrategy": "UseIP",
                "happyEyeballs": {"tryDelayMs": 0}}}}]},
    "happy-eyeballs-asis": {"inbounds": [SOCKS],
        "outbounds": [{"protocol": "freedom", "tag": "direct",
            "streamSettings": {"sockopt": {
                "happyEyeballs": {"tryDelayMs": 250}}}}]},
    "happy-eyeballs-dialer-proxy": {"inbounds": [SOCKS],
        "outbounds": [{"protocol": "freedom", "tag": "direct",
            "streamSettings": {"sockopt": {
                "domainStrategy": "UseIP", "dialerProxy": "proxy",
                "happyEyeballs": {"tryDelayMs": 250}}}},
            {"protocol": "freedom", "tag": "proxy"}]},
    "happy-eyeballs-target-strategy": {"inbounds": [SOCKS],
        "outbounds": [{"protocol": "freedom", "tag": "direct",
            "targetStrategy": "UseIP",
            "streamSettings": {"sockopt": {
                "domainStrategy": "UseIP",
                "happyEyeballs": {"tryDelayMs": 250}}}}]},
    "custom-sockopt-type-missing": {"inbounds": [SOCKS],
        "outbounds": [{"protocol": "freedom", "tag": "direct",
            "streamSettings": {"sockopt": {"customSockopt": [
                {"level": "6", "opt": "13", "value": "bbr"}]}}}]},
    "custom-sockopt-int-value-invalid": {"inbounds": [SOCKS],
        "outbounds": [{"protocol": "freedom", "tag": "direct",
            "streamSettings": {"sockopt": {"customSockopt": [
                {"type": "int", "level": "6", "opt": "1",
                 "value": "bbr"}]}}}]},
    "custom-sockopt-number-invalid": {"inbounds": [SOCKS],
        "outbounds": [{"protocol": "freedom", "tag": "direct",
            "streamSettings": {"sockopt": {"customSockopt": [
                {"type": "str", "level": "6", "opt": "0xd",
                 "value": "bbr"}]}}}]},
    "finalmask-mkcp-value-ignored": {"inbounds": [SOCKS],
        "outbounds": [vless_out(stream={
            "network": "tcp", "security": "tls",
            "finalmask": {"udp": [{"type": "mkcp-legacy",
                "settings": {"header": "dtls",
                             "value": "example.com"}}]}})]},
}


class CrossTest(unittest.TestCase):
    def test_every_cross_check_fires(self):
        self.assertEqual({row[0] for row in CROSS_CATALOG},
                         set(CROSS_CASES))
        for suffix, cfg in CROSS_CASES.items():
            with self.subTest(code=suffix):
                self.assertIn(f"xray/{suffix}", codes(cfg))

    def test_findings_have_beginner_text(self):
        cfg = CROSS_CASES["reality-over-ws"]
        for finding in audit_config(cfg, core="xray"):
            self.assertTrue(finding.title, finding.code)
            self.assertTrue(finding.hint, finding.code)
            self.assertTrue(finding.path, finding.code)


class SamplesTest(unittest.TestCase):
    def test_samples_zero_errors(self):
        files = sorted(SAMPLES.glob("xray-*.json"))
        self.assertGreaterEqual(len(files), 4)
        for path in files:
            with self.subTest(sample=path.name):
                cfg = json.loads(path.read_text(encoding="utf-8"))
                findings = audit_config(cfg, core="xray")
                errors = [f for f in findings
                          if f.severity is Severity.ERROR]
                self.assertEqual(errors, [])
                self.assertEqual(findings, [])

    def test_new_era_aliases_clean(self):
        cfg = {
            "log": {"logLevel": "warning"},
            "inbounds": [SOCKS],
            "outbounds": [vless_out(stream={
                "method": "raw", "security": "reality",
                "realitySettings": {
                    "serverName": "www.microsoft.com",
                    "fingerprint": "chrome", "password": ZERO_KEY_RAW,
                    "shortId": "abcd1234"}}),
                FREEDOM],
            "routing": {"rules": [
                {"network": "tcp,udp", "outboundTag": "proxy"}]},
        }
        self.assertEqual(audit_config(cfg, core="xray"), [])

    def test_sockopt_happy_eyeballs_custom_clean(self):
        # Documented-valid shape (official sockopt page example);
        # also passes the official 26.11.9 kernel check.
        cfg = {"inbounds": [SOCKS],
               "outbounds": [{"protocol": "freedom", "tag": "direct",
                   "streamSettings": {"sockopt": {
                       "domainStrategy": "UseIP",
                       "happyEyeballs": {"tryDelayMs": 250,
                           "prioritizeIPv6": False, "interleave": 1,
                           "maxConcurrentTry": 4},
                       "customSockopt": [{"system": "linux",
                           "network": "tcp", "type": "str",
                           "level": "6", "opt": "13",
                           "value": "bbr"}]}}}],
               "routing": {"rules": [
                   {"network": "tcp,udp", "outboundTag": "direct"}]}}
        self.assertEqual(audit_config(cfg, core="xray"), [])

    def test_mutations_never_crash(self):
        rng = random.Random(20261214)
        base = json.loads(
            (SAMPLES / "xray-client-split-routing.json").read_text(encoding="utf-8"))

        def mutate(node):
            if isinstance(node, dict) and node:
                key = rng.choice(list(node))
                action = rng.random()
                if action < 0.3:
                    node[key] = rng.choice(
                        [None, 0, -1, "bogus", [], {}, True, 70000])
                elif action < 0.5:
                    del node[key]
                else:
                    mutate(node[key])
            elif isinstance(node, list) and node:
                mutate(rng.choice(node))

        for _ in range(400):
            cfg = copy.deepcopy(base)
            for _ in range(rng.randint(1, 6)):
                mutate(cfg)
            findings = audit_config(cfg, core="xray")
            self.assertNotIn("config/check-failed",
                             {f.code for f in findings})


if __name__ == "__main__":
    unittest.main()
