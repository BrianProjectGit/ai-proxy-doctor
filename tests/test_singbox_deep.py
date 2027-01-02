"""Deep sing-box field checks: one triggering config per definition.

Every code in field_defs.DEFS must have a case here that makes it fire
with the defined severity, a non-empty path and beginner text in both
English and Simplified Chinese.
"""
import json
import unittest
from pathlib import Path

from ai_proxy_doctor import Severity, audit_config
from ai_proxy_doctor.field_defs import BY_CODE, DEFS
from ai_proxy_doctor.present import EXAMPLES, TITLES, ZH

SAMPLES = Path(__file__).resolve().parent.parent / "examples" / "samples"
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
KEY = "A" * 43  # 32 zero bytes, base64url
TLS = {"enabled": True, "server_name": "example.com"}


def O(**kw):
    return {"outbounds": [dict(tag="o", **kw)]}


def I(**kw):
    base = {"tag": "i", "listen": "127.0.0.1", "listen_port": 2080}
    base.update(kw)
    return {"inbounds": [base]}


def SRV(**kw):
    return {"dns": {"servers": [dict(tag="d", **kw)], "final": "d"}}


def DRULE(**kw):
    return {"dns": {"servers": [{"type": "local", "tag": "d"}],
                    "rules": [kw], "final": "d"}}


def RRULE(**kw):
    return {"outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"rules": [kw], "final": "direct"}}


def RSET(**kw):
    return {"outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"rules": [{"rule_set": ["rs"],
                                 "outbound": "direct"}],
                      "rule_set": [dict(tag="rs", **kw)],
                      "final": "direct"}}


def EP(**kw):
    return {"endpoints": [dict(tag="e", **kw)]}


def SVC(**kw):
    base = {"tag": "s", "listen": "127.0.0.1", "listen_port": 9091}
    base.update(kw)
    return {"services": [base]}


def OTLS(tls, **kw):
    return O(type="trojan", server="example.com", server_port=443,
             password="pw", tls=tls, **kw)


def ITLS(tls, **kw):
    return I(type="trojan", users=[{"name": "u", "password": "pw"}],
             tls=tls, **kw)


def WG(**kw):
    base = {"type": "wireguard", "address": ["10.0.0.2/32"],
            "private_key": KEY,
            "peers": [{"public_key": KEY, "allowed_ips": ["0.0.0.0/0"],
                       "address": "example.com", "port": 51820}]}
    base.update(kw)
    return EP(**base)


CASES = {
    # config shape / unknown types
    "config/unknown-top-level-key": {"outboundz": []},
    "config/unknown-nested-key": {"dns": {"bogus_nested": 1}},
    "config/section-not-list": {"outbounds": {}},
    "config/section-not-object": {"dns": []},
    "config/item-not-object": {"outbounds": ["x"]},
    "inbound/unknown-type": I(type="bogus"),
    "outbound/unknown-type": O(type="bogus"),
    "endpoint/unknown-type": EP(type="bogus"),
    "dns/unknown-server-type": SRV(type="bogus"),
    "service/unknown-type": SVC(type="bogus"),
    "inbound/beta-only-type": I(type="tailcat"),
    "outbound/beta-only-type": O(type="tailcat"),
    "endpoint/beta-only-type": EP(type="ikev2-client"),
    "dns/beta-only-type": SRV(type="ikev2"),
    "outbound/dns-outbound-removed": O(type="dns"),
    "schema/field-type-invalid": {"certificate": {"store": 123}},
    "schema/field-enum-unknown": {"certificate": {"store": "bogus"}},
    # outbounds
    "outbound/server-required": O(type="trojan", server_port=443,
                                  password="pw", tls=TLS),
    "outbound/server-port-required": O(type="trojan", server="example.com",
                                       password="pw", tls=TLS),
    "outbound/server-port-invalid": O(type="trojan", server="example.com",
                                      server_port=99999, password="pw",
                                      tls=TLS),
    "outbound/password-required": O(type="trojan", server="example.com",
                                    server_port=443, tls=TLS),
    "outbound/shadowsocks-method-required": O(
        type="shadowsocks", server="example.com", server_port=8388,
        password="pw"),
    "outbound/shadowsocks-method-unknown": O(
        type="shadowsocks", server="example.com", server_port=8388,
        method="bogus", password="pw"),
    "outbound/shadowsocks-method-legacy": O(
        type="shadowsocks", server="example.com", server_port=8388,
        method="aes-256-cfb", password="pw"),
    "outbound/shadowsocks-method-none": O(
        type="shadowsocks", server="example.com", server_port=8388,
        method="none", password="pw"),
    "outbound/shadowsocks-plugin-unknown": O(
        type="shadowsocks", server="example.com", server_port=8388,
        method="aes-256-gcm", password="pw", plugin="bogus"),
    "outbound/plugin-opts-without-plugin": O(
        type="shadowsocks", server="example.com", server_port=8388,
        method="aes-256-gcm", password="pw", plugin_opts="obfs=http"),
    "outbound/vmess-security-unknown": O(
        type="vmess", server="example.com", server_port=443, uuid=UUID,
        security="bogus"),
    "outbound/vmess-security-none": O(
        type="vmess", server="example.com", server_port=443, uuid=UUID,
        security="none"),
    "outbound/vmess-alter-id-legacy": O(
        type="vmess", server="example.com", server_port=443, uuid=UUID,
        alter_id=64),
    "outbound/vless-flow-unknown": O(
        type="vless", server="example.com", server_port=443, uuid=UUID,
        flow="bogus", tls=TLS),
    "outbound/vless-flow-without-tls": O(
        type="vless", server="example.com", server_port=443, uuid=UUID,
        flow="xtls-rprx-vision"),
    "outbound/vless-flow-with-transport": O(
        type="vless", server="example.com", server_port=443, uuid=UUID,
        flow="xtls-rprx-vision", tls=TLS,
        transport={"type": "ws", "path": "/ws"}),
    "outbound/packet-encoding-unknown": O(
        type="vless", server="example.com", server_port=443, uuid=UUID,
        packet_encoding="bogus"),
    "outbound/network-unknown": O(type="socks", server="example.com",
                                  server_port=1080, network="bogus"),
    "outbound/socks-version-unknown": O(type="socks", server="example.com",
                                        server_port=1080, version="6"),
    "outbound/auth-incomplete": O(type="socks", server="example.com",
                                  server_port=1080, username="u"),
    "outbound/http-path-invalid": O(type="http", server="example.com",
                                    server_port=8080, path="proxy"),
    "outbound/http-version-unknown": O(type="http", server="example.com",
                                       server_port=8080, version=9),
    "outbound/tls-required": O(type="trojan", server="example.com",
                               server_port=443, password="pw"),
    "outbound/hysteria-bandwidth-required": O(
        type="hysteria", server="example.com", server_port=443, tls=TLS),
    "outbound/hysteria-bandwidth-invalid": O(
        type="hysteria", server="example.com", server_port=443, tls=TLS,
        up="fast", down="100 Mbps"),
    "outbound/hysteria-auth-conflict": O(
        type="hysteria", server="example.com", server_port=443, tls=TLS,
        up_mbps=10, down_mbps=10, auth="a", auth_str="b"),
    "outbound/hysteria-recv-window-deprecated": O(
        type="hysteria", server="example.com", server_port=443, tls=TLS,
        up_mbps=10, down_mbps=10, recv_window=1024),
    "outbound/hysteria-mtu-discovery-deprecated": O(
        type="hysteria", server="example.com", server_port=443, tls=TLS,
        up_mbps=10, down_mbps=10, disable_mtu_discovery=True),
    "outbound/hysteria2-obfs-type-unknown": O(
        type="hysteria2", server="example.com", server_port=443,
        password="pw", tls=TLS, obfs={"type": "bogus", "password": "x"}),
    "outbound/hysteria2-obfs-password-required": O(
        type="hysteria2", server="example.com", server_port=443,
        password="pw", tls=TLS, obfs={"type": "salamander"}),
    "outbound/hysteria2-bandwidth-invalid": O(
        type="hysteria2", server="example.com", server_port=443,
        password="pw", tls=TLS, up_mbps=-1, down_mbps=10),
    "outbound/hysteria2-bandwidth-one-sided": O(
        type="hysteria2", server="example.com", server_port=443,
        password="pw", tls=TLS, up_mbps=10),
    "outbound/server-ports-invalid": O(
        type="hysteria2", server="example.com", password="pw", tls=TLS,
        server_ports=["9000:8000"]),
    "outbound/server-port-and-ports": O(
        type="hysteria2", server="example.com", server_port=443,
        password="pw", tls=TLS, server_ports=["8000:9000"]),
    "outbound/hop-interval-invalid": O(
        type="hysteria2", server="example.com", password="pw", tls=TLS,
        server_ports=["8000:9000"], hop_interval="soon"),
    "outbound/hop-interval-without-ports": O(
        type="hysteria2", server="example.com", server_port=443,
        password="pw", tls=TLS, hop_interval="30s"),
    "outbound/tuic-congestion-unknown": O(
        type="tuic", server="example.com", server_port=443, uuid=UUID,
        password="pw", tls=TLS, congestion_control="bogus"),
    "outbound/tuic-udp-relay-mode-unknown": O(
        type="tuic", server="example.com", server_port=443, uuid=UUID,
        password="pw", tls=TLS, udp_relay_mode="bogus"),
    "outbound/tuic-udp-over-stream-conflict": O(
        type="tuic", server="example.com", server_port=443, uuid=UUID,
        password="pw", tls=TLS, udp_relay_mode="native",
        udp_over_stream=True),
    "outbound/tuic-zero-rtt": O(
        type="tuic", server="example.com", server_port=443, uuid=UUID,
        password="pw", tls=TLS, zero_rtt_handshake=True),
    "outbound/tuic-heartbeat-invalid": O(
        type="tuic", server="example.com", server_port=443, uuid=UUID,
        password="pw", tls=TLS, heartbeat="often"),
    "outbound/shadowtls-version-unknown": O(
        type="shadowtls", server="example.com", server_port=443, version=9,
        password="pw", tls=TLS),
    "outbound/shadowtls-v1-password": O(
        type="shadowtls", server="example.com", server_port=443, version=1,
        password="pw", tls=TLS),
    "outbound/ssh-host-key-missing": O(type="ssh", server="example.com",
                                       server_port=22, user="root"),
    "outbound/ssh-key-conflict": O(
        type="ssh", server="example.com", server_port=22, user="root",
        host_key=["ssh-ed25519 AAAA"], private_key="k",
        private_key_path="id_ed25519"),
    "outbound/tor-data-directory-missing": O(type="tor"),
    "outbound/direct-override-invalid": O(type="direct",
                                          override_address="example.com"),
    "outbound/wireguard-outbound-deprecated": O(
        type="wireguard", server="example.com", server_port=51820),
    "outbound/block-dns-outbound-deprecated": O(type="block"),
    "outbound/naive-quic-congestion-unknown": O(
        type="naive", server="example.com", server_port=443,
        username="u", password="pw", tls=TLS,
        quic_congestion_control="bogus"),
    "outbound/naive-insecure-concurrency": O(
        type="naive", server="example.com", server_port=443,
        username="u", password="pw", tls=TLS, insecure_concurrency=4),
    "outbound/urltest-url-invalid": {
        "outbounds": [{"type": "urltest", "tag": "auto",
                       "outbounds": ["a", "b"], "url": "example.com"},
                      {"type": "direct", "tag": "a"},
                      {"type": "direct", "tag": "b"}]},
    "outbound/urltest-tolerance-invalid": {
        "outbounds": [{"type": "urltest", "tag": "auto",
                       "outbounds": ["a", "b"], "tolerance": -1},
                      {"type": "direct", "tag": "a"},
                      {"type": "direct", "tag": "b"}]},
    "outbound/urltest-interval-invalid": {
        "outbounds": [{"type": "urltest", "tag": "auto",
                       "outbounds": ["a", "b"], "interval": "often"},
                      {"type": "direct", "tag": "a"},
                      {"type": "direct", "tag": "b"}]},
    "outbound/group-single-member": {
        "outbounds": [{"type": "selector", "tag": "s", "outbounds": ["a"]},
                      {"type": "direct", "tag": "a"}]},
    "outbound/group-self-reference": {
        "outbounds": [{"type": "selector", "tag": "s",
                       "outbounds": ["s", "a"]},
                      {"type": "direct", "tag": "a"}]},
    "outbound/group-cycle": {
        "outbounds": [{"type": "selector", "tag": "s1",
                       "outbounds": ["s2", "a"]},
                      {"type": "selector", "tag": "s2",
                       "outbounds": ["s1", "a"]},
                      {"type": "direct", "tag": "a"}]},
}

CASES.update({
    # inbounds
    "inbound/listen-port-invalid": I(type="mixed", listen_port=99999),
    "inbound/listen-port-missing": {"inbounds": [
        {"type": "mixed", "tag": "i", "listen": "127.0.0.1"}]},
    "inbound/listen-address-invalid": I(type="mixed", listen="localhost"),
    "inbound/listen-port-conflict": {"inbounds": [
        {"type": "mixed", "tag": "a", "listen": "127.0.0.1",
         "listen_port": 2080},
        {"type": "socks", "tag": "b", "listen": "127.0.0.1",
         "listen_port": 2080}]},
    "inbound/users-empty": I(type="trojan", users=[], tls=TLS),
    "inbound/user-credential-missing": I(
        type="trojan", users=[{"name": "u"}], tls=TLS),
    "inbound/user-uuid-malformed": I(
        type="vless", users=[{"name": "u", "uuid": "not-a-uuid"}]),
    "inbound/duplicate-username": I(
        type="trojan", tls=TLS,
        users=[{"name": "u", "password": "a"},
               {"name": "u", "password": "b"}]),
    "inbound/tls-required": I(type="trojan",
                              users=[{"name": "u", "password": "pw"}]),
    "inbound/shadowsocks-method-required": I(type="shadowsocks",
                                             password="pw"),
    "inbound/shadowsocks-no-password": I(type="shadowsocks",
                                         method="aes-256-gcm"),
    "inbound/managed-method": I(type="shadowsocks", method="aes-256-gcm",
                                password="pw", managed=True),
    "inbound/direct-override-invalid": I(type="direct",
                                         override_port=99999),
    "inbound/network-unknown": I(type="direct", network="bogus"),
    "inbound/tun-stack-unknown": {"inbounds": [
        {"type": "tun", "tag": "tun", "address": ["172.19.0.1/30"],
         "auto_route": True, "stack": "bogus"}]},
    "inbound/tun-address-invalid": {"inbounds": [
        {"type": "tun", "tag": "tun", "address": ["not-a-cidr"],
         "auto_route": True}]},
    "inbound/tun-route-address-invalid": {"inbounds": [
        {"type": "tun", "tag": "tun", "address": ["172.19.0.1/30"],
         "auto_route": True, "route_address": ["bogus"]}]},
    "inbound/tun-route-exclude-invalid": {"inbounds": [
        {"type": "tun", "tag": "tun", "address": ["172.19.0.1/30"],
         "auto_route": True, "route_exclude_address": ["bogus"]}]},
    "inbound/tun-loopback-invalid": {"inbounds": [
        {"type": "tun", "tag": "tun", "address": ["172.19.0.1/30"],
         "auto_route": True, "loopback_address": ["example.com"]}]},
    "inbound/tun-strict-without-auto-route": {"inbounds": [
        {"type": "tun", "tag": "tun", "address": ["172.19.0.1/30"],
         "strict_route": True}]},
    "inbound/tun-route-address-without-auto-route": {"inbounds": [
        {"type": "tun", "tag": "tun", "address": ["172.19.0.1/30"],
         "route_address": ["0.0.0.0/0"]}]},
    "inbound/tun-inet-address-deprecated": {"inbounds": [
        {"type": "tun", "tag": "tun", "inet4_address": "172.19.0.1/30",
         "auto_route": True}]},
    "inbound/tun-mac-invalid": {"inbounds": [
        {"type": "tun", "tag": "tun", "address": ["172.19.0.1/30"],
         "auto_route": True, "include_mac_address": ["bogus"]}]},
    "inbound/shadowtls-handshake-missing": I(
        type="shadowtls", version=3, tls=TLS,
        users=[{"name": "u", "password": "pw"}], detour="i"),
    "inbound/shadowtls-detour-missing": I(
        type="shadowtls", version=3, tls=TLS,
        users=[{"name": "u", "password": "pw"}],
        handshake={"server": "example.com", "server_port": 443}),
    "inbound/hysteria2-obfs-type-unknown": I(
        type="hysteria2", tls=TLS,
        users=[{"name": "u", "password": "pw"}],
        obfs={"type": "bogus", "password": "x"}),
    "inbound/hysteria2-obfs-password-required": I(
        type="hysteria2", tls=TLS,
        users=[{"name": "u", "password": "pw"}],
        obfs={"type": "salamander"}),
    "inbound/hysteria-bandwidth-required": I(
        type="hysteria", tls=TLS, users=[{"auth_str": "x"}]),
    "inbound/hysteria-bandwidth-invalid": I(
        type="hysteria", tls=TLS, users=[{"auth_str": "x"}],
        up="fast", down="100 Mbps"),
    "inbound/hysteria2-bandwidth-invalid": I(
        type="hysteria2", tls=TLS,
        users=[{"name": "u", "password": "pw"}], up_mbps="100"),
    "inbound/hysteria2-masquerade-invalid": I(
        type="hysteria2", tls=TLS,
        users=[{"name": "u", "password": "pw"}], masquerade="example.com"),
    "inbound/anytls-padding-scheme-invalid": I(
        type="anytls", tls=TLS, users=[{"name": "u", "password": "pw"}],
        padding_scheme=["bogus line"]),
    "inbound/tuic-congestion-unknown": I(
        type="tuic", tls=TLS, users=[{"name": "u", "uuid": UUID,
                                      "password": "pw"}],
        congestion_control="bogus"),
    "inbound/tuic-zero-rtt": I(
        type="tuic", tls=TLS, users=[{"name": "u", "uuid": UUID,
                                      "password": "pw"}],
        zero_rtt_handshake=True),
    "inbound/auth-timeout-invalid": I(
        type="tuic", tls=TLS, users=[{"name": "u", "uuid": UUID,
                                      "password": "pw"}],
        auth_timeout="soon"),
    "inbound/naive-quic-congestion-unknown": I(
        type="naive", tls=TLS,
        users=[{"username": "u", "password": "pw"}],
        quic_congestion_control="bogus"),
    "inbound/legacy-sniff-fields": I(type="mixed", sniff=True),
    "inbound/detour-undefined": I(type="mixed", detour="ghost"),
    "inbound/udp-timeout-invalid": I(type="mixed", udp_timeout="ages"),
    "inbound/tcp-keep-alive-conflict": I(
        type="mixed", disable_tcp_keep_alive=True, tcp_keep_alive="5m"),
    "inbound/tcp-keep-alive-invalid": I(type="mixed",
                                        tcp_keep_alive="ages"),
    "inbound/set-system-proxy": I(type="mixed", set_system_proxy=True),
    # TLS
    "tls/min-version-unknown": OTLS(dict(TLS, min_version="2.0")),
    "tls/max-version-unknown": OTLS(dict(TLS, max_version="2.0")),
    "tls/version-range-inverted": OTLS(dict(TLS, min_version="1.3",
                                            max_version="1.2")),
    "tls/old-version": OTLS(dict(TLS, min_version="1.0")),
    "tls/cipher-suite-unknown": OTLS(dict(TLS, cipher_suites=["BOGUS"])),
    "tls/curve-preference-unknown": OTLS(dict(TLS,
                                              curve_preferences=["P999"])),
    "tls/alpn-duplicate": OTLS(dict(TLS, alpn=["h2", "h2"])),
    "tls/alpn-empty": OTLS(dict(TLS, alpn=[""])),
    "tls/disable-sni-with-server-name": OTLS(dict(TLS, disable_sni=True)),
    "tls/server-name-is-ip": OTLS({"enabled": True,
                                   "server_name": "1.2.3.4"}),
    "tls/server-name-not-hostname": OTLS(
        {"enabled": True, "server_name": "https://example.com"}),
    "tls/certificate-conflict": ITLS(dict(TLS, certificate=["-----BEGIN"],
                                          certificate_path="cert.pem",
                                          key_path="key.pem")),
    "tls/key-conflict": ITLS(dict(TLS, certificate_path="cert.pem",
                                  key=["-----BEGIN"], key_path="key.pem")),
    "tls/cert-without-key": ITLS(dict(TLS, certificate_path="cert.pem")),
    "tls/key-without-cert": ITLS(dict(TLS, key_path="key.pem")),
    "tls/client-cert-conflict": OTLS(dict(
        TLS, client_certificate=["-----BEGIN"],
        client_certificate_path="c.pem", client_key_path="k.pem")),
    "tls/client-cert-without-key": OTLS(dict(
        TLS, client_certificate_path="c.pem")),
    "tls/utls-fingerprint-unknown": OTLS(dict(
        TLS, utls={"enabled": True, "fingerprint": "bogus"})),
    "tls/utls-fingerprint-without-enabled": OTLS(dict(
        TLS, utls={"fingerprint": "chrome"})),
    "tls/certificate-not-pem": ITLS(dict(
        TLS, certificate="hello", key_path="key.pem")),
    "tls/key-not-pem": ITLS(dict(
        TLS, certificate_path="cert.pem", key="hello")),
    "tls/cert-key-type-mismatch": ITLS(dict(
        TLS, certificate='-----BEGIN CERTIFICATE-----\nMEAwLAIBATALBgkqhkiG9w0BAQEwADAAMAAwFDANBgkqhkiG9w0BAQEFAAMDAAECMAsGCSqGSIb3\nDQEBAQMDAAEC\n-----END CERTIFICATE-----\n', key='-----BEGIN EC PRIVATE KEY-----\nMAkCAQECAQECAQE=\n-----END EC PRIVATE KEY-----\n')),
    "tls/key-field-wrong-side": OTLS(dict(TLS, key_path="k.pem")),
    "inbound/field-wrong-side": I(
        type="vless", uuid=UUID, users=[{"uuid": UUID}]),
    "outbound/field-wrong-side": O(
        type="vless", server="example.com", server_port=443,
        uuid=UUID, users=[{"uuid": UUID}]),
    "tls/field-wrong-side": ITLS(dict(
        TLS, certificate_path="cert.pem", key_path="key.pem",
        disable_sni=True)),
    "tls/reality-field-wrong-side": OTLS(dict(
        TLS, reality={"enabled": True, "private_key": KEY,
                      "public_key": KEY, "short_id": "0123"})),
    "tls/ech-no-config": OTLS(dict(TLS, ech={"enabled": True})),
    "tls/ech-config-not-pem": OTLS(dict(
        TLS, ech={"enabled": True, "config": "AAAA"})),
    "tls/ech-key-not-pem": ITLS(dict(
        TLS, certificate_path="cert.pem", key_path="key.pem",
        ech={"enabled": True, "key": "AAAA"})),
    "tls/ech-key-required": ITLS(dict(
        TLS, certificate_path="cert.pem", key_path="key.pem",
        ech={"enabled": True})),
    "tls/ech-field-wrong-side": OTLS(dict(
        TLS, ech={"enabled": True, "key_path": "ech.key"})),
    "tls/ech-config-conflict": OTLS(dict(
        TLS, ech={"enabled": True,
                  "config": ["-----BEGIN ECH CONFIGS-----", "AAAA",
                             "-----END ECH CONFIGS-----"],
                  "config_path": "ech.pem"})),
    "tls/ech-key-conflict": ITLS(dict(
        TLS, certificate_path="cert.pem", key_path="key.pem",
        ech={"enabled": True,
                  "key": ["-----BEGIN ECH KEYS-----", "AAAA",
                          "-----END ECH KEYS-----"],
                  "key_path": "ech.key"})),
    "tls/reality-public-key-required": OTLS(dict(
        TLS, reality={"enabled": True, "short_id": "0123"})),
    "tls/reality-public-key-malformed": OTLS(dict(
        TLS, reality={"enabled": True, "public_key": "short",
                      "short_id": "0123"})),
    "tls/reality-short-id-malformed": OTLS(dict(
        TLS, reality={"enabled": True, "public_key": KEY,
                      "short_id": "xyz!"})),
    "tls/reality-handshake-missing": ITLS(dict(
        TLS, reality={"enabled": True, "private_key": KEY,
                      "short_id": ["0123"]})),
    "tls/reality-handshake-port-invalid": ITLS(dict(
        TLS, reality={"enabled": True, "private_key": KEY,
                      "short_id": ["0123"],
                      "handshake": {"server": "example.com",
                                    "server_port": 99999}})),
    "tls/reality-private-key-required": ITLS(dict(
        TLS, reality={"enabled": True, "short_id": ["0123"],
                      "handshake": {"server": "example.com",
                                    "server_port": 443}})),
    "tls/reality-private-key-malformed": ITLS(dict(
        TLS, reality={"enabled": True, "private_key": "short",
                      "short_id": ["0123"],
                      "handshake": {"server": "example.com",
                                    "server_port": 443}})),
    "tls/reality-no-short-id": ITLS(dict(
        TLS, reality={"enabled": True, "private_key": KEY,
                      "handshake": {"server": "example.com",
                                    "server_port": 443}})),
    "tls/reality-max-time-difference-invalid": OTLS(dict(
        TLS, reality={"enabled": True, "public_key": KEY,
                      "short_id": "0123",
                      "max_time_difference": "ages"})),
    "tls/acme-inline-deprecated": ITLS(dict(
        TLS, acme={"domain": ["example.com"], "email": "a@example.com"})),
    "tls/certificate-provider-undefined": ITLS(dict(
        TLS, certificate_provider="ghost")),
    "tls/engine-unknown": OTLS(dict(TLS, engine="bogus")),
    "tls/fragment-conflict": OTLS(dict(TLS, fragment=True,
                                       record_fragment=True)),
    "tls/handshake-timeout-invalid": OTLS(dict(TLS,
                                               handshake_timeout="ages")),
    "tls/disabled-with-fields": OTLS({"server_name": "example.com"}),
    "tls/certificate-pin-malformed": OTLS(dict(
        TLS, certificate_public_key_sha256=["not-a-pin"])),
    "tls/certificate-pin-length": OTLS(dict(
        TLS, certificate_public_key_sha256=["aGVsbG8="])),
    # transport / multiplex / quic
    "transport/type-unknown": O(
        type="vmess", server="example.com", server_port=443, uuid=UUID,
        tls=TLS, transport={"type": "bogus"}),
    "transport/path-invalid": O(
        type="vmess", server="example.com", server_port=443, uuid=UUID,
        tls=TLS, transport={"type": "ws", "path": "ws"}),
    "transport/ws-early-data-invalid": O(
        type="vmess", server="example.com", server_port=443, uuid=UUID,
        tls=TLS, transport={"type": "ws", "path": "/ws",
                            "max_early_data": -1}),
    "transport/ws-early-data-header-without-data": O(
        type="vmess", server="example.com", server_port=443, uuid=UUID,
        tls=TLS, transport={"type": "ws", "path": "/ws",
                            "early_data_header_name":
                            "Sec-WebSocket-Protocol"}),
    "transport/timeout-invalid": O(
        type="vmess", server="example.com", server_port=443, uuid=UUID,
        tls=TLS, transport={"type": "grpc", "service_name": "x",
                            "idle_timeout": "ages"}),
    "transport/quic-without-tls": O(
        type="vmess", server="example.com", server_port=443, uuid=UUID,
        transport={"type": "quic"}),
    "transport/plaintext": O(
        type="vmess", server="example.com", server_port=80, uuid=UUID,
        transport={"type": "ws", "path": "/ws"}),
    "transport/incompatible-outbound": O(
        type="socks", server="example.com", server_port=1080,
        transport={"type": "ws", "path": "/ws"}),
    "transport/headers-invalid": O(
        type="vmess", server="example.com", server_port=443, uuid=UUID,
        tls=TLS, transport={"type": "ws", "path": "/ws",
                            "headers": {"Host": {"nested": 1}}}),
    "transport/host-not-hostname": O(
        type="vmess", server="example.com", server_port=443, uuid=UUID,
        tls=TLS, transport={"type": "ws", "path": "/ws",
                            "headers": {
                                "Host": "https://example.com/path"}}),
    "transport/path-escape-invalid": O(
        type="vmess", server="example.com", server_port=443, uuid=UUID,
        tls=TLS, transport={"type": "ws", "path": "/ws%zz"}),
    "transport/method-invalid": O(
        type="vmess", server="example.com", server_port=443, uuid=UUID,
        tls=TLS, transport={"type": "http", "path": "/h",
                            "method": "GE T"}),
    "transport/header-name-invalid": O(
        type="vmess", server="example.com", server_port=443, uuid=UUID,
        tls=TLS, transport={"type": "ws", "path": "/ws",
                            "headers": {"Bad Header": "v"}}),
    "transport/header-value-invalid": O(
        type="vmess", server="example.com", server_port=443, uuid=UUID,
        tls=TLS, transport={"type": "ws", "path": "/ws",
                            "headers": {"X-Test": "a\nb"}}),
    "multiplex/protocol-unknown": OTLS(TLS, multiplex={
        "enabled": True, "protocol": "bogus"}),
    "multiplex/streams-invalid": OTLS(TLS, multiplex={
        "enabled": True, "max_streams": 0}),
    "multiplex/max-streams-conflict": OTLS(TLS, multiplex={
        "enabled": True, "max_streams": 8, "max_connections": 2}),
    "multiplex/disabled-with-fields": OTLS(TLS, multiplex={
        "protocol": "smux"}),
    "multiplex/brutal-bandwidth-invalid": OTLS(TLS, multiplex={
        "enabled": True, "brutal": {"enabled": True, "up_mbps": 0,
                                    "down_mbps": 10}}),
    "multiplex/udp-over-tcp-conflict": O(
        type="shadowsocks", server="example.com", server_port=8388,
        method="aes-256-gcm", password="pw",
        multiplex={"enabled": True},
        udp_over_tcp={"enabled": True, "version": 2}),
    "quic/idle-timeout-invalid": O(
        type="hysteria2", server="example.com", server_port=443,
        password="pw", tls=dict(TLS, alpn=["h3"]), idle_timeout="ages"),
    "quic/window-invalid": O(
        type="hysteria2", server="example.com", server_port=443,
        password="pw", tls=dict(TLS, alpn=["h3"]),
        stream_receive_window="huge"),
    "quic/max-streams-invalid": O(
        type="tuic", server="example.com", server_port=443, uuid=UUID,
        password="pw", tls=dict(TLS, alpn=["h3"]),
        max_concurrent_streams=0),
    "quic/initial-packet-size-invalid": O(
        type="hysteria2", server="example.com", server_port=443,
        password="pw", tls=dict(TLS, alpn=["h3"]),
        initial_packet_size=500),
    "quic/alpn-no-h3": O(
        type="hysteria2", server="example.com", server_port=443,
        password="pw", tls=dict(TLS, alpn=["h2"])),
    "udp-over-tcp/version-invalid": O(
        type="shadowsocks", server="example.com", server_port=8388,
        method="aes-256-gcm", password="pw",
        udp_over_tcp={"enabled": True, "version": 9}),
    # dial
    "dial/detour-undefined": O(type="direct", detour="ghost"),
    "dial/detour-self": O(type="direct", detour="o"),
    "dial/bind-address-invalid": O(type="direct",
                                   inet4_bind_address="example.com"),
    "dial/routing-mark-invalid": O(type="direct", routing_mark=-1),
    "dial/connect-timeout-invalid": O(type="direct",
                                      connect_timeout="ages"),
    "dial/connect-timeout-absurd": O(type="direct",
                                     connect_timeout="10m"),
    "dial/domain-strategy-deprecated": O(type="direct",
                                         domain_strategy="prefer_ipv4"),
    "dial/domain-strategy-unknown": O(type="direct",
                                      domain_strategy="bogus"),
    "dial/domain-resolver-undefined": O(type="direct",
                                        domain_resolver="ghost"),
    "dial/domain-resolver-strategy-unknown": {
        "dns": {"servers": [{"type": "local", "tag": "d"}],
                "final": "d"},
        "outbounds": [{"type": "direct", "tag": "o",
                       "domain_resolver": {"server": "d",
                                           "strategy": "bogus"}}]},
    "dial/network-strategy-unknown": O(type="direct",
                                       network_strategy="bogus"),
    "dial/network-type-unknown": O(type="direct",
                                   network_type=["bogus"]),
    "dial/fallback-delay-invalid": O(type="direct",
                                     fallback_delay="ages"),
    "dial/bind-address-no-port-without-bind": O(
        type="direct", bind_address_no_port=True),
    "dial/tcp-fast-open-and-multi-path": O(type="direct",
                                           tcp_fast_open=True,
                                           tcp_multi_path=True),
})

CASES.update({
    # DNS
    "dns/server-address-required": SRV(type="https"),
    "dns/server-field-wrong-type": SRV(
        type="https", server="1.1.1.1",
        inet4_range="198.18.0.0/15"),
    "endpoint/field-wrong-type": EP(
        type="tailscale", state_directory="/tmp/x",
        private_key="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
    "service/field-wrong-type": SVC(
        type="oom-killer", listen="127.0.0.1", listen_port=9090),
    "dns/https-path-invalid": SRV(type="https", server="1.1.1.1",
                                  path="dns-query"),
    "dns/https-path-escape-invalid": SRV(
        type="https", server="1.1.1.1", path="/dns%zz"),
    "dns/headers-invalid": SRV(type="https", server="1.1.1.1",
                               headers={"X": {"nested": 1}}),
    "dns/server-strategy-unknown": SRV(type="https", server="1.1.1.1",
                                       strategy="bogus"),
    "dns/legacy-address-scheme-unknown": SRV(address="bogus://1.1.1.1"),
    "dns/legacy-address-format": SRV(address="https://1.1.1.1/dns-query"),
    "dns/legacy-server-format-removed": SRV(
        address="https://1.1.1.1/dns-query"),
    "dns/legacy-fakeip-options-removed": {
        "dns": {"servers": [{"type": "local", "tag": "d"}],
                "final": "d",
                "fakeip": {"enabled": True,
                           "inet4_range": "198.18.0.0/15"}}},
    "dns/type-and-address": SRV(type="https", server="1.1.1.1",
                                address="https://1.1.1.1/dns-query"),
    "fakeip/range-too-small": SRV(type="fakeip",
                                  inet4_range="198.18.0.0/30"),
    "fakeip/range-host-bits": SRV(type="fakeip",
                                  inet4_range="198.18.0.1/15"),
    "fakeip/range-family-mismatch": SRV(type="fakeip",
                                        inet4_range="fc00::/18"),
    "fakeip/range-invalid": SRV(type="fakeip", inet4_range="bogus"),
    "dns/invalid-cidr": DRULE(ip_cidr=["1.2.3.0/255.255.255.0"]),
    "dns/tailscale-endpoint-required": SRV(type="tailscale"),
    "dns/tailscale-endpoint-undefined": SRV(type="tailscale",
                                            endpoint="ghost"),
    "dns/resolved-service-undefined": SRV(type="resolved",
                                          service="ghost"),
    "dns/timeout-invalid": SRV(type="https", server="1.1.1.1",
                               timeout="ages"),
    "dns/reverse-mapping-without-fakeip": {
        "dns": {"servers": [{"type": "local", "tag": "d"}],
                "final": "d", "reverse_mapping": True}},
    "dns/independent-cache-deprecated": {
        "dns": {"servers": [{"type": "local", "tag": "d"}],
                "final": "d", "independent_cache": True}},
    "dns/rule-action-unknown": DRULE(action="bogus"),
    "dns/rule-route-no-server": DRULE(action="route"),
    "dns/reject-method-unknown": DRULE(action="reject", method="bogus"),
    "dns/query-type-unknown": DRULE(query_type=["BOGUS"], server="d"),
    "dns/rule-ip-version-invalid": DRULE(ip_version=5, server="d"),
    "dns/domain-regex-invalid": DRULE(domain_regex=["(["],
                                      server="d"),
    "dns/port-invalid": DRULE(port=[99999], server="d"),
    "dns/port-range-invalid": DRULE(port_range=["9000:8000"],
                                    server="d"),
    "dns/rule-network-unknown": DRULE(network="bogus", server="d"),
    "dns/rule-inbound-undefined": DRULE(inbound=["ghost"], server="d"),
    "dns/rule-outbound-undefined": DRULE(outbound=["ghost"], server="d"),
    "dns/rule-server-on-reject": DRULE(action="reject", server="d"),
    # route rules
    "route/rule-action-unknown": RRULE(action="bogus"),
    "route/rule-route-no-outbound": RRULE(action="route"),
    "route/reject-method-unknown": RRULE(action="reject",
                                         method="bogus"),
    "route/reject-no-drop-conflict": RRULE(action="reject",
                                           method="drop", no_drop=True),
    "route/sniffer-unknown": RRULE(action="sniff", sniffer=["bogus"]),
    "route/sniff-timeout-invalid": RRULE(action="sniff", timeout="ages"),
    "route/sniff-timeout-absurd": RRULE(action="sniff", timeout="30s"),
    "route/resolve-server-undefined": RRULE(action="resolve",
                                            server="ghost"),
    "route/resolve-strategy-unknown": {
        "dns": {"servers": [{"type": "local", "tag": "d"}], "final": "d"},
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"rules": [{"action": "resolve", "server": "d",
                             "strategy": "bogus"}], "final": "direct"}},
    "route/hijack-dns-with-outbound": RRULE(action="hijack-dns",
                                            outbound="direct"),
    "route/override-port-invalid": RRULE(action="route-options",
                                         override_port=99999),
    "route/override-address-invalid": RRULE(
        action="route-options", override_address="example.com"),
    "route/udp-timeout-invalid": RRULE(action="route-options",
                                       udp_timeout="ages"),
    "route/tls-fragment-conflict": RRULE(action="route-options",
                                         tls_fragment=True,
                                         tls_record_fragment=True),
    "route/rule-inbound-undefined": RRULE(inbound=["ghost"],
                                          outbound="direct"),
    "route/rule-ip-version-invalid": RRULE(ip_version=5,
                                           outbound="direct"),
    "route/rule-network-unknown": RRULE(network="bogus",
                                        outbound="direct"),
    "route/rule-protocol-unknown": RRULE(protocol=["bogus"],
                                         outbound="direct"),
    "route/domain-invalid": RRULE(domain=["https://example.com"],
                                  outbound="direct"),
    "route/domain-regex-invalid": RRULE(domain_regex=["(["],
                                        outbound="direct"),
    "route/process-path-regex-invalid": RRULE(
        process_path_regex=["(["], outbound="direct"),
    "route/package-name-regex-invalid": RRULE(
        package_name_regex=["(["], outbound="direct"),
    "route/geosite-geoip-deprecated": RRULE(geosite=["cn"],
                                            outbound="direct"),
    "route/port-invalid": RRULE(port=[99999], outbound="direct"),
    "route/port-range-invalid": RRULE(port_range=["9000:8000"],
                                      outbound="direct"),
    "route/process-path-not-absolute": RRULE(
        process_path=["chrome.exe"], outbound="direct"),
    "route/package-rule-platform": RRULE(
        package_name=["com.example.app"], outbound="direct"),
    "route/package-name-invalid": RRULE(package_name=["not a package"],
                                        outbound="direct"),
    "route/user-id-invalid": RRULE(user_id=[-1], outbound="direct"),
    "route/user-rule-platform": RRULE(user=["root"], outbound="direct"),
    "route/network-type-unknown": RRULE(network_type=["bogus"],
                                        outbound="direct"),
    "route/network-type-platform": RRULE(network_type=["wifi"],
                                         outbound="direct"),
    "route/wifi-bssid-invalid": RRULE(wifi_bssid=["bogus"],
                                      outbound="direct"),
    "route/source-mac-invalid": RRULE(source_mac_address=["bogus"],
                                      outbound="direct"),
    "route/rule-set-match-source-without-rule-set": {
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"rules": [{"rule_set": ["rs"],
                             "ip_cidr": ["1.2.3.0/24"],
                             "outbound": "direct"}],
                  "rule_set": [{"type": "inline", "tag": "rs",
                                "rules": [{"domain": ["example.com"]}]}],
                  "final": "direct"}},
    "route/invert-catch-all": RRULE(invert=True, outbound="direct"),
    "route/logical-mode-unknown": RRULE(
        type="logical", mode="bogus",
        rules=[{"domain": ["example.com"]}], outbound="direct"),
    "route/logical-rules-empty": RRULE(type="logical", mode="and",
                                       rules=[], outbound="direct"),
    # rule-sets / route top-level
    "route/rule-set-type-unknown": RSET(type="bogus"),
    "route/rule-set-tag-required": {
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"rule_set": [{"type": "inline",
                                "rules": [{"domain": ["x.com"]}]}],
                  "final": "direct"}},
    "route/rule-set-format-unknown": RSET(type="local", path="rs.json",
                                          format="bogus"),
    "route/rule-set-local-path-required": RSET(type="local",
                                               format="source"),
    "route/rule-set-url-not-https": RSET(
        type="remote", format="binary",
        url="http://example.com/rs.srs"),
    "route/rule-set-format-url-mismatch": RSET(
        type="remote", format="binary",
        url="https://example.com/rs.json"),
    "route/rule-set-update-interval-invalid": RSET(
        type="remote", format="binary",
        url="https://example.com/rs.srs", update_interval="often"),
    "route/rule-set-inline-empty": RSET(type="inline", rules=[]),
    "route/rule-set-http-client-undefined": RSET(
        type="remote", format="binary",
        url="https://example.com/rs.srs", http_client="ghost"),
    "route/default-http-client-undefined": {
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct", "default_http_client": "ghost"}},
    "route/default-domain-resolver-undefined": {
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct",
                  "default_domain_resolver": "ghost"}},
    "route/default-mark-invalid": {
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct", "default_mark": -1}},
    "route/final-block": {
        "outbounds": [{"type": "block", "tag": "block"}],
        "route": {"final": "block"}},
    # endpoints
    "endpoint/wireguard-address-required": WG(address=None),
    "endpoint/wireguard-address-invalid": WG(address=["bogus"]),
    "endpoint/wireguard-private-key-required": WG(private_key=None),
    "endpoint/wireguard-key-malformed": WG(private_key="short"),
    "endpoint/wireguard-listen-port-invalid": WG(listen_port=99999),
    "endpoint/wireguard-mtu-absurd": WG(mtu=100),
    "endpoint/wireguard-peers-empty": WG(peers=[]),
    "endpoint/wireguard-peer-public-key-required": WG(
        peers=[{"allowed_ips": ["0.0.0.0/0"]}]),
    "endpoint/wireguard-peer-allowed-ips-required": WG(
        peers=[{"public_key": KEY}]),
    "endpoint/wireguard-allowed-ips-invalid": WG(
        peers=[{"public_key": KEY, "allowed_ips": ["bogus"]}]),
    "endpoint/wireguard-peer-port-invalid": WG(
        peers=[{"public_key": KEY, "allowed_ips": ["0.0.0.0/0"],
                "port": 99999}]),
    "endpoint/wireguard-keepalive-invalid": WG(
        peers=[{"public_key": KEY, "allowed_ips": ["0.0.0.0/0"],
                "persistent_keepalive_interval": 99999}]),
    "endpoint/wireguard-reserved-invalid": WG(
        peers=[{"public_key": KEY, "allowed_ips": ["0.0.0.0/0"],
                "reserved": [1, 2]}]),
    "endpoint/wireguard-listen-detour-conflict": {
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "endpoints": [{"type": "wireguard", "tag": "e",
                       "address": ["10.0.0.2/32"], "private_key": KEY,
                       "listen_port": 51820, "detour": "direct",
                       "peers": [{"public_key": KEY,
                                  "allowed_ips": ["0.0.0.0/0"]}]}]},
    "endpoint/tailscale-auth-key-plaintext": EP(
        type="tailscale", auth_key="tskey-auth-x",
        state_directory="ts"),
    "endpoint/tailscale-control-url-not-https": EP(
        type="tailscale", control_url="http://example.com",
        state_directory="ts"),
    "endpoint/tailscale-hostname-invalid": EP(
        type="tailscale", hostname="bad host!", state_directory="ts"),
    "endpoint/tailscale-advertise-routes-invalid": EP(
        type="tailscale", advertise_routes=["bogus"],
        state_directory="ts"),
    "endpoint/tailscale-state-directory-missing": EP(type="tailscale"),
    "endpoint/tailscale-udp-timeout-invalid": EP(
        type="tailscale", udp_timeout="ages", state_directory="ts"),
    "endpoint/tailscale-listen-port-invalid": EP(
        type="tailscale", listen_port=99999, state_directory="ts"),
    "endpoint/tailscale-ssh-server-enabled": EP(
        type="tailscale", ssh_server={"enabled": True},
        state_directory="ts"),
    "endpoint/tailscale-exit-node-allow-lan": EP(
        type="tailscale", exit_node_allow_lan_access=True,
        state_directory="ts"),
    # services
    "service/api-exposed": SVC(type="api", listen="0.0.0.0",
                               secret="a-long-random-secret"),
    "service/api-no-secret": SVC(type="api"),
    "service/api-cors-wildcard": SVC(
        type="api", secret="a-long-random-secret",
        access_control_allow_origin=["*"]),
    "service/api-dashboard-update-interval-invalid": SVC(
        type="api", secret="a-long-random-secret",
        dashboard={"enabled": True, "update_interval": "often"}),
    "service/derp-config-path-required": SVC(
        type="derp", verify_client_url=["https://example.com/verify"]),
    "service/derp-verify-endpoint-undefined": SVC(
        type="derp", config_path="derper.json",
        verify_client_endpoint=["ghost"]),
    "service/derp-verify-url-not-https": SVC(
        type="derp", config_path="derper.json",
        verify_client_url=["http://example.com/verify"]),
    "service/derp-no-verify": SVC(type="derp",
                                  config_path="derper.json"),
    "service/derp-mesh-server-required": SVC(
        type="derp", config_path="derper.json",
        verify_client_url=["https://example.com/verify"],
        mesh_with=[{"server": "derp.example.com"}]),
    "service/derp-stun-port-invalid": SVC(
        type="derp", config_path="derper.json",
        verify_client_url=["https://example.com/verify"],
        stun={"enabled": True, "listen_port": 99999}),
    "service/derp-mesh-psk-conflict": SVC(
        type="derp", config_path="derper.json",
        verify_client_url=["https://example.com/verify"],
        mesh_psk="x", mesh_psk_file="psk.txt"),
    "service/ssm-api-servers-empty": SVC(type="ssm-api", servers={}),
    "service/ssm-api-server-undefined": SVC(
        type="ssm-api", servers={"/": "ghost"}),
    "service/ssm-api-not-managed": {
        "inbounds": [{"type": "shadowsocks", "tag": "ss-in",
                      "listen": "127.0.0.1", "listen_port": 8388,
                      "method": "2022-blake3-aes-128-gcm",
                      "password": "pw"}],
        "services": [{"type": "ssm-api", "tag": "s",
                      "listen": "127.0.0.1", "listen_port": 8080,
                      "servers": {"/": "ss-in"}}]},
    "service/ssm-api-exposed": SVC(type="ssm-api", listen="0.0.0.0",
                                   servers={"/": "ghost"}),
    "service/resolved-listen": SVC(type="resolved"),
    # experimental / log / ntp / certs / http clients / unused
    "experimental/cache-store-fakeip-without-fakeip": {
        "experimental": {"cache_file": {"enabled": True,
                                        "store_fakeip": True}}},
    "experimental/cache-disabled-with-fields": {
        "experimental": {"cache_file": {"store_fakeip": True}}},
    "experimental/cache-store-rdrc-deprecated": {
        "experimental": {"cache_file": {"enabled": True,
                                        "store_rdrc": True}}},
    "experimental/clash-controller-invalid": {
        "experimental": {"clash_api": {
            "external_controller": "127.0.0.1"}}},
    "experimental/clash-secret-weak": {
        "experimental": {"clash_api": {
            "external_controller": "127.0.0.1:9090",
            "secret": "123456"}}},
    "experimental/clash-cors-private-network": {
        "experimental": {"clash_api": {
            "external_controller": "127.0.0.1:9090",
            "access_control_allow_private_network": True}}},
    "experimental/clash-ui-download-not-https": {
        "experimental": {"clash_api": {
            "external_controller": "127.0.0.1:9090",
            "external_ui_download_url": "http://example.com/ui.zip"}}},
    "experimental/clash-legacy-cache-fields": {
        "experimental": {"clash_api": {
            "external_controller": "127.0.0.1:9090",
            "store_selected": True}}},
    "experimental/v2ray-api-exposed": {
        "experimental": {"v2ray_api": {"listen": "0.0.0.0:8080"}}},
    "experimental/v2ray-stats-ref-undefined": {
        "experimental": {"v2ray_api": {
            "listen": "127.0.0.1:8080",
            "stats": {"enabled": True, "inbounds": ["ghost"]}}}},
    "log/level-unknown": {"log": {"level": "verbose"}},
    "log/output-in-temp": {"log": {"level": "info",
                                   "output": "/tmp/sing-box.log"}},
    "ntp/server-required": {"ntp": {"enabled": True}},
    "ntp/server-port-invalid": {"ntp": {"enabled": True,
                                        "server": "time.apple.com",
                                        "server_port": 99999}},
    "ntp/interval-invalid": {"ntp": {"enabled": True,
                                     "server": "time.apple.com",
                                     "interval": "often"}},
    "ntp/detour-undefined": {"ntp": {"enabled": True,
                                     "server": "time.apple.com",
                                     "detour": "ghost"}},
    "ntp/write-to-system": {"ntp": {"enabled": True,
                                    "server": "time.apple.com",
                                    "write_to_system": True}},
    "certificate/provider-type-unknown": {
        "certificate_providers": [{"type": "bogus", "tag": "c"}]},
    "certificate/acme-domain-required": {
        "certificate_providers": [{"type": "acme", "tag": "c",
                                   "email": "a@example.com"}]},
    "certificate/acme-email-missing": {
        "certificate_providers": [{"type": "acme", "tag": "c",
                                   "domain": ["example.com"]}]},
    "certificate/cloudflare-domain-required": {
        "certificate_providers": [{"type": "cloudflare-origin-ca",
                                   "tag": "c", "api_token": "t"}]},
    "certificate/cloudflare-token-conflict": {
        "certificate_providers": [{"type": "cloudflare-origin-ca",
                                   "tag": "c",
                                   "domain": ["example.com"],
                                   "api_token": "t",
                                   "origin_ca_key": "k"}]},
    "certificate/cloudflare-no-credential": {
        "certificate_providers": [{"type": "cloudflare-origin-ca",
                                   "tag": "c",
                                   "domain": ["example.com"]}]},
    "certificate/cloudflare-request-type-unknown": {
        "certificate_providers": [{"type": "cloudflare-origin-ca",
                                   "tag": "c",
                                   "domain": ["example.com"],
                                   "api_token": "t",
                                   "request_type": "bogus"}]},
    "certificate/cloudflare-validity-unknown": {
        "certificate_providers": [{"type": "cloudflare-origin-ca",
                                   "tag": "c",
                                   "domain": ["example.com"],
                                   "api_token": "t",
                                   "requested_validity": 42}]},
    "certificate/tailscale-endpoint-undefined": {
        "certificate_providers": [{"type": "tailscale", "tag": "c",
                                   "endpoint": "ghost"}]},
    "certificate/http-client-undefined": {
        "certificate_providers": [{"type": "acme", "tag": "c",
                                   "domain": ["example.com"],
                                   "email": "a@example.com",
                                   "http_client": "ghost"}]},
    "http-client/engine-unknown": {
        "http_clients": [{"tag": "h", "engine": "bogus"}]},
    "http-client/version-unknown": {
        "http_clients": [{"tag": "h", "version": 9}]},
    "http-client/headers-invalid": {
        "http_clients": [{"tag": "h",
                          "headers": {"X": {"nested": 1}}}]},
    "config/unused-outbound": {
        "outbounds": [{"type": "direct", "tag": "direct"},
                      {"type": "direct", "tag": "spare"}],
        "route": {"rules": [{"domain": ["example.com"],
                             "outbound": "direct"}],
                  "final": "direct"}},
    "config/unused-dns-server": {
        "dns": {"servers": [{"type": "local", "tag": "d"},
                            {"type": "local", "tag": "spare"}],
                "rules": [{"domain": ["example.com"], "server": "d"}],
                "final": "d"}},
    "config/unused-rule-set": {
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"rule_set": [{"type": "inline", "tag": "rs",
                                "rules": [{"domain": ["x.com"]}]}],
                  "final": "direct"}},
    # coverage pass 2026-12-14
    "config/schema-not-string": {"$schema": 123},
    "dns/endpoint-server-endpoint-required": SRV(type="openvpn"),
    "dns/endpoint-server-endpoint-undefined": SRV(
        type="ikev2", endpoint="nope"),
    "dns/endpoint-server-accept-type": {
        "endpoints": [{"type": "openvpn-client", "tag": "vpn",
                       "server": "server.example.com"}],
        "dns": {"servers": [{"type": "openvpn", "tag": "d",
                             "endpoint": "tunnel",
                             "accept_default_resolvers": "yes"}],
                "final": "d"}},
    "dns/rule-evaluate-no-server": DRULE(
        domain=["example.com"], action="evaluate"),
    "dns/rule-evaluate-server-undefined": DRULE(
        domain=["example.com"], action="evaluate", server="nope"),
    "dns/match-response-without-evaluate": DRULE(
        domain=["example.com"], match_response=True,
        action="route", server="d"),
    "dns/response-match-without-match-response": DRULE(
        domain=["example.com"], response_rcode="NOERROR",
        action="route", server="d"),
    "dns/rule-action-field-misplaced": DRULE(
        domain=["example.com"], action="reject", disable_cache=True),
    "route/rule-action-field-misplaced": RRULE(
        port=[853], action="reject", outbound="direct"),
    "dns/rule-action-in-nested-rule": DRULE(
        type="logical", mode="and",
        rules=[{"domain": ["example.com"], "action": "reject"}],
        action="reject"),
    "route/rule-action-in-nested-rule": RRULE(
        type="logical", mode="and",
        rules=[{"port": [853], "outbound": "direct"}],
        action="reject"),
    "service/removed-type": SVC(type="ccm"),
    "dns/rule-preferred-by-undefined": DRULE(
        preferred_by="ghost", action="route", server="d"),
    "dns/strategy-legacy-incompatible": {
        "dns": {"servers": [{"type": "local", "tag": "d"}],
                "rules": [
                    {"domain": ["a.example"], "action": "evaluate",
                     "server": "d"},
                    {"domain": ["example.com"], "action": "route",
                     "server": "d", "strategy": "prefer_ipv4"}],
                "final": "d"}},
    "dns/race-invalid": DRULE(
        domain=["example.com"], action="reject", race=True),
    "dns/respond-without-evaluate": DRULE(
        domain=["example.com"], action="respond"),
    "service/hysteria-realm-users-required": SVC(
        type="hysteria-realm"),
    "service/hysteria-realm-user-name-required": SVC(
        type="hysteria-realm", users=[{"token": "t"}]),
    "service/hysteria-realm-user-token-required": SVC(
        type="hysteria-realm", users=[{"name": "alice"}]),
    "realm/server-url-required": O(
        type="hysteria2", realm={"realm_id": "r"}, tls=TLS),
    "realm/realm-id-required": O(
        type="hysteria2",
        realm={"server_url": "https://realm.example.com"}, tls=TLS),
    "realm/ip-version-invalid": O(
        type="hysteria2",
        realm={"server_url": "https://realm.example.com",
               "realm_id": "r", "ip_version": 5}, tls=TLS),
    "realm/conflicts-with-server": O(
        type="hysteria2", server="example.com", server_port=443,
        realm={"server_url": "https://realm.example.com",
               "realm_id": "r"}, tls=TLS),
    "realm/stun-servers-invalid": O(
        type="hysteria2",
        realm={"server_url": "https://realm.example.com",
               "realm_id": "r", "stun_servers": ["no-port"]},
        tls=TLS),
    "endpoint/openvpn-mode-unknown": EP(
        type="openvpn-client", mode="bogus",
        server="server.example.com"),
    "endpoint/openvpn-server-required": EP(type="openvpn-client"),
    "endpoint/openconnect-flavor-unknown": EP(
        type="openconnect", flavor="bogus",
        server="https://server.example.com"),
    "endpoint/openconnect-server-required": EP(type="openconnect"),
    "endpoint/openconnect-server-not-https": EP(
        type="openconnect", server="http://server.example.com"),
    # v0.52.0 OpenVPN/OpenConnect endpoint internals
    "endpoint/openvpn-server-servers-conflict": EP(
        type="openvpn-client", server="server.example.com",
        server_port=1194,
        servers=[{"server": "server.example.com", "server_port": 1194}],
        tls={"certificate_path": "ca.pem"}),
    "endpoint/openvpn-server-port-required": EP(
        type="openvpn-client", server="server.example.com",
        tls={"certificate_path": "ca.pem"}),
    "endpoint/openvpn-servers-entry-invalid": EP(
        type="openvpn-client", servers=[{"server": "server.example.com"}],
        tls={"certificate_path": "ca.pem"}),
    "endpoint/openvpn-network-unknown": EP(
        type="openvpn-client", server="server.example.com",
        server_port=1194, network="sctp",
        tls={"certificate_path": "ca.pem"}),
    "endpoint/openvpn-topology-unknown": EP(
        type="openvpn-server", address=["10.8.0.1/24"], topology="bogus",
        tls={"certificate_path": "s.pem", "key_path": "s.key"}),
    "endpoint/openvpn-auth-retry-unknown": EP(
        type="openvpn-client", server="server.example.com",
        server_port=1194, auth_retry="bogus", username="u", password="p",
        tls={"certificate_path": "ca.pem"}),
    "endpoint/openvpn-compression-unknown": EP(
        type="openvpn-client", server="server.example.com",
        server_port=1194, compression="bogus",
        tls={"certificate_path": "ca.pem"}),
    "endpoint/openvpn-tls-required": EP(
        type="openvpn-client", server="server.example.com",
        server_port=1194),
    "endpoint/openvpn-tls-ca-required": EP(
        type="openvpn-client", server="server.example.com",
        server_port=1194, tls={"server_name": "server.example.com"}),
    "endpoint/openvpn-static-key-required": EP(
        type="openvpn-client", mode="static_key",
        server="server.example.com", server_port=1194,
        address=["10.8.0.2/24"], peer_address="10.8.0.1"),
    "endpoint/openvpn-static-key-conflict": EP(
        type="openvpn-client", mode="static_key",
        server="server.example.com", server_port=1194,
        address=["10.8.0.2/24"], peer_address="10.8.0.1",
        static_key=["key"], static_key_path="static.key"),
    "endpoint/openvpn-static-address-required": EP(
        type="openvpn-client", mode="static_key",
        server="server.example.com", server_port=1194,
        static_key_path="static.key"),
    "endpoint/openvpn-static-peer-address-required": EP(
        type="openvpn-client", mode="static_key",
        server="server.example.com", server_port=1194,
        address=["10.8.0.2/24"], static_key_path="static.key"),
    "endpoint/openvpn-static-username-unsupported": EP(
        type="openvpn-client", mode="static_key",
        server="server.example.com", server_port=1194,
        address=["10.8.0.2/24"], peer_address="10.8.0.1",
        static_key_path="static.key", username="u"),
    "endpoint/openvpn-key-direction-unknown": EP(
        type="openvpn-client", mode="static_key",
        server="server.example.com", server_port=1194,
        address=["10.8.0.2/24"], peer_address="10.8.0.1",
        static_key_path="static.key", key_direction="bogus"),
    "endpoint/openvpn-tls-in-static-key": EP(
        type="openvpn-client", mode="static_key",
        server="server.example.com", server_port=1194,
        address=["10.8.0.2/24"], peer_address="10.8.0.1",
        static_key_path="static.key",
        tls={"certificate_path": "ca.pem"}),
    "endpoint/openvpn-cipher-in-tls-mode": EP(
        type="openvpn-client", server="server.example.com",
        server_port=1194, cipher="AES-256-GCM",
        tls={"certificate_path": "ca.pem"}),
    "endpoint/openvpn-username-password-incomplete": EP(
        type="openvpn-client", server="server.example.com",
        server_port=1194, username="u",
        tls={"certificate_path": "ca.pem"}),
    "endpoint/openvpn-server-address-required": EP(
        type="openvpn-server",
        tls={"certificate_path": "s.pem", "key_path": "s.key"}),
    "endpoint/openvpn-address-multiple-pools": EP(
        type="openvpn-server", address=["10.8.0.1/24", "10.9.0.1/24"],
        tls={"certificate_path": "s.pem", "key_path": "s.key"}),
    "endpoint/openvpn-address-invalid": EP(
        type="openvpn-server", address=["10.8.0.1"],
        tls={"certificate_path": "s.pem", "key_path": "s.key"}),
    "endpoint/openvpn-users-in-static-key": EP(
        type="openvpn-server", mode="static_key",
        address=["10.8.0.1/24"], peer_address="10.8.0.2",
        static_key_path="static.key", remote="203.0.113.10",
        remote_port=1194, users=[{"username": "u", "password": "p"}]),
    "endpoint/openvpn-push-in-static-key": EP(
        type="openvpn-server", mode="static_key",
        address=["10.8.0.1/24"], peer_address="10.8.0.2",
        static_key_path="static.key", remote="203.0.113.10",
        remote_port=1194, push={"dns": ["1.1.1.1"]}),
    "endpoint/openvpn-static-remote-required": EP(
        type="openvpn-server", mode="static_key",
        address=["10.8.0.1/24"], peer_address="10.8.0.2",
        static_key_path="static.key"),
    "endpoint/openvpn-server-tls-certificate-required": EP(
        type="openvpn-server", address=["10.8.0.1/24"],
        tls={"key_path": "s.key"}),
    "endpoint/openvpn-server-tls-key-required": EP(
        type="openvpn-server", address=["10.8.0.1/24"],
        tls={"certificate_path": "s.pem"}),
    "endpoint/openvpn-server-tls-material-conflict": EP(
        type="openvpn-server", address=["10.8.0.1/24"],
        tls={"certificate": ["pem"], "certificate_path": "s.pem",
             "key_path": "s.key"}),
    "endpoint/openvpn-verify-client-certificate-unknown": EP(
        type="openvpn-server", address=["10.8.0.1/24"],
        tls={"certificate_path": "s.pem", "key_path": "s.key",
             "verify_client_certificate": "bogus"}),
    "endpoint/openvpn-user-credentials-incomplete": EP(
        type="openvpn-server", address=["10.8.0.1/24"],
        tls={"certificate_path": "s.pem", "key_path": "s.key"},
        users=[{"username": "u"}]),
    "endpoint/openvpn-max-clients-static-key": EP(
        type="openvpn-server", mode="static_key",
        address=["10.8.0.1/24"], peer_address="10.8.0.2",
        static_key_path="static.key", remote="203.0.113.10",
        remote_port=1194, max_clients=10),
    "endpoint/openvpn-push-routes-invalid": EP(
        type="openvpn-server", address=["10.8.0.1/24"],
        tls={"certificate_path": "s.pem", "key_path": "s.key"},
        push={"routes": ["192.168.1.0"]}),
    "endpoint/openvpn-push-dns-invalid": EP(
        type="openvpn-server", address=["10.8.0.1/24"],
        tls={"certificate_path": "s.pem", "key_path": "s.key"},
        push={"dns": ["not-an-ip"]}),
    "endpoint/openconnect-server-url-parts": EP(
        type="openconnect", server="https://u:p@vpn.example.com"),
    "endpoint/openconnect-token-mode-required": EP(
        type="openconnect", server="vpn.example.com",
        token={"secret_path": "token.txt"}),
    "endpoint/openconnect-token-mode-unknown": EP(
        type="openconnect", server="vpn.example.com",
        token={"mode": "bogus", "secret_path": "token.txt"}),
    "endpoint/openconnect-token-secret-required": EP(
        type="openconnect", server="vpn.example.com",
        token={"mode": "totp"}),
    "endpoint/openconnect-token-secret-conflict": EP(
        type="openconnect", server="vpn.example.com",
        token={"mode": "totp", "secret": "JBSWY3DPEHPK3PXP",
               "secret_path": "token.txt"}),
    # v0.53.0 USB/IP + OOM-killer service internals
    "service/usbip-server-provider-unknown": SVC(
        type="usbip-server", provider="bogus",
        devices=[{"bus_id": "1-1"}]),
    "service/usbip-server-dynamic-devices": SVC(
        type="usbip-server", provider="dynamic",
        devices=[{"bus_id": "1-1"}]),
    "service/usbip-server-devices-required": SVC(type="usbip-server"),
    "service/usbip-server-device-match-empty": SVC(
        type="usbip-server", devices=[{"vendor_id": 0}]),
    "service/usbip-client-device-match-empty": SVC(
        type="usbip-client", devices=[{"vendor_id": 0}]),
    "service/usbip-device-id-invalid": SVC(
        type="usbip-server", devices=[{"vendor_id": 70000}]),
    "service/usbip-server-exposed": SVC(
        type="usbip-server", listen="0.0.0.0",
        devices=[{"bus_id": "1-1"}]),
    "service/usbip-server-listen-port-invalid": SVC(
        type="usbip-server", listen_port=70000,
        devices=[{"bus_id": "1-1"}]),
    "service/usbip-client-server-port-invalid": SVC(
        type="usbip-client", server_port=70000),
    "service/usbip-server-detour-undefined": SVC(
        type="usbip-server", detour="nope",
        devices=[{"bus_id": "1-1"}]),
    "service/oom-killer-memory-limit-invalid": SVC(
        type="oom-killer", memory_limit="50MiB"),
    "service/oom-killer-safety-margin-invalid": SVC(
        type="oom-killer", safety_margin="bogus"),
    "service/oom-killer-interval-invalid": SVC(
        type="oom-killer", min_interval="bogus"),
    "service/oom-killer-interval-order": SVC(
        type="oom-killer", min_interval="10s", max_interval="1s"),
    "service/oom-killer-margin-exceeds-limit": SVC(
        type="oom-killer", memory_limit="50MB", safety_margin="60MB"),
    "service/oom-killer-memory-limit-tiny": SVC(
        type="oom-killer", memory_limit=1024),
    "service/oom-killer-duplicate": {"services": [
        {"type": "oom-killer", "tag": "a"},
        {"type": "oom-killer", "tag": "b"}]},
})


class DeepDefinitionsTest(unittest.TestCase):
    def test_every_definition_has_a_case(self):
        self.assertEqual(set(CASES), set(BY_CODE),
                         "missing cases: "
                         f"{sorted(set(BY_CODE) - set(CASES))}; "
                         f"stale cases: {sorted(set(CASES) - set(BY_CODE))}")

    def test_each_case_fires_with_defined_severity(self):
        for code, cfg in CASES.items():
            with self.subTest(code=code):
                findings = [f for f in audit_config(cfg) if f.code == code]
                self.assertTrue(findings, f"{code} did not fire")
                self.assertEqual(findings[0].severity,
                                 Severity(BY_CODE[code].severity))
                self.assertTrue(findings[0].path)
                self.assertTrue(findings[0].message)
                self.assertTrue(findings[0].hint)
                self.assertTrue(findings[0].example)

    def test_beginner_text_both_languages(self):
        for d in DEFS:
            with self.subTest(code=d.code):
                self.assertEqual(TITLES[d.code], d.title)
                zh_title, zh_problem, zh_fix = ZH[d.code]
                self.assertTrue(zh_title and zh_problem and zh_fix)
                self.assertTrue(any("一" <= ch <= "鿿"
                                    for ch in zh_problem))
                self.assertLessEqual(len(EXAMPLES[d.code].splitlines()), 6)

    def test_singbox_check_count_at_least_300(self):
        other = {"xray", "mihomo", "hysteria2", "tuic", "wireguard"}
        singbox = [c for c in TITLES if c.split("/")[0] not in other]
        self.assertGreaterEqual(len(singbox), 300)


class SamplesGateTest(unittest.TestCase):
    def test_samples_have_no_errors_or_warnings(self):
        paths = sorted(SAMPLES.glob("singbox-*.json"))
        self.assertGreaterEqual(len(paths), 4)
        for path in paths:
            with self.subTest(sample=path.name):
                cfg = json.loads(path.read_text(encoding="utf-8"))
                bad = [f for f in audit_config(cfg)
                       if f.severity in (Severity.ERROR, Severity.WARN)]
                self.assertEqual(bad, [], f"{path.name}: {bad}")


if __name__ == "__main__":
    unittest.main()
