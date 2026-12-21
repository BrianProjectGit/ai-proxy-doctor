"""Type-registry truth audit vs the official stable kernel (v0.54.0).

Every type name the doctor treated as known (inbound / outbound /
endpoint / service / DNS server) was probed against the official
sing-box 1.14.10 kernel check.  Findings pinned here:

- dns and WireGuard outbounds were removed in 1.13.0 and are
  rejected at startup (error), while block still loads (warn).
- An ssm-api service with empty/missing servers crashes the stable
  kernel on startup (error, was warn).
- "observability" is not an official service type and DNS server
  type "rcode" is not an official transport; both now draw the
  unknown-type warning instead of silence.
- tailcat (in/out), ikev2/masque endpoints and ikev2 DNS exist
  only in the 1.15 beta line; they draw an info note instead of
  silence, and never an error (beta users are legitimate).
"""
import unittest

from ai_proxy_doctor import Severity, audit_config


def by_code(cfg):
    return {f.code: f.severity for f in audit_config(cfg)}


def base(**kw):
    cfg = {"outbounds": [{"type": "direct", "tag": "direct"}]}
    cfg.update(kw)
    return cfg


class RemovedOutboundTest(unittest.TestCase):
    def test_dns_outbound_is_error_not_deprecated_warn(self):
        found = by_code({"outbounds": [{"type": "dns", "tag": "d"}]})
        self.assertEqual(found.get("outbound/dns-outbound-removed"),
                         Severity.ERROR)
        self.assertNotIn("outbound/block-dns-outbound-deprecated", found)

    def test_block_outbound_still_warns_only(self):
        found = by_code({"outbounds": [{"type": "block", "tag": "b"}]})
        self.assertEqual(
            found.get("outbound/block-dns-outbound-deprecated"),
            Severity.WARN)
        self.assertNotIn("outbound/dns-outbound-removed", found)

    def test_wireguard_outbound_is_error(self):
        found = by_code({"outbounds": [{"type": "wireguard", "tag": "w"}]})
        self.assertEqual(
            found.get("outbound/wireguard-outbound-deprecated"),
            Severity.ERROR)

    def test_wireguard_endpoint_stays_quiet(self):
        cfg = base(endpoints=[{
            "type": "wireguard", "tag": "wg",
            "address": ["172.16.0.2/32"],
            "private_key": "aGVsbG8td29ybGQtaGVsbG8td29ybGQtaGVsbG8td28=",
            "peers": [{"address": "192.0.2.1", "port": 51820,
                       "public_key":
                       "aGVsbG8td29ybGQtaGVsbG8td29ybGQtaGVsbG8td28=",
                       "allowed_ips": ["0.0.0.0/0"]}]}])
        found = by_code(cfg)
        self.assertNotIn("outbound/wireguard-outbound-deprecated", found)
        self.assertNotIn("endpoint/beta-only-type", found)


class SsmApiEmptyServersTest(unittest.TestCase):
    def test_empty_servers_is_error(self):
        cfg = base(services=[{"type": "ssm-api", "listen": "127.0.0.1",
                              "listen_port": 9090, "servers": {}}])
        self.assertEqual(by_code(cfg).get("service/ssm-api-servers-empty"),
                         Severity.ERROR)

    def test_missing_servers_is_error(self):
        cfg = base(services=[{"type": "ssm-api", "listen": "127.0.0.1",
                              "listen_port": 9090}])
        self.assertEqual(by_code(cfg).get("service/ssm-api-servers-empty"),
                         Severity.ERROR)

    def test_managed_server_stays_quiet(self):
        cfg = base(
            inbounds=[{"type": "shadowsocks", "tag": "ss-in",
                       "listen": "127.0.0.1", "listen_port": 8388,
                       "method": "aes-128-gcm", "password": "x",
                       "managed": True}],
            services=[{"type": "ssm-api", "listen": "127.0.0.1",
                       "listen_port": 9090,
                       "servers": {"/": "ss-in"}}])
        self.assertNotIn("service/ssm-api-servers-empty", by_code(cfg))


class NonOfficialTypeTest(unittest.TestCase):
    def test_observability_service_is_unknown_warn(self):
        cfg = base(services=[{"type": "observability"}])
        self.assertEqual(by_code(cfg).get("service/unknown-type"),
                         Severity.WARN)

    def test_rcode_dns_type_is_unknown_warn(self):
        cfg = base(dns={"servers": [{"type": "rcode", "tag": "r",
                                     "rcode": "NXDOMAIN"}]})
        self.assertEqual(by_code(cfg).get("dns/unknown-server-type"),
                         Severity.WARN)

    def test_official_service_types_stay_quiet(self):
        cfg = base(services=[{"type": "oom-killer", "tag": "oom",
                              "memory_limit": "50MB"}])
        self.assertNotIn("service/unknown-type", by_code(cfg))


class BetaOnlyTypeTest(unittest.TestCase):
    def test_tailcat_inbound_and_outbound_info(self):
        cfg = base(inbounds=[{"type": "tailcat", "tag": "t-in"}])
        self.assertEqual(by_code(cfg).get("inbound/beta-only-type"),
                         Severity.INFO)
        cfg = {"outbounds": [{"type": "tailcat", "tag": "t-out"}]}
        self.assertEqual(by_code(cfg).get("outbound/beta-only-type"),
                         Severity.INFO)

    def test_ikev2_and_masque_endpoints_info(self):
        for t in ("ikev2-client", "ikev2-server",
                  "masque-client", "masque-server"):
            cfg = base(endpoints=[{"type": t, "tag": "ep"}])
            found = by_code(cfg)
            self.assertEqual(found.get("endpoint/beta-only-type"),
                             Severity.INFO, t)
            self.assertNotIn("endpoint/unknown-type", found, t)

    def test_ikev2_dns_info(self):
        cfg = base(dns={"servers": [{"type": "ikev2", "tag": "d"}]})
        found = by_code(cfg)
        self.assertEqual(found.get("dns/beta-only-type"), Severity.INFO)
        self.assertNotIn("dns/unknown-server-type", found)

    def test_stable_types_get_no_beta_note(self):
        cfg = base(inbounds=[{"type": "mixed", "tag": "m",
                              "listen": "127.0.0.1", "listen_port": 2080}],
                   dns={"servers": [{"type": "https", "tag": "d",
                                     "server": "dns.example.com"}]})
        found = by_code(cfg)
        for code in ("inbound/beta-only-type", "outbound/beta-only-type",
                     "endpoint/beta-only-type", "dns/beta-only-type"):
            self.assertNotIn(code, found)


if __name__ == "__main__":
    unittest.main()
