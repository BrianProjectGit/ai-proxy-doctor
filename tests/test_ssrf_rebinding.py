"""SSRF / DNS-rebinding guards for every direct HTTP(S) fetch.

External audit 2026-12-25 (F-05) hypothesised the subscription fetch
validated a hostname's addresses and then re-resolved the name at
connect time (TOCTOU).  Measured 2026-12-25: the subscription path
already pins the validated IP (resolver runs once, connect target is
the validated address), so that inference does not hold there.  The
measurement did find real residuals, which this file locks down:

* ``validate_fetch_url`` accepted special-purpose ranges whose
  ``ipaddress`` classification is global on some Python versions
  (site-local fec0::/10, ORCHIDv2 2001:20::/28, documentation
  3fff::/20) -- policy must be explicit CIDRs, identical on
  Python 3.10-3.13.
* live egress / config-DoH direct fetches connected *by hostname*
  with no resolution validation at all: a name resolving (or
  rebinding) to a private/metadata address was contacted directly.
* There was no explicit opt-in for a LAN subscription/endpoint, so
  the only choices were "public" or "download it yourself".

Policy under test: resolve once, every address must pass an explicit
allow policy, connect to a validated IP only, Host header and TLS
SNI/certificate name stay the original hostname, redirects are
re-validated per hop (subscription) or never followed (live).
Private/loopback/ULA targets need an explicit opt-in; link-local,
cloud-metadata, CGNAT, site-local, multicast, reserved,
documentation, benchmarking and address-embedding translation
prefixes (v4-mapped, NAT64, 6to4, Teredo) are refused even then.
"""
import io
import unittest
from unittest import mock

from ai_proxy_doctor import generate as gen
from ai_proxy_doctor import live
from ai_proxy_doctor.generate import GenerateError, fetch_subscription, \
    validate_fetch_url

PUBLIC = "93.184.216.34"
PUBLIC2 = "93.184.216.35"


class FakeSock:
    """Enough socket for http.client (makefile) and live (recv)."""

    def __init__(self, response=b""):
        self.buf = response
        self.sent = b""

    def sendall(self, data):
        self.sent += data

    def recv(self, size):
        out, self.buf = self.buf[:size], self.buf[size:]
        return out

    def settimeout(self, timeout):
        pass

    def close(self):
        pass

    def makefile(self, mode, **kwargs):
        return io.BytesIO(self.buf)


def http_response(body=b"hello", status=b"200 OK", extra=b""):
    return (b"HTTP/1.1 " + status + b"\r\nContent-Type: text/plain\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n"
            + extra + b"\r\n" + body)


class SubscriptionRebindingTest(unittest.TestCase):
    def test_second_resolution_never_happens(self):
        # Resolver would answer private on any second look-up; the
        # fetch must resolve once and connect to the validated IP.
        calls = []

        def resolver(host, port):
            calls.append(host)
            return [PUBLIC] if len(calls) == 1 else ["127.0.0.1"]

        fake = FakeSock(http_response())
        with mock.patch.object(gen.socket, "create_connection",
                               return_value=fake) as connect:
            out = fetch_subscription("http://sub.example.com/x",
                                     resolver=resolver)
        self.assertEqual(out, "hello")
        self.assertEqual(calls, ["sub.example.com"])
        connect.assert_called_once_with((PUBLIC, 80),
                                        timeout=mock.ANY)
        self.assertIn(b"Host: sub.example.com", fake.sent)

    def test_redirect_hop_revalidated_before_connect(self):
        answers = {"sub.example.com": [PUBLIC],
                   "other.example.com": ["169.254.169.254"]}
        fake = FakeSock(http_response(
            b"", b"302 Found",
            b"Location: https://other.example.com/x\r\n"))
        with mock.patch.object(gen.socket, "create_connection",
                               return_value=fake) as connect:
            with self.assertRaises(GenerateError):
                fetch_subscription(
                    "http://sub.example.com/x",
                    resolver=lambda h, p: answers[h])
        # Only the first (public) hop was ever connected to; the
        # metadata redirect target was refused at validation.
        connect.assert_called_once_with((PUBLIC, 80),
                                        timeout=mock.ANY)

    def test_redirect_to_private_refused_transport_level(self):
        seen = []

        def transport(url, ips):
            seen.append((url, list(ips)))
            return 302, {"location": "https://other.example.com/x"}, b""

        answers = {"sub.example.com": [PUBLIC],
                   "other.example.com": ["10.0.0.5"]}
        with self.assertRaises(GenerateError):
            fetch_subscription("https://sub.example.com/x",
                               resolver=lambda h, p: answers[h],
                               transport=transport)
        self.assertEqual(seen, [("https://sub.example.com/x", [PUBLIC])])

    def test_special_ranges_refused(self):
        refused = [
            "127.0.0.1", "10.0.0.5", "172.16.0.5", "192.168.1.1",
            "169.254.169.254", "169.254.1.1", "100.64.0.1",
            "100.100.100.200", "0.0.0.0", "0.1.2.3", "192.0.0.1",
            "192.0.0.9", "192.0.2.1", "198.51.100.1", "203.0.113.1",
            "198.18.0.1", "240.0.0.1", "255.255.255.255",
            "224.0.0.1", "192.88.99.1",
            "::1", "::", "fd00:ec2::254", "fd12::1", "fe80::1",
            "fec0::1", "ff02::1", "::ffff:127.0.0.1",
            "::ffff:169.254.169.254", "::ffff:93.184.216.34",
            "64:ff9b::a9fe:a9fe", "64:ff9b:1::7f00:1",
            "2002:7f00:1::1", "2001::1", "2001:2::1",
            "2001:db8::1", "2001:20::1", "3fff::1", "5f00::1",
            "100::1", "::127.0.0.1",
        ]
        for ip in refused:
            with self.subTest(ip=ip):
                with self.assertRaises(GenerateError):
                    validate_fetch_url(
                        "https://sub.example.com/x",
                        resolver=lambda h, p, ip=ip: [ip])
                # One bad address in a mixed answer poisons the hop.
                with self.assertRaises(GenerateError):
                    validate_fetch_url(
                        "https://sub.example.com/x",
                        resolver=lambda h, p, ip=ip: [PUBLIC, ip])

    def test_public_addresses_still_allowed(self):
        for ip in (PUBLIC, "1.1.1.1", "2606:4700:4700::1111"):
            with self.subTest(ip=ip):
                self.assertEqual(
                    validate_fetch_url(
                        "https://sub.example.com/x",
                        resolver=lambda h, p, ip=ip: [ip]), [ip])

    def test_pinned_transport_revalidates_ips(self):
        with mock.patch.object(gen.socket, "create_connection") as c:
            with self.assertRaises(GenerateError):
                gen._pinned_transport("http://sub.example.com/x",
                                      ["127.0.0.1"])
            with self.assertRaises(GenerateError):
                gen._pinned_transport("http://sub.example.com/x",
                                      [PUBLIC, "169.254.169.254"])
        c.assert_not_called()

    def test_tls_sni_and_host_keep_original_hostname(self):
        fake = FakeSock(http_response())
        context = mock.Mock()
        context.wrap_socket.return_value = fake
        with mock.patch.object(gen.socket, "create_connection",
                               return_value=FakeSock()) as connect, \
                mock.patch.object(gen.ssl, "create_default_context",
                                  return_value=context) as make_ctx:
            out = fetch_subscription(
                "https://sub.example.com:8443/x",
                resolver=lambda h, p: [PUBLIC])
        self.assertEqual(out, "hello")
        connect.assert_called_once_with((PUBLIC, 8443),
                                        timeout=mock.ANY)
        make_ctx.assert_called_once_with()  # verified default context
        _, kwargs = context.wrap_socket.call_args
        self.assertEqual(kwargs["server_hostname"], "sub.example.com")
        self.assertIn(b"Host: sub.example.com:8443", fake.sent)

    def test_idna_host_header_and_sni(self):
        fake = FakeSock(http_response())
        context = mock.Mock()
        context.wrap_socket.return_value = fake
        with mock.patch.object(gen.socket, "create_connection",
                               return_value=FakeSock()), \
                mock.patch.object(gen.ssl, "create_default_context",
                                  return_value=context):
            fetch_subscription("https://münchen.example/x",
                               resolver=lambda h, p: [PUBLIC])
        _, kwargs = context.wrap_socket.call_args
        self.assertEqual(kwargs["server_hostname"],
                         "xn--mnchen-3ya.example")
        self.assertIn(b"Host: xn--mnchen-3ya.example", fake.sent)


class PrivateOptInTest(unittest.TestCase):
    def test_private_needs_explicit_opt_in(self):
        for ip in ("192.168.1.10", "10.0.0.5", "172.16.0.5",
                   "127.0.0.1", "fd12::1", "::1"):
            with self.subTest(ip=ip):
                with self.assertRaises(GenerateError):
                    validate_fetch_url(
                        "https://sub.example.com/x",
                        resolver=lambda h, p, ip=ip: [ip])
                self.assertEqual(
                    validate_fetch_url(
                        "https://sub.example.com/x",
                        resolver=lambda h, p, ip=ip: [ip],
                        allow_private=True), [ip])

    def test_local_names_need_opt_in(self):
        with self.assertRaises(GenerateError):
            validate_fetch_url("http://nas.local/sub",
                               resolver=lambda h, p: ["192.168.1.10"])
        self.assertEqual(
            validate_fetch_url("http://nas.local/sub",
                               resolver=lambda h, p: ["192.168.1.10"],
                               allow_private=True), ["192.168.1.10"])
        self.assertEqual(
            validate_fetch_url("http://localhost:8080/sub",
                               resolver=lambda h, p: ["127.0.0.1"],
                               allow_private=True), ["127.0.0.1"])

    def test_metadata_and_link_local_refused_even_with_opt_in(self):
        for ip in ("169.254.169.254", "fd00:ec2::254", "fe80::1",
                   "100.100.100.200", "fec0::1", "224.0.0.1",
                   "64:ff9b::a9fe:a9fe", "::ffff:192.168.1.1"):
            with self.subTest(ip=ip):
                with self.assertRaises(GenerateError):
                    validate_fetch_url(
                        "https://sub.example.com/x",
                        resolver=lambda h, p, ip=ip: [ip],
                        allow_private=True)

    def test_opt_in_fetch_pins_private_ip(self):
        fake = FakeSock(http_response())
        with mock.patch.object(gen.socket, "create_connection",
                               return_value=fake) as connect:
            out = fetch_subscription(
                "http://nas.local/sub",
                resolver=lambda h, p: ["192.168.1.10"],
                allow_private=True)
        self.assertEqual(out, "hello")
        connect.assert_called_once_with(("192.168.1.10", 80),
                                        timeout=mock.ANY)
        self.assertIn(b"Host: nas.local", fake.sent)

    def test_generate_cli_flag(self):
        parser = gen.build_generate_parser()
        args = parser.parse_args(["--from", "https://example.com/s"])
        self.assertFalse(args.allow_private_fetch)
        args = parser.parse_args(
            ["--from", "https://example.com/s",
             "--allow-private-fetch"])
        self.assertTrue(args.allow_private_fetch)


class LiveRebindingTest(unittest.TestCase):
    def test_egress_direct_resolves_once_and_pins(self):
        calls = []

        def resolver(host, port):
            calls.append(host)
            return [PUBLIC] if len(calls) == 1 else ["127.0.0.1"]

        fake = FakeSock(http_response(b"1.2.3.4"))
        with mock.patch.object(live.socket, "create_connection",
                               return_value=fake) as connect:
            status, body = live._http_get(
                "http://egress.example/ip", 1.0, None,
                resolver=resolver)
        self.assertEqual((status, body), (200, b"1.2.3.4"))
        self.assertEqual(calls, ["egress.example"])
        connect.assert_called_once_with((PUBLIC, 80), timeout=1.0)
        self.assertIn(b"Host: egress.example", fake.sent)

    def test_egress_hostname_resolving_private_refused(self):
        with mock.patch.object(live.socket, "create_connection") as c:
            with self.assertRaises(live.LiveProbeError):
                live._http_get("http://rebind.example/ip", 1.0, None,
                               resolver=lambda h, p: ["169.254.169.254"])
            with self.assertRaises(live.LiveProbeError):
                live._http_get("http://169.254.169.254/latest", 1.0,
                               None)
            with self.assertRaises(live.LiveProbeError):
                live._http_get("http://[fec0::1]/ip", 1.0, None)
        c.assert_not_called()

    def test_egress_https_sni_original_hostname(self):
        fake = FakeSock(http_response(b"1.2.3.4"))
        context = mock.Mock()
        context.wrap_socket.return_value = fake
        with mock.patch.object(live.socket, "create_connection",
                               return_value=FakeSock()) as connect, \
                mock.patch.object(live.ssl, "create_default_context",
                                  return_value=context) as make_ctx:
            status, body = live._http_get(
                "https://egress.example/ip", 1.0, None,
                resolver=lambda h, p: [PUBLIC])
        self.assertEqual(body, b"1.2.3.4")
        connect.assert_called_once_with((PUBLIC, 443), timeout=1.0)
        make_ctx.assert_called_once_with()
        _, kwargs = context.wrap_socket.call_args
        self.assertEqual(kwargs["server_hostname"], "egress.example")

    def test_live_redirect_never_followed(self):
        fake = FakeSock(http_response(
            b"", b"302 Found",
            b"Location: http://169.254.169.254/latest\r\n"))
        with mock.patch.object(live.socket, "create_connection",
                               return_value=fake) as connect:
            status, _ = live._http_get(
                "http://egress.example/ip", 1.0, None,
                resolver=lambda h, p: [PUBLIC])
        self.assertEqual(status, 302)
        connect.assert_called_once()

    def test_via_proxy_keeps_hostname_connect(self):
        # Through the user's own local proxy the proxy resolves the
        # name -- that resolution path is what egress-via-proxy
        # measures, and the core's routing rules apply there.
        stream = (b"HTTP/1.1 200 Connection Established\r\n\r\n"
                  + http_response(b"1.2.3.4"))
        fake = FakeSock(stream)
        proxy = live.LocalProxy("mixed", "127.0.0.1", 2080)

        def resolver(host, port):
            raise AssertionError("direct resolver must not run")

        with mock.patch.object(live.socket, "create_connection",
                               return_value=fake) as connect:
            status, body = live._http_get(
                "http://egress.example/ip", 1.0, proxy,
                resolver=resolver)
        self.assertEqual(body, b"1.2.3.4")
        connect.assert_called_once_with(("127.0.0.1", 2080),
                                        timeout=1.0)
        self.assertIn(b"CONNECT egress.example:80", fake.sent)

    def test_live_private_opt_in(self):
        self.assertIsNotNone(
            live._validate_egress_url("https://192.168.1.10/trace"))
        self.assertIsNone(live._validate_egress_url(
            "https://192.168.1.10/trace", allow_private=True))
        self.assertIsNotNone(live._validate_egress_url(
            "https://169.254.169.254/latest", allow_private=True))
        fake = FakeSock(http_response(b"1.2.3.4"))
        with mock.patch.object(live.socket, "create_connection",
                               return_value=fake) as connect:
            status, body = live._http_get(
                "http://nas.local/ip", 1.0, None,
                resolver=lambda h, p: ["192.168.1.10"],
                allow_private=True)
        self.assertEqual(body, b"1.2.3.4")
        connect.assert_called_once_with(("192.168.1.10", 80),
                                        timeout=1.0)

    def test_live_options_and_cli_flag(self):
        opts = live.LiveOptions(egress_url="https://192.168.1.10/t")
        self.assertIsNotNone(opts.validate())
        opts = live.LiveOptions(egress_url="https://192.168.1.10/t",
                                allow_private_endpoints=True)
        self.assertIsNone(opts.validate())
        parser = live.build_live_parser()
        args = parser.parse_args(["config.json"])
        self.assertFalse(args.allow_private_endpoints)
        args = parser.parse_args(
            ["config.json", "--allow-private-endpoints"])
        self.assertTrue(args.allow_private_endpoints)

    def test_doh_private_endpoint_refused(self):
        with mock.patch.object(live.socket, "create_connection") as c:
            with self.assertRaises(live.LiveProbeError):
                live._doh_query("https://169.254.169.254/dns-query",
                                "example.com", 1.0)
            with self.assertRaises(live.LiveProbeError):
                live._doh_query("https://doh.example/dns-query",
                                "example.com", 1.0,
                                resolver=lambda h, p: ["10.0.0.5"])
        c.assert_not_called()


if __name__ == "__main__":
    unittest.main()
