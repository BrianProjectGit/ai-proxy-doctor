"""Live-mode SSRF / loopback / DNS validation (audit backlog)."""
import struct
import unittest

from ai_proxy_doctor.live import (_validate_egress_url,
                                  build_dns_query, extract_dns_inbound,
                                  extract_local_proxy,
                                  parse_dns_response)


class LiveSafetyTest(unittest.TestCase):
    def test_egress_rejects_non_public_literals(self):
        for url in ("https://169.254.169.254/latest/meta-data",
                    "https://10.0.0.1/trace", "https://[fec0::1]/trace",
                    "https://127.0.0.1/trace", "https://100.64.0.1/trace",
                    "https://localhost/trace"):
            self.assertIsNotNone(_validate_egress_url(url), url)
        self.assertIsNone(_validate_egress_url("https://1.1.1.1/cdn-cgi/trace"))

    def test_local_proxy_loopback_only(self):
        cfg = {"inbounds": [{"type": "mixed", "listen": "192.168.1.5",
                             "listen_port": 2080}]}
        self.assertIsNone(extract_local_proxy(cfg, "sing-box"))
        cfg["inbounds"][0]["listen"] = "0.0.0.0"
        self.assertIsNotNone(extract_local_proxy(cfg, "sing-box"))

    def test_dns_inbound_loopback_only(self):
        cfg = {"dns": {"enable": True, "listen": "192.168.1.5:5353"}}
        self.assertIsNone(extract_dns_inbound(cfg, "mihomo"))

    def test_dns_response_qr_and_question(self):
        query = build_dns_query("example.com", "A", qid=7)
        # Turn query into a response: set QR bit, ancount=0.
        resp = bytearray(query)
        resp[2] |= 0x80
        parsed = parse_dns_response(bytes(resp))
        self.assertTrue(parsed["qr"])
        self.assertEqual(parsed["questions"], ["example.com"])


if __name__ == "__main__":
    unittest.main()
