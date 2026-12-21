"""Xray finalmask quicParams truth audit (v0.62.0).

Settles the archived external-mining candidate about xhttp/h3
finalmask congestion "brutal" currency: measured against the
official Xray 26.11.9 kernel (run -test, placeholder configs).
brutal itself loads; the real defects were around it:

- congestion "force-brutal" without a positive brutalUp rejects
  at load ("force-brutal requires up"), inbound, outbound and
  xhttp downloadSettings alike -- doctor was silent.
- congestion / bbrProfile are case-insensitive in the kernel and
  "" means unset -- doctor raised enum errors (false positives).
- brutalUp/brutalDown only accept mbps/gbps/tbps units (any case,
  ".5"/"5." numbers, "" = unset); kbps/bps/Bps/bare numbers and
  non-string values reject at load -- doctor accepted kbps/bare
  and rejected ""/tbps/".5" (both directions wrong).
- quicParams under xhttp downloadSettings.finalmask never reached
  the field specs at all.
"""
import unittest

from ai_proxy_doctor import Severity, audit_config

UUID = "11111111-1111-4111-8111-111111111111"


def cfg(qp, side="out"):
    stream = {"network": "xhttp", "security": "tls",
              "tlsSettings": {"serverName": "example.com",
                              "alpn": ["h3"]},
              "xhttpSettings": {"path": "/x", "mode": "stream-one"},
              "finalmask": {"quicParams": qp}}
    node = {"protocol": "vless", "tag": "proxy",
            "settings": {"vnext": [{
                "address": "192.0.2.1", "port": 443,
                "users": [{"id": UUID, "encryption": "none"}]}]},
            "streamSettings": stream}
    socks = {"protocol": "socks", "listen": "127.0.0.1",
             "port": 10808, "tag": "socks-in",
             "settings": {"udp": True}}
    if side == "in":
        return {"inbounds": [dict(socks, streamSettings=stream)],
                "outbounds": [{"protocol": "freedom", "tag": "direct"}]}
    return {"inbounds": [socks], "outbounds": [node]}


def codes(config):
    return {f.code for f in audit_config(config, core="xray")}


class ForceBrutalTest(unittest.TestCase):
    def test_missing_up_is_error(self):
        found = [f for f in audit_config(
            cfg({"congestion": "force-brutal"}), core="xray")
            if f.code == "xray/quic-force-brutal-up-required"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, Severity.ERROR)
        self.assertTrue(found[0].path.endswith(
            "finalmask.quicParams.brutalUp"))

    def test_zero_and_empty_up_are_errors(self):
        for up in ("0 mbps", "0.0 gbps", ""):
            self.assertIn(
                "xray/quic-force-brutal-up-required",
                codes(cfg({"congestion": "force-brutal",
                           "brutalUp": up})), up)

    def test_case_insensitive_congestion_still_requires_up(self):
        self.assertIn("xray/quic-force-brutal-up-required",
                      codes(cfg({"congestion": "FORCE-BRUTAL"})))

    def test_positive_up_clean(self):
        for up in ("100 mbps", "0.5 mbps", ".5 mbps", "1 tbps"):
            got = codes(cfg({"congestion": "force-brutal",
                             "brutalUp": up}))
            self.assertNotIn("xray/quic-force-brutal-up-required", got)
            self.assertNotIn("xray/quic-brutal-up-invalid", got)

    def test_inbound_side_also_checked(self):
        self.assertIn("xray/quic-force-brutal-up-required",
                      codes(cfg({"congestion": "force-brutal"},
                                side="in")))

    def test_brutal_without_up_is_fine(self):
        self.assertNotIn("xray/quic-force-brutal-up-required",
                         codes(cfg({"congestion": "brutal"})))

    def test_invalid_up_not_double_reported(self):
        got = codes(cfg({"congestion": "force-brutal",
                         "brutalUp": "abc"}))
        self.assertIn("xray/quic-brutal-up-invalid", got)
        self.assertNotIn("xray/quic-force-brutal-up-required", got)

    def test_download_settings_checked(self):
        config = cfg({"congestion": "bbr"})
        download = {
            "address": "192.0.2.2", "port": 443, "network": "xhttp",
            "security": "tls",
            "tlsSettings": {"serverName": "example.com",
                            "alpn": ["h3"]},
            "xhttpSettings": {"path": "/x"},
            "finalmask": {"quicParams": {"congestion": "force-brutal",
                                         "brutalDown": "100 kbps"}}}
        config["outbounds"][0]["streamSettings"]["xhttpSettings"][
            "downloadSettings"] = download
        got = codes(config)
        self.assertIn("xray/quic-force-brutal-up-required", got)
        # Field specs must reach download quicParams too.
        self.assertIn("xray/quic-brutal-down-invalid", got)


class EnumTruthTest(unittest.TestCase):
    def test_congestion_case_insensitive_and_empty(self):
        for value in ("BBR", "Force-Brutal", "RENO", ""):
            qp = {"congestion": value}
            if value.lower() == "force-brutal":
                qp["brutalUp"] = "100 mbps"
            self.assertNotIn("xray/quic-congestion-unknown",
                             codes(cfg(qp)), value)

    def test_bbr_profile_case_insensitive_and_empty(self):
        for value in ("Aggressive", "STANDARD", ""):
            self.assertNotIn(
                "xray/quic-bbr-profile-unknown",
                codes(cfg({"congestion": "bbr",
                           "bbrProfile": value})), value)

    def test_unknown_still_error(self):
        self.assertIn("xray/quic-congestion-unknown",
                      codes(cfg({"congestion": "bogus"})))
        self.assertIn("xray/quic-congestion-unknown",
                      codes(cfg({"congestion": " bbr "})))
        self.assertIn("xray/quic-bbr-profile-unknown",
                      codes(cfg({"bbrProfile": "bogus"})))


class BandwidthTruthTest(unittest.TestCase):
    def test_kernel_accepted_forms_clean(self):
        for up in ("100 mbps", "100mbps", "100 Mbps", "100 MBps",
                   "1 gbps", "100 GBPS", "1 tbps", ".5 mbps",
                   "5. mbps", " 100 mbps ", ""):
            self.assertNotIn(
                "xray/quic-brutal-up-invalid",
                codes(cfg({"congestion": "brutal", "brutalUp": up})),
                up)

    def test_kernel_rejected_forms_error(self):
        for up in ("100 kbps", "100 bps", "100 Bps", "100",
                   "1e2 mbps", "+5 mbps", "-5 mbps", "abc", 100):
            self.assertIn(
                "xray/quic-brutal-up-invalid",
                codes(cfg({"congestion": "brutal", "brutalUp": up})),
                repr(up))


if __name__ == "__main__":
    unittest.main()
