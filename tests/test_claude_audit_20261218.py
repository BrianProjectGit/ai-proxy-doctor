"""Field findings from auditing an external AI-generated mihomo Windows
config (2026-12-18): #disable-qtype-65=true is a parameter, not a proxy
pin; the bare form is parsed as a proxy name and type-65 queries leak;
+.localdomain is a LAN suffix, not a broad FakeIP exemption."""
import unittest

from ai_proxy_doctor.cores import audit_mihomo  # noqa: E402


def _cfg(nameserver, fake_filter=None):
    cfg = {
        "mode": "rule", "ipv6": True,
        "dns": {"enable": True, "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.18.0.1/16",
                "nameserver": [nameserver]},
        "proxies": [{"name": "node", "type": "vless",
                     "server": "example.com", "port": 443,
                     "uuid": "00000000-0000-4000-8000-000000000001",
                     "tls": True, "flow": "xtls-rprx-vision",
                     "servername": "www.singtel.com",
                     "reality-opts": {"public-key": "A" * 43,
                                      "short-id": "0123456789abcdef",
                                      "support-x25519mlkem768": True}}],
        "proxy-groups": [{"name": "PROXY", "type": "select",
                          "proxies": ["node"]}],
        "rules": ["MATCH,PROXY"],
    }
    if fake_filter:
        cfg["dns"]["fake-ip-filter"] = fake_filter
    return cfg


def _codes(cfg):
    return [f.code for f in audit_mihomo(cfg)]


def _test_qtype_param_not_proxy_pin():
    codes = _codes(_cfg("https://1.1.1.1/dns-query#disable-qtype-65=true"))
    assert "mihomo/dns-fragment-proxy-undefined" not in codes
    assert "leak/mihomo-qtype-param-bare" not in codes


def _test_qtype_bare_param_warns():
    codes = _codes(_cfg("https://1.1.1.1/dns-query#disable-qtype-65"))
    assert "leak/mihomo-qtype-param-bare" in codes


def _test_proxy_pin_with_param_still_checked():
    codes = _codes(_cfg("https://1.1.1.1/dns-query#NOPE&disable-qtype-65=true"))
    assert "mihomo/dns-fragment-proxy-undefined" in codes


def _test_localdomain_filter_not_broad():
    codes = _codes(_cfg("https://1.1.1.1/dns-query#PROXY&disable-qtype-65=true",
                        ["+.lan", "+.localdomain", "+.msftconnecttest.com"]))
    assert "leak/mihomo-fake-ip-filter-broad" not in codes



class ClaudeAudit20261218(unittest.TestCase):
    def test_qtype_param_not_proxy_pin(self):
        _test_qtype_param_not_proxy_pin()

    def test_qtype_bare_param_warns(self):
        _test_qtype_bare_param_warns()

    def test_proxy_pin_with_param_still_checked(self):
        _test_proxy_pin_with_param_still_checked()

    def test_localdomain_filter_not_broad(self):
        _test_localdomain_filter_not_broad()


if __name__ == "__main__":
    unittest.main()
