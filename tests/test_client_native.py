import unittest

from ai_proxy_doctor.clients import (NON_NATIVE_FORMAT_CLIENTS,
                                     audit_client, client_guidance)


class NonNativeClientTest(unittest.TestCase):
    def test_no_core_mismatch_for_proprietary_clients(self):
        for name in NON_NATIVE_FORMAT_CLIENTS:
            findings = audit_client({}, "mihomo", client=name)
            codes = [f.code for f in findings]
            self.assertNotIn("client/core-mismatch", codes, name)
            self.assertNotIn("client/implicit-defaults", codes, name)

    def test_guidance_notes_native_format(self):
        rows = client_guidance(client="surge")
        self.assertTrue(any(r["key"] == "native-format" for r in rows))


if __name__ == "__main__":
    unittest.main()
