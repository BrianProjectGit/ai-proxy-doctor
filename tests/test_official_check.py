import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ai_proxy_doctor.live import official_binary_validation

class OfficialCheckTest(unittest.TestCase):
    def test_absent_binary_is_skipped_never_pass(self):
        status, detail = official_binary_validation(
            "sing-box", "c.json", which=lambda n: None)
        self.assertEqual(status, "skipped")
        self.assertIn("NOT run", detail)
    def test_no_validate_only_mode_skipped(self):
        status, _ = official_binary_validation("hysteria2", "c.yaml")
        self.assertEqual(status, "skipped")
    def test_pass_and_fail(self):
        class P: returncode = 0; stdout = ""; stderr = ""
        status, _ = official_binary_validation(
            "mihomo", "c.yaml", binary="/bin/mihomo",
            run=lambda *a, **k: P())
        self.assertEqual(status, "pass")
        P.returncode = 1; P.stderr = "bad config"
        status, detail = official_binary_validation(
            "mihomo", "c.yaml", binary="/bin/mihomo",
            run=lambda *a, **k: P())
        self.assertEqual(status, "fail")
        self.assertIn("bad config", detail)

if __name__ == "__main__":
    unittest.main()
