import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "Tweak.xm").read_text(encoding="utf-8")
README = (ROOT / "README_AR.md").read_text(encoding="utf-8")
SECURITY = (ROOT / "SECURITY_MODEL_AR.md").read_text(encoding="utf-8")


class NetworkObserverSourceTests(unittest.TestCase):
    def test_optional_c_network_hooks_are_disabled_for_launch_compatibility(self):
        for marker in (
            "%hookf(",
            "nw_connection_create",
            "CFHTTPMessageCreateRequest",
            "CFReadStreamCreateForHTTPRequest",
            "CFReadStreamCreateForStreamedHTTPRequest",
            "Network/Network.h",
            "CFNetwork/CFNetwork.h",
        ):
            with self.subTest(marker=marker):
                self.assertNotIn(marker, SOURCE)

    def test_core_objective_c_http_hooks_remain_enabled(self):
        self.assertIn("%hook NSURLSessionTask", SOURCE)
        self.assertIn("- (void)resume", SOURCE)
        self.assertIn("%hook NSURLConnection", SOURCE)
        self.assertIn("sendSynchronousRequest:", SOURCE)
        self.assertIn("sendAsynchronousRequest:", SOURCE)

    def test_launch_compatibility_scope_is_documented(self):
        self.assertIn("خطافات C الاختيارية معطلة", README)
        self.assertIn("لا يرصد إنشاء اتصالات Network.framework", SECURITY)


if __name__ == "__main__":
    unittest.main()
