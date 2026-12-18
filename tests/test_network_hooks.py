import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "Tweak.xm").read_text(encoding="utf-8")
README = (ROOT / "README_AR.md").read_text(encoding="utf-8")
SECURITY = (ROOT / "SECURITY_MODEL_AR.md").read_text(encoding="utf-8")


class NetworkObserverSourceTests(unittest.TestCase):
    def test_network_framework_connection_creation_hook_exists(self):
        self.assertIn("%hookf(nw_connection_t, nw_connection_create", SOURCE)
        self.assertIn("HG_RecordNWEndpoint(endpoint)", SOURCE)

    def test_cfnetwork_observer_hooks_exist(self):
        self.assertIn("%hookf(CFHTTPMessageRef, CFHTTPMessageCreateRequest", SOURCE)
        self.assertIn("%hookf(CFReadStreamRef, CFReadStreamCreateForHTTPRequest", SOURCE)
        self.assertIn("%hookf(CFReadStreamRef, CFReadStreamCreateForStreamedHTTPRequest", SOURCE)

    def test_observers_are_monitor_only_and_payload_free(self):
        start = SOURCE.index("static void HG_RecordFrameworkObservation")
        end = SOURCE.index("@interface HGPanelActions", start)
        observer = SOURCE[start:end]
        self.assertNotIn("nw_connection_cancel", observer)
        self.assertNotIn("CFHTTPMessageCopyBody", observer)
        self.assertNotIn("HTTPBody", observer)
        self.assertIn("endpoint-observed-no-payload", observer)

    def test_documentation_discloses_partial_and_overlapping_counts(self):
        self.assertIn("قد تتداخل عدادات NW وCF", README)
        self.assertIn("ليست دليلاً على اتصال ناجح", SECURITY)


if __name__ == "__main__":
    unittest.main()
