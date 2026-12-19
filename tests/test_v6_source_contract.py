import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "Tweak.xm").read_text(encoding="utf-8")
README = (ROOT / "README_AR.md").read_text(encoding="utf-8")
SECURITY = (ROOT / "SECURITY_MODEL_AR.md").read_text(encoding="utf-8")
INSTALL = (ROOT / "INSTALL_AR.md").read_text(encoding="utf-8")
AUDIT = (ROOT / "V6_AUDIT_AR.md").read_text(encoding="utf-8")
WORKFLOW = (ROOT / ".github" / "workflows" / "build.yml").read_text(encoding="utf-8")
MAKEFILE = (ROOT / "Makefile").read_text(encoding="utf-8")


def hook_body(marker: str) -> str:
    start = SOURCE.index(marker)
    opening = SOURCE.index("{", start)
    depth = 0
    for index in range(opening, len(SOURCE)):
        if SOURCE[index] == "{":
            depth += 1
        elif SOURCE[index] == "}":
            depth -= 1
            if depth == 0:
                return SOURCE[opening + 1:index]
    raise AssertionError(f"Unclosed hook body: {marker}")


class V6SourceContractTests(unittest.TestCase):
    def test_network_hook_is_grouped_and_initialized(self):
        group_start = SOURCE.index("%group HimayatiHooks")
        ctor_start = SOURCE.index("%ctor")
        self.assertLess(group_start, ctor_start)
        self.assertIn("%init(HimayatiHooks);", SOURCE[ctor_start:])
        for marker in (
            "%hookf(nw_connection_t, nw_connection_create",
            "%hookf(CFHTTPMessageRef, CFHTTPMessageCreateRequest",
            "%hookf(CFReadStreamRef, CFReadStreamCreateForHTTPRequest",
            "%hookf(CFReadStreamRef, CFReadStreamCreateForStreamedHTTPRequest",
        ):
            self.assertGreater(SOURCE.index(marker), group_start)
            self.assertLess(SOURCE.index(marker), ctor_start)

    def test_network_framework_hook_preserves_original_call(self):
        body = hook_body("%hookf(nw_connection_t, nw_connection_create")
        self.assertIn("HG_RecordNWEndpoint(endpoint);", body)
        self.assertEqual(body.count("%orig"), 1)
        self.assertIn("return %orig;", body)
        self.assertNotIn("nw_connection_cancel", body)
        self.assertNotIn("nw_connection_force_cancel", body)

    def test_cfhttp_message_hook_preserves_original_call(self):
        body = hook_body("%hookf(CFHTTPMessageRef, CFHTTPMessageCreateRequest")
        self.assertIn("HG_RecordCFNetworkURL(url,", body)
        self.assertEqual(body.count("%orig"), 1)
        self.assertIn("return %orig;", body)

    def test_cfreadstream_hooks_preserve_original_calls(self):
        cases = (
            (
                "%hookf(CFReadStreamRef, CFReadStreamCreateForHTTPRequest",
                "HG_RecordCFNetworkMessage(request,",
            ),
            (
                "%hookf(CFReadStreamRef, CFReadStreamCreateForStreamedHTTPRequest",
                "HG_RecordCFNetworkMessage(requestHeaders,",
            ),
        )
        for marker, observation in cases:
            with self.subTest(marker=marker):
                body = hook_body(marker)
                self.assertIn(observation, body)
                self.assertEqual(body.count("%orig"), 1)
                self.assertIn("return %orig;", body)

    def test_observer_does_not_change_or_cancel_network_traffic(self):
        observer = hook_body("static void HG_RecordFrameworkObservation")
        for forbidden in (
            "nw_connection_cancel",
            "nw_connection_force_cancel",
            "CFReadStreamClose",
            "CFReadStreamSetProperty",
            "HG_RecordBlocked",
        ):
            self.assertNotIn(forbidden, observer)
        self.assertIn("endpoint-observed-no-payload", observer)

    def test_host_quarantine_is_limited_to_sensitive_block_reasons(self):
        helper_start = SOURCE.index("static BOOL HG_ShouldQuarantineBlockedReason")
        helper_end = SOURCE.index("static NSString *HG_SafeHost", helper_start)
        policy = SOURCE[helper_start:helper_end]

        for reason in (
            "known-webhook-endpoint",
            "credential-header-to-third-party",
            "credential-query-to-third-party",
            "credential-material-in-body",
            "personal-identifiers-in-third-party-write",
        ):
            with self.subTest(reason=reason):
                self.assertIn(reason, policy)

        self.assertNotIn("strict-mode-third-party-host", policy)
        self.assertNotIn("emergency-external-lock", policy)
        self.assertEqual(SOURCE.count("HG_ShouldQuarantineBlockedReason(reason)"), 3)

    def test_ui_labels_disclose_partial_http_coverage(self):
        self.assertIn("تغطية HTTP جزئية", SOURCE)
        self.assertIn("عبر المسارات المدعومة فقط", SOURCE)
        self.assertNotIn("حظر كل وجهة خارجية", SOURCE)

    def test_documentation_discloses_partial_coverage(self):
        self.assertIn("ليست VPN ولا جدار حماية لكل iOS", SECURITY)
        self.assertIn("ليست دليلاً على اتصال ناجح", SECURITY)
        self.assertIn("قد تتداخل عدادات NW وCF", README)

    def test_urlsession_redirect_limit_is_explicitly_documented(self):
        self.assertIn("willPerformHTTPRedirection", SECURITY)
        self.assertIn("newRequest", SECURITY)
        self.assertIn("جلسات الخلفية تتبع التحويلات تلقائياً", SECURITY)
        self.assertIn("لم تتم مراجعة تحويلات HTTP", AUDIT)

    def test_manual_build_instructions_require_public_main_ref(self):
        self.assertIn("Workflow على `main`", INSTALL)
        self.assertIn("اختر الفرع `main`", INSTALL)
        self.assertIn("confirm_build", INSTALL)

    def test_build_is_manual_and_requires_confirmation(self):
        self.assertIn("workflow_dispatch:", WORKFLOW)
        self.assertIn("confirm_build:", WORKFLOW)
        self.assertIn("type: boolean", WORKFLOW)
        self.assertIn("default: false", WORKFLOW)
        self.assertIn("if: ${{ inputs.confirm_build }}", WORKFLOW)
        self.assertNotIn("\n  push:", WORKFLOW)

    def test_build_preflights_the_compiler_and_framework_headers(self):
        self.assertIn("toolchain/linux/iphone/bin/clang", WORKFLOW)
        self.assertIn("Foundation.framework/Headers/Foundation.h", WORKFLOW)
        self.assertIn("Network.framework/Headers/Network.h", WORKFLOW)
        self.assertIn("CFNetwork.framework/Headers/CFNetwork.h", WORKFLOW)

    def test_makefile_sdk_matches_the_sdk_installed_by_workflow(self):
        self.assertIn("TARGET = iphone:clang:16.5:15.0", MAKEFILE)
        self.assertIn('SDK_RELEASE_TAG: "master-146e41f"', WORKFLOW)
        self.assertIn('SDK_RELEASE_ID: "131254570"', WORKFLOW)
        self.assertIn('SDK_TAG_COMMIT: "146e41ff2c292168388929e43c9b4de2f00e36b3"', WORKFLOW)
        self.assertIn('SDK_ASSET_ID: "137098925"', WORKFLOW)
        self.assertIn("releases/assets/$SDK_ASSET_ID", WORKFLOW)
        self.assertIn('"$HOME/theos/sdks/iPhoneOS16.5.sdk"', WORKFLOW)
        self.assertNotIn('"$HOME/theos/bin/install-sdk" 16.5', WORKFLOW)
        self.assertNotIn("git clone --depth 1 https://github.com/theos/sdks.git", WORKFLOW)

    def test_build_info_records_the_pinned_sdk(self):
        self.assertIn("SDK: iPhoneOS16.5.sdk", WORKFLOW)
        self.assertIn("SDK archive SHA-256:", WORKFLOW)
        self.assertIn("SDK release ID: $SDK_RELEASE_ID", WORKFLOW)
        self.assertIn("runs-on: ubuntu-24.04", WORKFLOW)

    def test_public_build_policy_is_manual_and_pinned(self):
        self.assertIn("في هذا المستودع العام", SECURITY)
        self.assertIn("الفرع `main`", SECURITY)
        self.assertIn("iphone:clang:16.5:15.0", SECURITY)
        self.assertIn("SDK release ID `131254570`", SECURITY)

    def test_scanner_suppresses_all_source_excerpts(self):
        scanner = (ROOT / "tools" / "scan_lua.py").read_text(encoding="utf-8")
        self.assertIn("[source-redacted]", scanner)
        self.assertNotIn("line.strip()[:220]", scanner)
        self.assertNotIn("excerpt[:220]", scanner)
        self.assertNotIn("line[:180]", scanner)

    def test_theos_and_linux_toolchain_sources_are_pinned(self):
        self.assertIn("cdc3404953920f96877a4701ed083f64616d7d4c", WORKFLOW)
        self.assertIn('TOOLCHAIN_ASSET_ID: "124862108"', WORKFLOW)
        self.assertIn("releases/assets/$TOOLCHAIN_ASSET_ID", WORKFLOW)
        self.assertIn("iOSToolchain-x86_64.tar.xz", WORKFLOW)
        self.assertIn("test-210562a", WORKFLOW)
        self.assertIn("e99a150316ad22ad595d679c4a94e2d3938992cf", WORKFLOW)
        self.assertNotIn("raw.githubusercontent.com/theos/theos/master/bin/install-theos", WORKFLOW)
        self.assertNotIn("releases/latest/download/iOSToolchain", WORKFLOW)

    def test_github_actions_are_pinned_to_full_commit_shas(self):
        self.assertIn("actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683", WORKFLOW)
        self.assertIn("actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02", WORKFLOW)

    def test_release_bundle_includes_audit_all_tests_and_workflow(self):
        self.assertIn("V6_AUDIT_AR.md", WORKFLOW)
        self.assertIn("tests/test_v6_source_contract.py", WORKFLOW)
        self.assertIn('mkdir -p "$bundle/tools" "$bundle/tests" "$bundle/.github/workflows"', WORKFLOW)
        self.assertIn('cp .github/workflows/build.yml "$bundle/.github/workflows/"', WORKFLOW)


if __name__ == "__main__":
    unittest.main()
