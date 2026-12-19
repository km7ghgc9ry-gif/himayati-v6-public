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
        self.assertIn("%hook NSURLSessionTask", SOURCE)
        self.assertIn("%hook NSURLConnection", SOURCE)
        self.assertIn("خطافات C الاختيارية معطلة", README)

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
        self.assertIn("تغطية HTTP جزئية", README)
        self.assertIn("لا يرصد إنشاء اتصالات Network.framework", SECURITY)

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
        self.assertNotIn("Network.framework/Headers/Network.h", WORKFLOW)
        self.assertNotIn("CFNetwork.framework/Headers/CFNetwork.h", WORKFLOW)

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
        self.assertIn('https://api.github.com/repos/L1ghtmann/llvm-project/releases/assets/$TOOLCHAIN_ASSET_ID', WORKFLOW)
        self.assertIn('Authorization: Bearer $GH_TOKEN', WORKFLOW)
        self.assertIn("iOSToolchain-x86_64.tar.xz", WORKFLOW)
        self.assertIn("--retry 3 --retry-all-errors", WORKFLOW)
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
