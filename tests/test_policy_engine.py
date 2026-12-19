import ctypes
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "HimayatiPolicy.c"
HOST_SOURCE = ROOT / "HimayatiHostPolicy.c"
HEADER = ROOT / "HimayatiPolicy.h"
HOST_HEADER = ROOT / "HimayatiHostPolicy.h"


class PolicyInput(ctypes.Structure):
    _fields_ = [
        ("scheme", ctypes.c_char_p),
        ("host", ctypes.c_char_p),
        ("method", ctypes.c_char_p),
        ("strict_mode", ctypes.c_int),
        ("panic_mode", ctypes.c_int),
        ("host_class", ctypes.c_int),
        ("quarantined_host", ctypes.c_int),
        ("known_webhook", ctypes.c_int),
        ("has_sensitive_header", ctypes.c_int),
        ("has_sensitive_query", ctypes.c_int),
        ("body_has_credentials", ctypes.c_int),
        ("body_has_personal_identifiers", ctypes.c_int),
        ("body_inspection_incomplete", ctypes.c_int),
    ]


class PolicyResult(ctypes.Structure):
    _fields_ = [
        ("decision", ctypes.c_int),
        ("reason", ctypes.c_int),
        ("risk", ctypes.c_int),
        ("quarantine_host", ctypes.c_int),
    ]


ALLOW = 0
WARN = 1
BLOCK = 2
REVIEW = 3

REASON_INVALID_INPUT = 1
REASON_UNSUPPORTED_SCHEME = 2
REASON_PANIC_LOCK = 3
REASON_QUARANTINED_HOST = 4
REASON_KNOWN_WEBHOOK = 5
REASON_SENSITIVE_HEADER = 6
REASON_SENSITIVE_QUERY = 7
REASON_CREDENTIAL_BODY = 8
REASON_PERSONAL_IDENTIFIER_WRITE = 9
REASON_UNINSPECTABLE_BODY = 10
REASON_STRICT_EXTERNAL = 11
REASON_UNVERIFIED_EXTERNAL_WRITE = 12
REASON_ALLOWED_FIRST_PARTY = 13
REASON_ALLOWED_EXTERNAL_READ = 14
REASON_HOST_CLASS_INVALID = 15
REASON_HOST_CLASS_MISMATCH = 16
REASON_UNSUPPORTED_METHOD = 17
REASON_FIRST_PARTY_SENSITIVE_REVIEW = 18
REASON_FIRST_PARTY_WRITE_REVIEW = 19

HOST_INVALID = 0
HOST_UNTRUSTED = 1
HOST_ROBLOX_EXACT = 2
HOST_CHALLENGE_VENDOR = 3


class PolicyEngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not SOURCE.is_file() or not HOST_SOURCE.is_file() or not HEADER.is_file() or not HOST_HEADER.is_file():
            raise AssertionError("Policy engine or host policy source files are missing")

        compiler = os.environ.get("CC") or shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
        if not compiler:
            raise unittest.SkipTest("A C compiler (cc, clang, or gcc) is required for policy engine tests")

        cls.temp_dir = tempfile.TemporaryDirectory(prefix="himayati-policy-")
        cls.library_path = Path(cls.temp_dir.name) / "libhimayati_policy.so"
        command = [
            compiler,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pedantic",
            "-fPIC",
            "-shared",
            str(SOURCE),
            str(HOST_SOURCE),
            "-o",
            str(cls.library_path),
        ]
        completed = subprocess.run(command, text=True, capture_output=True, check=False)
        if completed.returncode != 0:
            raise AssertionError(
                "Policy engine compilation failed:\n"
                + completed.stdout
                + completed.stderr
            )

        cls.library = ctypes.CDLL(str(cls.library_path))
        cls.library.HGPolicyEvaluate.argtypes = [ctypes.POINTER(PolicyInput)]
        cls.library.HGPolicyEvaluate.restype = PolicyResult
        cls.library.HGHostClassify.argtypes = [ctypes.c_char_p]
        cls.library.HGHostClassify.restype = ctypes.c_int
        cls.library.HGPolicyDecisionName.argtypes = [ctypes.c_int]
        cls.library.HGPolicyDecisionName.restype = ctypes.c_char_p
        cls.library.HGPolicyReasonName.argtypes = [ctypes.c_int]
        cls.library.HGPolicyReasonName.restype = ctypes.c_char_p
        cls.library.HGPolicyRiskName.argtypes = [ctypes.c_int]
        cls.library.HGPolicyRiskName.restype = ctypes.c_char_p

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "temp_dir"):
            cls.temp_dir.cleanup()

    def evaluate(self, **overrides):
        values = {
            "scheme": b"https",
            "host": b"collector.example",
            "method": b"GET",
            "strict_mode": 0,
            "panic_mode": 0,
            "host_class": HOST_UNTRUSTED,
            "quarantined_host": 0,
            "known_webhook": 0,
            "has_sensitive_header": 0,
            "has_sensitive_query": 0,
            "body_has_credentials": 0,
            "body_has_personal_identifiers": 0,
            "body_inspection_incomplete": 0,
        }
        values.update(overrides)
        encoded = {
            key: value.encode("ascii") if isinstance(value, str) else value
            for key, value in values.items()
        }
        request = PolicyInput(**encoded)
        return self.library.HGPolicyEvaluate(ctypes.byref(request))

    def first_party(self, **overrides):
        values = {
            "host": "www.roblox.com",
            "host_class": HOST_ROBLOX_EXACT,
        }
        values.update(overrides)
        return self.evaluate(**values)

    def test_first_party_request_is_allowed_in_phase_one_policy(self):
        host_class = self.library.HGHostClassify(b"www.roblox.com")
        result = self.evaluate(host_class=host_class, host=b"www.roblox.com")
        self.assertEqual(result.decision, ALLOW)
        self.assertEqual(result.reason, REASON_ALLOWED_FIRST_PARTY)

    def test_panic_lock_precedes_first_party_allow_rule(self):
        result = self.first_party(panic_mode=1)
        self.assertEqual(result.decision, BLOCK)
        self.assertEqual(result.reason, REASON_PANIC_LOCK)

    def test_strict_mode_blocks_external_get(self):
        result = self.evaluate(strict_mode=1, method=b"GET")
        self.assertEqual(result.decision, BLOCK)
        self.assertEqual(result.reason, REASON_STRICT_EXTERNAL)
        self.assertEqual(result.quarantine_host, 0)

    def test_strict_mode_blocks_external_write(self):
        result = self.evaluate(strict_mode=1, method=b"POST")
        self.assertEqual(result.decision, BLOCK)
        self.assertEqual(result.reason, REASON_STRICT_EXTERNAL)

    def test_balanced_mode_allows_external_read(self):
        result = self.evaluate(method=b"GET")
        self.assertEqual(result.decision, ALLOW)
        self.assertEqual(result.reason, REASON_ALLOWED_EXTERNAL_READ)

    def test_balanced_mode_allows_supported_safe_read_methods(self):
        for method in (b"GET", b"HEAD", b"OPTIONS"):
            with self.subTest(method=method):
                result = self.evaluate(method=method)
                self.assertEqual(result.decision, ALLOW)
                self.assertEqual(result.reason, REASON_ALLOWED_EXTERNAL_READ)

    def test_balanced_mode_warns_on_external_write(self):
        result = self.evaluate(method=b"POST")
        self.assertEqual(result.decision, WARN)
        self.assertEqual(result.reason, REASON_UNVERIFIED_EXTERNAL_WRITE)

    def test_lowercase_method_token_is_not_treated_as_standard_uppercase(self):
        result = self.evaluate(method=b"post")
        self.assertEqual(result.decision, REVIEW)
        self.assertEqual(result.reason, REASON_UNSUPPORTED_METHOD)

    def test_supported_safe_methods_allow_first_party_host(self):
        for method in (b"GET", b"HEAD", b"OPTIONS"):
            with self.subTest(method=method):
                result = self.first_party(method=method)
                self.assertEqual(result.decision, ALLOW)
                self.assertEqual(result.reason, REASON_ALLOWED_FIRST_PARTY)

    def test_quarantined_external_host_is_blocked(self):
        result = self.evaluate(quarantined_host=1)
        self.assertEqual(result.decision, BLOCK)
        self.assertEqual(result.reason, REASON_QUARANTINED_HOST)

    def test_quarantined_first_party_host_is_also_blocked(self):
        result = self.first_party(quarantined_host=1)
        self.assertEqual(result.decision, BLOCK)
        self.assertEqual(result.reason, REASON_QUARANTINED_HOST)

    def test_known_webhook_is_blocked_and_quarantined(self):
        result = self.evaluate(known_webhook=1)
        self.assertEqual(result.decision, BLOCK)
        self.assertEqual(result.reason, REASON_KNOWN_WEBHOOK)
        self.assertEqual(result.quarantine_host, 1)

    def test_sensitive_header_is_blocked_and_quarantined_for_external_host(self):
        result = self.evaluate(has_sensitive_header=1)
        self.assertEqual(result.decision, BLOCK)
        self.assertEqual(result.reason, REASON_SENSITIVE_HEADER)
        self.assertEqual(result.quarantine_host, 1)

    def test_sensitive_query_is_blocked_and_quarantined_for_external_host(self):
        result = self.evaluate(has_sensitive_query=1)
        self.assertEqual(result.decision, BLOCK)
        self.assertEqual(result.reason, REASON_SENSITIVE_QUERY)
        self.assertEqual(result.quarantine_host, 1)

    def test_credential_marker_in_external_body_is_blocked(self):
        result = self.evaluate(body_has_credentials=1)
        self.assertEqual(result.decision, BLOCK)
        self.assertEqual(result.reason, REASON_CREDENTIAL_BODY)

    def test_personal_identifiers_in_external_write_are_blocked(self):
        result = self.evaluate(method=b"PUT", body_has_personal_identifiers=1)
        self.assertEqual(result.decision, BLOCK)
        self.assertEqual(result.reason, REASON_PERSONAL_IDENTIFIER_WRITE)

    def test_personal_identifier_on_external_read_does_not_trigger_write_rule(self):
        result = self.evaluate(method=b"GET", body_has_personal_identifiers=1)
        self.assertEqual(result.decision, ALLOW)
        self.assertEqual(result.reason, REASON_ALLOWED_EXTERNAL_READ)

    def test_uninspectable_external_body_returns_review_in_balanced_mode(self):
        result = self.evaluate(method=b"POST", body_inspection_incomplete=1)
        self.assertEqual(result.decision, REVIEW)
        self.assertEqual(result.reason, REASON_UNINSPECTABLE_BODY)

    def test_uninspectable_external_body_is_blocked_in_strict_mode(self):
        result = self.evaluate(method=b"POST", strict_mode=1, body_inspection_incomplete=1)
        self.assertEqual(result.decision, BLOCK)
        self.assertEqual(result.reason, REASON_STRICT_EXTERNAL)

    def test_unsupported_scheme_returns_review_not_allow(self):
        result = self.evaluate(scheme=b"ftp")
        self.assertEqual(result.decision, REVIEW)
        self.assertEqual(result.reason, REASON_UNSUPPORTED_SCHEME)

    def test_missing_host_returns_review(self):
        result = self.evaluate(host=None)
        self.assertEqual(result.decision, REVIEW)
        self.assertEqual(result.reason, REASON_INVALID_INPUT)

    def test_null_input_returns_review(self):
        result = self.library.HGPolicyEvaluate(None)
        self.assertEqual(result.decision, REVIEW)
        self.assertEqual(result.reason, REASON_INVALID_INPUT)

    def test_delete_is_classified_as_external_write(self):
        result = self.evaluate(method=b"DELETE")
        self.assertEqual(result.decision, WARN)
        self.assertEqual(result.reason, REASON_UNVERIFIED_EXTERNAL_WRITE)

    def test_panic_lock_does_not_quarantine_hosts(self):
        result = self.evaluate(panic_mode=1)
        self.assertEqual(result.decision, BLOCK)
        self.assertEqual(result.quarantine_host, 0)

    def test_suffix_attack_host_cannot_take_first_party_policy_path(self):
        host_class = self.library.HGHostClassify(b"www.roblox.com.attacker.example")
        result = self.evaluate(host_class=host_class, host=b"www.roblox.com.attacker.example")
        self.assertEqual(host_class, HOST_UNTRUSTED)
        self.assertEqual(result.decision, ALLOW)
        self.assertEqual(result.reason, REASON_ALLOWED_EXTERNAL_READ)

    def test_challenge_vendor_remains_third_party_in_strict_mode(self):
        host_class = self.library.HGHostClassify(b"cdn.arkoselabs.com")
        result = self.evaluate(host_class=host_class, host=b"cdn.arkoselabs.com", strict_mode=1)
        self.assertEqual(host_class, HOST_CHALLENGE_VENDOR)
        self.assertEqual(result.decision, BLOCK)
        self.assertEqual(result.reason, REASON_STRICT_EXTERNAL)

    def test_invalid_host_class_returns_review(self):
        result = self.evaluate(host_class=HOST_INVALID)
        self.assertEqual(result.decision, REVIEW)
        self.assertEqual(result.reason, REASON_HOST_CLASS_INVALID)

    def test_forged_first_party_class_for_external_host_returns_review(self):
        result = self.evaluate(host=b"collector.example", host_class=HOST_ROBLOX_EXACT)
        self.assertEqual(result.decision, REVIEW)
        self.assertEqual(result.reason, REASON_HOST_CLASS_MISMATCH)

    def test_untrusted_class_for_real_first_party_host_returns_review(self):
        result = self.evaluate(host=b"www.roblox.com", host_class=HOST_UNTRUSTED)
        self.assertEqual(result.decision, REVIEW)
        self.assertEqual(result.reason, REASON_HOST_CLASS_MISMATCH)

    def test_sensitive_header_on_first_party_host_returns_review_not_allow(self):
        result = self.first_party(has_sensitive_header=1)
        self.assertEqual(result.decision, REVIEW)
        self.assertEqual(result.reason, REASON_FIRST_PARTY_SENSITIVE_REVIEW)

    def test_sensitive_query_on_first_party_host_returns_review_not_allow(self):
        result = self.first_party(has_sensitive_query=1)
        self.assertEqual(result.decision, REVIEW)
        self.assertEqual(result.reason, REASON_FIRST_PARTY_SENSITIVE_REVIEW)

    def test_credentials_in_first_party_body_returns_review_not_allow(self):
        result = self.first_party(body_has_credentials=1)
        self.assertEqual(result.decision, REVIEW)
        self.assertEqual(result.reason, REASON_FIRST_PARTY_SENSITIVE_REVIEW)

    def test_personal_identifiers_on_first_party_host_return_review(self):
        result = self.first_party(body_has_personal_identifiers=1)
        self.assertEqual(result.decision, REVIEW)
        self.assertEqual(result.reason, REASON_FIRST_PARTY_SENSITIVE_REVIEW)

    def test_first_party_write_requires_endpoint_specific_authorization(self):
        for method in (b"POST", b"PUT", b"PATCH", b"DELETE"):
            with self.subTest(method=method):
                result = self.first_party(method=method)
                self.assertEqual(result.decision, REVIEW)
                self.assertEqual(result.reason, REASON_FIRST_PARTY_WRITE_REVIEW)

    def test_incomplete_first_party_body_returns_review(self):
        result = self.first_party(method=b"POST", body_inspection_incomplete=1)
        self.assertEqual(result.decision, REVIEW)
        self.assertEqual(result.reason, REASON_UNINSPECTABLE_BODY)

    def test_unknown_external_method_returns_review_not_allow(self):
        result = self.evaluate(method=b"PROPFIND")
        self.assertEqual(result.decision, REVIEW)
        self.assertEqual(result.reason, REASON_UNSUPPORTED_METHOD)

    def test_trace_and_connect_are_not_automatically_allowed(self):
        for method in (b"TRACE", b"CONNECT"):
            with self.subTest(method=method):
                result = self.evaluate(method=method)
                self.assertEqual(result.decision, REVIEW)
                self.assertEqual(result.reason, REASON_UNSUPPORTED_METHOD)

    def test_missing_method_returns_review_not_allow(self):
        result = self.evaluate(method=None)
        self.assertEqual(result.decision, REVIEW)
        self.assertEqual(result.reason, REASON_UNSUPPORTED_METHOD)

    def test_reason_and_decision_labels_are_stable(self):
        result = self.evaluate(method=b"POST")
        self.assertEqual(self.library.HGPolicyDecisionName(result.decision), b"WARN")
        self.assertEqual(
            self.library.HGPolicyReasonName(result.reason),
            b"unverified-external-write",
        )
        self.assertEqual(self.library.HGPolicyRiskName(result.risk), b"MEDIUM")

    def test_new_reason_labels_are_stable(self):
        for reason, expected in (
            (REASON_HOST_CLASS_MISMATCH, b"host-class-mismatch"),
            (REASON_UNSUPPORTED_METHOD, b"unsupported-method"),
            (REASON_FIRST_PARTY_SENSITIVE_REVIEW, b"first-party-sensitive-review"),
            (REASON_FIRST_PARTY_WRITE_REVIEW, b"first-party-write-review"),
        ):
            with self.subTest(reason=reason):
                self.assertEqual(self.library.HGPolicyReasonName(reason), expected)


if __name__ == "__main__":
    unittest.main()
