import ctypes
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHADOW_SOURCE = ROOT / "HimayatiShadowPolicy.c"
ENDPOINT_SOURCE = ROOT / "HimayatiEndpointPolicy.c"
HOST_SOURCE = ROOT / "HimayatiHostPolicy.c"
SHADOW_HEADER = ROOT / "HimayatiShadowPolicy.h"
ENDPOINT_HEADER = ROOT / "HimayatiEndpointPolicy.h"
HOST_HEADER = ROOT / "HimayatiHostPolicy.h"

ALLOW = 0
BLOCK = 1
REVIEW = 2

EVENT_WOULD_ALLOW = 0
EVENT_WOULD_BLOCK = 1
EVENT_NEEDS_REVIEW = 2
EVENT_EMERGENCY_BLOCK = 3

ACTION_PASS_THROUGH = 0
ACTION_BLOCK_EMERGENCY = 1

REASON_INVALID_INPUT = 1
REASON_PANIC_LOCK = 2
REASON_QUARANTINED_HOST = 3
REASON_NON_ROBLOX_HOST = 5
REASON_UNSUPPORTED_METHOD = 7
REASON_UNINSPECTABLE_BODY = 8
REASON_ROUTE_NOT_FOUND = 10
REASON_DATA_NOT_AUTHORIZED = 13
REASON_ALLOWED_EXACT_ROUTE = 14
REASON_UNSUPPORTED_SCHEME = 15

DATA_CREDENTIALS = 1 << 0
DATA_PERSONAL = 1 << 1
DATA_HEADERS = 1 << 2
DATA_QUERY = 1 << 3


class EndpointRule(ctypes.Structure):
    _fields_ = [
        ("host", ctypes.c_char_p),
        ("method", ctypes.c_char_p),
        ("path", ctypes.c_char_p),
        ("purpose", ctypes.c_char_p),
        ("evidence_ref", ctypes.c_char_p),
        ("allowed_data_flags", ctypes.c_uint),
        ("allow_write", ctypes.c_int),
    ]


class EndpointInput(ctypes.Structure):
    _fields_ = [
        ("scheme", ctypes.c_char_p),
        ("host", ctypes.c_char_p),
        ("method", ctypes.c_char_p),
        ("path", ctypes.c_char_p),
        ("observed_data_flags", ctypes.c_uint),
        ("uncertain_data_flags", ctypes.c_uint),
        ("body_inspection_complete", ctypes.c_int),
        ("panic_mode", ctypes.c_int),
        ("quarantined_host", ctypes.c_int),
    ]


class ShadowResult(ctypes.Structure):
    _fields_ = [
        ("policy_decision", ctypes.c_int),
        ("policy_reason", ctypes.c_int),
        ("event", ctypes.c_int),
        ("action", ctypes.c_int),
        ("matched_rule_index", ctypes.c_int),
    ]


class ShadowPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        required = (
            SHADOW_SOURCE, ENDPOINT_SOURCE, HOST_SOURCE,
            SHADOW_HEADER, ENDPOINT_HEADER, HOST_HEADER
        )
        for path in required:
            if not path.is_file():
                raise AssertionError(f"Required source file is missing: {path.name}")

        compiler = os.environ.get("CC") or shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
        if not compiler:
            raise unittest.SkipTest("A C compiler (cc, clang, or gcc) is required")

        cls.temp_dir = tempfile.TemporaryDirectory(prefix="himayati-shadow-")
        cls.library_path = Path(cls.temp_dir.name) / "libhimayati_shadow.so"
        command = [
            compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
            "-fPIC", "-shared", str(SHADOW_SOURCE), str(ENDPOINT_SOURCE),
            str(HOST_SOURCE), "-o", str(cls.library_path),
        ]
        completed = subprocess.run(command, text=True, capture_output=True, check=False)
        if completed.returncode != 0:
            raise AssertionError("Shadow module compilation failed:\n" + completed.stdout + completed.stderr)

        cls.library = ctypes.CDLL(str(cls.library_path))
        cls.library.HGShadowPolicyEvaluate.argtypes = [
            ctypes.POINTER(EndpointInput), ctypes.POINTER(EndpointRule), ctypes.c_size_t
        ]
        cls.library.HGShadowPolicyEvaluate.restype = ShadowResult
        cls.library.HGShadowEventName.argtypes = [ctypes.c_int]
        cls.library.HGShadowEventName.restype = ctypes.c_char_p
        cls.library.HGShadowActionName.argtypes = [ctypes.c_int]
        cls.library.HGShadowActionName.restype = ctypes.c_char_p

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "temp_dir"):
            cls.temp_dir.cleanup()

    def make_rule(self, **overrides):
        values = {
            "host": "www.roblox.com",
            "method": "GET",
            "path": "/__himayati_shadow_test__/read",
            "purpose": "unit-test-only",
            "evidence_ref": "fixture-not-production-evidence",
            "allowed_data_flags": 0,
            "allow_write": 0,
        }
        values.update(overrides)
        encoded = {
            key: value.encode("ascii") if isinstance(value, str) else value
            for key, value in values.items()
        }
        return EndpointRule(**encoded)

    def evaluate(self, rules=None, **overrides):
        values = {
            "scheme": "https",
            "host": "www.roblox.com",
            "method": "GET",
            "path": "/__himayati_shadow_test__/read",
            "observed_data_flags": 0,
            "uncertain_data_flags": 0,
            "body_inspection_complete": 1,
            "panic_mode": 0,
            "quarantined_host": 0,
        }
        values.update(overrides)
        encoded = {
            key: value.encode("ascii") if isinstance(value, str) else value
            for key, value in values.items()
        }
        request = EndpointInput(**encoded)
        if rules is None:
            rules = [self.make_rule()]
        array = (EndpointRule * len(rules))(*rules) if rules else None
        result = self.library.HGShadowPolicyEvaluate(ctypes.byref(request), array, len(rules))
        return request, result

    def test_exact_match_reports_would_allow_and_passes_through(self):
        _, result = self.evaluate()
        self.assertEqual(result.policy_decision, ALLOW)
        self.assertEqual(result.policy_reason, REASON_ALLOWED_EXACT_ROUTE)
        self.assertEqual(result.event, EVENT_WOULD_ALLOW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)
        self.assertEqual(result.matched_rule_index, 0)

    def test_unmatched_path_reports_review_but_passes_through(self):
        _, result = self.evaluate(path="/__himayati_shadow_test__/other")
        self.assertEqual(result.policy_decision, REVIEW)
        self.assertEqual(result.policy_reason, REASON_ROUTE_NOT_FOUND)
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_prefix_match_does_not_inherit_shadow_allow(self):
        _, result = self.evaluate(path="/__himayati_shadow_test__/read/extra")
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_http_scheme_is_reviewed_and_not_modified(self):
        _, result = self.evaluate(scheme="http")
        self.assertEqual(result.policy_reason, REASON_UNSUPPORTED_SCHEME)
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_non_http_scheme_is_reviewed(self):
        _, result = self.evaluate(scheme="ftp")
        self.assertEqual(result.policy_decision, REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_non_roblox_host_is_reviewed_without_blocking(self):
        _, result = self.evaluate(host="collector.example")
        self.assertEqual(result.policy_reason, REASON_NON_ROBLOX_HOST)
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_unknown_method_is_reviewed_without_blocking(self):
        _, result = self.evaluate(method="CONNECT")
        self.assertEqual(result.policy_reason, REASON_UNSUPPORTED_METHOD)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_case_changed_method_is_reviewed_without_blocking(self):
        _, result = self.evaluate(method="get")
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_credentials_not_allowed_by_route_are_reviewed(self):
        _, result = self.evaluate(observed_data_flags=DATA_CREDENTIALS)
        self.assertEqual(result.policy_reason, REASON_DATA_NOT_AUTHORIZED)
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_exact_route_may_mark_explicitly_permitted_credentials_as_would_allow(self):
        rule = self.make_rule(allowed_data_flags=DATA_CREDENTIALS)
        _, result = self.evaluate(rules=[rule], observed_data_flags=DATA_CREDENTIALS)
        self.assertEqual(result.policy_decision, ALLOW)
        self.assertEqual(result.event, EVENT_WOULD_ALLOW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_personal_identifier_not_allowed_is_reviewed(self):
        _, result = self.evaluate(observed_data_flags=DATA_PERSONAL)
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_sensitive_header_not_allowed_is_reviewed(self):
        _, result = self.evaluate(observed_data_flags=DATA_HEADERS)
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_sensitive_query_not_allowed_is_reviewed(self):
        _, result = self.evaluate(observed_data_flags=DATA_QUERY)
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_uninspectable_body_is_reviewed_without_blocking(self):
        _, result = self.evaluate(body_inspection_complete=0)
        self.assertEqual(result.policy_reason, REASON_UNINSPECTABLE_BODY)
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_unauthorized_write_is_reviewed_without_blocking(self):
        rule = self.make_rule(method="POST", path="/__himayati_shadow_test__/write", allow_write=0)
        _, result = self.evaluate(rules=[rule], method="POST", path="/__himayati_shadow_test__/write")
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_authorized_write_is_reported_as_would_allow_but_passes_through(self):
        rule = self.make_rule(method="POST", path="/__himayati_shadow_test__/write", allow_write=1)
        _, result = self.evaluate(rules=[rule], method="POST", path="/__himayati_shadow_test__/write")
        self.assertEqual(result.event, EVENT_WOULD_ALLOW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_duplicate_rules_are_reviewed_without_blocking(self):
        _, result = self.evaluate(rules=[self.make_rule(), self.make_rule()])
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_empty_ruleset_is_reviewed_without_blocking(self):
        _, result = self.evaluate(rules=[])
        self.assertEqual(result.policy_reason, REASON_ROUTE_NOT_FOUND)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_invalid_ruleset_is_reviewed_without_blocking(self):
        invalid = self.make_rule(host="collector.example")
        _, result = self.evaluate(rules=[invalid])
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_rule_count_over_limit_is_reviewed_without_blocking(self):
        _, result = self.evaluate(rules=[self.make_rule()] * 33)
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_panic_lock_remains_enforced(self):
        _, result = self.evaluate(panic_mode=1)
        self.assertEqual(result.policy_decision, BLOCK)
        self.assertEqual(result.policy_reason, REASON_PANIC_LOCK)
        self.assertEqual(result.event, EVENT_EMERGENCY_BLOCK)
        self.assertEqual(result.action, ACTION_BLOCK_EMERGENCY)

    def test_quarantine_remains_enforced(self):
        _, result = self.evaluate(quarantined_host=1)
        self.assertEqual(result.policy_decision, BLOCK)
        self.assertEqual(result.policy_reason, REASON_QUARANTINED_HOST)
        self.assertEqual(result.event, EVENT_EMERGENCY_BLOCK)
        self.assertEqual(result.action, ACTION_BLOCK_EMERGENCY)

    def test_panic_lock_precedes_an_exact_allow_rule(self):
        _, result = self.evaluate(panic_mode=1)
        self.assertEqual(result.event, EVENT_EMERGENCY_BLOCK)
        self.assertEqual(result.action, ACTION_BLOCK_EMERGENCY)

    def test_quarantine_precedes_an_exact_allow_rule(self):
        _, result = self.evaluate(quarantined_host=1)
        self.assertEqual(result.event, EVENT_EMERGENCY_BLOCK)
        self.assertEqual(result.action, ACTION_BLOCK_EMERGENCY)

    def test_null_input_is_reviewed_without_blocking(self):
        result = self.library.HGShadowPolicyEvaluate(None, None, 0)
        self.assertEqual(result.policy_decision, REVIEW)
        self.assertEqual(result.policy_reason, REASON_INVALID_INPUT)
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_shadow_evaluation_does_not_mutate_request_fields(self):
        request, _ = self.evaluate()
        self.assertEqual(request.scheme, b"https")
        self.assertEqual(request.host, b"www.roblox.com")
        self.assertEqual(request.method, b"GET")
        self.assertEqual(request.path, b"/__himayati_shadow_test__/read")
        self.assertEqual(request.observed_data_flags, 0)

    def test_result_contains_only_enum_and_index_fields(self):
        self.assertEqual(ctypes.sizeof(ShadowResult), 20)
        self.assertEqual([name for name, _ in ShadowResult._fields_], [
            "policy_decision", "policy_reason", "event", "action", "matched_rule_index"
        ])

    def test_event_labels_are_stable(self):
        self.assertEqual(self.library.HGShadowEventName(EVENT_WOULD_ALLOW), b"would-allow")
        self.assertEqual(self.library.HGShadowEventName(EVENT_WOULD_BLOCK), b"would-block")
        self.assertEqual(self.library.HGShadowEventName(EVENT_NEEDS_REVIEW), b"needs-review")
        self.assertEqual(self.library.HGShadowEventName(EVENT_EMERGENCY_BLOCK), b"emergency-block")

    def test_action_labels_are_stable(self):
        self.assertEqual(self.library.HGShadowActionName(ACTION_PASS_THROUGH), b"pass-through")
        self.assertEqual(self.library.HGShadowActionName(ACTION_BLOCK_EMERGENCY), b"block-emergency")

    def test_shadow_module_does_not_disclose_request_data_in_result(self):
        _, result = self.evaluate(
            host="www.roblox.com",
            path="/__himayati_shadow_test__/read"
        )
        self.assertFalse(hasattr(result, "host"))
        self.assertFalse(hasattr(result, "path"))
        self.assertFalse(hasattr(result, "headers"))
        self.assertFalse(hasattr(result, "body"))
        self.assertFalse(hasattr(result, "token"))

    def test_null_rules_pointer_with_nonzero_count_is_reviewed(self):
        request = EndpointInput(
            b"https", b"www.roblox.com", b"GET",
            b"/__himayati_shadow_test__/read", 0, 1, 0, 0
        )
        result = self.library.HGShadowPolicyEvaluate(ctypes.byref(request), None, 1)
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)


if __name__ == "__main__":
    unittest.main()
