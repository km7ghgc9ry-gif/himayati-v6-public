import ctypes
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REDIRECT_SOURCE = ROOT / "HimayatiRedirectPolicy.c"
SHADOW_SOURCE = ROOT / "HimayatiShadowPolicy.c"
ENDPOINT_SOURCE = ROOT / "HimayatiEndpointPolicy.c"
HOST_SOURCE = ROOT / "HimayatiHostPolicy.c"
REDIRECT_HEADER = ROOT / "HimayatiRedirectPolicy.h"
SHADOW_HEADER = ROOT / "HimayatiShadowPolicy.h"
ENDPOINT_HEADER = ROOT / "HimayatiEndpointPolicy.h"
HOST_HEADER = ROOT / "HimayatiHostPolicy.h"

EVENT_INVALID_INPUT = 0
EVENT_NOT_A_REDIRECT = 1
EVENT_HOP_LIMIT_REVIEW = 2
EVENT_WOULD_ALLOW = 3
EVENT_WOULD_BLOCK = 4
EVENT_NEEDS_REVIEW = 5
EVENT_EMERGENCY_BLOCK = 6

REASON_INVALID_INPUT = 1
REASON_NON_REDIRECT_STATUS = 2
REASON_HOP_LIMIT_EXCEEDED = 3
REASON_INVALID_SOURCE_ORIGIN = 4
REASON_DESTINATION_PORT_NOT_443 = 5

ACTION_PASS_THROUGH = 0
ACTION_BLOCK_EMERGENCY = 1

DECISION_ALLOW = 0
DECISION_BLOCK = 1
DECISION_REVIEW = 2

ENDPOINT_REASON_INVALID_INPUT = 1
ENDPOINT_REASON_PANIC_LOCK = 2
ENDPOINT_REASON_QUARANTINED_HOST = 3
ENDPOINT_REASON_NON_ROBLOX_HOST = 5
ENDPOINT_REASON_UNSUPPORTED_SCHEME = 15
ENDPOINT_REASON_ALLOWED_EXACT_ROUTE = 14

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


class RedirectInput(ctypes.Structure):
    _fields_ = [
        ("response_status", ctypes.c_int),
        ("hop_number", ctypes.c_uint),
        ("source_scheme", ctypes.c_char_p),
        ("source_host", ctypes.c_char_p),
        ("source_port", ctypes.c_uint),
        ("destination", EndpointInput),
        ("destination_port", ctypes.c_uint),
    ]


class RedirectResult(ctypes.Structure):
    _fields_ = [
        ("event", ctypes.c_int),
        ("reason", ctypes.c_int),
        ("action", ctypes.c_int),
        ("destination_decision", ctypes.c_int),
        ("destination_reason", ctypes.c_int),
        ("response_status", ctypes.c_int),
        ("hop_number", ctypes.c_uint),
        ("origin_changed", ctypes.c_int),
        ("matched_rule_index", ctypes.c_int),
    ]


class RedirectPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        required = (
            REDIRECT_SOURCE, SHADOW_SOURCE, ENDPOINT_SOURCE, HOST_SOURCE,
            REDIRECT_HEADER, SHADOW_HEADER, ENDPOINT_HEADER, HOST_HEADER
        )
        for path in required:
            if not path.is_file():
                raise AssertionError(f"Required source file is missing: {path.name}")

        compiler = os.environ.get("CC") or shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
        if not compiler:
            raise unittest.SkipTest("A C compiler (cc, clang, or gcc) is required")

        cls.temp_dir = tempfile.TemporaryDirectory(prefix="himayati-redirect-")
        cls.library_path = Path(cls.temp_dir.name) / "libhimayati_redirect.so"
        command = [
            compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
            "-fPIC", "-shared", str(REDIRECT_SOURCE), str(SHADOW_SOURCE),
            str(ENDPOINT_SOURCE), str(HOST_SOURCE), "-o", str(cls.library_path),
        ]
        completed = subprocess.run(command, text=True, capture_output=True, check=False)
        if completed.returncode != 0:
            raise AssertionError("Redirect policy compilation failed:\n" + completed.stdout + completed.stderr)

        cls.library = ctypes.CDLL(str(cls.library_path))
        cls.library.HGRedirectPolicyEvaluate.argtypes = [
            ctypes.POINTER(RedirectInput), ctypes.POINTER(EndpointRule), ctypes.c_size_t
        ]
        cls.library.HGRedirectPolicyEvaluate.restype = RedirectResult
        cls.library.HGRedirectEventName.argtypes = [ctypes.c_int]
        cls.library.HGRedirectEventName.restype = ctypes.c_char_p
        cls.library.HGRedirectReasonName.argtypes = [ctypes.c_int]
        cls.library.HGRedirectReasonName.restype = ctypes.c_char_p
        cls.library.HGRedirectActionName.argtypes = [ctypes.c_int]
        cls.library.HGRedirectActionName.restype = ctypes.c_char_p

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "temp_dir"):
            cls.temp_dir.cleanup()

    def make_rule(self, **overrides):
        values = {
            "host": "www.roblox.com",
            "method": "GET",
            "path": "/__himayati_redirect_test__/next",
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
        destination_values = {
            "scheme": "https",
            "host": "www.roblox.com",
            "method": "GET",
            "path": "/__himayati_redirect_test__/next",
            "observed_data_flags": 0,
            "uncertain_data_flags": 0,
            "body_inspection_complete": 1,
            "panic_mode": 0,
            "quarantined_host": 0,
        }
        source_values = {
            "source_scheme": "https",
            "source_host": "www.roblox.com",
            "source_port": 443,
            "response_status": 302,
            "hop_number": 1,
            "destination_port": 443,
        }
        dest_override = overrides.pop("destination", {})
        source_values.update(overrides)
        destination_values.update(dest_override)
        encoded_source = {
            key: value.encode("ascii") if isinstance(value, str) else value
            for key, value in source_values.items()
        }
        encoded_destination = {
            key: value.encode("ascii") if isinstance(value, str) else value
            for key, value in destination_values.items()
        }
        request = RedirectInput(
            response_status=encoded_source["response_status"],
            hop_number=encoded_source["hop_number"],
            source_scheme=encoded_source["source_scheme"],
            source_host=encoded_source["source_host"],
            source_port=encoded_source["source_port"],
            destination=EndpointInput(**encoded_destination),
            destination_port=encoded_source["destination_port"],
        )
        if rules is None:
            rules = [self.make_rule()]
        array = (EndpointRule * len(rules))(*rules) if rules else None
        result = self.library.HGRedirectPolicyEvaluate(
            ctypes.byref(request), array, len(rules)
        )
        return request, result

    def test_exact_same_origin_redirect_would_allow_and_pass_through(self):
        _, result = self.evaluate()
        self.assertEqual(result.event, EVENT_WOULD_ALLOW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)
        self.assertEqual(result.destination_decision, DECISION_ALLOW)
        self.assertEqual(result.destination_reason, ENDPOINT_REASON_ALLOWED_EXACT_ROUTE)
        self.assertEqual(result.origin_changed, 0)
        self.assertEqual(result.matched_rule_index, 0)

    def test_cross_host_redirect_is_re_evaluated_and_reviewed(self):
        _, result = self.evaluate(destination={"host": "collector.example"})
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)
        self.assertEqual(result.destination_reason, ENDPOINT_REASON_NON_ROBLOX_HOST)
        self.assertEqual(result.origin_changed, 1)

    def test_cross_scheme_redirect_is_reviewed_as_https_downgrade(self):
        _, result = self.evaluate(destination={"scheme": "http"})
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)
        self.assertEqual(result.destination_reason, ENDPOINT_REASON_UNSUPPORTED_SCHEME)
        self.assertEqual(result.origin_changed, 1)

    def test_cross_port_redirect_is_reviewed(self):
        _, result = self.evaluate(destination_port=8443)
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.reason, REASON_DESTINATION_PORT_NOT_443)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)
        self.assertEqual(result.destination_reason, 0)

    def test_redirect_status_codes_supported_by_model(self):
        for status in (300, 301, 302, 303, 307, 308):
            with self.subTest(status=status):
                _, result = self.evaluate(response_status=status)
                self.assertEqual(result.event, EVENT_WOULD_ALLOW)
                self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_non_redirect_status_304_is_not_followed(self):
        _, result = self.evaluate(response_status=304)
        self.assertEqual(result.event, EVENT_NOT_A_REDIRECT)
        self.assertEqual(result.reason, REASON_NON_REDIRECT_STATUS)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_unsupported_status_305_is_not_followed(self):
        _, result = self.evaluate(response_status=305)
        self.assertEqual(result.event, EVENT_NOT_A_REDIRECT)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_unsupported_status_306_is_not_followed(self):
        _, result = self.evaluate(response_status=306)
        self.assertEqual(result.event, EVENT_NOT_A_REDIRECT)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_out_of_range_status_is_not_followed(self):
        _, result = self.evaluate(response_status=299)
        self.assertEqual(result.event, EVENT_NOT_A_REDIRECT)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_first_hop_is_one_based(self):
        _, result = self.evaluate(hop_number=1)
        self.assertEqual(result.hop_number, 1)
        self.assertEqual(result.event, EVENT_WOULD_ALLOW)

    def test_zero_hop_number_is_invalid(self):
        _, result = self.evaluate(hop_number=0)
        self.assertEqual(result.event, EVENT_INVALID_INPUT)
        self.assertEqual(result.reason, REASON_INVALID_INPUT)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_maximum_observed_hop_is_allowed_to_be_evaluated(self):
        _, result = self.evaluate(hop_number=10)
        self.assertEqual(result.event, EVENT_WOULD_ALLOW)
        self.assertEqual(result.hop_number, 10)

    def test_hop_above_observer_limit_requires_review(self):
        _, result = self.evaluate(hop_number=11)
        self.assertEqual(result.event, EVENT_HOP_LIMIT_REVIEW)
        self.assertEqual(result.reason, REASON_HOP_LIMIT_EXCEEDED)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_panic_lock_overrides_hop_limit(self):
        _, result = self.evaluate(hop_number=11, destination={"panic_mode": 1})
        self.assertEqual(result.event, EVENT_EMERGENCY_BLOCK)
        self.assertEqual(result.action, ACTION_BLOCK_EMERGENCY)
        self.assertEqual(result.destination_reason, ENDPOINT_REASON_PANIC_LOCK)

    def test_quarantine_overrides_hop_limit(self):
        _, result = self.evaluate(hop_number=11, destination={"quarantined_host": 1})
        self.assertEqual(result.event, EVENT_EMERGENCY_BLOCK)
        self.assertEqual(result.action, ACTION_BLOCK_EMERGENCY)
        self.assertEqual(result.destination_reason, ENDPOINT_REASON_QUARANTINED_HOST)

    def test_invalid_source_host_requires_review(self):
        _, result = self.evaluate(source_host="not a valid host")
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.reason, REASON_INVALID_SOURCE_ORIGIN)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_invalid_source_scheme_requires_review(self):
        _, result = self.evaluate(source_scheme="ftp")
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.reason, REASON_INVALID_SOURCE_ORIGIN)

    def test_zero_source_port_requires_review(self):
        _, result = self.evaluate(source_port=0)
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.reason, REASON_INVALID_SOURCE_ORIGIN)

    def test_out_of_range_source_port_requires_review(self):
        _, result = self.evaluate(source_port=65536)
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.reason, REASON_INVALID_SOURCE_ORIGIN)

    def test_zero_destination_port_requires_review(self):
        _, result = self.evaluate(destination_port=0)
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.reason, REASON_INVALID_SOURCE_ORIGIN)

    def test_out_of_range_destination_port_requires_review(self):
        _, result = self.evaluate(destination_port=65536)
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.reason, REASON_INVALID_SOURCE_ORIGIN)

    def test_same_origin_host_case_and_root_dot_are_normalized(self):
        _, result = self.evaluate(
            source_host="WWW.ROBLOX.COM.",
            destination={"host": "www.roblox.com"}
        )
        self.assertEqual(result.event, EVENT_WOULD_ALLOW)
        self.assertEqual(result.origin_changed, 0)

    def test_origin_port_change_is_detected(self):
        _, result = self.evaluate(source_port=444)
        self.assertEqual(result.event, EVENT_WOULD_ALLOW)
        self.assertEqual(result.origin_changed, 1)

    def test_origin_scheme_change_is_detected(self):
        _, result = self.evaluate(source_scheme="http", source_port=80)
        self.assertEqual(result.event, EVENT_WOULD_ALLOW)
        self.assertEqual(result.origin_changed, 1)

    def test_same_nonstandard_port_preserves_same_origin_flag_while_reviewing(self):
        _, result = self.evaluate(source_port=8443, destination_port=8443)
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.reason, REASON_DESTINATION_PORT_NOT_443)
        self.assertEqual(result.origin_changed, 0)

    def test_redirect_uses_actual_new_request_method_for_303(self):
        # For 303, URLSession normally supplies the effective new method.
        # The adapter must pass that method rather than infer it in this module.
        _, result = self.evaluate(
            response_status=303,
            destination={"method": "GET"}
        )
        self.assertEqual(result.event, EVENT_WOULD_ALLOW)

    def test_redirect_uses_actual_new_request_method_for_307(self):
        rule = self.make_rule(
            method="POST",
            path="/__himayati_redirect_test__/write",
            allow_write=1
        )
        _, result = self.evaluate(
            rules=[rule],
            response_status=307,
            destination={
                "method": "POST",
                "path": "/__himayati_redirect_test__/write"
            }
        )
        self.assertEqual(result.event, EVENT_WOULD_ALLOW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_redirect_with_unexpected_method_requires_review(self):
        _, result = self.evaluate(destination={"method": "CONNECT"})
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_redirect_to_unmatched_path_requires_review(self):
        _, result = self.evaluate(destination={"path": "/other"})
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_sensitive_data_in_destination_requires_review(self):
        _, result = self.evaluate(
            destination={"observed_data_flags": DATA_CREDENTIALS}
        )
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_duplicate_rules_require_review(self):
        _, result = self.evaluate(rules=[self.make_rule(), self.make_rule()])
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)

    def test_empty_rules_require_review(self):
        _, result = self.evaluate(rules=[])
        self.assertEqual(result.event, EVENT_NEEDS_REVIEW)

    def test_null_input_requires_review_without_blocking(self):
        result = self.library.HGRedirectPolicyEvaluate(None, None, 0)
        self.assertEqual(result.event, EVENT_INVALID_INPUT)
        self.assertEqual(result.action, ACTION_PASS_THROUGH)

    def test_result_has_no_url_or_request_string_fields(self):
        self.assertEqual([name for name, _ in RedirectResult._fields_], [
            "event", "reason", "action", "destination_decision",
            "destination_reason", "response_status", "hop_number",
            "origin_changed", "matched_rule_index"
        ])

    def test_event_labels_are_stable(self):
        self.assertEqual(self.library.HGRedirectEventName(EVENT_WOULD_ALLOW), b"would-allow")
        self.assertEqual(self.library.HGRedirectEventName(EVENT_NEEDS_REVIEW), b"needs-review")
        self.assertEqual(self.library.HGRedirectEventName(EVENT_EMERGENCY_BLOCK), b"emergency-block")

    def test_reason_labels_are_stable(self):
        self.assertEqual(self.library.HGRedirectReasonName(REASON_HOP_LIMIT_EXCEEDED), b"hop-limit-exceeded")
        self.assertEqual(self.library.HGRedirectReasonName(REASON_DESTINATION_PORT_NOT_443), b"destination-port-not-443")

    def test_action_labels_are_stable(self):
        self.assertEqual(self.library.HGRedirectActionName(ACTION_PASS_THROUGH), b"pass-through")
        self.assertEqual(self.library.HGRedirectActionName(ACTION_BLOCK_EMERGENCY), b"block-emergency")


if __name__ == "__main__":
    unittest.main()
