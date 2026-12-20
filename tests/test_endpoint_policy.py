import ctypes
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENDPOINT_SOURCE = ROOT / "HimayatiEndpointPolicy.c"
HOST_SOURCE = ROOT / "HimayatiHostPolicy.c"
ENDPOINT_HEADER = ROOT / "HimayatiEndpointPolicy.h"
HOST_HEADER = ROOT / "HimayatiHostPolicy.h"

ALLOW = 0
BLOCK = 1
REVIEW = 2

REASON_INVALID_INPUT = 1
REASON_INVALID_PATH = 6
REASON_PANIC_LOCK = 2
REASON_QUARANTINED_HOST = 3
REASON_INVALID_HOST = 4
REASON_NON_ROBLOX_HOST = 5
REASON_UNSUPPORTED_METHOD = 7
REASON_UNINSPECTABLE_BODY = 8
REASON_INVALID_RULESET = 9
REASON_ROUTE_NOT_FOUND = 10
REASON_AMBIGUOUS_ROUTE = 11
REASON_WRITE_NOT_AUTHORIZED = 12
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


class EndpointResult(ctypes.Structure):
    _fields_ = [
        ("decision", ctypes.c_int),
        ("reason", ctypes.c_int),
        ("matched_rule_index", ctypes.c_int),
    ]


class EndpointPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for required in (ENDPOINT_SOURCE, HOST_SOURCE, ENDPOINT_HEADER, HOST_HEADER):
            if not required.is_file():
                raise AssertionError(f"Required source file is missing: {required.name}")

        compiler = os.environ.get("CC") or shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
        if not compiler:
            raise unittest.SkipTest("A C compiler (cc, clang, or gcc) is required")

        cls.temp_dir = tempfile.TemporaryDirectory(prefix="himayati-endpoint-")
        cls.library_path = Path(cls.temp_dir.name) / "libhimayati_endpoint.so"
        command = [
            compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
            "-fPIC", "-shared", str(ENDPOINT_SOURCE), str(HOST_SOURCE),
            "-o", str(cls.library_path),
        ]
        completed = subprocess.run(command, text=True, capture_output=True, check=False)
        if completed.returncode != 0:
            raise AssertionError("Endpoint engine compilation failed:\n" + completed.stdout + completed.stderr)

        cls.library = ctypes.CDLL(str(cls.library_path))
        cls.library.HGEndpointPolicyEvaluate.argtypes = [
            ctypes.POINTER(EndpointInput), ctypes.POINTER(EndpointRule), ctypes.c_size_t
        ]
        cls.library.HGEndpointPolicyEvaluate.restype = EndpointResult

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "temp_dir"):
            cls.temp_dir.cleanup()

    def make_rule(self, **overrides):
        values = {
            "host": "www.roblox.com",
            "method": "GET",
            "path": "/__himayati_test__/read",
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
            "path": "/__himayati_test__/read",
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
        result = self.library.HGEndpointPolicyEvaluate(
            ctypes.byref(request), array, len(rules)
        )
        return result

    def test_exact_documented_host_method_and_path_allow(self):
        result = self.evaluate()
        self.assertEqual((result.decision, result.reason, result.matched_rule_index),
                         (ALLOW, REASON_ALLOWED_EXACT_ROUTE, 0))

    def test_path_prefix_is_not_an_exact_route_match(self):
        result = self.evaluate(path="/__himayati_test__/read/extra")
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_ROUTE_NOT_FOUND))

    def test_path_case_is_significant(self):
        result = self.evaluate(path="/__HIMAYATI_TEST__/read")
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_ROUTE_NOT_FOUND))

    def test_method_is_part_of_the_exact_route(self):
        result = self.evaluate(method="HEAD")
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_ROUTE_NOT_FOUND))

    def test_method_case_is_not_normalized(self):
        result = self.evaluate(method="get")
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_UNSUPPORTED_METHOD))

    def test_unknown_method_requires_review(self):
        result = self.evaluate(method="CONNECT")
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_UNSUPPORTED_METHOD))

    def test_missing_method_requires_review(self):
        result = self.evaluate(method=None)
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_INPUT))

    def test_http_scheme_is_not_automatically_authorized(self):
        result = self.evaluate(scheme="http")
        self.assertEqual((result.decision, result.reason),
                         (REVIEW, REASON_UNSUPPORTED_SCHEME))

    def test_non_http_scheme_is_not_authorized(self):
        result = self.evaluate(scheme="ftp")
        self.assertEqual((result.decision, result.reason),
                         (REVIEW, REASON_UNSUPPORTED_SCHEME))

    def test_third_party_host_never_uses_roblox_route_rule(self):
        result = self.evaluate(host="collector.example")
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_NON_ROBLOX_HOST))

    def test_invalid_host_requires_review(self):
        result = self.evaluate(host="not a host")
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_HOST))

    def test_root_domain_is_not_assumed_first_party(self):
        result = self.evaluate(host="roblox.com")
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_NON_ROBLOX_HOST))

    def test_host_case_and_one_terminal_dot_are_canonical_for_match(self):
        rule = self.make_rule(host="WWW.ROBLOX.COM.")
        result = self.evaluate(host="www.roblox.com", rules=[rule])
        self.assertEqual((result.decision, result.reason), (ALLOW, REASON_ALLOWED_EXACT_ROUTE))

    def test_no_rules_defaults_to_review(self):
        result = self.evaluate(rules=[])
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_ROUTE_NOT_FOUND))

    def test_null_input_requires_review(self):
        result = self.library.HGEndpointPolicyEvaluate(None, None, 0)
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_INPUT))

    def test_panic_lock_blocks_even_when_route_matches(self):
        result = self.evaluate(panic_mode=1)
        self.assertEqual((result.decision, result.reason), (BLOCK, REASON_PANIC_LOCK))

    def test_quarantine_blocks_even_when_route_matches(self):
        result = self.evaluate(quarantined_host=1)
        self.assertEqual((result.decision, result.reason), (BLOCK, REASON_QUARANTINED_HOST))

    def test_uninspectable_body_requires_review_even_when_route_matches(self):
        result = self.evaluate(body_inspection_complete=0)
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_UNINSPECTABLE_BODY))

    def test_confirmed_unauthorized_data_takes_precedence_over_body_incomplete(self):
        result = self.evaluate(
            observed_data_flags=DATA_CREDENTIALS,
            body_inspection_complete=0
        )
        self.assertEqual((result.decision, result.reason, result.matched_rule_index),
                         (REVIEW, REASON_DATA_NOT_AUTHORIZED, 0))

    def test_confirmed_authorized_data_with_uncertainty_stays_review(self):
        rule = self.make_rule(allowed_data_flags=DATA_CREDENTIALS)
        result = self.evaluate(
            rules=[rule],
            observed_data_flags=DATA_CREDENTIALS,
            uncertain_data_flags=DATA_PERSONAL,
            body_inspection_complete=0
        )
        self.assertEqual((result.decision, result.reason, result.matched_rule_index),
                         (REVIEW, REASON_UNINSPECTABLE_BODY, 0))

    def test_unknown_uncertain_data_flags_require_review(self):
        result = self.evaluate(uncertain_data_flags=1 << 15)
        self.assertEqual((result.decision, result.reason),
                         (REVIEW, REASON_INVALID_INPUT))

    def test_credentials_are_not_allowed_unless_the_exact_rule_grants_them(self):
        result = self.evaluate(observed_data_flags=DATA_CREDENTIALS)
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_DATA_NOT_AUTHORIZED))

    def test_exact_rule_can_explicitly_allow_declared_credentials(self):
        rule = self.make_rule(allowed_data_flags=DATA_CREDENTIALS)
        result = self.evaluate(rules=[rule], observed_data_flags=DATA_CREDENTIALS)
        self.assertEqual((result.decision, result.reason), (ALLOW, REASON_ALLOWED_EXACT_ROUTE))

    def test_personal_identifiers_need_explicit_rule_permission(self):
        result = self.evaluate(observed_data_flags=DATA_PERSONAL)
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_DATA_NOT_AUTHORIZED))

    def test_sensitive_headers_need_explicit_rule_permission(self):
        result = self.evaluate(observed_data_flags=DATA_HEADERS)
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_DATA_NOT_AUTHORIZED))

    def test_sensitive_query_needs_explicit_rule_permission(self):
        result = self.evaluate(observed_data_flags=DATA_QUERY)
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_DATA_NOT_AUTHORIZED))

    def test_combined_data_flags_require_every_flag_to_be_granted(self):
        rule = self.make_rule(allowed_data_flags=DATA_CREDENTIALS | DATA_HEADERS)
        result = self.evaluate(rules=[rule], observed_data_flags=DATA_CREDENTIALS | DATA_QUERY)
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_DATA_NOT_AUTHORIZED))

    def test_write_route_requires_explicit_write_capability(self):
        rule = self.make_rule(method="POST", path="/__himayati_test__/write", allow_write=0)
        result = self.evaluate(rules=[rule], method="POST", path="/__himayati_test__/write")
        self.assertEqual((result.decision, result.reason, result.matched_rule_index),
                         (REVIEW, REASON_WRITE_NOT_AUTHORIZED, 0))

    def test_explicitly_authorized_exact_write_route_can_allow(self):
        rule = self.make_rule(method="POST", path="/__himayati_test__/write", allow_write=1)
        result = self.evaluate(rules=[rule], method="POST", path="/__himayati_test__/write")
        self.assertEqual((result.decision, result.reason), (ALLOW, REASON_ALLOWED_EXACT_ROUTE))

    def test_write_route_does_not_match_read_rule(self):
        result = self.evaluate(method="POST", path="/__himayati_test__/read")
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_ROUTE_NOT_FOUND))

    def test_duplicate_exact_rules_are_ambiguous(self):
        first = self.make_rule()
        second = self.make_rule(allowed_data_flags=DATA_CREDENTIALS)
        result = self.evaluate(rules=[first, second])
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_AMBIGUOUS_ROUTE))

    def test_path_must_be_absolute(self):
        result = self.evaluate(path="relative/path")
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_PATH))

    def test_path_query_is_rejected(self):
        result = self.evaluate(path="/__himayati_test__/read?token=x")
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_PATH))

    def test_path_fragment_is_rejected(self):
        result = self.evaluate(path="/__himayati_test__/read#fragment")
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_PATH))

    def test_percent_encoded_path_is_rejected_without_normalization(self):
        result = self.evaluate(path="/__himayati_test__/%72ead")
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_PATH))

    def test_backslash_path_is_rejected(self):
        result = self.evaluate(path="/__himayati_test__\\read")
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_PATH))

    def test_duplicate_slashes_are_rejected(self):
        result = self.evaluate(path="/__himayati_test__//read")
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_PATH))

    def test_dot_segment_is_rejected(self):
        result = self.evaluate(path="/__himayati_test__/./read")
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_PATH))

    def test_parent_segment_is_rejected(self):
        result = self.evaluate(path="/__himayati_test__/../read")
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_PATH))

    def test_control_and_space_characters_are_rejected(self):
        result = self.evaluate(path="/__himayati_test__/read now")
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_PATH))

    def test_non_ascii_path_is_rejected(self):
        with self.assertRaises(UnicodeEncodeError):
            self.evaluate(path="/__himayati_test__/قائمة")

    def test_invalid_rule_host_rejects_entire_ruleset(self):
        rule = self.make_rule(host="collector.example")
        result = self.evaluate(rules=[rule])
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_RULESET))

    def test_invalid_rule_path_rejects_entire_ruleset(self):
        rule = self.make_rule(path="/../read")
        result = self.evaluate(rules=[rule])
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_RULESET))

    def test_invalid_rule_method_rejects_entire_ruleset(self):
        rule = self.make_rule(method="trace")
        result = self.evaluate(rules=[rule])
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_RULESET))

    def test_rule_requires_purpose_metadata(self):
        rule = self.make_rule(purpose="")
        result = self.evaluate(rules=[rule])
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_RULESET))

    def test_rule_requires_evidence_reference_metadata(self):
        rule = self.make_rule(evidence_ref="")
        result = self.evaluate(rules=[rule])
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_RULESET))

    def test_rule_rejects_unknown_data_flag_bits(self):
        rule = self.make_rule(allowed_data_flags=1 << 15)
        result = self.evaluate(rules=[rule])
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_RULESET))

    def test_read_rule_cannot_claim_write_capability(self):
        rule = self.make_rule(allow_write=1)
        result = self.evaluate(rules=[rule])
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_RULESET))

    def test_invalid_write_flag_value_rejects_ruleset(self):
        rule = self.make_rule(method="POST", path="/__himayati_test__/write", allow_write=2)
        result = self.evaluate(rules=[rule], method="POST", path="/__himayati_test__/write")
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_RULESET))

    def test_null_rules_with_nonzero_count_requires_review(self):
        request = EndpointInput(b"https", b"www.roblox.com", b"GET", b"/__himayati_test__/read", 0, 0, 1, 0, 0)
        result = self.library.HGEndpointPolicyEvaluate(ctypes.byref(request), None, 1)
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_RULESET))

    def test_rule_count_above_limit_requires_review(self):
        result = self.evaluate(rules=[self.make_rule()] * 33)
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_RULESET))

    def test_unknown_observed_data_flag_requires_review(self):
        result = self.evaluate(observed_data_flags=1 << 15)
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_INPUT))

    def test_invalid_body_inspection_flag_requires_review(self):
        result = self.evaluate(body_inspection_complete=2)
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_INVALID_INPUT))

    def test_required_challenge_vendor_is_not_a_roblox_endpoint_host(self):
        result = self.evaluate(host="cdn.arkoselabs.com")
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_NON_ROBLOX_HOST))

    def test_trailing_slash_is_a_distinct_exact_path(self):
        result = self.evaluate(path="/__himayati_test__/read/")
        self.assertEqual((result.decision, result.reason), (REVIEW, REASON_ROUTE_NOT_FOUND))

    def test_path_with_semicolon_is_exactly_matchable(self):
        path = "/__himayati_test__/read;v=1"
        rule = self.make_rule(path=path)
        result = self.evaluate(rules=[rule], path=path)
        self.assertEqual((result.decision, result.reason), (ALLOW, REASON_ALLOWED_EXACT_ROUTE))


if __name__ == "__main__":
    unittest.main()
