import ctypes
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ADAPTER_SOURCE = ROOT / "HimayatiRequestAdapter.c"
INSPECTOR_SOURCE = ROOT / "HimayatiRequestInspector.c"
SHADOW_SOURCE = ROOT / "HimayatiShadowPolicy.c"
ENDPOINT_SOURCE = ROOT / "HimayatiEndpointPolicy.c"
HOST_SOURCE = ROOT / "HimayatiHostPolicy.c"

ALLOW = 0
BLOCK = 1
REVIEW = 2

SHADOW_WOULD_ALLOW = 0
SHADOW_WOULD_BLOCK = 1
SHADOW_NEEDS_REVIEW = 2
SHADOW_EMERGENCY_BLOCK = 3

ACTION_PASS_THROUGH = 0
ACTION_BLOCK_EMERGENCY = 1

DATA_CREDENTIALS = 1 << 0
DATA_PERSONAL = 1 << 1
DATA_HEADERS = 1 << 2
DATA_QUERY = 1 << 3

BODY_NONE = 0
BODY_FORM = 1
BODY_JSON = 2
BODY_OTHER = 3
BODY_MULTIPART = 4
BODY_COMPRESSED = 5
BODY_BINARY = 6

ADAPTER_OK = 0
ADAPTER_INVALID_INPUT = 1
ADAPTER_URL_INCOMPLETE = 2
ADAPTER_MISSING_URL_FIELD = 3
ADAPTER_PATH_ENCODING = 4
ADAPTER_QUERY_ENCODING = 5
ADAPTER_USERINFO = 6
ADAPTER_UNSUPPORTED_SCHEME = 7
ADAPTER_PORT = 8
ADAPTER_INSPECTION_INCOMPLETE = 9

INSPECTOR_OK = 0
INSPECTOR_INVALID_INPUT = 1
INSPECTOR_STREAMED_BODY = 7
INSPECTOR_INCOMPLETE_BODY = 8
INSPECTOR_UNSUPPORTED_BODY = 9
INSPECTOR_MALFORMED_JSON = 11
INSPECTOR_OPAQUE_ENCODED_VALUE = 13
INSPECTOR_UNSUPPORTED_MULTIPART = 14
INSPECTOR_UNSUPPORTED_CONTENT_ENCODING = 15
INSPECTOR_UNSUPPORTED_BINARY_FORMAT = 16

ENDPOINT_REASON_ALLOWED = 14
ENDPOINT_REASON_DATA_NOT_AUTHORIZED = 13
ENDPOINT_REASON_UNINSPECTABLE_BODY = 8
ENDPOINT_REASON_PANIC_LOCK = 2
ENDPOINT_REASON_QUARANTINED = 3
ENDPOINT_REASON_NON_ROBLOX_HOST = 5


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


class InspectorInput(ctypes.Structure):
    _fields_ = [
        ("header_names", ctypes.POINTER(ctypes.c_char_p)),
        ("header_count", ctypes.c_size_t),
        ("query", ctypes.c_char_p),
        ("query_length", ctypes.c_size_t),
        ("body", ctypes.POINTER(ctypes.c_ubyte)),
        ("body_length", ctypes.c_size_t),
        ("body_kind", ctypes.c_int),
        ("body_capture_complete", ctypes.c_int),
        ("body_streamed", ctypes.c_int),
    ]


class AdapterInput(ctypes.Structure):
    _fields_ = [
        ("url_components_valid", ctypes.c_int),
        ("path_is_percent_encoded", ctypes.c_int),
        ("query_is_percent_encoded", ctypes.c_int),
        ("url_has_userinfo", ctypes.c_int),
        ("effective_port", ctypes.c_uint),
        ("scheme", ctypes.c_char_p),
        ("host", ctypes.c_char_p),
        ("method", ctypes.c_char_p),
        ("path", ctypes.c_char_p),
        ("inspection", ctypes.POINTER(InspectorInput)),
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


class AdapterResult(ctypes.Structure):
    _fields_ = [
        ("adapter_reason", ctypes.c_int),
        ("inspector_reason", ctypes.c_int),
        ("data_flags", ctypes.c_uint),
        ("detected_data_flags", ctypes.c_uint),
        ("uncertain_data_flags", ctypes.c_uint),
        ("header_data_flags", ctypes.c_uint),
        ("query_data_flags", ctypes.c_uint),
        ("body_data_flags", ctypes.c_uint),
        ("inspection_complete", ctypes.c_int),
        ("shadow", ShadowResult),
    ]


class RequestAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sources = (
            ADAPTER_SOURCE, INSPECTOR_SOURCE, SHADOW_SOURCE,
            ENDPOINT_SOURCE, HOST_SOURCE
        )
        for path in sources:
            if not path.is_file():
                raise AssertionError(f"Required source missing: {path.name}")
        compiler = os.environ.get("CC") or shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
        if not compiler:
            raise unittest.SkipTest("A C compiler (cc, clang, or gcc) is required")
        cls.temp_dir = tempfile.TemporaryDirectory(prefix="himayati-adapter-")
        cls.library_path = Path(cls.temp_dir.name) / "libhimayati_adapter.so"
        command = [
            compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
            "-fPIC", "-shared", *(str(path) for path in sources),
            "-o", str(cls.library_path),
        ]
        completed = subprocess.run(command, text=True, capture_output=True, check=False)
        if completed.returncode != 0:
            raise AssertionError("Adapter compilation failed:\n" + completed.stdout + completed.stderr)
        cls.library = ctypes.CDLL(str(cls.library_path))
        cls.library.HGRequestAdapterEvaluate.argtypes = [
            ctypes.POINTER(AdapterInput),
            ctypes.POINTER(EndpointRule),
            ctypes.c_size_t,
        ]
        cls.library.HGRequestAdapterEvaluate.restype = AdapterResult

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "temp_dir"):
            cls.temp_dir.cleanup()

    def make_rule(self, **overrides):
        values = {
            "host": "www.roblox.com",
            "method": "GET",
            "path": "/__himayati_adapter_test__/read",
            "purpose": "unit-test-only",
            "evidence_ref": "fixture-not-production-evidence",
            "allowed_data_flags": 0,
            "allow_write": 0,
        }
        values.update(overrides)
        return EndpointRule(**{
            key: value.encode("ascii") if isinstance(value, str) else value
            for key, value in values.items()
        })

    def make_request(self, headers=None, query=None, body=None, body_kind=BODY_NONE,
                     body_complete=1, streamed=0, **overrides):
        headers = headers or []
        header_values = [
            value.encode("ascii") if isinstance(value, str) else value
            for value in headers
        ]
        header_array = (
            (ctypes.c_char_p * len(header_values))(*header_values)
            if header_values else None
        )

        if query is None:
            query_value = None
            query_length = 0
        else:
            query_value = query.encode("ascii") if isinstance(query, str) else query
            query_length = len(query_value)

        body_array = None
        body_pointer = None
        body_length = 0
        if body is not None:
            body_value = body.encode("utf-8") if isinstance(body, str) else body
            body_array = (ctypes.c_ubyte * len(body_value)).from_buffer_copy(body_value)
            body_pointer = ctypes.cast(body_array, ctypes.POINTER(ctypes.c_ubyte))
            body_length = len(body_value)

        inspection = InspectorInput(
            ctypes.cast(header_array, ctypes.POINTER(ctypes.c_char_p)) if header_array is not None else None,
            len(header_values),
            query_value,
            query_length,
            body_pointer,
            body_length,
            body_kind,
            body_complete,
            streamed,
        )
        values = {
            "url_components_valid": 1,
            "path_is_percent_encoded": 1,
            "query_is_percent_encoded": 1,
            "url_has_userinfo": 0,
            "effective_port": 443,
            "scheme": b"https",
            "host": b"www.roblox.com",
            "method": b"GET",
            "path": b"/__himayati_adapter_test__/read",
            "inspection": ctypes.pointer(inspection),
            "panic_mode": 0,
            "quarantined_host": 0,
        }
        values.update(overrides)
        request = AdapterInput(**values)
        keepalive = (header_array, query_value, body_array, inspection)
        return request, keepalive

    def evaluate(self, rules=None, **kwargs):
        request, keepalive = self.make_request(**kwargs)
        if rules is None:
            rules = [self.make_rule()]
        rule_array = (EndpointRule * len(rules))(*rules) if rules else None
        result = self.library.HGRequestAdapterEvaluate(
            ctypes.byref(request), rule_array, len(rules)
        )
        return result, request, keepalive

    def assert_review_passthrough(self, result):
        self.assertEqual(result.shadow.policy_decision, REVIEW)
        self.assertEqual(result.shadow.event, SHADOW_NEEDS_REVIEW)
        self.assertEqual(result.shadow.action, ACTION_PASS_THROUGH)

    def test_exact_valid_request_is_would_allow(self):
        result, _, _ = self.evaluate()
        self.assertEqual(result.adapter_reason, ADAPTER_OK)
        self.assertEqual(result.inspector_reason, INSPECTOR_OK)
        self.assertEqual(result.inspection_complete, 1)
        self.assertEqual(result.shadow.policy_decision, ALLOW)
        self.assertEqual(result.shadow.policy_reason, ENDPOINT_REASON_ALLOWED)
        self.assertEqual(result.shadow.event, SHADOW_WOULD_ALLOW)
        self.assertEqual(result.shadow.action, ACTION_PASS_THROUGH)
        self.assertEqual(result.shadow.matched_rule_index, 0)

    def test_https_scheme_is_case_insensitive(self):
        result, _, _ = self.evaluate(scheme=b"HTTPS")
        self.assertEqual(result.adapter_reason, ADAPTER_OK)
        self.assertEqual(result.shadow.policy_decision, ALLOW)

    def test_non_https_scheme_is_reviewed(self):
        result, _, _ = self.evaluate(scheme=b"http", effective_port=80)
        self.assertEqual(result.adapter_reason, ADAPTER_UNSUPPORTED_SCHEME)
        self.assert_review_passthrough(result)

    def test_scheme_that_only_starts_with_h_is_not_accepted(self):
        result, _, _ = self.evaluate(scheme=b"hax", effective_port=443)
        self.assertEqual(result.adapter_reason, ADAPTER_UNSUPPORTED_SCHEME)
        self.assert_review_passthrough(result)

    def test_nonstandard_port_is_reviewed(self):
        result, _, _ = self.evaluate(effective_port=8443)
        self.assertEqual(result.adapter_reason, ADAPTER_PORT)
        self.assert_review_passthrough(result)

    def test_zero_port_is_missing_url_metadata(self):
        result, _, _ = self.evaluate(effective_port=0)
        self.assertEqual(result.adapter_reason, ADAPTER_MISSING_URL_FIELD)
        self.assert_review_passthrough(result)

    def test_out_of_range_port_is_missing_url_metadata(self):
        result, _, _ = self.evaluate(effective_port=65536)
        self.assertEqual(result.adapter_reason, ADAPTER_MISSING_URL_FIELD)
        self.assert_review_passthrough(result)

    def test_url_components_parse_failure_is_reviewed(self):
        result, _, _ = self.evaluate(url_components_valid=0)
        self.assertEqual(result.adapter_reason, ADAPTER_URL_INCOMPLETE)
        self.assert_review_passthrough(result)

    def test_non_boolean_url_validity_flag_is_reviewed(self):
        result, _, _ = self.evaluate(url_components_valid=2)
        self.assertEqual(result.adapter_reason, ADAPTER_INVALID_INPUT)
        self.assert_review_passthrough(result)

    def test_path_must_be_percent_encoded_source(self):
        result, _, _ = self.evaluate(path_is_percent_encoded=0)
        self.assertEqual(result.adapter_reason, ADAPTER_PATH_ENCODING)
        self.assert_review_passthrough(result)

    def test_query_must_be_percent_encoded_source(self):
        result, _, _ = self.evaluate(query_is_percent_encoded=0)
        self.assertEqual(result.adapter_reason, ADAPTER_QUERY_ENCODING)
        self.assert_review_passthrough(result)

    def test_userinfo_in_url_is_reviewed_and_marked_as_credentials(self):
        result, _, _ = self.evaluate(url_has_userinfo=1)
        self.assertEqual(result.adapter_reason, ADAPTER_USERINFO)
        self.assertNotEqual(result.data_flags & DATA_CREDENTIALS, 0)
        self.assert_review_passthrough(result)

    def test_missing_host_is_reviewed(self):
        result, _, _ = self.evaluate(host=None)
        self.assertEqual(result.adapter_reason, ADAPTER_MISSING_URL_FIELD)
        self.assert_review_passthrough(result)

    def test_missing_method_is_reviewed(self):
        result, _, _ = self.evaluate(method=None)
        self.assertEqual(result.adapter_reason, ADAPTER_MISSING_URL_FIELD)
        self.assert_review_passthrough(result)

    def test_missing_path_is_reviewed(self):
        result, _, _ = self.evaluate(path=None)
        self.assertEqual(result.adapter_reason, ADAPTER_MISSING_URL_FIELD)
        self.assert_review_passthrough(result)

    def test_missing_inspection_pointer_is_not_assumed_safe(self):
        result, _, _ = self.evaluate(inspection=None)
        self.assertEqual(result.inspector_reason, INSPECTOR_INVALID_INPUT)
        self.assertEqual(result.inspection_complete, 0)
        self.assert_review_passthrough(result)

    def test_authorization_header_flags_sensitive_headers(self):
        result, _, _ = self.evaluate(headers=["Authorization"])
        self.assertEqual(result.data_flags, DATA_CREDENTIALS | DATA_HEADERS)
        self.assertEqual(result.shadow.policy_reason, ENDPOINT_REASON_DATA_NOT_AUTHORIZED)
        self.assert_review_passthrough(result)

    def test_sensitive_query_flags_query_source(self):
        result, _, _ = self.evaluate(query="access_token=not-a-real-token")
        self.assertEqual(result.data_flags, DATA_CREDENTIALS | DATA_QUERY)
        self.assert_review_passthrough(result)

    def test_encoded_query_key_is_incomplete(self):
        result, _, _ = self.evaluate(query="%61ccess_token=value")
        self.assertEqual(result.inspection_complete, 0)
        self.assertNotEqual(result.data_flags & DATA_QUERY, 0)
        self.assert_review_passthrough(result)

    def test_json_credential_field_is_forwarded_to_endpoint_policy(self):
        result, _, _ = self.evaluate(
            body='{"access_token":"not-a-real-token"}',
            body_kind=BODY_JSON
        )
        self.assertEqual(result.data_flags, DATA_CREDENTIALS)
        self.assertEqual(result.data_flags & DATA_QUERY, 0)
        self.assertEqual(result.shadow.policy_reason, ENDPOINT_REASON_DATA_NOT_AUTHORIZED)
        self.assert_review_passthrough(result)

    def test_json_personal_identifier_is_forwarded(self):
        result, _, _ = self.evaluate(
            body='{"device_id":"fixture"}',
            body_kind=BODY_JSON
        )
        self.assertEqual(result.data_flags, DATA_PERSONAL)
        self.assertEqual(result.data_flags & DATA_QUERY, 0)
        self.assert_review_passthrough(result)

    def test_form_sensitive_field_is_forwarded_without_query_flag(self):
        result, _, _ = self.evaluate(
            body="password=fixture",
            body_kind=BODY_FORM
        )
        self.assertEqual(result.data_flags, DATA_CREDENTIALS)
        self.assertEqual(result.data_flags & DATA_QUERY, 0)
        self.assert_review_passthrough(result)

    def test_safe_json_body_keeps_exact_route_eligible(self):
        result, _, _ = self.evaluate(
            body='{"page":2,"sort":"recent"}',
            body_kind=BODY_JSON
        )
        self.assertEqual(result.adapter_reason, ADAPTER_OK)
        self.assertEqual(result.inspection_complete, 1)
        self.assertEqual(result.shadow.policy_decision, ALLOW)

    def test_malformed_json_is_incomplete_and_reviewed(self):
        result, _, _ = self.evaluate(body='{"token":', body_kind=BODY_JSON)
        self.assertEqual(result.inspector_reason, INSPECTOR_MALFORMED_JSON)
        self.assertEqual(result.inspection_complete, 0)
        self.assert_review_passthrough(result)

    def test_base64_json_canary_is_uncertain_and_never_assumed_safe(self):
        encoded = "eyJ0b2tlbiI6ImZha2VfY2FuYXJ5X3ZhbHVlIn0="
        result, _, _ = self.evaluate(
            body='"' + encoded + '"',
            body_kind=BODY_JSON
        )
        self.assertEqual(result.inspector_reason, INSPECTOR_OPAQUE_ENCODED_VALUE)
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.detected_data_flags, 0)
        self.assertEqual(result.uncertain_data_flags, DATA_CREDENTIALS | DATA_PERSONAL)
        self.assertEqual(result.data_flags,
                         DATA_CREDENTIALS | DATA_PERSONAL | DATA_HEADERS | DATA_QUERY)
        self.assert_review_passthrough(result)
        self.assertNotIn(encoded.encode("ascii"), bytes(result))

    def test_multipart_and_gzip_canaries_are_reviewed_not_allowed(self):
        cases = (
            (BODY_MULTIPART,
             b"--fixture-boundary\r\nContent-Disposition: form-data; name=\"message\"\r\n\r\nhello\r\n--fixture-boundary--\r\n",
             INSPECTOR_UNSUPPORTED_MULTIPART),
            (BODY_COMPRESSED, bytes([0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03]),
             INSPECTOR_UNSUPPORTED_CONTENT_ENCODING),
            (BODY_BINARY, bytes([0x00, 0x7f, 0x80, 0xff]),
             INSPECTOR_UNSUPPORTED_BINARY_FORMAT),
        )
        for body_kind, body, expected_reason in cases:
            with self.subTest(body_kind=body_kind):
                result, _, _ = self.evaluate(body=body, body_kind=body_kind)
                self.assertEqual(result.inspector_reason, expected_reason)
                self.assertEqual(result.inspection_complete, 0)
                self.assertEqual(result.detected_data_flags, 0)
                self.assertEqual(result.uncertain_data_flags, DATA_CREDENTIALS | DATA_PERSONAL)
                self.assert_review_passthrough(result)

    def test_streamed_body_is_never_consumed_and_is_reviewed(self):
        result, _, _ = self.evaluate(
            body="",
            body_kind=BODY_FORM,
            body_complete=0,
            streamed=1
        )
        self.assertEqual(result.inspector_reason, INSPECTOR_STREAMED_BODY)
        self.assertEqual(result.inspection_complete, 0)
        self.assert_review_passthrough(result)

    def test_confirmed_cookie_header_survives_streamed_body(self):
        result, _, _ = self.evaluate(
            headers=["Cookie"],
            body="",
            body_kind=BODY_FORM,
            body_complete=0,
            streamed=1
        )
        self.assertEqual(result.detected_data_flags, DATA_CREDENTIALS | DATA_HEADERS)
        self.assertEqual(result.header_data_flags, DATA_CREDENTIALS | DATA_HEADERS)
        self.assertEqual(result.query_data_flags, 0)
        self.assertEqual(result.body_data_flags, 0)
        self.assertEqual(result.uncertain_data_flags, DATA_CREDENTIALS | DATA_PERSONAL)
        self.assertEqual(result.shadow.policy_reason, ENDPOINT_REASON_DATA_NOT_AUTHORIZED)
        self.assert_review_passthrough(result)

    def test_route_can_authorize_confirmed_header_but_incomplete_body_stays_review(self):
        rule = self.make_rule(allowed_data_flags=DATA_CREDENTIALS | DATA_HEADERS)
        result, _, _ = self.evaluate(
            rules=[rule],
            headers=["Cookie"],
            body="",
            body_kind=BODY_FORM,
            body_complete=0,
            streamed=1
        )
        self.assertEqual(result.detected_data_flags, DATA_CREDENTIALS | DATA_HEADERS)
        self.assertEqual(result.shadow.policy_reason, ENDPOINT_REASON_UNINSPECTABLE_BODY)
        self.assertEqual(result.shadow.matched_rule_index, 0)
        self.assert_review_passthrough(result)

    def test_partial_body_capture_is_reviewed(self):
        result, _, _ = self.evaluate(
            body="page=1",
            body_kind=BODY_FORM,
            body_complete=0
        )
        self.assertEqual(result.inspector_reason, INSPECTOR_INCOMPLETE_BODY)
        self.assert_review_passthrough(result)

    def test_unsupported_body_format_is_reviewed(self):
        result, _, _ = self.evaluate(body=b"\x00\x01", body_kind=BODY_OTHER)
        self.assertEqual(result.inspector_reason, INSPECTOR_UNSUPPORTED_BODY)
        self.assert_review_passthrough(result)

    def test_unknown_host_is_reviewed(self):
        result, _, _ = self.evaluate(host=b"collector.example")
        self.assert_review_passthrough(result)

    def test_root_domain_is_not_assumed_trusted(self):
        result, _, _ = self.evaluate(host=b"roblox.com")
        self.assert_review_passthrough(result)

    def test_missing_route_is_reviewed(self):
        result, _, _ = self.evaluate(rules=[])
        self.assert_review_passthrough(result)

    def test_unmatched_path_is_reviewed(self):
        result, _, _ = self.evaluate(path=b"/not-the-fixture")
        self.assert_review_passthrough(result)

    def test_unauthorized_write_is_reviewed(self):
        rule = self.make_rule(method="POST", path="/__himayati_adapter_test__/write",
                              allow_write=0)
        result, _, _ = self.evaluate(
            rules=[rule],
            method=b"POST",
            path=b"/__himayati_adapter_test__/write"
        )
        self.assert_review_passthrough(result)

    def test_explicitly_authorized_write_is_would_allow(self):
        rule = self.make_rule(method="POST", path="/__himayati_adapter_test__/write",
                              allow_write=1)
        result, _, _ = self.evaluate(
            rules=[rule],
            method=b"POST",
            path=b"/__himayati_adapter_test__/write"
        )
        self.assertEqual(result.shadow.policy_decision, ALLOW)
        self.assertEqual(result.shadow.event, SHADOW_WOULD_ALLOW)
        self.assertEqual(result.shadow.action, ACTION_PASS_THROUGH)

    def test_panic_lock_overrides_url_parse_failure(self):
        result, _, _ = self.evaluate(url_components_valid=0, panic_mode=1)
        self.assertEqual(result.shadow.policy_decision, BLOCK)
        self.assertEqual(result.shadow.policy_reason, ENDPOINT_REASON_PANIC_LOCK)
        self.assertEqual(result.shadow.event, SHADOW_EMERGENCY_BLOCK)
        self.assertEqual(result.shadow.action, ACTION_BLOCK_EMERGENCY)

    def test_quarantine_overrides_inspection_failure(self):
        result, _, _ = self.evaluate(inspection=None, quarantined_host=1)
        self.assertEqual(result.shadow.policy_decision, BLOCK)
        self.assertEqual(result.shadow.policy_reason, ENDPOINT_REASON_QUARANTINED)
        self.assertEqual(result.shadow.event, SHADOW_EMERGENCY_BLOCK)
        self.assertEqual(result.shadow.action, ACTION_BLOCK_EMERGENCY)

    def test_null_adapter_input_returns_minimal_review(self):
        result = self.library.HGRequestAdapterEvaluate(None, None, 0)
        self.assertEqual(result.adapter_reason, ADAPTER_INVALID_INPUT)
        self.assertEqual(result.inspection_complete, 0)
        self.assert_review_passthrough(result)

    def test_result_contains_only_metadata_and_enum_fields(self):
        self.assertEqual([name for name, _ in AdapterResult._fields_],
                         ["adapter_reason", "inspector_reason", "data_flags",
                          "detected_data_flags", "uncertain_data_flags",
                          "header_data_flags", "query_data_flags", "body_data_flags",
                          "inspection_complete", "shadow"])
        self.assertEqual([name for name, _ in ShadowResult._fields_],
                         ["policy_decision", "policy_reason", "event",
                          "action", "matched_rule_index"])
        self.assertFalse(hasattr(AdapterResult, "url"))
        self.assertFalse(hasattr(AdapterResult, "body"))
        self.assertFalse(hasattr(AdapterResult, "token"))

    def test_reason_names_are_stable(self):
        self.library.HGRequestAdapterReasonName.argtypes = [ctypes.c_int]
        self.library.HGRequestAdapterReasonName.restype = ctypes.c_char_p
        self.assertEqual(self.library.HGRequestAdapterReasonName(ADAPTER_OK), b"ok")
        self.assertEqual(self.library.HGRequestAdapterReasonName(ADAPTER_PORT), b"port-not-443")


    # Synthetic canaries use unmistakably fake markers. They are never real
    # account credentials and must never appear in policy result structures.
    def test_canary_cookie_header_is_flagged_but_shadow_does_not_block(self):
        result, _, _ = self.evaluate(headers=["Cookie"])
        self.assertEqual(result.data_flags & (DATA_CREDENTIALS | DATA_HEADERS),
                         DATA_CREDENTIALS | DATA_HEADERS)
        self.assert_review_passthrough(result)

    def test_canary_token_in_query_is_flagged_but_shadow_does_not_block(self):
        marker = "HIMAYATI_CANARY_QUERY_NOT_A_REAL_SECRET"
        result, _, _ = self.evaluate(query=f"access_token={marker}")
        self.assertEqual(result.data_flags & (DATA_CREDENTIALS | DATA_QUERY),
                         DATA_CREDENTIALS | DATA_QUERY)
        self.assert_review_passthrough(result)
        self.assertNotIn(marker.encode("ascii"), bytes(result))

    def test_canary_token_in_json_body_is_flagged_but_shadow_does_not_block(self):
        marker = "HIMAYATI_CANARY_JSON_NOT_A_REAL_SECRET"
        result, _, _ = self.evaluate(
            body=f'{{"access_token":"{marker}"}}',
            body_kind=BODY_JSON
        )
        self.assertNotEqual(result.data_flags & DATA_CREDENTIALS, 0)
        self.assertEqual(result.shadow.policy_reason, ENDPOINT_REASON_DATA_NOT_AUTHORIZED)
        self.assert_review_passthrough(result)
        self.assertNotIn(marker.encode("ascii"), bytes(result))

    def test_canary_password_in_form_body_is_flagged_but_shadow_does_not_block(self):
        marker = "HIMAYATI_CANARY_FORM_NOT_A_REAL_SECRET"
        result, _, _ = self.evaluate(
            body=f"password={marker}",
            body_kind=BODY_FORM
        )
        self.assertNotEqual(result.data_flags & DATA_CREDENTIALS, 0)
        self.assert_review_passthrough(result)
        self.assertNotIn(marker.encode("ascii"), bytes(result))

    def test_external_canary_destination_is_reviewed_not_allowed_or_blocked(self):
        marker = "HIMAYATI_CANARY_EXTERNAL_NOT_A_REAL_SECRET"
        result, _, _ = self.evaluate(
            host=b"collector.example",
            method=b"POST",
            path=b"/collect",
            query=f"access_token={marker}"
        )
        self.assertNotEqual(result.data_flags & DATA_CREDENTIALS, 0)
        self.assertEqual(result.shadow.policy_reason, ENDPOINT_REASON_NON_ROBLOX_HOST)
        self.assert_review_passthrough(result)
        self.assertNotIn(marker.encode("ascii"), bytes(result))

    def test_canary_on_exact_first_party_route_requires_explicit_data_authorization(self):
        result, _, _ = self.evaluate(
            body='{"access_token":"HIMAYATI_CANARY_FIRST_PARTY_NOT_REAL"}',
            body_kind=BODY_JSON
        )
        self.assertNotEqual(result.data_flags & DATA_CREDENTIALS, 0)
        self.assertEqual(result.shadow.policy_reason, ENDPOINT_REASON_DATA_NOT_AUTHORIZED)
        self.assert_review_passthrough(result)

    def test_streamed_canary_body_remains_incomplete_and_passes_through(self):
        result, _, _ = self.evaluate(
            body="",
            body_kind=BODY_FORM,
            body_complete=0,
            streamed=1
        )
        self.assertEqual(result.inspector_reason, INSPECTOR_STREAMED_BODY)
        self.assertEqual(result.inspection_complete, 0)
        self.assert_review_passthrough(result)

    def test_unsupported_binary_canary_body_is_not_treated_as_safe(self):
        result, _, _ = self.evaluate(
            body=bytes([0x00, 0x01]) + b"HIMAYATI_CANARY_BINARY",
            body_kind=BODY_OTHER
        )
        self.assertEqual(result.inspector_reason, INSPECTOR_UNSUPPORTED_BODY)
        self.assertEqual(result.inspection_complete, 0)
        self.assert_review_passthrough(result)

    def test_emergency_panic_lock_still_blocks_canary_request(self):
        result, _, _ = self.evaluate(
            query="access_token=HIMAYATI_CANARY_PANIC_NOT_REAL",
            panic_mode=1
        )
        self.assertEqual(result.shadow.policy_decision, BLOCK)
        self.assertEqual(result.shadow.policy_reason, ENDPOINT_REASON_PANIC_LOCK)
        self.assertEqual(result.shadow.event, SHADOW_EMERGENCY_BLOCK)
        self.assertEqual(result.shadow.action, ACTION_BLOCK_EMERGENCY)

    def test_emergency_quarantine_still_blocks_canary_request(self):
        result, _, _ = self.evaluate(
            body='{"access_token":"HIMAYATI_CANARY_QUARANTINE_NOT_REAL"}',
            body_kind=BODY_JSON,
            quarantined_host=1
        )
        self.assertEqual(result.shadow.policy_decision, BLOCK)
        self.assertEqual(result.shadow.policy_reason, ENDPOINT_REASON_QUARANTINED)
        self.assertEqual(result.shadow.event, SHADOW_EMERGENCY_BLOCK)
        self.assertEqual(result.shadow.action, ACTION_BLOCK_EMERGENCY)



if __name__ == "__main__":
    unittest.main()
