import ctypes
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "HimayatiRequestInspector.c"
HEADER = ROOT / "HimayatiRequestInspector.h"
ENDPOINT_HEADER = ROOT / "HimayatiEndpointPolicy.h"

CREDENTIALS = 1 << 0
PERSONAL = 1 << 1
SENSITIVE_HEADERS = 1 << 2
SENSITIVE_QUERY = 1 << 3

BODY_NONE = 0
BODY_FORM = 1
BODY_JSON = 2
BODY_OTHER = 3
BODY_MULTIPART = 4
BODY_COMPRESSED = 5
BODY_BINARY = 6

REASON_OK = 0
REASON_INVALID_INPUT = 1
REASON_HEADER_LIMIT = 2
REASON_INVALID_HEADER_NAME = 3
REASON_QUERY_LIMIT = 4
REASON_AMBIGUOUS_QUERY_KEY = 5
REASON_BODY_LIMIT = 6
REASON_STREAMED_BODY = 7
REASON_INCOMPLETE_BODY = 8
REASON_UNSUPPORTED_BODY_KIND = 9
REASON_MALFORMED_FORM = 10
REASON_MALFORMED_JSON = 11
REASON_JSON_LIMIT = 12
REASON_OPAQUE_ENCODED_VALUE = 13
REASON_UNSUPPORTED_MULTIPART = 14
REASON_UNSUPPORTED_CONTENT_ENCODING = 15
REASON_UNSUPPORTED_BINARY_FORMAT = 16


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


class InspectorResult(ctypes.Structure):
    _fields_ = [
        ("data_flags", ctypes.c_uint),
        ("detected_data_flags", ctypes.c_uint),
        ("header_data_flags", ctypes.c_uint),
        ("query_data_flags", ctypes.c_uint),
        ("body_data_flags", ctypes.c_uint),
        ("uncertain_data_flags", ctypes.c_uint),
        ("reason", ctypes.c_int),
        ("inspection_complete", ctypes.c_int),
    ]


class RequestInspectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for path in (SOURCE, HEADER, ENDPOINT_HEADER):
            if not path.is_file():
                raise AssertionError(f"Required source missing: {path.name}")
        compiler = os.environ.get("CC") or shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
        if not compiler:
            raise unittest.SkipTest("A C compiler (cc, clang, or gcc) is required")
        cls.temp_dir = tempfile.TemporaryDirectory(prefix="himayati-inspector-")
        cls.library_path = Path(cls.temp_dir.name) / "libhimayati_inspector.so"
        command = [
            compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
            "-fPIC", "-shared", str(SOURCE), "-o", str(cls.library_path),
        ]
        completed = subprocess.run(command, text=True, capture_output=True, check=False)
        if completed.returncode != 0:
            raise AssertionError("Inspector compilation failed:\n" + completed.stdout + completed.stderr)
        cls.library = ctypes.CDLL(str(cls.library_path))
        cls.library.HGRequestInspect.argtypes = [ctypes.POINTER(InspectorInput)]
        cls.library.HGRequestInspect.restype = InspectorResult
        cls.library.HGInspectorReasonName.argtypes = [ctypes.c_int]
        cls.library.HGInspectorReasonName.restype = ctypes.c_char_p

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "temp_dir"):
            cls.temp_dir.cleanup()

    def inspect(self, headers=None, query=None, body=None, body_kind=BODY_NONE,
                body_complete=1, streamed=0, query_length=None):
        headers = headers or []
        encoded_headers = [
            item.encode("ascii") if isinstance(item, str) else item for item in headers
        ]
        header_array = (
            (ctypes.c_char_p * len(encoded_headers))(*encoded_headers)
            if encoded_headers else None
        )
        if query is None:
            query_bytes = None
            qlen = 0 if query_length is None else query_length
        else:
            query_bytes = query.encode("ascii") if isinstance(query, str) else query
            qlen = len(query_bytes) if query_length is None else query_length
        if body is None:
            body_array, body_ptr, body_len = None, None, 0
        else:
            body_bytes = body.encode("utf-8") if isinstance(body, str) else body
            body_array = (ctypes.c_ubyte * len(body_bytes)).from_buffer_copy(body_bytes)
            body_ptr = ctypes.cast(body_array, ctypes.POINTER(ctypes.c_ubyte))
            body_len = len(body_bytes)
        request = InspectorInput(
            ctypes.cast(header_array, ctypes.POINTER(ctypes.c_char_p)) if header_array is not None else None,
            len(encoded_headers), query_bytes, qlen, body_ptr, body_len,
            body_kind, body_complete, streamed
        )
        return self.library.HGRequestInspect(ctypes.byref(request))

    def test_empty_request_is_complete(self):
        result = self.inspect()
        self.assertEqual((result.data_flags, result.reason, result.inspection_complete),
                         (0, REASON_OK, 1))

    def test_authorization_header_sets_credentials_and_header_flags(self):
        result = self.inspect(headers=["Authorization"])
        self.assertEqual(result.data_flags, CREDENTIALS | SENSITIVE_HEADERS)

    def test_http_header_names_are_case_insensitive(self):
        result = self.inspect(headers=["aUtHoRiZaTiOn"])
        self.assertEqual(result.data_flags, CREDENTIALS | SENSITIVE_HEADERS)

    def test_proxy_authorization_header_is_classified(self):
        result = self.inspect(headers=["Proxy-Authorization"])
        self.assertEqual(result.data_flags & (CREDENTIALS | SENSITIVE_HEADERS),
                         CREDENTIALS | SENSITIVE_HEADERS)

    def test_cookie_header_is_classified(self):
        result = self.inspect(headers=["Cookie"])
        self.assertEqual(result.data_flags, CREDENTIALS | SENSITIVE_HEADERS)

    def test_csrf_header_is_classified(self):
        result = self.inspect(headers=["X-CSRF-Token"])
        self.assertEqual(result.data_flags, CREDENTIALS | SENSITIVE_HEADERS)

    def test_api_key_header_is_classified(self):
        result = self.inspect(headers=["X-API-Key"])
        self.assertEqual(result.data_flags, CREDENTIALS | SENSITIVE_HEADERS)

    def test_personal_identifier_header_is_classified(self):
        result = self.inspect(headers=["X-User-Id"])
        self.assertEqual(result.data_flags, PERSONAL | SENSITIVE_HEADERS)

    def test_multiple_header_flags_are_unioned(self):
        result = self.inspect(headers=["Authorization", "X-Device-Id"])
        self.assertEqual(result.data_flags, CREDENTIALS | PERSONAL | SENSITIVE_HEADERS)

    def test_unknown_header_is_not_flagged_by_name(self):
        result = self.inspect(headers=["Accept-Language"])
        self.assertEqual((result.data_flags, result.inspection_complete), (0, 1))

    def test_invalid_header_name_forces_incomplete(self):
        result = self.inspect(headers=["Bad Header"])
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.reason, REASON_INVALID_HEADER_NAME)
        self.assertNotEqual(result.data_flags & SENSITIVE_HEADERS, 0)

    def test_null_header_name_forces_incomplete(self):
        result = self.inspect(headers=[None])
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.reason, REASON_INVALID_HEADER_NAME)

    def test_header_count_limit_forces_incomplete(self):
        result = self.inspect(headers=["Accept"] * 65)
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.reason, REASON_HEADER_LIMIT)

    def test_access_token_query_is_classified_without_returning_value(self):
        result = self.inspect(query="access_token=secret-value")
        self.assertEqual(result.data_flags, CREDENTIALS | SENSITIVE_QUERY)

    def test_refresh_token_query_is_classified(self):
        result = self.inspect(query="refresh_token=secret")
        self.assertEqual(result.data_flags & CREDENTIALS, CREDENTIALS)

    def test_personal_identifier_query_is_classified(self):
        result = self.inspect(query="user_id=123")
        self.assertEqual(result.data_flags, PERSONAL | SENSITIVE_QUERY)

    def test_query_parameter_names_are_case_insensitive(self):
        result = self.inspect(query="UsErNaMe=test")
        self.assertEqual(result.data_flags, PERSONAL | SENSITIVE_QUERY)

    def test_safe_query_keys_are_not_flagged(self):
        result = self.inspect(query="page=2&sort=recent")
        self.assertEqual((result.data_flags, result.inspection_complete), (0, 1))

    def test_percent_encoded_query_key_forces_incomplete(self):
        result = self.inspect(query="%61ccess_token=secret")
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.reason, REASON_AMBIGUOUS_QUERY_KEY)
        self.assertNotEqual(result.data_flags & SENSITIVE_QUERY, 0)

    def test_plus_encoded_query_key_forces_incomplete(self):
        result = self.inspect(query="access+token=secret")
        self.assertEqual(result.inspection_complete, 0)
        self.assertNotEqual(result.data_flags & SENSITIVE_QUERY, 0)

    def test_query_size_limit_forces_incomplete(self):
        result = self.inspect(query="a=" + ("x" * 8200))
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.reason, REASON_QUERY_LIMIT)

    def test_empty_query_parameter_forces_incomplete(self):
        result = self.inspect(query="page=1&&sort=recent")
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.reason, REASON_AMBIGUOUS_QUERY_KEY)

    def test_form_body_detects_password_field(self):
        result = self.inspect(body="password=not-a-real-password", body_kind=BODY_FORM)
        self.assertEqual(result.data_flags, CREDENTIALS)
        self.assertEqual(result.inspection_complete, 1)

    def test_form_body_does_not_set_query_flag(self):
        result = self.inspect(body="access_token=value", body_kind=BODY_FORM)
        self.assertEqual(result.data_flags, CREDENTIALS)
        self.assertEqual(result.data_flags & SENSITIVE_QUERY, 0)

    def test_form_body_detects_personal_field(self):
        result = self.inspect(body="user_id=123", body_kind=BODY_FORM)
        self.assertEqual(result.data_flags, PERSONAL)

    def test_safe_form_fields_are_not_flagged(self):
        result = self.inspect(body="page=2&sort=recent", body_kind=BODY_FORM)
        self.assertEqual((result.data_flags, result.inspection_complete), (0, 1))

    def test_encoded_form_key_forces_incomplete(self):
        result = self.inspect(body="%74oken=secret", body_kind=BODY_FORM)
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.reason, REASON_MALFORMED_FORM)
        self.assertNotEqual(result.data_flags & CREDENTIALS, 0)

    def test_nested_json_credentials_are_detected(self):
        result = self.inspect(body='{"profile":{"access_token":"secret"}}', body_kind=BODY_JSON)
        self.assertEqual(result.data_flags, CREDENTIALS)
        self.assertEqual(result.inspection_complete, 1)

    def test_json_body_does_not_set_query_flag(self):
        result = self.inspect(body='{"access_token":"secret"}', body_kind=BODY_JSON)
        self.assertEqual(result.data_flags, CREDENTIALS)
        self.assertEqual(result.data_flags & SENSITIVE_QUERY, 0)

    def test_nested_json_personal_identifier_is_detected(self):
        result = self.inspect(body='{"player":{"device_id":"123"}}', body_kind=BODY_JSON)
        self.assertEqual(result.data_flags, PERSONAL)
        self.assertEqual(result.inspection_complete, 1)

    def test_safe_json_object_is_not_flagged(self):
        result = self.inspect(body='{"page":2,"sort":"recent"}', body_kind=BODY_JSON)
        self.assertEqual((result.data_flags, result.inspection_complete), (0, 1))

    def test_escaped_ascii_json_key_is_decoded(self):
        result = self.inspect(body='{"access\\u005ftoken":"secret"}', body_kind=BODY_JSON)
        self.assertEqual(result.data_flags, CREDENTIALS)
        self.assertEqual(result.inspection_complete, 1)

    def test_base64_json_string_is_incomplete_and_never_decoded(self):
        encoded = "eyJ0b2tlbiI6ImZha2VfY2FuYXJ5X3ZhbHVlIn0="
        result = self.inspect(body='"' + encoded + '"', body_kind=BODY_JSON)
        self.assertEqual(result.reason, REASON_OPAQUE_ENCODED_VALUE)
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.detected_data_flags, 0)
        self.assertEqual(result.uncertain_data_flags, CREDENTIALS | PERSONAL)
        self.assertEqual(result.data_flags, CREDENTIALS | PERSONAL)
        self.assertNotIn(encoded.encode("ascii"), bytes(result))

    def test_nested_base64_value_is_incomplete_even_under_neutral_key(self):
        encoded = "eyJwYXNzd29yZCI6ImZha2VfY2FuYXJ5In0="
        result = self.inspect(
            body='{"payload":"' + encoded + '"}',
            body_kind=BODY_JSON
        )
        self.assertEqual(result.reason, REASON_OPAQUE_ENCODED_VALUE)
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.uncertain_data_flags, CREDENTIALS | PERSONAL)

    def test_jwt_shaped_json_value_is_incomplete(self):
        jwt_shape = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.signaturepart123"
        result = self.inspect(body='{"data":"' + jwt_shape + '"}', body_kind=BODY_JSON)
        self.assertEqual(result.reason, REASON_OPAQUE_ENCODED_VALUE)
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.uncertain_data_flags, CREDENTIALS | PERSONAL)

    def test_long_human_readable_canary_is_not_misclassified_as_base64(self):
        result = self.inspect(
            body='{"device_id":"HIMAYATI_CANARY_DEVICE_NOT_REAL"}',
            body_kind=BODY_JSON
        )
        self.assertEqual(result.reason, REASON_OK)
        self.assertEqual(result.inspection_complete, 1)
        self.assertEqual(result.detected_data_flags, PERSONAL)
        self.assertEqual(result.uncertain_data_flags, 0)

    def test_ordinary_json_strings_remain_inspectable(self):
        result = self.inspect(
            body='{"status":"ready","message":"ordinary short text"}',
            body_kind=BODY_JSON
        )
        self.assertEqual(result.reason, REASON_OK)
        self.assertEqual(result.inspection_complete, 1)
        self.assertEqual(result.uncertain_data_flags, 0)

    def test_malformed_json_forces_incomplete(self):
        result = self.inspect(body='{"token":', body_kind=BODY_JSON)
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.reason, REASON_MALFORMED_JSON)
        self.assertNotEqual(result.data_flags & CREDENTIALS, 0)

    def test_json_depth_limit_forces_incomplete(self):
        body = '{"a":' * 18 + "0" + "}" * 18
        result = self.inspect(body=body, body_kind=BODY_JSON)
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.reason, REASON_JSON_LIMIT)

    def test_json_token_limit_forces_incomplete(self):
        body = "[" + ",".join(["0"] * 4100) + "]"
        result = self.inspect(body=body, body_kind=BODY_JSON)
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.reason, REASON_JSON_LIMIT)

    def test_body_size_limit_forces_incomplete(self):
        result = self.inspect(body="x" * 32769, body_kind=BODY_FORM)
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.reason, REASON_BODY_LIMIT)

    def test_streamed_body_forces_incomplete(self):
        result = self.inspect(body="token=value", body_kind=BODY_FORM, streamed=1)
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.reason, REASON_STREAMED_BODY)

    def test_incomplete_body_capture_forces_incomplete(self):
        result = self.inspect(body="page=1", body_kind=BODY_FORM, body_complete=0)
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.reason, REASON_INCOMPLETE_BODY)

    def test_multipart_body_is_explicitly_uninspectable(self):
        body = (
            b"--fixture-boundary\r\n"
            b'Content-Disposition: form-data; name="message"\r\n\r\n'
            b"hello\r\n--fixture-boundary--\r\n"
        )
        result = self.inspect(body=body, body_kind=BODY_MULTIPART)
        self.assertEqual(result.reason, REASON_UNSUPPORTED_MULTIPART)
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.detected_data_flags, 0)
        self.assertEqual(result.uncertain_data_flags, CREDENTIALS | PERSONAL)

    def test_gzip_content_coding_is_explicitly_uninspectable(self):
        body = bytes([0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03])
        result = self.inspect(body=body, body_kind=BODY_COMPRESSED)
        self.assertEqual(result.reason, REASON_UNSUPPORTED_CONTENT_ENCODING)
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.detected_data_flags, 0)
        self.assertEqual(result.uncertain_data_flags, CREDENTIALS | PERSONAL)

    def test_other_binary_media_is_explicitly_uninspectable(self):
        result = self.inspect(body=bytes([0x00, 0x7f, 0x80, 0xff]), body_kind=BODY_BINARY)
        self.assertEqual(result.reason, REASON_UNSUPPORTED_BINARY_FORMAT)
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.detected_data_flags, 0)
        self.assertEqual(result.uncertain_data_flags, CREDENTIALS | PERSONAL)

    def test_unknown_binary_body_kind_forces_incomplete(self):
        result = self.inspect(body=b"\x00\x01\x02", body_kind=BODY_OTHER)
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.reason, REASON_UNSUPPORTED_BODY_KIND)

    def test_literal_roblosecurity_marker_in_json_is_detected(self):
        result = self.inspect(body='{"data":".ROBLOSECURITY"}', body_kind=BODY_JSON)
        self.assertNotEqual(result.data_flags & CREDENTIALS, 0)

    def test_invalid_json_escape_forces_incomplete(self):
        result = self.inspect(body='{"token\\q":"secret"}', body_kind=BODY_JSON)
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.reason, REASON_MALFORMED_JSON)

    def test_empty_json_payload_is_not_assumed_to_have_secret_fields(self):
        result = self.inspect(body="", body_kind=BODY_JSON)
        self.assertEqual(result.inspection_complete, 1)
        self.assertEqual(result.data_flags, 0)

    def test_nonempty_body_with_none_kind_is_not_assumed_safe(self):
        result = self.inspect(body="secret=value", body_kind=BODY_NONE)
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.reason, REASON_UNSUPPORTED_BODY_KIND)

    def test_null_input_is_incomplete_with_conservative_flags(self):
        result = self.library.HGRequestInspect(None)
        self.assertEqual(result.inspection_complete, 0)
        self.assertNotEqual(result.data_flags, 0)

    def test_nonzero_query_length_with_null_pointer_is_incomplete(self):
        result = self.inspect(query=None, query_length=4)
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.reason, REASON_INVALID_INPUT)

    def test_output_contains_only_flags_reason_and_completion(self):
        self.assertEqual([name for name, _ in InspectorResult._fields_],
                         ["data_flags", "detected_data_flags", "header_data_flags",
                          "query_data_flags", "body_data_flags", "uncertain_data_flags",
                          "reason", "inspection_complete"])
        self.assertEqual(ctypes.sizeof(InspectorResult), 32)

    def test_confirmed_header_survives_incomplete_body_stream(self):
        result = self.inspect(
            headers=["Cookie"], body="", body_kind=BODY_FORM,
            body_complete=0, streamed=1
        )
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.detected_data_flags, CREDENTIALS | SENSITIVE_HEADERS)
        self.assertEqual(result.header_data_flags, CREDENTIALS | SENSITIVE_HEADERS)
        self.assertEqual(result.query_data_flags, 0)
        self.assertEqual(result.body_data_flags, 0)
        self.assertEqual(result.uncertain_data_flags, CREDENTIALS | PERSONAL)
        self.assertEqual(result.data_flags,
                         CREDENTIALS | PERSONAL | SENSITIVE_HEADERS)

    def test_confirmed_query_survives_incomplete_body_stream(self):
        result = self.inspect(
            query="access_token=fake", body="", body_kind=BODY_FORM,
            body_complete=0, streamed=1
        )
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.detected_data_flags, CREDENTIALS | SENSITIVE_QUERY)
        self.assertEqual(result.query_data_flags, CREDENTIALS | SENSITIVE_QUERY)
        self.assertEqual(result.header_data_flags, 0)
        self.assertEqual(result.body_data_flags, 0)
        self.assertEqual(result.uncertain_data_flags, CREDENTIALS | PERSONAL)

    def test_confirmed_header_survives_invalid_body_pointer(self):
        header_array = (ctypes.c_char_p * 1)(b"Cookie")
        request = InspectorInput(
            ctypes.cast(header_array, ctypes.POINTER(ctypes.c_char_p)),
            1,
            None,
            0,
            None,
            12,
            BODY_FORM,
            1,
            0
        )
        result = self.library.HGRequestInspect(ctypes.byref(request))
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.detected_data_flags, CREDENTIALS | SENSITIVE_HEADERS)
        self.assertEqual(result.header_data_flags, CREDENTIALS | SENSITIVE_HEADERS)
        self.assertEqual(result.body_data_flags, 0)
        self.assertNotEqual(result.uncertain_data_flags & CREDENTIALS, 0)

    def test_ambiguous_query_is_uncertain_not_confirmed(self):
        result = self.inspect(query="%61ccess_token=fake")
        self.assertEqual(result.inspection_complete, 0)
        self.assertEqual(result.detected_data_flags, 0)
        self.assertEqual(result.query_data_flags, 0)
        self.assertNotEqual(result.uncertain_data_flags & SENSITIVE_QUERY, 0)

    def test_reason_names_are_stable(self):
        self.assertEqual(self.library.HGInspectorReasonName(REASON_OK), b"ok")
        self.assertEqual(self.library.HGInspectorReasonName(REASON_MALFORMED_JSON), b"malformed-json")
        self.assertEqual(self.library.HGInspectorReasonName(REASON_STREAMED_BODY), b"streamed-body")
        self.assertEqual(self.library.HGInspectorReasonName(REASON_OPAQUE_ENCODED_VALUE), b"opaque-encoded-value")
        self.assertEqual(self.library.HGInspectorReasonName(REASON_UNSUPPORTED_MULTIPART), b"unsupported-multipart")
        self.assertEqual(self.library.HGInspectorReasonName(REASON_UNSUPPORTED_CONTENT_ENCODING), b"unsupported-content-encoding")
        self.assertEqual(self.library.HGInspectorReasonName(REASON_UNSUPPORTED_BINARY_FORMAT), b"unsupported-binary-format")


if __name__ == "__main__":
    unittest.main()
