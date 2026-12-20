import copy
import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import validate_route_table as validator  # noqa: E402
from validate_route_table import validate  # noqa: E402


class RouteTableTests(unittest.TestCase):
    def route(self):
        return {
            "id": "RTE-TEST-READ",
            "host": "www.roblox.com",
            "method": "GET",
            "path": "/__fixture__/read",
            "purpose": "Synthetic fixture only",
            "evidence_ref": "EVD-TEST-001",
            "allowed_data": [],
            "allow_write": False,
            "evidence": {
                "kind": "official_documentation",
                "url": "https://docs.example.test/synthetic-fixture",
                "title": "Synthetic fixture only",
                "retrieved_at": "2026-12-20",
                "supports": ["host", "method", "path", "purpose"],
                "review": {
                    "decision": "approved",
                    "reviewer": "Unit Test Fixture",
                    "reviewed_at": "2026-12-20",
                    "scope": ["endpoint", "purpose", "data_permissions"],
                    "rationale": "Synthetic structure; not real route evidence."
                },
                "artifact_sha256": None,
                "artifact_path": None
            }
        }

    def doc(self, routes=None):
        return {"schema_version": 1, "routes": [] if routes is None else routes}

    def capture(self, route=None):
        route = route or self.route()
        return {
            "schema_version": 2,
            "evidence_ref": route["evidence_ref"],
            "recorded_at": "2026-12-20T12:30:00Z",
            "record_method": "manual_redacted_metadata_entry",
            "provenance": {
                "origin": "manual_user_entry",
                "platform": "ios",
                "application": "Roblox",
                "entry_tool": "manual",
                "entry_tool_version": "not_applicable",
                "operator_attestation": "self_reported",
                "source_authenticity": "not_verified",
                "event_time": "not_recorded",
                "runtime_coverage": "not_proven",
                "tls_interception_used": False,
                "raw_payload_values_retained": False,
                "account_or_device_identifiers_retained": False
            },
            "request": {
                "scheme": "https",
                "host": route["host"],
                "method": route["method"],
                "path": route["path"],
                "query_present": False
            },
            "observed": {
                "header_names": ["accept", "content-type"],
                "body_kind": "none"
            },
            "redaction": {
                "header_values_removed": True,
                "cookie_values_removed": True,
                "authorization_values_removed": True,
                "query_values_removed": True,
                "body_bytes_removed": True,
                "personal_data_removed": True
            }
        }

    def validate_with_capture(self, route=None, mutate_artifact=None, mutate_route=None, mutate_evidence=None):
        route = route or self.route()
        if mutate_route:
            mutate_route(route)
        artifact = self.capture(route)
        if mutate_artifact:
            mutate_artifact(artifact)
        raw = json.dumps(artifact, sort_keys=True, separators=(",", ":")).encode("utf-8")
        with tempfile.TemporaryDirectory() as directory:
            evidence_dir = Path(directory)
            (evidence_dir / f"{route['evidence_ref']}.json").write_bytes(raw)
            route["evidence"].update({
                "kind": "redacted_metadata_record",
                "url":  "https://docs.example.test/synthetic-fixture-source",
                "artifact_sha256": hashlib.sha256(raw).hexdigest(),
                "artifact_path": f"evidence/route-metadata/{route['evidence_ref']}.json"
            })
            if mutate_evidence:
                mutate_evidence(route["evidence"])
            with patch.object(validator, "EVIDENCE_DIR", evidence_dir), patch.object(validator, "ROOT", evidence_dir):
                return validate(self.doc([route]), allow_reviewed_routes=True)

    def test_checked_in_production_table_is_empty_and_valid(self):
        table = validator._load_json_unique((ROOT / "config/production-routes.json").read_text())
        self.assertEqual(validate(table), [])
        self.assertEqual(table["routes"], [])

    def test_cli_rejects_duplicate_route_table_keys_before_last_value_can_hide_data(self):
        fixtures = (
            # A permissive JSON parser would keep the final empty array and hide the route.
            '{"schema_version":1,"routes":[{}],"routes":[]}',
            # Duplicate keys are rejected inside nested route objects as well.
            '{"schema_version":1,"routes":[{"id":"bad","id":"RTE-TEST-READ"}]}',
        )
        with tempfile.TemporaryDirectory() as directory:
            table_path = Path(directory) / "routes.json"
            for raw in fixtures:
                with self.subTest(raw=raw):
                    table_path.write_text(raw, encoding="utf-8")
                    error_output = io.StringIO()
                    with redirect_stderr(error_output):
                        result = validator.main(
                            ["--allow-reviewed-routes", str(table_path)]
                        )
                    self.assertEqual(result, 1)
                    self.assertIn("duplicate JSON object key", error_output.getvalue())

    def test_schema_is_valid_json_and_capped_at_c_limit(self):
        schema = json.loads((ROOT / "config/production-routes.schema.json").read_text())
        self.assertEqual(schema["properties"]["routes"]["maxItems"], 32)
        route_evidence = schema["properties"]["routes"]["items"]["properties"]["evidence"]
        self.assertEqual(route_evidence["properties"]["kind"]["enum"],
                         ["official_documentation", "redacted_metadata_record"])
        artifact_pattern = route_evidence["allOf"][0]["then"]["properties"]["artifact_path"]["pattern"]
        self.assertIn("route-metadata/", artifact_pattern)
        self.assertNotIn("route-captures/", artifact_pattern)
        capture_schema = json.loads((ROOT / "evidence/route-metadata-record.schema.json").read_text())
        self.assertFalse(capture_schema["additionalProperties"])
        self.assertEqual(capture_schema["properties"]["schema_version"]["const"], 2)
        self.assertEqual(capture_schema["properties"]["provenance"]["properties"]["source_authenticity"]["const"],
                         "not_verified")
        self.assertEqual(
            capture_schema["properties"]["redaction"]["properties"]["body_bytes_removed"]["const"],
            True
        )

    def test_nonempty_route_fails_default_ci_gate(self):
        errors = validate(self.doc([self.route()]))
        self.assertTrue(any("activation lock" in error for error in errors))

    def test_structurally_valid_fixture_requires_explicit_review_mode(self):
        self.assertEqual(validate(self.doc([self.route()]), allow_reviewed_routes=True), [])

    def test_wrong_schema_version_or_root_keys_fail(self):
        self.assertTrue(validate({"schema_version": True, "routes": []}))
        self.assertTrue(validate({"schema_version": 1, "routes": [], "enabled": True}))

    def test_more_than_32_routes_fail(self):
        self.assertTrue(any("limit 32" in e for e in validate(self.doc([self.route()] * 33), True)))

    def test_duplicate_id_and_exact_route_fail(self):
        one, two = self.route(), copy.deepcopy(self.route())
        two["id"] = one["id"]
        errors = validate(self.doc([one, two]), True)
        self.assertTrue(any("duplicate identifier" in e for e in errors))
        two["id"] = "RTE-TEST-SECOND"
        errors = validate(self.doc([one, two]), True)
        self.assertTrue(any("duplicate exact" in e for e in errors))

    def test_wildcard_and_unlisted_hosts_fail(self):
        for host in ("*.roblox.com", "telemetry.roblox.com", "cdn.arkoselabs.com"):
            with self.subTest(host=host):
                route = self.route()
                route["host"] = host
                self.assertTrue(validate(self.doc([route]), True))

    def test_host_must_be_canonical_lowercase(self):
        route = self.route()
        route["host"] = "WWW.ROBLOX.COM"
        self.assertTrue(any("lowercase" in e for e in validate(self.doc([route]), True)))

    def test_only_exact_supported_methods_are_allowed(self):
        route = self.route()
        route["method"] = "get"
        self.assertTrue(any("unsupported" in e for e in validate(self.doc([route]), True)))

    def test_unsafe_paths_fail(self):
        for path in ("relative", "/a/%2e%2e/b", "/a?x=1", "/a#x", "/a//b",
                     "/a/../b", "/a/./b", "/a\\b", "/a b", "/مسار"):
            with self.subTest(path=path):
                route = self.route()
                route["path"] = path
                self.assertTrue(validate(self.doc([route]), True))


    def test_email_and_user_identity_in_path_are_rejected(self):
        for path in ("/profile/user@example.com", "/users/alice@example.org/settings"):
            with self.subTest(path=path):
                route = self.route()
                route["path"] = path
                errors = validate(self.doc([route]), True)
                self.assertTrue(any("personal identifier" in e for e in errors))

    def test_jwt_and_secret_like_path_segments_are_rejected(self):
        paths = (
            "/auth/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signaturepart123",
            "/auth/token-AbCdEf0123456789012345678901",
            "/auth/Bearer_abcdef0123456789abcdef",
            "/auth/ghp_abcdefghijklmnopqrstuvwxyz123456",
        )
        for path in paths:
            with self.subTest(path=path):
                route = self.route()
                route["path"] = path
                errors = validate(self.doc([route]), True)
                self.assertTrue(any("personal identifier" in e for e in errors))

    def test_long_opaque_alphabetic_path_segment_is_rejected(self):
        route = self.route()
        route["path"] = "/users/abcdefghijklmnopqrstuvwxABCDEFGH"
        errors = validate(self.doc([route]), True)
        self.assertTrue(any("personal identifier" in e for e in errors))

    def test_normal_static_path_segments_remain_allowed(self):
        for path in ("/notifications/preferences", "/api/v1/users/me",
                     "/marketplace/catalog-info", "/account/settings"):
            with self.subTest(path=path):
                route = self.route()
                route["path"] = path
                self.assertEqual(validate(self.doc([route]), True), [])

    def test_evidence_url_query_and_fragment_are_rejected(self):
        for suffix in ("?token=secretvalue123", "#access-token"):
            with self.subTest(suffix=suffix):
                route = self.route()
                route["evidence"]["url"] += suffix
                errors = validate(self.doc([route]), True)
                self.assertTrue(any("query strings and fragments" in e for e in errors))

    def test_evidence_url_paths_reject_identifiers_secrets_and_percent_escapes(self):
        unsafe_paths = (
            "/users/12345678/profile",
            "/users/alice@example.com/profile",
            "/auth/%40alice",
            "/auth/%252e%252e",
        )
        for path in unsafe_paths:
            with self.subTest(path=path):
                route = self.route()
                route["evidence"]["url"] = "https://docs.example.test" + path
                errors = validate(self.doc([route]), True)
                self.assertTrue(any("evidence.url.path" in error for error in errors))

    def test_free_text_metadata_rejects_emails_and_secret_assignments(self):
        route = self.route()
        route["purpose"] = "support account alice@example.com"
        errors = validate(self.doc([route]), True)
        self.assertTrue(any("purpose: possible personal data" in e for e in errors))
        route = self.route()
        route["evidence"]["review"]["rationale"] = "token=AbCdEf0123456789"
        errors = validate(self.doc([route]), True)
        self.assertTrue(any("rationale: possible personal data" in e for e in errors))
        route = self.route()
        route["evidence"]["review"]["reviewer"] = "alice@example.com"
        errors = validate(self.doc([route]), True)
        self.assertTrue(any("reviewer: email addresses are not accepted" in e for e in errors))

    def test_dynamic_looking_path_segments_are_rejected(self):
        for path in ("/users/12345678/profile",
                     "/assets/550e8400-e29b-41d4-a716-446655440000",
                     "/webhook/AbCdEf0123456789012345678901"):
            with self.subTest(path=path):
                route = self.route()
                route["path"] = path
                errors = validate(self.doc([route]), True)
                self.assertTrue(any("dynamic-looking" in e for e in errors))

    def test_read_route_cannot_allow_write(self):
        route = self.route()
        route["allow_write"] = True
        self.assertTrue(any("cannot grant writes" in e for e in validate(self.doc([route]), True)))

    def test_data_classes_must_be_known_and_unique(self):
        route = self.route()
        route["allowed_data"] = ["all_data"]
        self.assertTrue(validate(self.doc([route]), True))
        route["allowed_data"] = ["credentials", "credentials"]
        self.assertTrue(validate(self.doc([route]), True))

    def test_evidence_must_cover_all_endpoint_claims(self):
        route = self.route()
        route["evidence"]["supports"].remove("path")
        self.assertTrue(any("must contain exactly" in e for e in validate(self.doc([route]), True)))

    def test_evidence_must_be_https_and_have_valid_date(self):
        route = self.route()
        route["evidence"]["url"] = "http://docs.example.test/source"
        route["evidence"]["retrieved_at"] = "yesterday"
        errors = validate(self.doc([route]), True)
        self.assertTrue(any("HTTPS URL required" in e for e in errors))
        self.assertTrue(any("YYYY-MM-DD" in e for e in errors))

    def test_evidence_requires_human_approval_of_data_permissions(self):
        route = self.route()
        route["evidence"]["review"]["decision"] = "pending"
        route["evidence"]["review"]["scope"].remove("data_permissions")
        errors = validate(self.doc([route]), True)
        self.assertTrue(any("must be approved" in e for e in errors))
        self.assertTrue(any("data_permissions" in e for e in errors))

    def test_redacted_metadata_record_requires_artifact_not_hash_alone(self):
        route = self.route()
        route["evidence"]["kind"] = "redacted_metadata_record"
        route["evidence"]["artifact_sha256"] = "a" * 64
        route["evidence"]["artifact_path"] = "evidence/route-metadata/EVD-TEST-001.json"
        errors = validate(self.doc([route]), True)
        self.assertTrue(any("artifact is missing" in e for e in errors))

    def test_valid_redacted_capture_is_hash_checked_and_route_bound(self):
        self.assertEqual(self.validate_with_capture(), [])

    def test_tampered_capture_is_rejected(self):
        errors = self.validate_with_capture(mutate_artifact=lambda item: item.update(
            {"request": dict(item["request"], path="/different/path")}
        ))
        self.assertTrue(any("does not match the referenced artifact" in e
                            or "does not match exact route path" in e for e in errors))

    def test_metadata_provenance_rejects_authenticity_or_coverage_claims(self):
        errors = self.validate_with_capture(mutate_artifact=lambda item: item["provenance"].update(
            {"source_authenticity": "cryptographically_verified"}
        ))
        self.assertTrue(any("provenance: must remain manual, self-reported, unverified" in e for e in errors))
        errors = self.validate_with_capture(mutate_artifact=lambda item: item["provenance"].update(
            {"runtime_coverage": "verified"}
        ))
        self.assertTrue(any("provenance: must remain manual, self-reported, unverified" in e for e in errors))

    def test_metadata_provenance_rejects_tls_interception_and_retained_values(self):
        errors = self.validate_with_capture(mutate_artifact=lambda item: item["provenance"].update(
            {"tls_interception_used": True}
        ))
        self.assertTrue(any("provenance: must remain manual, self-reported, unverified" in e for e in errors))
        errors = self.validate_with_capture(mutate_artifact=lambda item: item["provenance"].update(
            {"raw_payload_values_retained": True}
        ))
        self.assertTrue(any("provenance: must remain manual, self-reported, unverified" in e for e in errors))

    def test_metadata_provenance_rejects_extra_identifiers(self):
        errors = self.validate_with_capture(mutate_artifact=lambda item: item["provenance"].update(
            {"device_id": "123456789"}
        ))
        self.assertTrue(any("provenance: missing or unknown fields" in e for e in errors))

    def test_metadata_record_requires_independent_corroboration_url(self):
        errors = self.validate_with_capture(mutate_evidence=lambda item: item.update({
            "url": "https://github.com/example/himayati/blob/hardening/evidence/route-metadata/EVD-TEST-001.json"
        }))
        self.assertTrue(any("independent corroboration URL required" in e for e in errors))

    def test_capture_must_match_route_host_method_and_path(self):
        errors = self.validate_with_capture(mutate_artifact=lambda item: item["request"].update(
            {"host": "api.roblox.com"}
        ))
        self.assertTrue(any("does not match exact route host" in e for e in errors))

    def test_capture_must_assert_all_sensitive_values_removed(self):
        errors = self.validate_with_capture(mutate_artifact=lambda item: item["redaction"].update(
            {"cookie_values_removed": False}
        ))
        self.assertTrue(any("every value-removal assertion must be true" in e for e in errors))


    def test_capture_duplicate_json_keys_are_rejected(self):
        route = self.route()
        artifact = self.capture(route)
        raw = json.dumps(artifact, sort_keys=True, separators=(",", ":"))
        safe_path = '"path":"/__fixture__/read"'
        self.assertIn(safe_path, raw)
        raw = raw.replace(
            safe_path,
            '"path":"/profile/user@example.com","path":"/__fixture__/read"',
            1
        ).encode("utf-8")
        with tempfile.TemporaryDirectory() as directory:
            evidence_dir = Path(directory)
            (evidence_dir / f"{route['evidence_ref']}.json").write_bytes(raw)
            route["evidence"].update({
                "kind": "redacted_metadata_record",
                "url":  "https://docs.example.test/synthetic-fixture-source",
                "artifact_sha256": hashlib.sha256(raw).hexdigest(),
                "artifact_path": f"evidence/route-metadata/{route['evidence_ref']}.json"
            })
            with patch.object(validator, "EVIDENCE_DIR", evidence_dir), patch.object(validator, "ROOT", evidence_dir):
                errors = validate(self.doc([route]), allow_reviewed_routes=True)
        self.assertTrue(any("duplicate object keys" in e for e in errors))

    def test_capture_cannot_contain_raw_header_values_or_body_fields(self):
        errors = self.validate_with_capture(mutate_artifact=lambda item: item.update(
            {"headers": {"Authorization": "secret"}}
        ))
        self.assertTrue(any("missing or unknown root fields" in e for e in errors))

    def test_capture_header_metadata_contains_names_only(self):
        errors = self.validate_with_capture(mutate_artifact=lambda item: item["observed"].update(
            {"header_names": ["Authorization: Bearer secret"]}
        ))
        self.assertTrue(any("unique lowercase header names only" in e for e in errors))

    def test_capture_query_flag_must_be_boolean(self):
        errors = self.validate_with_capture(mutate_artifact=lambda item: item["request"].update(
            {"query_present": "yes"}
        ))
        self.assertTrue(any("query_present: boolean required" in e for e in errors))

    def test_capture_timestamp_must_be_utc_and_canonical(self):
        errors = self.validate_with_capture(mutate_artifact=lambda item: item.update(
            {"recorded_at": "2026-12-20T12:30:00+03:00"}
        ))
        self.assertTrue(any("expected UTC timestamp" in e for e in errors))

    def test_capture_artifact_reference_must_be_content_addressed(self):
        route = self.route()
        route["evidence"].update({
            "kind": "redacted_metadata_record",
            "artifact_sha256": "a" * 64,
            "artifact_path": "../outside.json"
        })
        errors = validate(self.doc([route]), True)
        self.assertTrue(any("expected referenced metadata record" in e for e in errors))

    def test_documentation_evidence_cannot_claim_local_capture_artifact(self):
        route = self.route()
        route["evidence"]["artifact_sha256"] = "a" * 64
        route["evidence"]["artifact_path"] = "evidence/route-metadata/EVD-TEST-001.json"
        self.assertTrue(any("must not claim a metadata artifact" in e
                            for e in validate(self.doc([route]), True)))


    def test_capture_sha256_mismatch_is_rejected(self):
        errors = self.validate_with_capture(mutate_evidence=lambda item: item.update(
            {"artifact_sha256": "0" * 64}
        ))
        self.assertTrue(any("does not match the referenced artifact" in e for e in errors))

    def test_capture_artifact_size_limit_is_enforced(self):
        errors = self.validate_with_capture(mutate_artifact=lambda item: item.update(
            {"oversized_padding": "x" * 40000}
        ))
        self.assertTrue(any("exceeds 32768 bytes" in e for e in errors))

    def test_host_allowlist_source_failure_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            broken = Path(directory) / "HimayatiHostPolicy.c"
            broken.write_text("/* no host table */")
            with patch.object(validator, "HOST_SOURCE", broken):
                errors = validate(self.doc())
        self.assertTrue(any("cannot locate roblox_documented_hosts" in e for e in errors))

    def test_malformed_types_do_not_crash_validator(self):
        route = self.route()
        route["method"] = ["GET"]
        route["evidence"]["kind"] = ["official_documentation"]
        self.assertTrue(validate(self.doc([route]), True))


if __name__ == "__main__":
    unittest.main()
