import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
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
                "artifact_sha256": None
            }
        }

    def doc(self, routes=None):
        return {"schema_version": 1, "routes": [] if routes is None else routes}

    def test_checked_in_production_table_is_empty_and_valid(self):
        table = json.loads((ROOT / "config/production-routes.json").read_text())
        self.assertEqual(validate(table), [])
        self.assertEqual(table["routes"], [])

    def test_schema_is_valid_json_and_capped_at_c_limit(self):
        schema = json.loads((ROOT / "config/production-routes.schema.json").read_text())
        self.assertEqual(schema["properties"]["routes"]["maxItems"], 32)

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

    def test_verified_capture_requires_sha256(self):
        route = self.route()
        route["evidence"]["kind"] = "verified_capture"
        route["evidence"]["artifact_sha256"] = "A" * 64
        self.assertTrue(any("lowercase SHA-256" in e for e in validate(self.doc([route]), True)))
        route["evidence"]["artifact_sha256"] = "a" * 64
        self.assertEqual(validate(self.doc([route]), True), [])

    def test_host_allowlist_source_failure_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            broken = Path(directory) / "HimayatiHostPolicy.c"
            broken.write_text("/* no host table */")
            with patch("validate_route_table.HOST_SOURCE", broken):
                errors = validate(self.doc())
        self.assertTrue(any("cannot locate roblox_documented_hosts" in e for e in errors))

    def test_malformed_types_do_not_crash_validator(self):
        route = self.route()
        route["method"] = ["GET"]
        route["evidence"]["kind"] = ["official_documentation"]
        self.assertTrue(validate(self.doc([route]), True))


if __name__ == "__main__":
    unittest.main()
