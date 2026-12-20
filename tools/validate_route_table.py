#!/usr/bin/env python3
"""Fail-closed validator for exact-route rules and redacted evidence artifacts."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TABLE = ROOT / "config" / "production-routes.json"
HOST_SOURCE = ROOT / "HimayatiHostPolicy.c"
EVIDENCE_DIR = ROOT / "evidence" / "route-metadata"
MAX_ROUTES = 32
MAX_METADATA_BYTES = 32 * 1024
READ_METHODS = {"GET", "HEAD", "OPTIONS"}
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
DATA_CLASSES = {"credentials", "personal_identifiers", "sensitive_headers", "sensitive_query"}
CLAIMS = {"host", "method", "path", "purpose"}
REVIEW_SCOPE = {"endpoint", "purpose", "data_permissions"}
ID_RE = re.compile(r"^[A-Z][A-Z0-9_-]{2,31}$")
EVIDENCE_RE = re.compile(r"^EVD-[A-Z0-9][A-Z0-9_-]{2,31}$")
DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
HEADER_NAME_RE = re.compile(r"^[!#$&'*+.^_|~0-9a-z-]+$")
DYNAMIC_SEGMENT_RE = re.compile(
    r"^(?:[0-9]{6,}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|(?=.{24,}$)(?=.*[A-Za-z])(?=.*[0-9])[A-Za-z0-9_-]+)$"
)
EMAIL_RE = re.compile(r"(?i)(?:^|[^A-Z0-9._%+-])[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}(?:$|[^A-Z0-9.-])")
JWT_RE = re.compile(r"(?i)^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$")
SECRET_VALUE_RE = re.compile(
    r"(?i)(?:bearer[ _-]+[A-Za-z0-9._~-]{12,}|"
    r"(?:token|secret|password|cookie|session|authorization|api[_-]?key)[_:= -]+[A-Za-z0-9._~-]{8,}|"
    r"(?:gh[pousr]_|xox[baprs]-)[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16})"
)
SAFE_OPAQUE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._~-]{32,}$")
METADATA_ROOT_KEYS = {"schema_version", "evidence_ref", "recorded_at", "record_method", "provenance", "request", "observed", "redaction"}
METADATA_PROVENANCE = {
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
    "account_or_device_identifiers_retained": False,
}
METADATA_PROVENANCE_KEYS = set(METADATA_PROVENANCE)
METADATA_REQUEST_KEYS = {"scheme", "host", "method", "path", "query_present"}
METADATA_OBSERVED_KEYS = {"header_names", "body_kind"}
REDACTION_KEYS = {
    "header_values_removed", "cookie_values_removed", "authorization_values_removed",
    "query_values_removed", "body_bytes_removed", "personal_data_removed",
}
BODY_KINDS = {"none", "json", "form", "multipart", "compressed", "stream", "unknown"}


def _text(value, where, maximum, errors):
    if not isinstance(value, str) or not value or value != value.strip():
        errors.append(f"{where}: expected a non-empty trimmed string")
        return False
    if len(value) > maximum or any(ord(c) < 0x20 or ord(c) == 0x7f for c in value):
        errors.append(f"{where}: invalid length or control character")
        return False
    return True


def _date(value, where, errors):
    if not _text(value, where, 10, errors):
        return
    try:
        if datetime.strptime(value, "%Y-%m-%d").strftime("%Y-%m-%d") != value:
            raise ValueError
    except ValueError:
        errors.append(f"{where}: expected YYYY-MM-DD")


def _timestamp(value, where, errors):
    if not _text(value, where, 32, errors):
        return
    try:
        if datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").strftime("%Y-%m-%dT%H:%M:%SZ") != value:
            raise ValueError
    except ValueError:
        errors.append(f"{where}: expected UTC timestamp YYYY-MM-DDTHH:MM:SSZ")


def _supported_hosts():
    try:
        source = HOST_SOURCE.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read {HOST_SOURCE.name}: {exc}") from exc
    match = re.search(r"roblox_documented_hosts\[\]\s*=\s*\{(.*?)\};", source, re.DOTALL)
    if not match:
        raise ValueError("cannot locate roblox_documented_hosts in HimayatiHostPolicy.c")
    hosts = set(re.findall(r'"([a-z0-9.-]+)"', match.group(1)))
    if not hosts:
        raise ValueError("C host allowlist is empty; refusing validation")
    return hosts


def _sensitive_path_segment(segment):
    if not segment:
        return False
    if "@" in segment or EMAIL_RE.search(segment):
        return True
    if JWT_RE.fullmatch(segment) or SECRET_VALUE_RE.search(segment):
        return True
    if DYNAMIC_SEGMENT_RE.fullmatch(segment):
        return True
    # Long opaque values are unsafe even when they contain letters only.
    if SAFE_OPAQUE_SEGMENT_RE.fullmatch(segment):
        return True
    return False


def _valid_exact_path(path, where, errors):
    if not _text(path, where, 2048, errors):
        return False
    bad = (
        not path.startswith("/")
        or any(ord(c) < 0x21 or ord(c) > 0x7e for c in path)
        or any(c in path for c in ("%", "?", "#", "\\"))
        or "//" in path
        or any(segment in {".", ".."} for segment in path.split("/")[1:])
    )
    if bad:
        errors.append(f"{where}: unsafe or ambiguous exact path")
        return False
    if any(_sensitive_path_segment(segment) for segment in path.split("/")[1:] if segment):
        errors.append(f"{where}: possible personal identifier, token, or dynamic-looking path segment")
        return False
    return True


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _load_json_unique(source):
    """Parse JSON and reject duplicate keys at every object depth."""
    return json.loads(source, object_pairs_hook=_unique_json_object)


def _verify_metadata_record(evidence, evidence_ref, route, where, errors):
    relative = evidence.get("artifact_path")
    expected = f"evidence/route-metadata/{evidence_ref}.json"
    if not isinstance(relative, str) or relative != expected:
        errors.append(f"{where}.artifact_path: expected referenced metadata record at {expected}")
        return

    artifact_file = EVIDENCE_DIR / f"{evidence_ref}.json"
    try:
        if artifact_file.is_symlink():
            errors.append(f"{where}.artifact_path: symlinks are not accepted")
            return
        resolved = artifact_file.resolve(strict=True)
        resolved.relative_to(ROOT.resolve())
        raw = resolved.read_bytes()
    except (OSError, ValueError):
        errors.append(f"{where}.artifact_path: referenced artifact is missing or outside repository")
        return
    if len(raw) > MAX_METADATA_BYTES:
        errors.append(f"{where}.artifact_path: metadata record exceeds {MAX_METADATA_BYTES} bytes")
        return

    digest = hashlib.sha256(raw).hexdigest()
    if evidence.get("artifact_sha256") != digest:
        errors.append(f"{where}.artifact_sha256: does not match the referenced artifact")
        return
    try:
        artifact = _load_json_unique(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        errors.append(f"{where}.artifact_path: invalid UTF-8 JSON or duplicate object keys")
        return

    if not isinstance(artifact, dict) or set(artifact) != METADATA_ROOT_KEYS:
        errors.append(f"{where}.metadata_record: missing or unknown root fields")
        return
    if type(artifact["schema_version"]) is not int or artifact["schema_version"] != 2:
        errors.append(f"{where}.metadata_record.schema_version: only integer version 2 is supported")
    if artifact["evidence_ref"] != evidence_ref:
        errors.append(f"{where}.metadata_record.evidence_ref: does not match route evidence_ref")
    _timestamp(artifact["recorded_at"], f"{where}.metadata_record.recorded_at", errors)
    if artifact["record_method"] != "manual_redacted_metadata_entry":
        errors.append(f"{where}.metadata_record.record_method: unsupported entry method")

    provenance = artifact["provenance"]
    if not isinstance(provenance, dict) or set(provenance) != METADATA_PROVENANCE_KEYS:
        errors.append(f"{where}.metadata_record.provenance: missing or unknown fields")
    else:
        provenance_matches = all(
            (type(provenance[key]) is bool and provenance[key] is expected_value)
            if type(expected_value) is bool
            else (isinstance(provenance[key], str) and provenance[key] == expected_value)
            for key, expected_value in METADATA_PROVENANCE.items()
        )
        if not provenance_matches:
            errors.append(
                f"{where}.metadata_record.provenance: must remain manual, self-reported, "
                "unverified, without TLS interception, retained payload values, or identifiers"
            )

    request = artifact["request"]
    if not isinstance(request, dict) or set(request) != METADATA_REQUEST_KEYS:
        errors.append(f"{where}.metadata_record.request: missing or unknown fields")
    else:
        if request["scheme"] != "https":
            errors.append(f"{where}.metadata_record.request.scheme: HTTPS required")
        if request["host"] != route.get("host"):
            errors.append(f"{where}.metadata_record.request.host: does not match exact route host")
        if request["method"] != route.get("method"):
            errors.append(f"{where}.metadata_record.request.method: does not match exact route method")
        if request["path"] != route.get("path"):
            errors.append(f"{where}.metadata_record.request.path: does not match exact route path")
        if type(request["query_present"]) is not bool:
            errors.append(f"{where}.metadata_record.request.query_present: boolean required")
        _valid_exact_path(request["path"], f"{where}.metadata_record.request.path", errors)

    observed = artifact["observed"]
    if not isinstance(observed, dict) or set(observed) != METADATA_OBSERVED_KEYS:
        errors.append(f"{where}.metadata_record.observed: missing or unknown fields; header values/body are forbidden")
    else:
        names = observed["header_names"]
        invalid_names = (
            not isinstance(names, list) or len(names) > 64
            or any(not isinstance(name, str) or name != name.lower()
                   or not HEADER_NAME_RE.fullmatch(name) for name in names)
        )
        if invalid_names or len(names) != len(set(names)):
            errors.append(f"{where}.metadata_record.observed.header_names: unique lowercase header names only")
        body_kind = observed["body_kind"]
        if not isinstance(body_kind, str) or body_kind not in BODY_KINDS:
            errors.append(f"{where}.metadata_record.observed.body_kind: unsupported body classification")

    redaction = artifact["redaction"]
    if not isinstance(redaction, dict) or set(redaction) != REDACTION_KEYS:
        errors.append(f"{where}.metadata_record.redaction: missing or unknown redaction fields")
    elif any(redaction[key] is not True for key in REDACTION_KEYS):
        errors.append(f"{where}.metadata_record.redaction: every value-removal assertion must be true")


def _evidence(value, where, route, errors):
    keys = {"kind", "url", "title", "retrieved_at", "supports", "review",
            "artifact_sha256", "artifact_path"}
    if not isinstance(value, dict):
        errors.append(f"{where}: expected an object")
        return
    if set(value) != keys:
        errors.append(f"{where}: missing or unknown keys")
        return

    kind = value["kind"]
    if not isinstance(kind, str) or kind not in {"official_documentation", "redacted_metadata_record"}:
        errors.append(f"{where}.kind: unsupported evidence kind")

    url = value["url"]
    if _text(url, f"{where}.url", 512, errors):
        try:
            parsed = urlsplit(url)
            if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
                errors.append(f"{where}.url: HTTPS URL required; embedded credentials forbidden")
            if parsed.query or parsed.fragment:
                errors.append(f"{where}.url: query strings and fragments are not accepted in evidence URLs")
            if parsed.path:
                # Evidence URLs must not leak identifiers or tokens in their path.
                _valid_exact_path(parsed.path, f"{where}.url.path", errors)
            if kind == "redacted_metadata_record":
                artifact_url_path = f"/evidence/route-metadata/{route.get('evidence_ref')}.json"
                if parsed.path.endswith(artifact_url_path):
                    errors.append(f"{where}.url: independent corroboration URL required; artifact URL is not a source")
        except ValueError:
            errors.append(f"{where}.url: malformed URL")

    _text(value["title"], f"{where}.title", 160, errors)
    if isinstance(value["title"], str) and (EMAIL_RE.search(value["title"]) or SECRET_VALUE_RE.search(value["title"])):
        errors.append(f"{where}.title: possible personal data or secret value")
    _date(value["retrieved_at"], f"{where}.retrieved_at", errors)

    supports = value["supports"]
    if not isinstance(supports, list) or any(not isinstance(item, str) for item in supports):
        errors.append(f"{where}.supports: expected claim-name array")
    elif len(supports) != len(set(supports)) or set(supports) != CLAIMS:
        errors.append(f"{where}.supports: must contain exactly host, method, path, purpose")

    review = value["review"]
    review_keys = {"decision", "reviewer", "reviewed_at", "scope", "rationale"}
    if not isinstance(review, dict) or set(review) != review_keys:
        errors.append(f"{where}.review: missing or unknown keys")
    else:
        if review["decision"] != "approved":
            errors.append(f"{where}.review.decision: must be approved")
        _text(review["reviewer"], f"{where}.review.reviewer", 80, errors)
        if isinstance(review["reviewer"], str) and EMAIL_RE.search(review["reviewer"]):
            errors.append(f"{where}.reviewer: email addresses are not accepted")
        _date(review["reviewed_at"], f"{where}.review.reviewed_at", errors)
        _text(review["rationale"], f"{where}.review.rationale", 300, errors)
        if isinstance(review["rationale"], str) and (EMAIL_RE.search(review["rationale"]) or SECRET_VALUE_RE.search(review["rationale"])):
            errors.append(f"{where}.rationale: possible personal data or secret value")
        scope = review["scope"]
        if (not isinstance(scope, list) or any(not isinstance(x, str) for x in scope)
                or len(scope) != len(set(scope)) or set(scope) != REVIEW_SCOPE):
            errors.append(f"{where}.review.scope: must cover endpoint, purpose, data_permissions")

    digest = value["artifact_sha256"]
    artifact_path = value["artifact_path"]
    if kind == "redacted_metadata_record":
        if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
            errors.append(f"{where}.artifact_sha256: redacted metadata record requires lowercase SHA-256")
        _verify_metadata_record(value, route.get("evidence_ref"), route, where, errors)
    elif kind == "official_documentation":
        if digest is not None or artifact_path is not None:
            errors.append(f"{where}: documentation evidence must not claim a metadata artifact")


def validate(document, allow_reviewed_routes=False):
    errors = []
    if not isinstance(document, dict) or set(document) != {"schema_version", "routes"}:
        return ["route table: expected only schema_version and routes"]
    if type(document["schema_version"]) is not int or document["schema_version"] != 1:
        errors.append("schema_version: only integer version 1 is supported")

    routes = document["routes"]
    if not isinstance(routes, list):
        return errors + ["routes: expected an array"]
    if len(routes) > MAX_ROUTES:
        errors.append(f"routes: exceeds C engine limit {MAX_ROUTES}")
    if routes and not allow_reviewed_routes:
        errors.append("routes: CI activation lock requires an empty production table")

    try:
        supported = _supported_hosts()
    except ValueError as exc:
        return errors + [str(exc)]

    seen_ids, seen_keys = set(), set()
    required = {"id", "host", "method", "path", "purpose", "evidence_ref",
                "allowed_data", "allow_write", "evidence"}

    for index, route in enumerate(routes):
        where = f"routes[{index}]"
        if not isinstance(route, dict) or set(route) != required:
            errors.append(f"{where}: missing or unknown keys")
            continue

        rid = route["id"]
        if not _text(rid, f"{where}.id", 32, errors) or not ID_RE.fullmatch(rid):
            errors.append(f"{where}.id: invalid stable uppercase identifier")
        elif rid in seen_ids:
            errors.append(f"{where}.id: duplicate identifier")
        if isinstance(rid, str):
            seen_ids.add(rid)

        host = route["host"]
        if _text(host, f"{where}.host", 253, errors):
            if (host != host.lower() or host.endswith(".") or "*" in host or ":" in host
                    or any(not DNS_LABEL_RE.fullmatch(label) for label in host.split("."))):
                errors.append(f"{where}.host: exact lowercase DNS hostname required")
            elif host not in supported:
                errors.append(f"{where}.host: not in exact C Roblox host allowlist")

        method = route["method"]
        if not isinstance(method, str) or method not in (READ_METHODS | WRITE_METHODS):
            errors.append(f"{where}.method: unsupported; use exact uppercase HTTP method")

        path = route["path"]
        _valid_exact_path(path, f"{where}.path", errors)

        _text(route["purpose"], f"{where}.purpose", 128, errors)
        if isinstance(route["purpose"], str) and (EMAIL_RE.search(route["purpose"]) or SECRET_VALUE_RE.search(route["purpose"])):
            errors.append(f"{where}.purpose: possible personal data or secret value")
        ref = route["evidence_ref"]
        if not _text(ref, f"{where}.evidence_ref", 128, errors) or not EVIDENCE_RE.fullmatch(ref):
            errors.append(f"{where}.evidence_ref: expected EVD- identifier")

        allowed = route["allowed_data"]
        if not isinstance(allowed, list) or any(not isinstance(x, str) for x in allowed):
            errors.append(f"{where}.allowed_data: expected data-class array")
        elif len(allowed) != len(set(allowed)) or not set(allowed).issubset(DATA_CLASSES):
            errors.append(f"{where}.allowed_data: duplicate or unknown data class")

        write = route["allow_write"]
        if type(write) is not bool:
            errors.append(f"{where}.allow_write: boolean required")
        elif isinstance(method, str) and method in READ_METHODS and write:
            errors.append(f"{where}.allow_write: read method cannot grant writes")

        if all(isinstance(x, str) for x in (host, method, path)):
            key = (host, method, path)
            if key in seen_keys:
                errors.append(f"{where}: duplicate exact host + method + path")
            seen_keys.add(key)

        _evidence(route["evidence"], f"{where}.evidence", route, errors)

    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("table", nargs="?", type=Path, default=DEFAULT_TABLE)
    parser.add_argument("--allow-reviewed-routes", action="store_true",
                        help="validate reviewed non-empty table; deliberately absent from CI")
    args = parser.parse_args(argv)
    try:
        document = _load_json_unique(args.table.read_text(encoding="utf-8"))
    except OSError as exc:
        print(f"FAIL: cannot read table: {exc}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as exc:
        print(f"FAIL: invalid JSON at {exc.lineno}:{exc.colno}: {exc.msg}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"FAIL: invalid JSON: {exc}", file=sys.stderr)
        return 1

    errors = validate(document, args.allow_reviewed_routes)
    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print(f"PASS: {args.table} ({len(document['routes'])} routes)")
    print("NOTE: structure and artifact integrity only; source authenticity and runtime coverage are not proven.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
