#!/usr/bin/env python3
"""Fail-closed structural validator for Himayati's reviewed exact-route table.

It does not authenticate evidence or load routes into a runtime. CI deliberately
requires the checked-in production table to remain empty.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TABLE = ROOT / "config" / "production-routes.json"
HOST_SOURCE = ROOT / "HimayatiHostPolicy.c"
MAX_ROUTES = 32
READ_METHODS = {"GET", "HEAD", "OPTIONS"}
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
DATA_CLASSES = {"credentials", "personal_identifiers", "sensitive_headers", "sensitive_query"}
CLAIMS = {"host", "method", "path", "purpose"}
REVIEW_SCOPE = {"endpoint", "purpose", "data_permissions"}
ID_RE = re.compile(r"^[A-Z][A-Z0-9_-]{2,31}$")
EVIDENCE_RE = re.compile(r"^EVD-[A-Z0-9][A-Z0-9_-]{2,31}$")
DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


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
        if date.fromisoformat(value).isoformat() != value:
            raise ValueError
    except ValueError:
        errors.append(f"{where}: expected YYYY-MM-DD")


def _supported_hosts():
    try:
        source = HOST_SOURCE.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read {HOST_SOURCE.name}: {exc}") from exc
    match = re.search(
        r"roblox_documented_hosts\[\]\s*=\s*\{(.*?)\};", source, re.DOTALL
    )
    if not match:
        raise ValueError("cannot locate roblox_documented_hosts in HimayatiHostPolicy.c")
    hosts = set(re.findall(r'"([a-z0-9.-]+)"', match.group(1)))
    if not hosts:
        raise ValueError("C host allowlist is empty; refusing validation")
    return hosts


def _evidence(value, where, errors):
    keys = {"kind", "url", "title", "retrieved_at", "supports", "review", "artifact_sha256"}
    if not isinstance(value, dict):
        errors.append(f"{where}: expected an object")
        return
    if set(value) != keys:
        errors.append(f"{where}: missing or unknown keys")
        return

    kind = value["kind"]
    if not isinstance(kind, str) or kind not in {"official_documentation", "verified_capture"}:
        errors.append(f"{where}.kind: unsupported evidence kind")

    url = value["url"]
    if _text(url, f"{where}.url", 512, errors):
        try:
            parsed = urlsplit(url)
            if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
                errors.append(f"{where}.url: HTTPS URL required; embedded credentials forbidden")
        except ValueError:
            errors.append(f"{where}.url: malformed URL")

    _text(value["title"], f"{where}.title", 160, errors)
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
        _date(review["reviewed_at"], f"{where}.review.reviewed_at", errors)
        _text(review["rationale"], f"{where}.review.rationale", 300, errors)
        scope = review["scope"]
        if (not isinstance(scope, list) or any(not isinstance(x, str) for x in scope)
                or len(scope) != len(set(scope)) or set(scope) != REVIEW_SCOPE):
            errors.append(f"{where}.review.scope: must cover endpoint, purpose, data_permissions")

    digest = value["artifact_sha256"]
    if kind == "verified_capture":
        if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
            errors.append(f"{where}.artifact_sha256: verified capture requires lowercase SHA-256")
    elif kind == "official_documentation" and digest is not None:
        errors.append(f"{where}.artifact_sha256: must be null for official documentation")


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
        seen_ids.add(rid) if isinstance(rid, str) else None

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
        if _text(path, f"{where}.path", 2048, errors):
            if (not path.startswith("/") or any(ord(c) < 0x21 or ord(c) > 0x7e for c in path)
                    or any(c in path for c in ("%","?","#","\\"))
                    or "//" in path or any(s in {".",".."} for s in path.split("/")[1:])):
                errors.append(f"{where}.path: unsafe or ambiguous exact path")

        _text(route["purpose"], f"{where}.purpose", 128, errors)
        ref = route["evidence_ref"]
        if not _text(ref, f"{where}.evidence_ref", 128, errors) or not EVIDENCE_RE.fullmatch(ref):
            errors.append(f"{where}.evidence_ref: expected EVD- identifier")

        allowed = route["allowed_data"]
        if (not isinstance(allowed, list) or any(not isinstance(x, str) for x in allowed)):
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

        _evidence(route["evidence"], f"{where}.evidence", errors)

    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("table", nargs="?", type=Path, default=DEFAULT_TABLE)
    parser.add_argument("--allow-reviewed-routes", action="store_true",
                        help="validate reviewed non-empty table; deliberately absent from CI")
    args = parser.parse_args(argv)
    try:
        document = json.loads(args.table.read_text(encoding="utf-8"))
    except OSError as exc:
        print(f"FAIL: cannot read table: {exc}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as exc:
        print(f"FAIL: invalid JSON at {exc.lineno}:{exc.colno}: {exc.msg}", file=sys.stderr)
        return 1

    errors = validate(document, args.allow_reviewed_routes)
    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print(f"PASS: {args.table} ({len(document['routes'])} routes)")
    print("NOTE: structure only; evidence authenticity and runtime coverage are not proven.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
