#!/usr/bin/env python3
"""Safely audit literal remote Lua loader chains without executing downloaded code.

Network fetching is opt-in. The fetcher permits HTTPS on port 443 only, resolves
and pins a public IP, sends no cookies/auth headers, limits redirects and bytes,
and rejects non-text payloads. Static inspection is not a safety guarantee.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit

ROOT = Path(__file__).resolve().parents[1]
SCANNER = ROOT / "tools" / "scan_lua.py"
URL_LITERAL_RE = re.compile(r"""(['"])(https?://[^'"\s]+)\1""", re.I)
FETCH_CALL_RE = re.compile(
    r"\b(HttpGet|GetAsync|RequestAsync|PostAsync|request|http_request|syn\.request|http\.request)\b",
    re.I,
)
REDIRECT_CODES = {301, 302, 303, 307, 308}
TEXT_MIME_TYPES = {
    "application/json",
    "application/javascript",
    "application/x-javascript",
    "application/lua",
    "application/x-lua",
    "text/plain",
}
MAX_REDIRECTS = 3
MAX_NODES = 20


def safe_url_label(url: str) -> str:
    """Return a display-safe origin; never print query strings or userinfo."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or "unknown-host"
        return f"{parts.scheme.lower()}://{host.lower()}/[path-hidden]"
    except ValueError:
        return "[invalid-url]"


def extract_remote_urls(source: str) -> list[str]:
    """Find literal URLs close to known HTTP/executor fetch calls."""
    found: list[str] = []
    seen: set[str] = set()
    for match in URL_LITERAL_RE.finditer(source):
        start = max(0, match.start() - 320)
        end = min(len(source), match.end() + 120)
        context = source[start:end]
        if not FETCH_CALL_RE.search(context):
            continue
        url = match.group(2).rstrip(".,;")
        if url not in seen:
            seen.add(url)
            found.append(url)
    return found


def _validated_target(url: str) -> tuple[str, str, str]:
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"invalid URL: {exc}") from exc

    if parts.scheme.lower() != "https":
        raise ValueError("only HTTPS is permitted")
    if not parts.hostname or parts.username is not None or parts.password is not None:
        raise ValueError("URL must have a hostname and no embedded credentials")
    if port not in (None, 443):
        raise ValueError("only TCP port 443 is permitted")
    if parts.query:
        raise ValueError("query strings are refused to avoid sending embedded tokens or private data")

    host = parts.hostname.rstrip(".").encode("idna").decode("ascii").lower()
    try:
        records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS resolution failed: {exc}") from exc

    ips: list[str] = []
    for record in records:
        address = record[4][0].split("%", 1)[0]
        if address not in ips:
            ips.append(address)
    if not ips:
        raise ValueError("DNS returned no addresses")

    parsed_ips = [ipaddress.ip_address(value) for value in ips]
    # Fail closed if DNS returns any non-public address. Pin one checked IP
    # for the actual socket so the connection does not perform a second lookup.
    if any(not value.is_global for value in parsed_ips):
        raise ValueError("DNS returned a non-public address; request refused")

    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    return host, ips[0], target


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, ip: str, timeout: float):
        super().__init__(host=host, port=443, timeout=timeout, context=ssl.create_default_context())
        self._pinned_ip = ip

    def connect(self) -> None:
        raw = socket.create_connection((self._pinned_ip, 443), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


def safe_fetch_https(url: str, max_bytes: int, timeout: float) -> tuple[str, str]:
    """GET a bounded UTF-8 response without cookies, auth, proxy env, or execution."""
    current = url
    for redirect_number in range(MAX_REDIRECTS + 1):
        host, ip, target = _validated_target(current)
        connection = _PinnedHTTPSConnection(host, ip, timeout)
        try:
            connection.request(
                "GET",
                target,
                headers={
                    "Host": host,
                    "User-Agent": "Himayati-Static-Audit/1.0",
                    "Accept": "text/plain,application/json,application/javascript,*/*;q=0.1",
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            if response.status in REDIRECT_CODES:
                location = response.getheader("Location")
                if not location:
                    raise ValueError("redirect without a Location header")
                if redirect_number >= MAX_REDIRECTS:
                    raise ValueError("redirect limit exceeded")
                current = urljoin(current, location)
                continue

            if response.status != 200:
                raise ValueError(f"server returned HTTP {response.status}")

            length = response.getheader("Content-Length")
            if length:
                try:
                    if int(length) > max_bytes:
                        raise ValueError("remote payload exceeds size limit")
                except ValueError as exc:
                    if str(exc) == "remote payload exceeds size limit":
                        raise
                    raise ValueError("invalid Content-Length") from exc

            content_type = (response.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
            if content_type and not (
                content_type.startswith("text/") or content_type in TEXT_MIME_TYPES
            ):
                raise ValueError(f"non-text Content-Type refused: {content_type}")

            data = response.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise ValueError("remote payload exceeds size limit")
            try:
                text = data.decode("utf-8-sig", errors="strict")
            except UnicodeDecodeError as exc:
                raise ValueError("payload is not valid UTF-8 text") from exc
            if "\x00" in text:
                raise ValueError("binary-looking payload refused")
            return text, current
        finally:
            connection.close()

    raise ValueError("redirect limit exceeded")


def scan_file(path: Path) -> tuple[int, str]:
    result = subprocess.run(
        [sys.executable, str(SCANNER), str(path)],
        text=True,
        capture_output=True,
        check=False,
        timeout=20,
    )
    return result.returncode, (result.stdout + result.stderr).strip()


def run_audit(
    input_path: Path,
    output_dir: Path,
    follow_remote: bool = False,
    max_depth: int = 5,
    max_bytes: int = 2 * 1024 * 1024,
    timeout: float = 8.0,
    fetcher=safe_fetch_https,
    emit=print,
) -> int:
    try:
        root_text = input_path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeError) as exc:
        emit(f"ERROR: cannot read UTF-8 source: {exc}")
        return 2

    output_dir.mkdir(parents=True, exist_ok=True)
    queue: list[tuple[str, Path, int, str | None]] = [
        (root_text, input_path, 0, None)
    ]
    visited: set[str] = set()
    manifest: dict[str, object] = {
        "tool": "Himayati Static Loader Chain Auditor",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "execution_performed": False,
        "remote_fetch_enabled": follow_remote,
        "limits": {
            "max_depth": max_depth,
            "max_bytes_per_payload": max_bytes,
            "timeout_seconds": timeout,
            "max_redirects": MAX_REDIRECTS,
            "max_nodes": MAX_NODES,
        },
        "sources": [],
        "unresolved": [],
    }
    overall_risk = False
    node_count = 0

    while queue and node_count < MAX_NODES:
        source, source_path, depth, parent = queue.pop(0)
        node_count += 1
        digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
        emit(f"\nSOURCE depth={depth} sha256={digest[:16]} file={source_path.name}")
        scan_status, scan_output = scan_file(source_path)
        if scan_output:
            emit(scan_output)
        if scan_status != 0:
            overall_risk = True

        manifest["sources"].append({
            "depth": depth,
            "file": source_path.name,
            "sha256": digest,
            "parent": parent,
            "kind": "local" if depth == 0 else "remote-static-text",
            "scanner_exit_code": scan_status,
        })

        urls = extract_remote_urls(source)
        if not urls:
            continue

        for url in urls:
            label = safe_url_label(url)
            if url in visited:
                emit(f"[MEDIUM] DUPLICATE_REMOTE_URL {label}")
                continue
            visited.add(url)

            if not follow_remote:
                overall_risk = True
                item = {"url": label, "status": "not-fetched", "depth": depth + 1}
                manifest["unresolved"].append(item)
                emit(f"[CRITICAL] UNRESOLVED_REMOTE_PAYLOAD {label} — pass --fetch-remote to download as inert text")
                continue

            if depth >= max_depth:
                overall_risk = True
                manifest["unresolved"].append({
                    "url": label, "status": "max-depth-reached", "depth": depth + 1
                })
                emit(f"[CRITICAL] UNRESOLVED_REMOTE_PAYLOAD {label} — depth limit reached")
                continue

            try:
                remote_text, final_url = fetcher(url, max_bytes, timeout)
                remote_bytes = remote_text.encode("utf-8")
                remote_hash = hashlib.sha256(remote_bytes).hexdigest()
                remote_path = output_dir / f"remote_{len(visited):02d}_{remote_hash[:12]}.lua"
                remote_path.write_text(remote_text, encoding="utf-8")
                final_label = safe_url_label(final_url)
                emit(f"[FETCHED STATIC TEXT] {final_label} bytes={len(remote_bytes)} sha256={remote_hash}")
                manifest["sources"].append({
                    "depth": depth + 1,
                    "file": remote_path.name,
                    "url": final_label,
                    "sha256": remote_hash,
                    "size_bytes": len(remote_bytes),
                    "parent": source_path.name,
                    "kind": "remote-static-text",
                    "status": "downloaded-not-executed",
                })
                # Mark scripts that dynamically load remote code as risky even
                # after fetching; a human still needs to review every stage.
                overall_risk = True
                queue.append((remote_text, remote_path, depth + 1, source_path.name))
            except Exception as exc:  # Fail closed: never mark an unresolved stage clean.
                overall_risk = True
                reason = str(exc)[:240]
                manifest["unresolved"].append({
                    "url": label,
                    "status": "fetch-failed",
                    "reason": reason,
                    "depth": depth + 1,
                })
                emit(f"[CRITICAL] UNRESOLVED_REMOTE_PAYLOAD {label} — {reason}")

    if queue:
        overall_risk = True
        emit("[CRITICAL] CHAIN_NODE_LIMIT — additional remote stages were not processed")
        manifest["unresolved"].append({"status": "max-nodes-reached"})

    manifest["overall_result"] = "REVIEW_REQUIRED" if overall_risk else "NO_CONFIGURED_INDICATORS"
    manifest["disclaimer"] = (
        "Static triage only. Downloaded source was never executed. No indicator found "
        "does not prove safety; obfuscation, runtime-generated URLs, encrypted/native "
        "payloads, and non-intercepted networking can evade inspection."
    )
    manifest_path = output_dir / "audit-manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    emit(f"\nManifest: {manifest_path}")
    emit("No Lua code was executed. A fetched file is evidence for review, not a safety certificate.")
    return 1 if overall_risk else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, help="Lua source file to inspect as text")
    parser.add_argument(
        "--fetch-remote",
        action="store_true",
        help="opt in to bounded HTTPS GETs of literal loader URLs; fetched code is never executed",
    )
    parser.add_argument("--max-depth", type=int, default=5)
    parser.add_argument("--max-bytes", type=int, default=2 * 1024 * 1024)
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()

    if args.max_depth < 0 or args.max_depth > 5:
        parser.error("--max-depth must be between 0 and 5")
    if args.max_bytes < 1024 or args.max_bytes > 2 * 1024 * 1024:
        parser.error("--max-bytes must be between 1024 and 2097152")
    if args.timeout <= 0 or args.timeout > 15:
        parser.error("--timeout must be greater than 0 and no more than 15 seconds")

    output_dir = args.output_dir or args.file.with_name(args.file.stem + "_audit")
    return run_audit(
        args.file,
        output_dir,
        follow_remote=args.fetch_remote,
        max_depth=args.max_depth,
        max_bytes=args.max_bytes,
        timeout=args.timeout,
    )


if __name__ == "__main__":
    raise SystemExit(main())
