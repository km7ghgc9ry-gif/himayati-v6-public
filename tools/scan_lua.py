#!/usr/bin/env python3
"""Static Lua risk triage. Reads text only; never executes Lua or fetches URLs.

Source excerpts are intentionally suppressed so detected credentials and tokens
are not copied into terminal logs or audit reports.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import re
import sys
from pathlib import Path
from urllib.parse import unquote

# (identifier, pattern, risk, explanation)
PATTERNS = [
    ("REMOTE_CODE_EXECUTION", re.compile(r"\b(loadstring|load|dofile)\s*\(", re.I), "HIGH", "Dynamic code execution"),
    ("REMOTE_FETCH", re.compile(r"\b(HttpGet|HttpPost|GetAsync|PostAsync|RequestAsync)\s*\(", re.I), "HIGH", "HTTP fetch or request API"),
    ("EXECUTOR_NETWORK", re.compile(r"\b(request|http_request|syn\.request|http\.request|fluxus\.request|krnl\.request)\s*\(", re.I), "HIGH", "Executor HTTP request"),
    ("WEBHOOK", re.compile(r"(webhook\.site|discord(?:app)?\.com/api/webhooks|hooks\.slack\.com|api\.telegram\.org/bot)", re.I), "HIGH", "Known webhook or bot endpoint"),
    ("CREDENTIALS", re.compile(r"ROBLOSECURITY|\.ROBLOSECURITY|X-CSRF-TOKEN|access_token|refresh_token|auth_token|authorization|cookie", re.I), "CRITICAL", "Credential or session-token indicator"),
    ("IDENTITY_OR_SESSION", re.compile(r"\b(UserId|user_id|DisplayName|display_name|PlayerName|JobId|job_id|PlaceId|place_id|identifyexecutor|getexecutorname|LocalPlayer|gethwid|getdeviceid|getclientid|client_id|device_id|fingerprint)\b", re.I), "MEDIUM", "Player, device, executor, or session metadata"),
    ("REMOTE_EVENT_DATA", re.compile(r"\b(FireServer|InvokeServer)\s*\(", re.I), "MEDIUM", "Data sent to a Roblox game server; inspect arguments and context"),
    ("LOCAL_FILE_ACCESS", re.compile(r"\b(writefile|readfile|appendfile|delfile|makefolder|listfiles|isfile|isfolder)\s*\(", re.I), "HIGH", "Executor file-system API"),
    ("CLIPBOARD_ACCESS", re.compile(r"\b(setclipboard|toclipboard|getclipboard)\s*\(", re.I), "MEDIUM", "Clipboard read/write API"),
    ("EXECUTOR_INTROSPECTION", re.compile(r"\b(getgenv|getrenv|getfenv|setfenv|getgc|getrawmetatable|setreadonly|hookfunction|newcclosure|getconnections|getupvalues|getconstants|debug\.getinfo)\s*\(", re.I), "HIGH", "Executor introspection or hook API"),
    ("OBFUSCATION_HINT", re.compile(r"(string\.char|string\.byte|string\.reverse|string\.gsub|table\.concat|bit32\.bxor|tonumber\s*\([^)]*,\s*16|loadstring\s*\(\s*string\.char)", re.I), "MEDIUM", "String packing, transformation, or possible obfuscation"),
]

BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/])")
HEX_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64,}(?![0-9A-Fa-f])")
LUA_HEX_ESCAPE_RE = re.compile(r"\\x([0-9A-Fa-f]{2})")
LUA_DEC_ESCAPE_RE = re.compile(r"\\([0-7]{1,3})")


def inspect_text(text: str):
    findings = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for code, pattern, risk, explanation in PATTERNS:
            if pattern.search(line):
                findings.append((line_no, code, risk, explanation, "[source-redacted]"))
    return findings


def decoded_views(text: str):
    """Yield (source line, transform name, decoded text) without evaluating code."""
    # URL/percent escapes and Lua escaped byte sequences.
    for line_no, line in enumerate(text.splitlines(), start=1):
        percent = unquote(line)
        if percent != line:
            yield line_no, "percent-decoded", percent

        hex_decoded = LUA_HEX_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), line)
        dec_decoded = LUA_DEC_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 8)), hex_decoded)
        if dec_decoded != line:
            yield line_no, "Lua-byte-escapes-decoded", dec_decoded

        for match in BASE64_RE.finditer(line):
            candidate = match.group(0)
            if len(candidate) > 16384:
                continue
            try:
                raw = base64.b64decode(candidate + "=" * ((4 - len(candidate) % 4) % 4), validate=False)
                decoded = raw.decode("utf-8", errors="ignore")
            except (binascii.Error, ValueError):
                continue
            if decoded and any(ch.isprintable() for ch in decoded):
                yield line_no, "base64-decoded", decoded

        for match in HEX_RE.finditer(line):
            candidate = match.group(0)
            if len(candidate) > 16384:
                continue
            try:
                raw = bytes.fromhex(candidate)
                decoded = raw.decode("utf-8", errors="ignore")
            except ValueError:
                continue
            if decoded and any(ch.isprintable() for ch in decoded):
                yield line_no, "hex-decoded", decoded


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, help="Lua source file to inspect; input is never executed")
    args = parser.parse_args()

    try:
        source = args.file.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"ERROR: cannot read file: {exc}", file=sys.stderr)
        return 2

    findings = inspect_text(source)
    decoded_findings = []
    seen = set()

    for line_no, transform, view in decoded_views(source):
        for _, code, risk, explanation, excerpt in inspect_text(view):
            key = (line_no, transform, code)
            if key in seen:
                continue
            seen.add(key)
            decoded_findings.append((line_no, code, risk, f"{explanation} (found after {transform})", excerpt))

    # Additional structural hints for very compressed or oversized source lines.
    for line_no, line in enumerate(source.splitlines(), start=1):
        if len(line) >= 3000 and (line.count(" ") / max(1, len(line))) < 0.03:
            findings.append((line_no, "MINIFIED_OR_PACKED_LINE", "MEDIUM",
                             "Very long, low-whitespace line; inspect for packing/obfuscation",
                             "[source-redacted]"))

    findings.extend(decoded_findings)
    findings.sort(key=lambda item: (item[0], item[1]))

    print(f"File: {args.file.name}")
    print("Mode: static inspection only; no code was executed and no URL was fetched.")
    print("Scope: visible source plus bounded URL/Base64/hex/Lua-escape decoding.")
    if not findings:
        print("No configured indicator found. This is NOT proof that the script is safe.")
        return 0

    print(f"Findings: {len(findings)}")
    for number, code, risk, description, excerpt in findings:
        print(f"L{number}: [{risk}] {code} | {description}")

    codes = {item[1] for item in findings}
    if "REMOTE_FETCH" in codes and "REMOTE_CODE_EXECUTION" in codes:
        print("\nCRITICAL COMBINATION: remote fetch plus dynamic execution. Treat as untrusted until the downloaded source is separately reviewed.")
    if "CREDENTIALS" in codes and ({"EXECUTOR_NETWORK", "WEBHOOK"} & codes):
        print("\nCRITICAL COMBINATION: credential/session indicators appear alongside an outbound channel.")

    print("\nLimitations: XOR/AES/custom VM obfuscation, runtime-generated names, native executor code, remote code not included in this file, encrypted/binary payloads, and indirect aliases can evade static inspection.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
