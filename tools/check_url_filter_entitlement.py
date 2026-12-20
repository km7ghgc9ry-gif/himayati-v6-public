#!/usr/bin/env python3
"""Check whether a decoded Apple provisioning profile grants URL Filter.

On macOS, the tool decodes an embedded.mobileprovision with Apple's `security cms` command.
It reports only whether the exact `url-filter-provider` capability is present; it
never prints Team IDs, App IDs, certificates, device IDs, or profile contents.
"""
from __future__ import annotations

import argparse
import plistlib
import subprocess
import sys
from pathlib import Path
from typing import Any

ENTITLEMENT_KEY = "com.apple.developer.networking.networkextension"
REQUIRED_CAPABILITY = "url-filter-provider"


def has_url_filter_entitlement(profile: Any) -> bool:
    """Return True only when the profile explicitly grants url-filter-provider."""
    if not isinstance(profile, dict):
        return False
    entitlements = profile.get("Entitlements")
    if not isinstance(entitlements, dict):
        return False
    capabilities = entitlements.get(ENTITLEMENT_KEY)
    if not isinstance(capabilities, list):
        return False
    return any(
        isinstance(item, str) and item == REQUIRED_CAPABILITY
        for item in capabilities
    )


def decode_mobileprovision(path: Path) -> dict[str, Any]:
    """Decode a signed .mobileprovision using macOS security(1), without dumping it."""
    if sys.platform != "darwin":
        raise RuntimeError("This command must run on macOS with Apple's security tool.")
    if not path.is_file():
        raise FileNotFoundError("Provisioning profile file was not found.")

    completed = subprocess.run(
        ["security", "cms", "-D", "-i", str(path)],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if completed.returncode != 0:
        raise RuntimeError("Apple could not decode this provisioning profile.")

    try:
        decoded = plistlib.loads(completed.stdout)
    except Exception as exc:
        raise RuntimeError("Decoded provisioning profile is not a valid plist.") from exc

    if not isinstance(decoded, dict):
        raise RuntimeError("Decoded provisioning profile has an unexpected structure.")
    return decoded


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check an embedded.mobileprovision for Apple's URL Filter capability."
    )
    parser.add_argument(
        "profile",
        type=Path,
        help="Path to a locally available .mobileprovision file (never upload it to GitHub).",
    )
    args = parser.parse_args()

    try:
        profile = decode_mobileprovision(args.profile)
    except (FileNotFoundError, RuntimeError) as exc:
        print(f"CHECK FAILED: {exc}", file=sys.stderr)
        return 2

    if has_url_filter_entitlement(profile):
        print("PASS: url-filter-provider is explicitly present in this provisioning profile.")
        return 0

    print("NOT GRANTED: this provisioning profile does not include url-filter-provider.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
