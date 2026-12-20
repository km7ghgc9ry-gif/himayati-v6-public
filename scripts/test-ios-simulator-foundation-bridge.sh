#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="$ROOT/.build/ios-simulator-foundation-bridge"
APP_DIR="$BUILD_DIR/HimayatiFoundationBridgeTests.app"
BUNDLE_ID="org.himayati.foundationbridge.tests"
EXECUTABLE="HimayatiFoundationBridgeTests"

rm -rf "$BUILD_DIR"
mkdir -p "$APP_DIR" "$BUILD_DIR/objects"

SDK_PATH="$(xcrun --sdk iphonesimulator --show-sdk-path)"
ARCH="$(uname -m)"
case "$ARCH" in
  arm64|x86_64) ;;
  *)
    echo "Unsupported simulator host architecture: $ARCH" >&2
    exit 2
    ;;
esac
TARGET="${ARCH}-apple-ios15.0-simulator"

echo "Xcode:"
xcodebuild -version
echo "iOS Simulator SDK: $SDK_PATH"
echo "Simulator target: $TARGET"

C_SOURCES=(
  HimayatiHostPolicy.c
  HimayatiEndpointPolicy.c
  HimayatiShadowPolicy.c
  HimayatiRequestInspector.c
  HimayatiRequestAdapter.c
  HimayatiDecisionEngine.c
  HimayatiWebhookPolicy.c
  HimayatiPolicy.c
)

OBJECTS=()
for source in "${C_SOURCES[@]}"; do
  object="$BUILD_DIR/objects/${source%.c}.o"
  clang -target "$TARGET" -isysroot "$SDK_PATH" \
    -std=c11 -Wall -Wextra -Werror -pedantic -I"$ROOT" \
    -c "$ROOT/$source" -o "$object"
  OBJECTS+=("$object")
done

clang -target "$TARGET" -isysroot "$SDK_PATH" \
  -fobjc-arc -Wall -Wextra -Werror -I"$ROOT" \
  -c "$ROOT/HimayatiFoundationBridge.m" \
  -o "$BUILD_DIR/objects/HimayatiFoundationBridge.o"
OBJECTS+=("$BUILD_DIR/objects/HimayatiFoundationBridge.o")

clang -target "$TARGET" -isysroot "$SDK_PATH" \
  -fobjc-arc -Wall -Wextra -Werror -I"$ROOT" \
  -DHG_FOUNDATION_BRIDGE_EMBEDDED_TEST_RUNNER \
  -c "$ROOT/tests/test_foundation_bridge.m" \
  -o "$BUILD_DIR/objects/test_foundation_bridge.o"
OBJECTS+=("$BUILD_DIR/objects/test_foundation_bridge.o")

clang -target "$TARGET" -isysroot "$SDK_PATH" \
  -fobjc-arc -fblocks -Wall -Wextra -Werror -I"$ROOT" \
  -c "$ROOT/tests/ios_simulator_foundation_bridge_app.m" \
  -o "$BUILD_DIR/objects/ios_simulator_foundation_bridge_app.o"
OBJECTS+=("$BUILD_DIR/objects/ios_simulator_foundation_bridge_app.o")

clang -target "$TARGET" -isysroot "$SDK_PATH" \
  "${OBJECTS[@]}" -framework Foundation -framework UIKit \
  -o "$APP_DIR/$EXECUTABLE"

cat > "$APP_DIR/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>HimayatiFoundationBridgeTests</string>
    <key>CFBundleIdentifier</key>
    <string>org.himayati.foundationbridge.tests</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>HimayatiFoundationBridgeTests</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleSupportedPlatforms</key>
    <array>
        <string>iPhoneSimulator</string>
    </array>
    <key>UILaunchScreen</key>
    <dict/>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSRequiresIPhoneOS</key>
    <true/>
    <key>MinimumOSVersion</key>
    <string>15.0</string>
    <key>UIDeviceFamily</key>
    <array>
        <integer>1</integer>
    </array>
</dict>
</plist>
PLIST
printf 'APPL????' > "$APP_DIR/PkgInfo"

/usr/bin/codesign --force --sign - --timestamp=none "$APP_DIR"
/usr/bin/codesign --verify --strict "$APP_DIR"

DEVICE_JSON="$(xcrun simctl list devices available --json)"
DEVICE_UDID="$(printf '%s' "$DEVICE_JSON" | python3 -c '
import json, sys
payload = json.load(sys.stdin)
devices = [
    device
    for runtime, group in payload.get("devices", {}).items()
    if "iOS-" in runtime
    for device in group
    if device.get("isAvailable") and device.get("name", "").startswith("iPhone")
]
if not devices:
    raise SystemExit("No available iPhone simulator was found.")
devices.sort(key=lambda item: (item.get("name", ""), item.get("udid", "")))
print(devices[-1]["udid"])
')"

cleanup() {
  xcrun simctl shutdown "$DEVICE_UDID" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "Booting simulator: $DEVICE_UDID"
xcrun simctl boot "$DEVICE_UDID" >/dev/null 2>&1 || true
xcrun simctl bootstatus "$DEVICE_UDID" -b

xcrun simctl install "$DEVICE_UDID" "$APP_DIR"
xcrun simctl launch "$DEVICE_UDID" "$BUNDLE_ID"

CONTAINER=""
RESULT_FILE=""
for attempt in $(seq 1 30); do
  if CONTAINER="$(xcrun simctl get_app_container "$DEVICE_UDID" "$BUNDLE_ID" data 2>/dev/null)"; then
    RESULT_FILE="$CONTAINER/Documents/bridge-result.txt"
    if [[ -s "$RESULT_FILE" ]]; then
      break
    fi
  fi
  sleep 1
done

if [[ -z "$RESULT_FILE" || ! -s "$RESULT_FILE" ]]; then
  echo "Simulator app did not produce a test result file." >&2
  exit 1
fi

echo "iOS Simulator Foundation bridge result:"
cat "$RESULT_FILE"

grep -qx 'status=PASS' "$RESULT_FILE"
grep -Eq '^tests=[1-9][0-9]*$' "$RESULT_FILE"
grep -qx 'failures=0' "$RESULT_FILE"
TESTS_RUN="$(sed -n 's/^tests=//p' "$RESULT_FILE")"
[[ "$TESTS_RUN" =~ ^[0-9]+$ ]]
(( TESTS_RUN >= 44 ))
