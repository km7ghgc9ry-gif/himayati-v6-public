#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="$ROOT/.build/ios-device-foundation-bridge"
APP_DIR="$BUILD_DIR/HimayatiFoundationDeviceTests.app"
PAYLOAD_DIR="$BUILD_DIR/Payload"
DIST_DIR="$ROOT/dist"
EXECUTABLE="HimayatiFoundationDeviceTests"
BUNDLE_ID="org.himayati.foundationbridge.device"

rm -rf "$BUILD_DIR" "$DIST_DIR"
mkdir -p "$APP_DIR" "$BUILD_DIR/objects" "$PAYLOAD_DIR" "$DIST_DIR"

SDK_PATH="$(xcrun --sdk iphoneos --show-sdk-path)"
SDK_VERSION="$(xcrun --sdk iphoneos --show-sdk-version)"
TARGET="arm64-apple-ios15.0"

echo "Xcode:"
xcodebuild -version
echo "iPhoneOS SDK: $SDK_VERSION"
echo "Target: $TARGET"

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
  -c "$ROOT/tests/ios_device_foundation_bridge_app.m" \
  -o "$BUILD_DIR/objects/ios_device_foundation_bridge_app.o"
OBJECTS+=("$BUILD_DIR/objects/ios_device_foundation_bridge_app.o")

clang -target "$TARGET" -isysroot "$SDK_PATH" \
  "${OBJECTS[@]}" -framework Foundation -framework UIKit \
  -o "$APP_DIR/$EXECUTABLE"

cat > "$APP_DIR/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>$EXECUTABLE</string>
    <key>CFBundleIdentifier</key>
    <string>$BUNDLE_ID</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Himayati Foundation Device Tests</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleSupportedPlatforms</key>
    <array>
        <string>iPhoneOS</string>
    </array>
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
    <key>UIRequiredDeviceCapabilities</key>
    <array>
        <string>arm64</string>
    </array>
    <key>UILaunchScreen</key>
    <dict/>
</dict>
</plist>
PLIST

printf 'APPL????' > "$APP_DIR/PkgInfo"
plutil -lint "$APP_DIR/Info.plist"
file "$APP_DIR/$EXECUTABLE"

# Intentionally unsigned. The owner signs it locally with their own certificate/profile.
cp -R "$APP_DIR" "$PAYLOAD_DIR/"
(
  cd "$BUILD_DIR"
  /usr/bin/zip -qr "$DIST_DIR/Himayati-iPhone-Foundation-Test-Unsigned.ipa" Payload
)
test -s "$DIST_DIR/Himayati-iPhone-Foundation-Test-Unsigned.ipa"

cat > "$DIST_DIR/INSTALL-NOTES-AR.txt" <<'NOTES'
اختبار Himayati Foundation على iPhone
1) هذه حزمة IPA غير موقعة عمداً ولا تحتوي شهادة أو ملف provisioning.
2) استوردها إلى أداة التوقيع التي تثق بها ووقّعها بشهادتك وملف provisioning المطابق لجهازك.
3) لا ترسل ملف P12 أو كلمة مروره أو ملف provisioning إلى GitHub أو لأي شخص.
4) افتح التطبيق بعد التثبيت. المفروض تظهر PASS و44 assertions و0 failures.
5) صوّر النتيجة وأرسلها للمراجعة.
هذا التطبيق يختبر Foundation bridge فقط، ولا يتصل بروبلوكس ولا يركّب Hooks.
NOTES

(
  cd "$DIST_DIR"
  shasum -a 256 Himayati-iPhone-Foundation-Test-Unsigned.ipa INSTALL-NOTES-AR.txt > SHA256SUMS.txt
)
cat "$DIST_DIR/SHA256SUMS.txt"
