#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="$ROOT/.build/foundation-bridge"
mkdir -p "$BUILD_DIR"
cd "$ROOT"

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
  object="$BUILD_DIR/${source%.c}.o"
  clang -std=c11 -Wall -Wextra -Werror -pedantic -I. -c "$source" -o "$object"
  OBJECTS+=("$object")
done

clang -fobjc-arc -Wall -Wextra -Werror -I. -c HimayatiFoundationBridge.m \
  -o "$BUILD_DIR/HimayatiFoundationBridge.o"
clang -fobjc-arc -Wall -Wextra -Werror -I. -c tests/test_foundation_bridge.m \
  -o "$BUILD_DIR/test_foundation_bridge.o"

clang -framework Foundation \
  "${OBJECTS[@]}" \
  "$BUILD_DIR/HimayatiFoundationBridge.o" \
  "$BUILD_DIR/test_foundation_bridge.o" \
  -o "$BUILD_DIR/foundation-bridge-tests"

"$BUILD_DIR/foundation-bridge-tests"
