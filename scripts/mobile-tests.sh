#!/usr/bin/env bash
# Builds the wall 1 suites (rinse-wasm, rinse-mail-wasm with the hostile corpus) as release test
# binaries for a phone target and runs them in the booted iOS simulator or on the attached
# Android emulator. Usage: scripts/mobile-tests.sh ios|android
set -euo pipefail
cd "$(dirname "$0")/.."
platform="${1:?ios or android}"
case "$platform" in
  ios)
    export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
    target=aarch64-apple-ios-sim
    ;;
  android)
    : "${ANDROID_HOME:=$HOME/Library/Android/sdk}"
    export ANDROID_HOME
    api=28
    ndk="${NDK_HOME:-$(ls -d "$ANDROID_HOME"/ndk/* | sort -V | tail -1)}"
    bin="$(ls -d "$ndk"/toolchains/llvm/prebuilt/*/bin | head -1)"
    export CC_aarch64_linux_android="$bin/aarch64-linux-android$api-clang"
    export AR_aarch64_linux_android="$bin/llvm-ar"
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$bin/aarch64-linux-android$api-clang"
    target=aarch64-linux-android
    adb="$ANDROID_HOME/platform-tools/adb"
    ;;
  *) echo "usage: $0 ios|android" >&2; exit 2 ;;
esac
bins=$(cargo test --release --no-run --target "$target" -p rinse-wasm -p rinse-mail-wasm --message-format=json \
  | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p')
[ -n "$bins" ] || { echo "no test binaries" >&2; exit 1; }
for b in $bins; do
  echo "== $(basename "$b") on $target"
  if [ "$platform" = ios ]; then
    xcrun simctl spawn booted "$b"
  else
    remote="/data/local/tmp/$(basename "$b")"
    "$adb" push "$b" "$remote" >/dev/null
    status=0
    "$adb" shell "chmod 755 $remote && cd /data/local/tmp && $remote; echo \"exit=\$?\"" | tee /dev/stderr | grep -q '^exit=0' || status=1
    "$adb" shell rm -f "$remote"
    [ "$status" = 0 ] || exit 1
  fi
done
