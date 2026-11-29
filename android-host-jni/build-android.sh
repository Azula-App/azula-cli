#!/usr/bin/env bash
# Build libazula_host.so for aarch64-linux-android with the Android NDK.
#   android-host-jni/build-android.sh
# Env: the NDK is the first of ANDROID_NDK, ANDROID_NDK_HOME,
#      ANDROID_NDK_LATEST_HOME (GitHub's runners set the last two) that is set,
#      else ~/Library/Android/sdk/ndk/28.0.13004108.
#      NDK_HOST_TAG defaults from the host OS (darwin-x86_64 or linux-x86_64;
#      the NDK's llvm prebuilt is x86_64 on both, Rosetta runs it on Apple
#      silicon). ANDROID_API defaults to 34 = minSdk.
# Needs `rustup target add aarch64-linux-android`.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
NDK=${ANDROID_NDK:-${ANDROID_NDK_HOME:-${ANDROID_NDK_LATEST_HOME:-$HOME/Library/Android/sdk/ndk/28.0.13004108}}}
case "$(uname -s)" in
  Darwin) DEFAULT_TAG=darwin-x86_64 ;;
  Linux) DEFAULT_TAG=linux-x86_64 ;;
  *) DEFAULT_TAG=unsupported ;;
esac
TAG=${NDK_HOST_TAG:-$DEFAULT_TAG}
API=${ANDROID_API:-34}
BIN="$NDK/toolchains/llvm/prebuilt/$TAG/bin"
[ -x "$BIN/aarch64-linux-android$API-clang" ] || { echo "no NDK clang at $BIN/aarch64-linux-android$API-clang" >&2; exit 1; }

export CC_aarch64_linux_android="$BIN/aarch64-linux-android$API-clang"
export AR_aarch64_linux_android="$BIN/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
# Release, stripped. Set here rather than in the workspace so the CLI's own
# release profile is untouched.
export CARGO_PROFILE_RELEASE_STRIP=symbols
# 16 KB-aligned LOAD segments: Android 15+ phones may run with 16 KB pages, and
# Play requires it. NDK r28+ links that way by default, but the runner's
# ANDROID_NDK_HOME is older (0.4.3's library came out 4 KB-aligned and Android
# flagged it), so ask for it explicitly, and check below.
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="${CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS:-} -C link-arg=-Wl,-z,max-page-size=16384"

cd "$ROOT"
cargo build --release --locked -p azula-android-host-jni --target aarch64-linux-android >&2
SO="${CARGO_TARGET_DIR:-$ROOT/target}/aarch64-linux-android/release/libazula_host.so"
# Refuse a library with a LOAD segment aligned below 16 KB.
ALIGNS=$("$BIN/llvm-readelf" -lW "$SO" | awk '$1 == "LOAD" { print $NF }')
[ -n "$ALIGNS" ] || { echo "no LOAD segments in $SO" >&2; exit 1; }
for a in $ALIGNS; do
  if (( a < 16384 )); then
    echo "$SO: a LOAD segment is aligned to $a, below 16 KB" >&2
    exit 1
  fi
done
echo "$SO"
ls -l "$SO" | awk '{print $5 " bytes"}'
