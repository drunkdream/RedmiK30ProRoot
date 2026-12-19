#!/usr/bin/env bash
# Build the single kgsl33107 binary (exploit + su client) from src/*.c.
# NDK is discovered dynamically: no hardcoded version numbers.
set -euo pipefail

cd "$(dirname "$0")"

TARGET="kgsl33107"
API="${API:-33}"
HOST_TAG="${HOST_TAG:-linux-x86_64}"

find_clang() {
    local cc="aarch64-linux-android${API}-clang"
    local roots=() sdk_roots=() sdk ndk r

    # Explicit NDK paths take priority.
    [[ -n "${ANDROID_NDK_HOME:-}" ]] && roots+=("$ANDROID_NDK_HOME")
    [[ -n "${NDK_ROOT:-}" ]] && roots+=("$NDK_ROOT")

    # Discover SDK roots, then enumerate every installed NDK under <sdk>/ndk,
    # newest version first. No hardcoded version numbers.
    [[ -n "${ANDROID_HOME:-}" ]] && sdk_roots+=("$ANDROID_HOME")
    [[ -n "${ANDROID_SDK_ROOT:-}" ]] && sdk_roots+=("$ANDROID_SDK_ROOT")
    [[ -d "$HOME/Android/Sdk" ]] && sdk_roots+=("$HOME/Android/Sdk")
    for sdk in "${sdk_roots[@]}"; do
        if [[ -d "$sdk/ndk" ]]; then
            while IFS= read -r ndk; do roots+=("$ndk"); done \
                < <(find "$sdk/ndk" -maxdepth 1 -mindepth 1 -type d | sort -Vr)
        fi
        [[ -d "$sdk/ndk-bundle" ]] && roots+=("$sdk/ndk-bundle")
    done

    for r in "${roots[@]}"; do
        local c="$r/toolchains/llvm/prebuilt/$HOST_TAG/bin/$cc"
        [[ -x "$c" ]] && { echo "$c"; return 0; }
    done
    return 1
}

if [[ -n "${CC:-}" ]]; then
    CLANG="$CC"
elif ! CLANG="$(find_clang)"; then
    echo "error: no aarch64-linux-android${API}-clang found." >&2
    echo "Set ANDROID_NDK_HOME / NDK_ROOT / ANDROID_HOME / ANDROID_SDK_ROOT," >&2
    echo "or CC to your clang path." >&2
    exit 1
fi

echo "CC     = $CLANG"
echo "SRC    = src/kgsl33107.c src/su.c"
echo "OUTPUT = $TARGET"
"$CLANG" -O2 -Wall -o "$TARGET" src/kgsl33107.c src/su.c
echo "built: $(pwd)/$TARGET ($(stat -c%s "$TARGET") bytes)"
