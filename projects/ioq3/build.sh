#!/bin/bash -eu
# OSS-Fuzz style build for the ioquake3 Huff_Decompress fuzz target.
#
# Backend : AFL++ 4.34a (prebuilt inside gcr.io/oss-fuzz-base/base-builder at /src/aflplusplus)
# Compiler: afl-clang-fast  (LLVM-PCGUARD instrumentation, clang 22)
# Driver  : /src/aflplusplus/libAFLDriver.a (provides main() + LLVMFuzzerTestOneInput loop)
# Sanitizer: AddressSanitizer + UndefinedBehaviorSanitizer (abort on first error)
#
# Target sources: harness.c + code/qcommon/huffman.c only.
# huffman.c references just Com_Memset/Com_Memcpy (macros -> libc memset/memcpy),
# so no other engine translation units need to be linked.
#
# RECOMMENDED CONTAINER LAYOUT (keeps the image's /src/aflplusplus visible):
#   docker run --rm \
#       -v <PROJECT_SRC>:/src/app \
#       -v <OUT_DIR>:/out \
#       gcr.io/oss-fuzz-base/base-builder:latest \
#       /bin/bash /src/app/oss-fuzz-build.sh
# Do NOT bind-mount the project directly at /src: that masks the bundled
# /src/aflplusplus toolchain. If that happens the script tries alternative
# toolchain locations, but the layout above is the supported one.
#
# CRITICAL VERSION MATCH (for the Fuzz Agent):
#   runner: /src/aflplusplus/afl-fuzz  (AFL++ 4.34a) -- run the produced
#   binary with this exact driver.

set -x

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

# --- 1. AFL++ toolchain (must match the afl-fuzz that runs the binary) ------
export AFL_PATH=/src/aflplusplus
export PATH="$AFL_PATH:$PATH"
export CC="$AFL_PATH/afl-clang-fast"
export CXX="$AFL_PATH/afl-clang-fast++"
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE="$AFL_PATH/libAFLDriver.a"

# Fallback if /src/aflplusplus was hidden by a bind mount over /src.
if [ ! -x "$CC" ] || [ ! -f "$LIB_FUZZING_ENGINE" ]; then
    for cand in /opt/aflplusplus /usr/local/aflplusplus \
                "$SCRIPT_DIR/aflplusplus-4.34a" \
                "/src/workspace/aflplusplus-4.34a" \
                "${SRC:-}/workspace/aflplusplus-4.34a"; do
        if [ -n "$cand" ] && [ -x "$cand/afl-clang-fast" ] && [ -f "$cand/libAFLDriver.a" ]; then
            rm -rf /tmp/aflplusplus
            cp -a "$cand" /tmp/aflplusplus
            export AFL_PATH=/tmp/aflplusplus
            export PATH="$AFL_PATH:$PATH"
            export CC="$AFL_PATH/afl-clang-fast"
            export CXX="$AFL_PATH/afl-clang-fast++"
            export LIB_FUZZING_ENGINE="$AFL_PATH/libAFLDriver.a"
            echo "[!] /src/aflplusplus unavailable; using alternative AFL++ at /tmp/aflplusplus"
            break
        fi
    done
fi

if [ ! -x "$CC" ] || [ ! -f "$LIB_FUZZING_ENGINE" ]; then
    echo "ERROR: AFL++ toolchain missing ($CC or $LIB_FUZZING_ENGINE)." >&2
    echo "       Mount the project at /src/app, not at /src (which shadows /src/aflplusplus)." >&2
    exit 1
fi

: "${OUT:=/out}"
: "${WORK:=/work}"
mkdir -p "$OUT" "$WORK"

# --- 2. Locate the ioquake3 tree and the harness ----------------------------
APP_SRC=""
for d in "$SCRIPT_DIR" "${SRC:-}/app" /src/app "${SRC:-}" /src/workspace "$SCRIPT_DIR/.."; do
    if [ -n "$d" ] && [ -f "$d/code/qcommon/huffman.c" ] && [ -f "$d/code/qcommon/qcommon.h" ]; then
        APP_SRC=$(cd "$d" && pwd)
        break
    fi
done
if [ -z "$APP_SRC" ]; then
    echo "ERROR: ioquake3 source tree (code/qcommon/huffman.c) not found." >&2
    exit 1
fi
echo "[+] ioquake3 source: $APP_SRC"

HARNESS=""
for f in "$APP_SRC/harness.c" /src/workspace/harness.c "$SCRIPT_DIR/harness.c"; do
    if [ -n "$f" ] && [ -f "$f" ]; then
        HARNESS=$f
        break
    fi
done
if [ -z "$HARNESS" ]; then
    echo "ERROR: harness.c not found." >&2
    exit 1
fi
echo "[+] harness: $HARNESS"

# --- 3. Compile + link the fuzz target with the AFL++ driver ----------------
FUZZ_TARGET="$OUT/fuzz_huff_decompress"
rm -f "$FUZZ_TARGET"

# Note: $CFLAGS is intentionally unquoted so the individual flags are split.
$CC $CFLAGS -g -O1 \
    -I"$APP_SRC/code/qcommon" \
    -I"$APP_SRC/code" \
    "$HARNESS" \
    "$APP_SRC/code/qcommon/huffman.c" \
    "$LIB_FUZZING_ENGINE" \
    -o "$FUZZ_TARGET"

if [ ! -x "$FUZZ_TARGET" ]; then
    echo "ERROR: fuzz target was not produced at $FUZZ_TARGET" >&2
    exit 1
fi

echo "BUILD_OK: $FUZZ_TARGET"
