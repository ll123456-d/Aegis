#!/bin/bash
###############################################################################
# oss-fuzz-build.sh - Mupen64Plus-Core / scan_and_expand_disk_format
#
# Build environment: gcr.io/oss-fuzz-base/base-builder
# Backend: AFL++ 4.34a (afl-clang-fast + libAFLDriver.a) + ASAN + UBSAN
#
# Mount layout expected inside the container:
#   /src/mupen64plus   -> project source tree (read-only)
#   /src/harness.c     -> fuzz harness (LLVMFuzzerTestOneInput)
#   /src/aflplusplus   -> AFL++ 4.34a toolchain (compiler + libAFLDriver.a)
#   /out               -> fuzz binaries
#   /work              -> temporary objects
###############################################################################
set -euo pipefail

export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

SRC=/src/mupen64plus
HARNESS=/src/harness.c
FUZZER_NAME=disk_format_fuzzer

mkdir -p "$OUT" "$WORK"

echo "=== toolchain check ==="
echo "CC            = $CC"
echo "AFL_PATH      = $AFL_PATH"
"$CC" --version | head -1
ls -l "$LIB_FUZZING_ENGINE"
"$AFL_PATH/afl-fuzz" --version | head -1

echo "=== build fuzz target: $FUZZER_NAME ==="
# Target sources required by harness.c:
#   src/device/dd/disk.c    -> scan_and_expand_disk_format() and friends
#   src/api/callbacks.c     -> DebugMessage() (no-op without a registered callback)
# Include paths: project src root and src/api (public m64p_* headers).
"$CC" $CFLAGS \
    -I"$SRC/src" -I"$SRC/src/api" \
    "$HARNESS" \
    "$SRC/src/device/dd/disk.c" \
    "$SRC/src/api/callbacks.c" \
    "$LIB_FUZZING_ENGINE" \
    -o "$OUT/$FUZZER_NAME"

echo "=== build result ==="
ls -l "$OUT/$FUZZER_NAME"

# Sanity: confirm AFL++ instrumentation and sanitizer runtime are embedded.
if "$AFL_PATH/afl-showmap" -q -o /dev/null -- "$OUT/$FUZZER_NAME" /dev/null >/dev/null 2>&1; then
    echo "instrumentation check: AFL++ map OK"
else
    echo "instrumentation check: afl-showmap probe reported non-zero (see smoke test)"
fi

# Smoke test: run the harness on a small input to ensure the binary links and
# starts. Failure is reported but does not fail the build (the fuzz agent
# performs the real campaign).
SMOKE_INPUT="$WORK/smoke_input.bin"
head -c 2048 /dev/zero | tr '\0' 'A' > "$SMOKE_INPUT"
if timeout 20 "$OUT/$FUZZER_NAME" "$SMOKE_INPUT" >/dev/null 2>"$WORK/smoke_err.log"; then
    echo "smoke test: OK"
else
    echo "smoke test: non-zero exit (see below, may be a sanitizer finding)"
    head -n 20 "$WORK/smoke_err.log" || true
fi

echo "=== build complete ==="
