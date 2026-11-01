#!/bin/bash
#
# OSS-Fuzz style build script for Duktape (duk_eval_raw harness).
#
# Backend: AFL++ 4.34a (/src/aflplusplus), instrumentation via afl-clang-fast
#          (LLVM-PCGUARD), runtime driver libAFLDriver.a, ASAN + UBSAN.
#
# The project is shipped as a pre-generated single-translation-unit
# amalgamation under prep/nondebug (duktape.c + duktape.h + duk_config.h).
# No configure/make step is required.
#
set -euxo pipefail

# ---------------------------------------------------------------------------
# AFL++ toolchain (version-matched with the Fuzz Agent's afl-fuzz 4.34a)
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

SRC_DIR="${SRC:-/src}"
OUT_DIR="${OUT:-/out}"
WORK_DIR="${WORK:-/work}"

DUK_PREP="$SRC_DIR/prep/nondebug"

mkdir -p "$OUT_DIR"

# ---------------------------------------------------------------------------
# Preflight: the generated amalgamation and the harness must be present.
# ---------------------------------------------------------------------------
test -f "$SRC_DIR/harness.c"
test -f "$DUK_PREP/duktape.c"
test -f "$DUK_PREP/duktape.h"
test -f "$DUK_PREP/duk_config.h"
test -f "$LIB_FUZZING_ENGINE"

# ---------------------------------------------------------------------------
# Build the fuzz target.
#   libAFLDriver.a provides main() and drives LLVMFuzzerTestOneInput()
#   (persistent mode, deferred forkserver, reads AFL testcases).
# ---------------------------------------------------------------------------
$CC $CFLAGS \
    -std=c99 \
    -I "$DUK_PREP" \
    "$SRC_DIR/harness.c" \
    "$DUK_PREP/duktape.c" \
    "$LIB_FUZZING_ENGINE" \
    -lm \
    -o "$OUT_DIR/duk_eval_fuzzer"

ls -la "$OUT_DIR"

# Record the driver used so the Fuzz Agent runs the matching AFL++ binary.
echo "AFL++ backend: instrumentation=afl-clang-fast driver=$LIB_FUZZING_ENGINE afl-fuzz=/src/aflplusplus/afl-fuzz"
