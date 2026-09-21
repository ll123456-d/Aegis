#!/bin/bash -eu
# flatcc oss-fuzz build script (AFL++ instrumentation).
#
# Target (src/runtime/verifier.c):
#   flatcc_verify_table_as_root()
#   flatcc_verify_table_as_root_with_size()
#   flatcc_verify_struct_as_root()
# Harness: harness.c (LLVMFuzzerTestOneInput) at the source-tree root.
#
# Instrumentation backend: AFL++ 4.34a bundled with the base-builder image at
# /src/aflplusplus.  The fuzz binary is built with afl-clang-fast and linked
# against /src/aflplusplus/libAFLDriver.a (which supplies main()).
#
# CRITICAL VERSION MATCH: the binary is instrumented by AFL++ 4.34a; the Fuzz
# Agent MUST run it with the SAME-version runtime driver:
#   /src/aflplusplus/afl-fuzz
# (see build_report.json "afl_fuzz_path").

export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# Keep the base-builder CFLAGS (debug info, no-omit-frame-pointer, ...) and add
# ASan + UBSan with hard failure on every sanitizer report.
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# AFL driver object that provides main() for LLVMFuzzerTestOneInput harnesses.
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# This script lives at the root of the flatcc source tree.
SRC="$(cd "$(dirname "$0")" && pwd)"
export SRC
OUT="${OUT:-/out}"
mkdir -p "$OUT"

echo "=== flatcc AFL++ build ==="
echo "AFL version  = $(/src/aflplusplus/afl-fuzz -h 2>&1 | head -1 || true)"
echo "CC           = $CC"
echo "CFLAGS       = $CFLAGS"
echo "LIB_FUZZING_ENGINE = $LIB_FUZZING_ENGINE"
echo "SRC          = $SRC"
echo "OUT          = $OUT"

# Sanity check the AFL++ toolchain is present in the container.
for f in "$CC" "$LIB_FUZZING_ENGINE" /src/aflplusplus/afl-fuzz; do
    if [ ! -e "$f" ]; then
        echo "ERROR: missing AFL++ component: $f" >&2
        exit 1
    fi
done

# Compile the runtime-verifier fuzz target.
# - The three verifier entry points are implemented in src/runtime/verifier.c
#   and are self-contained (harness smoke test linked harness.c + verifier.c
#   alone, no other flatcc translation unit required).
# - Headers are under $SRC/include (harness.c includes
#   "flatcc/flatcc_verifier.h").
$CC $CFLAGS \
    -I"$SRC/include" \
    "$SRC/harness.c" \
    "$SRC/src/runtime/verifier.c" \
    "$LIB_FUZZING_ENGINE" \
    -o "$OUT/flatcc_verifier_fuzzer"

echo "=== Build complete ==="
ls -la "$OUT"
