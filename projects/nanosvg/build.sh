#!/bin/bash
#
# OSS-Fuzz build script for NanoSVG (AFL++ backend).
#
# Instrumentation : AFL++ 4.34a (afl-clang-fast / afl-clang-fast++) + ASAN + UBSAN
# Fuzz engine     : /src/aflplusplus/libAFLDriver.a  (the AFL driver provides main())
# Version match   : the produced binaries MUST be fuzzed with
#                   /src/aflplusplus/afl-fuzz  (the SAME AFL++ 4.34a build).
#
# NanoSVG is a single-header C library. The fuzz harness (harness.c) defines
# NANOSVG_IMPLEMENTATION and NANOSVGRAST_IMPLEMENTATION before including the
# headers, so the whole library is compiled directly into the harness
# translation unit. No separate library build is required; the only external
# dependency is libm (nsvg__atof uses pow()).
#
set -euxo pipefail

# --- Locate the NanoSVG source tree ----------------------------------------
# In the OSS-Fuzz layout the project is checked out under $SRC/nanosvg while
# the AFL++ toolchain lives in $SRC/aflplusplus. Also support a direct $SRC
# mount for local testing.
if [ -f "$SRC/harness.c" ] && [ -d "$SRC/src" ]; then
    NANOSVG_SRC="$SRC"
elif [ -f "$SRC/nanosvg/harness.c" ] && [ -d "$SRC/nanosvg/src" ]; then
    NANOSVG_SRC="$SRC/nanosvg"
else
    echo "ERROR: NanoSVG source tree not found (need harness.c and src/) under \$SRC or \$SRC/nanosvg" >&2
    exit 1
fi
echo "NANOSVG_SRC=$NANOSVG_SRC"

# --- AFL++ toolchain (OSS-Fuzz base-builder ships AFL++ in /src/aflplusplus) ---
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# Append ASAN + UBSAN (abort on first error) to the stock OSS-Fuzz CFLAGS/CXXFLAGS.
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"

# Ask the afl-cc wrapper to add its own ASAN/UBSAN runtime configuration.
export AFL_USE_ASAN=1 AFL_USE_UBSAN=1

# The AFL driver provides main(); it must match the afl-fuzz version used
# to drive the target (both from /src/aflplusplus, AFL++ 4.34a).
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

mkdir -p "$OUT"

# ---------------------------------------------------------------------------
# Fuzz target: nsvg_fuzzer
#   Entry points covered:
#     - nsvgParse(char* input, const char* units, float dpi)  (rank 1)
#     - nsvgRasterize(...)                                     (rank 2)
#   The harness runs a two-stage pipeline: parse the fuzz buffer into an
#   NSVGimage, then rasterize it into a fixed 256x256 RGBA buffer.
#   Link order: harness.o before libAFLDriver.a (driver references
#   LLVMFuzzerTestOneInput), plus -lm for nsvg__atof -> pow().
# ---------------------------------------------------------------------------
$CC $CFLAGS -I"$NANOSVG_SRC/src" \
    "$NANOSVG_SRC/harness.c" \
    "$LIB_FUZZING_ENGINE" \
    -lm \
    -o "$OUT/nsvg_fuzzer"

# --- Sanity checks ---------------------------------------------------------
test -x "$OUT/nsvg_fuzzer"
ls -la "$OUT/"

echo "BUILD_OK: AFL++ 4.34a + ASAN + UBSAN, driver=$LIB_FUZZING_ENGINE"
