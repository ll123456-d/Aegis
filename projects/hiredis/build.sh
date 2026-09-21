#!/bin/bash
###############################################################################
# hiredis - OSS-Fuzz build script (AFL++ backend)
#
# Backend: AFL++ 4.34a (afl-clang-fast / afl-clang-fast++ + libAFLDriver.a + ASAN + UBSAN)
# Engine: LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a (provides main())
# Version match (important): the fuzz binary is instrumented by AFL++ 4.34a, and the Fuzz Agent must use the same version of
#                 run /src/aflplusplus/afl-fuzz, otherwise version mismatch.
#
# fuzz targets:
#   hiredis_parser_fuzzer - RESP/RESP3 parser + vendored float parser (fuzz/harness.c)
###############################################################################
set -e
set -x

# --- AFL++ environment ---
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
# Force use of clang-22 matching the AFL++ 4.34a plugin (default clang in this environment is 14,
# Will trigger SanitizerCoveragePCGUARD.so's LLVM internal symbol mismatch error)
export AFL_CC=/usr/local/bin/clang-22
export AFL_CXX=/usr/local/bin/clang++-22
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# Combine sanitizer and base CFLAGS
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"

# AFL++ driver provides main() (LLVMFuzzerTestOneInput mode)
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# --- directory conventions ---
SRC=${SRC:-/src/hiredis}
WORK=${WORK:-/tmp/work}
OUT=${OUT:-$WORK/out}
mkdir -p "$WORK" "$OUT"

# --- compile fuzz target ---
# hiredis uses a flat layout: library files and headers are both in the source root.
# harness depends on the ffc_parse_double symbol provided by read.c as well as the full hiredis parsing/allocation code,
# The relevant library files must be compiled and linked together with the harness (async.o provides the async symbols referenced by hiredis.o).
"$CC" $CFLAGS -I"$SRC" \
    "$SRC/fuzz/harness.c" \
    "$SRC/read.c" \
    "$SRC/sds.c" \
    "$SRC/alloc.c" \
    "$SRC/hiredis.c" \
    "$SRC/net.c" \
    "$SRC/sockcompat.c" \
    "$SRC/async.c" \
    "$LIB_FUZZING_ENGINE" \
    -o "$OUT/hiredis_parser_fuzzer"

echo "[+] build done: $OUT/hiredis_parser_fuzzer"
ls -la "$OUT"
