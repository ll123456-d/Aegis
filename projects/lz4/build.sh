#!/bin/bash -eu
# =============================================================================
# oss-fuzz-build.sh — <system> AFL++ build script for the LZ4 decompression
# fuzz harness (targets: LZ4_decompress_fast / _usingDict / LZ4_decompress_safe
# / LZ4F_decompress).
#
# Backend      : AFL++ 4.34a (afl-clang-fast / afl-clang-fast++) + ASAN + UBSAN
# Driver       : /src/aflplusplus/libAFLDriver.a  (provides main())
# CRITICAL     : the produced binary is instrumented by AFL++ 4.34a. The Fuzz
#                Agent MUST drive it with /src/aflplusplus/afl-fuzz (the SAME
#                version) — do NOT use a host afl-fuzz or any other version.
#
# Expected layout inside the base-builder container:
#   $SRC  = /src/lz4  (LZ4 source tree; lib/lz4.c etc., harness.c at $SRC/harness.c)
#            NOTE: the AFL++ toolchain lives at /src/aflplusplus and MUST NOT be
#            shadowed by the source mount, hence SRC != /src.
#   $OUT  = /out  (fuzz target binary output dir)
#   $WORK = /work (temp build artifacts / liblz4.a)
# =============================================================================

# ---- AFL++ toolchain (must match the version the Fuzz Agent will run) -------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export AFL_QUIET=1

# Append sanitizer flags to whatever OSS-Fuzz provided CFLAGS/CXXFLAGS already
# contain (harmless when they were empty / unset).
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"

# libAFLDriver.a supplies main(); link it into every fuzz target.
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

SRC=${SRC:-/src/lz4}
OUT=${OUT:-/out}
WORK=${WORK:-/work}
mkdir -p "$OUT" "$WORK"

echo "=== AFL++ build environment ==="
echo "  CC          = $CC"
echo "  CFLAGS      = $CFLAGS"
echo "  AFL_USE_ASAN=$AFL_USE_ASAN AFL_USE_UBSAN=$AFL_USE_UBSAN"
echo "  LIB_FUZZ    = $LIB_FUZZING_ENGINE"
echo "  afl-fuzz    = $(/src/aflplusplus/afl-fuzz -V 2>&1 | tail -1)"
echo "  clang       = $(clang --version 2>&1 | head -1)"

# -----------------------------------------------------------------------------
# 1) Build liblz4 as a static archive, instrumented with afl-clang-fast.
#    Compile every lib translation unit with the same macros the harness uses:
#      -DXXH_NAMESPACE=LZ4_  ->  XXH symbols namespaced (lz4frame.c needs this)
#      -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION -> skip frame magic checks
#      -DLZ4_DEBUG=1         ->  extra debug diagnostics (recommended)
# -----------------------------------------------------------------------------
LZ4_SRCS="$SRC/lib/lz4.c $SRC/lib/lz4hc.c $SRC/lib/lz4frame.c $SRC/lib/xxhash.c"

echo "=== Compiling liblz4 (AFL-instrumented, ASAN+UBSAN) ==="
OBJS=""
for s in $LZ4_SRCS; do
  o="$WORK/$(basename "$s" .c).o"
  $CC $CFLAGS -O1 -fno-omit-frame-pointer -gline-tables-only \
     -I"$SRC/lib" \
     -DXXH_NAMESPACE=LZ4_ \
     -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION \
     -DLZ4_DEBUG=1 \
     -c "$s" -o "$o"
  OBJS="$OBJS $o"
done
ar rcs "$WORK/liblz4.a" $OBJS
echo "liblz4.a built: $(stat -c%s "$WORK/liblz4.a") bytes"

# -----------------------------------------------------------------------------
# 2) Build the fuzz target: harness.c + liblz4.a + libAFLDriver.a
# -----------------------------------------------------------------------------
FUZZER_NAME=lz4_decomp_fuzzer
echo "=== Building $FUZZER_NAME (afl-clang-fast + libAFLDriver.a) ==="
$CC $CFLAGS -O1 -fno-omit-frame-pointer -gline-tables-only \
   -I"$SRC/lib" \
   -DXXH_NAMESPACE=LZ4_ \
   -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION \
   -DLZ4_DEBUG=1 \
   "$SRC/harness.c" \
   "$WORK/liblz4.a" \
   "$LIB_FUZZING_ENGINE" \
   -o "$OUT/$FUZZER_NAME"

echo "=== Output artifacts ==="
ls -la "$OUT"
echo "--- symbol check ---"
nm "$OUT/$FUZZER_NAME" 2>/dev/null | grep -E "LLVMFuzzerTestOneInput| main$" || true
echo "=== AFL++ instrumentation check ==="
strings "$OUT/$FUZZER_NAME" 2>/dev/null | grep -i "afl" | head -5 || true

echo "BUILD_OK"
