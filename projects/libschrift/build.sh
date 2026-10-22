#!/bin/bash
# =============================================================================
# Aegis oss-fuzz-build.sh — libschrift 0.10.2 (schrift.c / schrift.h)
# Backend: AFL++ 4.34a (afl-clang-fast + libAFLDriver.a)
# Instrumentation: AFL++ LLVM mode + ASAN + UBSAN (abort on first error)
#
# Target: SFT_Font *sft_loadmem(const void *mem, size_t size)
#   and every parser path reachable from it:
#     sft_lmetrics -> hhea/head
#     sft_lookup   -> cmap fmt 4/6/12/13 (glyph_id)
#     sft_kerning  -> kern fmt 0 pair list
#     sft_gmetrics -> hmtx + glyf bbox (drives raster allocation size)
#     sft_render   -> glyf outline decode (simple + compound) + rasterizer
#
# CRITICAL VERSION MATCH: the produced binary is instrumented by AFL++ 4.34a.
#   The Fuzz Agent MUST drive it with /src/aflplusplus/afl-fuzz (same version,
#   4.34a) and the same driver library /src/aflplusplus/libAFLDriver.a.
#
# MOUNT LAYOUT (the project source is deliberately NOT mounted at /src, because
# /src already holds the image's pre-installed AFL++ 4.34a toolchain; masking it
# would break the build):
#   /src/aflplusplus  -> image toolchain (afl-clang-fast, afl-fuzz, libAFLDriver.a)
#   /src/libschrift   -> project source (schrift.c, schrift.h)
#   /build            -> task workspace (harness.c, this script)
#   /out              -> $OUT  (fuzz binaries)
#   /work             -> $WORK (scratch)
# =============================================================================
set -euo pipefail

# ---------------------------------------------------------------------------
# AFL++ toolchain environment
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH

export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# ASAN + UBSAN: -fno-sanitize-recover=all makes UBSan violations abort, which is
# what AFL++ needs to detect them as crashes.
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# AFL's libFuzzer-compatible driver: provides main(), reads the input file and
# calls LLVMFuzzerTestOneInput().
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# The AFL++ fork server is incompatible with LSan; disable leak detection at
# build time (the Fuzz Agent may override via ASAN_OPTIONS at run time).
export ASAN_OPTIONS="${ASAN_OPTIONS:-}:abort_on_error=1:detect_leaks=0:symbolize=0"

echo "[build] AFL_PATH=$AFL_PATH"
echo "[build] CC=$CC"
echo "[build] CFLAGS=$CFLAGS"
echo "[build] LIB_FUZZING_ENGINE=$LIB_FUZZING_ENGINE"
"$CC" --version 2>&1 | head -1 || true

# ---------------------------------------------------------------------------
# Resolve paths (allow override via env, otherwise use the mount layout above)
# ---------------------------------------------------------------------------
PROJ="${PROJ:-/src/libschrift}"
HARNESS_DIR="${HARNESS_DIR:-/build}"
OUT="${OUT:-/out}"

if [ ! -f "$PROJ/schrift.c" ]; then
    echo "[build] ERROR: $PROJ/schrift.c not found"
    echo "[build] /src contents:"; ls -la /src || true
    exit 1
fi
if [ ! -f "$HARNESS_DIR/harness.c" ]; then
    echo "[build] ERROR: $HARNESS_DIR/harness.c not found"
    ls -la "$HARNESS_DIR" || true
    exit 1
fi
if [ ! -f "$LIB_FUZZING_ENGINE" ]; then
    echo "[build] ERROR: $LIB_FUZZING_ENGINE not found"
    exit 1
fi

mkdir -p "$OUT"

# ---------------------------------------------------------------------------
# Build the fuzz target.
#   schrift.c  : single C99 translation unit (the whole library)
#   harness.c  : LLVMFuzzerTestOneInput + no-op LLVMFuzzerInitialize
#   -I$PROJ    : schrift.h lives in the project root
#   -lm        : floor/ceil/sqrt/fabs in the rasterizer
#   libAFLDriver.a supplies main()
#
# -std=c99 + -D_POSIX_C_SOURCE=1 are REQUIRED, not cosmetic:
#   schrift.c defines its own `static void *reallocarray(...)` (OpenBSD's
#   implementation, schrift.c:414). Under clang's default -std=gnu17 glibc
#   auto-defines _DEFAULT_SOURCE -> __USE_MISC -> stdlib.h also declares
#   reallocarray(), producing "static declaration of 'reallocarray' follows
#   non-static declaration" (a hard error). -std=c99 sets __STRICT_ANSI__ so
#   glibc skips the _DEFAULT_SOURCE default, and -D_POSIX_C_SOURCE=1 (the very
#   value schrift.c sets itself at line 32) pins it explicitly. mmap()/munmap()
#   remain declared: in glibc they are not gated on __USE_MISC. This matches
#   upstream's own config.mk, which builds the library with -std=c99.
# ---------------------------------------------------------------------------
echo "[build] compiling sft_loadmem_fuzzer ..."
"$CC" $CFLAGS \
    -std=c99 -D_POSIX_C_SOURCE=1 \
    -I"$PROJ" \
    "$HARNESS_DIR/harness.c" \
    "$PROJ/schrift.c" \
    "$LIB_FUZZING_ENGINE" \
    -lm \
    -o "$OUT/sft_loadmem_fuzzer"

echo "[build] done. OUT contents:"
ls -la "$OUT"

# ---------------------------------------------------------------------------
# Sanity check: the binary must contain AFL++ instrumentation and the driver
# ---------------------------------------------------------------------------
echo "[build] sanity checks:"
file "$OUT/sft_loadmem_fuzzer" || true
echo -n "[build] __afl_ symbols: "
nm "$OUT/sft_loadmem_fuzzer" 2>/dev/null | grep -c "__afl_" || true
strings "$OUT/sft_loadmem_fuzzer" | grep -m1 "afl" || true
echo "[build] OK"
