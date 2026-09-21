#!/bin/bash -eu
# ============================================================================
# <system> OSS-Fuzz build script for libjpeg-turbo v3.2.1
# Backend: AFL++ 4.34a  (afl-clang-fast + libAFLDriver.a + ASAN + UBSAN)
#
# Fuzz target: tj3LoadImage12() / tj3LoadImage16()
#   TurboJPEG packed-pixel image loaders (9-12 / 13-16 bit precision).
#   Parse PNG / PBM (PPM/PGM) files (vendored libspng in src/spng + rdppm.c),
#   corresponds to the project's 3.2.1 latest security fix (integer overflow when a component exceeds 2^31 in 32-bit builds
#   + buffer out-of-bounds) attack surface. The existing official fuzz targets and tj3loadimage_harness.c
#   neither covers these two 12/16-bit variants.
#
# harness.c provides LLVMFuzzerInitialize / LLVMFuzzerTestOneInput;
# libAFLDriver.a provides main() (AFL++ persistent mode driver).
#
# Version match (CRITICAL):
#   this script uses the AFL++ 4.34a toolchain for instrumentation, and the Fuzz Agent must drive it with the same version:
#     /src/aflplusplus/afl-fuzz
# ============================================================================

# ---------------------------------------------------------------------------
# AFL++ toolchain environment (must match the afl-fuzz version run by the Fuzz Agent: 4.34a)
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# ---------------------------------------------------------------------------
# Append sanitizer flags (preserving $CFLAGS injected by base-builder)
# ---------------------------------------------------------------------------
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"

# ---------------------------------------------------------------------------
# OSS-Fuzz path conventions (inside base-builder container: source $SRC, output $OUT, temp $WORK)
# ---------------------------------------------------------------------------
export SRC="${SRC:-/src}"
export OUT="${OUT:-/out}"
export WORK="${WORK:-/work}"
mkdir -p "$OUT" "$WORK"

echo "======================================================"
echo "[*] CC       = $CC"
echo "[*] CXX      = $CXX"
echo "[*] CFLAGS   = $CFLAGS"
echo "[*] SRC      = $SRC"
echo "[*] OUT      = $OUT"
echo "[*] WORK     = $WORK"
echo "[*] AFL_PATH = $AFL_PATH"
echo "======================================================"

# --- verify toolchain exists ---
test -x "$CC"  || { echo "ERROR: $CC not found"; exit 1; }
test -f "$AFL_PATH/libAFLDriver.a" || { echo "ERROR: libAFLDriver.a not found"; exit 1; }

# ============================================================================
# 1. Build static libturbojpeg.a (AFL++ instrumented)
#    - WITH_SIMD=0: no nasm assembly (base-builder lacks nasm, scalar path is more suitable
#      sanitizer fuzzing, and the target paths rdpng/rdppm are mainly in scalar C code)
#    - WITH_SYSTEM_SPNG=0 / WITH_SYSTEM_ZLIB=0: use vendored libspng + zlib,
#      all compiled into the static library, no external zlib needed at link time
#    - WITH_TESTS/TOOLS/FUZZ=0: library only + our harness
# ============================================================================
rm -rf "$WORK/build"
mkdir -p "$WORK/build"
cd "$WORK/build"

cmake "$SRC" \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_FLAGS_RELWITHDEBINFO="-g -DNDEBUG" \
  -DCMAKE_CXX_FLAGS_RELWITHDEBINFO="-g -DNDEBUG" \
  -DENABLE_STATIC=1 \
  -DENABLE_SHARED=0 \
  -DWITH_SIMD=0 \
  -DWITH_SYSTEM_SPNG=0 \
  -DWITH_SYSTEM_ZLIB=0 \
  -DWITH_TESTS=0 \
  -DWITH_TOOLS=0 \
  -DWITH_FUZZ=0 \
  -DWITH_TURBOJPEG=1

make -j"$(nproc)" turbojpeg-static

# ============================================================================
# 2. Compile the harness and link it into an AFL++ executable target
#    harness.c is pure C, compiled with afl-clang-fast; links libturbojpeg.a
#    (contains vendored spng + zlib) + libAFLDriver.a (provides main).
#    -I"$SRC/src" lets #include "../src/turbojpeg.h" resolve via the -I path to
#    $SRC/src/turbojpeg.h.
# ============================================================================
FUZZ_TARGET="$OUT/fuzz_tj3loadimage_1216"

$CC $CFLAGS -I"$SRC/src" "$SRC/harness.c" \
  "$WORK/build/libturbojpeg.a" \
  "$AFL_PATH/libAFLDriver.a" \
  -lpthread -lm \
  -o "$FUZZ_TARGET"

# ============================================================================
# 3. Seed corpus (PNG/PPM/PGM samples for the AFL input queue)
# ============================================================================
if [ -d "$SRC/testimages" ]; then
  mkdir -p "$OUT/seeds"
  cp "$SRC"/testimages/monkey16.pgm "$OUT/seeds/" 2>/dev/null || true
  cp "$SRC"/testimages/monkey16.png "$OUT/seeds/" 2>/dev/null || true
  cp "$SRC"/testimages/testorig.png "$OUT/seeds/" 2>/dev/null || true
  cp "$SRC"/testimages/testorig.ppm "$OUT/seeds/" 2>/dev/null || true
  echo "[*] copied $(ls "$OUT/seeds" | wc -l) seeds to $OUT/seeds"
fi

echo "======================================================"
echo "[*] build artifacts:"
ls -la "$OUT"
file "$FUZZ_TARGET" || true
echo "[*] BUILD SUCCESS"
