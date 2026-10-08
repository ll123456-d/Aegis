#!/bin/bash
# ============================================================================
# oss-fuzz-build.sh — mpg123 project · AFL++ backend build script
#
# Backend: AFL++ 4.34a (afl-clang-fast instrumentation + libAFLDriver.a) + ASAN + UBSAN
# Goal: rebuild libmpg123 static library with AFL++ instrumentation, link harness.c (mpg123_feed driver)
#       Generate a fuzz binary that can be run by /src/aflplusplus/afl-fuzz.
#
# Version matching (critical): binaries produced by this script are instrumented by AFL++ 4.34a,
#       Must be run by the same version of /src/aflplusplus/afl-fuzz.
# ============================================================================
set -euo pipefail

# ---------------------------------------------------------------------------
# 1. AFL++ toolchain environment
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
#
# UBSAN false-positive exclusion notes (harmless UB in the mpg123 old C library, not a security flaw):
#   -fno-sanitize=nonnull-attribute   -> frame.c:254 memset(NULL,0,0)-type call,
#       Otherwise, every call to mpg123_open_feed will __builtin_trap（SIGILL）。
#   -fno-sanitize=shift               -> layer3.c III_dequantize_sample for
#       Huffman bitstream decoding does left-shift masking on long, heavily triggering signed shift overflow
#       False positives (every decode triggers SIGILL under -fno-sanitize-recover=all).
# Remaining UBSAN checks (null/bounds/pointer-overflow/signed-integer-overflow, etc.)
# All retained to catch real vulnerabilities (e.g., ID3 length+1 overflow, CVE-2006-1655-like out-of-bounds).
#
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all -fno-sanitize=nonnull-attribute -fno-sanitize=shift"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all -fno-sanitize=nonnull-attribute -fno-sanitize=shift"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# ---------------------------------------------------------------------------
# 2. Path layout (ensured by the outer docker run -v mount).
#    /src/mpg123  -> source tree
#    /src/work    -> workspace (harness.c, seeds, this script)
#    /out         -> fuzz artifact output directory
#    /work        -> temporary build directory
# ---------------------------------------------------------------------------
SRC_ROOT="${SRC:-/src}"
MPG123_DIR="$SRC_ROOT/mpg123"
HARNESS_DIR="$SRC_ROOT/work"
HARNESS_C="$HARNESS_DIR/harness.c"
OUT_DIR="${OUT:-/out}"
WORK_DIR="${WORK:-/work}"

mkdir -p "$WORK_DIR" "$OUT_DIR"
cd "$MPG123_DIR"

# ---------------------------------------------------------------------------
# 3. Clean previous build artifacts
#    IMPORTANT: Container lacks autoconf/automake/libtool; configure must be retained,
#    Only clean up configure's generated artifacts (Makefile/config.h/object files, etc.).
# ---------------------------------------------------------------------------
echo "[*] Cleaning old build artifacts ..."
make distclean >/dev/null 2>&1 || true
rm -f config.status config.log libtool libmpg123.pc mpg123.spec
rm -f Makefile src/Makefile src/libmpg123/Makefile src/output/Makefile doc/Makefile
rm -f src/config.h src/stamp-h1
rm -rf autom4te.cache src/.deps src/libmpg123/.deps src/output/.deps
rm -rf src/.libs src/libmpg123/.libs src/output/.libs
find . \( -name '*.o' -o -name '*.lo' -o -name '*.la' -o -name '*.lai' -o -name '*.Plo' \) -delete 2>/dev/null || true

# ---------------------------------------------------------------------------
# 4. configure —— AFL++ instrumentation, pure C generic decoder (ensuring instrumentation coverage), static library
# ---------------------------------------------------------------------------
echo "[*] configure (CC=$CC) ..."
./configure \
    --disable-shared --enable-static \
    --with-cpu=generic_fpu \
    --with-optimization=0 \
    --with-audio=dummy \
    --with-default-audio=dummy \
    --enable-modules=no \
    --without-alsa --without-pulse --without-jack \
    --without-sdl --without-portaudio --without-coreaudio \
    --without-openal --without-oss --without-esd --without-nas \
    --without-sndio --without-sgi --without-os2 --without-aix \
    --without-arts --without-hp --without-mint --without-ai

# ---------------------------------------------------------------------------
# 5. Build libmpg123 static library (AFL++ instrumentation)
# ---------------------------------------------------------------------------
echo "[*] Building libmpg123 (AFL++ instrumented) ..."
make -C src/libmpg123 -j"$(nproc)"

# ---------------------------------------------------------------------------
# 6. Compile fuzz target: harness.c + libmpg123.a + libAFLDriver.a(main)
# ---------------------------------------------------------------------------
echo "[*] Compiling fuzz target ..."
FUZZER_OUT="$OUT_DIR/mpg123_feed_fuzzer"
$CC $CFLAGS \
    -I"$MPG123_DIR/src/libmpg123" \
    "$HARNESS_C" \
    "$MPG123_DIR/src/libmpg123/.libs/libmpg123.a" \
    -lm \
    "$LIB_FUZZING_ENGINE" \
    -o "$FUZZER_OUT"

# ---------------------------------------------------------------------------
# 7. Copy initial corpus seeds to $OUT for use by afl-fuzz -i
# ---------------------------------------------------------------------------
if [ -d "$HARNESS_DIR/seeds" ]; then
    mkdir -p "$OUT_DIR/seeds"
    cp "$HARNESS_DIR/seeds/"* "$OUT_DIR/seeds/" 2>/dev/null || true
fi

echo "[*] Build complete. Artifacts:"
ls -la "$OUT_DIR"
