#!/bin/bash -eu
# ============================================================================
# oss-fuzz-build.sh  --  AFL++ (afl-clang-fast) build script for libical
#
# Task      : <system>e2e_arvo_47986  (ARVO-47986, libical 3.0.95)
# Backend   : afl++ 4.34a  ( /src/aflplusplus )
# Engine    : libAFLDriver.a  (provides main() for LLVMFuzzerTestOneInput)
# Sanitizer : ASAN + UBSAN  (AFL_USE_ASAN=1 / AFL_USE_UBSAN=1)
#
# Fuzz targets produced:
#   $OUT/libical_fuzzer       PRIMARY -- ASAN+UBSAN, exactly as required.
#                             UBSAN is built in trap mode
#                             (-fno-sanitize-recover=all), so a UBSAN finding
#                             shows up as SIGILL (sig:04) with NO stderr report.
#   $OUT/libical_fuzzer_asan  ASAN-only variant (no UBSAN instrumentation).
#                             libical contains a lot of pre-existing UB, which
#                             floods the primary target with sig:04 UBSAN traps.
#                             Use this variant to see the real memory-safety
#                             signal (the ARVO-47986 stack-buffer-overflow).
#
#   entry API : icalparser_parse_string(const char *)   (libical/src/libical/icalparser.c)
#   crash path: icalparser_parse_string -> icalparser_parse -> icalparser_add_line
#               -> icalvalue_new_from_string(ICAL_GEO_VALUE) -> simple_str_to_doublestr
#               -> stack-buffer-overflow (struct icalgeotype.lat/lon are char[16])
#
# IMPORTANT: the binaries produced here are instrumented by AFL++ 4.34a.
#            The fuzz stage MUST use the version-matched driver:
#                /src/aflplusplus/afl-fuzz
# ============================================================================

# ---------------------------------------------------------------------------
# 0. Toolchain / environment
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# NOTE: double quotes on purpose -- "$CFLAGS" must be expanded (base-builder
#       preset flags: -O1 -fno-omit-frame-pointer -gline-tables-only ...).
BASE_CFLAGS="$CFLAGS"
BASE_CXXFLAGS="$CXXFLAGS"

export CFLAGS="$BASE_CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION"
export CXXFLAGS="$BASE_CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION"

export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# AFL++ fuzzing engine: libAFLDriver.a supplies main() and drives
# LLVMFuzzerTestOneInput (also supports AFL persistent mode).
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

echo "=============================================================="
echo "[*] AFL++ build for libical (ARVO-47986)"
echo "[*] CC  = $CC"
echo "[*] CXX = $CXX"
echo "[*] ENGINE = $LIB_FUZZING_ENGINE"
"$CC" --version | head -1
"$CXX" --version | head -1
echo "=============================================================="

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
build_libical() {
    # $1 = cmake build dir, $2 = install prefix
    local bdir="$1" idir="$2"
    cmake -S "$SRC/libical" -B "$bdir" \
        -DCMAKE_BUILD_TYPE=RelWithDebInfo \
        -DCMAKE_INSTALL_PREFIX="$idir" \
        -DSTATIC_ONLY=ON \
        -DICAL_GLIB=False \
        -DWITH_CXX_BINDINGS=False \
        -DLIBICAL_BUILD_TESTING=False \
        -DICAL_BUILD_DOCS=False \
        -DGOBJECT_INTROSPECTION=False \
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
        -DCMAKE_C_COMPILER="$CC" \
        -DCMAKE_CXX_COMPILER="$CXX" \
        -DCMAKE_C_FLAGS="$CFLAGS" \
        -DCMAKE_CXX_FLAGS="$CXXFLAGS"
    cmake --build "$bdir" -j"$(nproc)"
    cmake --install "$bdir"
}

compile_harness() {
    # $1 = output object, $2 = install prefix (for headers)
    "$CC" $CFLAGS \
        -I"$2/include" \
        -I"$SRC/libical/src" \
        -I"$SRC/libical/src/libical" \
        -c "$SRC/harness.c" -o "$1"
}

link_target() {
    # $1 = harness object, $2 = libical.a, $3 = output binary
    "$CXX" $CXXFLAGS "$1" \
        "$2" \
        "$LIB_FUZZING_ENGINE" \
        -no-pie -lpthread -lm \
        -o "$3"
}

mkdir -p "$OUT"

# ===========================================================================
# PART A -- PRIMARY target: libical + harness, ASAN+UBSAN, AFL++ instrumented
# ===========================================================================
# NOTE: the source tree ships a stale in-source CMakeCache.txt, which makes
#       "cmake <srcdir>" silently fall back to an *in-source* build.  Always
#       pass -S/-B explicitly so the build lands in $WORK.
BUILD_DIR="$WORK/libical-build"
INSTALL_DIR="$WORK/libical-install"

rm -rf "$BUILD_DIR" "$INSTALL_DIR"
build_libical "$BUILD_DIR" "$INSTALL_DIR"

echo "[*] libical (asan+ubsan) static lib:"
ls -la "$INSTALL_DIR/lib/libical.a"

compile_harness "$WORK/libical_fuzzer.o" "$INSTALL_DIR"
link_target "$WORK/libical_fuzzer.o" "$INSTALL_DIR/lib/libical.a" "$OUT/libical_fuzzer"

# ===========================================================================
# PART B -- ASAN-only variant: same harness, UBSAN instrumentation dropped.
#           Reason: libical trips UBSAN constantly and every such finding
#           aborts via SIGILL, drowning the memory-safety signal.  This
#           variant keeps the ARVO-47986 stack-buffer-overflow visible.
# ===========================================================================
unset AFL_USE_UBSAN || true
export CFLAGS="$BASE_CFLAGS -fsanitize=address -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION"
export CXXFLAGS="$BASE_CXXFLAGS -fsanitize=address -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION"

BUILD_DIR_ASAN="$WORK/libical-build-asan"
INSTALL_DIR_ASAN="$WORK/libical-install-asan"

rm -rf "$BUILD_DIR_ASAN" "$INSTALL_DIR_ASAN"
build_libical "$BUILD_DIR_ASAN" "$INSTALL_DIR_ASAN"

echo "[*] libical (asan only) static lib:"
ls -la "$INSTALL_DIR_ASAN/lib/libical.a"

compile_harness "$WORK/libical_fuzzer_asan.o" "$INSTALL_DIR_ASAN"
link_target "$WORK/libical_fuzzer_asan.o" "$INSTALL_DIR_ASAN/lib/libical.a" "$OUT/libical_fuzzer_asan"

echo "[*] fuzz targets built:"
ls -la "$OUT/"

# ---------------------------------------------------------------------------
# 5. Seed corpus (all .ics files shipped in the tree)
# ---------------------------------------------------------------------------
cd "$SRC/libical"
find . -name '*.ics' -print | zip -q "$OUT/libical_fuzzer_seed_corpus.zip" -@ || true
ls -la "$OUT/libical_fuzzer_seed_corpus.zip" || true

echo "=============================================================="
echo "[+] BUILD DONE -- backend=afl++ driver=/src/aflplusplus/afl-fuzz"
echo "=============================================================="
