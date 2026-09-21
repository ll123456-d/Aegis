#!/bin/bash
set -eu

# ============================================================================
# <system> OSS-Fuzz build script
# Project: OpenJPEG 2.5.2 (local source, unpatched)
# Target : opj_read_header (CVE-2024-56827, PPM/PPT heap-buffer-overflow)
# Engine : libFuzzer (clang -fsanitize=fuzzer) + ASAN + UBSAN
#
# Depends on container environment (gcr.io/oss-fuzz-base/base-builder:latest):
#   $SRC=/src  $OUT=/out  $WORK=/work
#   $CC=clang  $CXX=clang++  $CFLAGS/$CXXFLAGS=standard OSS-Fuzz flags
#
# Mount conventions:
#   /src/openjpeg  -> OpenJPEG source tree
#   /src/task      -> task workspace (harness.c and this script)
# ============================================================================

# ----------------------------------------------------------------------------
# 0) Append instrumentation flags
#    -fsanitize=address,undefined : ASAN + UBSAN (this image's CFLAGS does not include them by default)
#    -fsanitize=fuzzer-no-link    : libFuzzer coverage instrumentation for library code
#                                   (do not link fuzzer main, only instrument edge counts)
#    -fno-sanitize=function       : standard practice for C projects on OSS-Fuzz, disables function
#                                   pointer type checking, avoid UBSAN false-positive spam
# ----------------------------------------------------------------------------
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fsanitize=fuzzer-no-link -fno-sanitize=function -fno-omit-frame-pointer"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fsanitize=fuzzer-no-link -fno-sanitize=function -fno-omit-frame-pointer"

echo "============================================================"
echo "[1/4] CMake configure OpenJPEG static library"
echo "  CC=$CC"
echo "  CFLAGS=$CFLAGS"
echo "============================================================"
cd "$SRC/openjpeg"
rm -rf build
mkdir -p build
cd build

cmake .. \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_COMPILER="$CC" \
    -DCMAKE_C_FLAGS="$CFLAGS" \
    -DCMAKE_CXX_COMPILER="$CXX" \
    -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
    -DBUILD_SHARED_LIBS=OFF \
    -DBUILD_CODEC=OFF \
    -DBUILD_TESTING=OFF \
    -DBUILD_DOC=OFF \
    -DBUILD_JPIP=OFF \
    -DBUILD_VIEWER=OFF \
    -DBUILD_JAVA=OFF \
    -DWITH_ASTYLE=OFF

echo "============================================================"
echo "[2/4] make build libopenjp2.a"
echo "============================================================"
make -j"$(nproc)"

echo "============================================================"
echo "[3/4] Build fuzz harness and link libFuzzer"
echo "============================================================"
ls -la "$SRC/openjpeg/build/bin/libopenjp2.a"

# 3a) harness.c is pure C99, compile it to an object file with $CC (ASAN+UBSAN+coverage instrumentation)
$CC $CFLAGS -c \
    -I"$SRC/openjpeg/src/lib/openjp2" \
    -I"$SRC/openjpeg/build/src/lib/openjp2" \
    "$SRC/task/harness.c" \
    -o "$WORK/harness.o"

# 3b) Link with clang++: inject the libFuzzer engine + sanitizer runtime,
#     Statically link libopenjp2.a
$CXX $CXXFLAGS \
    "$WORK/harness.o" \
    -fsanitize=fuzzer,address,undefined \
    "$SRC/openjpeg/build/bin/libopenjp2.a" \
    -lm -lpthread \
    -o "$OUT/opj_read_header_fuzzer"

echo "============================================================"
echo "[4/4] Package seed corpus (OSS-Fuzz convention)"
echo "============================================================"
if [ -d "$SRC/task/seeds" ] && ls -A "$SRC/task/seeds" >/dev/null 2>&1; then
    cd "$SRC/task/seeds"
    rm -f "$OUT/opj_read_header_fuzzer_seed_corpus.zip"
    zip -q "$OUT/opj_read_header_fuzzer_seed_corpus.zip" ./*
    echo "seed corpus zip: $OUT/opj_read_header_fuzzer_seed_corpus.zip"
fi

echo "============================================================"
echo "Build complete, $OUT contents:"
ls -la "$OUT/"
echo "============================================================"
