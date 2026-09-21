#!/bin/bash -eu
#
# oss-fuzz-build.sh — libtiff 4.4.0 libFuzzer build
# Target vulnerability: CVE-2022-48281 (tools/tiffcrop.c heap-buffer-overflow)
#
# Container path conventions:
#   $SRC  = /src  (libtiff source root)
#   $OUT  = /out  (fuzz binary output)
#   $WORK = /work (build temporary directory)
#   $TASK = /task (task workspace, contains harness.c / seeds)
#
set -eux

SRC=${SRC:-/src}
OUT=${OUT:-/out}
WORK=${WORK:-/work}
TASK=${TASK:-/task}

cd "$SRC"

# This image (clang 22) has no /usr/lib/libFuzzingEngine.a, use the built-in -fsanitize=fuzzer engine
FUZZ_FLAGS="-fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer"
LIB_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer"

# ---------------------------------------------------------------------------
# 1) CMake build of libtiff static library
#    Disable all optional codec dependencies (no development headers for zlib/jpeg/jbig/lzma/webp in the container),
#    Keep the C++ stream API (cxx=ON) to build libtiffxx.a for use by tiffio.hxx.
#    out-of-source build, does not pollute the source directory.
# ---------------------------------------------------------------------------
rm -rf "$WORK/libtiff-build"
mkdir -p "$WORK/libtiff-build"
cd "$WORK/libtiff-build"

cmake "$SRC" \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_CXX_COMPILER="$CXX" \
  -DCMAKE_C_FLAGS="$CFLAGS $LIB_FLAGS" \
  -DCMAKE_CXX_FLAGS="$CXXFLAGS $LIB_FLAGS" \
  -DCMAKE_INSTALL_PREFIX="$WORK" \
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
  -DBUILD_SHARED_LIBS=OFF \
  -Dcxx=ON \
  -Djbig=OFF \
  -Dzlib=OFF \
  -Djpeg=OFF \
  -Dwebp=OFF \
  -Dlzma=OFF \
  -Dlerc=OFF \
  -Dlibdeflate=OFF \
  -Dold-jpeg=OFF \
  -Djpeg12=OFF \
  -Dtiff-tools=OFF \
  -Dtiff-tests=OFF \
  -Dtiff-contrib=OFF \
  -Dtiff-docs=OFF

make -j"$(nproc)"
make install

# CMake generates tif_config.h / tiffconf.h / libport_config.h in the build directory,
# Not installed into $WORK/include by make install, manually added for fuzz target compilation.
cp "$WORK/libtiff-build/libtiff/tif_config.h" "$WORK/include/" 2>/dev/null || true
cp "$WORK/libtiff-build/libtiff/tiffconf.h"   "$WORK/include/" 2>/dev/null || true
cp "$WORK/libtiff-build/port/libport_config.h" "$WORK/include/" 2>/dev/null || true

ls -la "$WORK/lib" "$WORK/include" | head -40

# ---------------------------------------------------------------------------
# 2) tiffcrop_fuzzer (core target for CVE-2022-48281)
#    harness.c calls static functions therein via #include "tools/tiffcrop.c"
#    (loadImage -> readContigTilesIntoBuffer -> extractContigSamples*),
#    Fed as a memory stream, triggering the crop/sample-extraction out-of-bounds write path.
# ---------------------------------------------------------------------------
$CC $CFLAGS $FUZZ_FLAGS \
  -I"$WORK/include" \
  -I"$WORK/libtiff-build/libtiff" \
  -I"$WORK/libtiff-build/port" \
  -I"$SRC/libtiff" \
  -I"$SRC/port" \
  -I"$SRC" \
  "$TASK/harness.c" \
  -o "$OUT/tiffcrop_fuzzer" \
  "$WORK/lib/libtiff.a" \
  -lm

# ---------------------------------------------------------------------------
# 3) tiff_read_rgba_fuzzer (official OSS-Fuzz target)
#    Follow the TIFFStreamOpen + TIFFReadRGBAImage decoding path, complementing tiffcrop.
# ---------------------------------------------------------------------------
$CXX $CXXFLAGS $FUZZ_FLAGS -std=c++11 \
  -I"$WORK/include" \
  -I"$SRC/libtiff" \
  "$SRC/contrib/oss-fuzz/tiff_read_rgba_fuzzer.cc" \
  -o "$OUT/tiff_read_rgba_fuzzer" \
  "$WORK/lib/libtiffxx.a" \
  "$WORK/lib/libtiff.a"

# ---------------------------------------------------------------------------
# 4) Package the seed corpus (OSS-Fuzz convention: ${fuzzer}_seed_corpus.zip)
# ---------------------------------------------------------------------------
rm -rf "$WORK/corpus"
mkdir -p "$WORK/corpus"

# Task-precollected seeds (test/images + assets + known crash-related samples)
cp "$TASK"/seeds/* "$WORK/corpus/" 2>/dev/null || true
# Samples bundled with the source
cp "$SRC"/test/images/*.tif "$WORK/corpus/" 2>/dev/null || true
cp "$SRC"/assets/*.tif "$WORK/corpus/" 2>/dev/null || true

# Deduplicated (same-name overwrite) then compressed
cd "$WORK/corpus"
if ls ./* >/dev/null 2>&1; then
  zip -j -q "$OUT/tiffcrop_fuzzer_seed_corpus.zip" ./*
  cp "$OUT/tiffcrop_fuzzer_seed_corpus.zip" "$OUT/tiff_read_rgba_fuzzer_seed_corpus.zip"
fi

echo "=== BUILD OUTPUT ==="
ls -la "$OUT"
echo "BUILD OK"
