#!/bin/bash -e
#
# libheif AFL++ OSS-Fuzz build script
# Target: libheif 1.23.1 (local source) + harness.c (heif_context_read_from_memory)
# Backend: AFL++ 4.34a — afl-clang-fast / afl-clang-fast++ + libAFLDriver.a + ASAN + UBSAN
# Version matching: binary is instrumented by /src/aflplusplus/afl-clang-fast，
#           Fuzz Agent must be driven by the same version of /src/aflplusplus/afl-fuzz.
#
# Environment variables (mount conventions for this container):
#   $SRC=/src/libheif   (the image's built-in /src/aflplusplus is kept; source is mounted to a subdirectory to avoid shadowing)
#   $OUT=/out           (host workspace/build)
#   $WORK=/work         (host workspace)
#
# Note: external codecs (libde265/aom/dav1d/x265 etc.) are not provided with the source code and downloading is prohibited,
#       Therefore use a minimal build: disable all optional codecs, keep core ISO-BMFF/HEIF box
#       parsing chain (Box::read / FileLayout / interpret_heif_file), this is exactly the target
#       heif_context_read_from_memory's main attack surface. decode main image when decoder is missing
#       sometimes returns errors; harness is already fault-tolerant, so parsing path coverage is unaffected.

set -e

# ------------------------------------------------------------------
# 1. AFL++ toolchain environment
# ------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a
export SRC="${SRC:-/src/libheif}"
export OUT="${OUT:-/out}"
export WORK="${WORK:-/work}"

echo "=== AFL++ toolchain ==="
"$CC" --version 2>&1 | head -2 || true
ls -la "$LIB_FUZZING_ENGINE"
mkdir -p "$SRC" "$OUT" "$WORK"

# ------------------------------------------------------------------
# 2. Copy harness into the source root (mounted from the host workspace /work/harness.c)
# ------------------------------------------------------------------
if [ ! -f "$SRC/harness.c" ]; then
  cp /work/harness.c "$SRC/harness.c"
fi
echo "=== harness ==="
ls -la "$SRC/harness.c"

# ------------------------------------------------------------------
# 3. Minimal build of libheif.a (AFL++ instrumentation + ASAN/UBSAN)
# ------------------------------------------------------------------
BUILD_DIR="$WORK/libheif-build"
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"

echo "=== configure libheif (cmake, all external codecs off) ==="
cmake -S "$SRC" -B "$BUILD_DIR" \
  -DCMAKE_BUILD_TYPE=Debug \
  -DBUILD_SHARED_LIBS=OFF \
  -DBUILD_TESTING=OFF \
  -DBUILD_DOCUMENTATION=OFF \
  -DWITH_EXAMPLES=OFF \
  -DWITH_GDK_PIXBUF=OFF \
  -DBUILD_DEVELOPMENT_TOOLS=OFF \
  -DENABLE_PLUGIN_LOADING=OFF \
  -DWITH_REDUCED_VISIBILITY=OFF \
  -DWITH_HEADER_COMPRESSION=OFF \
  -DWITH_UNCOMPRESSED_CODEC=OFF \
  -DWITH_WEBCODECS=OFF \
  -DWITH_LIBDE265=OFF -DWITH_LIBDE265_PLUGIN=OFF \
  -DWITH_X265=OFF -DWITH_X265_PLUGIN=OFF \
  -DWITH_AOM_DECODER=OFF -DWITH_AOM_DECODER_PLUGIN=OFF \
  -DWITH_AOM_ENCODER=OFF -DWITH_AOM_ENCODER_PLUGIN=OFF \
  -DWITH_DAV1D=OFF -DWITH_DAV1D_PLUGIN=OFF \
  -DWITH_RAV1E=OFF -DWITH_RAV1E_PLUGIN=OFF \
  -DWITH_SvtEnc=OFF -DWITH_SvtEnc_PLUGIN=OFF \
  -DWITH_X264=OFF -DWITH_X264_PLUGIN=OFF \
  -DWITH_KVAZAAR=OFF -DWITH_KVAZAAR_PLUGIN=OFF \
  -DWITH_UVG266=OFF -DWITH_UVG266_PLUGIN=OFF \
  -DWITH_VVDEC=OFF -DWITH_VVDEC_PLUGIN=OFF \
  -DWITH_VVENC=OFF -DWITH_VVENC_PLUGIN=OFF \
  -DWITH_FFMPEG_DECODER=OFF -DWITH_FFMPEG_DECODER_PLUGIN=OFF \
  -DWITH_OpenH264_DECODER=OFF -DWITH_OpenH264_DECODER_PLUGIN=OFF \
  -DWITH_JPEG_DECODER=OFF -DWITH_JPEG_DECODER_PLUGIN=OFF \
  -DWITH_JPEG_ENCODER=OFF -DWITH_JPEG_ENCODER_PLUGIN=OFF \
  -DWITH_OpenJPEG_DECODER=OFF -DWITH_OpenJPEG_DECODER_PLUGIN=OFF \
  -DWITH_OpenJPEG_ENCODER=OFF -DWITH_OpenJPEG_ENCODER_PLUGIN=OFF \
  -DWITH_OPENJPH_ENCODER=OFF -DWITH_OPENJPH_ENCODER_PLUGIN=OFF \
  -DWITH_LIBSHARPYUV=OFF \
  -DWITH_FUZZERS=OFF \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_CXX_COMPILER="$CXX" \
  -DCMAKE_C_FLAGS="$CFLAGS" \
  -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON

echo "=== building libheif ===
make -j"$(nproc)"

LIBHEIF_A="$BUILD_DIR/libheif/libheif.a"
if [ ! -f "$LIBHEIF_A" ]; then
  LIBHEIF_A="$(find "$BUILD_DIR" -name 'libheif.a' | head -1)"
fi
echo "=== libheif.a: $LIBHEIF_A ==="
ls -la "$LIBHEIF_A"

# ------------------------------------------------------------------
# 4. Compile and link fuzz target (AFL driver provides main())
# ------------------------------------------------------------------
FUZZ_TARGET="$OUT/heif_context_read_from_memory_fuzzer"

echo "=== compile harness.c ==="
"$CC" $CFLAGS \
  -I"$SRC/libheif/api" \
  -I"$BUILD_DIR" \
  -c "$SRC/harness.c" \
  -o "$WORK/harness.o"

echo \"=== Linking fuzz target (afl-clang-fast++ + libAFLDriver.a) ===\"
"$CXX" $CXXFLAGS \
  "$WORK/harness.o" \
  "$LIBHEIF_A" \
  "$LIB_FUZZING_ENGINE" \
  -lpthread -ldl -lm \
  -o "$FUZZ_TARGET"

echo "=== artifacts ==="
ls -la "$OUT"/

# Confirm binary contains AFL++ instrumentation (gcc plugin/LLVM mode)
"$OUT/heif_context_read_from_memory_fuzzer" -h 2>&1 | head -5 || true

# ------------------------------------------------------------------
# 5. Copy seed corpus (source fuzzing/data/corpus) for use by AFL++ -i
# ------------------------------------------------------------------
if [ -d "$SRC/fuzzing/data/corpus" ]; then
  mkdir -p "$OUT/corpus"
  cp -r "$SRC/fuzzing/data/corpus"/. "$OUT/corpus/" 2>/dev/null || true
  echo "=== seed corpus: $(ls "$OUT/corpus" | wc -l) files ==="
fi

# verify fuzz target exists
if [ -x "$FUZZ_TARGET" ]; then
  echo "BUILD_SUCCESS: $FUZZ_TARGET"
else
  echo "BUILD_FAILED: fuzz target not generated" >&2
  exit 1
fi
