#!/bin/bash -eux
#
# AEGIS oss-fuzz-build.sh for OpenEXR
# Backend: AFL++ (afl-clang-fast / afl-clang-fast++ + libAFLDriver.a + ASAN +
# UBSAN)
#
# Invoked by the base-builder container. Source is at $SRC/openexr and build
# artifacts are written to $OUT.
#
# Toolchain details:
#   - Instrumentation: AFL++ 4.34a (/src/aflplusplus/afl-clang-fast)
#   - main() driver: /src/aflplusplus/libAFLDriver.a
#   - Binaries are instrumented by AFL++ 4.34a and must be driven with
#     /src/aflplusplus/afl-fuzz (the same version).
#   - AFL_MAP_SIZE=262144 is exported below for this instrumented target.
#   - ASAN_OPTIONS must include symbolize=0 (required by afl-fuzz).
#

# ---------------------------------------------------------------------------
# AFL++ backend environment
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"

# With OPENEXR_BUILD_OSS_FUZZ=ON, OpenEXRSetup.cmake reads CC_FLAGS and
# CXX_FLAGS.
export CC_FLAGS="$CFLAGS"
export CXX_FLAGS="$CXXFLAGS"

# AFL driver provides main() and calls LLVMFuzzerTestOneInput.
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a
export FUZZING_ENGINE=afl

# Instrumented target requires a larger than default map size.
export AFL_MAP_SIZE=262144

export SRC=${SRC:-/src}
export WORK=${WORK:-/work}
export OUT=${OUT:-/out}
mkdir -p "$WORK" "$OUT"

cd "$SRC/openexr"

# ---------------------------------------------------------------------------
# 1) Build the OpenEXR static libraries and the seven official fuzzers with
#    the oss_fuzz CMake preset.
# ---------------------------------------------------------------------------
cmake -S "$SRC/openexr" -B "$WORK/openexr-build" --preset oss_fuzz \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build "$WORK/openexr-build" --target oss_fuzz -j"$(nproc)"
cmake --install "$WORK/openexr-build" --component oss_fuzz

# Official fuzzers are now installed in $OUT.
echo "=== official fuzzers installed to OUT ==="
ls -la "$OUT"

# ---------------------------------------------------------------------------
# 2) Compile the AEGIS harness.cpp as openexr_hybrid_fuzzer.
#    The harness covers both the C Core and C++ checkOpenEXRFile read paths.
# ---------------------------------------------------------------------------
BUILD="$WORK/openexr-build"
INCS=(
  -I"$SRC/openexr/src/lib/OpenEXR"
  -I"$SRC/openexr/src/lib/OpenEXRUtil"
  -I"$SRC/openexr/src/lib/OpenEXRCore"
  -I"$SRC/openexr/src/lib/Iex"
  -I"$SRC/openexr/src/lib/IlmThread"
  -I"$BUILD/cmake"
  -I"$BUILD/OpenEXR_ImathIncludeCompat"
  -I"$BUILD/_deps/imath-src/src/Imath"
)
LIBS=(
  "$BUILD/src/lib/OpenEXRUtil/libOpenEXRUtil-4_0.a"
  "$BUILD/src/lib/OpenEXR/libOpenEXR-4_0.a"
  "$BUILD/src/lib/IlmThread/libIlmThread-4_0.a"
  "$BUILD/src/lib/Iex/libIex-4_0.a"
  "$BUILD/src/lib/OpenEXRCore/libOpenEXRCore-4_0.a"
  "$BUILD/_deps/imath-build/src/Imath/libImath-3_2.a"
)

$CXX $CXXFLAGS -std=c++17 "${INCS[@]}" \
  "$SRC/harness.cpp" "${LIBS[@]}" \
  /src/aflplusplus/libAFLDriver.a \
  -lpthread -lm -ldl \
  -o "$OUT/openexr_hybrid_fuzzer"

echo "=== all fuzz targets in OUT ==="
ls -la "$OUT"

# ---------------------------------------------------------------------------
# 3) Smoke check: run every fuzzer once with an empty file and once with a
#    minimal EXR header in file-input mode (avoids a libAFLDriver stdin loop).
# ---------------------------------------------------------------------------
# symbolize=0 is required by afl-fuzz for custom ASAN_OPTIONS.
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=0
# Minimal EXR header bytes with magic 0x762f3101.
printf '\x76\x2f\x31\x01\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00' > "$WORK/seed_mini.exr"
: > "$WORK/seed_empty.bin"

for fuzzer in "$OUT"/*fuzzer; do
  name="$(basename "$fuzzer")"
  echo "=== smoke: $name (empty file) ==="
  if ! timeout 15 "$fuzzer" "$WORK/seed_empty.bin" >/dev/null 2>&1; then
    echo "WARN: $name empty-file run exited nonzero"
  fi
  echo "=== smoke: $name (mini exr) ==="
  if ! timeout 15 "$fuzzer" "$WORK/seed_mini.exr" >/dev/null 2>&1; then
    echo "WARN: $name mini-exr run exited nonzero"
  fi
done

echo "=== BUILD DONE ==="
ls -la "$OUT"
