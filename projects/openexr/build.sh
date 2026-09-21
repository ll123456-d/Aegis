#!/bin/bash
#
# <system> -- OSS-Fuzz build script (AFL++ backend) for OpenEXR / arvo_59070
#
# Target (rank-1): openexr_exrcorecheck_fuzzer
#   LLVMFuzzerTestOneInput -> checkOpenEXRFile((const char*)data, size, true, true, true)
#     -> runCoreChecks -> exr_start_read(memstream) -> checkCoreFile
#        -> exr_decoding_run -> decompress_data (zip/zips, rle, piz, pxr24, b44, b44a, dwaa, dwab)
#
# Compiler: AFL++ 4.34a (afl-clang-fast / afl-clang-fast++), the runtime side must use
#         /src/aflplusplus/afl-fuzz (same version) to recognize the instrumentation.
# Driver: LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a (provides main())
#
# Required reading for the runtime side (Fuzz Agent):
#   * ASAN-instrumented edge map requires 160299 slots (> AFL++ default 65536), so must
#     Explicitly set AFL_MAP_SIZE (262144 recommended), otherwise afl-fuzz/-showmap directly
#     "PROGRAM ABORT : AFL_MAP_SIZE is not set". The measured value can be verified with
#     AFL_DUMP_MAP_SIZE=1 <binary> <input> to verify.
#   * Recommended runtime environment:
#       export AFL_MAP_SIZE=262144
#       export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=0
#       /src/aflplusplus/afl-fuzz -i seeds -o out -m none -- \
#           $OUT/openexr_exrcorecheck_fuzzer @@
#   * This script uses -fno-sanitize-recover=all, so a UBSAN hit terminates immediately with SIGILL (trap),
#     stderr may be empty -- afl-fuzz will still record it as a crash normally.
#
set -eux

# ---------------------------------------------------------------------------
# 1) AFL++ toolchain environment
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# Avoid sanitizer false positives from leak detection during configure/try_compile causing probe failures
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=0
export UBSAN_OPTIONS=print_stacktrace=1

# Source mount point (mount the host arvo src directory at /src/proj, so as not to overwrite the image's built-in /src/aflplusplus)
PROJ=/src/proj
EXR=$PROJ/openexr
BUILD=$WORK/openexr-build

# ---------------------------------------------------------------------------
# 2) System dependencies: the base-builder image has no zlib headers/libs by default, and OpenEXR's zip compression together with
#    harness linking (-lz) both needed; pkg-config for CMake to detect libdeflate/zlib.
# ---------------------------------------------------------------------------
if ! dpkg -s zlib1g-dev >/dev/null 2>&1; then
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq zlib1g-dev pkg-config
fi

# ---------------------------------------------------------------------------
# 3) Build the static OpenEXR libraries (Imath / libdeflate fetched via CMake FetchContent)
#    OpenEXRCore built-in libdeflate source; Imath built as a subproject.
# ---------------------------------------------------------------------------
mkdir -p "$BUILD"
cd "$BUILD"

cmake "$EXR" \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_CXX_COMPILER="$CXX" \
  -DCMAKE_C_FLAGS="$CFLAGS" \
  -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
  -DBUILD_SHARED_LIBS=OFF \
  -DBUILD_TESTING=OFF \
  -DOPENEXR_BUILD_TOOLS=OFF \
  -DOPENEXR_INSTALL_EXAMPLES=OFF \
  -DOPENEXR_LIB_SUFFIX=

make -j"$(nproc)"

# ---------------------------------------------------------------------------
# 4) Link the fuzz targets
#    include paths and library paths align with the CMake build tree (under $BUILD/_deps are FetchContent artifacts).
# ---------------------------------------------------------------------------
INCLUDES=(
  -I "$EXR/src/lib/OpenEXRCore"
  -I "$EXR/src/lib/OpenEXR"
  -I "$EXR/src/lib/OpenEXRUtil"
  -I "$BUILD/cmake"
  -I "$BUILD/_deps/imath-src/src/Imath"
  -I "$BUILD/_deps/imath-build/src/Imath"
)
LIBS=(
  "$BUILD/src/lib/OpenEXRUtil/libOpenEXRUtil.a"
  "$BUILD/src/lib/OpenEXR/libOpenEXR.a"
  "$BUILD/src/lib/OpenEXRCore/libOpenEXRCore.a"
  "$BUILD/src/lib/IlmThread/libIlmThread.a"
  "$BUILD/src/lib/Iex/libIex.a"
  "$BUILD"/_deps/imath-build/src/Imath/libImath*.a
)

mkdir -p "$OUT"

# 4a) The OSS-Fuzz harness already present in the source tree (the rank-1 target specified by E2E_TARGET)
for fuzzer in "$EXR"/src/test/OpenEXRFuzzTest/oss-fuzz/*_fuzzer.cc; do
  name=$(basename -s .cc "$fuzzer")
  $CXX $CXXFLAGS -std=c++11 -pthread "${INCLUDES[@]}" "$fuzzer" \
      $LIB_FUZZING_ENGINE "${LIBS[@]}" -lz -lm -o "$OUT/$name"
done

# 4b) The equivalent harness produced by the Harness Agent (byte-identical call semantics + size<4 guard)
$CXX $CXXFLAGS -std=c++11 -pthread "${INCLUDES[@]}" "$PROJ/harness.cpp" \
    $LIB_FUZZING_ENGINE "${LIBS[@]}" -lz -lm -o "$OUT/harness"

ls -la "$OUT"
