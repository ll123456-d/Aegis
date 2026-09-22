#!/bin/bash
# oss-fuzz-build.sh -- json-c tokener_parse_ex_fuzzer, AFL++ backend
#
# Target: json_tokener_parse_ex (json_tokener.c:800 global out-of-bounds read)
# harness: /work/harness.c (LLVMFuzzerTestOneInput)
# Backend: AFL++ 4.34a (afl-clang-fast + /src/aflplusplus/libAFLDriver.a)
#
# Mount convention (to avoid shadowing the pre-installed /src/aflplusplus in the image):
#   /src/arvo  <- host source directory (contains json-c/ and tokener_parse_ex_fuzzer.cc)
#   /work      <- task workspace (harness.c, oss-fuzz-build.sh, build/ output)
set -euxo pipefail

export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

JSRC=/src/arvo/json-c
WS=/work
# Note: the base-builder image pre-sets OUT=/out (inside the container), which is lost after the container --rm;
# Here force output to the mounted workspace /work/build, so artifacts can be transferred back to the host.
OUT=$WS/build
BUILD=$WS/jc-build
mkdir -p "$OUT" "$BUILD"

# ---- 0. Precheck ----
test -x "$CC" || { echo "FATAL: $CC does not exist"; exit 1; }
test -f "$LIB_FUZZING_ENGINE" || { echo "FATAL: $LIB_FUZZING_ENGINE does not exist"; exit 1; }
test -f "$WS/harness.c" || { echo "FATAL: $WS/harness.c does not exist"; exit 1; }
"$CC" --version | head -1

# ---- 1. Compile json-c static library with AFL++ instrumentation ----
cmake -S "$JSRC" -B "$BUILD" \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_C_FLAGS="$CFLAGS" \
  -DBUILD_SHARED_LIBS=OFF \
  -DBUILD_STATIC_LIBS=OFF \
  -DBUILD_TESTING=OFF \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DDISABLE_WERROR=ON
make -C "$BUILD" -j"$(nproc)"

STATIC_LIB="$BUILD/libjson-c.a"
test -f "$STATIC_LIB" || { echo "FATAL: libjson-c.a was not generated"; exit 1; }

# ---- 2. Compile and link the fuzz target ----
# LIB_FUZZING_ENGINE provides main(); harness.c provides LLVMFuzzerTestOneInput
"$CC" $CFLAGS \
  -I"$JSRC" -I"$BUILD" \
  "$WS/harness.c" \
  "$LIB_FUZZING_ENGINE" \
  "$STATIC_LIB" \
  -o "$OUT/tokener_parse_ex_fuzzer" \
  -lm

# ---- 3. dictionary / artifact validation ----
if [ -f /src/arvo/tokener_parse_ex_fuzzer.dict ]; then
  cp /src/arvo/tokener_parse_ex_fuzzer.dict "$OUT/tokener_parse_ex_fuzzer.dict"
fi
ls -la "$OUT"
echo "BUILD_OK"
