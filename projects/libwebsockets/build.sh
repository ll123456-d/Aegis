#!/bin/bash
#
# oss-fuzz-build.sh -- libwebsockets fuzz target (lejp_parse)
# Backend: AFL++  (afl-clang-fast / afl-clang-fast++ + libAFLDriver.a + ASAN + UBSAN)
#
# Runtime environment: gcr.io/oss-fuzz-base/base-builder:latest
#   - The source directory is mounted at  /src/lws
#   - harness.c is located at  /taskws/lejp_harness.c
#   - Output directory $OUT (default /out)
#
# Description: The container ships AFL++ 4.34a at /src/aflplusplus (including afl-clang-fast, afl-fuzz,
# libAFLDriver.a). libwebsockets has no existing OSS-Fuzz integration; this project builds it with cmake via
# AFL++-instrumented static library libwebsockets.a, then linked with libAFLDriver against an official-style lejp harness.
# Note: lejp_parse is the same entry point as the official fuzz/fuzz-lejp (there is an INT_MAX guard where the int len is narrowed).
#
set -euo pipefail

# ---------------------------------------------------------------------------
# AFL++ toolchain (mandatory user requirement)
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH="$AFL_PATH:$PATH"
export CC="$AFL_PATH/afl-clang-fast"
export CXX="$AFL_PATH/afl-clang-fast++"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export LIB_FUZZING_ENGINE="$AFL_PATH/libAFLDriver.a"   # AFL driver provides main()

# ---------------------------------------------------------------------------
# Directory
# NOTE: OSS-Fuzz base-builder already presets SRC=/src WORK=/work OUT=/out.
# Cannot use $SRC to install sources (would collide); sources are fixed-mounted at /src/lws, use a separate variable LWS_SRC.
# ---------------------------------------------------------------------------
LWS_SRC="${LWS_SRC:-/src/lws}"
OUT="${OUT:-/out}"
WORK="${WORK:-/work}"
BUILD="$WORK/build"
HARNESS_SRC="${HARNESS_SRC:-/taskws/lejp_harness.c}"
mkdir -p "$OUT" "$WORK"

echo "==> AFL++ toolchain: $CC / $CXX"
echo "==> LIB_FUZZING_ENGINE=$LIB_FUZZING_ENGINE"
echo "==> CFLAGS=$CFLAGS"

# ---------------------------------------------------------------------------
# 1) cmake configure: AFL++-instrumented static libwebsockets
#    LWS_WITH_FUZZERS must be OFF (its cmake macro hardcodes -fsanitize=fuzzer, which is libFuzzer)
#    SSL/ZLIB disabled: container has no zlib; lejp_parse is a pure parser and doesn't need TLS/gzip.
# ---------------------------------------------------------------------------
echo "==> [1/4] cmake configure"
cmake -S "$LWS_SRC" -B "$BUILD" -DCMAKE_BUILD_TYPE=RelWithDebInfo \
	-DCMAKE_C_COMPILER="$CC" \
	-DCMAKE_CXX_COMPILER="$CXX" \
	-DCMAKE_C_FLAGS="$CFLAGS" \
	-DCMAKE_CXX_FLAGS="$CXXFLAGS" \
	-DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined" \
	-DLWS_WITH_SHARED=OFF \
	-DLWS_WITH_STATIC=ON \
	-DLWS_WITHOUT_TESTAPPS=ON \
	-DLWS_WITH_MINIMAL_EXAMPLES=OFF \
	-DLWS_WITHOUT_TEST_SERVER=ON \
	-DLWS_WITHOUT_TEST_CLIENT=ON \
	-DLWS_WITH_SSL=OFF \
	-DLWS_WITH_ZLIB=OFF \
	-DLWS_WITH_HTTP2=OFF \
	-DLWS_WITH_HTTP3=OFF \
	-DLWS_WITH_CBOR=OFF \
	-DLWS_WITH_UPNG=OFF \
	-DLWS_WITH_GZINFLATE=OFF \
	-DLWS_WITH_FUZZERS=OFF

echo "==> [2/4] build libwebsockets.a"
cmake --build "$BUILD" --parallel 4

echo "==> [3/4] locate static archive + generated headers"
LWS_LIB=$(find "$BUILD" -name 'libwebsockets.a' -o -name 'liblws*.a' | head -1)
if [ -z "$LWS_LIB" ]; then
	echo "ERROR: libwebsockets static archive not found under $BUILD"
	find "$BUILD" -name '*.a' | head
	exit 1
fi
echo "  archive: $LWS_LIB"
test -f "$BUILD/include/lws_config.h" || { echo "ERROR: build/include/lws_config.h missing"; exit 1; }

# ---------------------------------------------------------------------------
# 4) Compile the harness + link (use CXX for linking to pull in libAFLDriver's C++ runtime)
#    libwebsockets.a and libAFLDriver.a placed together in --start-group to resolve symbol cycles.
# ---------------------------------------------------------------------------
echo "==> [4/4] compile + link fuzz target"
cp "$HARNESS_SRC" "$WORK/lejp_harness.c"
"$CC" $CFLAGS -I"$BUILD/include" -I"$LWS_SRC/include" -c "$WORK/lejp_harness.c" -o "$WORK/lejp_harness.o"
"$CXX" $CFLAGS "$WORK/lejp_harness.o" \
	-Wl,--start-group "$LWS_LIB" "$LIB_FUZZING_ENGINE" -Wl,--end-group \
	-lm -lpthread -ldl -o "$OUT/fuzz-lejp"

echo "==> done, output:"
ls -la "$OUT"
