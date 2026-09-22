#!/bin/bash
# =============================================================================
#  harfbuzz 2.0.1 (arvo-11033) —— AFL++ build script (runs inside the base-builder container)
#
#  Backend: AFL++ 4.34a (/src/aflplusplus, bundled with the image, matches the container's clang 22)
#    Compilers: afl-clang-fast / afl-clang-fast++
#    Driver : /src/aflplusplus/libAFLDriver.a (provides main(), calls
#            LLVMFuzzerInitialize / LLVMFuzzerTestOneInput)
#    Sanitizers: ASAN + UBSAN (-fsanitize=address,undefined -fno-sanitize-recover=all)
#
#  fuzz target: hb-shape-fuzzer (rank-1, E2E_TARGET.txt)
#   harness source: $SRC/harness.c — statement-by-statement reuse of upstream test/fuzzing/hb-shape-fuzzer.cc
#    Vulnerability: OSS-Fuzz issue 11033 —— AAT kerx subtable sanitize missing c->check_struct(this)
#          -> get_kerning out-of-bounds read (src/hb-aat-layout-kerx-table.hh Format0/Format2)
#
#  How to run (Fuzz Agent must use the same driver version):
#    /src/aflplusplus/afl-fuzz -i <seeds> -o <out> -m none -- $OUT/hb-shape-fuzzer
#
#  Call example:
#    docker run --rm \
#      -v /root/cge2e/work/arvo_11033/src/harfbuzz:/src/harfbuzz \
#      -v <workspace>/harness.c:/src/harness.c \
#      -v <workspace>/oss-fuzz-build.sh:/src/oss-fuzz-build.sh \
#      -v <workspace>/build:/out -v /tmp/hbwork:/work \
#      -e OUT=/out -e WORK=/work \
#      gcr.io/oss-fuzz-base/base-builder:latest /bin/bash /src/oss-fuzz-build.sh
# =============================================================================

# When invoked as `/bin/bash <script>` the shebang arguments do not take effect, so set -e must be explicit
set -eux

# ------------------------- 0. environment variables --------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export AFL_QUIET=1

# OSS-Fuzz default value fallback (CFLAGS may be empty when running docker directly)
: "${CFLAGS:=-O1 -fno-omit-frame-pointer -gline-tables-only -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION}"
: "${CXXFLAGS:=$CFLAGS}"

export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"

: "${SRC:=/src}"
: "${OUT:=/out}"
: "${WORK:=/work}"
mkdir -p "$OUT" "$WORK"

export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a
if [ ! -f "$LIB_FUZZING_ENGINE" ]; then
  echo "FATAL: $LIB_FUZZING_ENGINE does not exist —— AFL++ driver missing" >&2
  exit 1
fi

HB_SRC="$SRC/harfbuzz"
HB_BUILD="$WORK/hbbuild"

# ------------------------- 1. Build libharfbuzz.a (AFL++ instrumentation) ----------------
# harfbuzz is a C++ library based on template headers: all .cc files must be compiled with afl-clang-fast++,
# otherwise code inside the library is uninstrumented (coverage missing).
rm -rf "$HB_BUILD"
cmake -S "$HB_SRC" -B "$HB_BUILD" \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DBUILD_SHARED_LIBS=OFF \
  -DHB_BUILD_UTILS=OFF \
  -DHB_HAVE_FREETYPE=OFF \
  -DHB_HAVE_GLIB=OFF \
  -DHB_HAVE_ICU=OFF \
  -DHB_HAVE_GRAPHITE2=OFF \
  -DHB_HAVE_GOBJECT=OFF \
  -DHB_HAVE_INTROSPECTION=OFF \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_CXX_COMPILER="$CXX" \
  -DCMAKE_C_FLAGS="$CFLAGS" \
  -DCMAKE_CXX_FLAGS="$CXXFLAGS"

cmake --build "$HB_BUILD" --target harfbuzz -j"$(nproc)"

LIBHB="$(find "$HB_BUILD" -name 'libharfbuzz*.a' | head -1)"
if [ -z "$LIBHB" ]; then
  echo "FATAL: libharfbuzz*.a not found" >&2
  find "$HB_BUILD" -maxdepth 3 | head -50 >&2
  exit 1
fi
echo "libharfbuzz: $LIBHB"

# ------------------------- 2. compile and link fuzz targets ------------------------
# harness.c is written to be both C/C++ compatible; libharfbuzz is C++, so it is compiled with afl-clang-fast++
# (clang++ treats .c as C++; explicit -x c++ to disambiguate).
build_fuzzer () {
  local name="$1" src="$2"
  "$CXX" $CXXFLAGS -x c++ \
    -I"$HB_SRC/src" \
    "$src" -x none \
    -o "$OUT/$name" \
    "$LIB_FUZZING_ENGINE" \
    "$LIBHB" \
    -lpthread -lm
}

build_fuzzer hb-shape-fuzzer "$SRC/harness.c"

# ------------------------- 3. verify artifacts --------------------------------------
test -x "$OUT/hb-shape-fuzzer" || { echo "FATAL: $OUT/hb-shape-fuzzer missing" >&2; exit 1; }

echo "=== AFL++ instrumentation symbol verification ==="
strings "$OUT/hb-shape-fuzzer" | grep -c "__afl_area_ptr" || true
echo "=== Artifact list ==="
ls -la "$OUT"
echo "BUILD_SUCCESS"
