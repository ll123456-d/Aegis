#!/bin/bash
# ============================================================================
# Cap'n Proto (v2 / KJ) multi-target fuzz harness — AFL++ build script
# ============================================================================
# Toolchain：afl-clang-fast / afl-clang-fast++（AFL++ 4.34a）+ libAFLDriver.a
# sanitizer：ASAN + UBSAN（AFL_USE_ASAN / AFL_USE_UBSAN + -fsanitize=address,undefined）
#
# Version matching (important): binary is instrumented by AFL++ 4.34a; the same version must be used at runtime.
#   /src/aflplusplus/afl-fuzz driver; other versions of afl-fuzz cannot be used.
# ============================================================================
set -euo pipefail

# ----------------------------------------------------------------------------
# 1. AFL++ toolchain environment
# ----------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# standard OSS-Fuzz base flags + ASAN/UBSAN (afl-clang-fast detects existing -fsanitize=address
# No duplicate injection；AFL_USE_ASAN/UBSAN also ensures the link stage brings in runtime）。
export CFLAGS="${CFLAGS:--O1 -fno-omit-frame-pointer -gline-tables-only -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION} -fsanitize=address,undefined -fno-sanitize-recover=all"
# The container's libstdc++ v11 lacks the C++23 <print> header; capnp's CMake uses <print> to detect C++23,
# Therefore C++ compilation/linking all go through libc++.
export CXXFLAGS="$CFLAGS -stdlib=libc++"

SRC_PROJECT="${SRC_PROJECT:-/src/workspace}"
WORK="${WORK:-/work}"
OUT="${OUT:-/out}"

echo "[env] CC=$CC"
echo "[env] CXX=$CXX"
echo "[env] LIB_FUZZING_ENGINE=$LIB_FUZZING_ENGINE"
echo "[env] CFLAGS=$CFLAGS"
echo "[env] CXXFLAGS=$CXXFLAGS"

# ----------------------------------------------------------------------------
# 2. CMake builds a static library (all source files instrumented with afl-clang-fast++)
#    Source tree has pre-generated *.capnp.c++ / *.capnp.h; no capnpc toolchain needed.
# ----------------------------------------------------------------------------
echo "[build] CMake configure (AFL++ + libc++)..."
cmake -S "$SRC_PROJECT/c++" -B "$WORK/aflbuild" \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DBUILD_TESTING=OFF \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_CXX_COMPILER="$CXX" \
  -DCMAKE_C_FLAGS="$CFLAGS" \
  -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
  -DCMAKE_EXE_LINKER_FLAGS="-stdlib=libc++" \
  -DCMAKE_SHARED_LINKER_FLAGS="-stdlib=libc++" \
  -DBUILD_SHARED_LIBS=OFF

echo "[build] Building libraries (capnp-json, kj-http)..."
cmake --build "$WORK/aflbuild" -j"$(nproc)" --target capnp-json kj-http

# ----------------------------------------------------------------------------
# 3. compile fuzz harness
# ----------------------------------------------------------------------------
echo "[build] Compiling harness.cpp ..."
cp "$WORK/harness.cpp" "$SRC_PROJECT/harness.cpp"
"$CXX" $CXXFLAGS -std=gnu++23 \
  -I"$SRC_PROJECT/c++/src" \
  -I"$WORK/aflbuild/src/capnp" \
  -c "$SRC_PROJECT/harness.cpp" -o "$WORK/harness_afl.o"

# ----------------------------------------------------------------------------
# 4. Link fuzz target (libAFLDriver.a provides main(), reads input from stdin/@@)
# ----------------------------------------------------------------------------
echo "[build] Linking fuzz target..."
mkdir -p "$OUT"
"$CXX" $CXXFLAGS \
  "$WORK/harness_afl.o" \
  "$WORK/aflbuild/src/capnp/libcapnp-json.a" \
  "$WORK/aflbuild/src/capnp/libcapnp.a" \
  "$WORK/aflbuild/src/kj/libkj-http.a" \
  "$WORK/aflbuild/src/kj/libkj-async.a" \
  "$WORK/aflbuild/src/kj/libkj.a" \
  "$LIB_FUZZING_ENGINE" \
  -Wl,--start-group -lpthread -ldl -lm -Wl,--end-group \
  -o "$OUT/capnp_multitarget_fuzzer"

# ----------------------------------------------------------------------------
# 5. Seed corpus (one minimal valid seed for each of 5 selector types, for afl-fuzz initial queue)
# ----------------------------------------------------------------------------
mkdir -p "$OUT/seed_corpus"
printf '\x00\x00\x00\x00\x00'                            > "$OUT/seed_corpus/flat_empty"
printf '\x01\x00\x00\x00\x00\x00'                        > "$OUT/seed_corpus/packed_empty"
printf '\x02{}\x00'                                      > "$OUT/seed_corpus/json_empty_obj"
printf '\x03GET / HTTP/1.1\r\nHost: x\r\n\r\n'           > "$OUT/seed_corpus/http_get"
printf '\x04https://example.com/path?q=1'                > "$OUT/seed_corpus/url_example"

echo "[build] DONE. Output binaries:"
ls -la "$OUT"
file "$OUT/capnp_multitarget_fuzzer"
