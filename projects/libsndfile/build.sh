#!/bin/bash
# ============================================================
# libsndfile OSS-Fuzz build script — AFL++ backend
#
# Goal: use AFL++ 4.34a (afl-clang-fast / afl-clang-fast++)
#       compile libsndfile static library + fuzz harness, link libAFLDriver.a
#       sanitizer: address + undefined
#
# Artifact:
#   $OUT/libsndfile_sndfile_fuzzer_afl   (official OSS-Fuzz harness)
#   $OUT/libsndfile_sf_open_virtual_fuzzer (enhanced harness.cpp)
# ============================================================
set -euo pipefail

# ---------- AFL++ toolchain ----------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# By default, AFL++ uses -fsanitize-trap=undefined when AFL_USE_UBSAN=1 (SIGILL, no report).
# Enable verbose so UBSAN prints runtime error + stack (still aborts with -fno-sanitize-recover=all).
export AFL_UBSAN_VERBOSE=1

# ---------- sanitizer compile flags ----------
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"

# ---------- OSS-Fuzz directory conventions ----------
export SRC=/src
export WORK=/work
export OUT=/out
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a
export MAKEFLAGS="-j$(nproc)"

echo "=================================================="
echo "AFL++ build environment"
echo "  CC : $CC"
echo "  CXX: $CXX"
echo "  AFL_PATH: $AFL_PATH"
echo "  LIB_FUZZING_ENGINE: $LIB_FUZZING_ENGINE"
echo "  CFLAGS: $CFLAGS"
echo "  AFL version: $(grep '#define VERSION' $AFL_PATH/include/config.h | head -1)"
echo "=================================================="

# ---------- dependency tools (autotools) ----------
if ! command -v autoreconf >/dev/null 2>&1; then
  echo "[*] installing autotools ..."
  apt-get update -qq
  apt-get install -y -qq autoconf autogen automake libtool pkg-config >/dev/null
fi

# ---------- build libsndfile ----------
cd $SRC/libsndfile

echo "[*] cleaning previous build artifacts ..."
make distclean >/dev/null 2>&1 || true

echo "[*] running autogen.sh ..."
sh ./autogen.sh

echo "[*] configuring (--disable-shared --enable-ossfuzzers) ..."
./configure --disable-shared --enable-ossfuzzers

echo "[*] building library ..."
make V=1

# ---------- official OSS-Fuzz harness (Makefile already generated) ----------
echo "[*] building official ossfuzz/sndfile_fuzzer ..."
make V=1 ossfuzz/sndfile_fuzzer || {
  echo "[!] official ossfuzz target failed (likely -static link issue); will build only the enhanced harness"
}

if [ -f ossfuzz/sndfile_fuzzer ]; then
  cp ossfuzz/sndfile_fuzzer $OUT/libsndfile_sndfile_fuzzer_afl
  echo "[+] official fuzzer -> $OUT/libsndfile_sndfile_fuzzer_afl"
fi

# ---------- enhanced harness.cpp ----------
echo "[*] building enhanced harness (harness.cpp) ..."
cp $OUT/harness.cpp $SRC/harness.cpp

$CXX $CXXFLAGS -I$SRC/libsndfile/include \
    $SRC/harness.cpp \
    $SRC/libsndfile/src/.libs/libsndfile.a \
    $LIB_FUZZING_ENGINE \
    -lm \
    -o $OUT/libsndfile_sf_open_virtual_fuzzer

echo "[+] enhanced fuzzer -> $OUT/libsndfile_sf_open_virtual_fuzzer"

# ---------- summary ----------
echo "=================================================="
echo "BUILD OUTPUT ($OUT):"
ls -la $OUT/
echo "=================================================="
