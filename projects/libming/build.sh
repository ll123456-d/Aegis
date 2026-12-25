#!/bin/bash
# =====================================================================
# oss-fuzz-build.sh -- libming 0.4.9-dev + AFL++ 4.34a
#
# Backend   : AFL++ (afl-clang-fast / afl-clang-fast++ + libAFLDriver.a)
# Sanitizers: ASAN + UBSAN (AFL_USE_ASAN=1)
# Target    : ming_swf_parser_fuzzer  (SWF parser; newSWFPrebuiltClip_fromInput)
#
# CRITICAL VERSION MATCH:
#   The fuzz target binary produced here is instrumented by AFL++ 4.34a
#   (afl-clang-fast) and linked against /src/aflplusplus/libAFLDriver.a.
#   The Fuzz Agent must drive it with the same-version
#   /src/aflplusplus/afl-fuzz, otherwise you get an instrumentation mismatch.
#
# Source root: /src/work (libming git checkout)
#   harness.c        -- LLVMFuzzerTestOneInput entry
#   src/fromswf.c    -- rect()/getbits()/readc() SWF header parsing
# =====================================================================
set -euo pipefail

# ---------- AFL++ toolchain (version-matched 4.34a) ----------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# ---------- Sanitizers ----------
export CFLAGS="-O1 -fno-omit-frame-pointer -gline-tables-only -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION -fsanitize=address,undefined"
export CXXFLAGS="$CFLAGS"
export AFL_USE_ASAN=1

# AFL driver (provides main(); reads one input file from argv[1])
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

SRC=/src/work
OUT=${OUT:-/out}
WORK=${WORK:-/work}
JOBS=$(nproc)

# ---------- Build dependencies ----------
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends     bison flex autoconf automake libtool pkg-config     zlib1g-dev libpng-dev libgif-dev

# ---------- Build libming (static) ----------
cd "$SRC"
./autogen.sh
./configure --disable-cpp --disable-freetype --disable-shared --enable-static
make -C src -j"$JOBS"
test -f src/.libs/libming.a
echo '[*] libming.a built OK'

# ---------- Compile harness.c ----------
$CC $CFLAGS -I"$SRC/src" -c "$SRC/harness.c" -o "$WORK/harness.o"

# ---------- Link fuzz target ----------
# C++ linker: libming.a carries C++ objects (blocks/*.cpp)
$CXX $CXXFLAGS -Wl,--allow-multiple-definition     "$WORK/harness.o" "$SRC/src/.libs/libming.a" "$LIB_FUZZING_ENGINE"     -Wl,-Bstatic -lgif -lpng -lz -Wl,-Bdynamic -lm     -o "$OUT/ming_swf_parser_fuzzer"

echo '[*] build complete'
ls -la "$OUT"
