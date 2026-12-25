#!/bin/bash
###############################################################################
# oss-fuzz-build.sh — Bento4 (rank-1 target: AP4_File::AP4_File)
#
# AFL++ instrumentation: afl-clang-fast++ + libAFLDriver.a + ASAN + UBSAN.
#
# Builds a static Bento4 library from $SRC/Source/C++ (self-contained project,
# no external deps) and links the rank-1 libFuzzer-style harness
# (harness.c -> LLVMFuzzerTestOneInput) against /src/aflplusplus/libAFLDriver.a
# (which provides main()).
#
# CRITICAL VERSION MATCH: the output binary is instrumented by AFL++ 4.34a
# (/src/aflplusplus). It MUST be executed with /src/aflplusplus/afl-fuzz so the
# Fuzz Agent uses the same driver version that instrumented the binary.
#
# NOTE: harness.c is a C++ file despite its .c extension (task contract); it is
# compiled with $CXX (afl-clang-fast++) and forced to C++ via -x c++.
###############################################################################
set -euo pipefail

# ---- AFL++ 4.34a toolchain --------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export AFL_NO_UI=1
export AFL_NO_AFFINITY=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# ---- Sanitizer flags (append to OSS-Fuzz base CFLAGS/CXXFLAGS) --------------
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"

# NOTE: the source tree is mounted at /src/bento4 (NOT /src) so that the
# base-builder's prebuilt fuzzing toolchains under /src (aflplusplus, libfuzzer,
# honggfuzz) are not shadowed by the project mount.
SRC=/src/bento4
OUT=/out
WORK=/work
B4=$SRC/Source/C++
INCS="-I$B4/Core -I$B4/Codecs -I$B4/Crypto -I$B4/MetaData"
STD=-std=c++11

echo "[bento4] CC  = $CC"
echo "[bento4] CXX = $CXX"
echo "[bento4] compiler version: $($CXX --version 2>/dev/null | head -1)"
echo "[bento4] AFL fuzz driver: $LIB_FUZZING_ENGINE"
echo "[bento4] afl-fuzz version: $(/src/aflplusplus/afl-fuzz --version 2>&1 | head -1)"

# ---- 1. Build Bento4 static library (bounded parallelism) -------------------
LIBDIR=$WORK/bento4_lib
rm -rf "$LIBDIR"
mkdir -p "$LIBDIR"
cd "$LIBDIR"

SOURCES=""
for d in Core Codecs Crypto MetaData; do
  for f in "$B4"/$d/*.cpp; do
    SOURCES="$SOURCES $f"
  done
done
for f in "$B4"/System/StdC/*.cpp; do
  SOURCES="$SOURCES $f"
done
SOURCES="$SOURCES $B4/System/Posix/Ap4PosixRandom.cpp"

NTOTAL=$(echo $SOURCES | wc -w)
echo "[bento4] compiling $NTOTAL library translation units"

compile_one() {
  local f="$1"
  local o="$LIBDIR/$(basename "${f%.cpp}").o"
  "$CXX" $CXXFLAGS $STD -c "$f" -o "$o" $INCS
}

jobs=$(nproc)
[ "$jobs" -gt 8 ] && jobs=8   # cap to avoid OOM under ASAN
for f in $SOURCES; do
  compile_one "$f" &
  while [ "$(jobs -r | wc -l)" -ge "$jobs" ]; do
    wait -n
  done
done
wait

nobj=$(ls *.o | wc -l)
echo "[bento4] library objects built: $nobj / $NTOTAL"
if [ "$nobj" -ne "$NTOTAL" ]; then
  echo "[bento4] ERROR: expected $NTOTAL objects, got $nobj" >&2
  exit 1
fi
ar rcs "$WORK/libbento4.a" *.o

# ---- 2. Build the rank-1 fuzz target ----------------------------------------
HARNESS=$SRC/harness.c
NAME=bento4_ap4_file_fuzzer
HOBJ=$WORK/harness.o

echo "[bento4] building fuzz target: $NAME (harness: harness.c, rank-1 AP4_File::AP4_File)"
# harness.c is C++ source with a .c name: force C++ language mode.
"$CXX" $CXXFLAGS $STD -x c++ -c "$HARNESS" -o "$HOBJ" $INCS

"$CXX" $CXXFLAGS \
    "$HOBJ" \
    -Wl,--start-group \
    "$WORK/libbento4.a" \
    "$LIB_FUZZING_ENGINE" \
    -Wl,--end-group \
    -lpthread -ldl \
    -o "$OUT/$NAME"

echo "[bento4] OK: $OUT/$NAME"
echo "[bento4] all fuzz targets built. Output directory:"
ls -la "$OUT/"
