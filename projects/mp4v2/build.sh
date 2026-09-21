#!/bin/bash -eu
# <system> OSS-Fuzz build script for mp4v2 (TechSmith fork) -- AFL++ backend
#
# Artifact:
#     $OUT/mp4v2_read_fuzzer                 (AFL++ instrumented + ASAN/UBSAN)
#     $OUT/mp4v2_read_fuzzer_seeds/          (seed input directory, used directly by afl-fuzz)
#
# Toolchain (CRITICAL VERSION MATCH -- Fuzz Agent must run with the same AFL++ 4.34a):
#     compiler : /src/aflplusplus/afl-clang-fast   (AFL++ 4.34a, LLVM mode)
#     linker   : /src/aflplusplus/afl-clang-fast++ (AFL++ 4.34a)
#     driver   : /src/aflplusplus/libAFLDriver.a   (persistent loop providing main())
#     runner   : /src/aflplusplus/afl-fuzz         (afl-fuzz 4.34a)
#     sanitizers: ASAN + UBSAN, -fno-sanitize-recover=all (abort on first violation)

# --- 1. AFL++ toolchain ------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

FUZZER=mp4v2_read_fuzzer
PROJ=/src/workspace
BUILD=$WORK/mp4v2_build
LOG="$WORK/build_log"

mkdir -p "$OUT" "$WORK"
echo "[+] AFL++ toolchain: $("$CC" -hh 2>&1 | head -1)"
echo "[+] AFL++ runner   : /src/aflplusplus/afl-fuzz 4.34a (version-matched with afl-clang-fast)"

# --- 2. Build the mp4v2 static library with AFL++ instrumentation ------------
rm -rf "$BUILD" "$LOG"
mkdir -p "$BUILD" "$LOG"
cd "$BUILD"

echo "[+] cmake configure (static, AFL++/ASAN/UBSAN)"
cmake -DMP4V2_BUILD_SHARED=OFF \
      -DCMAKE_C_COMPILER="$CC" \
      -DCMAKE_CXX_COMPILER="$CXX" \
      -DCMAKE_C_FLAGS="$CFLAGS" \
      -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
      "$PROJ" > "$LOG/cmake_config.log" 2>&1 || {
        echo "[-] cmake configure failed (tail):" >&2
        tail -40 "$LOG/cmake_config.log" >&2
        exit 1
      }

echo "[+] make mp4v2 (static library)"
make -j"$(nproc)" mp4v2 > "$LOG/make.log" 2>&1 || {
  echo "[-] mp4v2 library build failed (tail of make.log):" >&2
  tail -60 "$LOG/make.log" >&2
  exit 1
}

MP4V2_A=$(find "$BUILD" -name 'libmp4v2.a' | head -n1)
if [ -z "$MP4V2_A" ]; then
  echo "[-] libmp4v2.a not found in $BUILD" >&2
  exit 1
fi
echo "[+] mp4v2 static library: $MP4V2_A"

# --- 3. Compile + link the fuzz harness ---------------------------------------
# harness.c is C++ style (the '= nullptr' default argument in mp4v2 header file.h:336 fails in pure C
# incompatible below), must be compiled with afl-clang-fast++. Link libAFLDriver.a to provide main().
echo "[+] building $OUT/$FUZZER"
"$CXX" $CXXFLAGS -std=c++11 -DMP4V2_USE_STATIC_LIB \
    -I"$PROJ/include" \
    "$PROJ/harness.c" \
    "$MP4V2_A" \
    "$LIB_FUZZING_ENGINE" \
    -lpthread \
    -o "$OUT/$FUZZER" > "$LOG/harness_build.log" 2>&1 || {
      echo "[-] harness link failed (tail of harness_build.log):" >&2
      tail -60 "$LOG/harness_build.log" >&2
      exit 1
    }

echo "[+] done: $OUT/$FUZZER"
ls -la "$OUT/$FUZZER"
file "$OUT/$FUZZER" 2>/dev/null || true

# --- 4. Seed corpus (for Fuzz Agent to use directly as afl-fuzz -i input directory) --------------
if [ -d "$PROJ/seeds" ] && ls "$PROJ"/seeds/* >/dev/null 2>&1; then
  mkdir -p "$OUT/${FUZZER}_seeds"
  cp "$PROJ"/seeds/* "$OUT/${FUZZER}_seeds/"
  echo "[+] seed corpus: $OUT/${FUZZER}_seeds ($(ls "$OUT/${FUZZER}_seeds" | wc -l) files)"
fi

echo "[+] build SUCCESS"
