#!/bin/bash
# ============================================================================
# FontForge fuzz target build script (AFL++ backend)
#
# Target artifact: fontforge_readsplinefont_fuzzer
#   - compiled with afl-clang-fast / afl-clang-fast++ (AFL++ 4.34a)
#   - links /src/aflplusplus/libAFLDriver.a (the AFL driver provides main())
#   - ASAN + UBSAN
#   - when running fuzzing you must use /src/aflplusplus/afl-fuzz (version match)
#
# Build strategy:
#   1. apt install minimal dependencies: freetype / libxml2 / zlib / harfbuzz / pkg-config
#   2. build the FontForge static library libfontforge.a with CMake
#      (disables GUI/Python/native scripting and optional deps; HarfBuzz is kept because
#       fontforge/shapers/harfbuzz.cpp unconditionally includes <hb.h>, so it must be kept)
#   3. compile harness.c with afl-clang-fast, link with afl-clang-fast++
#      libfontforge.a + dependency libraries + libAFLDriver.a
# ============================================================================
set -euo pipefail

echo "================================================================"
echo "[*] configure the AFL++ toolchain (AFL++ 4.34a)"
echo "================================================================"
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

echo "[*] CC=$CC"
echo "[*] CXX=$CXX"
echo "[*] CFLAGS=$CFLAGS"
echo "[*] LIB_FUZZING_ENGINE=$LIB_FUZZING_ENGINE"
"$AFL_PATH/afl-fuzz" -h 2>&1 | head -1 || true

echo "================================================================"
echo "[*] install system build dependencies"
echo "================================================================"
apt-get update -qq 2>&1 | tail -2 || true
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    pkg-config libfreetype6-dev libxml2-dev zlib1g-dev libharfbuzz-dev 2>&1 | tail -5

echo "================================================================"
echo "[*] build the FontForge static library libfontforge.a with CMake"
echo "================================================================"
mkdir -p "$WORK/ffbuild"
cmake -S "$SRC" -B "$WORK/ffbuild" \
    -DCMAKE_C_COMPILER="$CC" \
    -DCMAKE_CXX_COMPILER="$CXX" \
    -DCMAKE_C_FLAGS="$CFLAGS" \
    -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
    -DBUILD_SHARED_LIBS=OFF \
    -DENABLE_GUI=OFF \
    -DENABLE_PYTHON_SCRIPTING=OFF \
    -DENABLE_PYTHON_EXTENSION=OFF \
    -DENABLE_NATIVE_SCRIPTING=OFF \
    -DENABLE_LIBSPIRO=OFF \
    -DENABLE_LIBREADLINE=OFF \
    -DENABLE_WOFF2=OFF \
    -DENABLE_LIBUNIBREAK=OFF \
    -DENABLE_HARFBUZZ=ON \
    -DENABLE_LIBGIF=OFF \
    -DENABLE_LIBJPEG=OFF \
    -DENABLE_LIBPNG=OFF \
    -DENABLE_LIBTIFF=OFF \
    -DENABLE_DOCS=OFF \
    -DBUILD_TESTING=OFF \
    -DENABLE_FONTFORGE_EXTRAS=OFF \
    -DENABLE_MAINTAINER_TOOLS=OFF \
    -DENABLE_SANITIZER=none \
    2>&1 | tail -30

echo "--- start building the fontforge library (make, multicore) ---"
cmake --build "$WORK/ffbuild" --target fontforge -j"$(nproc)" 2>&1 | tail -40

echo "================================================================"
echo "[*] compile and link the fuzz target"
echo "================================================================"
# 1) compile the harness object (C compiler)
"$CC" $CFLAGS -I"$SRC" -I"$SRC/inc" -I"$WORK/ffbuild/inc" \
    -c /work/harness.c -o "$WORK/harness.o" 2>&1 | tail -20

# 2) link (C++ linker: libfontforge.a contains C++ objects sfd.cpp/python.cpp etc.)
echo "--- link ---"
"$CXX" $CXXFLAGS \
    "$WORK/harness.o" \
    "$WORK/ffbuild/lib/libfontforge.a" \
    -Wl,--start-group \
    -lfreetype -lxml2 -lz -lharfbuzz -lm -lpthread -ldl \
    -Wl,--end-group \
    "$LIB_FUZZING_ENGINE" \
    -o "$OUT/fontforge_readsplinefont_fuzzer" 2>&1 | tail -40

echo "================================================================"
echo "[*] verify artifacts"
echo "================================================================"
ls -la "$OUT/"
echo "--- version info ---"
"$AFL_PATH/afl-fuzz" -h 2>&1 | head -1 || true
"$OUT/fontforge_readsplinefont_fuzzer" -h 2>&1 | head -3 || true

echo "[*] build complete: $OUT/fontforge_readsplinefont_fuzzer"
