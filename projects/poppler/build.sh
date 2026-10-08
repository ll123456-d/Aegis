#!/bin/bash -eu
# oss-fuzz-build.sh - Poppler (21.07.0) PDF parsing library AFL++ instrumentation build script
#
# Backend: AFL++ 4.34a
#   - Compiler:   /src/aflplusplus/afl-clang-fast (C), /src/aflplusplus/afl-clang-fast++ (C++)
#   - driver:     /src/aflplusplus/libAFLDriver.a (provides main(), defined in AFL++ source code utils/aflpp_driver)
#   - Run side:   must use /src/aflplusplus/afl-fuzz (exactly matching instrumentation version 4.34a)
#   - sanitizer: ASAN + UBSAN (AFL_USE_ASAN=1 AFL_USE_UBSAN=1)
#
# Directory conventions (inside OSS-Fuzz base-builder container):
#   $SRC=/src/poppler-src   source code (repo_poppler/ main project, freetype2/ bundled dependency)
#   $WORK=/work              temporary build artifacts
#   $OUT=/out               fuzz binary output

# Explicitly enable errexit (the script may be invoked as /bin/bash script, so the -e in the shebang is not effective)
set -euo pipefail

# ---------------- AFL++ environment ----------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# standard OSS-Fuzz base flags + ASAN/UBSAN.
# Note: base-builder presets CXXFLAGS with -stdlib=libc++, while poppler's cpp bindings
# (ustring : std::basic_string<unsigned short>) depends on std::char_traits<unsigned short>,
# libc++ does not provide this specialization，must uniformly switch to libstdc++，otherwise cpp binding compilation fails。
BASE_FLAGS="-O1 -fno-omit-frame-pointer -gline-tables-only -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION"
export CFLAGS="${CFLAGS:-$BASE_FLAGS}"
export CXXFLAGS="${CXXFLAGS:-$BASE_FLAGS}"
# Remove libc++ (if present), uniformly use libstdc++
export CFLAGS="${CFLAGS//-stdlib=libc++/}"
export CXXFLAGS="${CXXFLAGS//-stdlib=libc++/}"
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -stdlib=libstdc++ -fsanitize=address,undefined -fno-sanitize-recover=all"

# Dependency library FreeType: ASAN only, UBSAN not enabled.
# Reason: FT_Add_Module (FT_Init_FreeType module initialization) has benign undefined behavior,
# Under -fno-sanitize-recover=all, UBSAN compiles it to a ud1 trap instruction -> SIGILL,
# Initializing the font engine on every render crashes, inevitably interrupting the fuzz main loop. Benign UB in dependent libraries is noise,
# Target library poppler keeps full UBSAN to catch real bugs.
FREETYPE_CFLAGS="${CFLAGS//-fsanitize=address,undefined/-fsanitize=address}"
FREETYPE_CXXFLAGS="${CXXFLAGS//-fsanitize=address,undefined/-fsanitize=address}"

SRC=/src/poppler-src
WORK=/work
OUT=/out
PREFIX=$WORK/install
JOBS=$(nproc)
mkdir -p "$PREFIX"

echo "=============================================="
echo "[env] CC=$CC"
echo "[env] CXX=$CXX"
echo "[env] CFLAGS=$CFLAGS"
echo "[env] CXXFLAGS=$CXXFLAGS"
echo "[env] LIB_FUZZING_ENGINE=$LIB_FUZZING_ENGINE"
echo "[freetype] FREETYPE_CFLAGS=$FREETYPE_CFLAGS"
echo "=============================================="

# ---------------- System dependencies (apt, Ubuntu 20.04) ----------------
export DEBIAN_FRONTEND=noninteractive
if ! command -v cmake >/dev/null 2>&1; then
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends cmake >/dev/null
fi
# Ensure library dev packages exist (idempotent). Excludes libnss3-dev: system libnss3 lacks CMS symbols, poppler NSS is disabled.
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
    cmake ninja-build pkg-config \
    zlib1g-dev libpng-dev libjpeg-dev libtiff-dev \
    libfontconfig1-dev libopenjp2-7-dev liblcms2-dev >/dev/null
echo "[apt] system dependency installation complete"

# ---------------- Build bundled FreeType 2.10.4 (AFL++ instrumentation, static, ASAN-only) ----------------
# Each clean rebuilds the build directory: docker run is a new container each time, and the system library state differs from the previous apt,
# PkgConfig imported target (e.g., NSS3) in the CMake cache may point to non-existent paths in this container.
rm -rf "$WORK/freetype-build"
echo "[freetype] Start building (bundled source $SRC/freetype2)"
cmake -S "$SRC/freetype2" -B "$WORK/freetype-build" -G Ninja \
    -DCMAKE_INSTALL_PREFIX="$PREFIX" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_COMPILER="$CC" -DCMAKE_CXX_COMPILER="$CXX" \
    -DCMAKE_C_FLAGS="$FREETYPE_CFLAGS" -DCMAKE_CXX_FLAGS="$FREETYPE_CXXFLAGS" \
    -DBUILD_SHARED_LIBS=OFF \
    -DCMAKE_DISABLE_FIND_PACKAGE_ZLIB=TRUE \
    -DCMAKE_DISABLE_FIND_PACKAGE_PNG=TRUE \
    -DCMAKE_DISABLE_FIND_PACKAGE_BZip2=TRUE \
    -DCMAKE_DISABLE_FIND_PACKAGE_HarfBuzz=TRUE \
    -DCMAKE_DISABLE_FIND_PACKAGE_BrotliDec=TRUE >/dev/null
cmake --build "$WORK/freetype-build" -j"$JOBS"
cmake --install "$WORK/freetype-build" >/dev/null
echo "[freetype] done -> $PREFIX/lib/libfreetype.a"

# ---------------- Build Poppler static library (with poppler-cpp bindings, ASAN+UBSAN) ----------------
# ENABLE_NSS3=OFF: system libnss3.so does not contain NSS_CMS* (CMS signing) symbols, poppler signature verification
# (SignatureHandler) will be compiled as a stub to avoid NSS link dependency; signature path is not a fuzz main target.
rm -rf "$WORK/poppler-build"
echo "[poppler] CMake configuration"
cmake -S "$SRC/repo_poppler" -B "$WORK/poppler-build" -G Ninja \
    -DCMAKE_INSTALL_PREFIX="$PREFIX" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_COMPILER="$CC" -DCMAKE_CXX_COMPILER="$CXX" \
    -DCMAKE_C_FLAGS="$CFLAGS" -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
    -DBUILD_SHARED_LIBS=OFF \
    -DENABLE_CPP=ON \
    -DENABLE_GLIB=OFF -DENABLE_QT5=OFF -DENABLE_QT6=OFF \
    -DENABLE_UTILS=OFF -DENABLE_BOOST=OFF -DENABLE_LIBCURL=OFF \
    -DENABLE_NSS3=OFF \
    -DENABLE_LIBOPENJPEG=openjpeg2 \
    -DENABLE_CMS=lcms2 \
    -DENABLE_DCTDECODER=libjpeg \
    -DENABLE_LIBTIFF=ON \
    -DENABLE_ZLIB=ON -DENABLE_ZLIB_UNCOMPRESS=ON \
    -DBUILD_CPP_TESTS=OFF -DBUILD_MANUAL_TESTS=OFF \
    -DBUILD_GTK_TESTS=OFF -DBUILD_QT5_TESTS=OFF -DBUILD_QT6_TESTS=OFF \
    -DFREETYPE_INCLUDE_DIR_ft2build="$PREFIX/include/freetype2" \
    -DFREETYPE_INCLUDE_DIR_freetype2="$PREFIX/include/freetype2" \
    -DFREETYPE_LIBRARY="$PREFIX/lib/libfreetype.a"

echo "[poppler] compiling"
cmake --build "$WORK/poppler-build" -j"$JOBS"
cmake --install "$WORK/poppler-build" >/dev/null
echo "[poppler] done"
ls -la "$PREFIX/lib/" | grep -E "poppler|freetype" || true

# ---------------- Compile fuzz harness (afl-clang-fast++ + libAFLDriver.a) ----------------
# Header file path:
#   -I$PREFIX/include/poppler/cpp  -> poppler-document.h and other public C++ API headers
#   -I$SRC/repo_poppler            -> config.h / internal headers
echo "[harness] compiling poppler_document_fuzzer"

$CXX $CXXFLAGS -std=c++14 \
    -I"$PREFIX/include/poppler/cpp" \
    -I"$PREFIX/include" \
    -I"$SRC/repo_poppler" \
    -I"$SRC/repo_poppler/poppler" \
    -I"$SRC/repo_poppler/cpp" \
    /src/harness.cpp \
    "$PREFIX/lib/libpoppler-cpp.a" \
    "$PREFIX/lib/libpoppler.a" \
    -Wl,--start-group \
    "$PREFIX/lib/libfreetype.a" \
    -lfontconfig -ljpeg -lpng -ltiff -lopenjp2 -llcms2 -lz \
    -lpthread -ldl -lm \
    -Wl,--end-group \
    "$LIB_FUZZING_ENGINE" \
    -o "$OUT/poppler_document_fuzzer"

echo "=============================================="
echo "[result] fuzz binary:"
ls -la "$OUT/"
echo "=============================================="
if command -v file >/dev/null 2>&1; then
    file "$OUT/poppler_document_fuzzer" || true
fi
echo "[done] build succeeded"
