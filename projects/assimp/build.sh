#!/bin/bash -eu
#
# AEGIS oss-fuzz-build.sh -- Assimp (Open Asset Import Library)
# Fuzz backend: AFL++ 4.34a (afl-clang-fast / afl-clang-fast++ + libAFLDriver.a
#                + ASAN + UBSAN)
#
# Produces:
#   $OUT/assimp_harness        -- fuzz target for Assimp::Importer::ReadFileFromMemory
#   $OUT/assimp_harness.dict   -- fuzz dictionary
#   $OUT/seeds/                -- initial corpus drawn from test/models
#
# Layout inside the base-builder container:
#   /src/assimp    -> Assimp source tree
#   /src/harness.c -> harness copied by the Dockerfile
#   /out           -> fuzzer output directory
#
# IMPORTANT (version match):
#   The binaries produced here are instrumented by AFL++ 4.34a and MUST be
#   driven with /src/aflplusplus/afl-fuzz (the SAME version, already installed
#   in the base-builder image at that path). Do NOT use a different afl-fuzz.

set -eu

# ---------------------------------------------------------------------------
# 0. Toolchain environment
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH

export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# Keep base-builder instrumentation flags and add ASan+UBSan (abort on first report).
# C++ keeps the base-builder default -stdlib=libc++ (matches OSS-Fuzz assimp).
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"

export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

ROOT="${SRC:-/src}"
SOURCE="$ROOT/assimp"
OUT="${OUT:-/out}"
WORK="${WORK:-/work}"

echo "============================================================"
echo "[*] AEGIS AFL++ build for Assimp"
echo "    SRC  = $ROOT"
echo "    OUT  = $OUT"
echo "    WORK = $WORK"
echo "    CC   = $CC"
echo "    CXX  = $CXX"
echo "    LIB_FUZZING_ENGINE = $LIB_FUZZING_ENGINE"
echo "============================================================"

mkdir -p "$OUT" "$WORK"

# ---------------------------------------------------------------------------
# 1. Build the Assimp static library (all importers) with AFL++ instrumentation
# ---------------------------------------------------------------------------
BUILD_DIR="$WORK/assimp_build"
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"

echo "[*] Configuring Assimp (cmake, AFL++ compilers) ..."
cmake "$SOURCE" \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_CXX_COMPILER="$CXX" \
  -DCMAKE_C_FLAGS="$CFLAGS" \
  -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
  -DASSIMP_BUILD_ZLIB=ON \
  -DASSIMP_BUILD_TESTS=OFF \
  -DASSIMP_BUILD_ASSIMP_TOOLS=OFF \
  -DASSIMP_BUILD_SAMPLES=OFF \
  -DASSIMP_BUILD_DOCS=OFF \
  -DASSIMP_INSTALL=OFF \
  -DASSIMP_BUILD_USE_CCACHE=OFF \
  -DASSIMP_WARNINGS_AS_ERRORS=OFF \
  -DBUILD_SHARED_LIBS=OFF

echo "[*] Building Assimp (make) ..."
make -j"$(nproc)"

# ---------------------------------------------------------------------------
# 2. Compile the AEGIS fuzz harness (C API aiImportFileFromMemory) and link
#    against libAFLDriver.a (provides main()).
# ---------------------------------------------------------------------------
HARNESS_SRC="${HARNESS_SRC:-$ROOT/harness.c}"
echo "[*] Compiling harness $HARNESS_SRC (C) ..."
"$CC" $CFLAGS \
    -I"$SOURCE/include" -I"$BUILD_DIR/include" \
    -c "$HARNESS_SRC" \
    -o "$WORK/assimp_harness.o"

echo "[*] Linking $OUT/assimp_harness ..."
"$CXX" $CXXFLAGS \
    "$WORK/assimp_harness.o" \
    "$LIB_FUZZING_ENGINE" \
    -o "$OUT/assimp_harness" \
    "$BUILD_DIR/lib/libassimp.a" \
    "$BUILD_DIR/contrib/zlib/libzlibstatic.a" \
    -lpthread -ldl -lm

echo "[*] Installing dictionary ..."
cp "$SOURCE/fuzz/assimp_fuzzer.dict" "$OUT/assimp_harness.dict" 2>/dev/null || \
  echo "    (no dictionary copied)"

echo "[*] Building initial seed corpus ..."
mkdir -p "$OUT/seeds"
find "$SOURCE/test/models" -type f \( \
    -name '*.obj' -o -name '*.gltf' -o -name '*.glb' -o -name '*.fbx' \
    -o -name '*.dae' -o -name '*.stl' -o -name '*.3ds' -o -name '*.ply' \
    -o -name '*.blend' -o -name '*.md5mesh' -o -name '*.x' -o -name '*.lwo' \
    -o -name '*.md2' -o -name '*.csm' -o -name '*.b3d' -o -name '*.ase' \) \
    -size -128k 2>/dev/null | while read -r m; do
        cp "$m" "$OUT/seeds/" 2>/dev/null || true
done
SEED_COUNT=$(ls -1 "$OUT/seeds" 2>/dev/null | wc -l)
echo "    seed count: $SEED_COUNT"

echo "[*] Build complete. OUT contents:"
ls -la "$OUT"
