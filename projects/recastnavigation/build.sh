#!/bin/bash
# =============================================================================
# oss-fuzz-build.sh — RecastNavigation (Detour) AFL++ build script
#
# Target attack surface: dtNavMesh::addTile (Detour/Source/DetourNavMesh.cpp:914)
# fuzz backend: AFL++ 4.34a (afl-clang-fast / afl-clang-fast++ + libAFLDriver.a
#             + ASAN + UBSAN)
# Artifact    : $OUT/fuzzer_dtNavMesh_addTile
#
# note:
#   * The toolchain is pinned to /src/aflplusplus (AFL++ 4.34a). This binary is built by
#     afl-clang-fast/afl-clang-fast++ instrumentation, libAFLDriver.a provides main().
#   * The runtime Fuzz Agent must be driven by the same version of /src/aflplusplus/afl-fuzz.
#   * $CFLAGS/$CXXFLAGS are expanded at runtime (double quotes), appending explicit sanitizer and
#     treat UB as a crash (-fno-sanitize-recover=all).
#   * addTile only depends on the Detour module, linking all 7 source files under Detour/Source is sufficient,
#     No third-party dependencies. Compilation constraints match the library: -fno-rtti -fno-exceptions.
# =============================================================================
set -euo pipefail

# ---- pinned AFL++ toolchain (version strictly consistent with runtime afl-fuzz: 4.34a) ----
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

SRC="${SRC:-/src}"
WORK="${WORK:-/work}"
OUT="${OUT:-/out}"
PROJECT_SRC="$SRC/workspace"

echo "================================================================"
echo "[*] AFL++ build: RecastNavigation / Detour  (target: dtNavMesh::addTile)"
echo "    CC=$CC"
echo "    CXX=$CXX"
echo "    AFL version: $(AFL_PATH=/src/aflplusplus /src/aflplusplus/afl-fuzz -h 2>&1 | grep -oE 'afl-fuzz\+\+[0-9.]*' | head -1)"
echo "    PROJECT_SRC=$PROJECT_SRC"
echo "    OUT=$OUT   WORK=$WORK"
echo "================================================================"

mkdir -p "$OUT" "$WORK"

# ---- Place harness and seeds into build environment (script is self-contained, reproducible) ----
cp -f /workspace/harness.cpp "$PROJECT_SRC/harness.cpp"
mkdir -p "$OUT/seeds"
cp -f /workspace/seeds/*.bin "$OUT/seeds/" 2>/dev/null || true
ls -la "$OUT/seeds" || true

# ---- Compile + link fuzz target ----
"$CXX" $CXXFLAGS -std=c++11 -fno-rtti -fno-exceptions \
  -I"$PROJECT_SRC/Detour/Include" \
  "$PROJECT_SRC/harness.cpp" \
  "$PROJECT_SRC/Detour/Source/DetourAlloc.cpp" \
  "$PROJECT_SRC/Detour/Source/DetourAssert.cpp" \
  "$PROJECT_SRC/Detour/Source/DetourCommon.cpp" \
  "$PROJECT_SRC/Detour/Source/DetourNavMesh.cpp" \
  "$PROJECT_SRC/Detour/Source/DetourNavMeshBuilder.cpp" \
  "$PROJECT_SRC/Detour/Source/DetourNavMeshQuery.cpp" \
  "$PROJECT_SRC/Detour/Source/DetourNode.cpp" \
  "$LIB_FUZZING_ENGINE" \
  -o "$OUT/fuzzer_dtNavMesh_addTile"

echo "[*] build succeeded, artifact info:"
ls -la "$OUT/fuzzer_dtNavMesh_addTile"
