#!/bin/bash
# =============================================================================
# oss-fuzz-build.sh -- cgltf (single-header glTF 2.0 loader) AFL++ fuzz build
#
# cgltf is an stb-style single-header C99 library: all parsing code lives in
# cgltf.h (including an embedded JSMN JSON tokenizer). The harness (harness.c)
# #defines CGLTF_IMPLEMENTATION and #includes "cgltf.h", so this build only has
# to compile one translation unit and link it against the AFL driver.
#
# Instrumentation:
#   afl-clang-fast / afl-clang-fast++  (AFL++ 4.34a, LLVM mode, in base-builder)
#   + libAFLDriver.a (supplies main()) + ASAN + UBSAN
#
# CRITICAL VERSION MATCH: the binary is instrumented by AFL++ 4.34a; the Fuzz
# Agent MUST run it with /src/aflplusplus/afl-fuzz (the SAME version).
#
# Layout inside the container:
#   /src/cgltf       - project source (bind mount, read-only): cgltf.h, fuzz/, test/
#   /work            - task workspace (bind mount): harness.c, seeds/, build/, fuzz/
#   /src/aflplusplus - AFL++ 4.34a toolchain (preinstalled in base-builder)
#   $OUT (default /work/fuzz) - fuzz target output (persisted to task workspace)
#   $WORK (default /work/build) - scratch build dir
# =============================================================================
set -euxo pipefail

# ---------------------------------------------------------------------------
# 1. AFL++ toolchain (afl-clang-fast, afl-clang-fast++, libAFLDriver.a)
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# Instrument with ASAN+UBSAN and make every finding fatal. Keep the OSS-Fuzz
# base CFLAGS when the caller supplied them; otherwise fall back to a minimal
# clang set (same behaviour as the standard OSS-Fuzz environment).
if [ -z "${CFLAGS:-}" ]; then
  export CFLAGS="-O1 -fno-omit-frame-pointer -gline-tables-only"
fi
if [ -z "${CXXFLAGS:-}" ]; then
  export CXXFLAGS="-O1 -fno-omit-frame-pointer -gline-tables-only"
fi
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"

SRC_ROOT=/src/cgltf
HARNESS=/work/harness.c
OUT_DIR=${OUT:-/work/fuzz}
WORK_DIR=${WORK:-/work/build}
mkdir -p "$OUT_DIR" "$WORK_DIR"

# Sanity check: the AFL++ driver that provides main() must be present.
ls -l "$LIB_FUZZING_ENGINE"
"$CC" --version 2>&1 | head -2

# ---------------------------------------------------------------------------
# 2. Build the fuzz target.
#    harness.c contains the whole library via CGLTF_IMPLEMENTATION (single TU),
#    so only -I$SRC_ROOT is needed to reach cgltf.h. libAFLDriver.a provides
#    main(); the harness provides LLVMFuzzerTestOneInput.
# ---------------------------------------------------------------------------
TARGET="$OUT_DIR/cgltf_parse_fuzzer"
$CC $CFLAGS -I"$SRC_ROOT" \
    "$HARNESS" \
    "$LIB_FUZZING_ENGINE" \
    -o "$TARGET"

# ---------------------------------------------------------------------------
# 3. Ship the dictionary next to the corpus for the Fuzz Agent.
# ---------------------------------------------------------------------------
if [ -f "$SRC_ROOT/fuzz/gltf.dict" ]; then
  cp "$SRC_ROOT/fuzz/gltf.dict" "$OUT_DIR/cgltf_parse_fuzzer.dict" 2>/dev/null || true
fi

echo "=== build complete: fuzz targets ==="
ls -la "$OUT_DIR"
