#!/bin/bash
# =============================================================================
# VulnPilot / OSS-Fuzz build script for WebAssembly Micro Runtime (WAMR)
#
# Fuzz target : wasm_runtime_load() (rank-1 entry point)
# Harness     : harness.c  ->  LLVMFuzzerTestOneInput / LLVMFuzzerInitialize
# Backend     : AFL++ 4.34a  (afl-clang-fast + libAFLDriver.a + ASAN + UBSAN)
#
# Runs inside gcr.io/oss-fuzz-base/base-builder:latest where
#   /src/aflplusplus/{afl-clang-fast,afl-fuzz,libAFLDriver.a} already exist
# (AFL++ is bundled in the image; the project source is mounted separately so
#  that /src/aflplusplus is never shadowed).
#
# NOTE: this fuzzer is instrumented by AFL++ 4.34a. The Fuzz Agent MUST run it
#       with the SAME version: /src/aflplusplus/afl-fuzz
# =============================================================================
set -e
set -o pipefail

# --- AFL++ toolchain (bundled in the base-builder image) --------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# --- Paths ------------------------------------------------------------------
# PROJECT_DIR : WAMR source tree (mounted at /work/wamr, NOT at /src, so the
#               bundled /src/aflplusplus toolchain stays visible)
# HARNESS     : harness.c produced by the previous (Harness) agent
PROJECT_DIR=${PROJECT_DIR:-/work/wamr}
HARNESS=${HARNESS:-/work/harness.c}
OUT=${OUT:-/out}
WORK=${WORK:-/work}
BUILD_DIR="$WORK/build"

LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

mkdir -p "$OUT" "$BUILD_DIR"

echo "=== [WAMR] AFL++ toolchain ==="
"$CC" --version | head -1
ls -l "$LIB_FUZZING_ENGINE"

# -----------------------------------------------------------------------------
# 1) Build the WAMR core runtime (interpreter + AOT loader) as a static lib.
#    The AOT *loader* needs no LLVM; the LLVM based AOT *compiler* (JIT) is off,
#    so no LLVM dependency is required.
# -----------------------------------------------------------------------------
echo "=== [WAMR] configuring CMake (vmlib, AFL++ instrumented) ==="
cmake -S "$PROJECT_DIR/product-mini/platforms/linux" -B "$BUILD_DIR" \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_BUILD_TYPE=Debug \
  -DWAMR_BUILD_INTERP=1 \
  -DWAMR_BUILD_FAST_INTERP=1 \
  -DWAMR_BUILD_AOT=1 \
  -DWAMR_BUILD_JIT=0 \
  -DWAMR_BUILD_FAST_JIT=0 \
  -DWAMR_BUILD_LIBC_BUILTIN=1 \
  -DWAMR_BUILD_LIBC_WASI=1 \
  -DWAMR_BUILD_SIMD=1 \
  -DWAMR_BUILD_REF_TYPES=1 \
  -DWAMR_BUILD_MULTI_MODULE=0 \
  -DWAMR_BUILD_LIB_PTHREAD=0 \
  -DWAMR_BUILD_LIB_WASI_THREADS=0 \
  -DWAMR_BUILD_BULK_MEMORY=1 \
  -DWAMR_BUILD_MINI_LOADER=0 \
  -DCMAKE_C_FLAGS="$CFLAGS -O1"

echo "=== [WAMR] building vmlib ==="
cmake --build "$BUILD_DIR" --target vmlib -j"$(nproc)"

VMLIB="$(find "$BUILD_DIR" -name 'libiwasm.a' -o -name 'libvmlib.a' | head -1)"
if [ -z "$VMLIB" ]; then
  echo "ERROR: WAMR static library not found in $BUILD_DIR" >&2
  find "$BUILD_DIR" -name '*.a' >&2
  exit 1
fi
echo "=== [WAMR] runtime library: $VMLIB ==="

# -----------------------------------------------------------------------------
# 2) Compile the harness and link it against the instrumented runtime + AFL
#    driver (libAFLDriver.a supplies main()).
# -----------------------------------------------------------------------------
echo "=== [WAMR] building fuzz target ==="
rm -f "$BUILD_DIR/harness.o"
"$CC" $CFLAGS -O1 -I"$PROJECT_DIR/core/iwasm/include" \
  -c "$HARNESS" -o "$BUILD_DIR/harness.o"

"$CC" $CFLAGS -O1 \
  "$BUILD_DIR/harness.o" \
  "$VMLIB" \
  "$LIB_FUZZING_ENGINE" \
  -lm -ldl -lpthread -lstdc++ \
  -o "$OUT/wasm_runtime_load_fuzzer"

echo "=== [WAMR] fuzz target built ==="
ls -l "$OUT"
echo "=== [WAMR] DONE ==="
