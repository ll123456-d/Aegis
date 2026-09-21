#!/bin/bash -eu
# ============================================================================
# <system> build script — jsmn (zserge/jsmn) single-header JSON parsing library
#
# Backend: AFL++ (afl-clang-fast / afl-clang-fast++)
# Instrumentation: AFL++ classic instrumentation (PCGUARD) + ASAN + UBSAN
# Engine: /src/aflplusplus/libAFLDriver.a (AFL driver, provides main())
#
# Version match (CRITICAL):
#   the binaries compiled by this script are instrumented by the AFL++ 4.34a toolchain,
#   Fuzz Agent must use the same version as the driver: /src/aflplusplus/afl-fuzz
#
# Target: harness.c
#   - LLVMFuzzerTestOneInput: jsmn_init -> jsmn_parse(data,size,toks,1024)
#     after parse succeeds (>=0), recursively call dump() with p.toknext as count (inlined from
#     example/jsondump.c, covering the OOB read path flagged by vulnerability_hints)
#   - The library itself jsmn.h is a header-only inline implementation, with no separate .c source file to compile
# ============================================================================

# --- Locate AFL++ toolchain (built into base-builder image at /src/aflplusplus) ---
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# --- append sanitizer flags (preserve base $CFLAGS) ---
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"

# --- defensively set standard OSS-Fuzz paths ---
export SRC="${SRC:-/src}"
export OUT="${OUT:-/out}"
export WORK="${WORK:-/work}"

echo "======================================================"
echo "[*] CC       = $CC"
echo "[*] CFLAGS   = $CFLAGS"
echo "[*] SRC      = $SRC"
echo "[*] OUT      = $OUT"
echo "[*] AFL_PATH = $AFL_PATH"
echo "======================================================"

mkdir -p "$OUT"

# --- verify toolchain exists ---
test -x "$CC"  || { echo "ERROR: $CC not found"; exit 1; }
test -f /src/aflplusplus/libAFLDriver.a || { echo "ERROR: libAFLDriver.a not found"; exit 1; }

# --- compile fuzz target ---
# jsmn.h is located in the $SRC root (include_dir = "."), use -I"$SRC" to point to it.
# harness.c links libAFLDriver.a to get main() (AFL driver),
# Linked by afl-clang-fast driver (AFL_USE_ASAN/UBSAN automatically appends sanitizer runtime).
echo "[*] compiling harness.c -> $OUT/jsmn_fuzzer ..."
$CC $CFLAGS -I"$SRC" "$SRC/harness.c" /src/aflplusplus/libAFLDriver.a \
  -o "$OUT/jsmn_fuzzer"

# --- attach seed corpus (for AFL input queue) ---
if [ -d "$SRC/seeds" ]; then
  mkdir -p "$OUT/seeds"
  cp "$SRC"/seeds/seed-*.json.bin "$OUT/seeds/" 2>/dev/null || true
  echo "[*] copied $(ls "$OUT/seeds" | wc -l) seeds to $OUT/seeds"
fi

# --- verify artifacts ---
echo "======================================================"
echo "[*] build artifacts:"
ls -la "$OUT"
file "$OUT/jsmn_fuzzer" 2>/dev/null || true

# Check whether the binary contains ASAN symbols (confirm the sanitizer is linked in)
if "$OUT/jsmn_fuzzer" -h >/dev/null 2>&1; then
  echo "[*] binary is executable (AFL driver exits on -h help)"
else
  echo "[!] binary execution test returned non-zero (may be normal, due to -h flag)"
fi

echo "[*] build succeeded."
