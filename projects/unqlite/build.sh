#!/bin/bash -eu
# OSS-Fuzz style build for UnQLite (AFL++ backend).
#
# Fuzz target:  fuzz_unqlite_compile
#   Input: raw Jx9 script bytes.
#   Entry: unqlite_compile(db, zScript, nByte, &vm) -> unqlite_vm_exec(vm)
#
# The library is the upstream single-file amalgamation (unqlite.c) plus the
# LLVMFuzzerTestOneInput harness in harness.c. Instrumentation is provided by
# AFL++ 4.34a (afl-clang-fast, PCGUARD) with ASan + UBSan, and the process
# entry point comes from libAFLDriver.a.

set -o pipefail

# ---------------------------------------------------------------------------
# AFL++ toolchain (mounted at /src/aflplusplus inside the container, and it
# must NOT be shadowed by the project source mount).
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# Keep the OSS-Fuzz baseline flags ($CFLAGS already carries -O1 -g
# -fno-omit-frame-pointer -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION from
# base-builder) and add the sanitizers required for this task.
export CFLAGS="${CFLAGS:--O1 -g -fno-omit-frame-pointer} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:--O1 -g -fno-omit-frame-pointer} -fsanitize=address,undefined -fno-sanitize-recover=all"

export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# NOTE: do NOT set AFL_NOOPT (even to 0). afl-cc treats its mere presence as
# passthrough mode, skips appending afl-compiler-rt.o, and the link then fails
# with "undefined reference to __afl_manual_init / __afl_area_ptr / ...".
# The harness report documented input-independent misaligned-address UB inside
# the library pool allocator (unqlite.c:27150). With -fno-sanitize-recover=all
# that fires on essentially every allocation, so alignment checking is
# disabled on the compile line while all other UBSan checks stay enabled.

export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# ---------------------------------------------------------------------------
# Sanity checks (fail fast with a clear message if the environment is wrong).
# ---------------------------------------------------------------------------
for tool in "$CC" "$CXX" "$LIB_FUZZING_ENGINE" /src/aflplusplus/afl-fuzz; do
  if [ ! -e "$tool" ]; then
    echo "[-] Required AFL++ component missing: $tool" >&2
    exit 1
  fi
done

if [ ! -f "$SRC/unqlite.c" ] || [ ! -f "$SRC/harness.c" ]; then
  echo "[-] Missing sources: expected $SRC/unqlite.c and $SRC/harness.c" >&2
  exit 1
fi

echo "[+] Using AFL++: $($CC --version 2>&1 | head -n 1)"
echo "[+] CFLAGS=$CFLAGS"
echo "[+] LIB_FUZZING_ENGINE=$LIB_FUZZING_ENGINE"

mkdir -p "$OUT" "$WORK"

# ---------------------------------------------------------------------------
# Build the fuzz target.
#
# Single-translation-unit build: harness.c + the unqlite.c amalgamation.
#   -D_GNU_SOURCE : the amalgamation needs POSIX/GNU feature macros on Linux
#                   (MAP_FILE and friends are hidden by strict ANSI modes).
#   -fno-sanitize=alignment : documented pool-allocator misalignment UB.
#   -I$SRC : unqlite.h lives in the repository root.
# ---------------------------------------------------------------------------
COMMON_FLAGS=(
  $CFLAGS
  -D_GNU_SOURCE
  -I"$SRC"
  -I"$SRC/src"
  -fno-sanitize=alignment
  -Wno-everything
)

set -x
"$CC" "${COMMON_FLAGS[@]}" \
  "$SRC/harness.c" \
  "$SRC/unqlite.c" \
  "$LIB_FUZZING_ENGINE" \
  -lm -lpthread -ldl \
  -o "$OUT/fuzz_unqlite_compile"
set +x

# ---------------------------------------------------------------------------
# Package the seed corpus (raw Jx9 scripts) for the fuzz target.
# ---------------------------------------------------------------------------
if [ -d "$SRC/seeds" ]; then
  ( cd "$SRC/seeds" && zip -q -r "$OUT/fuzz_unqlite_compile_seed_corpus.zip" . )
  echo "[+] Seed corpus: $OUT/fuzz_unqlite_compile_seed_corpus.zip"
fi

# ---------------------------------------------------------------------------
# Verify the artifact.
# ---------------------------------------------------------------------------
if [ ! -x "$OUT/fuzz_unqlite_compile" ]; then
  echo "[-] Build failed: $OUT/fuzz_unqlite_compile not produced" >&2
  exit 1
fi

ls -l "$OUT/fuzz_unqlite_compile"
echo "[+] Build succeeded: $OUT/fuzz_unqlite_compile"
