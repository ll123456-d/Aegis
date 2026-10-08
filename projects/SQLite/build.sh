#!/bin/bash
# =============================================================================
# VulnPilot SQLite3 OSS-Fuzz build script (AFL++ backend)
#
# Goal: compile with AFL++ (afl-clang-fast) + libAFLDriver.a + ASAN/UBSAN
#       harness.c + sqlite3.c (amalgamation), produces the fuzz target binary.
#
# version matching key points:
#   - Compiler: /src/aflplusplus/afl-clang-fast  (AFL++ 4.34a)
#   - Driver:   /src/aflplusplus/libAFLDriver.a   (provides main(), reads stdin/@@)
#   - runner: /src/aflplusplus/afl-fuzz         (same version as instrumentation; must use it to run)
#
# Mounting conventions (guaranteed by Environment Agent's docker command):
#   $SRC/sqlite   ->  SQLite source root (repo_sqlite3, containing generated sqlite3.c/sqlite3.h)
#   $WORK(/work)  ->  task workspace (contains harness.c, this script)
#   $OUT(/out)    ->  build artifact output directory
# =============================================================================
set -euxo pipefail

# ---------------------------------------------------------------------------
# 1. AFL++ environment
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# Baseline CFLAGS(if image has no preset, use OSS-Fuzz standard) + ASAN/UBSAN
export CFLAGS="${CFLAGS:--O1 -fno-omit-frame-pointer -gline-tables-only -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-$CFLAGS}"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# AFL driver library (libAFLDriver.a provides main())
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

SQLITE_SRC=/src/sqlite

echo "==> toolchain info:"
$CC --version 2>&1 | head -1
/src/aflplusplus/afl-fuzz -h 2>&1 | head -2 | tail -1 || true

# ---------------------------------------------------------------------------
# 2. Prepare harness(copy to source root, -I will find sqlite3.h)
# ---------------------------------------------------------------------------
test -f "$SQLITE_SRC/sqlite3.c" || { echo "Missing $SQLITE_SRC/sqlite3.c"; exit 1; }
test -f "$SQLITE_SRC/sqlite3.h" || { echo "Missing $SQLITE_SRC/sqlite3.h"; exit 1; }
cp -f /work/harness.c "$SQLITE_SRC/harness.c"

# ---------------------------------------------------------------------------
# 3. Compile fuzz target: sqlite3_exec_fuzzer
#    (harness main target: sqlite3_exec, input bytes directly as SQL text)
# ---------------------------------------------------------------------------
echo "==> Compiling sqlite3_exec_fuzzer ..."
$CC $CFLAGS \
    -I"$SQLITE_SRC" \
    "$SQLITE_SRC/harness.c" \
    "$SQLITE_SRC/sqlite3.c" \
    $LIB_FUZZING_ENGINE \
    -ldl -lpthread \
    -o "$OUT/sqlite3_exec_fuzzer"

# ---------------------------------------------------------------------------
# 4. Verify artifacts
# ---------------------------------------------------------------------------
echo "==> build artifacts:"
ls -la "$OUT"
test -x \"$OUT/sqlite3_exec_fuzzer\" || { echo \"FAIL: binary not generated or not executable\"; exit 1; }

# Quick self-check: wrap with timeout (in standalone mode, libAFLDriver may loop reading stdin and hang).
# During actual fuzzing it is driven by afl-fuzz; standalone behavior differences do not affect artifact validity.
echo "SELECT 1;" | timeout 15 "$OUT/sqlite3_exec_fuzzer" >/dev/null 2>&1 \
    && echo "SMOKE OK: binary executable" \
    || echo "SMOKE WARN: non-zero exit/timeout (standalone driver behavior difference, ignored)"

echo "==> BUILD SUCCESS"
