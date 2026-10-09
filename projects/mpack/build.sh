#!/bin/bash
# ================================================================
# VulnPilot OSS-Fuzz build script -- MPack (ludocode/mpack 1.1.1)
# Backend   : AFL++ 4.34a  (afl-clang-fast, PCGUARD instrumentation)
# Engine    : /src/aflplusplus/libAFLDriver.a  (provides main())
# Sanitizers: ASAN + UBSAN  (-fno-sanitize-recover=all)
#
# Expected container layout (two nested mounts so the bundled
# toolchain at /src/aflplusplus is NOT shadowed):
#   /src/mpack              full MPack source tree (src/mpack/mpack*.c)
#   /src/task/harness.c     the VulnPilot fuzz harness
#   /out                    fuzz binary output
#   /src/aflplusplus        bundled AFL++ 4.34a (from base-builder)
#
# The paths below are auto-detected, so the script also works when the
# project source is mounted directly at /src (with harness.c beside it),
# as long as /src/aflplusplus is still visible inside the container.
# ================================================================
set -euxo pipefail

# ---------- 1. AFL++ toolchain ----------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

if [ ! -x "$CC" ]; then
  echo "FATAL: $CC not found -- the bundled AFL++ toolchain at /src/aflplusplus is missing or was shadowed by a mount. Mount the project into a subdirectory (e.g. /src/mpack), never over /src itself."
  exit 1
fi

# ---------- 2. flags ----------
# keep the OSS-Fuzz preset CFLAGS when present; fall back to a safe default
if [ -z "${CFLAGS:-}" ]; then
  export CFLAGS="-O1 -fno-omit-frame-pointer -gline-tables-only -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION"
fi
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CFLAGS"

# AFL driver main() -- version-matched with AFL++ 4.34a
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# ---------- 2b. locate source tree + harness ----------
if [ -d /src/mpack/src/mpack ]; then
  SRC_DIR=/src/mpack                      # recommended layout (-v <project>:/src/mpack)
elif [ -d /src/src/mpack ]; then
  SRC_DIR=/src                            # project mounted directly at /src
else
  echo "FATAL: MPack sources (src/mpack/*.c) not found under /src/mpack or /src"
  exit 1
fi

if [ -f /src/task/harness.c ]; then
  HARNESS=/src/task/harness.c             # task workspace mounted at /src/task
elif [ -f "${SRC_DIR}/harness.c" ]; then
  HARNESS="${SRC_DIR}/harness.c"
else
  echo "FATAL: harness.c not found at /src/task/harness.c or ${SRC_DIR}/harness.c"
  exit 1
fi

test -f "$LIB_FUZZING_ENGINE" || { echo "FATAL: AFL driver not found at $LIB_FUZZING_ENGINE"; exit 1; }
mkdir -p "$OUT"
echo "VulnPilot: SRC_DIR=$SRC_DIR HARNESS=$HARNESS OUT=$OUT"

# ---------- 3. fuzz target ----------
# One LLVMFuzzerTestOneInput harness drives all four ranked entry points
# (mpack_tree_init_data, mpack_reader_init_data, mpack_print_data_to_callback,
#  mpack_expect_array_alloc_impl) from the same (data, size) pair.
#
# -DDEBUG (== MPACK_DEBUG=1) is REQUIRED so the rank-3 print path
# mpack_print_data_to_callback() exists (it lives inside
# `#if MPACK_DEBUG && MPACK_STDIO`, mpack-reader.c:1088).  Without it the
# unbounded-recursion stack overflow (H-1) is unreachable.
#
# MPACK_READ_TRACKING / MPACK_NODE / MPACK_MALLOC stay at their defaults
# (all on), matching the configuration the harness was validated against.
$CC $CFLAGS -DDEBUG -I"$SRC_DIR/src" \
    "$HARNESS" \
    "$SRC_DIR"/src/mpack/mpack-common.c \
    "$SRC_DIR"/src/mpack/mpack-platform.c \
    "$SRC_DIR"/src/mpack/mpack-reader.c \
    "$SRC_DIR"/src/mpack/mpack-writer.c \
    "$SRC_DIR"/src/mpack/mpack-expect.c \
    "$SRC_DIR"/src/mpack/mpack-node.c \
    "$LIB_FUZZING_ENGINE" \
    -lm \
    -o "$OUT/mpack_afl_fuzzer"

# ---------- 4. verify artefact ----------
ls -la "$OUT"
test -x "$OUT/mpack_afl_fuzzer" && echo "binary executable: OK"

# no-input smoke run (libAFLDriver reads nothing on argv -> empty input)
timeout 10 "$OUT/mpack_afl_fuzzer" </dev/null >/dev/null 2>&1 || true

echo "BUILD_OK: AFL++ backend build succeeded"
