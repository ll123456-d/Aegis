#!/bin/bash
# =============================================================================
# Aegis OSS-Fuzz build script -- tiny-regex-c
# Backend   : AFL++  (afl-clang-fast, version 4.34a)
# Engine    : /src/aflplusplus/libAFLDriver.a  (provides main())
# Sanitizers: ASAN + UBSAN (-fno-sanitize-recover=all)
#
# Target functions (from project_profile.json):
#   rank 1 : re_t re_compile(const char *pattern)                     re.c:109
#   rank 3 : int re_matchp(re_t pattern, const char *text, int *len)  re.c:78
#
# Layout inside gcr.io/oss-fuzz-base/base-builder:latest (bind mounts):
#   /src/tiny-regex-c     tiny-regex-c source tree (re.c, re.h, tests/, Makefile)
#   /src/aflplusplus      AFL++ 4.34a toolchain (mounted separately -- the source
#                         mount at /src must NOT shadow this directory)
#   /workspace/harness.c  libFuzzer-style harness (LLVMFuzzerTestOneInput)
#   /out                  build output
#
# tiny-regex-c is a single translation unit (re.c) + re.h, so there is no
# configure/CMake step: compile the harness and the library together in one
# clang invocation and link the AFL driver.
# =============================================================================

set -euxo pipefail

# ---------- 1. AFL++ toolchain -------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# ---------- 2. Compile / link flags --------------------------------------
# Keep the OSS-Fuzz preset CFLAGS when present; fall back for manual runs.
if [ -z "${CFLAGS:-}" ]; then
  export CFLAGS="-O1 -fno-omit-frame-pointer -gline-tables-only -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION"
fi
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CFLAGS"

# The AFL driver supplies main(); it must be the libAFLDriver.a that ships with
# the same AFL++ 4.34a tree that provides afl-fuzz.
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# ---------- 3. Locate sources --------------------------------------------
SRC_DIR="${SRC:-/src}/tiny-regex-c"
if [ ! -f "$SRC_DIR/re.c" ]; then
  # Fallback: flat mount (source placed directly at /src)
  SRC_DIR="${SRC:-/src}"
fi

HARNESS="${WORKSPACE:-/workspace}/harness.c"
if [ ! -f "$HARNESS" ]; then
  # Fallback: harness delivered inside the source tree
  HARNESS="$SRC_DIR/harness.c"
fi

OUT_DIR="${OUT:-/out}"
mkdir -p "$OUT_DIR"

echo "[*] CC            : $CC"
echo "[*] AFL++ version : $(sed -n 's/^#define VERSION //p' "$AFL_PATH/include/config.h" | head -1)"
echo "[*] source dir    : $SRC_DIR"
echo "[*] harness       : $HARNESS"
echo "[*] out dir       : $OUT_DIR"

# ---------- 4. Build fuzz target -----------------------------------------
# re_compile() (rank 1) is the primary entry point; the same harness also drives
# re_matchp() (rank 3) with the second half of the input. Both live in re.c.
echo "[*] compiling tiny_regex_c_fuzzer ..."
$CC $CFLAGS -std=c99 -I"$SRC_DIR" \
    "$HARNESS" \
    "$SRC_DIR/re.c" \
    "$LIB_FUZZING_ENGINE" \
    -o "$OUT_DIR/tiny_regex_c_fuzzer"

# ---------- 5. Verify artifacts ------------------------------------------
ls -la "$OUT_DIR"
test -x "$OUT_DIR/tiny_regex_c_fuzzer" && echo "binary executable: OK"

# Instrumentation sanity check: an AFL-instrumented binary carries the
# __afl_area_ptr / __afl_auto_init symbols injected by afl-compiler-rt.
# NOTE: `grep -c` consumes the whole stream, so `nm` is never killed by
# SIGPIPE; `grep -q` would return 141 under `set -o pipefail` (false negative).
nm "$OUT_DIR/tiny_regex_c_fuzzer" 2>/dev/null > "$OUT_DIR/.tiny_regex_syms" || true
if grep -c '__afl_area_ptr' "$OUT_DIR/.tiny_regex_syms" > /dev/null 2>&1; then
  echo "AFL++ instrumentation: OK (__afl_area_ptr present)"
else
  echo "ERROR: no AFL++ instrumentation symbols found" >&2
  exit 1
fi
rm -f "$OUT_DIR/.tiny_regex_syms"

# Smoke run: the AFL driver reads one input file per argv entry. Feed it a
# benign seed; ASAN/UBSAN must stay quiet.
mkdir -p "$WORK"
printf 'a*b' > "$WORK/tiny_regex_smoke_seed"
timeout 20 "$OUT_DIR/tiny_regex_c_fuzzer" "$WORK/tiny_regex_smoke_seed" && echo "smoke run: OK"

echo "BUILD_OK: AFL++ backend build succeeded"
