#!/bin/bash
# =============================================================================
# VulnPilot oss-fuzz-build.sh -- TurboPFor-Integer-Compression
# Target : size_t p4ndec32(unsigned char *__restrict in, size_t n,
#                          uint32_t *__restrict out)   (include/ic.h:1357,
#                          lib/vp4d.c, template T2(P4NDEC,USIZE), USIZE=32)
# Backend: AFL++ 4.34a (afl-clang-fast + libAFLDriver.a)
# Instrumentation: AFL++ LLVM instrumentation + ASAN + UBSAN (abort on error)
#
# CRITICAL VERSION MATCH: the produced binary is instrumented by AFL++ 4.34a.
#   The Fuzz Agent MUST drive it with /src/aflplusplus/afl-fuzz (same 4.34a).
#   /usr/bin/afl-fuzz is AFL++ 4.00c and its forkserver protocol is
#   incompatible ("wrong forkserver message" / false-OOM aborts).
# =============================================================================
set -euo pipefail

# ---------------------------------------------------------------------------
# AFL++ toolchain (pre-installed in the base-builder image at /src/aflplusplus)
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH

export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# ASAN + UBSAN.  -fno-sanitize-recover=all makes a UBSAN violation abort(), so
# AFL++ sees it as a crash instead of an ignorable warning.
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# AFL++'s libFuzzer-compatible driver: provides main() which reads the input
# file (the "@@" argument) and calls LLVMFuzzerTestOneInput().
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# AFL++'s forkserver is incompatible with LeakSanitizer; leak detection is
# disabled at build time and overridden by afl-fuzz at run time.
export ASAN_OPTIONS="abort_on_error=1:detect_leaks=0:symbolize=0:allocator_may_return_null=1"
export UBSAN_OPTIONS="halt_on_error=1:abort_on_error=1:print_stacktrace=1"

echo "[build] AFL_PATH=$AFL_PATH"
echo "[build] CC=$CC"
echo "[build] CFLAGS=$CFLAGS"
"$CC" --version 2>&1 | head -2 || true

# ---------------------------------------------------------------------------
# Paths
#   $SRC      : project source root            (mounted, e.g. /src/turbopfor)
#   HARNESS   : harness.c from the task workspace (mounted at /build)
# ---------------------------------------------------------------------------
HARNESS="${HARNESS:-/build/harness.c}"

if [ ! -f "$HARNESS" ]; then
    echo "[build] ERROR: harness.c not found at $HARNESS" >&2
    exit 1
fi

cd "$SRC"

# ---------------------------------------------------------------------------
# 1. Build the project's own static library libic.a with the AFL++ compiler.
#
#    The makefile's generic rule is `%.o: %.c -> $(CC) -O3 $(CFLAGS)`, and it
#    only *appends* to CFLAGS (`CFLAGS+=...`), so the sanitizer flags exported
#    above are preserved and the x86_64 -march=corei7-avx (SSE) selection is
#    added on top.  NOTE: CFLAGS must NOT be passed on the make command line,
#    because a command-line variable would override the makefile's `+=`
#    assignments and drop -march/-DNDEBUG.
#
#    IMPORTANT #2: the makefile uses `SRC ?= lib/` for its own source
#    directory, which COLLIDES with OSS-Fuzz's $SRC environment variable (the
#    project root).  Without the explicit command-line override below, make
#    expands $(SRC)bic.o to "/src/turbopforbic.o" and dies with
#      "No rule to make target '/src/turbopforbic.o'".
#    `SRC=lib/` on the command line wins over the environment, so the makefile
#    keeps using lib/ while the shell keeps using $SRC.
#
#    p4ndec32() lives in lib/vp4d.o.  Because __AVX2__ is undefined for this
#    compile (only -march=corei7-avx, no -march=haswell), lib/vp4d.c takes the
#    SSSE3/scalar branch and instantiates the USIZE=32 template with
#    CSIZE == VSIZE == 128 -- exactly the 128-element group the harness and
#    the vulnerability profile assume.
# ---------------------------------------------------------------------------
echo "[build] step 1/3 : make libic.a"
make clean SRC=lib/ >/dev/null 2>&1 || true
make -j"$(nproc)" CC="$CC" CXX="$CXX" SRC=lib/ libic.a

echo "[build] libic.a built:"
ls -la "$SRC/libic.a"

# ---------------------------------------------------------------------------
# 2. Compile + link the fuzz target.
#    Link order: harness.o -> libic.a -> libAFLDriver.a (provides main()).
# ---------------------------------------------------------------------------
TARGET="$OUT/p4ndec32_fuzzer"
echo "[build] step 2/3 : link $TARGET"

"$CC" $CFLAGS \
    -I"$SRC/include" \
    -I"$SRC" \
    "$HARNESS" \
    "$SRC/libic.a" \
    "$LIB_FUZZING_ENGINE" \
    -lm \
    -o "$TARGET"

# ---------------------------------------------------------------------------
# 3. Sanity checks
# ---------------------------------------------------------------------------
echo "[build] step 3/3 : verify"
file "$TARGET" || true
nm "$TARGET" | grep -q "T main" && echo "[build] ok: main() present (libAFLDriver)"
nm "$TARGET" | grep -q "T LLVMFuzzerTestOneInput" && echo "[build] ok: harness entry present"
nm "$TARGET" | grep -q "__afl_area_ptr" && echo "[build] ok: AFL++ instrumentation present"

echo "[build] done. OUT contents:"
ls -la "$OUT"
