#!/bin/bash -eu
# ---------------------------------------------------------------------------
# VulnPilot / OSS-Fuzz build script for the `tinyexpr` project
#
# Project : tinyexpr - tiny recursive-descent expression parser + evaluator (C99)
# Sources : tinyexpr.c (single translation unit) + tinyexpr.h
# Harness : harness.c -> LLVMFuzzerTestOneInput (target function: te_compile)
#
# Backend : AFL++  (afl-clang-fast 4.34a + libAFLDriver.a + ASAN + UBSAN)
#
# NOTE FOR THE FUZZ AGENT / RUNNER:
#   This binary is instrumented by AFL++ 4.34a and MUST be run with the
#   version-matched driver:
#       /src/aflplusplus/afl-fuzz
#   The target is linked against /src/aflplusplus/libAFLDriver.a, which
#   provides main() and calls LLVMFuzzerInitialize()/LLVMFuzzerTestOneInput().
#   Because the binary is an ASAN build, run afl-fuzz with `-m none`.
#   Recommended runtime env (see build_report.json for details):
#     ASAN_OPTIONS=abort_on_error=1:symbolize=0:detect_leaks=0:allocator_may_return_null=1
#     UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1:abort_on_error=1
# ---------------------------------------------------------------------------

# --- AFL++ toolchain (bundled inside the base-builder image at /src/aflplusplus)
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# --- sanitizers -------------------------------------------------------------
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# AFL++ compiles UBSan in *trap* mode by default (-fsanitize-trap=undefined is
# appended LAST on the clang command line, so it cannot be overridden from
# CFLAGS). Trap mode turns every UBSan finding into a bare `ud2` -> SIGILL with
# no diagnostic printed, which makes crash triage impossible. AFL_UBSAN_VERBOSE
# makes afl-cc re-enable the printing UBSan runtime.
export AFL_UBSAN_VERBOSE=1

# -fsanitize=object-size must be disabled for this project:
#   tinyexpr's new_expr() uses the classic "struct hack" --
#       size = sizeof(te_expr) - sizeof(void*) + psize (+ context word)
#   so for arity-0 nodes it deliberately malloc()s 16 bytes for a 24-byte
#   struct. The write of ret->type / ret->bound stays inside the 16 bytes
#   (memory-safe in practice, this is upstream tinyexpr behavior), but clang's
#   type-based object-size checker reports it on EVERY successfully parsed
#   expression, i.e. on essentially every input. With -fno-sanitize-recover
#   that would abort the process on ~all inputs and flood AFL++ with identical
#   bogus crashes. Disabling just this one check keeps ASan and the rest of
#   UBSan fully active -- verified that the genuine bug of this target
#   (unbounded parser recursion -> ASan stack-overflow) still triggers.
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all -fno-sanitize=object-size"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all -fno-sanitize=object-size"

export ASAN_OPTIONS="abort_on_error=1:symbolize=0:detect_leaks=0:allocator_may_return_null=1"
export UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1:abort_on_error=1"

# --- fuzzing engine: AFL++ driver (provides main()) --------------------------
# The base-builder default points at /usr/lib/libFuzzingEngine.a, which does not
# exist in this image; override it with the AFL++ driver.
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# Fuzzing needs a writable HOME/TMP with enough space.
export TMPDIR="${TMPDIR:-/tmp}"

echo "=================================================================="
echo " VulnPilot build: tinyexpr | backend=AFL++ | CC=$CC"
$CC --version | head -1 || true
/src/aflplusplus/afl-fuzz --version 2>&1 | head -1 || true
echo " LIB_FUZZING_ENGINE=$LIB_FUZZING_ENGINE"
echo "=================================================================="

# --- locate the project sources ---------------------------------------------
SRC_ROOT="${SRC:-/src}"
PROJ=""
for cand in "$SRC_ROOT/tinyexpr" "$SRC_ROOT" "$SRC_ROOT/src" "$WORK/tinyexpr"; do
    if [ -f "$cand/tinyexpr.c" ]; then PROJ="$cand"; break; fi
done
if [ -z "$PROJ" ]; then
    PROJ="$(dirname "$(find "$SRC_ROOT" -name tinyexpr.c -print -quit 2>/dev/null)")"
fi
if [ -z "$PROJ" ] || [ ! -f "$PROJ/tinyexpr.c" ]; then
    echo "FATAL: could not locate tinyexpr.c under $SRC_ROOT" >&2
    exit 1
fi
echo "[build] project sources: $PROJ"

# --- locate the harness ------------------------------------------------------
HARNESS=""
for cand in "$PROJ/harness.c" "$SRC_ROOT/harness.c" "$WORK/harness.c" "$PROJ/fuzz/harness.c"; do
    if [ -f "$cand" ]; then HARNESS="$cand"; break; fi
done
if [ -z "$HARNESS" ]; then
    HARNESS="$(find "$SRC_ROOT" -maxdepth 3 -name harness.c -print -quit 2>/dev/null)"
fi
if [ -z "$HARNESS" ] || [ ! -f "$HARNESS" ]; then
    echo "FATAL: could not locate harness.c under $SRC_ROOT" >&2
    exit 1
fi
echo "[build] harness: $HARNESS"

mkdir -p "$WORK/build"
cd "$WORK/build"

# --- build the fuzz target ---------------------------------------------------
# Single translation unit project: nothing to build as a shared/static lib.
# Compile the harness together with tinyexpr.c so AFL++ instruments both the
# target library code AND the harness's te_eval()/te_free() call sites.
TARGET="tinyexpr_fuzzer"

echo "[build] compiling $TARGET ..."
$CC $CFLAGS \
    -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION \
    -I"$PROJ" \
    "$HARNESS" \
    "$PROJ/tinyexpr.c" \
    $LIB_FUZZING_ENGINE \
    -lm \
    -o "$OUT/$TARGET"

echo "[build] built: $OUT/$TARGET"

# --- dictionary (measurably improves tinyexpr coverage) ----------------------
if [ -f "$PROJ/te.dict" ]; then
    cp "$PROJ/te.dict" "$OUT/$TARGET.dict"
elif [ -f "$SRC_ROOT/te.dict" ]; then
    cp "$SRC_ROOT/te.dict" "$OUT/$TARGET.dict"
fi

# --- seed corpus -------------------------------------------------------------
# Expressions taken from the project's own smoke.c test suite (test_syntax,
# test_variables, test_functions, test_closure, test_optimize, ...) plus the
# operator/keyword alphabet. Seeded expressions make the parser reach the deep
# grammar paths immediately instead of rediscovering them byte by byte.
SEEDS="$WORK/seeds/$TARGET"
mkdir -p "$SEEDS"
i=0
while IFS= read -r expr; do
    [ -z "$expr" ] && continue
    printf '%s' "$expr" > "$SEEDS/seed_$i"
    i=$((i + 1))
done <<'EOF'
1+2
(1+2)*3
x+y*2
c2(1,2)
c1 4
nmul(x,y)+id(3)
sqrt(5^2+7^2)
pi
e
fac(5)
ncr(10,3)
npr(10,3)
log(100)+ln(2.718281828)
sin(pi/2)^2+cos(pi/2)^2
abs(-3)+floor(2.7)
atan2(1,1)
min(1,2)+max(3,4)
1e10/3
-2^-3
((((((1))))))
zero
((((((((((((((((((((1))))))))))))))))))))
EOF

# ASAN/UBSan add large per-input overhead; keep the seed corpus small.
if command -v zip >/dev/null 2>&1; then
    (cd "$SEEDS" && zip -q -r "$OUT/${TARGET}_seed_corpus.zip" .)
    echo "[build] seed corpus: $OUT/${TARGET}_seed_corpus.zip ($(ls -1 "$SEEDS" | wc -l) seeds)"
else
    echo "[build] zip not available; seeds left in $SEEDS"
fi

# --- self-check: instrumentation must be present and exercising code ---------
echo "[build] verifying instrumentation of $OUT/$TARGET ..."
nm "$OUT/$TARGET" 2>/dev/null | grep -q "LLVMFuzzerTestOneInput" \
    && echo "[build] ok: harness symbol LLVMFuzzerTestOneInput present"
strings "$OUT/$TARGET" | grep -q "##SIG_AFL_PERSISTENT##" \
    && echo "[build] ok: AFL++ persistent-mode marker present"
strings "$OUT/$TARGET" | grep -q "##SIG_AFL_DEFER_FORKSRV##" \
    && echo "[build] ok: AFL++ deferred-forkserver marker present"

# Drive the target the way AFL++ does (shared memory + forkserver). Calling the
# binary with a plain file argument does NOT work for this driver: outside the
# forkserver it has no test-case channel and blocks/traps on argv.
MAPDIR="$WORK/showmap"
rm -rf "$MAPDIR"
set +e
/src/aflplusplus/afl-showmap -q -m none -t 5000 \
    -i "$SEEDS" -o "$MAPDIR" -- "$OUT/$TARGET" >/dev/null 2>&1
SHOWMAP_RC=$?
set -e
TUPLE_FILES=$(ls -1 "$MAPDIR" 2>/dev/null | wc -l)
echo "[build] afl-showmap: rc=$SHOWMAP_RC, coverage maps produced=$TUPLE_FILES"
if [ "$TUPLE_FILES" -gt 0 ]; then
    echo "[build] ok: target runs under the AFL++ forkserver and reports coverage"
    for f in "$MAPDIR"/*; do
        [ -e "$f" ] || continue
        echo "[build]   $(basename "$f"): $(wc -l < "$f") tuples"
    done
else
    echo "WARNING: afl-showmap produced no coverage maps; instrumentation may be broken" >&2
fi

echo "=================================================================="
echo "[build] DONE. Output: $OUT"
ls -la "$OUT"
echo "=================================================================="
