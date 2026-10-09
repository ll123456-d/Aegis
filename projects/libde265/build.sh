#!/bin/bash -eu
################################################################################
# oss-fuzz-build.sh - libde265 (HEVC / H.265 decoder) - AFL++ build
#
# Fuzz target : de265_push_data (rank 1) driven by the VulnPilot harness.c
#               LLVMFuzzerTestOneInput -> de265_push_data -> de265_flush_data
#               -> de265_decode loop -> de265_free_decoder
# Toolchain   : afl-clang-fast / afl-clang-fast++ (AFL++ 4.34a)
#               + /src/aflplusplus/libAFLDriver.a (provides main())
#               + ASAN + UBSAN (explicit check list, see note B)
# Backend     : afl++  (Fuzz Agent MUST use /src/aflplusplus/afl-fuzz 4.34a)
#
# Verified invocation (from the host):
#   docker run --rm \
#     -v <project-src>:/src/libde265 \
#     -v <task-workspace>:/ws \
#     -e SRC=/src/libde265 -e OUT=/ws/out -e WORK=/ws/work -e TASK=/ws \
#     gcr.io/oss-fuzz-base/base-builder:latest /bin/bash /ws/oss-fuzz-build.sh
#
# ---------------------------------------------------------------------------
# Hard-won constraints (do NOT "simplify" these away - all verified by running)
# ---------------------------------------------------------------------------
# A) MOUNT LAYOUT: never mount the project source directly at /src.  The
#    base-builder image ships its own AFL++ toolchain at /src/aflplusplus
#    (afl-fuzz++4.34a + libAFLDriver.a); mounting over /src would shadow it and
#    the build would lose the version-matched driver.  Source lives at
#    /src/libde265 instead.
#
# B) THE LITERAL WORD "undefined" MUST NOT APPEAR IN CFLAGS/CXXFLAGS.
#    Verified on this image: when afl-cc sees `-fsanitize=address,undefined` (or
#    any `-fsanitize=undefined`) it re-writes the sanitizer list and appends
#    `-fsanitize-trap=<long list>`, which OVERRIDES the user's own
#    -fno-sanitize-* options.  Consequences measured on the first build of this
#    project (variant-1 binary):
#      * 14 `__clang_trap_msg$Undefined Behavior Sanitizer$...` strings were
#        embedded (Alignment assumption violated / Function called with
#        mismatched signature / Integer addition overflowed / Pointer arithmetic
#        overflowed bounds / Shift exponent too large / Type mismatch in
#        operation / ...).
#      * -fsanitize-trap compiles UB to `ud2` => the process dies with SIGILL
#        and ZERO diagnostic output, so every benign-UB hit is indistinguishable
#        from a real memory-safety crash.  Media codecs are full of benign UB on
#        mutated input, so this silently destroys triage quality.
#      * It also re-enables -fsanitize=function / alignment / signed-overflow /
#        pointer-overflow, which are known false-positive sources here.
#    FIX: pass an explicit UBSAN check list (never the `undefined` keyword).
#    Verified after the change: `__clang_trap_msg` count = 0, while 98
#    `__ubsan_handle_*` references remain, i.e. UBSAN diagnostics are intact.
#
# C) AFL_USE_UBSAN MUST NOT BE SET AT ALL (not even to 0): afl-cc tests
#    getenv("AFL_USE_UBSAN"), so merely defining the variable enables the
#    enhanced injection described in (B).  It is explicitly unset below.
#
# D) MAP SIZE: the instrumented map needs 57232 entries, i.e. below the AFL
#    default of 65536, so afl-fuzz works without AFL_MAP_SIZE.  Setting
#    AFL_MAP_SIZE=262144 is harmless and is what the validation runs used.
#
# E) BUILD TYPE: Debug (no NDEBUG).  This matches the harness author's
#    validation (the in-tree asserts in bitstream.cc / cabac.cc stay active as
#    extra malformed-input detectors).  The -O1 from the base-builder CFLAGS is
#    preserved (CMake only appends -g for the Debug config), so speed does not
#    collapse to -O0.
################################################################################

export SRC="${SRC:-/src/libde265}"
export OUT="${OUT:-/out}"
export WORK="${WORK:-/work}"
export TASK="${TASK:-/ws}"

# ---------------------------------------------------------------------------
# AFL++ toolchain (version match with the fuzzing driver is critical)
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

export AFL_USE_ASAN=1
unset AFL_USE_UBSAN 2>/dev/null || true
unset AFL_UBSAN 2>/dev/null || true
export AFL_IGNORE_UNKNOWN_ENVS=1

# Explicit UBSAN check list: memory-safety relevant checks only.  Deliberately
# excludes alignment / function / signed-integer-overflow / shift-* /
# pointer-overflow / float-cast-overflow, which are well-known benign-UB false
# positives in media decoders (and are additionally what (B) would force back
# in as traps).
UBSAN_CHECKS="array-bounds,bool,builtin,enum,integer-divide-by-zero"
UBSAN_CHECKS="$UBSAN_CHECKS,nonnull-attribute,null,object-size,return"
UBSAN_CHECKS="$UBSAN_CHECKS,returns-nonnull-attribute,unreachable,vla-bound"

SAN_FLAGS="-fsanitize=address,$UBSAN_CHECKS -fno-sanitize-recover=all -fno-omit-frame-pointer -g"
export CFLAGS="${CFLAGS:-} $SAN_FLAGS"
export CXXFLAGS="${CXXFLAGS:-} $SAN_FLAGS"

mkdir -p "$OUT" "$WORK"

# Locate the harness: it is shipped in the task workspace, not inside the tree.
HARNESS=""
for cand in "$TASK/harness.c" "$SRC/harness.c" "$WORK/harness.c"; do
  if [ -f "$cand" ]; then HARNESS="$cand"; break; fi
done
if [ -z "$HARNESS" ]; then
  echo "FATAL: harness.c not found (looked in $TASK, $SRC, $WORK)" >&2
  exit 1
fi

echo "=== [1/5] toolchain check ==="
"$CC"  --version | head -1
"$CXX" --version | head -1
ls -l "$LIB_FUZZING_ENGINE"
"$AFL_PATH/afl-fuzz" --version 2>&1 | head -1
echo "harness : $HARNESS"
echo "ubsan   : $UBSAN_CHECKS"

echo "=== [2/5] cmake configure + build libde265.a (AFL++ instrumented) ==="
BUILD_DIR="$WORK/build"
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"

cmake -S "$SRC" -B "$BUILD_DIR" \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_CXX_COMPILER="$CXX" \
  -DCMAKE_C_FLAGS="$CFLAGS" \
  -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
  -DCMAKE_BUILD_TYPE=Debug \
  -DBUILD_SHARED_LIBS=OFF \
  -DENABLE_DECODER=ON \
  -DENABLE_ENCODER=OFF \
  -DENABLE_SDL=OFF \
  -DENABLE_SHERLOCK265=OFF \
  -DENABLE_INTERNAL_DEVELOPMENT_TOOLS=OFF \
  -DWITH_FUZZERS=OFF \
  -DFORCE_FULL_VISIBILITY=ON

cmake --build "$BUILD_DIR" --target de265 -j"$(nproc)"

LIBDE265_A="$BUILD_DIR/libde265/libde265.a"
test -f "$LIBDE265_A"
echo "static lib: $LIBDE265_A"

echo "=== [3/5] compile harness + link fuzz target ==="
# The harness is plain C (valid C11) - compile it with the C driver so both the
# "libde265/de265.h" include and LLVMFuzzerTestOneInput keep C linkage.
#   -I$SRC       : for "libde265/de265.h"
#   -I$BUILD_DIR : for the CMake-generated <libde265/de265-version.h>
"$CC" $CFLAGS -std=c11 -I"$SRC" -I"$BUILD_DIR" -I"$SRC/libde265" \
  -c "$HARNESS" -o "$WORK/harness.o"

"$CXX" $CXXFLAGS \
  "$WORK/harness.o" \
  "$LIBDE265_A" \
  "$LIB_FUZZING_ENGINE" \
  -lpthread -lm -ldl \
  -o "$OUT/de265_push_data_fuzzer"

# Generic alias so tooling that expects "$OUT/fuzzer" keeps working.
ln -sf de265_push_data_fuzzer "$OUT/fuzzer"

echo "=== [4/5] hard verification of the produced binary ==="
strings "$OUT/de265_push_data_fuzzer" | grep -q "__afl_area_ptr" \
  || { echo "FATAL: no AFL++ instrumentation" >&2; exit 1; }
echo "OK: AFL++ instrumentation present (__afl_area_ptr)"

TRAPS=$(strings "$OUT/de265_push_data_fuzzer" | grep -c "__clang_trap_msg" || true)
if [ "$TRAPS" -ne 0 ]; then
  echo "FATAL: afl-cc injected -fsanitize-trap ($TRAPS trap messages); UB would" >&2
  echo "       become silent SIGILL.  Check that CFLAGS contains no 'undefined'." >&2
  exit 1
fi
echo "OK: no -fsanitize-trap injection (no __clang_trap_msg)"

strings "$OUT/de265_push_data_fuzzer" | grep -q "__ubsan_handle_" \
  || { echo "FATAL: UBSAN runtime not linked" >&2; exit 1; }
echo "OK: UBSAN runtime linked (__ubsan_handle_*)"
strings "$OUT/de265_push_data_fuzzer" | grep -q "__asan_init" \
  || { echo "FATAL: ASAN runtime not linked" >&2; exit 1; }
echo "OK: ASAN runtime linked (__asan_init)"

echo "=== [5/5] seed corpus + smoke test ==="
# Small seeds are important: the real 50 kB stream takes ~0.8 s per exec under
# ASAN, while the truncated seeds run in a few ms (measured 1.58 -> 8.37 exec/s).
rm -rf "$OUT/seeds"
mkdir -p "$OUT/seeds"
if [ -f "$SRC/testdata/girlshy.h265" ]; then
  head -c   256 "$SRC/testdata/girlshy.h265" > "$OUT/seeds/girlshy_256"
  head -c  1024 "$SRC/testdata/girlshy.h265" > "$OUT/seeds/girlshy_1k"
  head -c  4096 "$SRC/testdata/girlshy.h265" > "$OUT/seeds/girlshy_4k"
  head -c 16384 "$SRC/testdata/girlshy.h265" > "$OUT/seeds/girlshy_16k"
  cp "$SRC/testdata/girlshy.h265" "$OUT/seeds/girlshy_full"
fi
printf '\x00\x00\x00\x01\x40\x01\x10\x00\x00\x00\x01\x42\x01\x01' > "$OUT/seeds/vps_like"
printf '\x00\x00\x01\x40\x01' > "$OUT/seeds/annexb"
if [ -d "$TASK/seeds" ] && [ -n "$(ls -A "$TASK/seeds" 2>/dev/null)" ]; then
  cp "$TASK"/seeds/* "$OUT/seeds/" 2>/dev/null || true
fi
( cd "$OUT/seeds" && zip -q -j "$OUT/de265_push_data_fuzzer_seed_corpus.zip" ./* )

# Smoke test: librAFLDriver accepts file arguments and must exit 0 on a clean
# input.  A non-zero return here means a benign-UB trap or a real defect.
SMOKE_FAIL=0
for s in "$OUT/seeds/girlshy_full" "$OUT/seeds/girlshy_256"; do
  [ -f "$s" ] || continue
  rc=0
  AFL_QUIET=1 ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 \
    "$OUT/de265_push_data_fuzzer" "$s" > "$WORK/smoke.log" 2>&1 || rc=$?
  echo "smoke $(basename "$s"): rc=$rc"
  [ "$rc" -ne 0 ] && { tail -5 "$WORK/smoke.log"; SMOKE_FAIL=1; }
done
if [ "$SMOKE_FAIL" -ne 0 ]; then
  echo "FATAL: smoke test failed on a clean input" >&2
  exit 1
fi
echo "OK: smoke test clean on real HEVC input"

echo "=== BUILD OUTPUT ==="
ls -l "$OUT"
echo "=== BUILD OK ==="
echo "Backend      : afl++"
echo "Fuzz driver  : /src/aflplusplus/afl-fuzz  (afl-fuzz++4.34a, version-matched)"
echo "AFL driver   : $LIB_FUZZING_ENGINE"
echo "Map size     : 57232 (below the AFL default 65536 -> AFL_MAP_SIZE not required)"
