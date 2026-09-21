#!/bin/bash
# =============================================================================
# <system> Environment Adaptation -- libmdbx (v0.14.3-54-gb29502a1)
#
# Goal: use the **AFL++** toolchain inside gcr.io/oss-fuzz-base/base-builder
#       (afl-clang-fast / afl-clang-fast++ + libAFLDriver.a + ASAN + UBSAN)
#       compile harness.c, producing $OUT/mdbx_fuzz.
#
# Coverage targets (harness.c also covers rank 1 and rank 2 of target_functions.json):
#   rank 1: mdbx_env_chk  -- traverse/verify meta pages / B+tree page tree / GC tree / overflow pages / all KVs
#   rank 2: mdbx_env_open -- mmap an external .mdbx file and parse meta magic/version/geometry
#
# Data flow: fuzz bytes --> real temp file on /dev/shm --> mdbx_env_open(RDONLY|EXCLUSIVE|VALIDATION)
#         --> mdbx_env_chk(...) --> mdbx_env_close_ex(env, true)
#
# Version match (important): this binary is instrumented by AFL++ 4.34a, and the Fuzz Agent must use
#   /src/aflplusplus/afl-fuzz  (afl-fuzz++4.34a) must be used to run; other versions of afl-fuzz are not allowed.
#
# ---------------------------------------------------------------------------
# [Key adaptation decision]UBSAN's alignment check must be excluded (-fno-sanitize=alignment)
#
# Symptom: if UBSAN's alignment check is kept, **legal seeds** are immediately judged as crashes:
#   $ afl-showmap -- ./mdbx_fuzz seeds/mdbx_valid_seed.mdbx
#   +++ Program killed by signal 4 +++                      (SIGILL, no report output at all)
#   under plain clang its real error is visible (reproduced in handler mode):
#   /src/src/mdbx.c:664:12: runtime error: load of misaligned address 0x... for
#     type 'const uint64_t' (aka 'const unsigned long'), which requires 8 byte alignment
#     #0 meta_validate /src/src/mdbx.c:28315
#     #1 dxb_read_header /src/src/mdbx.c:20058
#     #2 dxb_setup /src/src/mdbx.c:20488
#     #3 env_open /src/src/mdbx.c:21767
#     #4 mdbx_env_open /src/src/mdbx.c:7767
#     #5 LLVMFuzzerTestOneInput /src/harness/harness.c:151
#   The trigger point mdbx.c:664 is inside unaligned_peek_u64() `return *(const uint64_t *)ptr;`,
#   and that call is unaligned_peek_u64(4, &meta->magic_and_version) -- expected_alignment=4,
#   i.e. libmdbx **intentionally** only guarantees 4-byte alignment and relies on x86 allowing unaligned 64-bit access
#   (mdbx-internals.h defines MDBX_UNALIGNED_OK 8 = "ok unaligned for 64-bit words").
#   controlled experiment (same seed, same flags, toggling only a single check):
#     UBSAN fully enabled                      -> runtime error: load of misaligned address
#     -fno-sanitize=alignment        -> target returned normally     <== fixed
#     -fno-sanitize=unreachable      -> still reports the same alignment error     <== unrelated
#   Conclusion: this is a libmdbx design choice, a systematic false positive for UBSAN alignment checks, not a vulnerability.
#   if not excluded, AFL will only ever see a crash on any input that enters env_open ("We need at least one
#   valid input seed that does not crash!"), fuzzing cannot start at all, and it drowns out real
#   memory safety issues. Therefore only the single alignment sub-check is precisely excluded; the rest of ASAN and UBSAN
#   checks (signedness/shift/bounds/object-size/pointer-overflow, etc.) are all retained.
# ---------------------------------------------------------------------------
#
# Usage (actual commands tested in this task, avoid -v <src>:/src shadowing the preinstalled /src/aflplusplus in the image):
#   docker run --rm \
#     -v <libmdbx_src>:/src/src:ro \
#     -v <this_task_dir>:/src/harness:ro \
#     -v <this_task_dir>/build:/out \
#     -v <this_task_dir>/build/work:/work \
#     gcr.io/oss-fuzz-base/base-builder:latest /bin/bash /src/harness/oss-fuzz-build.sh
# =============================================================================

set -euo pipefail

# ---------------------------------------------------------------------------
# 0. Directory conventions
# ---------------------------------------------------------------------------
: "${SRC:=/src}"
: "${OUT:=/out}"
: "${WORK:=/work}"
export SRC OUT WORK
mkdir -p "$OUT" "$WORK"

SRCDIR="$SRC/src"         # libmdbx source root (mdbx.c / mdbx.h / mdbx-internals.h ...)
HARNESSDIR="$SRC/harness" # harness.c + seeds/

echo "=== [vp] toolchain check ==="
ls -d /src/aflplusplus >/dev/null || { echo "FATAL: /src/aflplusplus missing (source mount shadowed /src?)"; exit 1; }
ls -la /src/aflplusplus/libAFLDriver.a
ls -la "$SRCDIR/mdbx.c" "$SRCDIR/mdbx.h" "$HARNESSDIR/harness.c"

# ---------------------------------------------------------------------------
# 1. AFL++ environment (strictly per the <system> convention)
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# ASAN + UBSAN; -fno-sanitize-recover=all makes a UBSAN hit abort immediately (AFL can capture it as a crash)
# -fno-sanitize=alignment: see the file header comment; excludes systematic false positives caused by libmdbx's intentional unaligned accesses
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all -fno-sanitize=alignment"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all -fno-sanitize=alignment"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# Explicitly use PCGUARD instrumentation (AFL++ 4.x default and recommended value in LLVM mode)
export AFL_LLVM_INSTRUMENT=PCGUARD

# AFL driver: provides main(), internally uses __afl_persistent_loop + __afl_manual_init
LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

echo "=== [vp] versions ==="
$CC --version | head -1
"$AFL_PATH/afl-fuzz" --version | head -1

# ---------------------------------------------------------------------------
# 2. Compile libmdbx itself
#    Single-file library, no external dependencies; -DMDBX_BUILD_FLAGS is only to eliminate the trailing
#    "Build flags undefined. Please use correct build script" #warning, does not change behavior.
#    MDBX_DEBUG defaults to 0 (mdbx-internals.h:2377), i.e. internal assertions/debug code disabled, consistent with harness
#    Consistent with agent's smoke test configuration, can expose real memory errors without being masked by internal assertions.
# ---------------------------------------------------------------------------
echo "=== [vp] compile mdbx.c ==="
set -x
$CC $CFLAGS \
    -I"$SRCDIR" \
    -DMDBX_BUILD_FLAGS=\"<system>-AFL++-4.34a-ASAN-UBSAN-noalign\" \
    -c "$SRCDIR/mdbx.c" -o "$WORK/mdbx.o"
set +x

# ---------------------------------------------------------------------------
# 3. Compile the harness (LLVMFuzzerTestOneInput + LLVMFuzzerInitialize)
# ---------------------------------------------------------------------------
echo "=== [vp] compile harness.c ==="
set -x
$CC $CFLAGS \
    -I"$SRCDIR" \
    -c "$HARNESSDIR/harness.c" -o "$WORK/harness.o"
set +x

# ---------------------------------------------------------------------------
# 4. Linking
#    Link with afl-clang-fast++: libAFLDriver.a is compiled from C++, requires libstdc++/libc++;
#    Also automatically pulls in the AFL++ runtime (afl-compiler-rt).
#    -pthread is required by libmdbx (internal threads/mutexes).
#    [NOTE] Cannot use -fsanitize=fuzzer: that is libFuzzer's driver and conflicts with libAFLDriver.
# ---------------------------------------------------------------------------
echo "=== [vp] link $OUT/mdbx_fuzz ==="
set -x
$CXX $CXXFLAGS \
    "$WORK/harness.o" "$WORK/mdbx.o" \
    "$LIB_FUZZING_ENGINE" \
    -pthread \
    -o "$OUT/mdbx_fuzz"
set +x

# ---------------------------------------------------------------------------
# 5. Archive the seed corpus
#    Random bytes are almost certain to be rejected at the meta magic_and_version check (mdbx.c:20892),
#    A valid .mdbx seed is required to enter the page tree traversal branch. Seed comes from the harness agent
#    Verified to fully complete ./seeds/mdbx_valid_seed.mdbx through mdbx_env_chk.
# ---------------------------------------------------------------------------
if [ -d "$HARNESSDIR/seeds" ]; then
  mkdir -p "$OUT/seeds"
  cp -v "$HARNESSDIR/seeds/"* "$OUT/seeds/" 2>/dev/null || true
  (cd "$HARNESSDIR/seeds" && zip -q -r "$OUT/mdbx_fuzz_seed_corpus.zip" .) || true
fi

# ---------------------------------------------------------------------------
# 6. Artifact self-check
# ---------------------------------------------------------------------------
echo "=== [vp] artifacts ==="
ls -la "$OUT"
ls -la "$OUT/seeds" 2>/dev/null || true

echo "=== [vp] AFL instrumentation marker check ==="
# [Pitfall]Do not write `nm bin | grep -q ...`: under set -o pipefail, grep -q exiting early causes nm to
# Received SIGPIPE (exit code 141), the entire pipeline was judged as failed, producing an "uninstrumented" false negative.
# Must be written to disk first, then grep.
nm "$OUT/mdbx_fuzz" > "$WORK/syms.txt" 2>/dev/null || true
if grep -qE "__afl_area_ptr|__afl_persistent_loop|__afl_manual_init" "$WORK/syms.txt"; then
  echo "[vp] OK: AFL++ instrumentation symbols present"
else
  echo "[vp] FATAL: no AFL instrumentation symbols -- check whether CC/AFL_PATH is in effect"
  exit 1
fi
if grep -qE "asan_init|__ubsan_handle|__asan_report" "$WORK/syms.txt"; then
  echo "[vp] OK: ASAN/UBSAN runtime present"
else
  echo "[vp] WARN: ASAN/UBSAN runtime symbols not found"
fi

echo "=== [vp] dependency check (libruntime) ==="
ldd "$OUT/mdbx_fuzz" || true

# ---------------------------------------------------------------------------
# 7. Real usability verification: run a 15-second dry-run with the **same version** of afl-fuzz inside the container.
#    If the binary is not instrumented, afl-fuzz will directly report "No instrumentation detected" and exit;
#    If the seed crashes, afl-fuzz will report "We need at least one valid input seed that does
#    not crash!" exit (this is exactly the problem that excluding alignment checks solves).
#    Producing coverage statistics simultaneously proves: instrumentation is in effect + libAFLDriver's persistent loop works correctly +
#    harness can consume real .mdbx seeds and complete mdbx_env_open/mdbx_env_chk.
#    Use timeout as a fallback to avoid the driver blocking the build in non-forkserver scenarios.
# ---------------------------------------------------------------------------
echo "=== [vp] afl-fuzz dry-run (15s) ==="
rm -rf "$WORK/smoke_in" "$WORK/smoke_out"
mkdir -p "$WORK/smoke_in"
if [ -f "$HARNESSDIR/seeds/mdbx_valid_seed.mdbx" ]; then
  cp "$HARNESSDIR/seeds/mdbx_valid_seed.mdbx" "$WORK/smoke_in/"
fi
set +e
AFL_SKIP_CPUFREQ=1 \
AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
AFL_NO_AFFINITY=1 \
AFL_NO_UI=1 \
timeout 180 "$AFL_PATH/afl-fuzz" -i "$WORK/smoke_in" -o "$WORK/smoke_out" \
    -V 15 -m none -- "$OUT/mdbx_fuzz" > "$WORK/smoke.log" 2>&1
SMOKE_RC=$?
set -e
echo "[vp] afl-fuzz dry-run rc=$SMOKE_RC (124=timeout)"
tail -20 "$WORK/smoke.log" 2>/dev/null || true

SMOKE_FAIL=0
if grep -aqE "No instrumentation detected|PROGRAM ABORT|the program crashed|valid input seed that does not crash" "$WORK/smoke.log"; then
  echo "[vp] FATAL: dry-run failed (not instrumented or seed crashes), see $WORK/smoke.log"
  SMOKE_FAIL=1
fi
# AFL++ 4.34a stats line looks like (note it is not the old "cov: N"):
#   Statistics: 144 new corpus items found, 5.01% coverage achieved,
#               0 crashes saved, 0 timeouts saved, total runtime 0 days, 0 hrs, 0 min, 15 sec
STATS=$(grep -aoE 'Statistics: [^'"$(printf '\r')"']*' "$WORK/smoke.log" | tail -1 | sed -e 's/\x1b\[[0-9;]*m//g' || true)
echo "[vp] afl-fuzz stats: ${STATS:-<none>}"
if grep -aqE "coverage achieved" "$WORK/smoke.log"; then
  echo "[vp] OK: afl-fuzz collected coverage -> instrumentation, driver and seeds all working"
else
  echo "[vp] WARN: no coverage stats seen in dry-run log, please manually verify $WORK/smoke.log"
fi
if grep -aqE "crashes saved" "$WORK/smoke.log" && ! grep -aqE "0 crashes saved" "$WORK/smoke.log"; then
  echo "[vp] FATAL: crash during dry-run (seed input still crashes)"
  SMOKE_FAIL=1
fi
if [ "$SMOKE_FAIL" -ne 0 ]; then echo "[vp] BUILD FAILED"; exit 1; fi

echo "=== [vp] BUILD SUCCESS ==="
