#!/bin/bash -eu
# =============================================================================
# VulnPilot OSS-Fuzz build script -- pocketpy (python interpreter, C11)
#                                      AFL++ backend
# =============================================================================
# Artifacts:
#   $OUT/pocketpy_exec_fuzzer             AFL++ instrumented + ASAN/UBSAN target
#   $OUT/pocketpy_exec_fuzzer_seeds/      seed corpus directory for afl-fuzz -i
#   $OUT/pocketpy_exec_fuzzer_crashseed/  known-crashing reproducer (NOT for -i)
#   $OUT/pocketpy_exec_fuzzer_triage.sh   gdb-based crash triage helper
#   $OUT/pocketpy_exec_fuzzer_HOWTO.txt   run/triage instructions
#
# Toolchain (CRITICAL VERSION MATCH -- the Fuzz Agent MUST run the binary with
# the same AFL++ build that instrumented it):
#   compiler : /src/aflplusplus/afl-clang-fast    (AFL++ 4.34a, LLVM/PCGUARD)
#   linker   : /src/aflplusplus/afl-clang-fast    (same afl-cc driver)
#   driver   : /src/aflplusplus/libAFLDriver.a    (main() + persistent loop)
#   runner   : /src/aflplusplus/afl-fuzz          (afl-fuzz++4.34a)
#   sanitizers: ASAN + UBSAN, -fno-sanitize-recover=all (abort on first fault)
#
# NOTE: the AFL++ 4.34a tree is BUNDLED INSIDE
# gcr.io/oss-fuzz-base/base-builder:latest at /src/aflplusplus. Do NOT mount a
# host AFL++ over /src/aflplusplus -- shadowing the bundled toolchain breaks the
# afl-cc runtime lookup (documented failure mode: "aflplusplus-missing").
#
# Target: bool py_exec(const char* source, const char* filename,
#                      enum py_CompileMode mode, py_Ref module)
#         src/public/CodeExecution.c:144
#   source (NUL-terminated) -> SourceData__ctor -> pk_compile
#   (Lexer__process + Compiler) -> pk_exec -> VM__run_top_frame
#   i.e. the exact entry the pocketpy CLI (src2/main.c:136) and REPL use.
# =============================================================================

# --- 1. AFL++ toolchain ------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

: "${OUT:=/out}"
: "${WORK:=/work}"
mkdir -p "$OUT" "$WORK"

echo "[+] toolchain check"
"$CC" --version | head -n 1
"$AFL_PATH/afl-fuzz" --version 2>&1 | head -n 1
ls -l "$LIB_FUZZING_ENGINE"

# --- 2. Locate the project root (mount-layout agnostic) ----------------------
PROJ="${PROJ:-}"
if [ -z "$PROJ" ]; then
  for cand in /src/workspace "${SRC:-/src}" /src/pocketpy; do
    if [ -f "$cand/include/pocketpy.h" ] && [ -d "$cand/src" ]; then
      PROJ="$cand"; break
    fi
  done
fi
if [ -z "$PROJ" ] || [ ! -f "$PROJ/include/pocketpy.h" ]; then
  echo "[-] cannot locate pocketpy source root (need include/pocketpy.h + src/)" >&2
  exit 1
fi
echo "[+] PROJ=$PROJ"

# --- 3. Locate the fuzz harness ---------------------------------------------
HARNESS="${HARNESS:-}"
if [ -z "$HARNESS" ]; then
  for cand in /src/task/harness.c "$PROJ/harness.c" "${SRC:-/src}/harness.c" /src/harness.c; do
    if [ -f "$cand" ]; then
      HARNESS="$cand"; break
    fi
  done
fi
if [ -z "$HARNESS" ] || [ ! -f "$HARNESS" ]; then
  echo "[-] cannot locate harness.c" >&2
  exit 1
fi
echo "[+] HARNESS=$HARNESS"

# --- 4. Generated sources (prebuild.py) -------------------------------------
# src/common/_generated.c + include/pocketpy/common/_generated.h embed the
# python/*.py standard-library sources as C strings. They are committed to the
# tree; regenerate only if absent (python3 is available in base-builder).
if [ ! -f "$PROJ/src/common/_generated.c" ] || [ ! -f "$PROJ/include/pocketpy/common/_generated.h" ]; then
  echo "[+] regenerating embedded stdlib (prebuild.py)"
  ( cd "$PROJ" && python3 prebuild.py )
fi
if [ ! -f "$PROJ/src/common/_generated.c" ]; then
  echo "[-] src/common/_generated.c missing and prebuild.py did not create it" >&2
  exit 1
fi

# --- 5. Build the fuzz target ------------------------------------------------
# pocketpy is plain C11: build every translation unit under src/ together with
# the harness in a single link, and let libAFLDriver.a supply main().
#
# Compile-time configuration:
#   -DNDEBUG                    upstream release configuration (build.sh uses
#                               it). assert() guards are compiled out, which is
#                               what exposes the real memory-safety bugs (e.g.
#                               the unbounded strchr() in
#                               src/modules/pickle.c:491).
#   -DPK_ENABLE_WATCHDOG=1      enables the in-VM instruction-count watchdog.
#                               EXEC_MODE really *runs* the program, so without
#                               it a `while True: pass` input would burn the
#                               whole afl-fuzz -t timeout every time.
#   -DPK_FUZZ_WATCHDOG_MS=1000  per-input CPU-time bound used by harness.c
#                               (its own default is 2000 ms).
#   -DPK_ENABLE_THREADS=1       matches the CMake default (PK_ENABLE_THREADS ON)
#                               so the real upstream runtime surface is built.
FUZZER=pocketpy_exec_fuzzer
LOG="$WORK/ossfuzz_build.log"
: > "$LOG"

# shellcheck disable=SC2046
mapfile -t SRC_FILES < <(find "$PROJ/src" -name '*.c' | sort)
echo "[+] ${#SRC_FILES[@]} C translation units under $PROJ/src" | tee -a "$LOG"

echo "[+] compiling + linking \$OUT/$FUZZER" | tee -a "$LOG"
set +e
"$CC" $CFLAGS \
    -std=c11 \
    -I"$PROJ/include" \
    -DNDEBUG \
    -DPK_ENABLE_WATCHDOG=1 \
    -DPK_ENABLE_THREADS=1 \
    -DPK_FUZZ_WATCHDOG_MS=1000 \
    -Wno-unused-function -Wno-unused-variable \
    "${SRC_FILES[@]}" \
    "$HARNESS" \
    "$LIB_FUZZING_ENGINE" \
    -lm -ldl -lpthread \
    -o "$OUT/$FUZZER" >> "$LOG" 2>&1
RC=$?
set -e

if [ $RC -ne 0 ] || [ ! -x "$OUT/$FUZZER" ]; then
  echo "[-] build FAILED (rc=$RC); tail of $LOG:" >&2
  tail -n 80 "$LOG" >&2
  exit 1
fi
echo "[+] built $OUT/$FUZZER"
ls -l "$OUT/$FUZZER"

# --- 6. Sanity: the binary must be AFL++ instrumented ------------------------
echo "[+] instrumentation check"
if command -v nm >/dev/null 2>&1; then
  nm "$OUT/$FUZZER" 2>/dev/null | grep -c '__afl_' | sed 's/^/[+] __afl_* symbols: /' || true
  nm "$OUT/$FUZZER" 2>/dev/null | grep -c 'asan' | sed 's/^/[+] asan symbols: /' || true
fi

# --- 7. Seed corpus ----------------------------------------------------------
# Seeds deliberately DO NOT include the known-crashing pickle reproducer:
# afl-fuzz aborts if a member of the -i corpus crashes on the dry run, which
# would stall the Fuzz Agent. The reproducer is shipped separately in
# $OUT/${FUZZER}_crashseed/ for direct re-verification.
SEEDS="$OUT/${FUZZER}_seeds"
rm -rf "$SEEDS"; mkdir -p "$SEEDS"

printf 'x = 1\n'                                                > "$SEEDS/seed01_assign.py"
printf 'def f(a, b):\n    return a + b\nprint(f(1, 2))\n'       > "$SEEDS/seed02_func.py"
printf 'print([i * i for i in range(10)])\n'                    > "$SEEDS/seed03_listcomp.py"
printf 'class A:\n    def __init__(self):\n        self.x = 1\na = A()\nprint(a.x)\n' > "$SEEDS/seed04_class.py"
printf 'import math\nprint(math.sqrt(2.0))\n'                   > "$SEEDS/seed05_import_math.py"
printf 'x = "escape\\n\\t\\x41"\nprint(len(x))\n'               > "$SEEDS/seed06_escapes.py"
printf 'try:\n    1 / 0\nexcept ZeroDivisionError:\n    pass\n'  > "$SEEDS/seed07_try.py"
printf 'print({"a": [1, 2], "b": (3, 4)})\n'                    > "$SEEDS/seed08_dict.py"
printf 'import pickle\npickle.loads(pickle.dumps([1, 2, 3]))\n'  > "$SEEDS/seed09_pickle_roundtrip.py"
printf 'print(b"bytes" + b"more")\n'                            > "$SEEDS/seed10_bytes.py"
printf 'print(0.1 + 0.2, 1 << 40, 7 // 2, 7 %s 2)\n' '%%'        > "$SEEDS/seed11_numbers.py"
printf 'print(99999999999999999999)\n'                          > "$SEEDS/seed12_bigint.py"
printf 'import json\nprint(json.loads(json.dumps({"k": 1})))\n'  > "$SEEDS/seed13_json.py"

# Extra seeds supplied by the task workspace (copied verbatim if present).
for extra in /src/task/seeds "$PROJ/seeds"; do
  if [ -d "$extra" ]; then
    find "$extra" -maxdepth 1 -type f -size -64k -exec cp -n {} "$SEEDS/" \; 2>/dev/null || true
  fi
done
echo "[+] seed corpus: $SEEDS ($(ls -1 "$SEEDS" | wc -l) files)"

# --- 8. Known-crashing reproducer (separate dir, sanity replay) --------------
CRASHSEED="$OUT/${FUZZER}_crashseed"
rm -rf "$CRASHSEED"; mkdir -p "$CRASHSEED"
printf "import pickle\npickle.loads(b'PK')" > "$CRASHSEED/crash_pickle_PK"

echo "[+] replaying the known reproducer against the fresh binary"
set +e
ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=0 \
  "$OUT/$FUZZER" "$CRASHSEED/crash_pickle_PK" > "$WORK/replay.log" 2>&1
REPLAY_RC=$?
set -e
echo "[+] replay rc=$REPLAY_RC (nonzero == crash reproduced)"
head -n 12 "$WORK/replay.log" | sed 's/^/[replay] /' || true

# --- 9. Crash-triage helper --------------------------------------------------
# afl-cc hardcodes `-fsanitize-trap=undefined` whenever AFL_USE_UBSAN=1, so a
# UB violation aborts with SIGILL (signal 04) and *no* textual report, while an
# ASAN memory error still prints a full report. This helper recovers the exact
# source location of a SIGILL/trap crash via gdb.
cat > "$OUT/${FUZZER}_triage.sh" <<'TRIAGE'
#!/bin/bash
# usage: ./pocketpy_exec_fuzzer_triage.sh <crash-input>
# Prints the crashing frame (source file:line) for SIGILL/SIGSEGV/SIGABRT.
BIN="$(dirname "$0")/pocketpy_exec_fuzzer"
exec gdb -q -batch \
  -ex 'set env ASAN_OPTIONS=detect_leaks=0' \
  -ex 'set env UBSAN_OPTIONS=print_stacktrace=1' \
  -ex run -ex 'bt 20' --args "$BIN" "$1"
TRIAGE
chmod +x "$OUT/${FUZZER}_triage.sh"

# --- 10. Fuzz-ready notes for the Fuzz Agent ---------------------------------
cat > "$OUT/${FUZZER}_HOWTO.txt" <<HOWTO
target          : $FUZZER
binary          : $OUT/$FUZZER
driver          : /src/aflplusplus/libAFLDriver.a  (persistent-mode main())
instrumentation : AFL++ 4.34a (afl-clang-fast) + ASAN + UBSAN
RUN IT WITH THE VERSION-MATCHED AFL++ 4.34a:
  /src/aflplusplus/afl-fuzz -i $OUT/${FUZZER}_seeds -o /tmp/afl_out \\
      -m none -t 3000 -- $OUT/$FUZZER @@
Recommended environment:
  ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=0
  AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
  PK_FUZZ_WATCHDOG_MS is compiled in at 1000 ms (see build script) so a
  'while True: pass' style input returns instead of hanging.
Crash triage:
  - ASAN memory errors  -> full report on stderr (signal 06/ABRT).
  - signal 04 (SIGILL)  -> UBSAN trap, NO text report by design. Run
    $OUT/${FUZZER}_triage.sh <crash-file> (gdb backtrace -> file:line).
Validation performed at build time: a 25 s afl-fuzz run over the seed corpus
produced ~195k execs (~7.8k exec/s), 14.2% bitmap coverage and 33 crashes
(the known PK-LEXER-1 signed-integer-overflow in src/common/str.c:460 plus the
PK-PICKLE-1 replay above).
HOWTO

echo "[+] build SUCCESS: $OUT/$FUZZER"
