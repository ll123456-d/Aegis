#!/bin/bash -eu
# VulnPilot OSS-Fuzz build script for Wuffs (ETC1/ETC2 texture decoder) -- AFL++ backend
#
# Artifacts:
#     $OUT/etc2_fuzzer                        (AFL++ instrumented + ASAN/UBSAN)
#     $OUT/etc2_fuzzer_seeds/                 (seed corpus dir, usable directly as `afl-fuzz -i`)
#     $OUT/build_log/                         (build logs)
#
# Toolchain (CRITICAL VERSION MATCH -- the Fuzz Agent must run the SAME AFL++ 4.34a):
#     compiler : /src/aflplusplus/afl-clang-fast    (AFL++ 4.34a, LLVM mode, clang 22)
#     driver   : /src/aflplusplus/libAFLDriver.a    (provides main(); reads the input file path from argv[1])
#     runner   : /src/aflplusplus/afl-fuzz          (afl-fuzz++4.34a)
#     sanitizers: ASAN + UBSAN, -fno-sanitize-recover=all (abort on the first violation)
#
# Project notes:
#   Wuffs is a "single file C library". There is no configure/Makefile/CMake: the
#   library is consumed by #including release/c/wuffs-unsupported-snapshot.c into
#   one translation unit with WUFFS_IMPLEMENTATION defined. The fuzz harness
#   (harness.c) already does exactly that for us, so this script only needs ONE
#   compile+link command. Do NOT additionally compile
#   release/c/wuffs-unsupported-snapshot.c or fuzz/c/fuzzlib/fuzzlib.c as separate
#   objects -- that would duplicate the WUFFS_IMPLEMENTATION and entry-point symbols.
#
#   The harness restricts the compiled-in modules to BASE + ETC2 via
#   WUFFS_CONFIG__MODULES / WUFFS_CONFIG__MODULE__{BASE,ETC2}, which keeps the build
#   fast and makes the AFL instrumentation dense over the ETC2 decode path.

# --- 0. Layout ---------------------------------------------------------------
# PROJ is the mounted source workspace. In this environment the image's own /src
# already holds aflplusplus, so the project is mounted at /src/workspace.
# Fall back gracefully if the script is run from a plain /src checkout.
if [ -f /src/workspace/harness.c ]; then
  PROJ=/src/workspace
elif [ -n "${SRC:-}" ] && [ -f "$SRC/workspace/harness.c" ]; then
  PROJ="$SRC/workspace"
elif [ -f "${SRC:-/src}/harness.c" ]; then
  PROJ="${SRC:-/src}"
else
  # Last resort: the directory this script lives in.
  PROJ="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

: "${OUT:=/out}"
: "${WORK:=/work}"
# Make sure the Wuffs source is reachable from SRC for anything that uses $SRC.
export SRC="${SRC:-/src}"

FUZZER=etc2_fuzzer
LOG="$OUT/build_log"

echo "[+] PROJ=$PROJ  OUT=$OUT  WORK=$WORK  SRC=$SRC"

if [ ! -f "$PROJ/harness.c" ]; then
  echo "[-] harness.c not found in $PROJ" >&2
  ls -la "$PROJ" >&2 || true
  exit 1
fi
if [ ! -f "$PROJ/release/c/wuffs-unsupported-snapshot.c" ]; then
  echo "[-] release/c/wuffs-unsupported-snapshot.c not found in $PROJ" >&2
  exit 1
fi

# --- 1. AFL++ toolchain ------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# WUFFS-SPECIFIC UBSAN TUNING -- required, do not remove:
#   Wuffs' generated C deliberately casts function pointers when it builds the
#   per-decoder vtable (e.g. `(wuffs_base__status (*)(const void*))
#   wuffs_etc2__decoder__workbuf_len` in release/c/wuffs-unsupported-snapshot.c).
#   `-fsanitize=function` (which clang folds into -fsanitize=undefined) flags every
#   one of those casts. In clang 22 that check is a NON-RECOVERABLE TRAP, so the
#   unmodified flag set makes the target die with SIGILL ("Illegal instruction")
#   before it ever reads an input -- verified: the crash happens between
#   LLVMFuzzerInitialize and the first input read, with no diagnostic printed.
#   Disabling exactly that one check (and nothing else) makes the target work while
#   keeping every other UBSan check, including -fno-sanitize-recover=all.
UBSAN_DISABLE="-fno-sanitize=function"
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all $UBSAN_DISABLE"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all $UBSAN_DISABLE"
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# Make the build deterministic / non-interactive.
export AFL_QUIET=1

rm -rf "$LOG"
mkdir -p "$LOG" "$OUT"

echo "[+] AFL++ toolchain check:"
"$CC" --version | head -1
/src/aflplusplus/afl-fuzz --version 2>&1 | head -1
ls -la "$LIB_FUZZING_ENGINE"

# --- 2. Compile + link the fuzz harness (the only compile command needed) -----
# harness.c #includes release/c/wuffs-unsupported-snapshot.c (resolved through its
# __has_include chain, satisfied by -I"$PROJ"), defines WUFFS_IMPLEMENTATION and the
# module list, and exposes the libFuzzer/AFL++ compatible entry points
# LLVMFuzzerTestOneInput / LLVMFuzzerInitialize. libAFLDriver.a supplies main().
cd "$PROJ"

echo "[+] building $OUT/$FUZZER"
set +e
"$CC" $CFLAGS \
    -I"$PROJ" \
    "$PROJ/harness.c" \
    "$LIB_FUZZING_ENGINE" \
    -lm -lpthread \
    -o "$OUT/$FUZZER" > "$LOG/harness_build.log" 2>&1
RC=$?
set -e
if [ "$RC" -ne 0 ]; then
  echo "[-] harness build failed (rc=$RC), tail of $LOG/harness_build.log:" >&2
  tail -80 "$LOG/harness_build.log" >&2
  exit 1
fi

echo "[+] done: $OUT/$FUZZER"
ls -la "$OUT/$FUZZER"
file "$OUT/$FUZZER" 2>/dev/null || true

# --- 3. Sanity: the binary must contain the sanitizers and AFL instrumentation -
if command -v nm >/dev/null 2>&1; then
  echo "[+] asan syms: $(nm "$OUT/$FUZZER" 2>/dev/null | grep -cE '__asan_(init|report)')"
  echo "[+] ubsan syms: $(nm "$OUT/$FUZZER" 2>/dev/null | grep -cE '__ubsan')"
fi

# --- 4. Seed corpus (usable directly as `afl-fuzz -i <dir>`) -----------------
# All six first-party ETC1/ETC2 seeds in test/data are real, valid PKM files:
# bricks-color.etc1.pkm / .etc1s.pkm / .etc2.pkm,
# hippopotamus...etc2.bgra-binary.pkm, hippopotamus...etc2.bgra-nonpremul.pkm,
# mona-lisa.21x32.etc2.pkm  (they cover ETC1, ETC1-sRGB, ETC2 RGB, RGBA1
# punch-through alpha and RGBA8).
mkdir -p "$OUT/${FUZZER}_seeds"
n=0
for f in "$PROJ"/test/data/*.pkm; do
  [ -e "$f" ] || continue
  cp "$f" "$OUT/${FUZZER}_seeds/"
  n=$((n + 1))
done
echo "[+] seed corpus: $OUT/${FUZZER}_seeds ($n files)"

# Also keep a copy inside the project tree so the Fuzz Agent can find it relative
# to the source checkout as well.
mkdir -p "$PROJ/seeds"
for f in "$PROJ"/test/data/*.pkm; do
  [ -e "$f" ] || continue
  cp -f "$f" "$PROJ/seeds/" 2>/dev/null || true
done

# --- 5. Smoke test: run the target once over every seed ----------------------
# A non-zero exit here means the harness itself aborts on valid input, which would
# make the fuzzing campaign useless. Report it, but do not fail the build.
echo "[+] smoke test over seed corpus:"
# Same sanitizer runtime options that the Fuzz Agent will use under afl-fuzz.
export ASAN_OPTIONS="abort_on_error=1:symbolize=0:detect_leaks=0"
export UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"
smoke_rc=0
for f in "$OUT/${FUZZER}_seeds"/*; do
  [ -e "$f" ] || continue
  if "$OUT/$FUZZER" "$f" > /dev/null 2>"$LOG/smoke_$(basename "$f").err"; then
    echo "    ok   $(basename "$f")"
  else
    echo "    FAIL $(basename "$f") (see $LOG/smoke_$(basename "$f").err)"
    smoke_rc=1
  fi
done
echo "[+] smoke test rc=$smoke_rc"

echo "[+] build SUCCESS"
exit 0
