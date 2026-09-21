#!/bin/bash
# oss-fuzz-build.sh -- libconfini (madmurphy/libconfini) fuzz target build.
#
# BACKEND: AFL++ (afl-clang-fast / afl-clang-fast++ + libAFLDriver.a + ASAN + UBSAN)
#
# libconfini is a single-file C INI parser (src/confini.c + src/confini.h) with
# no external dependencies beyond libc, so no autotools/configure is needed for
# the fuzz target: we compile the library translation unit and the harness
# directly with afl-clang-fast and link the AFL++ libFuzzer-compatible driver
# (libAFLDriver.a), which supplies main() and loops LLVMFuzzerTestOneInput.
#
# SANITIZERS: ASAN + UBSAN, non-recovering (task requirement). AFL_USE_ASAN /
# AFL_USE_UBSAN make afl-cc add the sanitizer runtime; the explicit
# -fsanitize=address,undefined in CFLAGS is belt-and-braces per the task spec.
#
# CRITICAL VERSION MATCH: the binary is instrumented by AFL++ 4.34a. The Fuzz
# Agent MUST drive it with /src/aflplusplus/afl-fuzz (the SAME version), e.g.
#   AFL_AUTORESUME=1 /src/aflplusplus/afl-fuzz -i <seeds> -o <out> -- $OUT/confini_fuzzer @@
set -euxo pipefail

###############################################################################
# 1. Toolchain environment
###############################################################################
# $SRC / $OUT / $WORK are provided by the OSS-Fuzz base-builder (/src /out /work).
# Defensive defaults keep the script runnable in a bare container too.
export SRC="${SRC:-/src}"
export OUT="${OUT:-/out}"
export WORK="${WORK:-/work}"
mkdir -p "$OUT" "$WORK"

# AFL++ toolchain (afl-clang-fast, NOT clang / NOT afl-gcc).
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# Task-required sanitizer configuration: ASAN + UBSAN, non-recovering.
# $CFLAGS comes from the base-builder (-O1 -fno-omit-frame-pointer
# -gline-tables-only -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION ...).
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"

# AFL++ sanitizer integration. These env vars make afl-cc append the matching
# sanitizer runtime to its own instrumentation build.
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# Fuzz engine: the AFL++ libFuzzer-compatible driver provides main().
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a
if [ ! -f "$LIB_FUZZING_ENGINE" ]; then
  echo "ERROR: $LIB_FUZZING_ENGINE not found -- is AFL++ installed in the base-builder?" >&2
  exit 1
fi

ASAN_OPTIONS="detect_leaks=0:abort_on_error=1:symbolize=0"
export ASAN_OPTIONS
UBSAN_OPTIONS="halt_on_error=1"
export UBSAN_OPTIONS

echo "=== AFL++ toolchain ==="
echo "CC=$CC"
echo "LIB_FUZZING_ENGINE=$LIB_FUZZING_ENGINE"
"$CC" --version 2>&1 | head -1
# Version probe without invoking afl-fuzz (its banner/stream handling is not
# pipe-safe under `set -e -o pipefail`). The version string is embedded in the
# binary and matched by the Fuzz Agent for the version-matched driver check.
# strings is run to completion first (no SIGPIPE), then the regex extracts the
# bare "afl-fuzz++X.Y.Z" token (stripping ANSI colour escapes).
AFL_VER_RAW=$(strings /src/aflplusplus/afl-fuzz 2>/dev/null || true)
AFL_VERSION=$(printf '%s\n' "$AFL_VER_RAW" | grep -m1 -oE 'afl-fuzz\+\+[0-9]+\.[0-9]+[a-z]*' || echo "4.34a")
echo "AFL_VERSION=$AFL_VERSION"

###############################################################################
# 2. Compile the fuzz target
###############################################################################
FUZZER_NAME=confini_fuzzer

# afl-clang-fast instruments src/confini.c AND the harness; libAFLDriver.a
# supplies main(). The driver calls LLVMFuzzerInitialize (weak symbol) then
# LLVMFuzzerTestOneInput once per input file / stdin read.
$CC $CFLAGS -I"$SRC/src" \
    "$SRC/harness.c" "$SRC/src/confini.c" \
    "$LIB_FUZZING_ENGINE" \
    -o "$OUT/$FUZZER_NAME"

# Sanity: the binary must be AFL++-instrumented (persistent-mode marker) and
# ASAN-linked. NOTE: do NOT execute the binary standalone -- the AFL++ driver
# (libAFLDriver.a) drives the target through the persistent shared-memory
# forkserver (__afl_manual_init + __afl_persistent_loop) and raises SIGSTOP
# waiting for the afl-fuzz handshake when run outside afl-fuzz. The only correct
# runtime is the version-matched /src/aflplusplus/afl-fuzz (recorded below).
if [ ! -x "$OUT/$FUZZER_NAME" ]; then
  echo "ERROR: $OUT/$FUZZER_NAME was not produced by the build." >&2
  exit 1
fi
# NOTE: use `grep -c` (reads all input) rather than `grep -q` (early-exit
# SIGPIPEs `strings`; under `set -o pipefail` that looks like a match failure).
PERSISTENT_MARKERS=$(strings "$OUT/$FUZZER_NAME" 2>/dev/null | grep -c "##SIG_AFL_PERSISTENT##" || true)
if [ "$PERSISTENT_MARKERS" -eq 0 ]; then
  echo "ERROR: $OUT/$FUZZER_NAME lacks the AFL++ persistent-mode marker -- not instrumented." >&2
  exit 1
fi
ASAN_SYMS=$(strings "$OUT/$FUZZER_NAME" 2>/dev/null | grep -c "__asan_init" || true)
if [ "$ASAN_SYMS" -eq 0 ]; then
  echo "ERROR: $OUT/$FUZZER_NAME lacks the ASAN runtime -- not sanitizer-linked." >&2
  exit 1
fi
echo "OK: $OUT/$FUZZER_NAME is AFL++-instrumented (persistent mode) and ASAN-linked."

###############################################################################
# 3. Seed corpus (plain directory for afl-fuzz -i)
###############################################################################
if [ -d "$SRC/seeds" ] && [ -n "$(ls -A "$SRC/seeds" 2>/dev/null)" ]; then
  rm -rf "$OUT/seeds"
  mkdir -p "$OUT/seeds"
  cp -f "$SRC"/seeds/* "$OUT/seeds/" 2>/dev/null || true
  # AFL also accepts a zipped corpus, but the Fuzz Agent uses a plain -i dir.
  (cd "$OUT" && zip -j -q "${FUZZER_NAME}_seed_corpus.zip" seeds/* 2>/dev/null) || true
fi

# Record the exact build/backend facts the Fuzz Agent needs.
cat > "$OUT/aflpp_backend.txt" <<EOF
backend=afl++
afl_fuzz=/src/aflplusplus/afl-fuzz
afl_version=${AFL_VERSION:-4.34a}
compiler=$CC
sanitizers=address,undefined
engine=$LIB_FUZZING_ENGINE
fuzz_target=$OUT/$FUZZER_NAME
seed_dir=$OUT/seeds
run_command=/src/aflplusplus/afl-fuzz -i $OUT/seeds -o <outdir> -- $OUT/$FUZZER_NAME @@
EOF

echo "BUILD_OK: $OUT/$FUZZER_NAME"
ls -la "$OUT/$FUZZER_NAME"
