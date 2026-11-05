#!/bin/bash
# aegis build script for quirc
# Builds the libFuzzer-style harness (LLVMFuzzerTestOneInput) with AFL++
# instrumentation, ASan and UBSan, linking against the AFL++ driver library
# which provides main() and the persistent-mode loop.
set -euxo pipefail

# ---------------------------------------------------------------------------
# AFL++ toolchain (version 4.34a) -- MUST be used for both build and run so
# that the Fuzz Agent's afl-fuzz matches the instrumented binary.
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# Override the OSS-Fuzz default engine with the AFL++ driver (provides main()).
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

SRCDIR="${SRC:-/src}"
OUTDIR="${OUT:-/out}"
WORKDIR="${WORK:-/work}"
mkdir -p "$OUTDIR" "$WORKDIR"

CORE_SRCS="$SRCDIR/lib/quirc.c $SRCDIR/lib/identify.c $SRCDIR/lib/decode.c $SRCDIR/lib/version_db.c"

# ---------------------------------------------------------------------------
# Target 1: quirc_fuzzer
#   Drives quirc_decode() on caller-controlled cell bitmaps (bitmap mode) and
#   the full image pipeline quirc_resize -> quirc_end -> quirc_extract ->
#   quirc_decode (image mode). quirc_flip() is only called with validated
#   grid sizes on the mirrored-code retry path.
# ---------------------------------------------------------------------------
$CC $CFLAGS -I"$SRCDIR/lib" \
    "$SRCDIR/harness.c" \
    $CORE_SRCS \
    "$LIB_FUZZING_ENGINE" \
    -o "$OUTDIR/quirc_fuzzer" \
    -lm

# ---------------------------------------------------------------------------
# Target 2: quirc_flip_fuzzer
#   Same harness compiled with -DQUIRC_FUZZ_UNVALIDATED_FLIP so that the
#   unvalidated-size quirc_flip() path (selector byte data[0] == 0xfe,
#   code.size = data[1] up to 255) is reachable. This exercises the missing
#   QUIRC_MAX_GRID_SIZE check in lib/decode.c:935 (rank-3 target).
# ---------------------------------------------------------------------------
$CC $CFLAGS -DQUIRC_FUZZ_UNVALIDATED_FLIP -I"$SRCDIR/lib" \
    "$SRCDIR/harness.c" \
    $CORE_SRCS \
    "$LIB_FUZZING_ENGINE" \
    -o "$OUTDIR/quirc_flip_fuzzer" \
    -lm

# ---------------------------------------------------------------------------
# Seed corpus (optional, only if the harness agent provided seeds).
# ---------------------------------------------------------------------------
if [ -d "$SRCDIR/seeds" ] && [ "$(ls -A "$SRCDIR/seeds" 2>/dev/null)" ]; then
    (cd "$SRCDIR/seeds" && zip -q -r "$OUTDIR/quirc_fuzzer_seed_corpus.zip" .)
fi

ls -l "$OUTDIR"
echo "BUILD OK"
