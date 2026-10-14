#!/bin/bash
# =============================================================================
# VulnPilot Environment Adaptation Agent
# rtl_433 -- OSS-Fuzz build script (AFL++ backend)
#
# Target (rank 1): pulse_data_load()  -- src/pulse_data.c
#   void pulse_data_load(FILE *file, struct timeval *now, pulse_data_t *data,
#                        uint32_t sample_rate)
#   Harness : harness.c (fmemopen() -> pulse_data_load -> rfraw_check/rfraw_parse)
#   Entry   : LLVMFuzzerTestOneInput (main() is provided by libAFLDriver.a)
#
# Toolchain     : AFL++ 4.34a (/src/aflplusplus) + clang 22 + ASAN + UBSAN
# VERSION MATCH : the fuzz binaries are instrumented by AFL++ 4.34a, the Fuzz
#                 Agent MUST drive them with /src/aflplusplus/afl-fuzz
#                 (same version). Do NOT use any other afl-fuzz binary.
#
# NOTE: rtl_433 is a CMake project, but the target only needs a small, closed
#       set of translation units (pulse_data.c -> rfraw.c/r_util.c/logger.c and
#       data.c/abuf.c for the print helper). We compile those directly instead of
#       configuring CMake: it avoids building the 509 KB vendored mongoose.c and
#       the 331 device decoders, which are not reachable from this harness.
#       This keeps the instrumented binary small and the build deterministic.
# =============================================================================
set -euo pipefail

# -----------------------------------------------------------------------------
# 1. AFL++ toolchain environment
# -----------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# With AFL_USE_UBSAN=1, AFL++ by default passes -fsanitize-trap=undefined, which
# turns a UBSan violation into a bare SIGILL with no report. AFL_UBSAN_VERBOSE=1
# makes it use the UBSan runtime instead: the violation is printed in full and
# then -fno-sanitize-recover=all triggers abort() -> a diagnosable crash.
# This matters here: the known target bug is an intra-object out-of-bounds index
# (data->pulse[1200] / data->gap[1200]) that ASan cannot see and only UBSan reports.
export AFL_UBSAN_VERBOSE=1

# -----------------------------------------------------------------------------
# 2. Compiler flags: OSS-Fuzz base instrumentation flags + ASAN/UBSAN (fatal)
# -----------------------------------------------------------------------------
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CFLAGS"

# AFL++ driver library: provides main() and the persistent-mode loop.
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

RTL=/src/rtl_433
WORK=/work
OUT=/out
mkdir -p "$WORK/obj" "$OUT"

INC="-I$RTL/include -I$RTL/src"

echo "[build] CC      = $CC"
echo "[build] CFLAGS  = $CFLAGS"
echo "[build] DRIVER  = $LIB_FUZZING_ENGINE"
echo "[build] RTL     = $RTL"

# -----------------------------------------------------------------------------
# 3. Sources reachable from the harness
#    pulse_data_load()       -> src/pulse_data.c
#    rfraw_check/rfraw_parse -> src/rfraw.c
#    parse_time_str()        -> src/r_util.c
#    print_logf()            -> src/logger.c
#    data_array/data_make    -> src/data.c  (pulled in by pulse_data_print_data)
#    abuf_*                  -> src/abuf.c  (string builder used by data.c)
# -----------------------------------------------------------------------------
SOURCES="
$RTL/src/pulse_data.c
$RTL/src/rfraw.c
$RTL/src/r_util.c
$RTL/src/logger.c
$RTL/src/data.c
$RTL/src/abuf.c
"

echo "[build] compiling project objects ..."
OBJS=""
for s in $SOURCES; do
    o="$WORK/obj/$(basename "${s%.c}").o"
    echo "[build]   CC $s"
    "$CC" $CFLAGS $INC -c "$s" -o "$o"
    OBJS="$OBJS $o"
done

# -----------------------------------------------------------------------------
# 4. Harness object
# -----------------------------------------------------------------------------
echo "[build] compiling harness ..."
"$CC" $CFLAGS $INC -c /task/harness.c -o "$WORK/obj/harness.o"

# -----------------------------------------------------------------------------
# 5. Link the fuzz target
#    -lFuzzingEngine equivalent: /src/aflplusplus/libAFLDriver.a
#    The AFL++ driver is C++ -> link with the C++ compiler.
# -----------------------------------------------------------------------------
FUZZER_NAME=pulse_data_load_fuzzer

echo "[build] linking $OUT/$FUZZER_NAME ..."
"$CXX" $CXXFLAGS \
    "$WORK/obj/harness.o" \
    $OBJS \
    "$LIB_FUZZING_ENGINE" \
    -lm -lpthread -ldl \
    -o "$OUT/$FUZZER_NAME"

# Drop a copy into the task workspace build dir (mounted as /task) so the
# artifact survives outside this container.
if [ -d /task/build ]; then
    cp -f "$OUT/$FUZZER_NAME" /task/build/ 2>/dev/null || true
fi

echo "[build] result:"
ls -la "$OUT/"
echo "[build] done."
