#!/bin/bash
# =============================================================================
# AEGIS oss-fuzz-build.sh -- YARA (VirusTotal/yara) 4.5.8 (AFL++ backend)
#
# Target fuzz target : yara_rules_load_stream_fuzzer
#   harness          : harness.c (yr_rules_load_stream -> .yrc deserialization)
#   entry            : LLVMFuzzerTestOneInput (main is provided by
#                      libAFLDriver.a)
#
# Toolchain          : AFL++ 4.34a (/src/aflplusplus) + clang + ASAN/UBSAN
# Version matching   : the binary is instrumented by AFL++ 4.34a and must be
#                      driven with /src/aflplusplus/afl-fuzz (the same version).
# =============================================================================
set -e

# -----------------------------------------------------------------------------
# 1. AFL++ toolchain environment
# -----------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# With AFL_USE_UBSAN=1, AFL++ adds -fsanitize-trap=undefined by default (UBSAN
# violations raise SIGILL without a report). Setting AFL_UBSAN_VERBOSE=1 uses
# the UBSAN runtime instead: violations print a detailed report and then abort
# via -fno-sanitize-recover=all, so crashes are diagnosable.
export AFL_UBSAN_VERBOSE=1

# -----------------------------------------------------------------------------
# 2. Compile flags: keep the OSS-Fuzz base instrumentation flags and add
#    ASAN+UBSAN (non-recoverable). afl-clang-fast deduplicates sanitizers.
#    -fno-sanitize=function: on the normal yara path (hash.c:218), a generic
#    function pointer calls yr_object_destroy (int(*)(void*) invoked as
#    void(*)(YR_OBJECT*)); -fsanitize=function would report a false
#    indirect-call type mismatch and disrupt normal compilation/loading, so
#    disable it explicitly.
# -----------------------------------------------------------------------------
export CFLAGS="-O1 -fno-omit-frame-pointer -gline-tables-only -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION -fsanitize=address,undefined -fno-sanitize=function -fno-sanitize-recover=all"
export CXXFLAGS="$CFLAGS"

# AFL driver library (provides main(), including the AFL persistent-mode entry).
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

ROOT="${SRC:-/src}"
SRC="$ROOT/yara"
WORK="${WORK:-/work}"
OUT="${OUT:-/out}"
HARNESS="$ROOT/harness.c"

mkdir -p "$WORK" "$OUT"

echo "[build] CC=$CC"
echo "[build] CFLAGS=$CFLAGS"

# -----------------------------------------------------------------------------
# 3. Harness preparation: the harness is copied by the Dockerfile to
#    $ROOT/harness.c.
# -----------------------------------------------------------------------------
test -f "$HARNESS"
echo "[build] harness -> $HARNESS"

# -----------------------------------------------------------------------------
# 4. Build libyara.a (AFL instrumentation + ASAN/UBSAN).
#    The source tree already contains the autoreconf-generated configure /
#    Makefile.in / lexer and parser .c files, so bootstrap.sh is skipped (the
#    build works without autotools in the container).
#    Run make clean first so that build configuration such as AFL_UBSAN_VERBOSE
#    is compiled into the library again.
# -----------------------------------------------------------------------------
cd "$SRC"

make clean > /dev/null 2>&1 || true
rm -rf .libs libyara/.libs

./configure \
    --disable-shared \
    --enable-macho \
    --enable-dex \
    > "$WORK/configure.log" 2>&1

echo "[build] configure OK"

make -j"$(nproc)" libyara.la > "$WORK/make.log" 2>&1

echo "[build] libyara.la OK"

ls -la "$SRC/.libs/libyara.a"

# -----------------------------------------------------------------------------
# 5. Compile the fuzz target and link.
#    harness.c          -> calls yr_rules_load_stream(YR_STREAM*, YR_RULES**)
#    libyara.a          -> AFL++ instrumented static library
#    libcrypto.a        -> statically linked OpenSSL crypto (yara hash/encoding)
#    libAFLDriver.a     -> AFL driver providing main() and calling
#                          LLVMFuzzerTestOneInput
# -----------------------------------------------------------------------------
FUZZER_NAME=yara_rules_load_stream_fuzzer

echo "[build] compiling $FUZZER_NAME ..."
"$CC" $CFLAGS -I"$SRC/libyara/include" -c "$HARNESS" -o "$WORK/harness.o"

echo "[build] linking $FUZZER_NAME ..."
"$CXX" $CXXFLAGS \
    "$WORK/harness.o" \
    "$SRC/.libs/libyara.a" \
    /usr/lib/x86_64-linux-gnu/libcrypto.a \
    -lm -lpthread -ldl \
    "$LIB_FUZZING_ENGINE" \
    -o "$OUT/$FUZZER_NAME"

echo "[build] done:"
ls -la "$OUT/"
