#!/bin/bash
# ============================================================================
#  oss-fuzz-build.sh  --  zstd 1.5.2 / OSS-Fuzz target "sequence_compression_api"
#  Backend: AFL++ 4.34a  (afl-clang-fast + libAFLDriver.a + ASAN + UBSAN)
# ============================================================================
#
#  E2E target (E2E_TARGET.txt rank-1, upstream harness reused):
#      tests/fuzz/sequence_compression_api.c
#  Harness used here (self-contained copy of the upstream target, fuzz_helpers /
#  fuzz_data_producer inlined) mounted at /src/harness.c:
#      -> $OUT/sequence_compression_api
#
#  Harness drives:  ZSTD_compressSequences()  +  ZSTD_decompressDCtx()
#  Known defects:   lib/compress/zstd_compress.c:5872  inSeqs[] OOB read
#                   lib/compress/zstd_compress.c:6162  dstCapacity underflow
#
#  ---------------------------------------------------------------------------
#  OUTPUTS (both AFL++ instrumented, both linked to libAFLDriver.a):
#
#   1) $OUT/sequence_compression_api         ASAN + UBSAN (task-mandated flags)
#   2) $OUT/sequence_compression_api_asan    ASAN only            <-- RECOMMENDED
#
#  WHY TWO BINARIES: with AFL_USE_UBSAN=1, AFL++ injects
#  -fsanitize-trap=undefined, so UB becomes a silent `ud1` (SIGILL) with no
#  report.  The *upstream* harness itself contains a pointer-overflow UB at
#  harness.c:253 (`op[j] = op[j - offset]` with j < offset, an unsigned
#  wraparound) which fires BEFORE ZSTD_compressSequences() is ever reached.
#  On the UBSAN build that produces a flood of SIGILL "crashes" that belong to
#  the harness, not to zstd, and that can mask the real H1/H2 bugs.
#  The ASAN-only binary does not have this problem and still catches both
#  H1 (OOB read -> heap-buffer-overflow) and H2 (dstCapacity underflow ->
#  memcpy with huge length).  25s of afl-fuzz on the UBSAN build: 15 crashes,
#  all confirmed harness.c:253; the ASAN build is what the Fuzz Agent should
#  run by default.
#
#  RUN WITH THE VERSION-MATCHED DRIVER (mandatory):
#      /src/aflplusplus/afl-fuzz -i <seeds> -o <out> -m none -- \
#          /out/sequence_compression_api_asan @@
# ============================================================================
set -o pipefail

# ---------------------------------------------------------------- toolchain --
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# UBSAN: print a readable report instead of the silent `ud1` trap that
# AFL_USE_UBSAN injects by default (-fsanitize-trap=undefined).  See afl-cc.c:1995.
export AFL_UBSAN_VERBOSE=1
# keep the sanitizer flags exactly as the task specifies
export CFLAGS="${CFLAGS:-} -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CFLAGS"

# ------------------------------------------------------------------- layout --
export SRC="${SRC:-/src}"
export OUT="${OUT:-/out}"
export WORK="${WORK:-/work}"
mkdir -p "$OUT" "$WORK"

ZSTD_SRC="${ZSTD_SRC:-$SRC/zstd}"
HARNESS="${HARNESS:-$SRC/harness.c}"
AFL_DRIVER="$AFL_PATH/libAFLDriver.a"   # provides main(); $LIB_FUZZING_ENGINE
                                        # (/usr/lib/libFuzzingEngine.a) does NOT
                                        # exist in this image

[ -d "$ZSTD_SRC/lib" ]  || { echo "FATAL: zstd sources missing at $ZSTD_SRC" >&2; exit 1; }
[ -f "$HARNESS" ]       || { echo "FATAL: harness missing at $HARNESS" >&2; exit 1; }
[ -f "$AFL_DRIVER" ]    || { echo "FATAL: $AFL_DRIVER missing" >&2; exit 1; }

# Include paths mirror tests/fuzz/Makefile FUZZ_CPPFLAGS
ZSTD_CPPFLAGS="-DZSTD_LEGACY_SUPPORT=0 -DDEBUGLEVEL=2 -DFUZZING_ASSERT_VALID_SEQUENCE"
ZSTD_INCLUDES="-I$ZSTD_SRC/lib -I$ZSTD_SRC/lib/common -I$ZSTD_SRC/lib/compress \
-I$ZSTD_SRC/lib/decompress -I$ZSTD_SRC/lib/dictBuilder -I$ZSTD_SRC/lib/deprecated \
-I$ZSTD_SRC/lib/legacy -I$ZSTD_SRC/programs"

echo "=== [1/4] environment ==="
$CC --version | head -n 2
echo "AFL driver : $AFL_DRIVER"
echo "zstd source: $ZSTD_SRC"
echo "harness    : $HARNESS"
echo "CFLAGS     : $CFLAGS"

# ------------------------------------------------------- helper: build one --
# $1 = variant name, $2 = extra sanitizer flags, $3 = "no_ubsan" to drop UBSAN.
# NOTE: `AFL_USE_UBSAN=` is NOT enough to disable it -- getenv() returns
# non-NULL for an empty value, so afl-cc would still inject
# -fsanitize-trap=undefined.  The variable has to be *unset* (env -u), and
# ",undefined" must be stripped from CFLAGS as well.
build_variant() {
    local name="$1" san="$2" mode="$3"
    local objdir="$WORK/obj_$name"
    local log="$WORK/build_$name.log"
    local vcflags="$CFLAGS"
    rm -rf "$objdir"; mkdir -p "$objdir"

    if [ "$mode" = "no_ubsan" ]; then
        vcflags="${CFLAGS//,undefined/}"   # -fsanitize=address,undefined -> -fsanitize=address
        run_cc() { env -u AFL_USE_UBSAN -u AFL_UBSAN_VERBOSE "$CC" "$@"; }
    else
        run_cc() { "$CC" "$@"; }
    fi

    echo "=== [2/4] compiling zstd objects for variant '$name' ==="
    echo "    sanitizers: $vcflags"
    local f o
    for f in "$ZSTD_SRC"/lib/common/*.c "$ZSTD_SRC"/lib/compress/*.c \
             "$ZSTD_SRC"/lib/decompress/*.c "$ZSTD_SRC"/lib/dictBuilder/*.c \
             "$ZSTD_SRC"/lib/decompress/huf_decompress_amd64.S; do
        o="$objdir/$(echo "${f#$ZSTD_SRC/}" | tr '/' '_' | sed 's/\.[cS]$/.o/')"
        # shellcheck disable=SC2086
        run_cc $vcflags $san $ZSTD_CPPFLAGS $ZSTD_INCLUDES -c "$f" -o "$o" >>"$log" 2>&1 &
    done
    wait
    local nobj
    nobj=$(ls "$objdir"/*.o 2>/dev/null | wc -l)
    echo "  -> $nobj objects compiled (log: $log)"
    [ "$nobj" -gt 20 ] || { echo "FATAL: object compilation failed for '$name', see $log" >&2; tail -30 "$log" >&2; exit 1; }

    echo "=== [3/4] linking $name (afl-clang-fast + libAFLDriver.a) ==="
    # shellcheck disable=SC2086
    run_cc $vcflags $san $ZSTD_INCLUDES \
        "$HARNESS" "$objdir"/*.o "$AFL_DRIVER" \
        -pthread -lm \
        -o "$OUT/$name" >>"$log" 2>&1 \
        || { echo "FATAL: link failed for '$name', see $log" >&2; tail -30 "$log" >&2; exit 1; }
    echo "  -> $OUT/$name"
}

# ---------------------------------------------------------------------------
# Variant 1 (task-mandated flags): ASAN + UBSAN.  AFL_USE_UBSAN / AFL_UBSAN_VERBOSE
# and the sanitizer flags inside $CFLAGS are already exported globally.
build_variant "sequence_compression_api" "" ""

# ---------------------------------------------------------------------------
# Variant 2 (recommended for the Fuzz Agent): ASAN only.  Without UBSAN the
# harness' own pointer-overflow UB (harness.c:253) cannot fire, so every crash
# originates in zstd itself.
build_variant "sequence_compression_api_asan" "" "no_ubsan"

echo "=== [4/4] verifying artifacts ==="
for t in sequence_compression_api sequence_compression_api_asan; do
    if [ -x "$OUT/$t" ]; then
        sz=$(stat -c%s "$OUT/$t")
        syms=$(nm "$OUT/$t" 2>/dev/null | grep -c "__afl_area_ptr")
        echo "  $t : ${sz} bytes, __afl_area_ptr refs=$syms"
    else
        echo "  FATAL: $OUT/$t missing" >&2; exit 1
    fi
done
echo "=== BUILD OK (AFL++ 4.34a instrumented; run with $AFL_PATH/afl-fuzz) ==="
echo "    primary (task flags, UBSAN)  : $OUT/sequence_compression_api"
echo "    recommended (ASAN only)      : $OUT/sequence_compression_api_asan"
