#!/bin/bash
# =============================================================================
#  oss-fuzz-build.sh -- htslib / hts_open_fuzzer  (task <system>e2e_arvo_24097)
#
#  Target: build with AFL++ (afl-clang-fast + libAFLDriver.a + ASAN + UBSAN)
#        htslib static library and the hts_open_fuzzer fuzz target.
#
#  Vulnerability: oss-fuzz 24097 -- vcf_parse_format() CWE-190 integer wraparound -> CWE-787 heap out-of-bounds
#        (vcf.c:2337-2368), reached via LLVMFuzzerTestOneInput -> view_vcf ->
#        bcf_read -> vcf_parse -> vcf_parse_format to reach.
#
#  Important: source is mounted at /src/htslib (not mounting the host directory at the /src top level),
#        otherwise it will shadow the /src/aflplusplus toolchain bundled in the image.
#
#  Version match: binary instrumented and linked by AFL++ 4.34a's afl-clang-fast
#            /src/aflplusplus/libAFLDriver.a, Fuzz Agent must use
#            run same-version /src/aflplusplus/afl-fuzz.
# =============================================================================
set -eo pipefail

# ---------------------------------------------------------------- AFL++ toolchain
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
# AFL_UBSAN_VERBOSE=1: by default AFL++ compiles UBSan into silent trap mode
#   (-fsanitize-trap=undefined, see aflplusplus/src/afl-cc.c:2005), when triggered only
#   a SIGILL with no diagnostic information. After setting this variable, afl-cc switches to
#   -fno-sanitize-recover=undefined, UBSan will print "runtime error: ..." then abort,
#   friendly for Fuzz Agent triage.
export AFL_UBSAN_VERBOSE=1
# -fno-sanitize=function: htslib 1.10.2 has one at hts.c:1432
#     kgetline2(str, (kgets_func2 *) hgetln, fp->fp.hfile);
#   This "function pointer signature mismatch but ABI-compatible" pattern makes clang's UBSan function check
#   will trigger false-positive traps on it.
# -fno-sanitize=alignment: htslib has a large section starting at sam.c:1928
#     #if HTS_ALLOW_UNALIGNED != 0
#   the deliberate unaligned access optimization of "read 64 bits at a time" (the uint64_u load at sam.c:2093),
#   UBSan's alignment check will inevitably produce false positives on any normal SAM record.
#   Both of these always occur on benign inputs and would drown out real ASAN heap out-of-bounds warnings, so they are disabled;
#   ASAN and all other UBSan checks (including integer overflow, bounds, null pointer, etc.) remain enabled.
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all -fno-sanitize=function,alignment"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all -fno-sanitize=function,alignment"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

SRC=${SRC:-/src}
REPO=${HTSLIB_SRC:-$SRC/htslib}
OUT=${OUT:-/out}
WORK=${WORK:-/work}
HARNESS_DIR=${HARNESS_DIR:-$SRC/app}
HARNESS=$HARNESS_DIR/harness.c

mkdir -p "$OUT" "$WORK"

echo "=== [0/5] preflight ==="
echo "CC=$CC"; "$CC" --version | head -1
ls -l "$LIB_FUZZING_ENGINE" /src/aflplusplus/afl-fuzz
ls -l "$HARNESS" "$REPO/configure"

# --------------------------------------------------------------------- dependencies
# The base-builder image lacks zlib development headers and autoconf; install them as needed.
if [ ! -f /usr/include/zlib.h ]; then
    echo "=== [0/5] installing build deps (zlib1g-dev) ==="
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends zlib1g-dev
fi
if [ ! -x /usr/bin/autoconf ] && [ ! -x "$REPO/configure" ]; then
    echo "=== [0/5] installing build deps (autoconf) ==="
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends autoconf
fi

cd "$REPO"

# ------------------------------------------------------- generate / clean configure
if [ ! -x ./configure ]; then
    echo "=== [1/5] autoconf / autoheader ==="
    autoconf
    autoheader
fi

# Clean up the previous compilation artifacts to avoid mixing different flags / non-instrumented object files.
make distclean >/dev/null 2>&1 || true
rm -f *.o *.pico libhts.a version.h 2>/dev/null || true

# ------------------------------------------------------------------ configure
# Depends only on zlib; disable bz2/lzma/libcurl/S3/GCS/plugins to ensure link determinism.
# Note: configure.ac:140 has `test -n "$host_alias" || host_alias=unknown-`uname -s``,
# It pollutes autoconf's reserved variable host_alias, making the host triple inside the container invalid
# "unknown-Linux"(configure: error: config.sub unknown-Linux failed).
# Explicitly passing --host=<config.guess output> bypasses it (host_alias non-empty means it will not be rewritten).
echo "=== [2/5] configure ==="
HOST_TRIPLET=$(./config.guess)
echo "HOST_TRIPLET=$HOST_TRIPLET"
./configure \
    --host="$HOST_TRIPLET" \
    --disable-bz2 \
    --disable-lzma \
    --disable-libcurl \
    --disable-gcs \
    --disable-s3 \
    --disable-plugins

echo "--- config.mk CC/LIBS/CFLAGS ---"
grep -E '^(CC|LIBS|CFLAGS|CPPFLAGS) ' config.mk || true

# ------------------------------------------------------------- build libhts.a
echo "=== [3/5] make libhts.a ==="
make -j"$(nproc)" libhts.a

# ------------------------------------------------- compile harness + link target
echo "=== [4/5] compile harness ==="
"$CC" $CFLAGS -I"$REPO" -I"$REPO/htslib" -c "$HARNESS" -o "$WORK/hts_open_fuzzer.o"

echo "=== [5/5] link fuzz target ==="
# libAFLDriver.a provides main(); link with C++ to pull in libstdc++.
"$CXX" $CXXFLAGS "$WORK/hts_open_fuzzer.o" "$LIB_FUZZING_ENGINE" "$REPO/libhts.a" \
    -lz -lm -lpthread -o "$OUT/hts_open_fuzzer"

echo "--- required AFL shared-memory map size ---"
AFL_DUMP_MAP_SIZE=1 "$OUT/hts_open_fuzzer" || true

echo "--- sanity: benign inputs must not crash ---"
SMOKE=$(mktemp -d)
printf '##fileformat=VCFv4.2\n##contig=<ID=1,length=1000>\n#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\tFORMAT\tS1\tS2\n1\t100\t.\tA\tT\t.\t.\t.\tGT:DP\t0/1:10\t1/1:20\n' > "$SMOKE/good.vcf"
printf '@HD\tVN:1.6\n@SQ\tSN:chr1\tLN:1000\nr1\t0\tchr1\t7\t60\t8M\t*\t0\t0\tACGTACGT\tIIIIIIII\n' > "$SMOKE/good.sam"
for f in "$SMOKE/good.vcf" "$SMOKE/good.sam"; do
    if ASAN_OPTIONS=detect_leaks=0 "$OUT/hts_open_fuzzer" "$f" >/dev/null 2>&1; then
        echo "SMOKE OK   : $(basename "$f")"
    else
        echo "SMOKE FAIL : $(basename "$f") exit=$?"
    fi
done
rm -rf "$SMOKE"

echo "BUILD_OK"
ls -l "$OUT"
