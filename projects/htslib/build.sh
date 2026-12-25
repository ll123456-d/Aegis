#!/bin/bash -eu
# =============================================================================
# AEGIS oss-fuzz-build.sh -- htslib 1.24 (AFL++ backend)
#
# Goal: build the htslib static library with AFL++ 4.34a (afl-clang-fast) +
#       libAFLDriver.a + ASAN + UBSAN, and link two LLVMFuzzerTestOneInput
#       harnesses.
#
# Important (mounting): the image gcr.io/oss-fuzz-base/base-builder:latest
#       already contains /src/aflplusplus (AFL++ 4.34a + libAFLDriver.a).
#       The source must be mounted at /src/htslib rather than mounting all of
#       /src, otherwise the preinstalled AFL++ toolchain in the image would be
#       masked.
#
# Version match (CRITICAL): the binaries are compiled with AFL++ 4.34a and must
#       be driven with the same version of /src/aflplusplus/afl-fuzz.
# =============================================================================

# ---- AFL++ toolchain --------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CFLAGS"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# AFL driver provides main(); its entry symbol is LLVMFuzzerTestOneInput.
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# MAP_SIZE note:
#   The instrumented htslib target needs a larger map size than the AFL++
#   default, so export AFL_MAP_SIZE. afl-fuzz can also read the target value of
#   __afl_final_loc and adjust the map size itself, but auxiliary tools such as
#   afl-showmap / afl-cmin in the same shell require this variable.
#   Note: this variable has no effect on afl-cc compile-time instrumentation;
#   it must be in effect at run time.
export AFL_MAP_SIZE=131072

echo "### compiler: $($CC --version | head -1)"
echo "### afl-fuzz : $($AFL_PATH/afl-fuzz --version 2>&1 | head -1)"

# ---- Build dependencies (not present in the base-builder image) -------------
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
    zlib1g-dev autoconf automake libtool pkg-config

# ---- htslib: autoreconf + configure ----------------------------------------
cd "${SRC:-/src}/htslib"

autoreconf -i

# Disable all optional external dependencies, keeping only the required zlib;
# disable the plugin mechanism (dlopen adds extra complexity to static
# linking) and versioned symbols to simplify linking.
./configure \
    --disable-bz2 \
    --disable-lzma \
    --disable-libcurl \
    --disable-gcs \
    --disable-s3 \
    --disable-plugins \
    --disable-versioned-symbols \
    --without-libdeflate \
    --without-external-htscodecs

# Keep the build idempotent: clean leftover objects from a previous round so
# objects compiled with different flags are not reused.
make clean || true

# Build only the static library to avoid extra time for shared objects.
make -j"$(nproc)" libhts.a

# ---- Target 1: AEGIS harness.c (read-only parsing path, hts_hopen entry) ----
# -Wl,--start-group/--end-group: libhts.a has many internal cross-references
# (cram/htscodecs/sam/vcf), and libAFLDriver.a needs its main object extracted;
# grouping ensures resolution in a single pass.
$CC $CFLAGS \
    -I"${SRC:-/src}/htslib" \
    -I"${SRC:-/src}/htslib/htslib" \
    "${SRC:-/src}/harness.c" \
    -o "${OUT:-/out}/hts_open_fuzzer" \
    -Wl,--start-group \
        "${SRC:-/src}/htslib/libhts.a" \
        "$LIB_FUZZING_ENGINE" \
    -Wl,--end-group \
    -lz -lm -lpthread -ldl

# ---- Target 2: upstream htslib fuzzer (read -> write round trip, covering
#                encoder paths) ----------------------------------------------
# harness.c only follows read-only parsing; the upstream fuzzer follows
# read -> write round trips:
#   sequence_data -> sam_write1("w"|"wb"|"wc"); variant_data -> bcf_write1("w"|"wb")
# The two are complementary. That file explicitly includes <config.h>, so the
# source root must be on the include path.
# Note: it calls abort() when hts_close returns a failure, so on rare occasions
#       a close failure is reported as a crash; this is upstream design and must
#       be interpreted with care.
$CC $CFLAGS \
    -I"${SRC:-/src}/htslib" \
    -I"${SRC:-/src}/htslib/htslib" \
    "${SRC:-/src}/htslib/test/fuzz/hts_open_fuzzer.c" \
    -o "${OUT:-/out}/hts_open_fuzzer_upstream" \
    -Wl,--start-group \
        "${SRC:-/src}/htslib/libhts.a" \
        "$LIB_FUZZING_ENGINE" \
    -Wl,--end-group \
    -lz -lm -lpthread -ldl

echo "### build OK:"
ls -l "${OUT:-/out}"
file "${OUT:-/out}/hts_open_fuzzer" "${OUT:-/out}/hts_open_fuzzer_upstream"
