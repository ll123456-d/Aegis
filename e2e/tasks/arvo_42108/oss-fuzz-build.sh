#!/bin/bash -eu
# ===========================================================================
# oss-fuzz-build.sh -- LibRaw / libraw_fuzzer   (ARVO 42108 / OSS-Fuzz)
#
# Backend: AFL++ (afl-clang-fast / afl-clang-fast++ + libAFLDriver.a + ASAN + UBSAN)
#
# Notes:
#   * Compile-time instrumentation uses the AFL++ 4.34a bundled in the base-builder image
#     (/src/aflplusplus, whose afl-llvm-pass.so is compiled by clang 22, matching the image's clang 22;
#      Never use the clang-14 version of AFL++ on the host; the two ABIs are incompatible).
#   * At runtime the same /src/aflplusplus/afl-fuzz must be used to drive this artifact.
# ===========================================================================

export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

echo "=== [1/4] Copy seed corpus to \$OUT ==="
cp "$SRC"/libraw_cr2_fuzzer_seed_corpus.zip \
   "$SRC"/libraw_nef_fuzzer_seed_corpus.zip \
   "$SRC"/libraw_raf_fuzzer_seed_corpus.zip \
   "$OUT"/ 2>/dev/null || true

echo "=== [2/4] Configure LibRaw ==="
cd "$SRC/libraw"
# Old .o/.a files compiled by the previous environment (clang-14) may remain in the source tree and must be cleaned,
# otherwise make will consider the target up to date and skip it, resulting in artifacts that are【not instrumented by AFL】.
make clean >/dev/null 2>&1 || true
find . -name '*.o' -delete 2>/dev/null || true
rm -f lib/.libs/libraw.a lib/.libs/libraw_r.a 2>/dev/null || true

# the source tree already ships with configure (vendored autotools artifacts), no autoreconf needed;
# The image also lacks autoconf/automake/libtool.
./configure --disable-examples

echo "=== [3/4] Compile LibRaw static library (AFL instrumentation) ==="
make -j"$(nproc)"

echo "=== [4/4] Linking fuzz target ==="
# The harness is C++, so $CXX must be used; libAFLDriver.a provides main().
# Note 1: -std=c++17 is required (upstream writes -std=c++11, but the clang 22 in the image's
#         FuzzedDataProvider.h uses C++17 features such as std::is_integral_v / conditional_t).
# Note 2: must preserve the existing -stdlib=libc++ in $CXXFLAGS (image preset), lib/.libs/libraw.a
#         was compiled against the libc++ ABI; overriding CXXFLAGS degrades it to libstdc++ and reports
#         "undefined reference to std::__1::basic_string..."。
"$CXX" $CXXFLAGS -std=c++17 -Ilibraw \
    "$SRC"/libraw_fuzzer.cc -o "$OUT"/libraw_fuzzer \
    $LIB_FUZZING_ENGINE lib/.libs/libraw.a -lm -lpthread

# Aligned with the upstream OSS-Fuzz build.sh: the same harness also produces three target names cr2/nef/raf,
# Convenient for fuzzing individually with the corresponding seed corpus.
for t in cr2 nef raf; do
    cp "$OUT"/libraw_fuzzer "$OUT"/libraw_${t}_fuzzer
done

echo "=== Artifact list ==="
ls -l "$OUT"

echo "=== Instrumentation check (__afl_area_ptr must exist) ==="
for b in "$OUT"/libraw_fuzzer "$OUT"/libraw_cr2_fuzzer "$OUT"/libraw_nef_fuzzer "$OUT"/libraw_raf_fuzzer; do
    if strings -a "$b" | grep -q '__afl_area_ptr'; then
        echo "OK   $b  (AFL instrumentation written)"
    else
        echo "FAIL $b  (AFL instrumentation not detected!)" >&2
        exit 1
    fi
done
echo "=== Build complete ==="
