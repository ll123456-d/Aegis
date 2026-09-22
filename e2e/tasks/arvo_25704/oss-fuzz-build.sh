#!/bin/bash
# =============================================================================
# FuzzAgent / E2E arvo_25704 / c-blosc2 / AFL++ backend
#
# Target    : decompress_fuzzer  (tests/fuzz/fuzz_decompress.c -> blosc2_decompress)
# Backend    : AFL++ 4.34a  (/src/aflplusplus/afl-clang-fast + libAFLDriver.a)
# Instrumentation : AFL++ PCGUARD + ASAN + UBSAN
#
# Run method (consistent with OSS-Fuzz base-builder):
#   docker run --rm -v <SRC>:/src gcr.io/oss-fuzz-base/base-builder:latest \
#       /bin/bash /src/oss-fuzz-build.sh
#
# Fuzz Agent must use a driver of the same version as the instrumentation:
#   /src/aflplusplus/afl-fuzz   (afl-fuzz++4.34a)
# and afl-fuzz requires `source $OUT/afl_env.sh` before startup (contains the required AFL_MAP_SIZE).
# =============================================================================
set -eux

# ----------------------------- AFL++ toolchain ---------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export AFL_IGNORE_PROBLEMS=1

# sanitizer combination (specified by task)
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
# Note: base-builder's CXXFLAGS contains -stdlib=libc++, which breaks linking of libAFLDriver.a,
# Therefore CXXFLAGS is explicitly rebuilt here, without inheriting -stdlib=libc++.
export CXXFLAGS="-O1 -fno-omit-frame-pointer -gline-tables-only -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION -fsanitize=address,undefined -fno-sanitize-recover=all"

# AFL driver (provides main(), links LLVMFuzzerTestOneInput)
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

mkdir -p "$OUT" "$WORK"

# ------------------------- 1. Prepare a clean source copy -----------------------------
# In-source CMake build artifacts (CMakeCache.txt etc.) may remain in the source tree,
# CMake errors out immediately upon encountering CMakeCache.txt in the source dir, so copy to $WORK and clean first.
APPSRC="$WORK/c-blosc2"
rm -rf "$APPSRC"
mkdir -p "$APPSRC"
cp -a /src/c-blosc2/. "$APPSRC"/

find "$APPSRC" \
     \( -name 'CMakeCache.txt' -o -name 'CMakeFiles' -o -name 'cmake_install.cmake' \
        -o -name 'CTestTestfile.cmake' -o -name 'CPack*.cmake' -o -name 'Makefile' \
        -o -name '*.a' -o -name '*.so' -o -name '*.so.*' -o -name '*_fuzzer' \
        -o -name 'config.h' \) \
     -prune -exec rm -rf {} + 2>/dev/null || true

# ------------------------- 2. Build the blosc2 static library -----------------------------
BUILD="$WORK/build"
rm -rf "$BUILD"

cmake -S "$APPSRC" -B "$BUILD" \
    -DCMAKE_C_COMPILER="$CC" \
    -DCMAKE_CXX_COMPILER="$CXX" \
    -DCMAKE_C_FLAGS="$CFLAGS" \
    -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_FLAGS_RELEASE="-O1 -DNDEBUG" \
    -DCMAKE_CXX_FLAGS_RELEASE="-O1 -DNDEBUG" \
    -DBUILD_STATIC=ON \
    -DBUILD_SHARED=OFF \
    -DBUILD_TESTS=OFF \
    -DBUILD_FUZZERS=OFF \
    -DBUILD_BENCHMARKS=OFF \
    -DBUILD_EXAMPLES=OFF \
    -DPREFER_EXTERNAL_LZ4=OFF \
    -DPREFER_EXTERNAL_ZLIB=OFF \
    -DPREFER_EXTERNAL_ZSTD=OFF \
    -DPREFER_EXTERNAL_LIZARD=OFF

cmake --build "$BUILD" --target blosc2_static -- -j"$(nproc)"

BLOSC_A="$BUILD/blosc/libblosc2.a"
test -f "$BLOSC_A"

# ------------------------- 3. Compile fuzz harness ------------------------------
# Prefer to use the task-provided one-time initialization version of the harness (consistent with upstream tests/fuzz/fuzz_decompress.c)
# Line-by-line equivalent, only additionally providing an idempotent LLVMFuzzerInitialize); if absent, fall back to the upstream original file.
if [ -f /src/ws/harness.c ]; then
    HARNESS=/src/ws/harness.c
else
    HARNESS="$APPSRC/tests/fuzz/fuzz_decompress.c"
fi

$CC $CFLAGS -I"$APPSRC/blosc" -I"$BUILD/blosc" -c "$HARNESS" -o "$WORK/harness.o"
$CXX $CXXFLAGS "$WORK/harness.o" \
    "$LIB_FUZZING_ENGINE" \
    "$BLOSC_A" \
    -lpthread -lm \
    -o "$OUT/decompress_fuzzer"

# ------------------------- 4. Seed corpus ---------------------------------------
if [ -d "$APPSRC/compat" ]; then
    ( cd "$APPSRC/compat" && zip -q -j "$OUT/decompress_fuzzer_seed_corpus.zip" ./*.cdata ) || true
fi

# ------------------------- 5. Probe AFL map size ------------------------------
# PCGUARD-instrumented map size is determined by the binary itself; the ASAN+UBSAN 18MB binary far exceeds the default
# 65536, if AFL_MAP_SIZE is not set, afl-fuzz / afl-showmap will directly report
# "FS_ERROR_MAP_SIZE" and refuses to start. Here probe it at build time and write it to $OUT/afl_env.sh,
# The Fuzz Agent only needs to `source $OUT/afl_env.sh`.
printf '' > "$WORK/empty.bin"
head -c 16 /dev/zero > "$WORK/zeros16.bin"

MAPSIZE=""
for probe in "$WORK/zeros16.bin" "$APPSRC/compat/blosc-2.0.0-lz4-bitshuffle8-nomemcpy.cdata"; do
    [ -f "$probe" ] || continue
    MAPSIZE=$(AFL_DUMP_MAP_SIZE=1 "$OUT/decompress_fuzzer" "$probe" 2>/dev/null | tr -dc '0-9\n' | tail -1)
    [ -n "$MAPSIZE" ] && break
done

POW2=1
while [ "$POW2" -lt "${MAPSIZE:-65536}" ]; do POW2=$((POW2 * 2)); done
MAPSIZE=${POW2:-65536}

cat > "$OUT/afl_env.sh" <<EOF
# Generated by oss-fuzz-build.sh -- AFL++ backend runtime environment
export AFL_MAP_SIZE=$MAPSIZE
export ASAN_OPTIONS=abort_on_error=1:symbolize=0:detect_leaks=0:allocator_may_return_null=1:handle_segv=0
export UBSAN_OPTIONS=halt_on_error=1:abort_on_error=1:print_stacktrace=0
EOF

# ------------------------- 6. Self-check -------------------------------------------
ls -l "$OUT"
echo "--- Smoke test (empty input / 16-byte zero input) ---"
"$OUT/decompress_fuzzer" "$WORK/empty.bin" || true
"$OUT/decompress_fuzzer" "$WORK/zeros16.bin" || true

echo "--- AFL instrumentation self-check (afl-showmap) ---"
( export AFL_MAP_SIZE=$MAPSIZE
  /src/aflplusplus/afl-showmap -q -o "$WORK/map.txt" -- \
      "$OUT/decompress_fuzzer" "$APPSRC/compat/blosc-2.0.0-lz4-bitshuffle8-nomemcpy.cdata" ) || true
echo "instrumented edges: $(wc -l < "$WORK/map.txt" 2>/dev/null || echo NA)"

echo "=== BUILD OK: backend=afl++ (afl-fuzz++4.34a, /src/aflplusplus/afl-fuzz), AFL_MAP_SIZE=$MAPSIZE ==="
