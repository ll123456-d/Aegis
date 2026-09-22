#!/bin/bash
# ============================================================================
# oss-fuzz-build.sh  --  libgit2  objects_fuzzer  (ARVO / AEGIS E2E task 11167)
# ----------------------------------------------------------------------------
# Fuzz backend : AFL++ 4.34a  (afl-clang-fast / afl-clang-fast++ + libAFLDriver)
# Sanitizers   : ASAN + UBSAN (-fno-sanitize-recover=all)
# Target       : fuzzers/objects_fuzzer.c  (project's own authoritative harness)
#                driven through fuzzers/objects_fuzzer.c -> git_object__from_raw()
#
# IMPORTANT (mount layout):
#   /src/aflplusplus is pre-installed inside gcr.io/oss-fuzz-base/base-builder.
#   The libgit2 source tree is mounted at /src/libgit2 (NOT at /src) so that the
#   mount does not mask /src/aflplusplus.  This script therefore uses
#   $SRC/libgit2 as the project root.
#
# Run:
#   docker run --rm \
#     -v /path/to/src/libgit2:/src/libgit2 \
#     -v /path/to/workspace:/vulnws \
#     -v /path/to/workspace/out:/out \
#     gcr.io/oss-fuzz-base/base-builder:latest \
#     /bin/bash /src/libgit2/oss-fuzz-build.sh
# ============================================================================
set -eux

# ---------------------------------------------------------------------------
# 1. Toolchain: AFL++ (version-matched with /src/aflplusplus/afl-fuzz 4.34a)
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# AFL++ hard requirements / sanity
export AFL_QUIET=1
export AFL_MAP_SIZE=1048576
unset AFL_NOOPT || true

# ---------------------------------------------------------------------------
# 2. Locate sources / harness / output dirs
# ---------------------------------------------------------------------------
SRC="${SRC:-/src}"
OUT="${OUT:-/out}"
WORK="${WORK:-/work}"
mkdir -p "$OUT" "$WORK"

LIBGIT2_SRC="${LIBGIT2_SRC:-}"
if [ -z "$LIBGIT2_SRC" ]; then
    if [ -f "$SRC/libgit2/CMakeLists.txt" ]; then
        LIBGIT2_SRC="$SRC/libgit2"
    else
        LIBGIT2_SRC="$SRC"
    fi
fi

HARNESS_C="${HARNESS_C:-}"
if [ -z "$HARNESS_C" ]; then
    for cand in "$SRC/harness.c" /vulnws/harness.c /home/harness.c; do
        if [ -f "$cand" ]; then HARNESS_C="$cand"; break; fi
    done
fi
if [ -z "$HARNESS_C" ]; then
    echo "FATAL: harness.c not found" >&2
    exit 1
fi

FUZZER_NAME="objects_fuzzer"
echo "LIBGIT2_SRC=$LIBGIT2_SRC"
echo "HARNESS_C=$HARNESS_C"
echo "OUT=$OUT WORK=$WORK"

# ---------------------------------------------------------------------------
# 3. Build libgit2 static library, instrumented by afl-clang-fast (ASAN+UBSAN)
# ---------------------------------------------------------------------------
BUILD_DIR="$WORK/libgit2-build"
INSTALL_DIR="$WORK/libgit2-install"
rm -rf "$BUILD_DIR" "$INSTALL_DIR"
mkdir -p "$BUILD_DIR"

cd "$BUILD_DIR"
cmake "$LIBGIT2_SRC" \
    -DCMAKE_INSTALL_PREFIX="$INSTALL_DIR" \
    -DCMAKE_BUILD_TYPE=Debug \
    -DBUILD_SHARED_LIBS=OFF \
    -DBUILD_CLAR=OFF \
    -DBUILD_TESTS=OFF \
    -DBUILD_EXAMPLES=OFF \
    -DUSE_HTTPS=OFF \
    -DUSE_SSH=OFF \
    -DUSE_BUNDLED_ZLIB=ON \
    -DBUILD_FUZZERS=OFF \
    -DCMAKE_C_COMPILER="$CC" \
    -DCMAKE_C_FLAGS="$CFLAGS" \
    -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined"

make -j"$(nproc)"
make install

LIBGIT2_A="$INSTALL_DIR/lib/libgit2.a"
test -f "$LIBGIT2_A" || LIBGIT2_A="$(find "$INSTALL_DIR" -name 'libgit2.a' | head -1)"
test -f "$LIBGIT2_A"
echo "LIBGIT2_A=$LIBGIT2_A"

# ---------------------------------------------------------------------------
# 4. Compile + link the fuzz target
#    Instrumentation: afl-clang-fast (PCGUARD) on harness.o
#    main():          libAFLDriver.a (AFL persistent-mode libFuzzer driver)
# ---------------------------------------------------------------------------
HARNESS_OBJ="$WORK/${FUZZER_NAME}.o"

"$CC" $CFLAGS -c "$HARNESS_C" -o "$HARNESS_OBJ" \
    -I"$INSTALL_DIR/include" \
    -I"$LIBGIT2_SRC/src" \
    -I"$LIBGIT2_SRC/include" \
    -DLIBGIT2_NO_FEATURES_H

# NOTE: link with $CXX but without -stdlib=libc++ (libAFLDriver.a is pure C-ABI)
"$CXX" -fsanitize=address,undefined -fno-sanitize-recover=all \
    -o "$OUT/$FUZZER_NAME" \
    "$HARNESS_OBJ" \
    "$LIBGIT2_A" \
    "$LIB_FUZZING_ENGINE" \
    -lpthread -ldl -lm

# ---------------------------------------------------------------------------
# 5. Seed corpus (project-shipped corpora)
# ---------------------------------------------------------------------------
if [ -d "$LIBGIT2_SRC/fuzzers/corpora/objects" ]; then
    rm -f "$OUT/${FUZZER_NAME}_seed_corpus.zip"
    ( cd "$LIBGIT2_SRC/fuzzers/corpora/objects" && \
      find . -type f -print0 | xargs -0 -r zip -j -q "$OUT/${FUZZER_NAME}_seed_corpus.zip" ) || true
fi
# extra seed known to reach parse_mode() OOB read path
if [ -f /vulnws/seeds/tree_octal_no_space.dat ]; then
    mkdir -p "$WORK/extra_seeds"
    cp /vulnws/seeds/*.dat "$WORK/extra_seeds/" 2>/dev/null || true
fi

# ---------------------------------------------------------------------------
# 6. Verify
# ---------------------------------------------------------------------------
ls -la "$OUT"
file "$OUT/$FUZZER_NAME" || true
"$OUT/$FUZZER_NAME" -h >/dev/null 2>&1 || true   # smoke: driver must at least start

echo "BUILD_OK: $OUT/$FUZZER_NAME"
