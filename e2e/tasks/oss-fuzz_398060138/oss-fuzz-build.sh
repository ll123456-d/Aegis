#!/bin/bash -eu
# =============================================================================
# oss-fuzz-build.sh  --  libxml2 HTML fuzz target, AFL++ backend
# =============================================================================
# Target project : libxml2 (version 2.14.0)
# Fuzz target     : html  (rank-1 E2E target, official $SRC/libxml2/fuzz/html.c)
# Backend         : AFL++ 4.34a  (afl-clang-fast + libAFLDriver.a)
# Sanitizers      : ASAN + UBSAN
#
# NOTE ON SOURCE LAYOUT (mounts)
#   $SRC/libxml2            <- libxml2 source tree (mounted)
#   $SRC/aflplusplus        <- AFL++ 4.34a (mounted, contains libAFLDriver.a)
#   $OUT                    <- fuzz binaries are written here (mounted)
#   $WORK                   <- scratch build dir
# The image's own /src is NOT masked: the app and the toolchain are mounted
# as separate subdirectories of /src.
# =============================================================================

export AFL_PATH=/src/aflplusplus
export PATH="$AFL_PATH:$PATH"

export CC="$AFL_PATH/afl-clang-fast"
export CXX="$AFL_PATH/afl-clang-fast++"

# Sanitizers are injected by the AFL wrapper AND spelled out explicitly.
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"

# The AFL++ driver provides main() and the fuzzing loop.
export LIB_FUZZING_ENGINE="$AFL_PATH/libAFLDriver.a"

# AFL wrapper must not try to auto-detect a non-AFL env.
export AFL_QUIET=1
export AFL_LLVM_LAF_ALL=0

SRCDIR="$SRC/libxml2"
BUILDDIR="$WORK/libxml2-build"
mkdir -p "$BUILDDIR" "$OUT"

echo "=== [1/3] configuring libxml2 with cmake (CC=$CC) ==="
cmake -S "$SRCDIR" -B "$BUILDDIR" \
    -DCMAKE_C_COMPILER="$CC" \
    -DCMAKE_CXX_COMPILER="$CXX" \
    -DCMAKE_C_FLAGS="$CFLAGS" \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DBUILD_SHARED_LIBS=OFF \
    -DLIBXML2_WITH_PYTHON=OFF \
    -DLIBXML2_WITH_PROGRAMS=OFF \
    -DLIBXML2_WITH_TESTS=OFF \
    -DLIBXML2_WITH_HTTP=OFF \
    -DLIBXML2_WITH_ZLIB=OFF \
    -DLIBXML2_WITH_LZMA=OFF \
    -DLIBXML2_WITH_ICU=OFF \
    -DLIBXML2_WITH_MODULES=OFF

echo "=== [2/3] building static libxml2.a ==="
cmake --build "$BUILDDIR" -j"$(nproc)"

LIBXML2_A="$BUILDDIR/libxml2.a"
test -f "$LIBXML2_A" || { echo "FATAL: $LIBXML2_A not built"; find "$BUILDDIR" -name 'libxml2*'; exit 1; }

echo "=== [3/3] building AFL++ fuzz target: html ==="
$CC $CFLAGS \
    -I"$BUILDDIR" \
    -I"$SRCDIR/include" \
    -I"$SRCDIR/fuzz" \
    "$SRCDIR/fuzz/html.c" \
    "$SRCDIR/fuzz/fuzz.c" \
    $LIB_FUZZING_ENGINE \
    "$LIBXML2_A" \
    -lm -lpthread \
    -o "$OUT/html"

# Copy dictionaries / options next to the binaries (used by the fuzz stage).
cp -f "$SRCDIR"/fuzz/*.dict "$OUT/" 2>/dev/null || true
cp -f "$SRCDIR"/fuzz/*.options "$OUT/" 2>/dev/null || true

# Optional: bundle a seed corpus if one was mounted alongside the sources.
for d in "$SRC/seeds" /ws/seeds; do
    if [ -d "$d" ]; then
        (cd "$d" && zip -q -j "$OUT/html_seed_corpus.zip" ./*) && \
            echo "seed corpus bundled from $d"
        break
    fi
done

echo "=== build finished, artifacts in $OUT ==="
ls -la "$OUT"
