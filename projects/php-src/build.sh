#!/bin/bash -eux
#
# OSS-Fuzz style build script for php-src (PHP 8.7.0-dev) with the
# php_var_unserialize() fuzz target, instrumented with AFL++ 4.34a.
#
# Backend:        afl++ (afl-clang-fast / afl-clang-fast++, AFL++ 4.34a)
# Engine:         /src/aflplusplus/libAFLDriver.a  (provides main())
# Sanitizers:     AddressSanitizer + UndefinedBehaviorSanitizer
# Runtime driver: /src/aflplusplus/afl-fuzz           (same 4.34a build)
#
# Layout expected inside the container:
#   /src/aflplusplus        AFL++ 4.34a toolchain (built against clang 22)
#   /src/php-src-ro         php-src tree (configure pre-generated with autoconf 2.71)
#   /src/harness.c          LLVMFuzzerTestOneInput harness from the task workspace
#   /out                    output directory for fuzz binaries
#   /work                   scratch build directory
#
set -euo pipefail

: "${SRC:=/src}"
: "${OUT:=/out}"
: "${WORK:=/work}"
PHP_SRC_RO="${PHP_SRC_RO:-$SRC/php-src-ro}"
PHP_SRC="$WORK/php-src"
HARNESS_C="${HARNESS_C:-$SRC/harness.c}"

mkdir -p "$WORK" "$OUT"

# ---------------------------------------------------------------------------
# 0. Build tooling (autotools, bison, re2c). The base-builder image ships only
#    make, so install what php-src needs to regenerate its parsers.
# ---------------------------------------------------------------------------
need_apt=0
for t in autoconf automake libtool bison re2c pkg-config; do
    command -v "$t" >/dev/null 2>&1 || need_apt=1
done
if [ "$need_apt" -eq 1 ]; then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
        autoconf automake libtool bison re2c pkg-config
fi

# ---------------------------------------------------------------------------
# 1. AFL++ toolchain (mandatory: same 4.34a build must be used by afl-fuzz)
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH="$AFL_PATH:$PATH"
export CC="$AFL_PATH/afl-clang-fast"
export CXX="$AFL_PATH/afl-clang-fast++"
export LIB_FUZZING_ENGINE="$AFL_PATH/libAFLDriver.a"

export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export AFL_LLVM_INSTRUMENT=PCGUARD
export AFL_QUIET=0

"$CC" --version | head -n 2
test -f "$LIB_FUZZING_ENGINE" || { echo "FATAL: $LIB_FUZZING_ENGINE missing"; exit 1; }

# ---------------------------------------------------------------------------
# 2. Flags. Override the base-builder defaults, which carry -stdlib=libc++
#    (libc++ is not installed) and -fsanitize=fuzzer-no-link (we link the
#    AFL++ driver instead of libFuzzer).
# ---------------------------------------------------------------------------
export CFLAGS="-O1 -fno-omit-frame-pointer -gline-tables-only \
-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION \
-fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CFLAGS"
export LDFLAGS="-fsanitize=address,undefined"

# ---------------------------------------------------------------------------
# 3. Prepare a writable copy of the source tree (the mounted tree is read-only)
# ---------------------------------------------------------------------------
rm -rf "$PHP_SRC"
mkdir -p "$PHP_SRC"
tar -C "$PHP_SRC_RO" --exclude=.git -cf - . | tar -C "$PHP_SRC" -xf -

# Use the task harness in place of the bundled unserialize fuzzer. The harness
# is API-compatible with sapi/fuzzer/fuzzer-unserialize.c (same includes, same
# fuzzer-sapi entry points) so it links into the in-tree fuzzer target.
if [ -f "$HARNESS_C" ]; then
    cp "$HARNESS_C" "$PHP_SRC/sapi/fuzzer/fuzzer-unserialize.c"
fi

cd "$PHP_SRC"

# autoconf >= 2.71 is required by configure.ac. If the tree does not carry a
# generated configure (php-src git snapshots do not), bootstrap it here. The
# base-builder image has autoconf 2.69, so the normal path is to supply a tree
# where configure was produced with autoconf 2.71 beforehand.
if [ ! -x ./configure ]; then
    ac_ver=$(autoconf --version | head -n 1 | awk '{print $NF}')
    if [ "$(printf '%s\n' 2.71 "$ac_ver" | sort -V | head -n 1)" = "2.71" ]; then
        ./buildconf --force
    else
        echo "FATAL: autoconf >= 2.71 required, found $ac_ver; pre-generate configure"
        exit 1
    fi
fi

# ---------------------------------------------------------------------------
# 4. Configure the fuzzer SAPI build
# ---------------------------------------------------------------------------
./configure \
    --disable-all \
    --enable-fuzzer \
    --enable-pic \
    --enable-debug-assertions \
    --enable-address-sanitizer \
    --enable-undefined-sanitizer \
    --disable-cgi \
    --enable-cli \
    --prefix="$WORK/php-install"

# configure sets FUZZING_CC="$CXX -stdlib=libc++" when LIB_FUZZING_ENGINE is
# provided; libc++ is not installed in base-builder, and the driver must be the
# AFL++ libAFLDriver.a. Rewrite the generated Makefile accordingly.
sed -i 's/-stdlib=libc++//g' Makefile
sed -i "s|^FUZZING_LIB = .*|FUZZING_LIB = $LIB_FUZZING_ENGINE|" Makefile
sed -i "s|^FUZZING_CC = .*|FUZZING_CC = $CXX|" Makefile
grep -E '^FUZZING_(LIB|CC) =' Makefile

# ---------------------------------------------------------------------------
# 5. Build the php_var_unserialize() fuzz target
# ---------------------------------------------------------------------------
# BUILD_CC (host codegen helpers such as dynasm minilua and
# gen_ir_fold_hash) must NOT be AFL-instrumented or UBSAN-trapped: they are
# compiled and then immediately executed during the build. Use plain clang.
make -j"$(nproc)" BUILD_CC=/usr/local/bin/clang sapi/fuzzer/php-fuzz-unserialize

# ---------------------------------------------------------------------------
# 6. Install artifacts into $OUT
# ---------------------------------------------------------------------------
install -m 0755 sapi/fuzzer/php-fuzz-unserialize "$OUT/php_unserialize_fuzzer"

if [ -d sapi/fuzzer/corpus/unserialize ]; then
    rm -rf "$OUT/php_unserialize_fuzzer_seed_corpus"
    cp -r sapi/fuzzer/corpus/unserialize "$OUT/php_unserialize_fuzzer_seed_corpus"
fi

ls -la "$OUT"
file "$OUT/php_unserialize_fuzzer" || true
echo "BUILD SUCCESS: $OUT/php_unserialize_fuzzer"
echo "Run with version-matched driver: /src/aflplusplus/afl-fuzz (AFL++ 4.34a)"
