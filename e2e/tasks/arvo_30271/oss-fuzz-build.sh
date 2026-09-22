#!/bin/bash
# ---------------------------------------------------------------------------
# oss-fuzz-build.sh  —  sudo 1.9.5p2  /  fuzz target: fuzz_sudoers
#
# Backend   : AFL++ 4.34a  (afl-clang-fast + libAFLDriver.a + ASAN + UBSAN)
# Image     : gcr.io/oss-fuzz-base/base-builder:latest  (clang 22.0.0git)
#
# This script uses the repository's ground-truth script src/build.sh (the original ARVO / OSS-Fuzz sudo
# build script) as the blueprint, only replacing the libFuzzer toolchain with AFL++:
#   * $CC/$CXX            -> /src/aflplusplus/afl-clang-fast[++]
#   * $LIB_FUZZING_ENGINE -> /src/aflplusplus/libAFLDriver.a  (provides main())
#   * sanitizer via -fsanitize=address,undefined + AFL_USE_ASAN/AFL_USE_UBSAN
#     provide (original script took from $SANITIZER_FLAGS)
# The remaining configure options, object file list, and link order are completely consistent with Ground Truth,
# to ensure the ground-truth crash path is reachable. The link line deliberately omits -lz/-lpthread/-ldl:
# base-builder has no system zlib, and libparsesudoers.a + libsudo_util.a are self-sufficient
# (Ground Truth likewise links only these two .a files).
#
# Mount convention (app and toolchain are mounted separately, to avoid the /src top level being shadowed and covering the in-image
# pre-installed /src/aflplusplus):
#     -v <sudo source>:/src/sudo
#     -v <workspace>:/work
#     -v <out dir>:/out
#     /bin/bash /work/oss-fuzz-build.sh
#
# !! Note: this script must be invoked as `bash script`, so set -e must be written inside the script body
#    (the -eux in the shebang is ignored when invoked as `bash file`).
# ---------------------------------------------------------------------------
set -euxo pipefail

# --- AFL++ toolchain ---------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"

# AFL driver provides main() (replacing libFuzzer's $LIB_FUZZING_ENGINE)
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

export SRC=/src/sudo
export OUT=/out
export WORK=/work

# Consistent with Ground Truth: sanitizer flags are injected via both ASAN_CFLAGS/ASAN_LDFLAGS
# sudo's own Makefile (the original script took the value from $SANITIZER_FLAGS).
export SANITIZER_FLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all"
export ASAN_CFLAGS="$SANITIZER_FLAGS"
export ASAN_LDFLAGS="$SANITIZER_FLAGS"

mkdir -p "$OUT" "$WORK"
cd "$SRC"

# --- 1. configure (exactly the same options as the Ground Truth src/build.sh) -------------
# --disable-leaks defines NO_LEAKS in config.h, activating gram.c/toke_util.c's
# parser_leak_* cleanup path —— this is the key configuration for the ground-truth build, must be preserved.
./configure \
    --enable-static-sudoers \
    --enable-static \
    --disable-shared-libutil \
    --disable-leaks \
    --enable-warnings \
    --enable-werror

# --- 2. Full build (consistent with Ground Truth) -------------------------------------
make -j"$(nproc)"

# --- 3. fuzz_sudoers ---------------------------------------------------------
cd "$SRC/plugins/sudoers"

# harness: prefer the workspace version verified by the Harness Agent (the official fuzz_sudoers.c
# + LLVMFuzzerInitialize), otherwise use the official file in the source tree.
HARNESS="$WORK/harness.c"
[ -f "$HARNESS" ] || HARNESS="$SRC/plugins/sudoers/regress/fuzz/fuzz_sudoers.c"

$CC $CFLAGS $ASAN_CFLAGS -c -I../../include -I../.. -I. "$HARNESS" -o fuzz_sudoers.o

$CC $CFLAGS $ASAN_CFLAGS -o "$OUT/fuzz_sudoers" \
    fuzz_sudoers.o locale.o stubs.o sudo_printf.o \
    .libs/libparsesudoers.a ../../lib/util/.libs/libsudo_util.a \
    "$LIB_FUZZING_ENGINE"

# --- 4. seed corpus (consistent with Ground Truth) ----------------------------------
rm -rf "$WORK/corpus"; mkdir -p "$WORK/corpus"
for f in sudoers $(find regress/sudoers -name '*.in' 2>/dev/null); do
    [ -f "$f" ] && cp "$f" "$WORK/corpus/$(sha1sum "$f" | cut -d' ' -f1)"
done
if [ -n "$(ls -A "$WORK/corpus")" ]; then
    (cd "$WORK/corpus" && zip -j "$OUT/fuzz_sudoers_seed_corpus.zip" ./* >/dev/null)
fi
rm -rf "$WORK/corpus"

echo "=== built fuzz targets ==="
ls -la "$OUT"
