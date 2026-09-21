#!/bin/bash
# =============================================================================
# <system> GPAC OSS-Fuzz build script (AFL++ backend)
# -----------------------------------------------------------------------------
# Target: build AFL++-instrumented for GPAC BIFS/LASeR scene decoding harness (harness.c)
#       fuzz binary, for /src/aflplusplus/afl-fuzz (v4.34a) to run.
#
# Runtime environment: gcr.io/oss-fuzz-base/base-builder:latest (clang 22 + AFL++ 4.34a)
#   Conventions:
#     $SRC  = /src/workspace  (GPAC source root, bind-mounted)
#     $OUT  = /out            (fuzz artifact output directory)
#     $WORK = /work           (task working directory, containing harness.c / seeds)
#     /src/aflplusplus        (AFL++ 4.34a, including afl-clang-fast / afl-fuzz /
#                               libAFLDriver.a)
#
# Version match (CRITICAL):
#   the binaries produced by this script are instrumented by AFL++ 4.34a's afl-clang-fast, and the Fuzz Agent must
#   Use the same /src/aflplusplus/afl-fuzz (4.34a) driver; do not use any other version from the host.
# =============================================================================
set -euo pipefail

# ---- AFL++ backend environment ---------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

SRC="${SRC:-/src/workspace}"
OUT="${OUT:-/out}"
WORK="${WORK:-/work}"

FUZZER_NAME="gpac_bifs_laser_fuzzer"

echo "======================================================================"
echo " GPAC AFL++ build starting"
echo "  CC=$CC"
echo "  CFLAGS=$CFLAGS"
echo "  SRC=$SRC  OUT=$OUT  WORK=$WORK"
echo "  AFL_VERSION=$($AFL_PATH/afl-fuzz -h 2>&1 | grep -o 'afl-fuzz++[0-9.]*a' | head -1)"
echo "======================================================================"

# Toolchain self-check
$CC --version | head -1
test -f "$LIB_FUZZING_ENGINE" || { echo "missing $LIB_FUZZING_ENGINE"; exit 1; }

# ---- 0. Install build dependencies (zlib headers/static lib + pkg-config) ----------------------
# Container is gcr.io/oss-fuzz-base/base-builder, GPAC configure hard-requires zlib.
# This is a system dev package (not project source), so installing via apt is allowed.
echo "[0/4] Install build dependencies (zlib1g-dev pkg-config)"
apt-get update -y > /dev/null 2>&1 || true
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    zlib1g-dev pkg-config > /dev/null 2>&1 \
    || { echo "APT INSTALL FAILED"; DEBIAN_FRONTEND=noninteractive apt-get install -y zlib1g-dev pkg-config; }
ls /usr/include/zlib.h && echo "zlib.h OK"

cd "$SRC"
test -f configure || { echo "SRC is not the GPAC source root (no configure)"; exit 1; }

# ---- 1. Clean old build artifacts (artifacts only, keep sources) ----------------------------------
# Important:
#   - .deps/*.dep dependency files may have been generated with host absolute paths, and cannot be resolved by make inside the container,
#     must be deleted (otherwise make reports "No rule to make target <host path>").
#   - Do not use `find ... -prune ... -delete`: in GNU find, -delete automatically enables
#     -depth, which makes -prune ineffective and causes find to refuse to execute the deletion. Switched to print + xargs rm.
echo "[1/4] Clean old build artifacts (.o/.a/.dep/.deps/bin)"
rm -f config.h config.log config.mak gpac.pc
find . -path ./.git -prune -o -type f \( -name '*.o' -o -name '*.opic' -o \
    -name '*.lo' -o -name '*.a' -o -name '*.dep' -o -name '*.gcda' -o -name '*.gcno' \) -print \
    2>/dev/null | xargs -r rm -f || true
find . -path ./.git -prune -o -type d -name '.deps' -print \
    2>/dev/null | xargs -r rm -rf || true
rm -f .depend
rm -rf bin/gcc
echo "    cleanup complete: remaining .dep = $(find src -name '*.dep' 2>/dev/null | wc -l)"

# ---- 2. configure (AFL toolchain + static build + ASAN/UBSAN) ---------------------
echo "[2/4] configure (--cc=afl-clang-fast --static-build + ASAN/UBSAN)"
./configure \
    --cc="$CC" \
    --static-build \
    --extra-cflags="-fsanitize=address,undefined -fno-sanitize-recover=all" \
    --extra-ldflags="-fsanitize=address,undefined" \
    > configure.afl.log 2>&1 \
    || { echo "CONFIGURE FAILED"; echo "--- configure.afl.log tail ---"; tail -120 configure.afl.log; exit 1; }

# Record key detection results
grep -E "^(HAS_OPENSSL|CONFIG_ZLIB|CONFIG_JS|EXTRALIBS|ssl_ldflags|zlib_ldflags|CC=|OPTFLAGS)=" config.mak || true

# ---- 3. Build libgpac static library (AFL instrumentation) -------------------------------------
echo "[3/4] make libgpac_static.a (AFL instrumentation, -j$(nproc))"
make -j"$(nproc)" CXX="$CXX" \
    > make.afl.log 2>&1 \
    || { echo "MAKE FAILED"; echo "--- make.afl.log tail ---"; tail -120 make.afl.log; exit 1; }

test -f bin/gcc/libgpac_static.a || { echo "libgpac_static.a was not generated"; exit 1; }
ls -la bin/gcc/libgpac_static.a

# ---- 4. Compile fuzz target (AFLDriver provides main) ------------------------------
echo "[4/4] Build fuzz target: $FUZZER_NAME"
# harness.c is copied from the task working directory to the source root ($SRC/harness.c)
if [ -f "$WORK/harness.c" ]; then
    cp -f "$WORK/harness.c" "$SRC/harness.c"
fi
test -f "$SRC/harness.c" || { echo "harness.c not found"; exit 1; }

# Link order: harness.c -> libgpac_static.a -> external dependency libraries -> libAFLDriver.a(main)
# External libs: -lz (zlib, configure detects CONFIG_ZLIB=system), -lssl -lcrypto (HAS_OPENSSL),
#         -lm -lpthread -ldl (GPAC runtime).
$CC $CFLAGS \
    -I"$SRC" -I"$SRC/include" \
    -DGPAC_HAVE_CONFIG_H \
    "$SRC/harness.c" \
    "$SRC/bin/gcc/libgpac_static.a" \
    "$LIB_FUZZING_ENGINE" \
    -o "$OUT/$FUZZER_NAME" \
    -lz -lssl -lcrypto -lm -lpthread -ldl \
    || { echo "FUZZ TARGET LINK FAILED"; exit 1; }

echo "======================================================================"
echo " build succeeded: $OUT/$FUZZER_NAME"
echo "======================================================================"
ls -la "$OUT/$FUZZER_NAME"
