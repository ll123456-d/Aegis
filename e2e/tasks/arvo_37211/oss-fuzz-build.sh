#!/bin/bash
# Note: this script is invoked as `bash /out/oss-fuzz-build.sh`, so the shebang does not take effect,
#       must explicitly set -e, otherwise any failure will be ignored (previously caused a false BUILD_OK success).
set -eo pipefail
# =============================================================================
# oss-fuzz-build.sh  --  arvo_37211 / OSS-Fuzz issue 37211  (libexif)
# Backend: AFL++ 4.34a (afl-clang-fast + libAFLDriver.a) + ASAN + UBSAN
# Target: exif_loader_fuzzer  (triggers libexif/apple/exif-mnote-data-apple.c's
#                            heap-buffer-overflow READ)
#
# Key environment constraints (lessons learned, must preserve):
#   The base-builder image has /src/aflplusplus preinstalled (AFL++ 4.34a).
#   The host's application source code [absolutely must not] be mounted at the top level of /src, otherwise it will shadow the in-image
#   /src/aflplusplus toolchain. This script assumes:
#       /src/app        <- read-only mounted source tree (host arvo_37211/src)
#       /src/aflplusplus<- bundled in the image, keep it from being shadowed
# =============================================================================

export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

SRC_APP=${SRC_APP:-/src/app}

echo "=== [0/5] environment ==="
echo "CC=$CC"
echo "CXX=$CXX"
echo "LIB_FUZZING_ENGINE=$LIB_FUZZING_ENGINE"
echo "SRC=$SRC OUT=$OUT WORK=$WORK"

echo "=== [1/5] autotools dependencies (not included by default in base-builder) ==="
if ! command -v autoreconf >/dev/null 2>&1 || ! command -v libtoolize >/dev/null 2>&1 \
   || ! command -v autopoint >/dev/null 2>&1; then
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
      autoconf automake libtool libtool-bin gettext autopoint pkg-config || true
fi
command -v autoreconf
command -v automake
command -v libtoolize
command -v autopoint

echo "=== [2/5] toolchain self-check ==="
ls -la "$CC" "$CXX" "$LIB_FUZZING_ENGINE" /src/aflplusplus/afl-fuzz
"$CXX" --version | head -2
/src/aflplusplus/afl-fuzz --version

echo "=== [3/5] Copy source to a writable directory (keep the original source tree uncontaminated) ==="
rm -rf /work/src-copy
mkdir -p /work/src-copy
cp -a "$SRC_APP/." /work/src-copy/
ls /work/src-copy/

echo "=== [4/5] autoreconf + configure + make (libexif static library) ==="
cd /work/src-copy/libexif
autoreconf -fiv
./configure --disable-docs --disable-nls --enable-shared=no --prefix="$WORK"
make -j"$(nproc)"
make install
ls -la "$WORK/lib/libexif.a"
ls -la "$WORK/include/libexif/exif-loader.h"

echo "=== [5/5] Building fuzz targets (AFL++ driver) ==="
mkdir -p "$OUT"
for fuzzer in $(find /work/src-copy -maxdepth 1 -name '*_fuzzer.cc'); do
  fuzzer_basename=$(basename -s .cc "$fuzzer")
  echo "--- building $fuzzer_basename ---"
  "$CXX" $CXXFLAGS -std=c++11 \
      -I"$WORK/include" \
      "$fuzzer" \
      -o "$OUT/$fuzzer_basename" \
      "$LIB_FUZZING_ENGINE" \
      "$WORK/lib/libexif.a"
done

echo "=== artifacts ==="
ls -la "$OUT"
for b in "$OUT"/*fuzzer*; do
  echo "--- $b ---"
  file "$b" || true
  echo -n "afl instrumentation symbols: "
  nm "$b" 2>/dev/null | grep -c "__afl_" || true
done
echo "BUILD_OK"
