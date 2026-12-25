#!/bin/bash
# ============================================================
# libvips OSS-Fuzz build script (AFL++ backend)
# Target function: vips_image_new_from_buffer (harness.cc)
#
# Toolchain: afl-clang-fast / afl-clang-fast++ (AFL++ 4.34a)
# Engine  : libAFLDriver.a (provides main(), calls LLVMFuzzerTestOneInput)
# Instrumentation  : AFL++ PCGUARD + ASAN + UBSAN (AFL_USE_ASAN=1 AFL_USE_UBSAN=1)
#
# CRITICAL VERSION MATCH: the binary built by this script is produced by afl-clang-fast
# (AFL++ 4.34a) instrumentation, the Fuzz Agent must use /src/aflplusplus/afl-fuzz
# (same version 4.34a) otherwise you get "instrumentation mismatch".
# ============================================================

# Note: docker invokes it as /bin/bash script.sh, so the shebang's -eu does not take effect and must be declared explicitly
set -eu

# ---- [0] AFL++ toolchain ----
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# By default, AFL++ uses -fsanitize-trap=undefined for UBSAN (SIGILL with no output);
# Set VERBOSE so it prints UB reports (still aborts with -fno-sanitize-recover=all).
export AFL_UBSAN_VERBOSE=1

# Layer sanitizer on top of the standard OSS-Fuzz CFLAGS.
# -include errno.h: new libvips code (e.g. vipspng.c) uses errno but does not directly include it
# <errno.h>, rely on new glib to transitively include; system glib 2.64 does not, so force include.
# -fsanitize-ignorelist: reuse libvips's official ubsan_ignorelist (known benign UB).
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all -fno-sanitize=function -include errno.h -fsanitize-ignorelist=$SRC/libvips/suppressions/ubsan_ignorelist.txt"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all -fno-sanitize=function -include errno.h -fsanitize-ignorelist=$SRC/libvips/suppressions/ubsan_ignorelist.txt"

# AFL driver library: standalone engine providing main()
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a
export PKG_CONFIG_PATH="$WORK/lib/pkgconfig"
export MAKEFLAGS="-j$(nproc)"

echo "=== [1/5] build tools (meson/ninja) ==="
if ! command -v meson >/dev/null 2>&1; then
  pip install -q meson ninja
fi

echo "=== [2/5] system dependency libraries ==="
if ! command -v pkg-config >/dev/null 2>&1 || ! pkg-config --exists glib-2.0; then
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    pkg-config libglib2.0-dev zlib1g-dev libexpat1-dev \
    libjpeg-turbo8-dev libpng-dev libtiff-dev libwebp-dev libexif-dev \
    libfftw3-dev liblcms2-dev libarchive-dev \
    librsvg2-dev libcairo2-dev libpango1.0-dev libfontconfig1-dev
fi

echo "=== [3/5] meson configure + build + install libvips (static library, AFL++ instrumentation) ==="
cd "$SRC/libvips"
rm -rf build
meson setup build \
  --prefix="$WORK" --libdir=lib --default-library=static --buildtype=debug \
  -Dexamples=false -Dman=false -Dpo=false -Dtests=false -Dtools=false \
  -Dcplusplus=false -Dmodules=disabled -Dintrospection=disabled \
  -Ddocs=false -Dcpp-docs=false -Dfuzz=false
meson compile -C build
meson install -C build --tag devel

echo "=== [4/5] compile fuzz target (harness.cc -> vips_image_new_from_buffer_fuzzer) ==="
test -f "$WORK/lib/pkgconfig/vips.pc" || { echo "ERROR: vips.pc not installed"; exit 1; }
# Expand compile flags from vips.pc (including glib header paths).
# Use non---static mode for link flags: system libraries are dynamic .so (with their own DT_NEEDED),
# --static expands Libs.private deep dependencies (nettle/acl/zstd...) and the corresponding -dev packages are missing.
VIPS_CFLAGS="$(pkg-config --cflags vips)"
VIPS_LIBS="$(pkg-config --libs vips | sed -e 's/-lvips//g' -e 's/-l:libvips\.a//g')"

$CXX $CXXFLAGS $VIPS_CFLAGS \
  "$SRC/task/harness.cc" \
  "$WORK/lib/libvips.a" \
  $VIPS_LIBS \
  "$LIB_FUZZING_ENGINE" \
  -pthread \
  -o "$OUT/vips_image_new_from_buffer_fuzzer"

echo "=== [5/5] verify artifacts ==="
ls -la "$OUT/"
test -x "$OUT/vips_image_new_from_buffer_fuzzer"
echo "BUILD_OK: $OUT/vips_image_new_from_buffer_fuzzer"
