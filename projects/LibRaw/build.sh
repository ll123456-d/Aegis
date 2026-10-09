#!/bin/bash
# =============================================================================
# oss-fuzz-build.sh -- LibRaw 0.22.0-Release  (VulnPilot Environment Agent)
#
# Builds LibRaw as a static library instrumented with AFL++ 4.34a
# (afl-clang-fast / afl-clang-fast++) plus ASAN + UBSAN, then links the
# generated LLVMFuzzerTestOneInput harness against $LIB_FUZZING_ENGINE
# (/src/aflplusplus/libAFLDriver.a, which supplies main()).
#
# Expected container layout (gcr.io/oss-fuzz-base/base-builder:latest):
#   /src/aflplusplus      -> AFL++ 4.34a toolchain + libAFLDriver.a (in image)
#   /src/libraw           -> LibRaw source tree (mounted read-only)
#   /src/task/harness.cpp -> generated harness
#   /out                  -> fuzz binaries end up here
#   /work                 -> scratch build tree
# =============================================================================
set -eux

# ---------------------------------------------------------------------------
# 1. Toolchain: AFL++ 4.34a instrumenting compilers + ASAN/UBSAN
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"

export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# Let afl-cc pass the image's pre-set flags through instead of erroring out.
export AFL_IGNORE_PROBLEMS=1
export AFL_QUIET=1
export AFL_DONT_OPTIMIZE=1

# The AFL driver provides main() for LLVMFuzzerTestOneInput harnesses.
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# ---------------------------------------------------------------------------
# 2. Dependencies: zlib development headers
#
#    base-builder ships libz.so.1 but NOT zlib.h.  LibRaw is built with
#    -DUSE_ZLIB (needed for compressed floating-point DNG decoding, see
#    internal/libraw_cxx_defs.h:31); without the header the whole library
#    fails to compile.  The .deb is present in the image's apt cache, so the
#    install works offline.
# ---------------------------------------------------------------------------
if [ ! -f /usr/include/zlib.h ]; then
  apt-get install -y --no-install-recommends zlib1g-dev || true
fi
if [ ! -f /usr/include/zlib.h ]; then
  apt-get update -qq && apt-get install -y --no-install-recommends zlib1g-dev || true
fi
if [ ! -f /usr/include/zlib.h ]; then
  echo "FATAL: zlib.h is unavailable and could not be installed" >&2
  exit 1
fi
ls -l /usr/include/zlib.h

# ---------------------------------------------------------------------------
# 3. Locate the LibRaw source tree and the harness
# ---------------------------------------------------------------------------
SRC=${SRC:-/src}
OUT=${OUT:-/out}
WORK=${WORK:-/work}
mkdir -p "$OUT" "$WORK"

LIBRAW_SRC=""
for cand in "$SRC/libraw" "$SRC/LibRaw" "$SRC/libraw-0.22.0" "$SRC"; do
  if [ -f "$cand/configure.ac" ] && [ -d "$cand/src/utils" ]; then
    LIBRAW_SRC="$cand"
    break
  fi
done
if [ -z "$LIBRAW_SRC" ]; then
  echo "FATAL: could not locate the LibRaw source tree under $SRC" >&2
  exit 1
fi
echo "LIBRAW_SRC=$LIBRAW_SRC"

HARNESS=""
for cand in "$SRC/task/harness.cpp" "$SRC/harness.cpp" "$SRC/task/harness.c" \
            "$SRC/harness.c" "$(dirname "$LIBRAW_SRC")/harness.cpp"; do
  if [ -f "$cand" ]; then
    HARNESS="$cand"
    break
  fi
done
if [ -z "$HARNESS" ]; then
  echo "FATAL: could not locate harness.cpp/harness.c under $SRC" >&2
  exit 1
fi
echo "HARNESS=$HARNESS"

# ---------------------------------------------------------------------------
# 4. Work on a scratch copy so the mounted source tree stays pristine
# ---------------------------------------------------------------------------
BUILD="$WORK/libraw-build"
rm -rf "$BUILD"
mkdir -p "$BUILD"
cp -a "$LIBRAW_SRC"/. "$BUILD"/
mkdir -p "$BUILD/object" "$BUILD/lib" "$BUILD/bin"
cd "$BUILD"

# ---------------------------------------------------------------------------
# 5. Build LibRaw as a static library (single threaded, zlib enabled)
#
#    Uses the in-tree Makefile.devel, whose object rules compile each .cpp with
#    ${CXX} -c ${CFLAGS} ...  CFLAGS is overridden on the command line so the
#    whole library is compiled by afl-clang-fast++ with ASAN+UBSAN.  The
#    image's CXXFLAGS (-stdlib=libc++) is deliberately NOT inherited, so the
#    library and the harness both use the default libstdc++ ABI.
# ---------------------------------------------------------------------------
LIBCFLAGS="-g -O1 -fno-omit-frame-pointer -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION \
-DLIBRAW_USE_AUTOPTR -DUSE_ZLIB -I. -fsanitize=address,undefined \
-fno-sanitize-recover=all -w"

make -f Makefile.devel lib/libraw.a -j"$(nproc)" CFLAGS="$LIBCFLAGS" CC="$CC" CXX="$CXX"

ls -l "$BUILD/lib/libraw.a"

# ---------------------------------------------------------------------------
# 6. Compile the harness and link it against the AFL++ driver
#
#    NOTE: the harness is C++ (it calls LibRaw::open_buffer and must catch the
#    C++ exceptions LibRaw throws on malformed input), so it is compiled with
#    afl-clang-fast++, not afl-clang-fast.  -I<srcdir> (the source ROOT) is the
#    correct include path: the public header is "libraw/libraw.h".
# ---------------------------------------------------------------------------
HFLAGS="-g -O1 -fno-omit-frame-pointer -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION \
-I$BUILD -fsanitize=address,undefined -fno-sanitize-recover=all"

$CXX $HFLAGS "$HARNESS" "$BUILD/lib/libraw.a" "$LIB_FUZZING_ENGINE" \
     -lz -lm -lpthread -o "$OUT/libraw_open_buffer_fuzzer"

# ---------------------------------------------------------------------------
# 7. Sanity checks
# ---------------------------------------------------------------------------
ls -l "$OUT"
file "$OUT/libraw_open_buffer_fuzzer" || true
nm "$OUT/libraw_open_buffer_fuzzer" | grep -w "T main" || true
nm "$OUT/libraw_open_buffer_fuzzer" | grep -w "T LLVMFuzzerTestOneInput" || true
echo -n "afl_area_ptr refs: "
nm "$OUT/libraw_open_buffer_fuzzer" | grep -c "__afl_area_ptr" || true

echo "BUILD OK: $OUT/libraw_open_buffer_fuzzer"
