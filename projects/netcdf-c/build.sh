#!/bin/bash -eu
###############################################################################
# VulnPilot  oss-fuzz-build.sh  ——  netCDF-C (Unidata/netcdf-c)
#
# Goal: use AFL++ 4.34a (afl-clang-fast) + libAFLDriver.a + ASAN + UBSAN
#       Build classic-only libnetcdf and link VulnPilot harness.
#
# Key points：
#   * The image's /src top level is preinstalled with aflplusplus / libfuzzer / honggfuzz / fuzztest,
#     Therefore project source must not be mounted at /src top level (it would shadow the toolchain).
#     This project's source mount point = /src/netcdf (see docker run -v <src>:/src/netcdf).
#   * no files are written to the project source directory; the harness reads from /src/vp (task workspace).
#   * backend = afl++; runtime must use /src/aflplusplus/afl-fuzz (same version 4.34a).
###############################################################################

# ------------------------- Toolchain (AFL++)------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# ASAN + UBSAN (-fno-sanitize-recover=all: UBSAN hit aborts immediately, fuzz can catch)
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# AFL driver provides main() (built into AFL++; do not use /usr/lib/libFuzzingEngine.a)
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# ------------------------- Path ----------------------------------------------
SRC=${SRC:-/src}
OUT=${OUT:-/out}
WORK=${WORK:-/work}
PROJ=${PROJ:-$SRC/netcdf}                 # netCDF-C source root
HARNESS_DIR=${HARNESS_DIR:-$SRC/vp}       # directory where harness resides (task workspace mount point)
BUILD=$WORK/netcdf-build

mkdir -p "$OUT" "$WORK"
NPROC=$(nproc 2>/dev/null || echo 4)

echo "==================== VulnPilot netCDF-C AFL++ build ===================="
echo "CC=$CC"
$CC --version | head -2
echo "afl-fuzz: $(/src/aflplusplus/afl-fuzz --version 2>&1 | head -1)"
echo "LIB_FUZZING_ENGINE=$LIB_FUZZING_ENGINE"
echo "PROJ=$PROJ  OUT=$OUT  WORK=$WORK"
echo "======================================================================="

# ------------------------- 1) Build libnetcdf (classic-only, static) ----------
# Environment restriction (project_profile.build_environment_status):
#   hdf5.h / curl development headers / bz2 / zstd / blosc / zip all missing,
#   Therefore disable HDF5(=netCDF-4), NCZarr, DAP, plugins, and external compression filters.
rm -rf "$BUILD"
mkdir -p "$BUILD"
cd "$BUILD"

cmake "$PROJ" \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_CXX_COMPILER="$CXX" \
  -DCMAKE_C_FLAGS="$CFLAGS" \
  -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
  -DBUILD_SHARED_LIBS=OFF \
  -DNETCDF_ENABLE_HDF5=OFF \
  -DNETCDF_ENABLE_NETCDF_4=OFF \
  -DNETCDF_ENABLE_NETCDF4=OFF \
  -DNETCDF_ENABLE_HDF4=OFF \
  -DNETCDF_ENABLE_NCZARR=OFF \
  -DNETCDF_ENABLE_NCZARR_ZIP=OFF \
  -DNETCDF_ENABLE_DAP=OFF \
  -DNETCDF_ENABLE_DAP_REMOTE_TESTS=OFF \
  -DNETCDF_ENABLE_REMOTE_FUNCTIONALITY=OFF \
  -DNETCDF_ENABLE_BYTERANGE=OFF \
  -DNETCDF_ENABLE_PLUGINS=OFF \
  -DNETCDF_ENABLE_LIBXML2=OFF \
  -DNETCDF_ENABLE_PNETCDF=OFF \
  -DNETCDF_ENABLE_FILTER_SZIP=OFF \
  -DNETCDF_ENABLE_FILTER_BZ2=OFF \
  -DNETCDF_ENABLE_FILTER_BLOSC=OFF \
  -DNETCDF_ENABLE_FILTER_ZSTD=OFF \
  -DNETCDF_ENABLE_S3=OFF \
  -DNETCDF_ENABLE_S3_AWS=OFF \
  -DNETCDF_ENABLE_S3_INTERNAL=OFF \
  -DNETCDF_ENABLE_S3_TESTING=OFF \
  -DNETCDF_ENABLE_CDF5=ON \
  -DNETCDF_ENABLE_DISKLESS=ON \
  -DNETCDF_ENABLE_TESTS=OFF \
  -DNETCDF_ENABLE_UNIT_TESTS=OFF \
  -DNETCDF_ENABLE_EXAMPLES=OFF \
  -DNETCDF_ENABLE_UTILITIES=OFF \
  -DNETCDF_ENABLE_DOXYGEN=OFF \
  -DNETCDF_ENABLE_LOGGING=OFF \
  2>&1 | tail -40

echo "=== cmake configure done, building libnetcdf.a ==="
make -j"$NPROC" netcdf 2>&1 | tail -60

NETCDF_A=$(find "$BUILD" -name 'libnetcdf.a' | head -1)
if [ -z "$NETCDF_A" ]; then
  echo "!! libnetcdf.a not found under $BUILD"
  find "$BUILD" -name '*.a' | head -20
  exit 1
fi
echo "built: $NETCDF_A"
ls -la "$NETCDF_A"

NETCDF_INC="$PROJ/include"
if [ ! -f "$NETCDF_INC/netcdf.h" ]; then
  echo "!! $NETCDF_INC/netcdf.h missing"
  exit 1
fi

# ------------------------- 2) Compile and link fuzz target --------------------------
# harness: target function nc_open_mem (libdispatch/dfile.c) + nc_get_vara
HARNESS_LIST=""
for h in "$HARNESS_DIR"/harness*.c; do
  [ -f "$h" ] && HARNESS_LIST="$HARNESS_LIST $h"
done
if [ -z "$HARNESS_LIST" ]; then
  echo "!! no harness*.c found in $HARNESS_DIR"
  ls -la "$HARNESS_DIR" || true
  exit 1
fi

for H in $HARNESS_LIST; do
  NAME=$(basename "$H" .c)
  OUTBIN="$OUT/$NAME"
  echo "=== building fuzz target: $NAME  ($H) ==="
  # Note: libAFLDriver.a is implemented in C++; add -lstdc++ when linking; -lm is for libnetcdf.
  $CC $CFLAGS -I"$NETCDF_INC" -c "$H" -o "$WORK/$NAME.o"
  $CXX $CXXFLAGS "$WORK/$NAME.o" \
      -o "$OUTBIN" \
      -Wl,--start-group "$NETCDF_A" -Wl,--end-group \
      "$LIB_FUZZING_ENGINE" -lstdc++ -lm
  ls -la "$OUTBIN"
done

echo "==================== build finished ===================="
ls -la "$OUT"
