#!/bin/bash -eux
# =============================================================================
# oss-fuzz-build.sh  --  libsndfile 1.0.31  (ARVO / AEGIS-E2E arvo_25561)
#
#   Backend   : AFL++ 4.34a   (afl-clang-fast / afl-clang-fast++)
#   Sanitizer : ASAN + UBSAN  (AFL_USE_ASAN=1, AFL_USE_UBSAN=1)
#   Fuzzer    : $OUT/sndfile_fuzzer   (linked against libAFLDriver.a -> provides main())
#
#   IMPORTANT (mount layout)
#     The source tree is mounted at /src/libsndfile -- NOT at /src -- so that the
#     image-bundled AFL++ toolchain at /src/aflplusplus stays visible
#     (mounting the project over /src would shadow it).
#     The workspace (this script + harness.c) is mounted at /workspace.
# =============================================================================

export SRCROOT=/src/libsndfile
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH

export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# AFL++ driver (provides main() + persistent-mode loop for LLVMFuzzerTestOneInput)
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

mkdir -p "$OUT" "$WORK"

# -----------------------------------------------------------------------------
# 0. Toolchain preflight: base-builder ships clang/cmake/make but no autotools.
#    libsndfile needs autoconf+automake+libtool+pkg-config AND GNU autogen
#    (autogen.sh hard-requires 'autogen --version').
#    NOTE: these are apt *package* names -- 'autoreconf' is a binary shipped by
#    the autoconf package and is NOT a valid package name.
# -----------------------------------------------------------------------------
missing=""
command -v autoconf   >/dev/null 2>&1 || missing="$missing autoconf"
command -v autoreconf >/dev/null 2>&1 || missing="$missing autoconf"
command -v automake   >/dev/null 2>&1 || missing="$missing automake"
command -v libtoolize >/dev/null 2>&1 || missing="$missing libtool"
command -v pkg-config >/dev/null 2>&1 || missing="$missing pkg-config"
command -v m4         >/dev/null 2>&1 || missing="$missing m4"
command -v autogen    >/dev/null 2>&1 || missing="$missing autogen"
missing="$(echo $missing | tr ' ' '\n' | sort -u | tr '\n' ' ')"

if [ -n "${missing// /}" ]; then
  echo "== installing missing build tools:$missing"
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends $missing
fi

# autogen.sh probes for a 'python' binary (not only python3).
if ! command -v python >/dev/null 2>&1; then
  ln -sf "$(command -v python3)" /usr/local/bin/python || true
fi

# -----------------------------------------------------------------------------
# 1. Generate configure (the tree ships configure.ac only) and build the static
#    library with AFL++ instrumentation + ASAN/UBSAN.
# -----------------------------------------------------------------------------
cd "$SRCROOT"
./autogen.sh
./configure --disable-shared --enable-ossfuzzers --disable-full-suite
make -j"$(nproc)" V=1

# -----------------------------------------------------------------------------
# 2. Locate the produced static library (libtool nests it under .libs).
# -----------------------------------------------------------------------------
LIBSNDFILE_A=""
for c in src/.libs/libsndfile.a src/libsndfile.a .libs/libsndfile.a; do
  if [ -f "$SRCROOT/$c" ]; then LIBSNDFILE_A="$SRCROOT/$c"; break; fi
done
if [ -z "$LIBSNDFILE_A" ]; then
  echo "FATAL: libsndfile.a not found after make" >&2
  find "$SRCROOT" \( -name 'libsndfile*.a' -o -name 'libsndfile*.la' \) 2>/dev/null | head -20 >&2
  exit 1
fi
echo "== static lib: $LIBSNDFILE_A"

# Internal archives that libtool normally folds into libsndfile.a.
EXTRA_LIBS=""
for c in src/.libs/libcommon.a src/GSM610/.libs/libgsm.a src/G72x/.libs/libg72x.a src/ALAC/.libs/libalac.a; do
  [ -f "$SRCROOT/$c" ] && EXTRA_LIBS="$EXTRA_LIBS $SRCROOT/$c"
done
echo "== extra static libs:$EXTRA_LIBS"

# -----------------------------------------------------------------------------
# 3. Compile the (hardened) fuzz harness and link it against the AFL++ driver.
#    $CC is afl-clang-fast, so the harness is instrumented as well.
# -----------------------------------------------------------------------------
HARNESS=/workspace/harness.c
if [ ! -f "$HARNESS" ]; then
  echo "== /workspace/harness.c not found; falling back to upstream ossfuzz/sndfile_fuzzer.cc"
  HARNESS="$SRCROOT/ossfuzz/sndfile_fuzzer.cc"
fi

$CC $CFLAGS \
    -I"$SRCROOT/include" -I"$SRCROOT/src" \
    "$HARNESS" \
    -Wl,--start-group "$LIBSNDFILE_A" $EXTRA_LIBS "$LIB_FUZZING_ENGINE" -Wl,--end-group \
    -lm -lpthread -ldl \
    -o "$OUT/sndfile_fuzzer"

# -----------------------------------------------------------------------------
# 4. Report
# -----------------------------------------------------------------------------
echo "== BUILD OK =="
ls -la "$OUT"
file "$OUT/sndfile_fuzzer" || true
