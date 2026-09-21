#!/bin/bash
# ============================================================
# libass 0.17.5 — OSS-Fuzz / <system> build script (AFL++ backend)
#
# Target function: ass_read_memory (rank 1, libass/ass.c:1599)
#   harness: $SRC/harness.c  ->  LLVMFuzzerTestOneInput
#
# Backend: AFL++ 4.34a @ /src/aflplusplus
#   CC   = /src/aflplusplus/afl-clang-fast
#   CXX  = /src/aflplusplus/afl-clang-fast++
#   LINK = /src/aflplusplus/libAFLDriver.a (provides main())
#
# Version match (important): the artifact is instrumented by AFL++ 4.34a, and the Fuzz Agent must use
#   /src/aflplusplus/afl-fuzz (the same AFL++ build) must be used as the driver; other versions must not be used.
#
# Build method: after generating config.h via autotools, compile libass with afl-clang-fast
#   Static library (AFL-instrumented, covering parsing/rendering code), then link the harness + libAFLDriver.
# ============================================================
set -euxo pipefail

# ---------- 0) AFL++ environment ----------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="${CFLAGS:-} -O1 -fno-omit-frame-pointer -gline-tables-only \
-DASS_FUZZMODE=2 -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION \
-fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -O1 -fno-omit-frame-pointer -gline-tables-only \
-fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

echo "=== compiler and toolchain ==="
"$CC" --version | head -1
afl-fuzz -h 2>&1 | head -1 || true
ls -la "$LIB_FUZZING_ENGINE"

# ---------- 1) Install build dependencies (base-builder slim image lacks dev packages) ----------
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    autoconf automake libtool pkg-config nasm \
    libfreetype6-dev libfribidi-dev libharfbuzz-dev libfontconfig1-dev \
    zlib1g-dev libunibreak-dev

echo "=== dependency versions (pkg-config) ==="
pkg-config --modversion freetype2 fribidi harfbuzz fontconfig libunibreak

# Runtime fonts (to make the rendering path usable and cover the <CVE> line-break area; font files are copied into $OUT/fonts)
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fonts-dejavu-core || true

# ---------- 2) Generate configure and build libass static library ----------
cd "$SRC"
autoreconf -ivf

./configure \
    --disable-shared --enable-static \
    --disable-asm \
    --disable-test --disable-compare --disable-profile

# Compile the libass static library (including config.h generation; AFL instrumentation + ASAN/UBSAN)
make -j4 libass/libass_internal.la

echo "=== libass static library ==="
ls -la libass/.libs/libass_internal.a

# ---------- 3) Compile and link fuzz target ----------
DEP_LIBS="$(pkg-config --libs freetype2 fribidi harfbuzz fontconfig libunibreak)"
echo "=== dependency link flags: $DEP_LIBS ==="

mkdir -p "$OUT"
"$CC" $CFLAGS \
    -I"$SRC" -I"$SRC/libass" \
    "$SRC/harness.c" \
    "$SRC/libass/.libs/libass_internal.a" \
    $DEP_LIBS -lm \
    -Wl,-rpath,'$ORIGIN/lib' -Wl,--disable-new-dtags \
    "$LIB_FUZZING_ENGINE" \
    -o "$OUT/libass_read_memory_fuzzer"

# ---------- 4) Self-contained runtime environment: copy dynamic dependency libraries + seeds + dictionary ----------
# The container running the fuzz may lack libfribidi/libharfbuzz/fontconfig etc.,
# Copy non-system libraries to $OUT/lib and locate them via $ORIGIN/lib rpath.
mkdir -p "$OUT/lib" "$OUT/seeds" "$OUT/fonts"
for so in $(ldd "$OUT/libass_read_memory_fuzzer" | grep '=> /' | awk '{print $3}'); do
    case "$so" in
        *libc.so.6|*libm.so.6|*libdl.so.2|*libpthread.so.0|*librt.so.1|*libgcc_s.so.1|*ld-linux*) continue ;;
    esac
    cp -L "$so" "$OUT/lib/" 2>/dev/null || true
done
cp "$SRC/seeds/valid.ass" "$OUT/seeds/" 2>/dev/null || true
cp "$SRC/fuzz/ass.dict" "$OUT/ass.dict" 2>/dev/null || true
# Font files + fontconfig configuration: fully exercise the rendering path (<CVE> line-break region).
# Set FONTCONFIG_FILE=$OUT/fonts/fonts.conf at Fuzz Agent runtime (see build_report.json).
cp /usr/share/fonts/truetype/dejavu/DejaVuSans.ttf "$OUT/fonts/" 2>/dev/null || true
cat > "$OUT/fonts/fonts.conf" <<EOF
<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "fonts.dtd">
<fontconfig>
  <dir>$OUT/fonts</dir>
  <cachedir>/tmp/fontconfig-cache</cachedir>
</fontconfig>
EOF

# ---------- 5) Self-check: confirm artifacts are runnable (file mode + timeout, avoid stdin hang) ----------
export ASAN_OPTIONS=abort_on_error=1:detect_leaks=0:symbolize=0
export UBSAN_OPTIONS=halt_on_error=1:abort_on_error=1
export FONTCONFIG_FILE="$OUT/fonts/fonts.conf"
timeout 30 "$OUT/libass_read_memory_fuzzer" "$OUT/seeds/valid.ass" || { echo "SELF-TEST seed FAILED rc=$?"; exit 1; }
printf 'Dialogue: 0,0:00:01.00,0:00:02.00,Default,,0,0,0,,Hello world\\N' > /tmp/dlg.ass
timeout 30 "$OUT/libass_read_memory_fuzzer" /tmp/dlg.ass || { echo "SELF-TEST dialogue FAILED rc=$?"; exit 1; }
head -c 4096 /dev/urandom > /tmp/garbage.bin
timeout 30 "$OUT/libass_read_memory_fuzzer" /tmp/garbage.bin || { echo "SELF-TEST garbage FAILED rc=$?"; exit 1; }
echo "=== self-test OK ==="

echo "=== build artifacts ==="
ls -la "$OUT"
file "$OUT/libass_read_memory_fuzzer"
