#!/bin/bash
# =============================================================================
# ZBar 0.23.93 -- VulnPilot OSS-Fuzz build script (AFL++ backend)
#
# Environment    : gcr.io/oss-fuzz-base/base-builder:latest (clang 22.0.0git)
# Instrumentation: AFL++ 4.34a afl-clang-fast (PCGUARD) + ASAN + UBSAN
# Driver         : /src/aflplusplus/libAFLDriver.a  (provides main())
#
# CRITICAL VERSION MATCH
#   The fuzz binaries are instrumented by AFL++ 4.34a (bundled in the image at
#   /src/aflplusplus) and link /src/aflplusplus/libAFLDriver.a.  The Fuzz Agent
#   MUST replay them with the SAME driver version:
#       /src/aflplusplus/afl-fuzz
#   Do not substitute another afl-fuzz build.
#
# MOUNT LAYOUT (do NOT mount the task dir over /src -- that would mask the
# image-internal /src/aflplusplus toolchain):
#   <zbar source tree>                   -> /src/zbar
#   /root/vulnpilot-runtime/aflplusplus  -> /src/aflplusplus
#   <task workspace>                     -> /task  (harness*.c, this script, verify/)
#   <task workspace>/build               -> /out   ($OUT)
#
# Targets produced:
#   fuzz_scan_image  -- rank 1: zbar_scan_image()    (whole decode pipeline)
#   fuzz_scan_y      -- rank 2: zbar_scan_y()        (edge detector / decoder tables)
#   fuzz_convert     -- rank 3: zbar_image_convert() (geometry / stride arithmetic)
#
# WHY TWO UBSAN SUB-CHECKS ARE OFF (everything else stays on)
#   Both were measured in-container: with them enabled, EVERY input traps and
#   the target produces zero usable signal (a crash corpus that only ever
#   repeats one non-security site), so ASAN + the remaining UBSAN checks can
#   never be reached.
#
#   * -fno-sanitize=pointer-overflow
#       _zbar_scan_image() does `movedelta(-1, 0)` == `p += (uintptr_t)dx + ...`
#       with dx = -1.  The offset is converted to unsigned, so the addition
#       wraps numerically and clang reports it at zbar/img_scanner.c:965
#       ("addition of unsigned offset ... overflowed").  The resulting pointer
#       (one byte before the row start at x==0,y==0) is never dereferenced --
#       the next movedelta() restores it.  Benign idiom, 100% of inputs.
#
#   * -fno-sanitize=shift-base   (NOT the whole `shift` group)
#       zbar/scanner.c:275  `(y2_1 << ZBAR_FIXED)` with a negative moving
#       average, and zbar/decoder/databar.c:1147 `(decode_e(...) << 8)` with a
#       negative decode_e() result.  "left shift of negative value" is
#       well-defined two's-complement arithmetic on clang/gcc and fires on
#       ~half of all samples; databar.c:1150 even re-checks `sig < 0`
#       afterwards.  shift-exponent ("shift exponent too large for 32-bit
#       type"), which IS security relevant, remains enabled.
# =============================================================================
set -euo pipefail

# ---- AFL++ toolchain (VERSION MATCH: 4.34a) --------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS='-O1 -fno-omit-frame-pointer -gline-tables-only -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION -fsanitize=address,undefined -fno-sanitize-recover=all -fno-sanitize=pointer-overflow -fno-sanitize=shift-base'
export CXXFLAGS="$CFLAGS"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# ---- Layout ----------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_ZBAR="${ZBAR_SRC:-/src/zbar}"
if [ ! -f "$SRC_ZBAR/configure.ac" ]; then
    for c in /src/zbar /src "$SCRIPT_DIR"; do
        if [ -f "$c/configure.ac" ] && [ -d "$c/zbar" ]; then SRC_ZBAR="$c"; break; fi
    done
fi
TASK_DIR="${TASK_DIR:-/task}"
[ -f "$TASK_DIR/harness.c" ] || TASK_DIR="$SCRIPT_DIR"
OUT="${OUT:-/out}"
WORK="${WORK:-/work}"
mkdir -p "$OUT" "$WORK"
echo "SRC_ZBAR=$SRC_ZBAR TASK_DIR=$TASK_DIR OUT=$OUT WORK=$WORK"
echo "CC=$CC"
ls -la "$LIB_FUZZING_ENGINE"
"$CC" --version | head -2

# ---- 0) Build toolchain preflight -----------------------------------------
# base-builder ships make/m4 but NOT the autotools, and ZBar is an autotools
# project (configure.ac + Makefile.am, no generated ./configure in the tree).
if ! command -v autoreconf >/dev/null 2>&1 || ! command -v autopoint >/dev/null 2>&1; then
    echo "=== installing autotools into the build container ==="
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
        autoconf automake libtool gettext autopoint pkg-config
fi
for t in autoreconf autoconf automake aclocal libtoolize autopoint pkg-config; do
    command -v "$t" >/dev/null 2>&1 && echo "OK      $t" || { echo "MISSING $t"; exit 1; }
done

# ---- 1) Work on a scratch copy so the mounted source tree stays pristine ---
rm -rf "$WORK/zbar-src" "$WORK/zbar-build"
mkdir -p "$WORK/zbar-src"
( cd "$SRC_ZBAR" && tar --exclude=.git -cf - . ) | ( cd "$WORK/zbar-src" && tar -xf - )
cd "$WORK/zbar-src"

# configure.ac has AM_INIT_AUTOMAKE([... -Werror ...]) which turns automake
# warnings into hard errors; relax it to warnings so autoreconf completes.
autoreconf -fvi -Wno-error 2>&1 | tail -20
test -x ./configure
ls -la ./configure ./include/config.h.in

# ---- 2) Configure: static libzbar only, every symbology enabled ------------
mkdir -p "$WORK/zbar-build"
cd "$WORK/zbar-build"
"$WORK/zbar-src/configure" \
    --disable-shared --enable-static \
    --disable-nls --disable-doc \
    --disable-video \
    --without-jpeg --without-imagemagick --without-graphicsmagick \
    --without-dbus --without-x --without-npapi \
    --without-python --without-java --without-gtk --without-qt --without-qt6 \
    --without-gir --without-libv4l \
    --enable-codes=all \
    CC="$CC" CXX="$CXX" CFLAGS="$CFLAGS" CXXFLAGS="$CXXFLAGS" \
    > configure.log 2>&1 || { tail -40 configure.log; exit 1; }
tail -8 configure.log

# ---- 3) Build libzbar.a (AFL++ instrumented + ASAN/UBSAN) ------------------
make -j"$(nproc)" -C zbar > make.log 2>&1 || { tail -60 make.log; exit 1; }
tail -4 make.log
ZBAR_LIB="$WORK/zbar-build/zbar/.libs/libzbar.a"
ls -la "$ZBAR_LIB"
echo "=== compiled-in symbologies (include/config.h) ==="
grep -E "^#define ENABLE_" "$WORK/zbar-build/include/config.h"

# ---- 4) Build the fuzz targets ---------------------------------------------
# zbar.h + zbar/*.h live in <src>/include; the generated config.h is in the
# build tree.
HARNESS_INCLUDES="-I$SRC_ZBAR/include -I$WORK/zbar-build/include"
TARGETS=""

build_target() {   # $1 = output name, $2 = harness source
    local name="$1" src="$2"
    if [ ! -f "$src" ]; then echo "SKIP $name ($src not present)"; return 0; fi
    # shellcheck disable=SC2086
    "$CC" $CFLAGS $HARNESS_INCLUDES \
        "$src" \
        "$ZBAR_LIB" \
        "$LIB_FUZZING_ENGINE" \
        -lpthread -lm \
        -o "$OUT/$name"
    TARGETS="$TARGETS $name"
    ls -la "$OUT/$name"
}

build_target fuzz_scan_image "$TASK_DIR/harness.c"
build_target fuzz_scan_y     "$TASK_DIR/harness_scan_y.c"
build_target fuzz_convert    "$TASK_DIR/harness_convert.c"

# ---- 5) Seed corpus + smoke test -------------------------------------------
# Only NON-crashing seeds go into the AFL starting corpus (a crashing seed
# would abort afl-fuzz's dry run).  The known PoCs live in $TASK_DIR/verify/.
SEED_DIR="$OUT/seeds"
rm -rf "$SEED_DIR"; mkdir -p "$SEED_DIR"
# fuzz_scan_image: data[0]=width seed, data[1]=flags bit0 -> TEST_INVERTED
printf '\x00\x00' > "$SEED_DIR/scan_image_clean_y800.bin"; head -c 258 /dev/zero >> "$SEED_DIR/scan_image_clean_y800.bin"
printf '\x01\x00' > "$SEED_DIR/scan_image_clean_inv.bin";  head -c 258 /dev/zero >> "$SEED_DIR/scan_image_clean_inv.bin"
printf '\x04\x00' > "$SEED_DIR/scan_image_stripes.bin";    head -c 258 /dev/zero >> "$SEED_DIR/scan_image_stripes.bin"
# fuzz_scan_y: one byte per intensity sample
printf '\x00\x01\x02\x03' > "$SEED_DIR/scan_y_ramp.bin"; head -c 252 /dev/zero >> "$SEED_DIR/scan_y_ramp.bin"
# fuzz_convert: src idx, dst idx, width seed, height seed (even width avoids
# the known convert_yuv_unpack over-read, see verify/)
printf '\x00\x02\x01\x01' > "$SEED_DIR/convert_y800_rgb3.bin"; head -c 252 /dev/zero >> "$SEED_DIR/convert_y800_rgb3.bin"
printf '\x06\x08\x03\x03' > "$SEED_DIR/convert_yuyv_even.bin"; head -c 252 /dev/zero >> "$SEED_DIR/convert_yuyv_even.bin"
cp "$TASK_DIR"/seeds/* "$SEED_DIR/" 2>/dev/null || true

export ASAN_OPTIONS=abort_on_error=1:symbolize=0:detect_leaks=0
export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=0
echo "=== smoke test: clean seeds must all pass ==="
for t in $TARGETS; do
    for s in "$SEED_DIR"/*; do
        if "$OUT/$t" "$s" >/dev/null 2>&1; then
            echo "SMOKE_OK    $t < $(basename "$s")"
        else
            echo "SMOKE_CRASH $t < $(basename "$s") rc=$?"
        fi
    done
done

echo "=== regression check: known PoCs (expected to CRASH on fuzz_convert) ==="
for p in "$TASK_DIR"/verify/poc_convert_yuv_unpack_1x1.bin \
         "$TASK_DIR"/verify/poc_convert_yuv_unpack_3x1.bin; do
    [ -f "$p" ] || continue
    if "$OUT/fuzz_convert" "$p" >/dev/null 2>&1; then
        echo "POC_NOREPRO      $(basename "$p")"
    else
        echo "POC_AS_EXPECTED  $(basename "$p")  (convert_yuv_unpack over-read)"
    fi
done

echo "=== OUT ==="
ls -la "$OUT"
echo "BUILD_DONE targets:$TARGETS"
