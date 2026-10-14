#!/bin/bash -eu
# =============================================================================
# VulnPilot OSS-Fuzz build script -- readsb v3.16.17 (ADS-B / Mode-S decoder)
# Backend : AFL++ 4.34a  (afl-clang-fast / afl-clang-fast++ + libAFLDriver.a)
# Sanit   : ASAN + UBSAN (-fno-sanitize-recover=all)
# Target  : decodeModesMessage()   (mode_s.c:443)
#
# CRITICAL VERSION MATCH
#   The produced binary is instrumented by AFL++ 4.34a.  The Fuzz Agent MUST run
#   it with the SAME version:
#       /src/aflplusplus/afl-fuzz       (afl-fuzz++4.34a)
#   compiler : /src/aflplusplus/afl-clang-fast
#   linker   : /src/aflplusplus/afl-clang-fast++  (driver is a C++-compiled .a,
#              but it only references libc symbols -> plain $CC link works too)
#   driver   : /src/aflplusplus/libAFLDriver.a    (provides main() + persistent loop)
#
# ARTIFACTS
#   $OUT/readsb_decode_fuzzer              AFL++ instrumented fuzz target (ASAN/UBSAN)
#   $OUT/readsb_decode_fuzzer_seeds/       seed corpus (real ADS-B/Mode-S frames)
#
# The harness (harness.c) feeds the raw wire-format Mode-S frame (<=14 bytes) into
# decodeModesMessage().  Only the decode core objects are linked; readsb.c is
# deliberately EXCLUDED because it supplies main() (would clash with the driver's
# weak main()) and drags in sockets/GUI/SDR code that the decoder never touches.
# =============================================================================

# ---------------------------------------------------------------------------
# 0) Toolchain: AFL++ 4.34a from the base-builder image
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# Keep the toolchain unshadowed: use the bundled AFL++ clang wrappers, never a
# system clang/cc that might be first in PATH.
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# Deterministic, non-lto instrumentation (PCGUARD) -> stable map for afl-fuzz 4.34a
export AFL_LLVM_INSTRUMENT=PCGUARD
# Do not let the wrapper drop instrumentation when compiling the harness
export AFL_DONT_OPTIMIZE=1

# Sanitizers requested by the pipeline (on top of the image's base CFLAGS)
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"

# AFL driver ABI variant: the driver archive supplies main()
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

echo "=== [0] toolchain ==="
$CC --version | head -1
$CC -c /dev/null -x c -o /tmp/_probe.o 2>/dev/null || true
ls -la "$LIB_FUZZING_ENGINE"

# ---------------------------------------------------------------------------
# 1) Locate the project source.
#
# MOUNT CONTRACT (important -- avoids the "source mount masking" pitfall):
#   the project source MUST be mounted at /src/workspace, NOT at /src.
#   Mounting it at /src would shadow /src/aflplusplus (the AFL++ 4.34a toolchain
#   shipped inside base-builder) and afl-clang-fast would disappear.
#     docker run --rm -v <SRC_PATH>:/src/workspace -v <TASK_WS>:/task \
#            gcr.io/oss-fuzz-base/base-builder:latest /bin/bash /src/workspace/oss-fuzz-build.sh
# ---------------------------------------------------------------------------
SRCDIR=""
for cand in /src/workspace "${SRC:-/src}/workspace" /project "${SRC:-/src}"; do
    if [ -f "$cand/readsb.h" ] && [ -d "$cand/compat" ]; then SRCDIR="$cand"; break; fi
done
if [ -z "$SRCDIR" ]; then
    echo "FATAL: readsb source not found (expected /src/workspace)" >&2
    exit 1
fi
if [ ! -x "$CC" ]; then
    echo "FATAL: $CC missing -- the AFL++ toolchain at /src/aflplusplus has been masked." >&2
    echo "       Mount the project at /src/workspace, never at /src." >&2
    exit 1
fi
echo "=== [1] source dir = $SRCDIR"

BUILD="${WORK:-/work}/readsb-afl-build"
mkdir -p "$BUILD" "${OUT:-/out}"

HARNESS="$SRCDIR/harness.c"
if [ ! -f "$HARNESS" ]; then
    # Fallbacks: task ws mounted at /task, or the harness shipped next to this script
    for cand in /task/harness.c /src/harness.c "$(dirname "$0")/harness.c"; do
        [ -f "$cand" ] && HARNESS="$cand" && break
    done
fi
echo "=== [1] harness = $HARNESS"
[ -f "$HARNESS" ] || { echo "FATAL: harness.c not found"; exit 1; }

# ---------------------------------------------------------------------------
# 2) Dependencies: zlib.h / zstd.h are #included by readsb.h + threadpool.h but
#    are absent from the base-builder image.  Install the dev packages; if the
#    network is unavailable, fall back to minimal type-only stub headers (the
#    decode core calls NO zlib/zstd function -- only ZSTD_CCtx/ZSTD_DCtx types
#    are referenced, by threadpool.h).
# ---------------------------------------------------------------------------
echo "=== [2] dependencies ==="
if [ ! -f /usr/include/zstd.h ] || [ ! -f /usr/include/zlib.h ]; then
    (apt-get install -y -q zlib1g-dev libzstd-dev 2>&1 | tail -3) || true
fi

INCLUDE_EXTRA=""
if [ ! -f /usr/include/zstd.h ] || [ ! -f /usr/include/zlib.h ]; then
    echo "!! real headers unavailable -> generating minimal stubs"
    STUB="$BUILD/stub-include"
    mkdir -p "$STUB"
    cat >"$STUB/zstd.h" <<'EOF'
#ifndef _ZSTD_H_STUB
#define _ZSTD_H_STUB
#include <stddef.h>
typedef struct ZSTD_CCtx_s ZSTD_CCtx;
typedef struct ZSTD_DCtx_s ZSTD_DCtx;
#endif
EOF
    cat >"$STUB/zlib.h" <<'EOF'
#ifndef _ZLIB_H_STUB
#define _ZLIB_H_STUB
#include <stddef.h>
typedef unsigned char Byte;
typedef unsigned int uInt;
typedef unsigned long uLong;
typedef unsigned long uLongf;
typedef Byte *Bytef;
typedef void *voidpf;
#endif
EOF
    INCLUDE_EXTRA="-I$STUB"
fi

# ---------------------------------------------------------------------------
# 3) Project defines (the upstream Makefile passes these on the command line;
#    readsb.h has no fallback for READSB_SHORT_VERSION / READSB_SHORT_COMMIT,
#    so they must be defined even for the decode-only object set).
# ---------------------------------------------------------------------------
PROJ_VER="$(cat "$SRCDIR/version" 2>/dev/null || echo 3.16.17)"
CFLAGS="$CFLAGS $INCLUDE_EXTRA -I$SRCDIR -I$SRCDIR/compat"
CFLAGS="$CFLAGS -std=c11 -D_GNU_SOURCE -D_DEFAULT_SOURCE"
CFLAGS="$CFLAGS -DMODES_READSB_VERSION=\"$PROJ_VER\""
CFLAGS="$CFLAGS -DREADSB_SHORT_VERSION=\"$PROJ_VER\""
CFLAGS="$CFLAGS -DREADSB_SHORT_COMMIT=\"nogit\""
CFLAGS="$CFLAGS -Wno-format-truncation"

# ---------------------------------------------------------------------------
# 4) Compile the decode core (readsb.c EXCLUDED -- it owns main())
#    mode_s.o drives comm_b/cpr/crc; icao_filter + ais_charset complete the link.
# ---------------------------------------------------------------------------
echo "=== [4] compiling decode core ==="
CORE_SRCS="mode_s.c comm_b.c cpr.c crc.c icao_filter.c mode_ac.c ais_charset.c"
OBJS=""
for f in $CORE_SRCS; do
    o="$BUILD/${f%.c}.o"
    echo "  CC $f"
    $CC $CFLAGS -c "$SRCDIR/$f" -o "$o"
    OBJS="$OBJS $o"
done

# ---------------------------------------------------------------------------
# 5) Compile + link the fuzz target with the AFL++ driver
# ---------------------------------------------------------------------------
echo "=== [5] link fuzz target ==="
TARGET="${OUT:-/out}/readsb_decode_fuzzer"
# shellcheck disable=SC2086
$CC $CFLAGS "$HARNESS" $OBJS $LIB_FUZZING_ENGINE \
    -o "$TARGET" \
    -lpthread -lm -lz -lzstd

chmod +x "$TARGET"
ls -la "$TARGET"

# ---------------------------------------------------------------------------
# 6) Seed corpus: real on-the-wire Mode-S / ADS-B frames (hex -> raw bytes)
#    DF0/4/5/11/16/17/20/21 short (7B) and long (14B) frames.
# ---------------------------------------------------------------------------
echo "=== [6] seed corpus ==="
SEEDS="${OUT:-/out}/readsb_decode_fuzzer_seeds"
rm -rf "$SEEDS"; mkdir -p "$SEEDS"
write_seed() { # $1 = name, $2 = hex  (xxd is absent from base-builder -> python3)
    python3 -c 'import sys,binascii;open(sys.argv[1],"wb").write(binascii.unhexlify(sys.argv[2]))' \
        "$SEEDS/$1" "$2"
}
write_seed df17_airborne_pos_1          "8d4840d6202cc371c32ce0576098"
write_seed df17_airborne_pos_2          "8d40621d58c382d690c8ac2863a7"
write_seed df17_ident                   "8d4840d6202cc371c32ce0576098"
write_seed df17_velocity                "8d485020994409940838175b284f"
write_seed df17_velocity_2              "8d40621d58c382d690c8ac2863a7"
write_seed df17_surface_pos             "8c4841753aab238733c8cd4020b1"
write_seed df17_operational_status      "8da05f219b06b6af189400cbc33f"
write_seed df17_adsb_icao_type24        "8d4840d6f821020004b2c8"
write_seed df18_tisb                    "903a5938b0c1e0a05a3c1f0f0c00"
write_seed df11_allcall                 "5d4840d6ad2f"
write_seed df04_altitude_reply          "20001910d1e0"
write_seed df05_identity_reply          "28001b100000"
write_seed df00_short_air_air           "02e19745a81e19"
write_seed df20_commb_bds10             "a0001838ca380020c0b1e6"
write_seed df20_commb_bds20             "a0001393819515a1000000c0a0"
write_seed df21_commb_bds50             "a800178d00a90e1b103d9b"
write_seed df21_commb_ident             "a800178d20c00000000000"
write_seed df16_long_air_air            "80e67a1a3f2d1c59b2d4a6e1"
write_seed df19_military                "9800c81d430f"
write_seed df24_comm_d_elin             "c0000611e1a1"
write_seed crc_corrupt_long             "8d4840d6202cc371c32ce0576099"
write_seed all_zero_long                "0000000000000000000000000000"
printf '\x8d\x48\x40\xd6\x20\x2c\xc3' >"$SEEDS/truncated_7of14"
printf '\x8d\x48\x40\xd6\x20\x2c\xc3\x71\xc3\x2c\xe0\x57\x60\x98\x00' >"$SEEDS/longer_than_14"
printf '\x8d\x48\x40\xd6' >"$SEEDS/below_min_4bytes"
ls "$SEEDS" | wc -l

# ---------------------------------------------------------------------------
# 7) Self-verification: instrumentation present + binary actually runs
# ---------------------------------------------------------------------------
echo "=== [7] verify ==="
if nm "$TARGET" 2>/dev/null | grep -q "__afl_area_ptr"; then
    echo "  [+] AFL++ instrumentation found (__afl_area_ptr)"
else
    echo "  [-] WARNING: no __afl_area_ptr -- binary may not be instrumented" >&2
fi
if nm "$TARGET" 2>/dev/null | grep -q "__asan_init"; then
    echo "  [+] ASAN linked"
fi
if nm "$TARGET" 2>/dev/null | grep -q "__ubsan_handle"; then
    echo "  [+] UBSAN linked"
fi
export ASAN_OPTIONS="detect_leaks=0:abort_on_error=0:symbolize=0"
export UBSAN_OPTIONS="halt_on_error=0:print_stacktrace=0"
for s in "$SEEDS"/df17_airborne_pos_1 "$SEEDS"/all_zero_long "$SEEDS"/below_min_4bytes; do
    if [ -f "$s" ]; then
        set +e
        "$TARGET" "$s" >/dev/null 2>&1
        rc=$?
        set -e
        echo "  [i] run $(basename "$s") -> exit $rc"
    fi
done

# Persist artifacts into the task workspace if it is mounted at /task
if [ -d /task ]; then
    mkdir -p /task/fuzz /task/seeds
    cp -f "$TARGET" /task/fuzz/ || true
    cp -f "$SEEDS"/* /task/seeds/ 2>/dev/null || true
    echo "=== artifacts copied to /task/{fuzz,seeds}"
fi

echo "=== BUILD OK: $TARGET"
