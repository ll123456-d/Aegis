#!/bin/bash -eu
# Aegis OSS-Fuzz build script for NetHack 5.0.1-wip (commit 7b2e7e8)
# Backend : AFL++ (afl-clang-fast + libAFLDriver.a + ASAN + UBSAN)
# Target  : src/restore.c get_plname_from_file() -> sfi_char()/mread(), eos()
#
# Outputs:
#   $OUT/nethack_plname_fuzzer           instrumented fuzz binary
#   $OUT/nethack_plname_fuzzer_seeds/    seed corpus
#
# CRITICAL VERSION MATCH (for the Fuzz Agent):
#   compiler : /src/aflplusplus/afl-clang-fast   (AFL++ 4.34a, LLVM PCGUARD)
#   driver   : /src/aflplusplus/libAFLDriver.a   (provides main() + persistent loop)
#   runner   : /src/aflplusplus/afl-fuzz         (AFL++ 4.34a)
# The binary MUST be run with /src/aflplusplus/afl-fuzz from the same image.
#
# Link strategy: only the four translation units on the get_plname_from_file()
# call path are compiled (restore.c, sfbase.c, sfstruct.c, hacklib.c).  NetHack
# is a monolithic game whose remaining globals (display, level, monsters...)
# live in dozens of other objects that this narrow target never calls.  They
# are left unresolved at link time (--unresolved-symbols=ignore-all, -no-pie);
# the same approach was validated by the harness smoke test.  Only Sfi_int /
# Sfi_char / mread / eos / restoreinfo are actually exercised at runtime.

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

# --- 1. AFL++ toolchain (MUST match the afl-fuzz that will run this binary) ---
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# If the project tree is bind-mounted directly at /src, it shadows the image's
# /src/aflplusplus.  In that case use the bundled same-version toolchain so the
# binary still carries AFL++ 4.34a instrumentation.
if [ ! -x "$CC" ] || [ ! -f "$LIB_FUZZING_ENGINE" ]; then
    for cand in "$SCRIPT_DIR/aflplusplus-4.34a" "/src/workspace/aflplusplus-4.34a" "${SRC:-}/workspace/aflplusplus-4.34a"; do
        if [ -n "$cand" ] && [ -x "$cand/afl-clang-fast" ] && [ -f "$cand/libAFLDriver.a" ]; then
            rm -rf /tmp/aflplusplus
            cp -a "$cand" /tmp/aflplusplus
            export AFL_PATH=/tmp/aflplusplus
            export PATH=/tmp/aflplusplus:$PATH
            export CC=/tmp/aflplusplus/afl-clang-fast
            export CXX=/tmp/aflplusplus/afl-clang-fast++
            export LIB_FUZZING_ENGINE=/tmp/aflplusplus/libAFLDriver.a
            echo "[!] /src/aflplusplus shadowed by mount; using bundled AFL++ at /tmp/aflplusplus"
            break
        fi
    done
fi

FUZZER=nethack_plname_fuzzer
BUILD_DIR="${WORK:-/work}/nethack_plname_build"
OUT_DIR="${OUT:-/out}"
LOG_DIR="$OUT_DIR/build_log"
mkdir -p "$BUILD_DIR" "$LOG_DIR" "$OUT_DIR"

if [ ! -x "$CC" ] || [ ! -f "$LIB_FUZZING_ENGINE" ]; then
    echo "[-] AFL++ toolchain missing: $CC or $LIB_FUZZING_ENGINE" >&2
    exit 1
fi
echo "[+] AFL++: $("$CC" --version 2>&1 | head -1)"

# --- 2. Locate the NetHack tree and the harness ------------------------------
# The project may be mounted at $SRC, at /src/nethack, or directly at /src.
# The harness/seeds live next to this script (task workspace).
PROJ=""
for d in "${SRC:-}/nethack" "${SRC:-}" /src/nethack /src/workspace "$SCRIPT_DIR" "$SCRIPT_DIR/.."; do
    if [ -n "$d" ] && [ -f "$d/src/restore.c" ] && [ -f "$d/include/hack.h" ]; then
        PROJ=$(cd "$d" && pwd)
        break
    fi
done
if [ -z "$PROJ" ]; then
    echo "[-] NetHack source tree (src/restore.c) not found" >&2
    exit 1
fi
echo "[+] NetHack source: $PROJ"

HARNESS=""
for f in "${SRC:-}/workspace/harness.c" /src/workspace/harness.c "$SCRIPT_DIR/harness.c" "$PROJ/harness.c"; do
    if [ -n "$f" ] && [ -f "$f" ]; then
        HARNESS=$f
        break
    fi
done
if [ -z "$HARNESS" ]; then
    echo "[-] harness.c not found" >&2
    exit 1
fi
echo "[+] harness: $HARNESS"

INC="-I$PROJ/include -I$PROJ/nhlua/lua/src"
DEFS="-DDLB -DSYSCF -DSECURE -DTIMED_DELAY -DDUMPLOG"
DEFS="$DEFS -DCONFIG_ERROR_SECURE=FALSE"
DEFS="$DEFS -DHACKDIR=\"/usr/local/lib/nethackdir\" -DDEFAULT_WINDOW_SYS=\"tty\""

# --- 3. Compile the target translation units + harness (AFL++ instrumented) --
OBJDIR="$BUILD_DIR/obj"
mkdir -p "$OBJDIR"

compile_one() {
    local src=$1 obj=$2 log=$3
    echo "[+] compile $(basename "$src")"
    if ! $CC $CFLAGS $DEFS $INC -c "$src" -o "$obj" > "$LOG_DIR/$log" 2>&1; then
        echo "[-] compile failed: $src" >&2
        tail -40 "$LOG_DIR/$log" >&2
        exit 1
    fi
}

for unit in restore sfbase sfstruct hacklib; do
    compile_one "$PROJ/src/$unit.c" "$OBJDIR/$unit.o" "cc_$unit.log"
done
compile_one "$HARNESS" "$OBJDIR/harness.o" "cc_harness.log"

# --- 4. Link with the AFL++ driver (provides main()) -------------------------
echo "[+] link $OUT_DIR/$FUZZER"
if ! $CC $CFLAGS $DEFS $INC \
        "$OBJDIR/harness.o" "$OBJDIR/restore.o" "$OBJDIR/sfbase.o" \
        "$OBJDIR/sfstruct.o" "$OBJDIR/hacklib.o" \
        "$LIB_FUZZING_ENGINE" \
        -Wl,--unresolved-symbols=ignore-all -no-pie \
        -o "$OUT_DIR/$FUZZER" > "$LOG_DIR/link.log" 2>&1; then
    echo "[-] link failed" >&2
    tail -60 "$LOG_DIR/link.log" >&2
    exit 1
fi

# --- 5. Seed corpus ----------------------------------------------------------
SEED_DIR=""
for d in "$SCRIPT_DIR/seeds" /src/workspace/seeds; do
    if [ -d "$d" ] && ls "$d"/* >/dev/null 2>&1; then
        SEED_DIR=$d
        break
    fi
done
if [ -n "$SEED_DIR" ]; then
    mkdir -p "$OUT_DIR/${FUZZER}_seeds"
    cp "$SEED_DIR"/* "$OUT_DIR/${FUZZER}_seeds/"
    echo "[+] seeds: $OUT_DIR/${FUZZER}_seeds ($(ls "$OUT_DIR/${FUZZER}_seeds" | wc -l) files)"
fi

# --- 6. Verify output --------------------------------------------------------
if [ ! -x "$OUT_DIR/$FUZZER" ]; then
    echo "[-] output binary missing: $OUT_DIR/$FUZZER" >&2
    exit 1
fi
echo "[+] binary: $OUT_DIR/$FUZZER"
ls -la "$OUT_DIR/$FUZZER"
file "$OUT_DIR/$FUZZER" 2>/dev/null || true
echo "[+] build SUCCESS"
