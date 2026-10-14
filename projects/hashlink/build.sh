#!/bin/bash
# =============================================================================
# oss-fuzz-build.sh  --  HashLink (Haxe VM) bytecode-loader fuzz target
# =============================================================================
# Project     : HashLink / hylang (virtual machine for Haxe, C11)
# Target      : hl_code_read  (src/code.c:424)  -- untrusted .hl bytecode parser
# Harness     : harness.c      (LLVMFuzzerTestOneInput -> hl_code_read)
#
# Backend      : AFL++ 4.34a  (afl-clang-fast / afl-clang-fast++)
# Fuzz driver  : /src/aflplusplus/libAFLDriver.a   (provides main())
# Sanitizers   : ASAN + UBSAN (halt on error) -- injected both explicitly via
#                CFLAGS and via AFL_USE_ASAN / AFL_USE_UBSAN.
#
# !! VERSION-MATCH NOTE FOR THE FUZZ AGENT !!
#   The produced binary is instrumented by /src/aflplusplus/afl-clang-fast
#   (AFL++ 4.34a).  It MUST be driven with the SAME version:
#        /src/aflplusplus/afl-fuzz
#   Do NOT use a different afl-fuzz build.
# =============================================================================
set -eux

# --- Sanity: the AFL++ toolchain must be visible at $AFL_PATH ------------------
# /src/aflplusplus ships inside the base-builder image.  When the project source
# is bind-mounted at /src it SHADOWS the image's /src/aflplusplus, so the caller
# must additionally mount a complete AFL++ tree at /src/aflplusplus.  Fail loudly
# instead of producing an un-instrumented binary if that did not happen.
if [ ! -x /src/aflplusplus/afl-clang-fast ] || [ ! -f /src/aflplusplus/libAFLDriver.a ] \
   || [ ! -f /src/aflplusplus/afl-compiler-rt.o ]; then
    echo "ERROR: AFL++ toolchain not found at /src/aflplusplus." >&2
    echo "       Mount it (e.g. -v <aflplusplus>:/src/aflplusplus) so the" >&2
    echo "       source mount at /src does not shadow the image's copy." >&2
    exit 1
fi

# --- AFL++ toolchain (already baked into the base-builder image at this path) --
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# --- Sanitizers --------------------------------------------------------------
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# --- AFL driver (provides main(); replaces -fsanitize=fuzzer) ------------------
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# afl-cc is chatty and refuses on some PIE checks; keep it quiet/deterministic.
export AFL_QUIET=1

cd "$SRC"

# --- Remove stale, NON-instrumented objects left by earlier build attempts -----
# (the repo ships pre-built *.o / libhl.so from a plain clang make run; if they
#  survive they would be linked instead of our AFL-instrumented ones)
# IMPORTANT: scope the deletion to the *project* tree only ($SRC/src, $SRC/include)
# -- never to $SRC itself, because the AFL++ toolchain is mounted at
# /src/aflplusplus and a broad `find $SRC -name '*.o' -delete` would wipe
# afl-compiler-rt*.o out of the mounted toolchain.
find "$SRC/src" "$SRC/include" -name '*.o' -delete 2>/dev/null || true
find "$SRC/src" "$SRC/include" -name '*.d' -delete 2>/dev/null || true
rm -f "$SRC"/libhl.so "$SRC"/*.hdll

# --- Build the VM library objects with the AFL instrumented compiler ----------
# We reuse the project Makefile for the *object list only* (it knows the PCRE2
# vendored sources, the 16-bit config, LIBHL_EXPORTS, -fPIC, ...).  Because the
# Makefile assigns CFLAGS with `=`, passing CFLAGS on the make command line
# would silently drop `-fPIC -pthread`; instead the sanitizer/coverage flags are
# injected by afl-cc itself through AFL_USE_ASAN / AFL_USE_UBSAN (both exported
# above), so the Makefile's own flags stay intact.
#
# `libhl.so` builds the $(LIB) set (PCRE2 + gc.c + src/std/*).  The parser and
# runtime-entry symbols the harness needs (hl_code_read in code.c, hl_module_*
# in module.c, the JIT) live in $(HL_OBJ), which the Makefile only builds for
# the `hl` executable -- so we request those objects explicitly as well.
# src/main.o is deliberately NOT built/archived: it defines its own main() which
# would clash with the one supplied by libAFLDriver.a.
make -j"$(nproc)" CC="$CC" CXX="$CXX" libhl.so \
    src/code.o src/module.o \
    src/jit.o src/jit_emit.o src/jit_regs.o src/jit_x86_64.o src/jit_dump.o \
    src/debugger.o src/profile.o

# --- Collect every produced object (src/ + include/pcre) into a static archive
mkdir -p "$WORK"
: > "$WORK/objs.txt"
find "$SRC/src" "$SRC/include/pcre" -name '*.o' -print >> "$WORK/objs.txt"
# shellcheck disable=SC2046
ar rcs "$WORK/libhl.a" $(cat "$WORK/objs.txt")

# --- Build the fuzz target ----------------------------------------------------
# harness.c (LLVMFuzzerTestOneInput + LLVMFuzzerInitialize) + the instrumented
# VM static library + the AFL driver that supplies main().
mkdir -p "$OUT"
$CC $CFLAGS -I"$SRC/src" \
    "$SRC/harness.c" \
    "$WORK/libhl.a" \
    $LIB_FUZZING_ENGINE \
    -lm -lpthread -ldl \
    -o "$OUT/hl_code_read_fuzzer"

echo "=== BUILD SUCCESS ==="
ls -la "$OUT"
file "$OUT/hl_code_read_fuzzer" || true
