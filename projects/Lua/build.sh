#!/bin/bash
# ============================================================================
# oss-fuzz-build.sh — Lua 5.4.4 (repo_lua) + libFuzzer-style harness
# Backend: AFL++ 4.34a (afl-clang-fast + libAFLDriver.a + ASAN + UBSAN)
#
# Mount layout inside base-builder:
#   /src/lua        -> Lua 5.4.4 source tree (repo_lua)
#   /work           -> task workspace (contains harness.c, seeds, ...)
#   /out            -> OUTPUT directory (host: <workspace>/out)
#
# Instrumentation: AFL_USE_ASAN=1 AFL_USE_UBSAN=1 plus explicit
#   -fsanitize=address,undefined -fno-sanitize-recover=all in CFLAGS.
# Engine: /src/aflplusplus/libAFLDriver.a (provides main() + the
#   LLVMFuzzerRunDriver loop; also calls LLVMFuzzerInitialize if present).
#
# CRITICAL version match: the produced binary is instrumented by AFL++ 4.34a;
#   the Fuzz Agent MUST run it with /src/aflplusplus/afl-fuzz (same version).
# ============================================================================
set -euxo pipefail

export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH

export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export AFL_QUIET=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# Source / harness locations (mounted in)
LUA_SRC=/src/lua
HARNESS=/work/harness.c
OBJ_DIR=/work/build/obj-afl

rm -rf "$OBJ_DIR"
mkdir -p "$OBJ_DIR"

# --- Compile the Lua core + standard libraries (32 .c files) ----------------
# Excluded on purpose:
#   lua.c   - the standalone interpreter main() (not needed, readline dep)
#   ltests.c - internal test-only file (sprintf-to-stack, unsafe; not in prod)
LUA_CORE="lapi lcode lctype ldebug ldo ldump lfunc lgc llex lmem lobject \
          lopcodes lparser lstate lstring ltable ltm lundump lvm lzio"
LUA_AUX="lauxlib"
LUA_LIB="lbaselib ldblib liolib lmathlib loslib ltablib lstrlib lutf8lib \
         loadlib lcorolib linit"

LUA_CFLAGS="-std=c99 -DLUA_USE_LINUX -I${LUA_SRC}"

for f in $LUA_CORE $LUA_AUX $LUA_LIB; do
  $CC $CFLAGS $LUA_CFLAGS -c "$LUA_SRC/$f.c" -o "$OBJ_DIR/$f.o"
done

# --- Compile the harness -----------------------------------------------------
$CC $CFLAGS $LUA_CFLAGS -c "$HARNESS" -o "$OBJ_DIR/harness.o"

# --- Link fuzz target (C++ linker pulls in libstdc++ for libAFLDriver.a) ----
$CXX $CFLAGS -o "$OUT/fuzz_lua" \
    "$OBJ_DIR/harness.o" \
    "$OBJ_DIR"/lapi.o "$OBJ_DIR"/lcode.o "$OBJ_DIR"/lctype.o \
    "$OBJ_DIR"/ldebug.o "$OBJ_DIR"/ldo.o "$OBJ_DIR"/ldump.o \
    "$OBJ_DIR"/lfunc.o "$OBJ_DIR"/lgc.o "$OBJ_DIR"/llex.o \
    "$OBJ_DIR"/lmem.o "$OBJ_DIR"/lobject.o "$OBJ_DIR"/lopcodes.o \
    "$OBJ_DIR"/lparser.o "$OBJ_DIR"/lstate.o "$OBJ_DIR"/lstring.o \
    "$OBJ_DIR"/ltable.o "$OBJ_DIR"/ltm.o "$OBJ_DIR"/lundump.o \
    "$OBJ_DIR"/lvm.o "$OBJ_DIR"/lzio.o "$OBJ_DIR"/lauxlib.o \
    "$OBJ_DIR"/lbaselib.o "$OBJ_DIR"/ldblib.o "$OBJ_DIR"/liolib.o \
    "$OBJ_DIR"/lmathlib.o "$OBJ_DIR"/loslib.o "$OBJ_DIR"/ltablib.o \
    "$OBJ_DIR"/lstrlib.o "$OBJ_DIR"/lutf8lib.o "$OBJ_DIR"/loadlib.o \
    "$OBJ_DIR"/lcorolib.o "$OBJ_DIR"/linit.o \
    -lm -ldl \
    "$LIB_FUZZING_ENGINE"

# --- Sanity checks -----------------------------------------------------------
echo "=== [build] output artifacts ==="
ls -la "$OUT"
echo "=== [build] fuzz_lua link info ==="
file "$OUT/fuzz_lua" 2>/dev/null || true

# stdin smoke: libAFLDriver in standalone mode reads one input when passed '-'.
# (Running with no args enters AFL persistent mode and would wait for afl-fuzz.)
echo "=== [build] stdin smoke test (Lua script through harness) ==="
echo 'print("afl-build-ok")' | timeout 15 "$OUT/fuzz_lua" - || echo "[build] smoke exit=$? (nonzero expected only on timeout)"

echo "=== [build] BUILD OK ==="
