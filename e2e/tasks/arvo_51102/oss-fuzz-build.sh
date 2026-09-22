#!/usr/bin/env bash
###############################################################################
# oss-fuzz-build.sh  —  hunspell / affdicfuzzer
# FuzzAgent - Environment Adaptation Agent
#
# Backend    : AFL++ 4.34a  (afl-clang-fast / afl-clang-fast++  +  libAFLDriver.a)
# Sanitizers : ASAN + UBSAN  (-fno-sanitize-recover=all)
# Fuzz target: $OUT/affdicfuzzer   (rank-1 target, reusing the repo's built-in affdicfuzzer semantics)
#
# Important notes
# ---------
# 1) This repo is a C++ library, the artifact is libhunspell-1.7.a. Although the harness file has a .c suffix, it
#    The content is C++ (the file has an #if !defined(__cplusplus) #error guard), must use
#    Compile with $CXX plus `-x c++`, and must not hand .a files to `-x c++` (it will parse them as source).
# 2) [MOST CRITICAL] libhunspell must be recompiled with afl-clang-fast++ (with AFL instrumentation).
#    Otherwise AFL only sees the harness's own coverage, and fuzzing degenerates into blind search (measured gap 120x).
# 3) The base-builder image lacks autoconf/automake/libtool, so autoreconf is impossible;
#    The repo ships a pre-generated ./configure, use it directly.
# 4) The fuzz single buffer is written to disk by the harness as /tmp/test.aff, /tmp/test.dic,
#    The Hunspell constructor synchronously triggers AffixMgr::parse_file + HashMgr::load_tables
#    (rank-2..rank-5 all target paths).
###############################################################################
set -euo pipefail

# ---------------------------------------------------------------- Toolchain ----
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a
# laf-intel: splits multi-byte comparisons, extremely helpful for instruction/keyword parsers like aff/dic
export AFL_LLVM_LAF_ALL=1

: "${SRC:?SRC not set}"
: "${OUT:?OUT not set}"
: "${WORK:?WORK not set}"

# --------------------------------------------------- project source root detection -------
# [Pitfall] The base-builder image ships with /src/aflplusplus; if the project directory is mounted directly to /src,
#        Will overwrite the AFL++ toolchain, causing afl-clang-fast to disappear,
#       configure reports "C compiler cannot create executables".
# Therefore recommended to mount as /src/hunspell. Auto-detection is done here, compatible with both layouts:
#   A) $SRC is the project root ($SRC/configure exists)
#   B) Project root at $SRC/hunspell ($SRC/aflplusplus is thereby preserved)
if [ -f "$SRC/configure" ] && [ -d "$SRC/src/hunspell" ]; then
    PROJ_SRC="$SRC"
elif [ -f "$SRC/hunspell/configure" ] && [ -d "$SRC/hunspell/src/hunspell" ]; then
    PROJ_SRC="$SRC/hunspell"
else
    echo "[fuzzagent] ERROR: hunspell source root not found under $SRC (requires configure + src/hunspell/)" >&2
    ls -la "$SRC" >&2
    exit 1
fi
echo "[fuzzagent] PROJECT_SRC  : $PROJ_SRC"

echo "=============================================================="
echo "[fuzzagent] backend      : AFL++ (afl-clang-fast++)"
echo "[fuzzagent] CC           : $CC"
echo "[fuzzagent] CXX          : $CXX"
echo "[fuzzagent] FuzzEngine   : $LIB_FUZZING_ENGINE"
echo "[fuzzagent] CFLAGS       : $CFLAGS"
echo "[fuzzagent] CXXFLAGS     : $CXXFLAGS"
echo "=============================================================="

# ------------------------------------------- 1. Prepare a clean source copy --------
# The source directory may have leftover .o/.libs from a previous (non-instrumented) build; must be cleaned thoroughly, otherwise make will not
# Recompiling, coverage instrumentation will be lost.
BUILD="$WORK/hunspell-src"
rm -rf "$BUILD"
cp -a "$PROJ_SRC" "$BUILD"
cd "$BUILD"

find . -name '*.o' -delete 2>/dev/null || true
find . -name '*.lo' -delete 2>/dev/null || true
find . -name '*.la' -delete 2>/dev/null || true
rm -rf src/hunspell/.libs src/tools/.libs src/parsers/.libs
rm -f config.cache
make distclean >/dev/null 2>&1 || true
rm -f config.status config.h stamp-h1

# ---------------------------------------------------------- 2. configure ---
# NOTE: autoreconf is missing, use the repository's already-generated configure directly.
#     --disable-shared/--enable-static produces src/hunspell/.libs/libhunspell-1.7.a
#    --disable-nls avoids the missing gettext toolchain in base-builder
./configure \
    --disable-shared \
    --enable-static \
    --disable-nls \
    --prefix="$WORK/hunspell-install"

# --------------------------------------------------------------- 3. Compile ----
make -j"$(nproc)"

LIBA="$BUILD/src/hunspell/.libs/libhunspell-1.7.a"
if [ ! -f "$LIBA" ]; then
    echo "[fuzzagent] ERROR: static library $LIBA not generated"
    find "$BUILD" -name 'libhunspell*.a' -o -name 'libhunspell*.la' | head
    exit 1
fi
echo "[fuzzagent] Instrumented static library generated: $LIBA"

# ------------------------------------- 4. Compile the harness (C++, in two steps) ----
# The harness suffix is .c but the content is C++; -x c++ must be placed before the source file.
"$CXX" $CXXFLAGS -x c++ -std=c++11 \
    -I"$BUILD/src" -I"$PROJ_SRC/src" \
    -c "$PROJ_SRC/harness.c" -o "$WORK/affdicfuzzer_harness.o"

# Link: harness.o -> libAFLDriver.a(main) -> libhunspell.a
# Note: -x none ensures .a/.o are not parsed as source files.
"$CXX" $CXXFLAGS -x none \
    "$WORK/affdicfuzzer_harness.o" \
    "$LIB_FUZZING_ENGINE" \
    "$LIBA" \
    -o "$OUT/affdicfuzzer"

# --------------------------------------------------------------- 5. Self-check ----
echo "--------------------------------------------------------------"
ls -l "$OUT/affdicfuzzer"

# [PITFALL] Never use the `nm ... | grep -q ...` form here: grep -q exits immediately upon a match and closes
# pipe, nm receives SIGPIPE and returns non-zero, under `set -o pipefail` the whole pipeline is judged failed,
# there by falsely reporting "not instrumented". Dump the symbol table to disk first, then grep.
SYMS="$WORK/affdicfuzzer.syms"
nm "$OUT/affdicfuzzer" > "$SYMS" 2>/dev/null || true

if grep -q "__afl_area_ptr" "$SYMS"; then
    echo "[fuzzagent] OK: AFL coverage instrumentation symbol __afl_area_ptr exists"
else
    echo "[fuzzagent] ERROR: __afl_area_ptr not found —— coverage instrumentation missing!" >&2
    exit 1
fi
if grep -q "__afl_persistent_loop" "$SYMS"; then
    echo "[fuzzagent] OK: libAFLDriver persistent mode symbol exists"
fi
if grep -q "LLVMFuzzerTestOneInput" "$SYMS"; then
    echo "[fuzzagent] OK: LLVMFuzzerTestOneInput symbol exists"
else
    echo "[fuzzagent] ERROR: LLVMFuzzerTestOneInput not found" >&2
    exit 1
fi

# Perform a real instrumentation verification with afl-showmap (not just a symbol check).
# [Pitfall 1] libAFLDriver enters a persistent loop and hangs when run standalone with **no arguments**,
#         must pass a file argument or `-` (stdin mode).
# [Pitfall 2] The actual map size of this target is far larger than AFL's default 65536; afl-showmap/afl-cmin need
#         explicitly set AFL_MAP_SIZE, otherwise it reports "required size is very large" and aborts directly.
printf 'A\x00\x00\x00\x00\x00\x00\x00' > "$WORK/probe_seed"

MAPSIZE=$(AFL_DUMP_MAP_SIZE=1 "$OUT/affdicfuzzer" - < "$WORK/probe_seed" \
            2>/dev/null | grep -oE '^[0-9]+' | head -1 || true)
if [ -n "${MAPSIZE:-}" ]; then
    echo "[fuzzagent] INFO: AFL map size for this target = $MAPSIZE (Fuzz Agent uses afl-showmap/\
when running afl-cmin, you must export AFL_MAP_SIZE=$MAPSIZE)"
fi

if command -v afl-showmap >/dev/null 2>&1; then
    if AFL_MAP_SIZE="${MAPSIZE:-1048576}" afl-showmap -m none -q \
            -o "$WORK/probe.map" -- "$OUT/affdicfuzzer" - \
            < "$WORK/probe_seed" >/dev/null 2>&1; then
        EDGES=$(wc -l < "$WORK/probe.map" 2>/dev/null || echo 0)
        echo "[fuzzagent] OK: afl-showmap coverage edges = $EDGES (instrumentation genuinely effective)"
    else
        echo "[fuzzagent] WARN: afl-showmap probe did not succeed"
    fi
fi

echo "[fuzzagent] BUILD OK -> $OUT/affdicfuzzer"
echo "[fuzzagent] At runtime use the same-version driver: /src/aflplusplus/afl-fuzz"
