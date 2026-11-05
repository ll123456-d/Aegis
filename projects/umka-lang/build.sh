#!/bin/bash
# OSS-Fuzz / AFL++ build script for the Umka compiler front end.
#
# Produces an AFL++ (afl-clang-fast + libAFLDriver.a) instrumented fuzzer for
# umkaCompile(), built with ASAN + UBSAN. The AFL++ toolchain is expected at
# $AFL_PATH (default /src/aflplusplus, baked into oss-fuzz base-builder).
set -euo pipefail

# ---------------------------------------------------------------- toolchain --
export AFL_PATH="${AFL_PATH:-/src/aflplusplus}"
export PATH="$AFL_PATH:$PATH"
export CC="$AFL_PATH/afl-clang-fast"
export CXX="$AFL_PATH/afl-clang-fast++"
export CFLAGS="${CFLAGS:-} -O1 -fno-omit-frame-pointer -gline-tables-only -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-$CFLAGS}"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# The AFL++ driver provides main() and the persistent-mode loop.
export LIB_FUZZING_ENGINE="$AFL_PATH/libAFLDriver.a"

: "${OUT:?OUT must be set (base-builder sets it to /out)}"
mkdir -p "$OUT"

# ------------------------------------------------------------ locate sources --
# The project tree may be mounted at $SRC, $SRC/umka or the current directory.
PROJ="${PROJECT_ROOT:-}"
if [ -z "$PROJ" ]; then
    for cand in "${SRC:-/src}" "${SRC:-/src}/umka" "$PWD" "/src/umka"; do
        if [ -f "$cand/harness.c" ] && [ -d "$cand/src" ]; then
            PROJ="$cand"
            break
        fi
    done
fi
if [ -z "$PROJ" ] || [ ! -d "$PROJ/src" ]; then
    echo "ERROR: cannot locate Umka project tree (harness.c + src/) under ${SRC:-/src}" >&2
    exit 1
fi

HARNESS=""
for cand in "$PROJ/harness.c" "$PWD/harness.c" "/work/harness.c" "/src/harness.c"; do
    if [ -f "$cand" ]; then
        HARNESS="$cand"
        break
    fi
done
if [ -z "$HARNESS" ]; then
    echo "ERROR: harness.c not found" >&2
    exit 1
fi

echo "== Umka AFL++ build =="
echo "AFL_PATH = $AFL_PATH"
echo "PROJ     = $PROJ"
echo "HARNESS  = $HARNESS"
echo "OUT      = $OUT"
"$CC" --version | head -1

# src/umka.c contains the CLI main() and must be excluded from the library.
SRCS=""
for f in "$PROJ"/src/*.c; do
    [ "$(basename "$f")" = "umka.c" ] && continue
    SRCS="$SRCS $f"
done

# ------------------------------------------------------------------- compile --
# Compile and link in one afl-clang-fast invocation so every translation unit is
# instrumented and the LTO-free PCGUARD runtime is linked exactly once.
# shellcheck disable=SC2086
"$CC" $CFLAGS \
    -I"$PROJ/src" \
    -DUMKA_STATIC -DUMKA_EXT_LIBS \
    -Wno-format-security -fno-strict-aliasing \
    "$HARNESS" $SRCS \
    "$LIB_FUZZING_ENGINE" \
    -o "$OUT/umka_compile_fuzzer" \
    -lm -ldl

# A stable alias expected by some harness runners.
cp "$OUT/umka_compile_fuzzer" "$OUT/fuzzer"

echo "== Build OK =="
ls -la "$OUT/umka_compile_fuzzer" "$OUT/fuzzer"
