#!/bin/bash
#
# oss-fuzz-build.sh — libplist (libimobiledevice/libplist) OSS-Fuzz build script
#
# Build method：
#   This workspace is a reduced source subset, without the autotools build system (no configure.ac /
#   CMakeLists.txt / Makefile). Therefore, manual full compilation is used:
#     1) Use clang + $CFLAGS to compile all src/*.c and libcnary/*.c（including
#        -fsanitize=fuzzer-no-link coverage instrumentation + ASAN/UBSAN）
#     2) Compile harness.c（LLVMFuzzerTestOneInput entry，link plist_from_memory
#        -> plist_sort -> plist_free target vulnerability path)
#     3) Link the libFuzzer engine ($LIB_FUZZING_ENGINE, fall back if the file is missing
#        -fsanitize=fuzzer）+ ASAN/UBSAN runtime，produces $OUT/plist_fuzz
#
# Goal: plist_from_memory() automatic format detection (binary/XML/JSON/OpenStep) parsing,
#       After success, call plist_sort() to reproduce the null-pointer-dereference of plistutil -s.
#
# Compile macro：
#   -DPACKAGE_VERSION="2.6.0"   plist.c ends with mandatory #error
#   -DHAVE_STRNDUP               skip static strndup in jplist.c/oplist.c,
#                                avoid -Wshadow conflict with glibc same-named functions
#   -D_DEFAULT_SOURCE           ensures glibc's strndup() declaration is visible to clang

set -euxo pipefail

# Environment variables injected by OSS-Fuzz; when not injected, provide defaults consistent with base-builder
: "${SRC:=/src}"
: "${OUT:=/out}"
: "${WORK:=/work}"
: "${CC:=clang}"
: "${CXX:=clang++}"

# libFuzzer engine: in real OSS-Fuzz environment LIB_FUZZING_ENGINE points to
# /usr/lib/libFuzzingEngine.a; this image may be missing this file, fall back to -fsanitize=fuzzer
LIB_FUZZING_ENGINE="${LIB_FUZZING_ENGINE:-/usr/lib/libFuzzingEngine.a}"
if [ ! -f "$LIB_FUZZING_ENGINE" ]; then
  echo "Warning: $LIB_FUZZING_ENGINE does not exist, linking falls back to -fsanitize=fuzzer"
  LIB_FUZZING_ENGINE_IS_FILE=0
else
  LIB_FUZZING_ENGINE_IS_FILE=1
fi

# Compile/link flags (always add ASAN + UBSAN)
SAN_FLAGS="-fsanitize=fuzzer-no-link,address,undefined"
LINK_FLAGS="-fsanitize=address,undefined"

# libplist compile macros and include paths
DEFS='-DPACKAGE_VERSION="2.6.0" -DHAVE_STRNDUP -D_DEFAULT_SOURCE'
INC="-I${SRC}/include -I${SRC}/src -I${SRC}/libcnary/include"

# ensure artifact directory exists
mkdir -p "$OUT" "$WORK"

# 1) Compile all library source files (including fuzzer-no-link coverage instrumentation + ASAN/UBSAN)
LIB_SRCS=""
for f in src/base64.c src/bplist.c src/bytearray.c src/hashtable.c \
         src/jplist.c src/jsmn.c src/oplist.c src/out-default.c \
         src/out-limd.c src/out-plutil.c src/plist.c src/ptrarray.c \
         src/time64.c src/xplist.c \
         libcnary/node.c libcnary/node_list.c; do
  o="$WORK/$(basename "${f%.c}").o"
  "$CC" $CFLAGS $SAN_FLAGS $DEFS $INC -c "$SRC/$f" -o "$o"
  LIB_SRCS="$LIB_SRCS $o"
done

# 2) compile fuzz harness
"$CC" $CFLAGS $SAN_FLAGS $DEFS $INC -c "$SRC/harness.c" -o "$WORK/harness.o"

# 3) Link fuzz target（libFuzzer engine + ASAN + UBSAN）
if [ "$LIB_FUZZING_ENGINE_IS_FILE" -eq 1 ]; then
  "$CC" $CFLAGS $LINK_FLAGS "$WORK/harness.o" $LIB_SRCS \
        "$LIB_FUZZING_ENGINE" -lpthread -o "$OUT/plist_fuzz"
else
  "$CC" $CFLAGS $LINK_FLAGS -fsanitize=fuzzer "$WORK/harness.o" $LIB_SRCS \
        -lpthread -o "$OUT/plist_fuzz"
fi

# 4) Set up seed corpus (malformed XML seeds, triggering the plist_sort crash path)
mkdir -p "$OUT/plist_fuzz_seed_corpus"
if [ -d "$SRC/seeds" ]; then
  cp "$SRC"/seeds/* "$OUT/plist_fuzz_seed_corpus/" 2>/dev/null || true
fi

echo "Build successful: $OUT/plist_fuzz"
"$OUT/plist_fuzz" -runs=1 2>&1 | head -5 || true
