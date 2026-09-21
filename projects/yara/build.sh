#!/bin/bash -eu
#
# <system> OSS-Fuzz build script for YARA (VirusTotal/yara) 4.5.8
# Backend: AFL++ 4.34a  (afl-clang-fast + libAFLDriver.a + ASAN + UBSAN)
#
# Fuzz target: yr_rules_load_stream  (deserialization entry point for compiled rule files .yrc)
# harness.c provides LLVMFuzzerInitialize / LLVMFuzzerTestOneInput,
# libAFLDriver.a provides main() (AFL++ persistent mode driver).
#

# ----------------------------------------------------------------------
# AFL++ toolchain environment (must match the afl-fuzz version run by the Fuzz Agent: 4.34a)
# ----------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# ----------------------------------------------------------------------
# Directories (conventions inside base-builder container: source in $SRC, artifacts in $OUT, temp in $WORK)
# ----------------------------------------------------------------------
export SRC=${SRC:-/src}
export OUT=${OUT:-/out}
export WORK=${WORK:-/work}
mkdir -p "$OUT" "$WORK"

# ----------------------------------------------------------------------
# Compile flags: preserve the $CFLAGS injected by base-builder, append ASAN+UBSAN
# ----------------------------------------------------------------------
SAN_FLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all"
export CFLAGS="${CFLAGS:-} $SAN_FLAGS"
export CXXFLAGS="${CXXFLAGS:-} $SAN_FLAGS"

cd "$SRC"

# ----------------------------------------------------------------------
# Clean up old build artifacts (to prevent linking in previous non-instrumented clang .o files)
# ----------------------------------------------------------------------
make distclean 2>/dev/null || true

# ----------------------------------------------------------------------
# Configuration: build only the static library (the fuzz target links .libs/libyara.a directly)
# ----------------------------------------------------------------------
./configure \
  --disable-shared \
  --enable-static

# ----------------------------------------------------------------------
# Build libyara.a
# ----------------------------------------------------------------------
make -j"$(nproc)" libyara.la

# ----------------------------------------------------------------------
# Compile the fuzz harness and link it into an AFL++ executable target
# ----------------------------------------------------------------------
FUZZ_TARGET="$OUT/yr_rules_load_stream_fuzzer"

$CC $CFLAGS -D_GNU_SOURCE -I"$SRC/libyara/include" \
  "$SRC/harness.c" \
  "$SRC/.libs/libyara.a" \
  "$AFL_PATH/libAFLDriver.a" \
  -lpthread -lm -lcrypto \
  -o "$FUZZ_TARGET"

echo "=============================================================="
echo "[+] build OK: $FUZZ_TARGET"
ls -la "$OUT"
echo "=============================================================="
