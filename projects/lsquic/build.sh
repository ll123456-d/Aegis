#!/bin/bash
# ============================================================
# Aegis OSS-Fuzz build script - lsquic 4.11.1 (commit d151e96)
# Backend : AFL++ 4.34a  (afl-clang-fast + libAFLDriver.a + ASAN + UBSAN)
# Target  : lsquic_decompress_certs()
#           src/liblsquic/lsquic_crt_compress.c:693
# Harness : harness.c (LLVMFuzzerTestOneInput)
#
# Compile strategy: the target function and its only library dependency
# (lsquic_str.c) are compiled directly together with the harness.  The full
# liblsquic archive is deliberately NOT built because it requires BoringSSL,
# which is not needed by lsquic_decompress_certs() and is not present in
# this environment.  common_cert_set_2.c / common_cert_set_3.c are #included
# by lsquic_crt_compress.c itself.
#
# Source layout (mounted by the environment agent):
#   $SRC/lsquic          lsquic source tree (contains src/liblsquic, include)
#   $SRC/ws/harness.c    fuzz harness
#   $SRC/ws/support_shims.c  FNV-1a build shim
#   $SRC/ws/oss-fuzz-build.sh  this script
# The script also accepts a flat layout ($SRC = project root, $SRC/harness.c).
#
# Output:
#   $OUT/lsquic_decompress_certs_fuzzer
#
# IMPORTANT for the Fuzz Agent: the binary is instrumented by AFL++ 4.34a
# and must be driven by /src/aflplusplus/afl-fuzz (same version).
# ============================================================

set -euxo pipefail

# ---------- 1. AFL++ toolchain ----------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# ---------- 2. Compiler / linker flags ----------
# Keep the OSS-Fuzz-provided CFLAGS when present, fall back to a sane default.
: "${CFLAGS:=-O1 -fno-omit-frame-pointer -gline-tables-only -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION}"
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CFLAGS"

# The AFL++ driver provides main() and the persistent loop.  It is the
# version-matched sibling of /src/aflplusplus/afl-fuzz 4.34a.
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

mkdir -p "$OUT"
mkdir -p "$WORK"

# ---------- 3. Locate the lsquic source tree ----------
PROJ=""
for cand in "${LSQUIC_SRC:-}" "$SRC/lsquic" "$SRC" "$PWD" "/src/lsquic"; do
    if [ -n "$cand" ] && [ -f "$cand/src/liblsquic/lsquic_crt_compress.c" ]; then
        PROJ="$cand"
        break
    fi
done
if [ -z "$PROJ" ]; then
    echo "ERROR: cannot locate lsquic source (src/liblsquic/lsquic_crt_compress.c)" >&2
    exit 1
fi

# ---------- 4. Locate the fuzz harness ----------
HARNESS=""
for cand in "${HARNESS:-}" "$SRC/ws/harness.c" "$SRC/harness.c" "$PWD/harness.c" "$PROJ/harness.c"; do
    if [ -n "$cand" ] && [ -f "$cand" ]; then
        HARNESS="$cand"
        break
    fi
done
if [ -z "$HARNESS" ]; then
    echo "ERROR: cannot locate harness.c" >&2
    exit 1
fi

# ---------- 5. zlib headers (target uses inflate/deflate) ----------
if [ ! -f /usr/include/zlib.h ]; then
    echo "zlib.h not present, installing zlib1g-dev"
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq zlib1g-dev
fi
test -f /usr/include/zlib.h

INC="-I$PROJ/src/liblsquic -I$PROJ/include"
OBJ="$WORK/lsquic-objs"
mkdir -p "$OBJ"

# ---------- 6. Build glue ----------
# lsquic_fnv1a_64() lives in lsquic_crypto.c, which needs the BoringSSL-only
# EVP_AEAD/EVP_KDF APIs.  support_shims.c provides the exact FNV-1a 64-bit
# equivalent so no project source file is modified.
SHIMS=""
for cand in "$SRC/ws/support_shims.c" "$PWD/support_shims.c" "$PROJ/support_shims.c"; do
    if [ -f "$cand" ]; then SHIMS="$cand"; break; fi
done
if [ -z "$SHIMS" ]; then
    echo "ERROR: cannot locate support_shims.c" >&2
    exit 1
fi

# ---------- 7. Compile ----------
# lsquic_crt_compress.c #includes common_cert_set_2.c and common_cert_set_3.c.
$CC $CFLAGS $INC -c "$PROJ/src/liblsquic/lsquic_crt_compress.c" -o "$OBJ/lsquic_crt_compress.o"
$CC $CFLAGS $INC -c "$PROJ/src/liblsquic/lsquic_str.c"          -o "$OBJ/lsquic_str.o"
$CC $CFLAGS $INC -c "$SHIMS"                                    -o "$OBJ/support_shims.o"
$CC $CFLAGS $INC -c "$HARNESS"                                  -o "$OBJ/harness.o"

# ---------- 8. Link fuzz target (AFL driver provides main) ----------
$CC $CFLAGS $OBJ/harness.o $OBJ/lsquic_crt_compress.o $OBJ/lsquic_str.o \
    $OBJ/support_shims.o "$LIB_FUZZING_ENGINE" -lz \
    -o "$OUT/lsquic_decompress_certs_fuzzer"

test -x "$OUT/lsquic_decompress_certs_fuzzer"

# ---------- 9. Smoke test (non-AFL invocation) ----------
printf '\001\001\061' > "$WORK/smoke_seed"
timeout 10 "$OUT/lsquic_decompress_certs_fuzzer" "$WORK/smoke_seed" >/dev/null 2>&1 || true
timeout 10 "$OUT/lsquic_decompress_certs_fuzzer" </dev/null >/dev/null 2>&1 || true

ls -l "$OUT"
echo "BUILD_OK: lsquic_decompress_certs_fuzzer (AFL++ 4.34a, ASAN+UBSAN)"
