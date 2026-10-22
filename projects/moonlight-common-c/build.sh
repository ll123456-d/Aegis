#!/bin/bash
# OSS-Fuzz build script for moonlight-common-c (AFL++ backend)
#
# Project : moonlight-common-c (GameStream / Sunshine client common library)
# Target  : int parseRtspMessage(PRTSP_MESSAGE msg, char* rtspMessage, int length)
#           src/RtspParser.c:161  (declared in src/Rtsp.h:58)
# Harness : $SRC/harness.c  (LLVMFuzzerTestOneInput)
#
# Backend : AFL++ 4.34a  (afl-clang-fast + libAFLDriver.a + ASAN + UBSAN)
# IMPORTANT: the resulting binaries are instrumented by AFL++ 4.34a, so the
#            Fuzz Agent MUST drive them with the version-matched
#            /src/aflplusplus/afl-fuzz (NOT afl-fuzz from any other tree).

set -eux

# ---------------------------------------------------------------------------
# AFL++ toolchain selection (do not let the base-builder clang shadow it)
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# Sanitizers requested by the pipeline: ASAN + UBSAN, abort on first error.
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# libAFLDriver.a supplies main() for libFuzzer-style LLVMFuzzerTestOneInput
# harnesses and speaks the AFL++ forkserver protocol. This REPLACES the
# default $LIB_FUZZING_ENGINE (/usr/lib/libFuzzingEngine.a = libFuzzer).
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# Keep the afl-cc banner out of the CI logs.
# NOTE: do NOT set AFL_NOOPT here. AFL_NOOPT makes afl-cc skip appending the
# AFL++ runtime object (afl-compiler-rt.o) at link time, which produces
# "undefined reference to `__afl_area_ptr` / `__afl_manual_init` /
# `__afl_persistent_loop`" when linking libAFLDriver.a.
export AFL_QUIET=1

# ---------------------------------------------------------------------------
# Locate the project sources.
#
# /src inside the base-builder image is the TOOLCHAIN tree (it holds
# aflplusplus/, libfuzzer/, honggfuzz/, fuzztest/). Mounting the project
# directly at /src would shadow that tree and break the AFL++ toolchain, so the
# project is mounted at $SRC/moonlight-common-c instead. The fallback keeps the
# script working if somebody does mount the project straight at /src.
# ---------------------------------------------------------------------------
if [ -d "$SRC/moonlight-common-c/src" ]; then
    SRCROOT="$SRC/moonlight-common-c"
elif [ -d "$SRC/src" ]; then
    SRCROOT="$SRC"
else
    echo "ERROR: cannot locate moonlight-common-c sources under $SRC" >&2
    exit 1
fi
export SRCROOT

mkdir -p "$WORK" "$OUT"

# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------
# parseRtspMessage() is self-contained: it only needs src/RtspParser.c and the
# project headers (src/Rtsp.h, src/Platform.h). No sockets, no enet, no nanors,
# no OpenSSL, no library-global initialisation.
#
# -DLC_FUZZING is mandatory: src/Platform.h:129 turns LC_ASSERT_VT() into a
# no-op, which is the macro guarding every host-supplied invariant.
COMMON_DEFS="-DLC_FUZZING -D_GNU_SOURCE -DNDEBUG"

# Include paths used by the project's own CMake target.
INC="-I$SRCROOT/src -I$SRCROOT -I$SRCROOT/enet/include -I$SRCROOT/nanors -I$SRCROOT/nanors/deps -I$SRCROOT/nanors/deps/obl"

# 1) Library translation unit under test.
$CC $CFLAGS $COMMON_DEFS $INC -c "$SRCROOT/src/RtspParser.c" -o "$WORK/RtspParser.o"

# 2) Fuzz harness.
$CC $CFLAGS $COMMON_DEFS $INC -c "$SRCROOT/harness.c" -o "$WORK/harness.o"

# 3) Link the fuzz target with the AFL++ libFuzzer driver (provides main()).
$CC $CFLAGS "$WORK/harness.o" "$WORK/RtspParser.o" \
    $LIB_FUZZING_ENGINE \
    -o "$OUT/fuzz_rtsp" \
    -lm -lpthread

# ---------------------------------------------------------------------------
# Seed corpus (optional but keeps the Fuzz Agent from starting from zero)
# ---------------------------------------------------------------------------
if [ -d "$SRCROOT/seeds" ] && [ -n "$(ls -A "$SRCROOT/seeds" 2>/dev/null)" ]; then
    mkdir -p "$OUT/fuzz_rtsp_seed_corpus"
    cp "$SRCROOT"/seeds/* "$OUT/fuzz_rtsp_seed_corpus/" 2>/dev/null || true
    (cd "$OUT/fuzz_rtsp_seed_corpus" && zip -q -r "$OUT/fuzz_rtsp_seed_corpus.zip" . ) || true
fi

# ---------------------------------------------------------------------------
# Verify the artefacts
# ---------------------------------------------------------------------------
ls -la "$OUT"
# NOTE: `file` is not installed in base-builder; use readelf/nm instead.
readelf -h "$OUT/fuzz_rtsp" | head -5 || true
nm -g "$OUT/fuzz_rtsp" | grep -E "LLVMFuzzerTestOneInput|__afl_area_ptr|__afl_persistent_loop" || true

echo "=== oss-fuzz-build.sh (AFL++ backend) completed successfully ==="
