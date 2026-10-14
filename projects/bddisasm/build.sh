#!/bin/bash
#
# oss-fuzz-build.sh -- AFL++ build for bddisasm (Bitdefender x86/x64 decoder).
#
# Target: NdDecodeEx (rank 1 fuzz target) -- the public size-bounded x86/x64
# instruction decoder, plus a secondary NdToText formatter sink.
#
# This script is designed to run INSIDE the OSS-Fuzz base-builder image
# (gcr.io/oss-fuzz-base/base-builder:latest), which ships a prebuilt AFL++ 4.34a
# toolchain under /src/aflplusplus:
#     /src/aflplusplus/afl-clang-fast      (afl-cc, LLVM-PCGUARD instrumentation)
#     /src/aflplusplus/afl-clang-fast++
#     /src/aflplusplus/libAFLDriver.a      (provides main(), AFL persistent driver)
#     /src/aflplusplus/afl-fuzz            (version-matched fuzzer: 4.34a)
#
# *** IMPORTANT MOUNT NOTE ***
# The bundled AFL++ toolchain lives at /src/aflplusplus. Do NOT mount the
# bddisasm source tree at /src -- that would shadow (mask) the toolchain and
# make afl-clang-fast / libAFLDriver.a / afl-fuzz disappear. Mount the source
# one level deeper instead, e.g.:
#
#   docker run --rm \
#       -v <bddisasm-source>:/src/bddisasm \
#       -v <out-dir>:/out \
#       gcr.io/oss-fuzz-base/base-builder:latest \
#       /bin/bash /src/bddisasm/oss-fuzz-build.sh
#
# This script auto-detects the source root, so any non-/src mount point works.
#
# VERSION MATCH (critical): the produced binaries are instrumented by AFL++
# 4.34a, so the Fuzz Agent MUST run them with /src/aflplusplus/afl-fuzz.
#
set -eux

# ---------------------------------------------------------------------------
# Resolve the source root FIRST, before anything else can be shadowed.
# A valid source root contains inc/bddisasm.h (and bddisasm/bdx86_decoder.c).
# ---------------------------------------------------------------------------
SRC=""
for candidate in "${SRC:-}" /src/bddisasm /src/app /src/src /project /src /task/bddisasm "$(cd "$(dirname "$0")" && pwd)"; do
    if [ -n "$candidate" ] && [ -f "$candidate/inc/bddisasm.h" ] && [ -f "$candidate/bddisasm/bdx86_decoder.c" ]; then
        SRC="$candidate"
        break
    fi
done
if [ -z "$SRC" ]; then
    echo "ERROR: could not locate the bddisasm source root (need inc/bddisasm.h + bddisasm/bdx86_decoder.c)." >&2
    echo "Mount the source at /src/bddisasm (NOT /src -- that masks the AFL++ toolchain)." >&2
    exit 1
fi
echo "Source root: $SRC"

# ---------------------------------------------------------------------------
# AFL++ toolchain selection. Keep the bundled AFL++ unshadowed / first on PATH.
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH

export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# Fail loudly if the bundled toolchain was masked by a bad mount.
if [ ! -x "$CC" ]; then
    echo "ERROR: $CC not found -- the AFL++ toolchain is masked (source mounted on /src?)." >&2
    echo "Mount the source at /src/bddisasm instead and re-run." >&2
    exit 1
fi
if [ ! -f /src/aflplusplus/libAFLDriver.a ]; then
    echo "ERROR: /src/aflplusplus/libAFLDriver.a not found -- toolchain masked." >&2
    exit 1
fi

# Base-builder already exports a hardened CFLAGS; append the sanitizers.
# -fno-sanitize-recover=all makes any ASAN/UBSAN finding a hard abort (AFL++ crash).
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"

export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# AFL's libFuzzer-compatible driver: provides main() and the persistent loop.
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# ---------------------------------------------------------------------------
# Output / work directories (base-builder defaults: /out and /work).
# ---------------------------------------------------------------------------
OUT="${OUT:-/out}"
WORK="${WORK:-/work}"
mkdir -p "$OUT" "$WORK"

# Locate the fuzz harness (kept next to the source tree / in the task dir).
HARNESS=""
for candidate in "$SRC/harness.c" "$SRC/bddisasm_fuzz/harness.c" "/task/harness.c" "$(cd "$(dirname "$0")" && pwd)/harness.c"; do
    if [ -f "$candidate" ]; then
        HARNESS="$candidate"
        break
    fi
done
if [ -z "$HARNESS" ]; then
    echo "ERROR: could not locate harness.c" >&2
    exit 1
fi
echo "Using harness: $HARNESS"

# Sanity: report which compiler is actually being used.
"$CC" --version | head -n 1

# ---------------------------------------------------------------------------
# Source files of the bddisasm decoder library.
#
# The harness calls NdDecodeEx() and NdToText(), both of which live entirely in
# the bddisasm/ directory, so only those six translation units are required.
# bddisasm_crt.c provides nd_memset / nd_vsnprintf_s / nd_strcat_s and only
# defines them when BDDISASM_HAS_MEMSET / BDDISASM_HAS_VSNPRINTF are set (this
# is exactly what the project's own CMakeLists.txt does).
# ---------------------------------------------------------------------------
DECODER_SRCS=(
    "$SRC/bddisasm/bddisasm_crt.c"
    "$SRC/bddisasm/bdx86_decoder.c"
    "$SRC/bddisasm/bdx86_formatter.c"
    "$SRC/bddisasm/bdx86_helpers.c"
    "$SRC/bddisasm/bdx86_idbe.c"
    "$SRC/bddisasm/bdx86_operand.c"
)

INCLUDES="-I$SRC/inc -I$SRC/bddisasm/include"
DEFINES="-DBDDISASM_HAS_MEMSET -DBDDISASM_HAS_VSNPRINTF"

# ---------------------------------------------------------------------------
# Build the fuzz targets. Two decode modes, mirroring the in-tree
# shfuzzx86 / shfuzzx64 convention:
#     bddisasm_decoder_fuzzer_x64  -> ND_CODE_64 / ND_DATA_64 (default)
#     bddisasm_decoder_fuzzer_x86  -> ND_CODE_32 / ND_DATA_32 (-DFUZZ_X86)
#
# Each harness (implements LLVMFuzzerTestOneInput) is linked against
# $LIB_FUZZING_ENGINE = /src/aflplusplus/libAFLDriver.a, which provides main().
# ---------------------------------------------------------------------------
build_target() {
    local out_name="$1"; shift
    echo "=== building $out_name ==="
    # shellcheck disable=SC2086
    $CC $CFLAGS $INCLUDES $DEFINES "$@" \
        "$HARNESS" "${DECODER_SRCS[@]}" \
        $LIB_FUZZING_ENGINE \
        -o "$OUT/$out_name" \
        -lpthread -lm
}

build_target bddisasm_decoder_fuzzer_x64
build_target bddisasm_decoder_fuzzer_x86 -DFUZZ_X86

# ---------------------------------------------------------------------------
# Seed corpora: the in-tree bdshemu_fuzz/in-* inputs are valid x86/x64
# instruction streams and are an excellent starting corpus for the decoder.
# ---------------------------------------------------------------------------
if [ -d "$SRC/bdshemu_fuzz/in-64" ]; then
    ( cd "$SRC/bdshemu_fuzz/in-64" && zip -q -r "$OUT/bddisasm_decoder_fuzzer_x64_seed_corpus.zip" . )
fi
if [ -d "$SRC/bdshemu_fuzz/in-32" ]; then
    ( cd "$SRC/bdshemu_fuzz/in-32" && zip -q -r "$OUT/bddisasm_decoder_fuzzer_x86_seed_corpus.zip" . )
fi

# ---------------------------------------------------------------------------
# Post-build verification: the binaries must exist, must be AFL-instrumented,
# and must run cleanly on a few seed inputs.
# ---------------------------------------------------------------------------
for t in bddisasm_decoder_fuzzer_x64 bddisasm_decoder_fuzzer_x86; do
    test -x "$OUT/$t"
    ls -l "$OUT/$t"
    if nm -a "$OUT/$t" 2>/dev/null | grep -q "__afl_area_ptr\|__afl_persistent_loop\|__afl_prev_loc"; then
        echo "AFL++ instrumentation confirmed in $t"
    else
        echo "ERROR: no AFL++ instrumentation symbols found in $t" >&2
        exit 1
    fi
    echo -n "" > "$WORK/empty_seed"
    printf '\x55\x48\x89\xe5\x48\x83\xec\x20' > "$WORK/prologue_seed"
    printf '\x62\xf1\x7c\x48\x58\xc0' > "$WORK/evex_seed"
    ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 "$OUT/$t" "$WORK/empty_seed" "$WORK/prologue_seed" "$WORK/evex_seed" >/dev/null
    echo "smoke OK: $t"
done

ls -la "$OUT"
echo "BUILD OK"
