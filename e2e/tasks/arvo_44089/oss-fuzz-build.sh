#!/bin/bash
#
# oss-fuzz-build.sh -- libplist / jplist_fuzzer (JSON parser) AFL++ build
#
# Target: use AFL++ 4.34a (afl-clang-fast) + libAFLDriver.a + ASAN + UBSAN
#       Compile the OSS-Fuzz rank-1 target jplist_fuzzer (API under test: plist_from_json).
#
# Runtime environment: gcr.io/oss-fuzz-base/base-builder:latest
#   $SRC  = /src        source root (this script mounts the project at $SRC/libplist)
#   $OUT  = /out        artifact output (fuzz binary)
#   $WORK = /work       temporary object files
#
# Environment variable mapping (HOST -> CONT)
#   Host <libplist source>          -> /src/libplist
#   host <workspace>/build        -> /out
#   (do not mount the host directory directly at /src, otherwise it will shadow the /src/aflplusplus preinstalled in the image)
#
# How to run:
#   docker run --rm \
#     -v <libplist>:/src/libplist \
#     -v <workspace>/build:/out \
#     -v <workspace>/oss-fuzz-build.sh:/src/oss-fuzz-build.sh:ro \
#     gcr.io/oss-fuzz-base/base-builder:latest /bin/bash /src/oss-fuzz-build.sh
#
# Key points / pitfalls:
#   1. All library .c files must be AFL-instrumented (afl-clang-fast, PCGUARD). If only plain clang is used
#      compile, AFL will report "no instrumentation detected".
#   2. src/jplist.c must use -DHAVE_STRNDUP=1, otherwise it conflicts with glibc's strndup declaration:
#      "static declaration of 'strndup' follows non-static declaration"。
#   3. libcnary/cnary.c has its own main(), which must be excluded, otherwise it conflicts with libAFLDriver's main.
#   4. The input buffer is never NUL-padded and never copied -- a non-NUL-terminated buffer is precisely
#      src/jplist.c:446 (parse_primitive -> strtol) the sole precondition for the out-of-bounds read.
#   5. Fuzz Agent must, when running afl-fuzz:
#        ASAN_OPTIONS=abort_on_error=1:detect_leaks=0:symbolize=0  (afl-fuzz mandates symbolize=0)
#        -m none   (ASAN requires large memory)
#        AFL_SKIP_CPUFREQ=1
#      Measured: stably produces a parse_primitive (jplist.c:446/453) crash on this binary within 60s.

set -euxo pipefail

# --------------------------------------------------------------------------
# 1. AFL++ toolchain
# --------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# Explicitly disable LTO (there is no matching LLVM LTO plugin in base-builder; enabling it will fail)
export AFL_LLVM_LTO=0
export AFL_QUIET=1

# libAFLDriver.a provides main(), implementing the AFL persistent-mode driver
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# Self-check: toolchain must exist
for tool in "$CC" "$CXX" "$AFL_PATH/afl-fuzz" "$LIB_FUZZING_ENGINE"; do
    if [ ! -e "$tool" ]; then
        echo "FATAL: required AFL++ component missing: $tool" >&2
        exit 1
    fi
done
echo "AFL++ driver version: $($AFL_PATH/afl-fuzz --version 2>&1 | head -1)"

# --------------------------------------------------------------------------
# 2. Project Path
# --------------------------------------------------------------------------
SRCDIR="${SRCDIR:-$SRC/libplist}"
if [ ! -d "$SRCDIR/src" ]; then
    echo "FATAL: libplist source not found at $SRCDIR" >&2
    exit 1
fi
cd "$SRCDIR"

mkdir -p "$WORK/obj"
rm -f "$WORK"/obj/*.o

# --------------------------------------------------------------------------
# 3. Compile library objects (all with AFL instrumentation + ASAN/UBSAN)
#    Note: libcnary/cnary.c is deliberately excluded (it has its own main())
# --------------------------------------------------------------------------
LIBSRCS="
src/base64.c
src/bytearray.c
src/hashtable.c
src/ptrarray.c
src/time64.c
src/xplist.c
src/bplist.c
src/jsmn.c
src/jplist.c
src/plist.c
libcnary/node_list.c
libcnary/node.c
"

for f in $LIBSRCS; do
    obj="$WORK/obj/$(echo "$f" | tr '/' '_').o"
    $CC $CFLAGS -g -fno-omit-frame-pointer \
        -I"$SRCDIR/include" -I"$SRCDIR/src" -I"$SRCDIR/libcnary/include" \
        -DHAVE_STRNDUP=1 \
        -c "$SRCDIR/$f" -o "$obj"
done

# --------------------------------------------------------------------------
# 4. Harness (semantically identical line-for-line to fuzz/jplist_fuzzer.cc, rewritten in C)
#    Inline generation, ensuring the script is self-contained and reproducible.
# --------------------------------------------------------------------------
cat > "$WORK/harness_jplist.c" <<'HARNESS_EOF'
/*
 * harness_jplist.c -- jplist_fuzzer equivalent harness (C version)
 *
 *     LLVMFuzzerTestOneInput -> plist_from_json(data, size, &root)
 *                            -> jsmn_parse -> parse_primitive/...
 *                            -> plist_free(root)
 *
 * ★ Never copy the input, never zero-pad: a non-NUL-terminated buffer is the prerequisite for triggering an out-of-bounds read.
 */
#include <stddef.h>
#include <stdint.h>

#include <plist/plist.h>

#ifdef __cplusplus
extern "C" {
#endif

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#ifdef __cplusplus
}
#endif

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	plist_t root_node = NULL;

	/* Empty input has no parsing significance, skip */
	if (size == 0) {
		return 0;
	}
	/* plist_from_json's length parameter is uint32_t; oversized input will be truncated, skip */
	if (size > (size_t)UINT32_MAX) {
		return 0;
	}

	/* Pass the fuzz buffer pointer directly (no zero-padding!) */
	plist_from_json((const char *)data, (uint32_t)size, &root_node);

	/* Unconditional free; on parse failure root_node is NULL, and plist_free has a null check internally */
	plist_free(root_node);

	return 0;
}
HARNESS_EOF

# --------------------------------------------------------------------------
# 5. Link jplist_fuzzer
#    Compile the harness with $CC (keep C semantics, avoid clang++ treating .c as C++ warnings),
#    Then link with $CXX to ensure libstdc++ is linked as well.
# --------------------------------------------------------------------------
mkdir -p "$OUT"
rm -f "$OUT/jplist_fuzzer"

$CC $CFLAGS -g -fno-omit-frame-pointer \
    -I"$SRCDIR/include" -I"$SRCDIR/src" -I"$SRCDIR/libcnary/include" \
    -c "$WORK/harness_jplist.c" -o "$WORK/harness_jplist.o"

$CXX $CFLAGS -g -fno-omit-frame-pointer \
    "$WORK/harness_jplist.o" \
    "$WORK"/obj/*.o \
    "$LIB_FUZZING_ENGINE" \
    -lm -o "$OUT/jplist_fuzzer"

# --------------------------------------------------------------------------
# 6. Additional targets (the other two harnesses shipped with the source tree, same library, purely incremental, non-essential)
# --------------------------------------------------------------------------
build_extra_fuzzer() {
    local name="$1"
    local src="$2"
    if [ ! -f "$src" ]; then
        echo "NOTE: optional harness $src not present, skipping $name"
        return 0
    fi
    if $CXX $CFLAGS -g -fno-omit-frame-pointer \
        -I"$SRCDIR/include" -I"$SRCDIR/src" -I"$SRCDIR/libcnary/include" \
        "$src" "$WORK"/obj/*.o "$LIB_FUZZING_ENGINE" \
        -lm -o "$OUT/$name"; then
        echo "OK: built optional target $name"
    else
        echo "WARN: optional target $name failed to build (non-fatal)" >&2
        rm -f "$OUT/$name"
    fi
}

build_extra_fuzzer xplist_fuzzer "$SRCDIR/fuzz/xplist_fuzzer.cc"
build_extra_fuzzer bplist_fuzzer "$SRCDIR/fuzz/bplist_fuzzer.cc"

# --------------------------------------------------------------------------
# 7. Dictionary / seeds (for use by the Fuzz Agent)
# --------------------------------------------------------------------------
cp -f "$SRCDIR/fuzz/jplist.dict" "$OUT/jplist.dict" 2>/dev/null || true
mkdir -p "$OUT/jplist-seeds"
cp -f "$SRCDIR"/test/data/*.plist "$OUT/jplist-seeds/" 2>/dev/null || true
if [ -d "$SRCDIR/fuzz/jplist-crashes" ]; then
    cp -r "$SRCDIR/fuzz/jplist-crashes" "$OUT/jplist-crashes" 2>/dev/null || true
fi

# --------------------------------------------------------------------------
# 8. Verify artifacts
# --------------------------------------------------------------------------
for bin in "$OUT/jplist_fuzzer"; do
    if [ ! -x "$bin" ]; then
        echo "FATAL: expected fuzz target missing: $bin" >&2
        exit 1
    fi
    echo "=== $bin ==="
    ls -l "$bin"
done

echo "BUILD OK: $(ls -1 "$OUT")"
