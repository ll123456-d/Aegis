#!/bin/bash
# ---------------------------------------------------------------------------
# Aegis oss-fuzz-build.sh -- TinyCC / libtcc
# Backend: AFL++ (afl-clang-fast) + libAFLDriver.a + ASAN + UBSAN
#
# Runs inside gcr.io/oss-fuzz-base/base-builder:latest.
#   /src/aflplusplus        AFL++ 4.34a toolchain (afl-clang-fast, afl-fuzz,
#                           libAFLDriver.a) -- DO NOT MASK THIS DIRECTORY
#   /src/tinycc             TinyCC source tree (app mount)
#   /work                   Aegis task workspace (holds harness*.c)
#   $OUT                    output directory for fuzz binaries (/out)
#
# NOTE ON MOUNTS: the AFL++ toolchain lives *inside* /src/aflplusplus, so the
# TinyCC source is deliberately mounted at /src/tinycc (a sub-directory) rather
# than at /src itself. Mounting the app at /src would shadow /src/aflplusplus
# and break the compiler.
#
# RUN WITH (from the Aegis host):
#   docker run --rm \
#     -v <tinycc-src>:/src/tinycc \
#     -v <task-workspace>:/work \
#     -v <task-workspace>/build:/out \
#     gcr.io/oss-fuzz-base/base-builder:latest /bin/bash /work/oss-fuzz-build.sh
# ---------------------------------------------------------------------------

set -u

# --- 1. AFL++ toolchain ----------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CFLAGS"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# Keep the compiler wrapper quiet on every one of the ~12 translation units.
# NOTE: AFL_HARDEN / AFL_LLVM_LAF_ALL / AFL_USE_MSAN must NOT be set at all --
# afl-cc treats their mere presence as "enabled" regardless of the value, and
# AFL_HARDEN is mutually exclusive with ASAN (afl-cc aborts with
# "ASAN and AFL_HARDEN are mutually exclusive").
export AFL_QUIET=1
unset AFL_HARDEN AFL_LLVM_LAF_ALL AFL_USE_MSAN 2>/dev/null || true

SRC_TCC=/src/tinycc
BUILD=/tmp/tccbuild
SEEDS_OUT=/work/seeds

mkdir -p "$OUT" "$SEEDS_OUT"

echo "=== [aegis] AFL++ toolchain ==="
"$CC" --version 2>&1 | head -3
ls -l "$LIB_FUZZING_ENGINE"

# --- 2. fresh, clean copy of the TinyCC tree ------------------------------
# The shipped tree contains host-built (gcc, uninstrumented) .o/.a files whose
# timestamps would make `make` skip recompilation, so the build always starts
# from a pristine copy with every build artifact removed.
rm -rf "$BUILD"
mkdir -p "$BUILD"
cp -a "$SRC_TCC" "$BUILD/tinycc"
cd "$BUILD/tinycc"

rm -f *.o *.a *.so tcc
rm -rf "$BUILD/tinycc/.git"
# NOTE: c2str.exe (host helper, prebuilt with gcc) is intentionally KEPT: it is
# only a build-time codegen helper for tccdefs_.h and rebuilding it with the
# instrumented compiler is a pointless ASAN/UBSAN compile of a host tool.

# tccdefs_.h is a pre-generated header (include/tccdefs.h -> C string literal)
# and is required by tccpp.o. It ships with the tree; just make sure it is
# newer than its own source so `make` does not try to regenerate it.
touch tccdefs_.h

# --- 3. build libtcc.a with AFL++ instrumentation + ASAN + UBSAN ----------
# config.mak / config.h shipped in the tree already describe a native
# x86_64-linux build, so `configure` is deliberately NOT re-run: re-probing
# the environment under an instrumented compiler is fragile and unnecessary.
# CC / CFLAGS are passed on the make command line, which overrides the values
# baked into config.mak.
#
# ONE_SOURCE=no is REQUIRED: with ONE_SOURCE=yes, ST_FUNC expands to `static`
# and tcc_load_object_file / tcc_load_archive / tcc_load_dll lose external
# linkage, making the rank-3 harness unreachable.
echo "=== [aegis] building libtcc.a ==="
make -j"$(nproc)" ONE_SOURCE=no libtcc.a CC="$CC" CFLAGS="$CFLAGS" AR=ar

if [ ! -f libtcc.a ]; then
    echo "!!! libtcc.a was not produced"
    exit 1
fi
echo "=== [aegis] libtcc.a built ==="
ls -l libtcc.a

# --- 4. build the fuzz targets --------------------------------------------
# libAFLDriver.a supplies main() and calls LLVMFuzzerInitialize (weak) plus
# LLVMFuzzerTestOneInput for every input, so the harnesses need no main().
# Link order matters: harness.o first (defines LLVMFuzzerTestOneInput), then
# libtcc.a, then the driver archive (defines main).
echo "=== [aegis] building fuzz targets ==="

build_target() {
    local name="$1" harness="$2"
    cp "$harness" "$BUILD/tinycc/$(basename "$harness")"
    echo "--- $name  <- $(basename "$harness")"
    $CC $CFLAGS -I"$BUILD/tinycc" \
        "$BUILD/tinycc/$(basename "$harness")" \
        "$BUILD/tinycc/libtcc.a" \
        "$LIB_FUZZING_ENGINE" \
        -o "$OUT/$name" \
        -lm -ldl -lpthread
}

# rank 1 -- tcc_compile_string : C source text -> preprocessor/parser/codegen
build_target tcc_compile_string_fuzzer /work/harness.c
# rank 2 -- tcc_add_file : extension-selected dispatch into every object loader
build_target tcc_add_file_fuzzer      /work/harness_add_file.c
# rank 3 -- tcc_load_object_file : ELF relocatable object parser
build_target tcc_load_object_fuzzer   /work/harness_load_object.c
# rank 4 -- tcc_set_options : command-line-like option string parser
build_target tcc_set_options_fuzzer   /work/harness_set_options.c

# --- 5. seed corpora ------------------------------------------------------
# A handful of well-formed inputs so AFL++ does not have to synthesise the
# file formats from scratch (an ELF relocatable object and an ar archive in
# particular are effectively unreachable from random bytes).
echo "=== [aegis] writing seed corpora ==="
SEEDDIR="$SEEDS_OUT"
rm -rf "$SEEDDIR"
mkdir -p "$SEEDDIR/tcc_compile_string_fuzzer" \
         "$SEEDDIR/tcc_add_file_fuzzer" \
         "$SEEDDIR/tcc_load_object_fuzzer" \
         "$SEEDDIR/tcc_set_options_fuzzer"

printf 'int main(void){return 0;}\n' > "$SEEDDIR/tcc_compile_string_fuzzer/seed1.c"
printf '#define A(x) ((x)+1)\nint f(int a){return A(a);}\n' > "$SEEDDIR/tcc_compile_string_fuzzer/seed2.c"
printf 'int f(int a){int r=0;for(int i=0;i<a;i++)r+=i;return r;}\n' > "$SEEDDIR/tcc_compile_string_fuzzer/seed3.c"
printf 'int f(void){__asm__("nop");return 0;}\n' > "$SEEDDIR/tcc_compile_string_fuzzer/seed4.c"

printf -- '-O2 -Wall -DFOO=1\n' > "$SEEDDIR/tcc_set_options_fuzzer/seed1.txt"
printf -- '-I/tmp -DMAX=32 -g\n' > "$SEEDDIR/tcc_set_options_fuzzer/seed2.txt"
printf -- '-b -Wl,--gc-sections\n' > "$SEEDDIR/tcc_set_options_fuzzer/seed3.txt"

# Real ELF relocatable object + ar archive, produced by the toolchain itself.
if printf 'int seed_global; int seed_fn(int a){return a+1;}\n' > /tmp/seed_elf.c; then
    if "$CC" -c -O1 -o /tmp/seed_elf.o /tmp/seed_elf.c 2>/dev/null; then
        cp /tmp/seed_elf.o "$SEEDDIR/tcc_load_object_fuzzer/seed1.o"
        # rank-2 harness consumes byte 0 as the extension selector
        ( printf '\000'; cat /tmp/seed_elf.o ) > "$SEEDDIR/tcc_add_file_fuzzer/seed1_o.bin"
        ( printf '\003'; cat /tmp/seed_elf.c ) > "$SEEDDIR/tcc_add_file_fuzzer/seed2_c.bin"
        if command -v ar >/dev/null 2>&1; then
            ar rcs /tmp/seed_elf.a /tmp/seed_elf.o 2>/dev/null && \
                ( printf '\001'; cat /tmp/seed_elf.a ) > "$SEEDDIR/tcc_add_file_fuzzer/seed3_a.bin"
        fi
    fi
fi

# --- 6. verify ------------------------------------------------------------
echo "=== [aegis] fuzz targets in \$OUT ==="
ls -l "$OUT"

rc=0
for t in tcc_compile_string_fuzzer tcc_add_file_fuzzer tcc_load_object_fuzzer tcc_set_options_fuzzer; do
    f="$OUT/$t"
    if [ ! -x "$f" ]; then
        echo "!!! missing fuzz target: $f"
        rc=1
        continue
    fi
    echo "--- $t ---"
    nm "$f" 2>/dev/null | grep -E ' T (main|LLVMFuzzerTestOneInput|LLVMFuzzerInitialize)$' || true
    # AFL instrumentation must be present, otherwise the fuzzer gets no feedback
    ninstr=$(nm "$f" 2>/dev/null | grep -cE '__afl_area_ptr|__afl_auto_init')
    nub=$(nm "$f" 2>/dev/null | grep -cE '__asan_init|__ubsan_handle')
    echo "    afl symbols: $ninstr   sanitizer symbols: $nub"
    if [ "$ninstr" -eq 0 ]; then echo "!!! $t is NOT AFL-instrumented"; rc=1; fi
    if [ "$nub" -eq 0 ];     then echo "!!! $t is NOT sanitizer-instrumented"; rc=1; fi
done

echo "=== [aegis] seed corpora in $SEEDS_OUT ==="
find "$SEEDS_OUT" -type f | sort

if [ "$rc" -ne 0 ]; then
    echo "=== [aegis] BUILD FAILED ==="
    exit 1
fi
echo "=== [aegis] BUILD OK ==="
