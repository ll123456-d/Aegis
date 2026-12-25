#!/bin/bash -e
#
# libucl OSS-Fuzz build script -- AFL++ backend.
#
# Instrumentation: AFL++ 4.34a (afl-clang-fast / afl-clang-fast++) + ASAN + UBSAN.
#   - CC/CXX:  /src/aflplusplus/afl-clang-fast{,++}  (afl-cc multi-mode wrapper)
#   - engine:  /src/aflplusplus/libAFLDriver.a  (provides main(), reads fuzz input)
#   - fuzzer:  /src/aflplusplus/afl-fuzz  (version-matched: 4.34a)
#
# Fuzz targets (each exposes LLVMFuzzerTestOneInput):
#   ucl_auto_fuzzer        <- harness.c                (ucl_parser_add_chunk_full, UCL_PARSE_AUTO)
#   ucl_msgpack_fuzzer     <- tests/fuzzers/ucl_msgpack_fuzzer.c  (UCL_PARSE_MSGPACK)
#   ucl_add_string_fuzzer  <- tests/fuzzers/ucl_add_string_fuzzer.c (ucl_parser_add_string)
#
# libucl core is compiled from the 9 in-tree src/*.c files (the same list as
# CMakeLists.txt UCLSRC). All config.h includes are guarded by HAVE_CONFIG_H and
# src/ucl_internal.h provides feature-macro fallbacks, so no autotools/CMake
# config generation is required.

set -e
set -x

export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
# Keep the base-builder CFLAGS (includes FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
# etc.) and append ASAN+UBSAN. -fno-sanitize-recover=all makes UBSAN abort so any
# UB is reported as a crash to the fuzzer.
#
# NOTE: -fno-sanitize=function disables only the UBSAN 'function' (indirect
# call type) check. libucl's hash destructor is invoked through a
# 'void (*)(void *)' pointer (ucl_hash_destroy -> ucl_hash_free_func) but the
# real callee is ucl_object_dtor_unref(ucl_object_t*): ABI-identical yet a C
# function-type mismatch, so UBSAN traps on *every* object that gets a hash key.
# Without this, no UCL input can complete under -fno-sanitize-recover=all.
# All other UBSAN checks (shift, bounds, float-cast-overflow, ...) and ASAN stay
# active for genuine parser bugs.
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all -fno-sanitize=function"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all -fno-sanitize=function"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# AFL++ driver provides main() (weak) + LLVMFuzzerRunDriver.
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

mkdir -p "$OUT" "$WORK"

INC="-I$SRC/include -I$SRC/src -I$SRC/uthash -I$SRC/klib"

UCL_SOURCES="
$SRC/src/ucl_parser.c
$SRC/src/ucl_util.c
$SRC/src/ucl_emitter.c
$SRC/src/ucl_emitter_streamline.c
$SRC/src/ucl_emitter_utils.c
$SRC/src/ucl_hash.c
$SRC/src/ucl_schema.c
$SRC/src/ucl_msgpack.c
$SRC/src/ucl_sexp.c
"

# Compile libucl core once, instrumented with afl-clang-fast (ASAN+UBSAN).
for src in $UCL_SOURCES; do
  obj="$WORK/$(basename "${src%.c}").o"
  $CC $CFLAGS $INC -c "$src" -o "$obj"
done

# Link each LLVMFuzzerTestOneInput harness against the instrumented core and the
# AFL++ driver. Passing all .o files (not a static archive) guarantees every
# parser object is linked and reachable for fuzzing.
build_fuzzer() {
  local name="$1"
  local harness="$2"
  $CC $CFLAGS $INC "$harness" "$WORK"/*.o "$LIB_FUZZING_ENGINE" -o "$OUT/$name"
}

build_fuzzer ucl_auto_fuzzer       "$SRC/harness.c"
build_fuzzer ucl_msgpack_fuzzer    "$SRC/tests/fuzzers/ucl_msgpack_fuzzer.c"
build_fuzzer ucl_add_string_fuzzer "$SRC/tests/fuzzers/ucl_add_string_fuzzer.c"

echo "=== AFL++/libucl build complete ==="
ls -la "$OUT"
file "$OUT"/* 2>/dev/null || true
