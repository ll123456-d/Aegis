#!/bin/bash
#
# oss-fuzz-build.sh — <system> Environment Adaptation Agent (libFuzzer backend)
# Project: simdjson 4.6.1
# Target: simdjson::dom::parser::parse_unpadded / parse_into_document_unpadded / parse_many
# Backend: libFuzzer (built into clang 22) + ASAN + UBSAN
#
# Run inside the gcr.io/oss-fuzz-base/base-builder:latest container.
# Environment conventions:
#   $SRC  = /src/simdjson    (source workspace mount point, containing harness.cpp and src/simdjson.cpp)
#   $OUT  = /out             (artifact output directory mount point)
#   $WORK = /work            (temporary build directory)
#
# Description:
#   - The image does not have /usr/lib/libFuzzingEngine.a preinstalled, so here we take it from the clang bundled runtime
#     (libclang_rt.fuzzer.a) so that $LIB_FUZZING_ENGINE matches the OSS-Fuzz convention.
#   - base-builder default CFLAGS does not include -fsanitize, so it is explicitly appended here:
#       * -fsanitize=fuzzer-no-link  insert __sanitizer_cov_* coverage stubs at compile time (required for libFuzzer mutation guidance)
#       * -fsanitize=address,undefined  ASAN + UBSAN
#       * -fno-sanitize-recover=all  crash immediately when a sanitizer triggers (catchable by the fuzzer)
#   - At link time, use $LIB_FUZZING_ENGINE (libclang_rt.fuzzer.a, which contains main) to provide the fuzzer runtime.
#   - simdjson is an amalgamated single-source library: src/simdjson.cpp contains all SIMD implementations,
#     harness.cpp include "simdjson.h"(-I$SRC/include),
#     src/simdjson.cpp include <base.h> etc. (-I$SRC/src).
#   - C++17 is the minimum standard required by simdjson; CXXFLAGS already includes -stdlib=libc++.

set -eux

# ---------------------------------------------------------------
# 0. Toolchain: clang/clang++ (preinstalled in the image, do not use gcc)
# ---------------------------------------------------------------
export CC="${CC:-clang}"
export CXX="${CXX:-clang++}"

# ---------------------------------------------------------------
# 1. libFuzzingEngine: copy from clang runtime (if not preinstalled in the image)
# ---------------------------------------------------------------
export LIB_FUZZING_ENGINE="${LIB_FUZZING_ENGINE:-/usr/lib/libFuzzingEngine.a}"
if [ ! -f "$LIB_FUZZING_ENGINE" ]; then
  CLANG_RT_DIR="$(dirname "$($CXX -print-file-name=libclang_rt.fuzzer.a)")"
  cp "$CLANG_RT_DIR/libclang_rt.fuzzer.a" "$LIB_FUZZING_ENGINE"
fi
test -f "$LIB_FUZZING_ENGINE"
echo "LIB_FUZZING_ENGINE=$LIB_FUZZING_ENGINE"

# ---------------------------------------------------------------
# 2. sanitizer + coverage instrumentation flags: ASAN + UBSAN + libFuzzer coverage-guided
# ---------------------------------------------------------------
export CFLAGS="$CFLAGS -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all"

# ---------------------------------------------------------------
# 3. Compile the fuzz target
# ---------------------------------------------------------------
mkdir -p "$OUT" "$WORK"

$CXX $CXXFLAGS -std=c++17 -O1 \
    -I"$SRC/include" -I"$SRC/src" \
    "$SRC/harness.cpp" \
    "$SRC/src/simdjson.cpp" \
    "$LIB_FUZZING_ENGINE" \
    -pthread -ldl \
    -o "$OUT/simdjson_parse_unpadded_fuzzer"

# ---------------------------------------------------------------
# 4. Artifact self-check (smoke test + short libFuzzer run)
# ---------------------------------------------------------------
ls -la "$OUT"
file "$OUT/simdjson_parse_unpadded_fuzzer" 2>/dev/null || true

echo '{"smoke":true,"n":42,"arr":[1,2,3],"nested":{"a":[],"b":{}}}' > /tmp/smoke.json
set +e
"$OUT/simdjson_parse_unpadded_fuzzer" -runs=100 -seed=7 /tmp/smoke.json
SMOKE_RC=$?
set -e
echo "smoke run exit code: $SMOKE_RC"
[ "$SMOKE_RC" -eq 0 ]

echo "BUILD OK: $OUT/simdjson_parse_unpadded_fuzzer"
echo "instrumented by clang $($CXX --version | head -1) + libFuzzer + ASAN + UBSAN"
