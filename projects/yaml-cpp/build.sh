#!/bin/bash
# oss-fuzz-build.sh - <system> environment adaptation agent
#
# Project: yaml-cpp 0.9.0 (gh-c063482ad61551df)
# Backend: AFL++ (afl-clang-fast / afl-clang-fast++ + libAFLDriver.a + ASAN + UBSAN)
#
# Target:
#   harness.cpp -> LLVMFuzzerTestOneInput, coverage:
#     rank1 YAML::Load    (src/parse.cpp:12, full single-document parsing pipeline)
#     rank2 YAML::LoadAll (src/parse.cpp:40, multi-document stream parsing)
#   Input contract: fuzz buffer raw bytes as a YAML document (exact-length std::string, NULs preserved).
#
# Note:
#   - Execute inside gcr.io/oss-fuzz-base/base-builder (includes /src/aflplusplus 4.34a).
#   - harness.cpp has already been placed by <system> at the source root $SRC/harness.cpp.
set -euxo pipefail

# ---------------------------------------------------------------- path conventions
export SRC=${SRC:-/src}
export OUT=${OUT:-/out}
export WORK=${WORK:-/work}
mkdir -p "$OUT" "$WORK"

# ---------------------------------------------------------------- AFL++ toolchain
export AFL_PATH=/src/aflplusplus
export PATH="$AFL_PATH:$PATH"
export CC="$AFL_PATH/afl-clang-fast"
export CXX="$AFL_PATH/afl-clang-fast++"
# AFL standalone driver provides main(), replaces libFuzzingEngine
export LIB_FUZZING_ENGINE="$AFL_PATH/libAFLDriver.a"

# Let afl-clang-fast auto-inject ASAN/UBSAN (double insurance with the explicit -fsanitize below)
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# Append sanitizer to base-builder default flags, disable recover (abort on crash)
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"

# ---------------------------------------------------------------- toolchain self-check
echo "== CC/CXX =="
"$CC" --version 2>&1 | head -1
"$CXX" --version 2>&1 | head -1
ls -la "$LIB_FUZZING_ENGINE"
echo "== AFL++ version (must be 4.34a, Fuzz Agent will use the same version afl-fuzz) =="
"$AFL_PATH"/afl-fuzz 2>&1 | head -1 || true

# ---------------------------------------------------------------- compile fuzz target
# One-shot compile of all yaml-cpp core sources + contrib + harness, link libAFLDriver.a
cd "$SRC"
YAML_SOURCES=(
  "$SRC"/src/*.cpp
  "$SRC"/src/contrib/*.cpp
)

"$CXX" $CXXFLAGS -std=c++11 -DYAML_CPP_STATIC_DEFINE \
  -I"$SRC/include" -I"$SRC/src" \
  "$SRC/harness.cpp" \
  "${YAML_SOURCES[@]}" \
  "$LIB_FUZZING_ENGINE" \
  -ldl -lpthread \
  -o "$OUT/yaml_cpp_fuzzer"

echo "== build artifacts =="
ls -la "$OUT"
file "$OUT/yaml_cpp_fuzzer" 2>/dev/null || true
echo "== done =="
