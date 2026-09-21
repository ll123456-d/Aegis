#!/bin/bash
# ============================================================================
# <system> oss-fuzz-build.sh
# project: JerryScript 3.0.0 (commit b706935)
# backend: AFL++ (afl-clang-fast + libAFLDriver.a) + ASAN + UBSAN
#
# build strategy:
#   1) build libjerry-core.a / libjerry-port.a with CMake + afl-clang-fast
#      (enable JERRY_SNAPSHOT_EXEC=ON to activate the snapshot deserialization fuzz surface)
#   2) compile harness.c (-DJERRY_SNAPSHOT_EXEC=1) and link the static libs + libAFLDriver.a
#   3) artifact: $OUT/jerry_fuzzer (used by afl-fuzz)
#   4) additionally generate SNAP-prefixed snapshot seeds (for the snapshot surface)
#
# CRITICAL VERSION MATCH: the binary is instrumented by AFL++ 4.34a, so the same version must be used
#   /src/aflplusplus/afl-fuzz run (see the backend field of build_report.json).
# ============================================================================

set -euxo pipefail

# ---------------------------------------------------------------------------
# AFL++ toolchain environment (paths inside the OSS-Fuzz base-builder)
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

echo "=== toolchain info ==="
"$CC" --version | head -2
/src/aflplusplus/afl-fuzz -V 2>&1 | head -1 || true
echo "CFLAGS=$CFLAGS"
echo "AFL_PATH=$AFL_PATH"
echo "LIB_FUZZING_ENGINE=$LIB_FUZZING_ENGINE"

# ---------------------------------------------------------------------------
# 1. prepare the harness and seed corpus (copy from the task workspace mounted at $OUT)
# ---------------------------------------------------------------------------
cp -f "$OUT/harness.c" "$SRC/harness.c"
mkdir -p "$SRC/seeds" "$OUT/seeds"
if ls "$OUT"/seeds/* >/dev/null 2>&1; then
  cp -f "$OUT"/seeds/* "$SRC/seeds/"
fi

# ---------------------------------------------------------------------------
# 2. CMake configure + build the static library (afl-clang-fast instrumentation + ASAN/UBSAN)
#    - ENABLE_LTO=OFF: jerry defaults to ON; LTO compiles objects into LLVM bitcode,
#      GNU ld cannot link it (error adding symbols: file format not recognized).
#    - JERRY_CMDLINE=OFF but JERRY_CMDLINE_SNAPSHOT=ON -> keep the jerry-snapshot tool
# ---------------------------------------------------------------------------
rm -rf "$WORK/build"
cmake -S "$SRC" -B "$WORK/build" \
  -DENABLE_LTO=OFF \
  -DJERRY_CMDLINE=OFF \
  -DJERRY_CMDLINE_TEST=OFF \
  -DJERRY_CMDLINE_SNAPSHOT=ON \
  -DJERRY_LIBFUZZER=OFF \
  -DJERRY_SNAPSHOT_EXEC=ON \
  -DJERRY_SNAPSHOT_SAVE=ON \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_AR=/usr/local/bin/llvm-ar \
  -DCMAKE_RANLIB=/usr/local/bin/llvm-ranlib \
  -DCMAKE_C_FLAGS="$CFLAGS" \
  -DCMAKE_EXE_LINKER_FLAGS="$CFLAGS"

# warnings newly enabled by clang 22 conflict with JerryScript's -Werror and cause a compile failure
# (e.g. -Wenum-enum-conversion, -Wunterminated-string-initialization).
# inject exemptions at the end of the CMake-generated flags.make + a global -Wno-error fallback
# (only modifies temporary artifacts in the container /work/build, not the source).
EXTRA_NOERROR="-Wno-error=enum-enum-conversion -Wno-error=deprecated-non-prototype -Wno-error=implicit-int -Wno-error=incompatible-function-pointer-types -Wno-error=implicit-function-declaration -Wno-error=int-conversion -Wno-error=unterminated-string-initialization -Wno-error"
for f in "$WORK"/build/*/CMakeFiles/*/flags.make "$WORK"/build/CMakeFiles/*/flags.make; do
  if [ -f "$f" ]; then
    sed -i "s/^C_FLAGS = .*/& ${EXTRA_NOERROR}/" "$f"
    echo "patched: $f"
  fi
done

cmake --build "$WORK/build" --target jerry-core jerry-port jerry-snapshot -j"$(nproc)"

# ---------------------------------------------------------------------------
# 3. compile the harness and link the fuzz target
#    -DJERRY_SNAPSHOT_EXEC=1 makes the snapshot branch effective inside the harness (consistent with jerry-core)
# ---------------------------------------------------------------------------
"$CC" $CFLAGS $EXTRA_NOERROR -DJERRY_SNAPSHOT_EXEC=1 -I"$SRC/jerry-core/include" \
  -c "$SRC/harness.c" -o "$WORK/harness.o"

"$CC" $CFLAGS "$WORK/harness.o" \
  "$WORK/build/lib/libjerry-core.a" \
  "$WORK/build/lib/libjerry-port.a" \
  "$LIB_FUZZING_ENGINE" -lm \
  -o "$OUT/jerry_fuzzer"

# ---------------------------------------------------------------------------
# 4. refresh the snapshot seeds with the jerry-snapshot tool (SNAP prefix + valid snapshot bytes)
# ---------------------------------------------------------------------------
if [ -x "$WORK/build/bin/jerry-snapshot" ]; then
  printf 'var a = 1;\n' > "$WORK/gen.js"
  if "$WORK/build/bin/jerry-snapshot" generate "$WORK/gen.js" -o "$WORK/gen.snap" 2>/dev/null; then
    printf 'SNAP' > "$OUT/seeds/snap_gen.bin"
    cat "$WORK/gen.snap" >> "$OUT/seeds/snap_gen.bin"
  fi
fi

# ---------------------------------------------------------------------------
# 5. verify the artifacts
# ---------------------------------------------------------------------------
echo "=== build artifacts ==="
ls -la "$OUT/jerry_fuzzer" "$OUT"/seeds/
readelf -h "$OUT/jerry_fuzzer" 2>/dev/null | sed -n '1,4p' || true

# smoke test: run once with a seed (non-zero input) to verify it is executable
if [ -f "$OUT/seeds/js_parse.js" ]; then
  set +e
  "$OUT/jerry_fuzzer" "$OUT/seeds/js_parse.js" >/dev/null 2>&1
  rc=$?
  set -e
  echo "smoke js_parse.js exit=$rc"
fi

echo "BUILD_OK"
