#!/bin/bash
# =============================================================================
# oss-fuzz-build.sh — mruby (ARVO 34652) with AFL++ instrumentation
# task_id : vigile2e_arvo_34652
# backend : afl++  (afl-clang-fast / afl-clang-fast++, libAFLDriver.a, ASAN+UBSAN)
#
# Goal: compile the mruby interpreter + LLVMFuzzerTestOneInput harness into something AFL++ can drive
#       fuzz binary $OUT/mruby_fuzzer.
#
# IMPORTANT: the mruby static library libmruby.a itself must also be compiled with afl-clang-fast (otherwise only
#      the harness is instrumented, coverage is approximately 0, and AFL cannot effectively explore parser/VM paths).
#       Therefore the mruby side uses CC/CXX=afl-clang-fast(++) for a full rake rebuild.
#
# Linker: libAFLDriver.a is a C++ implementation (provides main()), so the final link uses $CXX.
# =============================================================================
set -ux

# ---------------------------------------------------------------------------
# 1. AFL++ toolchain (this image's /src/aflplusplus contains 4.34a: afl-clang-fast, etc.)
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# ASAN + UBSAN driven by AFL++, and also explicitly given in flags to cover internal rake invocations
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all -Wno-error"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all -Wno-error"

# AFL driver: provides main(), wiring the libFuzzer-style entry point to the AFL forkserver
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# During build, don't let ccache / ASAN leak detection / UBSAN halt interfere with host tools (mrbc, etc.)
export CCACHE_DISABLE=1
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1
export UBSAN_OPTIONS=halt_on_error=0:print_stacktrace=1

echo "=== [env] CC=$CC CXX=$CXX AFL_PATH=$AFL_PATH ==="
"$CC" --version | head -2
ls -la /src/aflplusplus/afl-fuzz /src/aflplusplus/libAFLDriver.a

# ---------------------------------------------------------------------------
# 2. Dependency pre-check: ruby / rake must exist (mruby is built with rake)
# ---------------------------------------------------------------------------
if ! command -v ruby >/dev/null 2>&1; then
  echo "=== [deps] ruby missing, attempting install ==="
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq && apt-get install -y --no-install-recommends ruby rake
fi
command -v ruby >/dev/null 2>&1 || { echo "BUILD_FAIL: no ruby"; exit 1; }
ruby --version || true

# ---------------------------------------------------------------------------
# 3. Build mruby in $WORK (without polluting the read-only/pristine source tree $SRC/mruby)
# ---------------------------------------------------------------------------
rm -rf "$WORK/mruby"
cp -a "$SRC/mruby" "$WORK/mruby"
cd "$WORK/mruby"

export LD="$CC"
export LDFLAGS="${CFLAGS:-}"

# Use rake -m (minirake) to build the host target the same way upstream oss-fuzz build.sh does
rake -m -j"$(nproc)" > "$WORK/rake.log" 2>&1
rake_rc=$?
tail -25 "$WORK/rake.log"
echo "=== [mruby] rake rc=$rake_rc ==="
if [ "$rake_rc" -ne 0 ]; then
  echo "BUILD_FAIL: rake failed, error summary:"
  grep -iE "error" "$WORK/rake.log" | head -30
  exit 1
fi

if [ ! -f "$WORK/mruby/build/host/lib/libmruby.a" ]; then
  echo "BUILD_FAIL: build/host/lib/libmruby.a not generated"
  find "$WORK/mruby/build" -maxdepth 3 -name '*.a' 2>/dev/null | head
  exit 1
fi
ls -la "$WORK/mruby/build/host/lib/libmruby.a"
echo "=== [mruby] libmruby.a OK ==="

# Build evidence: confirm that the compiler rake actually invokes is afl-clang-fast, and that inside libmruby.a
# Instrumentation points exist (otherwise coverage comes only from the harness, and AFL cannot explore parser/VM paths)
echo "=== [evidence] libmruby.flags.mak ==="
grep -E '^(CC|CXX|LD|LDFLAGS) *=' "$WORK/mruby/build/host/lib/libmruby.flags.mak" 2>/dev/null | head -10 || true
echo "=== [evidence] instrumented symbol references in libmruby.a (>0 means the library itself is instrumented) ==="
nm "$WORK/mruby/build/host/lib/libmruby.a" 2>/dev/null | grep -c "__afl_area_ptr" || true

# ---------------------------------------------------------------------------
# 4. Compile and link the fuzz target (LLVMFuzzerTestOneInput)
#    Prefer using the $SRC/task/harness.c delivered by the Harness Agent; otherwise fall back to the upstream
#    mruby/oss-fuzz/mruby_fuzzer.c。
# ---------------------------------------------------------------------------
HARNESS=""
for cand in "$SRC/task/harness.c" "$SRC/harness.c" "$WORK/mruby/oss-fuzz/mruby_fuzzer.c"; do
  if [ -f "$cand" ]; then HARNESS="$cand"; break; fi
done
[ -n "$HARNESS" ] || { echo "BUILD_FAIL: harness source file not found"; exit 1; }
echo "=== [harness] using $HARNESS ==="

# 4.1 Target file (C compilation, exports undecorated symbol LLVMFuzzerTestOneInput)
"$CC" -c ${CFLAGS:-} -I"$WORK/mruby/include" -I"$WORK/mruby" \
      "$HARNESS" -o "$WORK/mruby_fuzzer.o"
echo "=== [harness] object OK ==="
nm -g "$WORK/mruby_fuzzer.o" | grep -E 'LLVMFuzzer' || { echo "BUILD_FAIL: harness has no LLVMFuzzer entry point"; exit 1; }

# 4.2 Linking (libAFLDriver.a contains main(), C++ implementation → drive with $CXX)
"$CXX" ${CXXFLAGS:-} "$WORK/mruby_fuzzer.o" \
       "$LIB_FUZZING_ENGINE" -lm \
       "$WORK/mruby/build/host/lib/libmruby.a" \
       -o "$OUT/mruby_fuzzer"
echo "=== [link] $OUT/mruby_fuzzer OK ==="

# ---------------------------------------------------------------------------
# 5. Fuzz auxiliary files: dictionary / options / seed corpus
# ---------------------------------------------------------------------------
[ -f "$SRC/mruby/oss-fuzz/config/mruby.dict" ] && \
  cp "$SRC/mruby/oss-fuzz/config/mruby.dict" "$OUT/mruby_fuzzer.dict" || true

# Seed corpus (AFL++ uses directory form; zip is also kept for compatibility with other drivers)
if [ -d "$SRC/mruby_seeds" ]; then
  rm -rf "$OUT/mruby_fuzzer_seed_corpus"
  mkdir -p "$OUT/mruby_fuzzer_seed_corpus"
  i=0
  for f in "$SRC"/mruby_seeds/*; do
    [ -f "$f" ] || continue
    i=$((i+1))
    cp "$f" "$OUT/mruby_fuzzer_seed_corpus/seed_$(printf '%04d' "$i")_$(basename "$f")"
  done
  echo "=== [seeds] $i seeds -> $OUT/mruby_fuzzer_seed_corpus ==="
  (cd "$SRC" && zip -rq "$OUT/mruby_fuzzer_seed_corpus.zip" mruby_seeds) || true
fi

# Confirm the artifact is instrumented by AFL
echo "=== [verify] instrumentation check ==="
nm "$OUT/mruby_fuzzer" 2>/dev/null | grep -c '__afl_' || true
strings "$OUT/mruby_fuzzer" | grep -m2 -E '__AFL|afl-compiler-rt|AFL_' || true

echo "=== BUILD SUCCESS: $OUT/mruby_fuzzer ==="
ls -la "$OUT"
