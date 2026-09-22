#!/bin/bash
# oss-fuzz-build.sh — lcms2 (Little CMS 2.12) / arvo_42227
# E2E fuzz target: cmsIT8_load_fuzzer  (sink: cmsIT8LoadFromMem, src/cmscgats.c:2409)
#
# Backend: AFL++ 4.34a  (afl-clang-fast + libAFLDriver.a + ASAN + UBSAN)
# Fuzz Agent MUST run the produced binaries with /src/aflplusplus/afl-fuzz (same version).
#
# NOTE ON MOUNTING: /src already contains the bundled AFL++ toolchain
# (/src/aflplusplus). Never bind-mount the project over /src — it would mask the
# toolchain. The project is mounted read-only at /srclocal instead and staged
# into /src/lcms-src by this script.
#
# Recommended run command (see build_report.json "how_to_fuzz"):
#   ASAN_OPTIONS=abort_on_error=1:allocator_may_return_null=1:detect_leaks=0 \
#   AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
#   /src/aflplusplus/afl-fuzz -i <in> -o <out> -m none -- <target> @@

set -euxo pipefail

export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
# AFL_USE_UBSAN is deliberately NOT exported here, although the task template
# asks for it. Verified experimentally in this image: afl-cc appends its
# `-fsanitize-trap=undefined` AFTER the user's flags, so a user-supplied
# `-fno-sanitize-trap=undefined` cannot override it
#   (proof: AFL_USE_UBSAN=1 afl-clang-fast -O1 -fno-sanitize-trap=undefined ovf.c
#    -> executed flags: -fno-sanitize-trap=undefined ... -fsanitize-trap=undefined
#    -> ./ovf  => SIGILL rc=132 with EMPTY stderr, no report at all).
# Silent SIGILL makes every UBSAN finding un-triagable (no type, no source line).
# UBSAN is therefore enabled directly through CFLAGS/CXXFLAGS above, which is
# equivalent hardening (undefined + non-recoverable, report printed before the
# abort) while keeping crash reports readable for the Fuzz/Triage agents.
export AFL_QUIET=1
# AFL driver provides main(); libFuzzer engine is deliberately NOT used here.
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

mkdir -p "$OUT"
rm -f "$OUT"/*

# ---------------------------------------------------------------- source stage
WORK_SRC=/src/lcms-src
rm -rf "$WORK_SRC"
mkdir -p "$WORK_SRC"
cp -a /srclocal/lcms/. "$WORK_SRC"/
cd "$WORK_SRC"

echo "=== toolchain check ==="
$CC --version | head -n 2
ls -l "$LIB_FUZZING_ENGINE"

# ------------------------------------------------- compile instrumented objects
mkdir -p objs
OBJS=""
for f in src/*.c; do
  o="objs/$(basename "$f" .c).o"
  $CC $CFLAGS -Iinclude -c "$f" -o "$o"
  OBJS="$OBJS $o"
done
ar rcs liblcms2_afl.a objs/*.o

INCLUDES="-I$WORK_SRC/include"

# ------------------------------------------------------------ fuzz target link
# Every target is compiled with afl-clang-fast (harness itself instrumented too)
# and linked against libAFLDriver.a, which supplies main().
link_target() {
  local name="$1"
  local harness="$2"
  echo "=== building $name from $harness ==="
  $CC $CFLAGS $INCLUDES "$harness" $OBJS \
      "$LIB_FUZZING_ENGINE" -o "$OUT/$name" -lm -lpthread
  ls -l "$OUT/$name"
}

# rank-1 / E2E target (harness from the Harness Agent workspace, falls back to
# the copy shipped in the source tree).
HARNESS_IT8=/ws/harness.c
[ -f "$HARNESS_IT8" ] || HARNESS_IT8=/srclocal/cmsIT8_load_fuzzer.c
link_target cmsIT8_load_fuzzer "$HARNESS_IT8"

[ -f /srclocal/cms_transform_fuzzer.c ] && \
  link_target cms_transform_fuzzer /srclocal/cms_transform_fuzzer.c

[ -f /srclocal/cms_overwrite_transform_fuzzer.c ] && \
  link_target cms_overwrite_transform_fuzzer /srclocal/cms_overwrite_transform_fuzzer.c

# ------------------------------------------------------------------- metadata
cp -f /srclocal/icc.dict "$OUT/" 2>/dev/null || true
for o in /srclocal/*.options; do
  [ -f "$o" ] && cp -f "$o" "$OUT/"
done

echo "=== BUILD OK ==="
ls -l "$OUT"
