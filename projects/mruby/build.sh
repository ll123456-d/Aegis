#!/bin/bash
# <system> oss-fuzz-build.sh — mruby libFuzzer build script
#
# Execute inside gcr.io/oss-fuzz-base/base-builder:
#   1) Install build dependencies (ruby/rake/gperf/bison -- not included by default in base-builder)
#   2) Inject sanitizer flags into CFLAGS/CXXFLAGS/LDFLAGS (base-builder's default LDFLAGS is empty,
#      if not injected, the mrbc bootstrap tool's object files contain ASAN/UBSAN instrumentation but lack the runtime at link time, reporting
#      undefined reference to __asan_*/__ubsan_*)
#   3) After cleaning build/, build libmruby.a with MRUBY_CONFIG=oss-fuzz + clang
#      (core library + mruby-compiler/Prism, supports source parsing via mrb_load_string)
#   4) Compile the <system> harness (mrb_read_irep_buf pure deserialization), the official irep fuzzer
#      (mrb_load_irep_buf) and the official source fuzzer (mrb_load_string)
#   5) Link libFuzzingEngine (if present) or fall back to -fsanitize=fuzzer output to $OUT
set -euxo pipefail

echo "===== [0/6] install build dependencies ====="
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ruby rake gperf bison

echo "===== [1/6] inject sanitizer flags (CFLAGS/CXXFLAGS/LDFLAGS) ====="
for var in CFLAGS CXXFLAGS LDFLAGS; do
  for flag in "-fsanitize=address" "-fsanitize=undefined"; do
    case "${!var:-}" in
      *"$flag"*) ;;
      *) eval "export $var=\"${!var:-} $flag\"" ;;
    esac
  done
done
# Ensure libc++ consistency: CXXFLAGS already has -stdlib=libc++, sync it to LDFLAGS
case "${LDFLAGS:-}" in
  *"-stdlib=libc++"*) ;;
  *) LDFLAGS="${LDFLAGS:-} -stdlib=libc++" ;;
esac
echo "CFLAGS=$CFLAGS"
echo "CXXFLAGS=$CXXFLAGS"
echo "LDFLAGS=$LDFLAGS"

MRUBY_SRC="$SRC/mruby"
cd "$MRUBY_SRC"

echo "===== [2/6] clean old build artifacts ====="
rm -rf build
mkdir -p build_config
cp "$SRC/task/build_config_oss_fuzz.rb" build_config/oss-fuzz.rb

echo "===== [3/6] build libmruby (host) ====="
export MRUBY_CONFIG=oss-fuzz
./minirake

echo "===== [4/6] prepare fuzzer engine ====="
if [ -n "${LIB_FUZZING_ENGINE:-}" ] && [ -f "$LIB_FUZZING_ENGINE" ]; then
  FUZZER_ENGINE="$LIB_FUZZING_ENGINE"
  echo "Using $LIB_FUZZING_ENGINE"
else
  FUZZER_ENGINE="-fsanitize=fuzzer"
  echo "LIB_FUZZING_ENGINE not found, falling back to -fsanitize=fuzzer"
fi

echo "===== [5/6] compile fuzz targets ====="
INCLUDES="-I$MRUBY_SRC/include -I$MRUBY_SRC/build/host/include"
LIBMRUBY="$MRUBY_SRC/build/host/lib/libmruby.a"

# 5.1 <system> harness: mrb_read_irep_buf pure deserialization
cp "$SRC/task/harness.c" "$MRUBY_SRC/oss-fuzz/mruby_read_irep_fuzzer.c"
$CC $CFLAGS -c -o "$WORK/mruby_read_irep_fuzzer.o" \
  "$MRUBY_SRC/oss-fuzz/mruby_read_irep_fuzzer.c" $INCLUDES
$CXX $CXXFLAGS -o "$OUT/mruby_read_irep_fuzzer" \
  "$WORK/mruby_read_irep_fuzzer.o" "$LIBMRUBY" $FUZZER_ENGINE -lm -lpthread

# 5.2 Official irep fuzzer: mrb_load_irep_buf (executes VM after deserialization)
$CC $CFLAGS -c -o "$WORK/mruby_irep_fuzzer.o" \
  "$MRUBY_SRC/oss-fuzz/mruby_irep_fuzzer.c" $INCLUDES
$CXX $CXXFLAGS -o "$OUT/mruby_irep_fuzzer" \
  "$WORK/mruby_irep_fuzzer.o" "$LIBMRUBY" $FUZZER_ENGINE -lm -lpthread

# 5.3 Official source fuzzer: mrb_load_string (Ruby source parsing + execution, via mruby-compiler/Prism)
$CC $CFLAGS -c -o "$WORK/mruby_fuzzer.o" \
  "$MRUBY_SRC/oss-fuzz/mruby_fuzzer.c" $INCLUDES
$CXX $CXXFLAGS -o "$OUT/mruby_fuzzer" \
  "$WORK/mruby_fuzzer.o" "$LIBMRUBY" $FUZZER_ENGINE -lm -lpthread

echo "===== [6/6] verify artifacts ====="
ls -la "$OUT"/
file "$OUT"/* 2>/dev/null || true

echo "=== BUILD SUCCESS ==="
