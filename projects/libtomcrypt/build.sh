#!/bin/bash
# =============================================================================
# VulnPilot Environment Adaptation Agent
# Project      : libtomcrypt (gh-0c28c3b3ad085031)
# Task         : 12020689def24601
# Target       : der_decode_sequence_flexi  (rank 1)
#                src/pk/asn1/der/sequence/der_decode_sequence_flexi.c:547
# Backend      : AFL++  (afl-clang-fast + libAFLDriver.a + ASAN + UBSAN)
# Container    : gcr.io/oss-fuzz-base/base-builder:latest
#
# IMPORTANT — mount layout (do NOT shadow the bundled toolchain):
#   The base-builder image ships AFL++ 4.34a at /src/aflplusplus.
#   Source is therefore mounted at a SUBDIRECTORY of /src (/src/libtomcrypt),
#   never at /src itself, otherwise the bundled AFL++ would be masked and
#   afl-clang-fast / libAFLDriver.a would disappear.
#
# Run:
#   docker run --rm \
#     -v <SRC>:/src/libtomcrypt -v <TASK_WS>:/work/vp -v <TASK_WS>/build:/out \
#     -v /usr/include/tommath.h:/usr/local/include/tommath.h:ro \
#     -v /usr/lib/x86_64-linux-gnu/libtommath.a:/usr/local/lib/libtommath.a:ro \
#     -e SRC_DIR=/src/libtomcrypt -e HARNESS=/work/vp/harness.c \
#     gcr.io/oss-fuzz-base/base-builder:latest \
#     /bin/bash /work/vp/oss-fuzz-build.sh
# =============================================================================
set -uo pipefail

# --------------------------- AFL++ toolchain ---------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a
# Keep AFL++ output readable in CI logs but never suppress real errors.
export AFL_QUIET=1
export AFL_NO_AFFINITY=1

# --------------------------- project layout ----------------------------------
SRC_DIR="${SRC_DIR:-/src/libtomcrypt}"          # libtomcrypt checkout (mounted)
OUT_DIR="${OUT_DIR:-/out}"                      # fuzz binaries land here
WORK_DIR="${WORK_DIR:-/work}"                   # scratch
HARNESS="${HARNESS:-/work/vp/harness.c}"        # LLVMFuzzerTestOneInput harness
TARGET_NAME="der_decode_sequence_flexi_fuzzer"

echo "==> AFL++ : $($CC --version 2>&1 | head -1)"
echo "==> AFL++ : $($AFL_PATH/afl-fuzz --version 2>&1 | head -1)"
echo "==> SRC   : $SRC_DIR"
echo "==> OUT   : $OUT_DIR"
echo "==> HARNESS: $HARNESS"

[ -d "$SRC_DIR/src/headers" ] || { echo "FATAL: source tree not found at $SRC_DIR"; exit 1; }
[ -f "$HARNESS" ]             || { echo "FATAL: harness not found at $HARNESS"; exit 1; }
[ -f "$LIB_FUZZING_ENGINE" ]  || { echo "FATAL: libAFLDriver.a missing at $LIB_FUZZING_ENGINE"; exit 1; }

mkdir -p "$OUT_DIR" "$WORK_DIR/obj" "$WORK_DIR/seeds"

# --------------------------- dependency: libtommath --------------------------
# The DER flexi decoder stores INTEGER nodes as MPIs; ltm_desc.c needs
# <tommath.h> and the final link needs -ltommath. Prefer the host-mounted
# copy (zero network dependency); fall back to apt.
if [ ! -f /usr/local/include/tommath.h ] && [ ! -f /usr/include/tommath.h ]; then
  echo "==> libtommath headers not found, installing via apt"
  apt-get update -qq && apt-get install -y -qq libtommath-dev
fi
if [ -f /usr/local/include/tommath.h ]; then
  echo "==> libtommath: host-mounted (/usr/local)"
else
  echo "==> libtommath: apt-installed (/usr)"
fi
LTM_LIBS="-ltommath"

# --------------------------- compile -----------------------------------------
# Compile every translation unit of the library plus the harness, each with
# AFL++ instrumentation and the sanitizers carried in $CFLAGS.
: > "$WORK_DIR/srcs.txt"
find "$SRC_DIR/src" -type f -name '*.c' | sort >> "$WORK_DIR/srcs.txt"
echo "$HARNESS" >> "$WORK_DIR/srcs.txt"
N_SRCS=$(wc -l < "$WORK_DIR/srcs.txt")
echo "==> compiling $N_SRCS translation units (jobs=$(nproc))"

INC="-I$SRC_DIR/src/headers"

compile_one() {
  local s="$1" o
  o="$WORK_DIR/obj/$(printf '%s' "${s#/}" | tr '/' '_').o"
  # shellcheck disable=SC2086
  $CC $CFLAGS $INC -c "$s" -o "$o" || { echo "FAILED: $s"; return 1; }
}
export -f compile_one
export CC CFLAGS INC WORK_DIR

# NOTE: -P and -I are mutually exclusive in xargs -> use -n1 with -d'\n'.
# Source paths contain no spaces (verified), so newline splitting is safe.
if ! xargs -a "$WORK_DIR/srcs.txt" -d '\n' -n 1 -P "$(nproc)" bash -c 'compile_one "$0"' 2>&1; then
  echo "FATAL: compilation failed"; exit 1
fi

OBJS=$(find "$WORK_DIR/obj" -type f -name '*.o' | sort)
N_OBJS=$(printf '%s\n' "$OBJS" | wc -l)
echo "==> compiled objects: $N_OBJS"
[ "$N_OBJS" -ge "$N_SRCS" ] || { echo "FATAL: expected $N_SRCS objects, got $N_OBJS"; exit 1; }

# --------------------------- link --------------------------------------------
# libAFLDriver.a provides main(); it calls LLVMFuzzerTestOneInput and (weakly)
# LLVMFuzzerInitialize once before fuzzing starts.
echo "==> linking $TARGET_NAME"
# shellcheck disable=SC2086
$CXX $CXXFLAGS -o "$OUT_DIR/$TARGET_NAME" $OBJS \
      -Wl,--start-group $LIB_FUZZING_ENGINE $LTM_LIBS -lm -Wl,--end-group \
  || { echo "FATAL: link failed"; exit 1; }

echo "==> built: $(ls -la "$OUT_DIR/$TARGET_NAME")"

# --------------------------- seed corpus -------------------------------------
# Reuse the project's own real DER/CRT test vectors as the starting corpus.
i=0
while IFS= read -r f; do
  i=$((i+1))
  cp "$f" "$WORK_DIR/seeds/seed_$(printf '%04d' "$i")"
done < <(find "$SRC_DIR/tests" -type f \( -name '*.der' -o -name '*.crt' \) | sort)
echo "==> seed corpus: $i files"
if [ "$i" -gt 0 ]; then
  rm -f "$OUT_DIR/${TARGET_NAME}_seed_corpus.zip"
  if command -v zip >/dev/null 2>&1; then
    ( cd "$WORK_DIR/seeds" && zip -q -r "$OUT_DIR/${TARGET_NAME}_seed_corpus.zip" . )
  else
    python3 - "$OUT_DIR/${TARGET_NAME}_seed_corpus.zip" "$WORK_DIR/seeds" <<'PY'
import sys, os, zipfile
z, d = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(z, 'w', zipfile.ZIP_DEFLATED) as f:
    for n in sorted(os.listdir(d)):
        f.write(os.path.join(d, n), n)
PY
  fi
  echo "==> seed corpus zip: $(ls -la "$OUT_DIR/${TARGET_NAME}_seed_corpus.zip")"
fi

# --------------------------- smoke test --------------------------------------
echo "==> smoke test (empty input + first real seed)"
set +e
: > "$WORK_DIR/empty.bin"
ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
  "$OUT_DIR/$TARGET_NAME" "$WORK_DIR/empty.bin" >/dev/null 2>&1
echo "   empty-input rc=$?"
FIRST_SEED=$(find "$WORK_DIR/seeds" -type f | sort | head -1)
if [ -n "$FIRST_SEED" ]; then
  ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
    "$OUT_DIR/$TARGET_NAME" "$FIRST_SEED" >/dev/null 2>&1
  echo "   seed-input rc=$? ($(basename "$FIRST_SEED"))"
fi
set -e

echo "==> BUILD OK"
echo "==> Fuzz Agent: run /src/aflplusplus/afl-fuzz  (AFL++ 4.34a, version-matched)"
echo "    afl-fuzz -i <corpus> -o <findings> -m none -t 2000+ -- $OUT_DIR/$TARGET_NAME @@"
