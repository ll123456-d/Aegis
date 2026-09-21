#!/bin/bash
# =============================================================================
# oss-fuzz-build.sh — Espruino (Linux simulator) AFL++ fuzz-target build
#
# Target function : jspEvaluate(const char *str, bool stringIsStatic)
#                   (src/jsparse.c:3279)  — top-level JS execution entry
# Harness         : /task/harness.c (copied into $SRC as harness_fuzz.c so the
#                   Espruino make system compiles it with the exact same
#                   DEFINES/INCLUDE/CFLAGS as the engine objects)
#
# Runs INSIDE gcr.io/oss-fuzz-base/base-builder:latest (clang 22.0.0git).
# Instrumentation: AFL++ LLVM mode via afl-clang-fast / afl-clang-fast++
#                  + ASAN + UBSAN.  Driver: /src/aflplusplus/libAFLDriver.a
#
# USE_TENSORFLOW is forced to 0: the bundled flatbuffers/vector_downward code
# does not compile under clang 22 (-std=c++11, deleted operator= resolution),
# and TensorFlow has zero value for fuzzing jspEvaluate. Everything else in the
# LINUX board (network/crypto/graphics/filesystem) is kept as-is.
#
# VERSION-MATCH NOTE: the produced binaries are instrumented by AFL++ 4.34a;
# the fuzz agent MUST drive them with /src/aflplusplus/afl-fuzz (same tree).
#
# Env overrides:
#   ESPRUINO_SRC     source root (default /src/espruino)
#   FUZZ_REUSE_OBJ=1 keep existing /work/gen+obj (fast retry)
#   FUZZ_NO_SAN=1    build WITHOUT ASAN/UBSAN (debug only)
#   FUZZ_OPT=...     optimisation level (default -O1)
#   FUZZER_NAME      output binary name
# =============================================================================
set -uo pipefail

# ------------------------------------------------------------------ AFL++
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export LD=/src/aflplusplus/afl-clang-fast++
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

OPT="${FUZZ_OPT:--O1}"
if [ "${FUZZ_NO_SAN:-0}" = "1" ]; then
  unset AFL_USE_ASAN AFL_USE_UBSAN
  SAN_FLAGS="$OPT -fno-omit-frame-pointer -gline-tables-only -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION"
else
  export AFL_USE_ASAN=1
  export AFL_USE_UBSAN=1
  SAN_FLAGS="$OPT -fno-omit-frame-pointer -gline-tables-only -fsanitize=address,undefined -fno-sanitize-recover=all -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION"
fi
export CFLAGS="${CFLAGS:-} $SAN_FLAGS"
export CXXFLAGS="${CXXFLAGS:-} $SAN_FLAGS"

# ------------------------------------------------------------------ paths
# NOTE: the base-builder image predefines SRC=/src OUT=/out WORK=/work, so do
# NOT reuse $SRC for the Espruino source root.  The project is mounted at
# /src/espruino; ESPRUINO_SRC may override it.
SRC="${ESPRUINO_SRC:-/src/espruino}"
OUT="${OUT:-/out}"
WORK="${WORK:-/work}"
HARNESS="${HARNESS:-/task/harness.c}"
FUZZER_NAME="${FUZZER_NAME:-espruino_jspEvaluate_afl}"
FUZZER="${OUT}/${FUZZER_NAME}"

# Changing sanitizer/opt settings changes object code, so default to a clean
# build unless the caller explicitly reuses prior objects.
if [ "${FUZZ_REUSE_OBJ:-0}" != "1" ]; then
  rm -rf "$WORK/gen" "$WORK/obj" "$WORK/bin"
fi
mkdir -p "$WORK/gen" "$WORK/obj" "$WORK/bin" "$OUT"
cd "$SRC" || { echo "FATAL: cannot cd to $SRC"; exit 1; }

# The makefile exports CC=$(CCPREFIX)gcc internally; command-line vars win, so
# we pass CC/CXX/LD explicitly on the make command line (export alone would be
# overridden).  TARGETSOURCES drags the harness in as an ordinary C source so
# it is compiled with the engine's own flags.
trap 'rm -f "$SRC/harness_fuzz.c"' EXIT

echo "[1/4] Copy harness into source tree for make-driven compilation"
cp -f "$HARNESS" "$SRC/harness_fuzz.c"

echo "[2/4] make BOARD=LINUX (afl-clang-fast, ASAN+UBSAN) objects -> $WORK/obj"
# espruino main binary link step is EXPECTED to fail below because main.o and
# the harness both define STACK_BASE (duplicate symbol); the object files are
# all produced before link is attempted, which is all we need here.
set +e
make -j"$(nproc)" V=1 BOARD=LINUX PYTHON=python3 \
    CC="$CC" CXX="$CXX" LD="$LD" \
    GENDIR="$WORK/gen" OBJDIR="$WORK/obj" BINDIR="$WORK/bin" \
    TARGETSOURCES=harness_fuzz.c \
    USE_TENSORFLOW=0 \
    > "$WORK/make.log" 2>&1
MAKE_RC=$?
set -e
echo "    (make rc=$MAKE_RC; non-zero is expected if it is only the espruino"
echo "     main-binary link tripping on the duplicate STACK_BASE symbol)"

# Sanity: did the engine + harness objects actually get produced?
# NOTE: with an absolute GENDIR the generated jswrapper/jspininfo objects land
# under $WORK/obj/work/gen/, so we locate objects by basename, not fixed path.
MISSING=0
for name in jsparse.o jslex.o jsvar.o jswrapper.o jspininfo.o jshardware.o harness_fuzz.o; do
  if ! find "$WORK/obj" -name "$name" | grep -q .; then
    echo "    MISSING OBJECT: $name under $WORK/obj"
    MISSING=1
  fi
done
if [ "$MISSING" -ne 0 ]; then
  echo "==> make did not produce all required objects. Last 120 log lines:"
  tail -120 "$WORK/make.log"
  exit 1
fi
N_OBJ=$(find "$WORK/obj" -name '*.o' ! -name 'main.o' | wc -l)
echo "    all core objects present ($N_OBJ objects, main.o excluded)"

echo "[3/4] Link fuzz target with libAFLDriver"
OBJS=$(find "$WORK/obj" -name '*.o' ! -name 'main.o' | sort)
# shellcheck disable=SC2086
"$CXX" $CFLAGS $OBJS "$LIB_FUZZING_ENGINE" \
    -lpthread -lstdc++ -lm \
    -o "$FUZZER"
echo "    linked: $FUZZER"

echo "[4/4] Quick smoke run (single input via libAFLDriver stdin)"
SMOKE_OUT=$(printf "console.log('AFL-OK');\n" | timeout 30 "$FUZZER" 2>&1)
SMOKE_RC=$?
echo "$SMOKE_OUT" | head -5
if [ "$SMOKE_RC" -ne 0 ]; then
  echo "WARNING: smoke run exited rc=$SMOKE_RC (see output above)"
fi

ls -la "$OUT"
echo "DONE"
