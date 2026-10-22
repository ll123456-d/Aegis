#!/bin/bash
# =============================================================================
# oss-fuzz-build.sh  --  Berry scripting language (berry-lang/berry)
#
# Backend : AFL++ 4.34a (afl-clang-fast / afl-clang-fast++ + libAFLDriver.a)
# Sanit.  : ASAN + UBSAN (AFL_USE_ASAN=1, AFL_USE_UBSAN=1)
# Target  : LLVMFuzzerTestOneInput  (harness.c, rank-1 entry point be_loadbuffer)
#
# Layout used when this script is executed inside gcr.io/oss-fuzz-base/base-builder:
#   $SRC            = /src          -> the Berry source tree (mounted project workspace)
#   /src/aflplusplus= AFL++ 4.34a   -> nested mount of the host toolchain
#                     (the project is mounted on /src, so the image's own
#                      /src/aflplusplus is shadowed; it is re-mounted explicitly)
#   $OUT            = /out          -> fuzz binaries are written here
#   $WORK           = /work         -> object files / temporary build artifacts
#   /harness        = task workspace containing harness.c (fallback location)
#
# Run as:  docker run --rm \
#            -v <project_ws>:/src \
#            -v /root/aegis-runtime/aflplusplus:/src/aflplusplus \
#            -v <task_ws>:/harness \
#            -v <task_ws>/build/out:/out \
#            gcr.io/oss-fuzz-base/base-builder:latest \
#            /bin/bash /harness/oss-fuzz-build.sh
# =============================================================================

set -u
set -o pipefail

log() { echo "[oss-fuzz-build] $*"; }

# ----------------------------------------------------------------------------
# 0. Environment (AFL++ toolchain, sanitizers, driver)
# ----------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# The AFL++ driver provides main() and the persistent-mode loop.
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# AFL++ must not try to build its own LLVM passes from a stale path
export AFL_QUIET=1
export AFL_NO_UI=1

SRC="${SRC:-/src}"
OUT="${OUT:-/out}"
WORK="${WORK:-/work}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

mkdir -p "$OUT" "$WORK/obj"
OUT="$(cd "$OUT" && pwd)"
WORK="$(cd "$WORK" && pwd)"

log "CC=$CC"
log "CFLAGS=$CFLAGS"
log "LIB_FUZZING_ENGINE=$LIB_FUZZING_ENGINE"
log "SRC=$SRC  OUT=$OUT  WORK=$WORK"

# ----------------------------------------------------------------------------
# 1. Sanity check on the toolchain (fail fast with a clear message)
# ----------------------------------------------------------------------------
for tool in "$CC" "$CXX" "$AFL_PATH/afl-fuzz" "$LIB_FUZZING_ENGINE"; do
    if [ ! -e "$tool" ]; then
        log "FATAL: required toolchain component missing: $tool"
        exit 1
    fi
done
"$AFL_PATH/afl-fuzz" --version || true

# ----------------------------------------------------------------------------
# 2. Locate the fuzz harness (harness.c)
#
#    Precedence: the copy shipped next to this script / the /harness mount is
#    authoritative (it is the artifact the Harness Agent produced); a copy that
#    already sits in $SRC is used as a fallback so the build stays self
#    contained if only the project tree is mounted.
# ----------------------------------------------------------------------------
HARNESS_SRC=""
for cand in "$SCRIPT_DIR/harness.c" "/harness/harness.c" "$SRC/harness.c" "$WORK/harness.c"; do
    if [ -f "$cand" ]; then
        HARNESS_SRC="$cand"
        break
    fi
done
if [ -z "$HARNESS_SRC" ]; then
    log "FATAL: harness.c not found (looked in $SCRIPT_DIR, /harness, $SRC, $WORK)"
    exit 1
fi

HARNESS="$SRC/harness.c"
if [ "$HARNESS_SRC" != "$HARNESS" ]; then
    log "installing harness: $HARNESS_SRC -> $HARNESS"
    cp "$HARNESS_SRC" "$HARNESS"
fi

# ----------------------------------------------------------------------------
# 3. Generate the coc headers (generate/)
#
#    src/be_string.h      includes ../generate/be_const_strtab.h
#    src/be_byteslib.h    includes ../generate/be_const_bytes.h
#    ... plus ~20 be_fixed_*.h precompiled-object tables.
#    These are NOT checked into git; they are produced by tools/coc/coc.
#    The step is skipped when the headers are already present.
# ----------------------------------------------------------------------------
if [ ! -f "$SRC/generate/be_const_strtab.h" ]; then
    log "generating coc headers (generate/ missing)"
    # coc writes its output with plain relative paths ('generate/be_fixed_*.h'),
    # so the output directory MUST exist first -- otherwise it dies with
    # FileNotFoundError.  The project Makefile creates it via the $(GENERATE)
    # target and CMakeLists.txt via file(MAKE_DIRECTORY generate).
    mkdir -p "$SRC/generate"
    ( cd "$SRC" && python3 tools/coc/coc -o generate src -c default/berry_conf.h )
fi
if [ ! -f "$SRC/generate/be_const_strtab.h" ]; then
    log "FATAL: generate/be_const_strtab.h still missing after coc step"
    exit 1
fi

INCS="-I$SRC/src -I$SRC/default -I$SRC/generate"

# ----------------------------------------------------------------------------
# 4. Compile the Berry library
#
#    The whole static library is needed: be_loadbuffer() pulls in
#    be_lexer / be_parser / be_code, which in turn pull in be_string / be_gc /
#    be_mem / be_class / be_vm.  Partial linkage will not resolve.
#
#    default/berry.c holds main() for the standalone interpreter and is
#    therefore excluded; default/be_port.c (os_* shims) and
#    default/be_modtab.c (native module table) are required.
# ----------------------------------------------------------------------------
LIB_SRCS="$(ls "$SRC"/src/*.c) $SRC/default/be_port.c $SRC/default/be_modtab.c"

OBJS=""
for f in $LIB_SRCS; do
    base="$(basename "$f" .c)"
    o="$WORK/obj/$base.o"
    log "compile $base.c"
    if ! $CC $CFLAGS $INCS -c "$f" -o "$o"; then
        log "FATAL: failed to compile $f"
        exit 1
    fi
    OBJS="$OBJS $o"
done

# ----------------------------------------------------------------------------
# 5. Compile + link the fuzz target
#
#    libAFLDriver.a supplies main(); it drives LLVMFuzzerInitialize() once and
#    then calls LLVMFuzzerTestOneInput() in AFL++ persistent mode.
# ----------------------------------------------------------------------------
log "compile harness.c"
if ! $CC $CFLAGS $INCS -c "$HARNESS" -o "$WORK/obj/harness.o"; then
    log "FATAL: failed to compile harness.c"
    exit 1
fi

log "link $OUT/fuzzer"
if ! $CC $CFLAGS "$WORK/obj/harness.o" $OBJS $LIB_FUZZING_ENGINE -lm -o "$OUT/fuzzer"; then
    log "FATAL: link failed"
    exit 1
fi

# Descriptive alias (same inode, zero extra disk cost).
ln -f "$OUT/fuzzer" "$OUT/berry_fuzzer" 2>/dev/null || cp "$OUT/fuzzer" "$OUT/berry_fuzzer"

# ----------------------------------------------------------------------------
# 6. Verify the artifact
# ----------------------------------------------------------------------------
if [ ! -x "$OUT/fuzzer" ]; then
    log "FATAL: $OUT/fuzzer was not produced"
    exit 1
fi

log "binary info:"
ls -l "$OUT/fuzzer"
file "$OUT/fuzzer" 2>/dev/null || true
if command -v nm >/dev/null 2>&1; then
    nm -C "$OUT/fuzzer" 2>/dev/null | grep -E "LLVMFuzzerTestOneInput|__afl_" | head -10 || true
fi

# Smoke test: run one iteration with a trivial seed (AFL driver accepts files).
SEED="$WORK/smoke_seed"
printf 'print("hello")\n' > "$SEED"
ASAN_OPTIONS=detect_leaks=0 "$OUT/fuzzer" "$SEED" >"$WORK/smoke.log" 2>&1
rc=$?
log "smoke test exit code: $rc"
head -20 "$WORK/smoke.log" || true

log "BUILD OK -> $OUT/fuzzer"
exit 0
