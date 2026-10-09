#!/bin/bash -u
# =============================================================================
# VulnPilot oss-fuzz-build.sh  --  cesanta/mjs (restricted JavaScript engine)
# =============================================================================
# Backend : AFL++ 4.34a  (afl-clang-fast / afl-clang-fast++ + libAFLDriver.a)
# Sanit.  : ASAN + UBSAN (halt-on-error, VERBOSE reporting)
#
# The project ships a pre-amalgamated single translation unit at the source
# root: <root>/mjs.c (424 KB) + <root>/mjs.h.  That is the integration route we
# use -- no autotools/cmake step is required.
#
# Upstream build flags (from mjs/Makefile):
#     -DMJS_MAIN -DMJS_EXPOSE_PRIVATE -DCS_ENABLE_STDIO -DMJS_ENABLE_DEBUG
#           -std=c99 -Wall -Wextra -pedantic -g   plus -lm -ldl
# MJS_MAIN is deliberately DROPPED here: it would emit the engine's own
# main() and collide with the main() provided by libAFLDriver.a.
# MJS_EXPOSE_PRIVATE is KEPT: it de-staticises the MJS_PRIVATE functions
# (mjs_parse, mjs_json_parse, ...) reachable from the extra harnesses.
#
# -----------------------------------------------------------------------------
# RUN REQUIREMENTS FOR THE FUZZ AGENT  (AFL++ 4.34a checks these and ABORTS
# the campaign if they are missing -- src/afl-fuzz-init.c:check_asan_opts())
# -----------------------------------------------------------------------------
#   afl-fuzz          : /src/aflplusplus/afl-fuzz      (version-matched 4.34a)
#   ASAN_OPTIONS      : abort_on_error=1:symbolize=0:detect_leaks=0
#   UBSAN_OPTIONS     : halt_on_error=1:print_stacktrace=1
#   Recommended       : AFL_SKIP_CPUFREQ=1 AFL_NO_UI=1
#                       AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
#   MANDATORY timeout : mjs_execute() has NO instruction budget.  The
#                       interpreter spins forever on inputs like
#                       `while(1){}` -- a 50s campaign already produced 8
#                       saved hangs.  Always run with a per-exec timeout
#                       (afl-fuzz -t 5000 -m none, plus an outer wall-clock
#                       limit).  Hangs are an availability finding, not a
#                       memory-safety crash; expect them and de-duplicate.
# =============================================================================

set -o pipefail

# -----------------------------------------------------------------------------
# 1. Toolchain: force the AFL++ 4.34a bundled compiler wrappers.
#    This block matches the VulnPilot AFL++ contract so the Fuzz Agent can run
#    the produced binaries with the version-matched driver.
# -----------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# CRITICAL (diagnostics): by default afl-cc turns on AFL_USE_UBSAN by injecting
#   -fsanitize-trap=undefined
# (src/afl-cc.c:2005).  A trap is a bare `ud2` -> SIGILL with NO diagnostic at
# all, which makes every UB finding untriageable.  AFL_UBSAN_VERBOSE switches
# that injection to
#   -fno-sanitize-recover=undefined
# (src/afl-cc.c:2001) which keeps the exact same halt-on-error semantics but
# PRINTS "runtime error: ..." plus a stack trace before aborting (SIGABRT).
# Sanitizer semantics are unchanged; only the reporting path differs.
export AFL_UBSAN_VERBOSE=1

# The AFL driver supplies main(); it must NOT be the libFuzzer engine.
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# Values required by afl-fuzz's ASAN preflight check.  Without
# abort_on_error=1 AND symbolize=0, afl-fuzz refuses to start with
# "Custom ASAN_OPTIONS set without ... - please fix!".
export ASAN_OPTIONS="abort_on_error=1:symbolize=0:detect_leaks=0"
export UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"

echo "=== toolchain ==================================================="
"$CC" --version | head -2
echo "CC              = $CC"
echo "ENGINE          = $LIB_FUZZING_ENGINE"
echo "CFLAGS          = $CFLAGS"
echo "SRC             = ${SRC:-/src}"
echo "OUT             = ${OUT:-/out}"
echo "WORK            = ${WORK:-/work}"
echo "================================================================="

# -----------------------------------------------------------------------------
# 2. Locate the source root (dir containing the amalgamated mjs.c + mjs.h).
# -----------------------------------------------------------------------------
SRC="${SRC:-/src}"
OUT="${OUT:-/out}"
WORK="${WORK:-/work}"
mkdir -p "$OUT" "$WORK"

ROOT=""
for d in "$SRC" "$SRC"/*; do
  d="${d%/}"
  if [ -f "$d/mjs.c" ] && [ -f "$d/mjs.h" ]; then ROOT="$d"; break; fi
done
if [ -z "$ROOT" ]; then
  echo "FATAL: could not find amalgamated mjs.c + mjs.h under $SRC" >&2
  ls -la "$SRC" >&2 || true
  exit 1
fi
echo "ROOT            = $ROOT"

# -----------------------------------------------------------------------------
# 3. Locate the fuzz harness written by the Harness Agent.
# -----------------------------------------------------------------------------
HARNESS=""
for cand in "$HARNESS_DIR/harness.c" "$SRC/harness.c" "$ROOT/harness.c" \
            "$WORK/harness.c" ./harness.c; do
  if [ -f "$cand" ]; then HARNESS="$cand"; break; fi
done
if [ -z "$HARNESS" ]; then
  echo "FATAL: could not find harness.c (looked in ${HARNESS_DIR:-/harness}, $SRC, $ROOT, $WORK)" >&2
  exit 1
fi
echo "HARNESS         = $HARNESS"

# -----------------------------------------------------------------------------
# 4. Common compile flags.
# -----------------------------------------------------------------------------
#  -DMJS_EXPOSE_PRIVATE : de-static makes the MJS_PRIVATE entries usable
#  -DCS_ENABLE_STDIO    : keep the engine's stdio-based paths compiled in
#  -std=c99             : upstream's declared dialect (mjs is C99 NaN-boxed)
#  -I$ROOT              : mjs.h
#  NOTE: -DMJS_ENABLE_DEBUG is NOT set: it turns on verbose logging which
#  destroys fuzzing throughput (the harness forces LL_NONE anyway).
#  NOTE: -O1 comes from the OSS-Fuzz $CFLAGS and is honoured -- afl-cc only
#  injects its own -O3 when no -O flag was supplied by the user
#  (src/afl-cc.c:2687), so the sanitizer-friendly -O1 is preserved.
MJS_DEFS="-DMJS_EXPOSE_PRIVATE -DCS_ENABLE_STDIO"
MJS_INCS="-I$ROOT"
MJS_LIBS="-lm -ldl"
CSTD="-std=c99"

# mjs.c contains latent C99 implicit-declaration / int-conversion noise (strdup
# at mjs.c:4719); silence it without changing semantics.
NOISE="-Wno-implicit-function-declaration -Wno-int-conversion -Wno-comment"

# -----------------------------------------------------------------------------
# 5. Build the engine object once and reuse it for every harness.
# -----------------------------------------------------------------------------
echo "--- compiling engine: mjs.c ---"
# shellcheck disable=SC2086
$CC $CFLAGS $NOISE $CSTD $MJS_DEFS $MJS_INCS -c "$ROOT/mjs.c" -o "$WORK/mjs.o"
if [ ! -f "$WORK/mjs.o" ]; then echo "FATAL: mjs.c failed to compile" >&2; exit 1; fi

# -----------------------------------------------------------------------------
# 6. Helper: build one fuzz target  <harness.c> -> $OUT/<name>
# -----------------------------------------------------------------------------
build_target() {
  local name="$1" src="$2"
  echo "--- building $name  (from $src) ---"
  # shellcheck disable=SC2086
  $CC $CFLAGS $NOISE $CSTD $MJS_DEFS $MJS_INCS "$src" "$WORK/mjs.o" \
      "$LIB_FUZZING_ENGINE" $MJS_LIBS -o "$OUT/$name"
  if [ ! -x "$OUT/$name" ]; then echo "FATAL: target $name failed to link" >&2; exit 1; fi
  echo "    -> $OUT/$name"
}

# -----------------------------------------------------------------------------
# 7. Primary target (rank 1): mjs_exec -- the public API that parses AND
#    executes untrusted JavaScript.  Harness provided by the Harness Agent.
# -----------------------------------------------------------------------------
build_target fuzz_mjs_exec "$HARNESS"

# -----------------------------------------------------------------------------
# 8. Extra targets for the remaining ranked entry points.  These live only in
#    $WORK -- the project source tree is never modified.
#    mjs_parse and mjs_json_parse are MJS_PRIVATE, hence -DMJS_EXPOSE_PRIVATE.
# -----------------------------------------------------------------------------

# --- rank 3: mjs_parse (tokenizer + recursive-descent parser + emitter) -----
cat > "$WORK/harness_parse.c" <<'EOF'
/* mjs_parse(const char *path, const char *buf, struct mjs *mjs)  [MJS_PRIVATE] */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "mjs.h"

/* MJS_PRIVATE -> declared static unless the TU is built with
 * -DMJS_EXPOSE_PRIVATE; re-declare with default visibility. */
extern mjs_err_t mjs_parse(const char *path, const char *buf, struct mjs *mjs);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char *buf;
  struct mjs *mjs;
  if (data == NULL || size == 0) return 0;
  buf = (char *) malloc(size + 1);
  if (buf == NULL) return 0;
  memcpy(buf, data, size);
  buf[size] = '\0';
  mjs = mjs_create();
  if (mjs != NULL) {
    /* path must be non-NULL: mjs_parse does strlen(path)+1 unconditionally.
     * It must not end in ".js" or the mmap/.jsc branch is taken -> disk I/O. */
    mjs_parse("<fuzz>", buf, mjs);
    mjs_destroy(mjs);
  }
  free(buf);
  return 0;
}
EOF
build_target fuzz_mjs_parse "$WORK/harness_parse.c"

# --- rank 2: mjs_json_parse (length-aware, binary-safe JSON parser) ---------
cat > "$WORK/harness_json.c" <<'EOF'
/* mjs_json_parse(struct mjs *mjs, const char *str, size_t len, mjs_val_t *res) */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "mjs.h"

/* MJS_PRIVATE -> needs -DMJS_EXPOSE_PRIVATE on the engine TU. */
extern mjs_err_t mjs_json_parse(struct mjs *mjs, const char *str, size_t len,
                                mjs_val_t *res);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  struct mjs *mjs;
  mjs_val_t res;
  if (data == NULL || size == 0) return 0;
  mjs = mjs_create();
  if (mjs != NULL) {
    res = mjs_mk_undefined();
    /* length-aware: no NUL termination required. */
    mjs_json_parse(mjs, (const char *) data, size, &res);
    mjs_destroy(mjs);
  }
  return 0;
}
EOF
build_target fuzz_mjs_json_parse "$WORK/harness_json.c"

# --- rank 4: cs_varint_decode (self-contained LEB128 decoder) ---------------
cat > "$WORK/harness_varint.c" <<'EOF'
/* bool cs_varint_decode(const uint8_t *buf, size_t buf_size, uint64_t *num,
 *                       size_t *llen);   [public, common/cs_varint.h]        */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

extern int cs_varint_decode(const uint8_t *buf, size_t buf_size, uint64_t *num,
                            size_t *llen);
/* Also drive the unchecked variant as the interpreter does. */
extern int cs_varint_decode_unsafe(const uint8_t *buf, size_t *llen);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  uint64_t num = 0;
  size_t llen = 0;
  if (data == NULL || size == 0) return 0;
  cs_varint_decode(data, size, &num, &llen);
  { size_t llen2 = 0; cs_varint_decode_unsafe(data, &llen2); }
  return 0;
}
EOF
build_target fuzz_cs_varint "$WORK/harness_varint.c"

# -----------------------------------------------------------------------------
# 9. Seed corpora.
#    The upstream .js fixtures under mjs/tests/ are the only in-tree corpus and
#    are the natural seed for a JS-source-consuming target.  Bounded loop seeds
#    are added; UNBOUNDED loop seeds are deliberately NOT added because
#    mjs_execute() has no instruction budget and would hang the campaign.
# -----------------------------------------------------------------------------
SEEDS="$WORK/seeds"
mkdir -p "$SEEDS"
if [ -d "$ROOT/mjs/tests" ]; then
  cp "$ROOT"/mjs/tests/*.js "$SEEDS/" 2>/dev/null || true
fi
# NOTE: module2.js / test_5.js / test_11.js trip PRE-EXISTING UBSAN checks in
# mjs.c (see build_report.json).  They are kept: the same UB is reachable from
# almost any arithmetic / JSON.stringify input, so removing the seeds would not
# avoid it, and they are still valid coverage guidance.

# A JSON seed so the JSON.parse path (mjs_json_parse) is reached.
printf 'JSON.parse("[1,2,{\\"a\\":3,\\"b\\":[true,false,null]}]")' > "$SEEDS/seed_json_parse.js"
printf 'JSON.stringify({a:1,b:[1,2,3],c:"str"})'                    > "$SEEDS/seed_json_stringify.js"
# A bounded loop / arithmetic seed (bounded on purpose -- no interpreter hang).
printf 'var i=0,s=0;for(i=0;i<10;i++){s+=i*2;}s;'                  > "$SEEDS/seed_loop_bounded.js"
printf 'var o={};o.a=1;o.b=[1,"x",null];o.c={d:2};o;'              > "$SEEDS/seed_object.js"
printf 'function f(a,b){return a+b;}f(1,2);'                       > "$SEEDS/seed_function.js"
printf '((((((((((1))))))))))'                                     > "$SEEDS/seed_nested_parens.js"
printf '[[[[[[[[[[1]]]]]]]]]]'                                     > "$SEEDS/seed_nested_array.js"

if command -v zip >/dev/null 2>&1; then
  ( cd "$SEEDS" && zip -q -r "$OUT/fuzz_mjs_exec_seed_corpus.zip" . )
  cp "$OUT/fuzz_mjs_exec_seed_corpus.zip" "$OUT/fuzz_mjs_parse_seed_corpus.zip"
  cp "$OUT/fuzz_mjs_exec_seed_corpus.zip" "$OUT/fuzz_mjs_json_parse_seed_corpus.zip"
  printf '\x00\x01\x02\x7f\x80\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01' \
    > "$SEEDS/seed_varint.bin"
  ( cd "$SEEDS" && zip -q "$OUT/fuzz_cs_varint_seed_corpus.zip" seed_varint.bin )
  echo "    -> seed corpora written to $OUT/*_seed_corpus.zip"
else
  echo "    NOTE: 'zip' not available; seeds left in $SEEDS"
fi
# Also expose the raw seed dir for pipelines that consume a directory.
mkdir -p "$OUT/seeds"
cp -a "$SEEDS/." "$OUT/seeds/" 2>/dev/null || true

echo "=== build complete =============================================="
ls -la "$OUT"
