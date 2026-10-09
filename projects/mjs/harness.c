/*
 * VulnPilot fuzz harness -- mjs (cesanta/mjs), restricted JS engine.
 *
 * Target (rank 1): mjs_exec
 *   mjs_err_t mjs_exec(struct mjs *mjs, const char *src, mjs_val_t *res);
 *   mjs/src/mjs_exec.c:1056  (decl mjs/src/mjs_exec_public.h:16)
 *   qual type (clang AST): mjs_err_t (struct mjs *, const char *, mjs_val_t *)
 *
 * Coverage reached from this single entry point:
 *   mjs_exec -> mjs_exec_internal -> mjs_parse   (tokenizer + recursive-descent
 *                                                  parser + bytecode emitter)
 *                               -> mjs_execute   (bytecode interpreter loop)
 *   plus every builtin reachable from JS source, including JSON.parse ->
 *   mjs_json_parse and the FFI signature parser.
 *
 * Build (Environment Agent): the amalgamated single translation unit
 *   <repo_root>/mjs.c + <repo_root>/mjs.h must be compiled with
 *     clang -DMJS_EXPOSE_PRIVATE -DCS_ENABLE_STDIO -DMJS_ENABLE_DEBUG \
 *           -I<repo_root> -std=c99 -g -fsanitize=address,fuzzer \
 *           harness.c mjs.c -o fuzz_mjs_exec -lm -ldl
 *   This harness itself only touches the public API declared in mjs.h, so
 *   -DMJS_EXPOSE_PRIVATE is not required for harness.c -- but it is required
 *   for mjs.c if a *private* entry (mjs_json_parse / mjs_parse) is ever added,
 *   and keeping the two TU flags identical avoids surprises.
 *
 * ---------------------------------------------------------------------------
 * Harness-construction notes discovered while writing this file (worth knowing
 * for anyone extending it):
 *
 *  1. mjs_exec() is a NUL-terminated-string API (no length parameter), so the
 *     fuzzer bytes are copied into a size+1 heap buffer and terminated. The
 *     copy is freed immediately after the call: mjs_exec copies everything it
 *     still needs (bytecode plus string literals) into mjs->bcode_gen during
 *     parsing, which is exactly what upstream mjs_exec_file() relies on when it
 *     does `free(source_code)` after mjs_exec_internal().
 *
 *  2. MJS_UNDEFINED is NOT usable from the amalgamated public header. mjs.h
 *     defines `#define MJS_UNDEFINED MJS_TAG_UNDEFINED` (and MJS_NULL likewise)
 *     but MJS_TAG_UNDEFINED / MJS_TAG_NULL only exist in the *private*
 *     mjs/src/mjs_core.h (mirrored at mjs.c:3068 / mjs.c:3080). A harness that
 *     includes just "mjs.h" therefore fails to compile with
 *     "use of undeclared identifier 'MJS_TAG_UNDEFINED'".
 *     Fix: use the declared-in-mjs.h helper mjs_mk_undefined() (mjs.c:13521)
 *     instead of the macro. This is done below.
 *
 *  3. A fresh engine per iteration is deliberate. mjs_exec permanently appends
 *     to mjs->bcode_gen and mjs->bcode_parts on every call (mjs_bcode_part_add,
 *     mjs/src/mjs_bcode.c:91) and bytecode parts are never reclaimed, so reusing
 *     one engine across iterations grows memory without bound and eventually
 *     turns into a spurious OOM rather than a real finding. mjs_create() /
 *     mjs_destroy() is cheap (calloc + a few arenas + builtin table); no file,
 *     database or network setup is involved, so there is no expensive global
 *     state to hoist into LLVMFuzzerInitialize.
 *
 *  4. mjs_exec() uses the internal path name "<stdin>", which does not end in
 *     ".js", so the MJS_GENERATE_JSC && CS_MMAP branch inside mjs_exec_internal
 *     is not taken and the harness performs no disk I/O.
 * ---------------------------------------------------------------------------
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "mjs.h"

/*
 * Fuzz entry points must have C linkage so libFuzzer / AFL++ can find them.
 * This harness is a C translation unit (the target is C) and plain `extern "C"`
 * is not valid C syntax, so use the portable guard below: it expands to the
 * literal `extern "C"` when the file is compiled as C++ and to nothing in C
 * (where C linkage is already the only linkage).
 */
#ifdef __cplusplus
#define MJS_FUZZ_EXTERN extern "C"
#else
#define MJS_FUZZ_EXTERN
#endif

/*
 * mjs.h does not re-export the common/ logging helpers, but mjs.c does define
 * them (enum cs_log_level at mjs.c:1606, cs_log_set_level at mjs.c:4779; the
 * default threshold is LL_ERROR unless CS_ENABLE_DEBUG is set).
 *
 * The JSON path logs with LOG(LL_ERROR, ...) for malformed input
 * (mjs_json.c:385, mjs_json.c:402), i.e. every such fuzz iteration would print
 * to stderr. The enum below is redeclared verbatim so the process-wide level
 * can be dropped to LL_NONE once, in LLVMFuzzerInitialize(), keeping libFuzzer
 * throughput up. Values are copied exactly from mjs.c:1606-1616.
 */
enum cs_log_level {
  LL_NONE = -1,
  LL_ERROR = 0,
  LL_WARN = 1,
  LL_INFO = 2,
  LL_DEBUG = 3,
  LL_VERBOSE_DEBUG = 4
};
void cs_log_set_level(enum cs_log_level level);

/* Idempotent global setup; also invoked from the entry point so the harness
 * stays correct under drivers that do not call LLVMFuzzerInitialize (a bare
 * AFL++ main, or a hand-written smoke-test driver). */
static void mjs_harness_init(void) {
  static int done = 0;
  if (done) return;
  done = 1;
  cs_log_set_level(LL_NONE);
}

/*
 * One-time global setup. There is no expensive engine-side state to build here
 * (see note 3 above), so this only silences the engine's logging and then
 * proves the engine can be brought up at all -- fail fast instead of reporting
 * an unhelpful per-iteration crash if mjs_create() is broken in the build.
 */
MJS_FUZZ_EXTERN int LLVMFuzzerInitialize(int *argc, char ***argv) {
  struct mjs *probe;

  (void) argc;
  (void) argv;

  mjs_harness_init();

  probe = mjs_create();
  if (probe == NULL) return -1;
  mjs_destroy(probe);

  return 0;
}

/*
 * Fuzz entry point. libFuzzer and AFL++ both call this once per input.
 *
 * The harness does no per-input parsing of its own: the bytes are forwarded
 * verbatim (only NUL-terminated, which the target API mandates) to mjs_exec.
 */
MJS_FUZZ_EXTERN int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char *src;
  struct mjs *mjs;
  mjs_val_t res;

  mjs_harness_init();

  /* mjs_exec() on an empty program is legal, but there is nothing to explore in
   * a zero-length input; skip it so the corpus cannot stall on size == 0. */
  if (data == NULL || size == 0) return 0;

  /* mjs_exec() takes a NUL-terminated string: build a size+1 copy. */
  src = (char *) malloc(size + 1);
  if (src == NULL) return 0;
  memcpy(src, data, size);
  src[size] = '\0';

  mjs = mjs_create();
  if (mjs != NULL) {
    /* See note 2: MJS_UNDEFINED is not visible from mjs.h; use mjs_mk_undefined().
     * mjs_exec always writes *res, so the initial value is only defensive. */
    res = mjs_mk_undefined();

    /* THE CALL UNDER TEST: parse + execute the attacker-controlled script. */
    mjs_exec(mjs, src, &res);

    /* mjs_exec() invalidates `res` on return; it is intentionally not inspected
     * here -- the value is not part of the fuzzing oracle. */
    mjs_destroy(mjs);
  }

  free(src);
  return 0;
}
