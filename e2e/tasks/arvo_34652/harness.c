/*
 * FuzzAgent fuzz harness — mruby_fuzzer
 * task_id    : vigile2e_arvo_34652  (ARVO 34652)
 * upstream   : mruby/oss-fuzz/mruby_fuzzer.c
 * build      : $CC -c $CFLAGS -Iinclude oss-fuzz/mruby_fuzzer.c \
 *              $CXX $CXXFLAGS mruby_fuzzer.o $LIB_FUZZING_ENGINE -lm \
 *                   build/host/lib/libmruby.a -o $OUT/mruby_fuzzer
 *
 * Target (rank-1): LLVMFuzzerTestOneInput -- the mruby_fuzzer entry point designated by the E2E benchmark.
 * attack surface: the entire untrusted byte sequence is treated as Ruby source code, going through
 *   mrb_open() → mrb_load_string() → mrb_load_string_cxt()
 *   → mrb_load_nstring_cxt() → mrb_load_exec()
 *   → mrb_parse_nstring() [lexing/parsing] → mrb_generate_code() [AST→bytecode]
 *   → mrb_top_run()/mrb_vm_exec() [bytecode VM execution] → mrb_close()
 * The full chain leading to the ground-truth crash point (the sprintf path
 * mrb_format_float heap out-of-bounds write, PoC: "%=%f=%1E-127")'s only top-level entry point.
 *
 * Differences from the upstream harness (only harness-layer defects are fixed; the target call path/semantics are not changed):
 *   1) Upstream line 10 memcpy without NULL check on malloc (line 11) → check added.
 *   2) Upstream line 13 does not check the return value of mrb_open() -> check added.
 *   3) As suggested by include/mruby/compile.h:190-196, use
 *      Wrap mrb_load_string with mrb_gc_arena_save/restore to avoid the load family
 *      The function leaks one RProc per round (turns fuzzing into memory exhaustion on long runs).
 *   4) Add const to the entry signature (libFuzzer convention), and provide it under an __cplusplus guard
 *      extern "C" linkage, so this file builds correctly with either a C or C++ compiler.
 * Call order strictly matches upstream: mrb_open → mrb_load_string → mrb_close.
 * Note: bytecode must actually be "executed" (mrbc_context->no_exec must not be set), because the target
 * The bug occurs when mrb_f_sprintf is called at VM runtime; pure codegen cannot trigger it.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <mruby.h>
#include <mruby/compile.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * LLVMFuzzerInitialize — one-time global initialization.
 * mruby requires no cross-round global state whatsoever: standard library registration, GC, and symbol table are all per-round
 * Completed inside mrb_open() (src/state.c:73). Left empty here; only the entry point is kept to conform to
 * libFuzzer / AFL++ convention (expensive per-input initialization must never be placed in
 * Places other than LLVMFuzzerTestOneInput).
 */
int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  return 0;
}

/*
 * LLVMFuzzerTestOneInput —— treats the fuzz bytes as Ruby source code, compiles and executes them.
 * Each round creates/destroys mrb_state on its own, ensuring no residual state between rounds (exceptions, GC arena,
 * symbol table pollution will not leak across rounds), this is the established design of the upstream harness.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* Empty input is meaningless to mrb_load_string: return directly, avoiding 0-length noise.
   * (upstream uses size < 1, equivalent form.) */
  if (size == 0) {
    return 0;
  }

  /* mrb_load_string() requires a NUL-terminated C string, whereas libFuzzer's data
   * Without a terminator, so make a copy and append '\0'.
   * Upstream does not check the malloc return value here — already patched (see mruby_proto_fuzzer.cpp:21-23
   * 's `if (!code) return 0;`). */
  char *code = (char *)malloc(size + 1);
  if (code == NULL) {
    return 0;
  }
  memcpy(code, data, size);
  code[size] = '\0';

  mrb_state *mrb = mrb_open();
  if (mrb == NULL) { /* upstream does not check this return value */
    free(code);
    return 0;
  }

  /* See include/mruby/compile.h:190-196: the load family of functions leaks an RProc,
   * Can be avoided by save/restore of the GC arena before and after the call (does not change compile/execution semantics). */
  int ai = mrb_gc_arena_save(mrb);
  (void)mrb_load_string(mrb, code);
  mrb_gc_arena_restore(mrb, ai);

  mrb_close(mrb);
  free(code);
  return 0;
}

#ifdef __cplusplus
} /* extern "C" */
#endif
