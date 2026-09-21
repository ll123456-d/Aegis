/*
 * <system> fuzz harness for mruby (https://github.com/mruby/mruby)
 *
 * Target : mrb_load_detect_file_cxt() -- auto format detection load entry point
 * File   : mrbgems/mruby-compiler/src/mruby_compat.c:508
 *          declared in include/mruby/compile.h:178
 *
 * Why this target was chosen:
 *   mrb_load_detect_file_cxt reads the entire FILE* then auto-dispatches based on the 'RITE' magic:
 *     - first 4 bytes == "RITE" -> mrb_load_irep_buf_cxt (RITE bytecode deserialization + VM execution)
 *     - otherwise            -> mrb_load_nstring_cxt (Ruby source parsing + compilation + execution)
 *   one chain covers both bytecode deserialization (src/load.c memcpy risk surface) and Ruby source
 *   The Prism parser (prism.c, ~22k lines) has two attack surfaces, and the format detection logic itself
 *   (memcmp magic + read_file_content stream read) is an additional attack surface.
 *
 *   existing oss-fuzz/ harnesses (mruby_read_irep_fuzzer / mruby_parse_nstring_fuzzer
 *   - / mruby_load_nstring_fuzzer / mruby_irep_fuzzer / mruby_fuzzer) do not directly
 *   covers this entry point; it is the incremental target.
 *
 * Resource management:
 *   - fmemopen() wraps the fuzz buffer as an in-memory FILE*, fclose() at the end.
 *   - mrb_ccontext *c created with mrb_ccontext_new() and capture_errors=TRUE,
 *     suppresses parsing errors being printed to stderr; ends with mrb_ccontext_free().
 *   - mrb_open()/mrb_close() every round; no mrb_state reuse across rounds.
 */

#define _GNU_SOURCE   /* fmemopen() requires POSIX.1-2008/GNU declarations */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include <mruby.h>
#include <mruby/compile.h>

/*
 * LLVMFuzzerInitialize -- one-time global initialization.
 * mruby has no global initialization requirement: mrb_open() automatically initializes the standard library and GC each round,
 * Therefore this function is left empty (the entry point is retained to conform to the libFuzzer/AFL++ convention).
 */
int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* Return directly on empty input, to avoid 0 length triggering a spurious crash */
  if (size < 1) {
    return 0;
  }

  mrb_state *mrb = mrb_open();
  if (mrb == NULL) {
    return 0;
  }

  /* Wrap fuzz buffer as an in-memory file (glibc fmemopen) */
  FILE *fp = fmemopen((void *)data, size, "rb");
  if (fp == NULL) {
    mrb_close(mrb);
    return 0;
  }

  mrb_ccontext *c = mrb_ccontext_new(mrb);
  if (c == NULL) {
    fclose(fp);
    mrb_close(mrb);
    return 0;
  }
  /* Capture parse errors instead of printing to stderr, to avoid disturbing fuzz throughput */
  c->capture_errors = TRUE;

  /* Automatic format detection: 'RITE' magic -> RITE bytecode deserialization+execution;
   * Otherwise -> Ruby source parse+compile+execute */
  mrb_load_detect_file_cxt(mrb, fp, c);

  mrb_ccontext_free(mrb, c);
  fclose(fp);
  mrb_close(mrb);
  return 0;
}
