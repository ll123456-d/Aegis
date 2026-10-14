/* VulnPilot fuzz harness for the xdelta3 (VCDIFF, RFC 3284) decoder.
 *
 * Target (rank 1):
 *   int xd3_decode_memory(const uint8_t *input, usize_t input_size,
 *                         const uint8_t *source, usize_t source_size,
 *                         uint8_t *output_buf, usize_t *output_size,
 *                         usize_t avail_output, int flags);
 *   defined at xdelta3/xdelta3.c:3264, declared at xdelta3/xdelta3.h:1155.
 *   Signature re-verified with clang AST:
 *     int (const uint8_t *, usize_t, const uint8_t *, usize_t,
 *          uint8_t *, usize_t *, usize_t, int)
 *
 * xd3_decode_memory fully self-initializes (memset + xd3_config_stream +
 * xd3_set_source_and_size + xd3_process_stream + xd3_free_stream all happen
 * inside), so no caller-managed library object is required.  The untrusted
 * delta bytes are fed straight into the xd3_decode_input state machine,
 * which dispatches ADD/RUN/COPY instructions to xd3_decode_output_halfinst
 * (the memcpy/memset copy sinks).
 *
 * Input layout (both regions come from the same fuzz buffer, so the fuzzer
 * can mutate the delta independently of the source):
 *   [0 .. size/2)       -> source window (the "from" file)
 *   [size/2 .. size)    -> untrusted VCDIFF delta stream ("input")
 * Splitting rather than passing NULL/0 for the source exercises the
 * COPY-from-source-window paths in addition to the ADD/RUN paths, while
 * still keeping the harness logic trivial (the fuzzer controls every byte).
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

/* Standalone-friendly compile-time config.  A normal CMake build passes
 * -DHAVE_CONFIG_H=1 plus a generated config.h (see xdelta3/config.h.cmake);
 * the fallbacks below are the x86-64 values verified during target
 * discovery (SIZEOF_SIZE_T=8, SIZEOF_UNSIGNED_INT=4, SIZEOF_UNSIGNED_LONG=8,
 * SIZEOF_UNSIGNED_LONG_LONG=8), so the harness also compiles when the
 * generated config.h is not on the include path. */
#ifndef SIZEOF_SIZE_T
#define SIZEOF_SIZE_T 8
#endif
#ifndef SIZEOF_UNSIGNED_INT
#define SIZEOF_UNSIGNED_INT 4
#endif
#ifndef SIZEOF_UNSIGNED_LONG
#define SIZEOF_UNSIGNED_LONG 8
#endif
#ifndef SIZEOF_UNSIGNED_LONG_LONG
#define SIZEOF_UNSIGNED_LONG_LONG 8
#endif

#include "xdelta3.h"

/* Bounded decoder scratch buffer.  1 MiB keeps the per-input allocation
 * cheap while being large enough to reach the interesting COPY/ADD/RUN
 * instruction paths.  If a delta asks for more decoded output,
 * xd3_decode_memory returns ENOSPC ("insufficient output space") instead of
 * overflowing the buffer. */
#define XD3_FUZZ_OUTBUF_SIZE ((usize_t)(1u << 20))

/* Fallback buffer for drivers that do not call LLVMFuzzerInitialize. */
static uint8_t g_static_out[1u << 20];
static uint8_t *g_output = NULL;
static usize_t g_output_max = 0;

/* One-time setup: allocate the decoder scratch buffer.  Cheap here, but the
 * buffer is allocated once and reused across all inputs rather than on every
 * call to LLVMFuzzerTestOneInput. */
int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;

  g_output = (uint8_t *)malloc((size_t)XD3_FUZZ_OUTBUF_SIZE);
  if (g_output == NULL) {
    /* Never fail to fuzz because of a scratch-buffer allocation. */
    g_output = g_static_out;
  }
  g_output_max = XD3_FUZZ_OUTBUF_SIZE;
  return 0;
}

#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  usize_t source_size;
  usize_t input_size;
  usize_t output_size = 0;
  const uint8_t *source;
  const uint8_t *input;

  /* Need at least 1 byte of source and 1 byte of delta.  Guard against
   * empty / tiny inputs so the harness cannot produce spurious crashes. */
  if (data == NULL || size < 2) {
    return 0;
  }

  /* Defensive: cover AFL++-style drivers that do not call
   * LLVMFuzzerInitialize. */
  if (g_output == NULL) {
    g_output = g_static_out;
    g_output_max = XD3_FUZZ_OUTBUF_SIZE;
  }

  /* First half = source window, second half = untrusted delta stream. */
  source_size = (usize_t)(size / 2);
  source = data;
  input_size = (usize_t)(size - source_size);
  input = data + source_size;

  /* xd3_decode_memory uses *output_size as the write offset into the output
   * buffer, so it must start at 0 (see xd3_process_stream). */
  output_size = 0;

  (void)xd3_decode_memory(input, input_size, source, source_size, g_output,
                          &output_size, g_output_max, 0);

  return 0;
}
