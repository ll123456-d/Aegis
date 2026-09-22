/*
 * FuzzAgent fuzz harness — c-blosc2 / ARVO-25704 / decompress_fuzzer
 *
 * Target function : blosc2_decompress (blosc/blosc2.c:2158)
 * Upstream original : tests/fuzz/fuzz_decompress.c
 * Entry    : LLVMFuzzerTestOneInput(const uint8_t*, size_t)
 *
 * Design notes:
 *   This harness is line-by-line equivalent to the repo's bundled tests/fuzz/fuzz_decompress.c (rank-1 target is
 * that file), to ensure the ground-truth crash can be reproduced via the same path:
 *       sw32_ @ blosc-private.h:44  <-  blosc_d @ blosc2.c:1018
 *         <- serial_blosc  <- blosc_run_decompression_with_context
 *         <- blosc2_decompress  <- LLVMFuzzerTestOneInput
 *   Additionally provide only an idempotent LLVMFuzzerInitialize for one-time global initialization (libFuzzer startup
 *   when called). blosc2_decompress itself also has `if (!g_initlib) blosc_init();`,
 *   This merely moves the same step earlier; it does not change any decompression path behavior.
 */

#include <stdint.h>
#include <stdlib.h>

#include "blosc2.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * One-time global initialization.
 * - libFuzzer: called once at startup (not on every TestOneInput, to avoid putting expensive initialization on the hot path).
 * - standalone.c driver: does not call this function, so it must be "optional and side-effect-free" here —— holds.
 */
int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  /* Initialize library global state (idempotent). The decompression context is created/released internally by blosc2_decompress,
     the caller does not need to preset any per-input state. */
  blosc_init();
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  size_t nbytes, cbytes, blocksize;
  void *output;

  /* If input is shorter than the blosc minimum header (16 bytes) it cannot be parsed, discard directly */
  if (size < BLOSC_MIN_HEADER_LENGTH) {
    return 0;
  }

  /* read nbytes / cbytes / blocksize from a completely untrusted header */
  blosc_cbuffer_sizes(data, &nbytes, &cbytes, &blocksize);
  if (cbytes != size) {
    return 0;
  }
  if (nbytes == 0) {
    return 0;
  }

  /*
   * blosc_cbuffer_validate only validates header_cbytes == cbytes and the upper bound of nbytes,
   * does not validate the relative sizes of nbytes and cbytes — malformed headers enter the decompression main path precisely this way.
   */
  if (blosc_cbuffer_validate(data, size, &nbytes) != 0) {
    /* Unexpected `nbytes` specified in blosc header */
    return 0;
  }

  /*
   * Key constraint: output buffer size == cbytes == srcsize (not the nbytes in the header).
   * destsize is therefore squeezed extremely tight, and any underestimation of the destination buffer size immediately becomes
   * heap-buffer-overflow -- this is exactly the defect type this target is expected to expose.
   */
  output = malloc(cbytes);
  if (output != NULL) {
    blosc2_decompress(data, size, output, cbytes);
    free(output);
  }
  return 0;
}

#ifdef __cplusplus
}
#endif
