/*
 * VulnPilot fuzz harness -- TurboPFor-Integer-Compression
 *
 * Target : size_t p4ndec32(unsigned char *__restrict in, size_t n, uint32_t *__restrict out)
 * Header : include/ic.h:1357
 * Impl   : lib/vp4d.c (template T2(P4NDEC, USIZE) expanded with USIZE=32)
 *
 * p4ndec32() is the TurboPFor / PForDelta decompressor.  It receives ONLY
 * (in pointer, element count, out pointer): there is NO compressed-buffer
 * length parameter, so a truncated or corrupt bitstream cannot be rejected
 * by the decoder itself.  The group loop dispatches on a control byte and
 * the "exception" path performs
 *
 *      op[ip[i]] |= ex[i] << b;
 *
 * with ip[i] an attacker-controlled byte taken from the compressed stream
 * and used directly as an index into the 128-element (CSIZE == 128) output
 * group.  A position byte >= 128 therefore stores past the group and, for
 * the last group, past the end of the caller's output array.
 *
 * The harness hands the decoder
 *   - an exactly-`inlen` byte heap copy of the fuzz input, so any over-read
 *     by ctou32 (control word), bitunpack or vbdec trips ASan, and
 *   - an exactly-`n` uint32_t heap output array, so the attacker-indexed
 *     store `op[ip[i]]` trips ASan.
 *
 * No global state is required: p4ndec32() is a pure pointer-in/pointer-out
 * decoder with no runtime tables, no config file and no allocation.  The
 * symbols _shuffle_32/_shuffle_16 are extern, provided by lib/bitunpack.c
 * and linked in through libic.a -- they need no harness-side setup.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "ic.h"

/* CSIZE for the p4ndec32 instantiation.  VSIZE is NOT defined while the
 * SSSE3/scalar branch of lib/vp4d.c expands the USIZE=32 template (the
 * 128v/256v variants get their own symbols p4ndec128v32/p4ndec256v32), so
 * lib/vp4d.c falls back to CSIZE == 128. */
#define VP_P4N_CSIZE      128u

/* Upper bound on how many full CSIZE groups we ask the decoder to emit.
 * The output is deliberately kept small so that an out-of-group store in
 * the LAST group lands past the end of the allocation. */
#define VP_P4N_MAX_GROUPS 8u

#ifdef __cplusplus
extern "C" {
#endif

/* libFuzzer one-time initialisation hook.  p4ndec32() needs no global
 * setup, but the hook is provided so the harness has an explicit startup
 * contract (and so a future shared magic/tables init has a home). */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
  (void)argc;
  (void)argv;
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  unsigned char *in  = NULL;
  uint32_t      *out = NULL;
  size_t         inlen, ngroups, n;

  /* One byte selects the element count, and at least one more byte must be
   * available as the first control byte of the compressed stream. */
  if (data == NULL || size < 2)
    return 0;

  /* ---- parameter selection ------------------------------------------ */
  /* n is the OUTPUT element count (NOT an input length).  Keep it a small
   * multiple of the group size so the vectorised group loop executes at
   * least once: n < 128 would fall straight through to the safe scalar
   * tail decoder and never reach the exception path. */
  ngroups = 1u + (size_t)(data[0] % VP_P4N_MAX_GROUPS);   /* 1 .. 8   */
  n       = ngroups * VP_P4N_CSIZE;                       /* 128..1024 */

  /* The remainder of the fuzz input is the compressed stream.  Copy it
   * into an exactly-sized heap buffer so the allocation's accessible region
   * ends exactly where the compressed data ends: every read past the
   * stream (32/64-bit control words, bit-unpack blocks, vbdec values, the
   * exception position bytes) becomes a heap-buffer-overflow ASan can
   * attribute to lib/vp4d.c (un-instrumented malloc slack would hide it). */
  inlen = size - 1u;
  in    = (unsigned char *)malloc(inlen);
  if (in == NULL)
    return 0;
  memcpy(in, data + 1, inlen);

  /* Exactly n uint32_t of output.  No slack is added for the documented
   * SIMD tail over-write: p4ndec32() fills whole CSIZE groups in the group
   * loop, so a store at op[ip[i]] with ip[i] >= 128 is a genuine
   * out-of-bounds write and must be reported. */
  out = (uint32_t *)malloc(n * sizeof(uint32_t));
  if (out == NULL) {
    free(in);
    return 0;
  }
  memset(out, 0, n * sizeof(uint32_t));

  /* p4ndec32() has no compressed-input-length parameter, so a truncated or
   * corrupt bitstream cannot be rejected and the read pointer walks past the
   * end of `in` (the confirmed heap-buffer-overflow).  The remediation adds
   * the missing length to the API: p4ndec32len() is the length-checked
   * decoder and never reads outside [in, in+inlen).  Both buffers handed to
   * it remain exact-size, so any residual over-read still trips ASan. */
  (void)p4ndec32len(in, inlen, n, out);

  free(out);
  free(in);
  return 0;
}

#ifdef __cplusplus
}  /* extern "C" */
#endif
