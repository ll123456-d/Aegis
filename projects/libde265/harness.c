/*
 * VulnPilot fuzz harness for libde265 (HEVC / H.265 decoder library)
 *
 * Target function (rank 1): de265_push_data  -- libde265/de265.cc:350
 *   LIBDE265_API de265_error de265_push_data(de265_decoder_context* ctx,
 *                                            const void* data, int length,
 *                                            de265_PTS pts, void* user_data);
 *   Confirmed with clang AST:
 *     qual_type = "de265_error (de265_decoder_context *, const void *, int, de265_PTS, void *)"
 *
 * Why this target:
 *   de265_push_data is the exported C API that feeds a raw, untrusted HEVC
 *   byte stream into the decoder. Its body forwards straight into
 *   NAL_Parser::push_data() (nal-parser.cc:254), which runs the Annex-B
 *   start-code state machine, the emulation-prevention (00 00 03) byte
 *   removal, and the NAL_unit allocation path (malloc/memcpy at
 *   nal-parser.cc:74/81) before framing SPS/PPS/VPS/SEI/slice NAL units.
 *   Draining the queued NAL units with de265_decode() then reaches
 *   decoder_context::decode -> parameter-set parsers -> slice header ->
 *   CABAC / motion compensation. A single input buffer therefore exercises
 *   the complete untrusted-input pipeline with zero framing assumptions
 *   imposed by the harness.
 *
 * Structure reuse:
 *   The project already ships fuzzing/stream_fuzzer.cc, which drives exactly
 *   this entry point. This harness deliberately mirrors that proven structure
 *   (same parameter setup, same push -> flush -> decode loop, same per-input
 *   decoder lifetime) and only adds defensive hardening: a zero-length input
 *   guard, an INT_MAX clamp for the int-typed 'length' parameter, an explicit
 *   call to de265_get_next_picture() to drain the DPB, and a bounded decode
 *   loop that prevents a pathological WAITING_FOR_INPUT_DATA spin.
 *
 * Initialization:
 *   de265_new_decoder() (de265.cc:254) internally calls de265_init(), so no
 *   separate library-level setup is required. There is no database, config
 *   file or global table to load once, therefore LLVMFuzzerInitialize is a
 *   documented no-op (kept so the entry point exists for libFuzzer/AFL++).
 *   The decoder is created and destroyed per input on purpose: the context is
 *   stateful, so reusing it across inputs would leak decoder state (and the
 *   DPB) from one test case into the next.
 *
 * Notes:
 *   - DE265_DECODER_PARAM_ACCELERATION_CODE = de265_acceleration_SCALAR forces
 *     the portable, non-SIMD fallback kernels, matching the in-tree fuzzers
 *     (ABI-portable, and the x86/ARM SIMD files are not linked in a scalar run).
 *   - Security limits are left at their defaults (max_image_size_pixels
 *     8192*8192, max_NAL_size_bytes 16 MiB, max_SEI_messages 256).
 *   - This file is valid C and valid C++ (the extern "C" guard is only active
 *     under a C++ compiler), so it can be built with either driver.
 */

#include <stddef.h>
#include <stdint.h>
#include <limits.h>

#include "libde265/de265.h"

/*
 * libFuzzer one-time global setup hook.
 * Nothing expensive to prepare for this target (no database / config / file
 * to load and no global cache to warm), so this is an explicit no-op.
 */
#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerInitialize(int* argc, char*** argv)
{
  (void)argc;
  (void)argv;
  return 0;
}

/*
 * Fuzz entry point: forward the untrusted buffer into the decoder.
 *   push_data  -> NAL start-code scan + emulation-prevention removal + framing
 *   flush_data -> mark end of stream so the remaining NAL can be parsed
 *   decode     -> parameter sets, slice headers, CABAC, motion compensation
 */
#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  /* Guard against empty input: a NULL/zero-length push has no parsing value
     and only risks spurious failures. */
  if (size == 0) {
    return 0;
  }

  de265_decoder_context* ctx = de265_new_decoder();
  if (!ctx) {
    return 0; /* allocation failure / library not initialized: nothing to fuzz */
  }

  /* Deterministic, reproducible decoder configuration (same as in-tree fuzzers). */
  de265_set_parameter_bool(ctx, DE265_DECODER_PARAM_BOOL_SEI_CHECK_HASH, 0);
  de265_set_parameter_bool(ctx, DE265_DECODER_PARAM_SUPPRESS_FAULTY_PICTURES, 0);
  de265_set_parameter_int(ctx, DE265_DECODER_PARAM_ACCELERATION_CODE,
                          de265_acceleration_SCALAR);

  /* de265_push_data() takes an int length, so clamp defensively. */
  int len = (size > (size_t)INT_MAX) ? INT_MAX : (int)size;

  /* Main untrusted ingress: raw HEVC byte stream, no framing required. */
  de265_push_data(ctx, data, len, 0 /* pts */, NULL /* user_data */);

  /* Signal end-of-stream so the final NAL unit gets parsed. */
  de265_flush_data(ctx);

  /* Drive the decoder until it stops asking for more data (bounded so that a
     malformed stream can never spin forever inside the harness). */
  int more = 1;
  int iterations = 0;
  while (more && iterations++ < 1000) {
    de265_error err = de265_decode(ctx, &more);

    if (!more || (err != DE265_OK && err != DE265_ERROR_WAITING_FOR_INPUT_DATA)) {
      break;
    }

    /* Drain decoded pictures so images are released back to the DPB. */
    while (de265_get_next_picture(ctx) != NULL) {
      /* nothing to do with the picture; releasing it is the point */
    }
  }

  de265_free_decoder(ctx);
  return 0;
}
