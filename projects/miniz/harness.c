/*
 * Fuzz harness for miniz 3.1.2 -- tinfl_decompress (low-level inflate coroutine).
 *
 * Target: tinfl_decompress (miniz_tinfl.c:187)
 *   tinfl_status tinfl_decompress(tinfl_decompressor *r,
 *                                 const mz_uint8 *pIn_buf_next,
 *                                 size_t *pIn_buf_size,
 *                                 mz_uint8 *pOut_buf_start,
 *                                 mz_uint8 *pOut_buf_next,
 *                                 size_t *pOut_buf_size,
 *                                 const mz_uint32 decomp_flags);
 *
 * This is the core DEFLATE parser: Huffman table construction, bit-buffer
 * reads and LZ77 distance/length decode all happen here on untrusted bytes.
 * It is the highest-value attack surface in miniz (historical heap overflow
 * fixed in 3.0.0, code_len==0 infinite loop fixed in 3.1.2). No wrapper path
 * (zlib-compat mz_uncompress / ZIP extraction) reaches the low-level coroutine
 * state machine, the wrapping-vs-non-wrapping output buffer modes, or the
 * decomp_flags combinations, so we drive tinfl_decompress directly.
 *
 * The harness derives decomp_flags and the output-buffer mode from the first
 * two fuzz bytes and streams the rest through tinfl_decompress:
 *   - data[0] bit0 -> TINFL_FLAG_PARSE_ZLIB_HEADER   (=1)
 *   - data[0] bit1 -> TINFL_FLAG_COMPUTE_ADLER32     (=8)
 *   - data[1] bit0 -> TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF (=4)
 *   TINFL_FLAG_HAS_MORE_INPUT (=2) is deliberately NEVER set: setting it would
 *   let the inflater read past the end of the supplied buffer, which would be a
 *   harness bug rather than a target bug.
 *
 * Output buffers:
 *   - wrapping mode (flag clear): 64 KiB power-of-two window, zeroed before each
 *     input (the LZ77 distance copies reference the window's history, so the
 *     window must start as deterministic zero bytes -- same as the official
 *     tinfl_decompress_mem_to_callback() which memsets its 32 KiB dict). On
 *     TINFL_STATUS_HAS_MORE_OUTPUT the write cursor is advanced by the number of
 *     bytes actually produced (*pOut_buf_size) and wrapped at the window
 *     boundary, exactly like that helper advances dict_ofs.
 *   - non-wrapping mode (flag set): whole 1 MiB buffer. On
 *     TINFL_STATUS_HAS_MORE_OUTPUT the stream simply exceeds the buffer and we
 *     stop (semantics of tinfl_decompress_mem_to_mem()). Distances past the
 *     already-produced output make the inflater fail instead of reading
 *     uninitialized window bytes, so no zeroing is required here.
 *
 * Compile (harness-only check):
 *   clang -fsyntax-only -I<src> -I/tmp/vp_miniz_inc harness.c
 * Full target build (library + harness linked with -lFuzzingEngine) is done by
 * the Environment Agent. libFuzzer/AFL++ call LLVMFuzzerTestOneInput.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "miniz.h"

/* Globally allocated output buffer allocated once (avoids allocating 1 MiB on the stack per call). */
static uint8_t *g_out_buf;

#define OUT_BUF_TOTAL   (1u << 20)       /* 1 MiB: non-wrapping mode unbuffered output buffer */
#define WRAP_BUF_SIZE   (1u << 16)       /* 64 KiB: wrapping mode dictionary window (must be a power of 2) */
#define MAX_INPUT_SIZE  (128u * 1024u)   /* upper limit on single input length, prevents pathological inputs from bogging down the scheduler */
#define MAX_ITERATIONS  100000u          /* safety upper limit for coroutine resumption (prevents decompression infinite loops from causing timeouts) */

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;

    g_out_buf = (uint8_t *)malloc(OUT_BUF_TOTAL);
    if (!g_out_buf)
        abort();

    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 3 || size > MAX_INPUT_SIZE)
        return 0;
    if (!g_out_buf)
        return 0;

    const uint8_t flag_byte = data[0];
    const uint8_t mode_byte = data[1];
    const uint8_t *pIn = data + 2;
    size_t in_avail = size - 2;

    /* Derive decomp_flags from the first two input bytes (HAS_MORE_INPUT is never set, see file header comment for rationale). */
    mz_uint32 decomp_flags = 0;
    if (flag_byte & 0x01)
        decomp_flags |= TINFL_FLAG_PARSE_ZLIB_HEADER;
    if (flag_byte & 0x02)
        decomp_flags |= TINFL_FLAG_COMPUTE_ADLER32;

    const int non_wrapping = (mode_byte & 0x01) != 0;
    if (non_wrapping)
        decomp_flags |= TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;

    /* Zero-initialize coroutine (tinfl_init only clears m_state; memset ensures m_bit_buf/m_tree etc.
       initial state is stable and reproducible), each input starts from a zeroed state. */
    tinfl_decompressor decomp;
    memset(&decomp, 0, sizeof(decomp));
    tinfl_init(&decomp);

    uint8_t *const pOut_start = g_out_buf;
    const size_t out_buf_total = non_wrapping ? OUT_BUF_TOTAL : WRAP_BUF_SIZE;
    uint8_t *pOut_next = pOut_start;

    /* wrapping output mode relies on the in-window history dictionary for LZ77 distance back-copy; the official
       tinfl_decompress_mem_to_callback() clears the dictionary to zero. Here, in each wrapping
       zero the 64 KiB window before input starts, ensuring that when dist is copied back into a region not yet written, deterministic data is read
       0 bytes rather than leftovers from the previous input (non-wrapping requires no zeroing: if dist exceeds the written output,
       fail and return directly, and will not read uninitialized window bytes). */
    if (!non_wrapping)
        memset(pOut_start, 0, WRAP_BUF_SIZE);

    for (unsigned iter = 0; iter < MAX_ITERATIONS; ++iter)
    {
        if ((size_t)(pOut_next - pOut_start) >= out_buf_total)
            break; /* double safety: no output space available */

        size_t in_remaining = in_avail;
        size_t out_remaining = out_buf_total - (size_t)(pOut_next - pOut_start);

        tinfl_status status = tinfl_decompress(&decomp, pIn, &in_remaining,
                                               pOut_start, pOut_next,
                                               &out_remaining, decomp_flags);

        /* Advance the input cursor by the actual amount consumed this run (*pIn_buf_size returns the number of remaining unread bytes). */
        pIn += in_avail - in_remaining;
        in_avail = in_remaining;

        if (status != TINFL_STATUS_HAS_MORE_OUTPUT)
            break; /* DONE / FAILED_* / NEEDS_MORE_INPUT all terminate */

        if (non_wrapping)
            break; /* rectified output buffer is full (decompressed result >1MiB), stop */

        /* wrapping mode: this run actually produced out_remaining bytes (after return, *pOut_buf_size).
           advance the write cursor by that value and wrap modulo at power-of-two window boundaries, consistent with
           tinfl_decompress_mem_to_callback() advances dict_ofs the same way. */
        const size_t written = out_remaining;
        pOut_next = pOut_start +
                    (((size_t)(pOut_next - pOut_start) + written) &
                     (out_buf_total - 1));
    }

    return 0;
}
