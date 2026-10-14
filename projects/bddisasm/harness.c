/*
 * bddisasm decoder fuzz harness.
 *
 * Target: NdDecodeEx (rank 1, inc/bdx86_core.h:1873, impl bddisasm/bdx86_decoder.c:2959)
 *
 *   NDSTATUS NdDecodeEx(INSTRUX *Instrux,
 *                       const ND_UINT8 *Code,
 *                       ND_SIZET Size,
 *                       ND_UINT8 DefCode,
 *                       ND_UINT8 DefData);
 *
 * NdDecodeEx is the public size-bounded x86/x64 instruction decoder. It consumes
 * raw untrusted instruction bytes plus an explicit caller-supplied buffer length
 * and dispatches through the whole decode tree (legacy/REX/EVEX/APX prefixes,
 * ModRM/SIB, displacement/immediate length arithmetic, IDBE table walks).
 *
 * Initialization required: none. A single stack INSTRUX is fully overwritten by
 * the decoder (it nd_memzero()s sizeof(INSTRUX) internally), and the decode mode
 * is passed by value. The library allocates no memory and keeps no global state,
 * so there is nothing to set up in LLVMFuzzerInitialize.
 *
 * Size-bound correctness: the decoder copies
 *      min(Size, ND_MAX_INSTRUCTION_LENGTH)
 * bytes from Code into Instrux.InstructionBytes (bdx86_decoder.c:2783), so it
 * never reads past Size. We therefore hand it the libFuzzer buffer directly with
 * the exact Size: any read beyond Size is a genuine library bug and must be
 * reported by ASAN rather than masked by harness-supplied padding.
 *
 * A malformed instruction returning any ND_STATUS_* error code is EXPECTED and
 * is not a crash; only sanitizer-detected memory errors count.
 *
 * Build modes (mirrors the in-tree shfuzzx86 / shfuzzx64 convention):
 *      default     -> ND_CODE_64 / ND_DATA_64  (x64 decode target)
 *      -DFUZZ_X86  -> ND_CODE_32 / ND_DATA_32  (x86 decode target)
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "bddisasm.h"

#if defined(FUZZ_X86)
#define FUZZ_DEF_CODE   ND_CODE_32
#define FUZZ_DEF_DATA   ND_DATA_32
#else
#define FUZZ_DEF_CODE   ND_CODE_64
#define FUZZ_DEF_DATA   ND_DATA_64
#endif

/*
 * One-time global setup. The bddisasm decoder is stateless and allocation-free,
 * so no global state has to be created here. The hook is still provided because
 * libFuzzer/AFL call it once before fuzzing and some driver integrations expect
 * the symbol: it validates the assumptions the harness relies on (a positive
 * INSTRUX size and the decode-mode constants still fitting in ND_UINT8).
 */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;

    if (sizeof(INSTRUX) == 0)
    {
        return -1;
    }

    if (FUZZ_DEF_CODE > 0xFF || FUZZ_DEF_DATA > 0xFF)
    {
        return -1;
    }

    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    INSTRUX Instrux;
    NDSTATUS Status;

    /* The decoder rejects Size == 0; skip so empty inputs are a no-op. */
    if (Data == NULL || Size == 0)
    {
        return 0;
    }

    /*
     * Decode the raw fuzzer bytes with the size-bounded public API. `Instrux` is
     * uninitialized on purpose: NdDecodeEx zeroes it and fully populates it on
     * the success path.
     */
    Status = NdDecodeEx(&Instrux, (const ND_UINT8 *)Data, (ND_SIZET)Size,
                        (ND_UINT8)FUZZ_DEF_CODE, (ND_UINT8)FUZZ_DEF_DATA);

    if (ND_SUCCESS(Status))
    {
        /*
         * Secondary sink: format the decoded instruction into a small stack
         * buffer. The size is derived from the input (clamped to a real buffer
         * of ND_MIN_BUF_SIZE) so the bounded nd_strcat_s append and the
         * ND_STATUS_BUFFER_OVERFLOW path are both exercised. NdToText never
         * writes more than BufferSize bytes, so the harness cannot overflow Text.
         */
        char Text[ND_MIN_BUF_SIZE];
        ND_UINT32 TextSize = (ND_UINT32)(Data[0] % ND_MIN_BUF_SIZE) + 1;

        (void)NdToText(&Instrux, 0x1000, TextSize, Text);
    }

    return 0;
}
