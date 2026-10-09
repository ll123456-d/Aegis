/*
 * VulnPilot fuzz harness -- minimp3 (single-header MP3 decoder)
 * https://github.com/lieff/minimp3
 *
 * Primary target (rank 1):
 *   int mp3dec_decode_frame(mp3dec_t *dec, const uint8_t *mp3, int mp3_bytes,
 *                           mp3d_sample_t *pcm, mp3dec_frame_info_t *info);
 *   minimp3.h:1713 -- the parser/decode entry. Drives mp3d_find_frame,
 *   L3_read_side_info, L3_restore_reservoir, L3_huffman and the synthesis.
 *
 * Secondary targets driven from the same untrusted buffer (one harness must
 * cover them because they are all pointer+size entry points on the same bytes):
 *   rank 2: mp3dec_ex_open_buf   -- whole-stream scan, Xing/Info/VBRI VBR tag,
 *                                   realloc-grown frame index (not covered by the
 *                                   in-tree fuzzing/fuzz.c harness)
 *   rank 4: mp3dec_ex_read_frame -- streaming decode + realloc'd internal buffer
 *   rank 4: mp3dec_ex_seek       -- index-driven seek arithmetic
 *   rank 3: mp3dec_load_buf      -- attacker-influenced malloc + full decode
 *
 * Entry point : LLVMFuzzerTestOneInput (libFuzzer / AFL++ compatible).
 * Language    : C -- the library and both in-tree harnesses (fuzzing/fuzz.c,
 *               minimp3_test.c -DLIBFUZZER) are C. The entry points carry C
 *               linkage when this file is compiled as C++ by the guard below.
 *
 * Library instantiation: minimp3.h / minimp3_ex.h are single-header, so exactly
 * one translation unit must define MINIMP3_IMPLEMENTATION. This harness is that
 * TU.
 */

#define MINIMP3_IMPLEMENTATION          /* instantiate the decoder in this TU */
#include "minimp3.h"
#include "minimp3_ex.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ---------------------------------------------------------------------------
 * Harness limits
 *
 * VP_MAX_INPUT     Hard cap on the length forwarded to the library. Bounds the
 *                  O(n^2) re-scan of mp3d_find_frame (it restarts from the
 *                  front of the remaining window on every call) and keeps the
 *                  attacker-influenced malloc inside mp3dec_load_buf from
 *                  becoming an OOM false positive.
 * VP_LOAD_BUF_MAX  mp3dec_load_buf decodes the *entire* stream into one malloc'd
 *                  block whose size is derived from untrusted frame/bitrate
 *                  metadata, so it is only driven on the small side of the
 *                  corpus (worst case ~a few MB of PCM).
 * VP_INPUT_PADDING MANDATORY, must be >= 4. The bs_t bit reader
 *                  (L3_huffman / CHECK_BITS, minimp3.h:742+) does a 4-byte
 *                  lookahead past the logical end of the frame. libFuzzer's
 *                  Data pointer is therefore NEVER handed to the library: the
 *                  input is copied into a buffer with readable zero padding.
 * VP_MAX_FRAMES    Iteration bound per decode loop. 1 MiB / 24 B (smallest
 *                  legal MPEG-2.5 frame) ~= 43690, so this never truncates a
 *                  realistic stream while still bounding the loop.
 * ------------------------------------------------------------------------ */
#define VP_MAX_INPUT         (1024u * 1024u)
#define VP_LOAD_BUF_MAX      (64u * 1024u)
#define VP_INPUT_PADDING     8u
#define VP_MAX_FRAMES        65536u

/* Large objects are kept off the stack: mp3dec_ex_t is > 6 KB (embedded
 * mp3dec_t + index + mp3d_sample_t buffer[2304]) and mp3dec_scratch_t inside
 * mp3dec_decode_frame is also multi-KB. */
static uint8_t      *g_in;                                   /* padded copy of the fuzz input */
static size_t        g_in_cap;
static mp3dec_t      g_dec;                                  /* rank 1 / rank 3 decoder state */
static mp3dec_ex_t   g_ex;                                   /* rank 2 / rank 4 extended decoder */
static mp3d_sample_t g_pcm[MINIMP3_MAX_SAMPLES_PER_FRAME];   /* PCM out: 1152*2 samples */

/* ---------------------------------------------------------------------------
 * One-time setup. Nothing expensive is needed for minimp3 (no database, no
 * config file), so this only pre-allocates the padded input buffer and resets
 * the decoder. TestOneInput still grows the buffer lazily because not every
 * driver calls LLVMFuzzerInitialize.
 * ------------------------------------------------------------------------ */
#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;

    g_in_cap = 4096u + VP_INPUT_PADDING;
    g_in = (uint8_t *)malloc(g_in_cap);
    memset(&g_dec, 0, sizeof(g_dec));
    mp3dec_init(&g_dec);
    return 0;
}

static int vp_reserve(size_t size)
{
    uint8_t *nb;
    size_t need = size + VP_INPUT_PADDING;

    if (g_in && need <= g_in_cap)
        return 0;

    nb = (uint8_t *)realloc(g_in, need);
    if (!nb)
        return -1;
    g_in = nb;
    g_in_cap = need;
    return 0;
}

/* ---------------------------------------------------------------------------
 * Fuzz entry point.
 * ------------------------------------------------------------------------ */
#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    int len, offset;
    unsigned frames;

    if (!data || !size || size > VP_MAX_INPUT)
        return 0;
    if (vp_reserve(size))
        return 0;

    /* MANDATORY: work on a padded copy of the input, never on libFuzzer's
     * Data pointer -- the bit reader reads up to 4 bytes past the logical end. */
    memcpy(g_in, data, size);
    memset(g_in + size, 0, VP_INPUT_PADDING);
    len = (int)size;                 /* safe: size <= VP_MAX_INPUT < INT_MAX */

    /* ---- rank 1: mp3dec_decode_frame over every frame in the buffer ------- */
    {
        mp3dec_frame_info_t info;

        memset(&info, 0, sizeof(info));
        mp3dec_init(&g_dec);         /* fresh cross-frame (bit reservoir) state */
        offset = 0;
        frames = 0;
        while (offset < len && frames++ < VP_MAX_FRAMES)
        {
            (void)mp3dec_decode_frame(&g_dec, g_in + offset, len - offset, g_pcm, &info);
            if (info.frame_bytes <= 0)   /* no forward progress -> stop, never spin */
                break;
            offset += info.frame_bytes;  /* info.frame_bytes == i + frame_size */
        }
    }

    /* ---- rank 2 + 4: extended API: full scan, VBR tag, index, read, seek -- */
    {
        memset(&g_ex, 0, sizeof(g_ex));   /* open_buf memsets it too; belt+braces */
        if (0 == mp3dec_ex_open_buf(&g_ex, g_in, size, MP3D_SEEK_TO_SAMPLE))
        {
            mp3dec_frame_info_t info;
            mp3d_sample_t *frame = NULL;

            memset(&info, 0, sizeof(info));
            frames = 0;
            while (frames++ < VP_MAX_FRAMES)
            {
                /* Returns 0 at end of stream or on error; frame points into the
                 * decoder's own internal buffer, so do not pre-allocate it. */
                if (0 == mp3dec_ex_read_frame(&g_ex, &frame, &info, MINIMP3_MAX_SAMPLES_PER_FRAME))
                    break;
            }
            if (g_ex.samples > 0)         /* exercise index-driven seek arithmetic */
            {
                uint64_t pos = ((uint64_t)size * 7u) % g_ex.samples;
                (void)mp3dec_ex_seek(&g_ex, pos);
            }
        }
        /* Always close: frees the realloc'd index.frames array even when the
         * scan aborted part-way (otherwise the harness leaks every iteration). */
        mp3dec_ex_close(&g_ex);
    }

    /* ---- rank 3: whole-buffer load (attacker-influenced malloc) ----------- */
    if (size <= VP_LOAD_BUF_MAX)
    {
        mp3dec_file_info_t finfo;

        memset(&finfo, 0, sizeof(finfo));   /* output struct, must be zeroed */
        (void)mp3dec_load_buf(&g_dec, g_in, size, &finfo, NULL, NULL);
        free(finfo.buffer);                 /* malloc'd internally; NULL-safe */
    }

    return 0;
}
