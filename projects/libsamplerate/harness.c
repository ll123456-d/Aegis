/*
** <system> fuzz harness for libsamplerate 0.2.2 - target: src_process().
**
** The library is a pure-DSP sample-rate converter.  The public attack
** surface is the caller-controlled SRC_DATA numeric fields
** (input_frames / output_frames / src_ratio / end_of_input) plus the
** converter-type / channel-count integers and the float sample buffers.
**
** This harness maps the raw fuzzer byte stream onto:
**   * converter_type  (SRC_SINC_BEST/MEDIUM/FASTEST, SRC_ZERO_ORDER_HOLD,
**                      SRC_LINEAR)   -- byte 0 (skewed toward the cheaper
**                        converters; all five remain reachable)
**   * channel count   -- byte 1 indexes a table chosen to exercise every
**                        sinc specialised path (mono/stereo/quad/hex/
**                        multichan); SRC_SINC_BEST_QUALITY uses a reduced
**                        table to keep its huge filter allocation bounded.
**   * end_of_input    -- byte 2 bit 0 (enables the stream flush path)
**   * batch count     -- byte 2 bits 1..3 (slices input for streaming)
**   * input_frames    -- u32 LE bytes 4..7, clamped to [0, HAR_MAX_FRAMES]
**   * output_frames   -- u32 LE bytes 8..11, clamped to [0, HAR_MAX_FRAMES]
**   * src_ratio       -- u32 LE bytes 12..15: low 16 bits choose a ratio
**                        in [1/256, 256] on a log scale, high 16 bits
**                        encode a tiny per-batch jitter that toggles the
**                        const_process / vari_process dispatch in src_process.
**   * the remaining bytes are interpreted as raw float sample data (bit
**     patterns copied straight into the input buffer; short inputs are
**     deterministically zero/pattern padded).
**
** A single SRC_STATE is created per iteration and src_process() is called
** repeatedly (streaming style: the input pointer advances by
** input_frames_used) so that the sinc ring-buffer state accumulates across
** batches, which is where the library's un-asserted index arithmetic lives.
**
** This is a *harness* file: it must never crash on benign input.  A crash
** found by the fuzzer is attributed to the library, not to this file.
*/

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

#include "samplerate.h"

/* ------------------------- tunable limits ------------------------- */
#define HDR_LEN             16          /* header bytes consumed as parameters */
#define HAR_MAX_FRAMES      1024        /* per-call frame counts clamped to this */
#define HAR_MAX_CHANNELS    128         /* sample buffers sized for this many chs */
#define HAR_MAX_BATCHES     128         /* hard guard against pathological loops */

/* Channel tables.  The full table covers the sinc specialised channels plus
** a 128-channel extreme for the linear/zoh paths (which have no runtime
** channel cap).  SRC_SINC_BEST_QUALITY allocates b_len ~= coeff_half_len /
** index_inc * 256 * channels floats, so keep its channels small. */
static const int har_chans_full []  = { 1, 2, 3, 4, 6, 7, 8, 128 } ;
static const int har_chans_small [] = { 1, 2, 3, 4, 6, 3, 4, 6 } ;
#define HAR_CHAN_TAB_LEN  (sizeof (har_chans_full) / sizeof (har_chans_full [0]))

/* Converters are expensive in very different ways: SRC_SINC_BEST_QUALITY
** costs ~filter_len multiply-adds per output sample and a large allocation,
** so it appears 1/8 of the time, while the cheap fast/linear/zoh paths are
** favoured.  All five enums stay reachable from any 3 low bits. */
static const int har_conv_map [8] = {
    SRC_SINC_FASTEST, SRC_SINC_MEDIUM_QUALITY, SRC_ZERO_ORDER_HOLD,
    SRC_LINEAR, SRC_SINC_BEST_QUALITY, SRC_SINC_FASTEST,
    SRC_SINC_MEDIUM_QUALITY, SRC_SINC_FASTEST } ;

/* Static sample storage.  Two *distinct* buffers so src_process()'s overlap
** rejection (SRC_ERR_DATA_OVERLAP) can only ever fire spuriously on an
** address-coincidence, never because the harness aliases them. */
static float har_inbuf  [HAR_MAX_CHANNELS * HAR_MAX_FRAMES] ;
static float har_outbuf [HAR_MAX_CHANNELS * HAR_MAX_FRAMES] ;

/* Optional one-time setup: this harness has no expensive global state, but
** the entry point is provided so libFuzzer-style drivers may call it. */
int
LLVMFuzzerInitialize (int *argc, char ***argv)
{
    (void) argc ;
    (void) argv ;
    return 0 ;
}

/* Per-input total-output budget.  An extreme upsample ratio (x256) could ask
** the library to emit input_frames*256 frames; capping total generated frames
** keeps every iteration bounded while still allowing multi-batch ring-buffer
** accumulation.  The budget is scaled down for the slower sinc qualities. */
static long
har_max_gen (int converter)
{
    switch (converter)
    {   case SRC_SINC_BEST_QUALITY :    return 2048 ;
        case SRC_SINC_MEDIUM_QUALITY :  return 4096 ;
        default :                       return 8192 ;
        }
}

static uint32_t
har_rd_u32le (const uint8_t *p)
{
    return (uint32_t) p [0]
        | ((uint32_t) p [1] << 8)
        | ((uint32_t) p [2] << 16)
        | ((uint32_t) p [3] << 24) ;
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
    SRC_STATE *state ;
    SRC_DATA sd ;
    double ratio_base, jitter ;
    long input_frames, output_frames, in_remaining, total_gen, max_gen ;
    size_t need_bytes, filled, avail ;
    const float *in_pos ;
    int error, converter, channels, cix, eoi_wanted, total_batches, batch ;

    if (size < HDR_LEN)
        return 0 ;                      /* need the full header */

    /* ---- parse the fixed header ------------------------------------ */
    converter = har_conv_map [data [0] & 7] ;
    cix = data [1] % HAR_CHAN_TAB_LEN ;
    channels = (converter == SRC_SINC_BEST_QUALITY) ? har_chans_small [cix]
                                                    : har_chans_full [cix] ;

    eoi_wanted = data [2] & 1 ;                         /* stream flush wanted */
    total_batches = 1 + ((data [2] >> 1) & 7) ;         /* 1..8 input slices   */

    input_frames = (long) (har_rd_u32le (data + 4) % (HAR_MAX_FRAMES + 1)) ;
    output_frames = (long) (har_rd_u32le (data + 8) % (HAR_MAX_FRAMES + 1)) ;

    {   uint32_t seed = har_rd_u32le (data + 12) ;
        double lr = -8.0 + 16.0 * ((double) (seed & 0xFFFFu) / 65535.0) ;
        ratio_base = exp2 (lr) ;                        /* [1/256, 256]        */
        jitter = ((double) (int32_t) (seed >> 16) - 32768.0) * 1e-13 ;
        }

    /* ---- create converter state ------------------------------------ */
    state = src_new (converter, channels, &error) ;
    if (state == NULL)
        return 0 ;                      /* bad converter / malloc fail: nothing to do */

    /* ---- fill input sample buffer ------------------------------------ */
    memset (har_inbuf, 0, sizeof (har_inbuf)) ;         /* deterministic tail */
    need_bytes = (size_t) input_frames * (size_t) channels * sizeof (float) ;
    avail = (size > HDR_LEN) ? (size - HDR_LEN) : 0 ;
    if (need_bytes > 0 && avail > 0)
    {   size_t c = (avail < need_bytes) ? avail : need_bytes ;
        memcpy (har_inbuf, data + HDR_LEN, c) ;
        filled = c ;
        /* Exponentially replicate the available bytes so short corpora still
        ** fill the requested frame/channel region with fuzzer-derived data. */
        while (filled < need_bytes)
        {   size_t room = need_bytes - filled ;
            size_t chunk = (filled < room) ? filled : room ;
            memcpy (((uint8_t *) har_inbuf) + filled, har_inbuf, chunk) ;
            filled += chunk ;
            }
        }

    /* ---- drive src_process in streaming batches ---------------------- */
    memset (&sd, 0, sizeof (sd)) ;
    in_remaining = input_frames ;
    in_pos = har_inbuf ;
    total_gen = 0 ;
    max_gen = har_max_gen (converter) ;

    for (batch = 0 ; batch < HAR_MAX_BATCHES ; batch++)
    {   long give, used, gen ;
        int eoi_now, e ;
        double ratio_cur ;

        if (in_remaining == 0)
        {   if (! eoi_wanted)
                break ;                 /* all input consumed, no flush wanted */
            give = 0 ;                  /* empty buffer + end_of_input = flush */
            eoi_now = 1 ;
            }
        else
        {   long slices_left = total_batches - batch ;
            if (slices_left < 1)
                slices_left = 1 ;
            give = in_remaining / slices_left ;
            if (give < 1)
                give = 1 ;
            if (give > in_remaining)
                give = in_remaining ;
            eoi_now = (eoi_wanted && batch == total_batches - 1) ? 1 : 0 ;
            }

        /* Batch 0 always uses the base ratio (first call initialises
        ** state->last_ratio inside src_process and takes const_process).
        ** Later non-flush batches nudge the ratio so the fuzzer can toggle
        ** the vari_process dispatch across batches. */
        ratio_cur = ratio_base ;
        if (! eoi_now && batch > 0 && jitter != 0.0)
            ratio_cur = ratio_base * (1.0 + jitter) ;

        sd.data_in = in_pos ;
        sd.input_frames = give ;
        sd.data_out = har_outbuf ;
        sd.output_frames = output_frames ;
        sd.end_of_input = eoi_now ;
        sd.src_ratio = ratio_cur ;

        e = src_process (state, &sd) ;
        if (e != 0)
            break ;                     /* library returned an error: stop */

        used = sd.input_frames_used ;
        gen = sd.output_frames_gen ;
        if (used < 0 || used > give)
            break ;                     /* contract violation: never advance OOB */

        in_pos += (size_t) used * (size_t) channels ;
        in_remaining -= used ;
        if (in_remaining < 0)
            in_remaining = 0 ;

        total_gen += gen ;
        if (total_gen > max_gen)
            break ;                     /* per-input output budget exhausted */

        if (eoi_now && gen == 0)
            break ;                     /* flush complete */
        if (used == 0 && gen == 0)
            break ;                     /* no forward progress: stop to avoid a spin */
        if (in_remaining == 0)
            break ;                     /* all input consumed (non-eoi case above) */
        }

    src_delete (state) ;
    return 0 ;
}
