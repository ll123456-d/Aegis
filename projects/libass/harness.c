/*
 * <system> fuzz harness for libass 0.17.5
 * Target (rank 1): ass_read_memory (libass/ass.c:1599)
 *
 * Data flow:
 *   fuzz input bytes -> ass_read_memory(library, (char *)data, size, NULL)
 *     -> parse_memory -> process_text (dispatches to all ASS/SSA format handlers:
 *        script header / [V4+ Styles] / [Events], drawing commands, override tags)
 *     -> consume_track -> ass_render_frame (covers the <CVE> line-wrap rendering path)
 *
 * Initialization:
 *   LLVMFuzzerInitialize creates the global ASS_Library once and attaches a silent log callback.
 *   lazily rebuild ASS_Renderer before each round (ass_renderer_init + ass_set_fonts +
 *   frame size 854x480), after rendering completes ass_renderer_done + ass_clear_fonts
 *   isolate state to prevent shape/bitmap/font caches from accumulating across inputs (consistent with the official AFL++ mode).
 *   when renderer init fails, degrade to "parse-only" (parse path can still be fuzzed without a font environment).
 *
 * Input contract:
 *   ass_read_memory internally does malloc(bufsize+1) + memcpy + NUL termination, so the fuzz input
 *   no NUL terminator needed; codepage is fixed to NULL to avoid the iconv branch.
 *
 * Reference: libass official fuzz/fuzz.c LIBFUZZER mode with consume_track/process_image
 *   (process_image's bitmap out-of-bounds probe: assert the boundary + read the last pixel to trigger ASAN/MSAN).
 */

#include <assert.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ass.h"
#include "ass_types.h"

/* Single input size upper bound protection: unlimited by default; can be overridden at compile time via ASSFUZZ_MAX_LEN */
#ifdef ASSFUZZ_MAX_LEN
#define LEN_IN_RANGE(s) ((s) <= (ASSFUZZ_MAX_LEN))
#else
#define LEN_IN_RANGE(s) true
#endif

/* MSAN full-bitmap hash (enabled at compile time, high cost) */
#ifndef ASSFUZZ_HASH_WHOLEBITMAP
#define ASSFUZZ_HASH_WHOLEBITMAP 0
#endif

static ASS_Library *g_library = NULL;
static ASS_Renderer *g_renderer = NULL;
static bool g_renderer_ok = false;

static uint8_t g_hval = 0;

#if ASSFUZZ_HASH_WHOLEBITMAP
static inline void hash(const void *buf, size_t len)
{
    const uint8_t *ptr = buf;
    const uint8_t *end = ptr + len;
    while (ptr < end)
        g_hval ^= *ptr++;
    if (g_hval)
        g_hval ^= 57;
}
#endif

/* Silence logs; still execute vsnprintf to validate the format string and touch the last character,
   preserve format-string type mismatches and MSAN observability */
static void msg_callback(int level, const char *fmt, va_list va, void *data)
{
    (void)level;
    (void)data;
    char msg[2048];
    int l = vsnprintf(msg, sizeof(msg), fmt, va) - 1;
    l = l >= (int)sizeof(msg) ? (int)sizeof(msg) - 1 : l;
    l = l < 0 ? 0 : l;
    g_hval ^= (uint8_t)msg[l];
}

static const int RWIDTH  = 854;
static const int RHEIGHT = 480;

static bool init_renderer(void)
{
    if (g_renderer)
        return true;

    g_renderer = ass_renderer_init(g_library);
    if (!g_renderer)
        return false;

    ass_set_fonts(g_renderer, NULL, "sans-serif",
                  ASS_FONTPROVIDER_AUTODETECT, NULL, 1);
    ass_set_frame_size(g_renderer, RWIDTH, RHEIGHT);
    ass_set_storage_size(g_renderer, RWIDTH, RHEIGHT);

    return true;
}

static inline void process_image(ASS_Image *imgs)
{
    for (; imgs; imgs = imgs->next) {
        assert(imgs->w >= 0 && imgs->h >= 0 &&
               imgs->dst_x >= 0 && imgs->dst_y >= 0 &&
               imgs->dst_x + imgs->w <= RWIDTH &&
               imgs->dst_y + imgs->h <= RHEIGHT &&
               imgs->stride >= imgs->w);
#if !ASSFUZZ_HASH_WHOLEBITMAP
        /* Read the last pixel to probe bitmap out-of-bounds (OOB reads will be caught by ASAN) */
        if (imgs->w && imgs->h)
            g_hval ^= *(imgs->bitmap + imgs->stride * (imgs->h - 1) + imgs->w - 1);
#else
        unsigned char *src = imgs->bitmap;
        for (int y = 0; y < imgs->h; ++y) {
            hash(src, imgs->w);
            src += imgs->stride;
        }
#endif
    }
}

static void consume_track(ASS_Renderer *renderer, ASS_Track *track)
{
    for (int n = 0; n < track->n_events; ++n) {
        int change = 0;
        ASS_Event event = track->events[n];
        process_image(ass_render_frame(renderer, track, event.Start, &change));
        if (event.Duration > 1) {
            process_image(ass_render_frame(renderer, track,
                                           event.Start + event.Duration / 2, &change));
            process_image(ass_render_frame(renderer, track,
                                           event.Start + event.Duration - 1, &change));
        }
    }
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;

    if (!g_library) {
        g_library = ass_library_init();
        if (!g_library)
            return -1;
        ass_set_message_cb(g_library, msg_callback, NULL);
    }

    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || !LEN_IN_RANGE(size))
        return 0;
    if (!g_library)
        return 0;

    /* Parsing is mandatory: ass_read_memory copies internally and appends NUL, pass NULL for codepage */
    ASS_Track *track = ass_read_memory(g_library, (char *)data, size, NULL);

    /* Rendering is best-effort: when the renderer is unavailable (no font environment, etc.), degrade to parsing only */
    if (track) {
        if (!g_renderer_ok)
            g_renderer_ok = init_renderer();
        if (g_renderer_ok && g_renderer)
            consume_track(g_renderer, track);
        ass_free_track(track);
    }

    /* State isolation: destroy the renderer each round and clear the library font cache,
       prevent cross-input state accumulation */
    if (g_renderer) {
        ass_renderer_done(g_renderer);
        g_renderer = NULL;
    }
    ass_clear_fonts(g_library);
    g_renderer_ok = false;

    return 0;
}
