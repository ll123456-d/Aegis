/**
 * @file harness.c
 * Aegis libFuzzer / AFL++ harness for the LVGL binary-font (binfont) loader.
 *
 * Primary target (rank 1):
 *   lv_font_t * lv_binfont_create_from_buffer(void * buffer, uint32_t size)
 *   src/font/binfont_loader/lv_binfont_loader.c:172
 *
 * The whole fuzz input is handed to the loader as an in-memory LVGL binary
 * font.  Internally the loader wraps the buffer into a virtual memfs file
 * ("A:<address>-<size>.bin" via lv_fs_make_path_from_buffer()) and then parses
 * the head / cmap / loca / glyf / kern tables out of it with bit level readers.
 * A single call therefore drives the entire first-party parser, including the
 * unchecked short-read path (HINT-2): the file is read with
 * lv_fs_read(fp, buf, n, NULL) throughout, so a truncated font leaves the tail
 * of an lv_malloc'ed buffer uninitialised while the parser treats it as valid
 * cmap / glyph / kerning data.
 *
 * Deep pass: once a font has been created, a bounded set of codepoints (the
 * printable ASCII range) is rendered through lv_font_get_glyph_bitmap() so that
 * the compressed-glyph RLE decoder in src/font/fmt_txt/lv_font_fmt_txt.c
 * (decompress / get_bits / rle_next, HINT-1) is actually executed.  That path
 * is only reachable from a font whose header selects a compressed
 * bitmap_format, so without this pass the decoder would never run.
 *
 * Buffer lifetime: the loader keeps a pointer to the caller buffer as the
 * backing store of the memfs file, so the buffer must stay alive and unmodified
 * until lv_binfont_destroy() returns.  The fuzz input buffer is exactly `size`
 * bytes, which means ASan places its redzone immediately after the last valid
 * byte and any read past the end of the font blob is caught at the true
 * boundary.
 *
 * Required configuration (see the lv_conf.h shipped with this harness):
 *   LV_USE_FS_MEMFS        1
 *   LV_FS_MEMFS_LETTER     'A'
 *   LV_USE_FONT_COMPRESSED 1
 *   LV_USE_RLE             1
 *   LV_USE_STDLIB_MALLOC   LV_STDLIB_CLIB   (so ASan sees LVGL allocations)
 *
 * The file is plain C but is written so that it also compiles as C++ (the
 * fuzz entry points get C linkage either way).
 */

#include <stddef.h>
#include <stdint.h>

#include "lvgl.h"

/* Largest glyph bounding box the harness is willing to render.  The real glyph
 * cache sizes its draw buffer from exactly these fields, but an unbounded
 * attacker-supplied box_w/box_h would turn an input into a multi-gigabyte
 * allocation attempt, so the harness caps it.  The cap only skips absurd
 * glyphs; every plausible font stays fully covered. */
#define HARNESS_MAX_GLYPH_BOX 256

/* Minimum input size: a binfont must at least contain the "head" label plus a
 * header, anything shorter can never parse. */
#define HARNESS_MIN_INPUT_SIZE 16

/* Number of codepoints tried in the deep pass (printable ASCII). */
#define HARNESS_GLYPH_LO 0x20u
#define HARNESS_GLYPH_HI 0x7Eu

/**********************
 *   STATIC STATE
 **********************/

static int s_lvgl_initialized = 0;

/**
 * One-time global initialisation.
 *
 * lv_init() (src/lv_init.c:158) sets up the global LVGL state and, among other
 * things, calls lv_fs_init() and - because LV_USE_FS_MEMFS is enabled -
 * lv_fs_memfs_init(), which registers the 'A' memory filesystem driver that
 * lv_binfont_create_from_buffer() depends on.
 *
 * Guarded so it is safe whether or not the fuzz driver calls
 * LLVMFuzzerInitialize().
 */
static void harness_lvgl_init(void)
{
    if(s_lvgl_initialized) return;
    s_lvgl_initialized = 1;

    lv_init();
}

/**********************
 *   FUZZ ENTRY POINTS
 **********************/

#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerInitialize(int * argc, char *** argv)
{
    (void)argc;
    (void)argv;

    harness_lvgl_init();
    return 0;
}

#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size)
{
    harness_lvgl_init();

    /* Guard against empty / degenerate inputs: the API takes a uint32_t size
     * and a font blob shorter than its header can never parse. */
    if(data == NULL) return 0;
    if(size < HARNESS_MIN_INPUT_SIZE) return 0;
    if(size > 0x7FFFFFFFu) return 0;

    /* ------------------------------------------------------------------
     * Primary target: parse the untrusted blob as an LVGL binary font.
     * `data` is exactly `size` bytes, so the memfs file spans exactly the
     * fuzz input and every read past the end is a real out-of-bounds read.
     * ------------------------------------------------------------------ */
    lv_font_t * font = lv_binfont_create_from_buffer((void *)data, (uint32_t)size);
    if(font == NULL) return 0;

    /* ------------------------------------------------------------------
     * Deep pass: render a bounded set of glyphs so the compressed-glyph
     * decoder is exercised.  draw_buf is grown lazily and reused; the
     * bitmap writer uses the glyph's own width/height, so a buffer that is
     * at least as large as the glyph keeps every write in bounds.
     * ------------------------------------------------------------------ */
    lv_draw_buf_t * draw_buf = NULL;
    uint32_t buf_w = 0;
    uint32_t buf_h = 0;

    for(uint32_t cp = HARNESS_GLYPH_LO; cp <= HARNESS_GLYPH_HI; cp++) {
        lv_font_glyph_dsc_t g_dsc;
        if(!lv_font_get_glyph_dsc(font, &g_dsc, cp, cp)) continue;
        if(g_dsc.is_placeholder) continue;
        if(g_dsc.box_w == 0 || g_dsc.box_h == 0) continue;
        if(g_dsc.box_w > HARNESS_MAX_GLYPH_BOX || g_dsc.box_h > HARNESS_MAX_GLYPH_BOX) continue;
        if(g_dsc.resolved_font != font) continue;

        if(draw_buf == NULL || g_dsc.box_w > buf_w || g_dsc.box_h > buf_h) {
            if(g_dsc.box_w > buf_w) buf_w = g_dsc.box_w;
            if(g_dsc.box_h > buf_h) buf_h = g_dsc.box_h;

            lv_draw_buf_destroy(draw_buf);
            draw_buf = lv_draw_buf_create(buf_w, buf_h, LV_COLOR_FORMAT_A8, LV_STRIDE_AUTO);
            if(draw_buf == NULL) break;
        }

        /* Runs the font's get_glyph_bitmap callback; for a binfont with a
         * compressed bitmap_format this reaches decompress()/get_bits(). */
        lv_font_get_glyph_bitmap(&g_dsc, draw_buf);
        lv_font_glyph_release_draw_data(&g_dsc);
    }

    lv_draw_buf_destroy(draw_buf);

    /* The font owns heap copies of every parsed table; free it so state does
     * not accumulate across inputs.  Must happen while `data` is still
     * alive, because the memfs file is backed by the fuzz buffer. */
    lv_binfont_destroy(font);

    return 0;
}
