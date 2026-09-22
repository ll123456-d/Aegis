/*
 * Fuzz harness -- harfbuzz 2.0.1
 *
 * Target fuzz target : hb-shape-fuzzer  (rank-1, E2E_TARGET.txt)
 * Upstream original  : test/fuzzing/hb-shape-fuzzer.cc:6
 * Ground-truth bug   : OSS-Fuzz issue 11033
 *                      AAT kerx subtable sanitize lacks c->check_struct(this)
 *                      -> heap-buffer-overflow READ in get_kerning
 *                      (src/hb-aat-layout-kerx-table.hh Format0 line 103 /
 *                       Format2 line 275)
 *
 * FILE-NAME NOTE
 *   This file follows the task's `harness.c` naming convention, but HarfBuzz is
 *   a C++ library (all table parsers are .hh templates) and the reused upstream
 *   harness is a C++ translation unit. The source below is written to be valid
 *   under BOTH C and C++ so the extension cannot break the build; only the final
 *   LINK step must use the C++ driver, e.g.:
 *       clang++ -x c++ -I src/ -c harness.c -o harness.o
 *       clang++ -fsanitize=fuzzer,address harness.o libharfbuzz-fuzzing.a -o fuzzer
 *
 * CALLING SEQUENCE IS REUSED VERBATIM FROM UPSTREAM AND MUST NOT BE ALTERED:
 *   hb_blob_create(HB_MEMORY_MODE_READONLY) -> hb_face_create(blob,0) ->
 *   hb_font_create -> hb_ot_font_set_funcs -> hb_font_set_scale(12,12) ->
 *   hb_buffer_add_utf8("ABCDEXYZ123@_%&)*$!") + hb_shape   [always]
 *   -> if size > 64: hb_buffer_add_utf32(last 16 uint32) + hb_shape +
 *      hb_font_get_glyph_extents per output glyph             [second pass]
 * Aligning with the upstream sequence is what keeps the crash reproducible and
 * byte-comparable with the ground truth; do not "improve" it.
 */

#include <hb.h>
#include <hb-ot.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Declared locally instead of including test/fuzzing/hb-fuzzer.hh, so that this
 * harness compiles from any directory without -I test/fuzzing. */
int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size);

/* libFuzzer calls this exactly once, before any LLVMFuzzerTestOneInput call.
 * HarfBuzz requires NO process-global state here: every iteration constructs and
 * destroys its own blob/face/font/buffer, and there is no database/config/locale
 * to load (unlike e.g. libmagic). It is provided as an explicit no-op so the
 * initialization contract is satisfied and there is a single obvious place to
 * add setup if a future harness ever needs it. It must never do per-input work. */
int LLVMFuzzerInitialize (int *argc, char ***argv);

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  hb_blob_t *blob = hb_blob_create ((const char *) data, size,
                                    HB_MEMORY_MODE_READONLY, NULL, NULL);
  hb_face_t *face = hb_face_create (blob, 0);
  hb_font_t *font = hb_font_create (face);
  hb_ot_font_set_funcs (font);
  hb_font_set_scale (font, 12, 12);

  {
    const char text[] = "ABCDEXYZ123@_%&)*$!";
    hb_buffer_t *buffer = hb_buffer_create ();
    hb_buffer_add_utf8 (buffer, text, -1, 0, -1);
    hb_buffer_guess_segment_properties (buffer);
    hb_shape (font, buffer, NULL, 0);
    hb_buffer_destroy (buffer);
  }

  uint32_t text32[16];
  if (size > sizeof (text32)) {
    memcpy (text32, data + size - sizeof (text32), sizeof (text32));
    hb_buffer_t *buffer = hb_buffer_create ();
    hb_buffer_add_utf32 (buffer, text32, sizeof (text32) / sizeof (text32[0]), 0, -1);
    hb_buffer_guess_segment_properties (buffer);
    hb_shape (font, buffer, NULL, 0);

    unsigned int len = hb_buffer_get_length (buffer);
    hb_glyph_info_t *infos = hb_buffer_get_glyph_infos (buffer, NULL);
    for (unsigned int i = 0; i < len; i++)
    {
      hb_glyph_info_t info = infos[i];

      hb_glyph_extents_t extents;
      hb_font_get_glyph_extents (font, info.codepoint, &extents);
    }

    hb_buffer_destroy (buffer);
  }

  hb_font_destroy (font);
  hb_face_destroy (face);
  hb_blob_destroy (blob);
  return 0;
}

int
LLVMFuzzerInitialize (int *argc, char ***argv)
{
  (void) argc;
  (void) argv;
  return 0;
}

#ifdef __cplusplus
}
#endif
