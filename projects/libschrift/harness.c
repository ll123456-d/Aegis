/* libFuzzer harness for libschrift (schrift.c / schrift.h, version 0.10.2).
 *
 * Primary target:  SFT_Font *sft_loadmem(const void *mem, size_t size)
 * Secondary paths reached from the loaded font:
 *   sft_lmetrics  -> hhea / head
 *   sft_lookup    -> cmap formats 4, 6, 12, 13 (glyph_id)
 *   sft_gmetrics  -> hmtx + glyf bbox (drives the raster allocation size)
 *   sft_kerning   -> kern format-0 pair list
 *   sft_render    -> glyf outline decode (simple + compound) + rasterization
 *
 * Build (Environment Agent):
 *   clang -fsanitize=fuzzer,address,undefined -g -O1 -std=c99 -I. \
 *         schrift.c harness.c -lm -o fuzz_sft_loadmem
 *
 * The library is a single C99 translation unit and needs no global setup, so
 * LLVMFuzzerInitialize is a no-op placeholder (kept because the pipeline
 * expects the symbol).
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "schrift.h"

/* Upper bound for the raster dimensions we are willing to allocate.
 *
 * render_outline() (schrift.c:1548) computes
 *     numPixels = (unsigned int) image.width * (unsigned int) image.height;
 * as an unchecked 32-bit multiply, and post_process() then writes
 * numPixels bytes into image.pixels. The width/height we pass come from
 * sft_gmetrics()'s minWidth/minHeight, which are derived from the font's own
 * glyf bounding box and are never validated by the library. Clamping them
 * here keeps the harness from turning a font-controlled dimension into a
 * multi-gigabyte malloc(), which would look like a harness bug rather than a
 * library bug. Both operands stay <= 512, so the product is <= 262144 and the
 * (size_t) multiply below cannot overflow on any supported platform. */
#define MAX_DIM 512

/* How many codepoints we pull out of a single fuzz input. */
#define MAX_CODEPOINTS 8

/* A codepoint is encoded as 3 bytes (up to 0xFFFFFF), which is the only way
 * to reach the cmap format-12/13 (non-BMP) subtable parser: glyph_id()
 * (schrift.c:893) prefers the full-repertoire type 0004/0312 table, and the
 * bundled stress.c only ever probes codepoints 32..127. */
#define CP_BYTES 3

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	/* No global state to set up: sft_loadmem() takes a plain memory buffer
	 * and the library has no database, config file or locale dependency. */
	(void) argc;
	(void) argv;
	return 0;
}

#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	SFT_Font *font;
	SFT sft;
	SFT_LMetrics lmetrics;
	SFT_GMetrics mtx;
	SFT_Kerning kern;
	SFT_Image image;
	SFT_Glyph glyph, prevGlyph;
	size_t cpOff, n;

	/* An sfnt header is 12 bytes (version + numTables + searchRange +
	 * entrySelector + rangeShift); init_font() rejects anything shorter, so
	 * bail out before touching the parser with a degenerate buffer. */
	if (size < 12)
		return 0;

	/* The font struct points straight into `data` (SrcUser, no copy), so
	 * `data` stays valid for the whole call. Nothing is freed by the
	 * library here: sft_freefont() only frees the struct itself because
	 * source != SrcMapping. */
	font = sft_loadmem(data, size);
	if (!font)
		return 0;

	memset(&sft, 0, sizeof sft);
	sft.font = font;
	/* Derive the scale from the last two input bytes rather than the first
	 * two: the first four bytes must stay a valid sfnt version for
	 * init_font() to accept the font, so they are effectively pinned and a
	 * scale taken from them would be constant for every accepted input.
	 * Range [1, 64] keeps the raster dimensions and the unitsPerEm
	 * divisions in a sane range while still exercising the scale
	 * arithmetic (schrift.c:252, 269, 1003-1004). */
	sft.xScale  = 1.0 + (double) (data[size - 1] & 0x3F);
	sft.yScale  = 1.0 + (double) (data[size - 2] & 0x3F);
	sft.xOffset = 0.0;
	sft.yOffset = 0.0;
	sft.flags   = SFT_DOWNWARD_Y;

	/* hhea/head line metrics (gettable + is_safe_offset + geti16). */
	(void) sft_lmetrics(&sft, &lmetrics);

	prevGlyph = 0;
	for (cpOff = 12; cpOff + CP_BYTES <= size && cpOff < 12 + CP_BYTES * MAX_CODEPOINTS;
	     cpOff += CP_BYTES) {
		SFT_UChar cp;

		cp = (SFT_UChar) (((uint32_t) data[cpOff] << 16) |
		                  ((uint32_t) data[cpOff + 1] << 8) |
		                   (uint32_t) data[cpOff + 2]);

		if (sft_lookup(&sft, cp, &glyph) < 0)
			continue;

		/* kern format-0 pair search on the consecutive glyph pair. */
		if (prevGlyph != 0)
			(void) sft_kerning(&sft, prevGlyph, glyph, &kern);
		prevGlyph = glyph;

		if (sft_gmetrics(&sft, glyph, &mtx) < 0)
			continue;

		/* minWidth/minHeight are attacker-influenced; see MAX_DIM above. */
		if (mtx.minWidth <= 0 || mtx.minHeight <= 0)
			continue;
		if (mtx.minWidth > MAX_DIM || mtx.minHeight > MAX_DIM)
			continue;

		image.width  = mtx.minWidth;
		image.height = mtx.minHeight;
		n = (size_t) image.width * (size_t) image.height;
		image.pixels = malloc(n);
		if (!image.pixels)
			continue;

		/* Outline decode + tessellation + rasterization. post_process()
		 * writes exactly image.width * image.height bytes, which is the
		 * size we allocated. */
		(void) sft_render(&sft, glyph, image);

		free(image.pixels);
	}

	sft_freefont(font);
	return 0;
}
