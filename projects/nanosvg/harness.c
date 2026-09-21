/*
 * NanoSVG fuzz harness.
 *
 * Primary target  : nsvgParse(char* input, const char* units, float dpi)
 *   - Main in-memory SVG parser entry point (src/nanosvg.h:3173). Dispatches
 *     to every format handler: nsvg__parseXML XML scanner, element dispatch,
 *     nsvg__parsePath 'd' parser, nsvg__parseStyle, nsvg__parseColorRGB,
 *     nsvg__atof, nsvg__addPoint realloc-growth. All historic CVEs in this
 *     family (CVE-2019-15586, CVE-2020-24344, CVE-2021-44760) are reachable.
 *
 * Secondary target: nsvgRasterize(NSVGrasterizer*, NSVGimage*, ...)
 *   - Two-stage pipeline (parse then rasterize) covering the rasterizer where
 *     CVE-2020-24343 (heap overflow via nsvg__expandBounds) lived.
 *
 * BUFFER CONTRACT (exact fidelity):
 *   nsvgParse tokenizes its input buffer IN PLACE -- nsvg__parseXML writes
 *   '\0' terminators into the buffer while scanning. It therefore requires a
 *   MUTABLE, NUL-terminated C string. We allocate EXACTLY size+1 bytes
 *   (size payload bytes + 1 NUL terminator) and set buf[size] = '\0'. This is
 *   the same contract nsvgParseFromFile itself uses (malloc(size+1);
 *   data[size]='\0'; src/nanosvg.h:3208-3212). It is the API's required
 *   terminator, NOT safety padding -- no slack bytes are added, so any
 *   out-of-bounds access by the parser lands at the true heap boundary and
 *   ASan can report it.
 *
 * Build (libFuzzer):
 *   clang -g -O1 -fsanitize=fuzzer,address,undefined -I <src_dir> \
 *         harness.c -lm -o nsvg_fuzzer
 *
 * The single-header implementation is expanded by defining
 * NANOSVG_IMPLEMENTATION and NANOSVGRAST_IMPLEMENTATION before including the
 * headers (nanosvgrast.h itself includes nanosvg.h, guarded).
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define NANOSVG_IMPLEMENTATION
#include "nanosvg.h"

#define NANOSVGRAST_IMPLEMENTATION
#include "nanosvgrast.h"

/* Fixed rasterization output: 256x256 RGBA (256 KiB). */
#define RASTER_W 256
#define RASTER_H 256

/* Rasterizer context + output buffer are reused across iterations (the
 * rasterizer keeps no per-image state; its mempool is reset every call by
 * nsvgRasterize -> nsvg__resetPool). */
static NSVGrasterizer* g_rast = NULL;
static unsigned char* g_dst = NULL;

#ifdef __cplusplus
extern "C" {
#endif

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
	(void)argc;
	(void)argv;

	if (g_rast == NULL) {
		g_rast = nsvgCreateRasterizer();
		if (g_rast == NULL)
			return -1;
	}
	if (g_dst == NULL) {
		g_dst = (unsigned char*)malloc((size_t)RASTER_W * RASTER_H * 4);
		if (g_dst == NULL)
			return -1;
	}
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	NSVGimage* image = NULL;
	char* buf;

	/* Nothing to parse for an empty input. */
	if (size == 0)
		return 0;

	/* Lazy-init fallback: some standalone drivers do not call
	 * LLVMFuzzerInitialize. Re-entrant safe (second call is a no-op). */
	if (g_rast == NULL || g_dst == NULL) {
		if (LLVMFuzzerInitialize(NULL, NULL) != 0)
			return 0;
	}

	/* nsvgParse mutates + NUL-terminates its input in place, so the const
	 * libFuzzer buffer must be copied to a writable, NUL-terminated copy.
	 * Allocation is EXACTLY size+1 bytes (payload + required NUL). */
	buf = (char*)malloc(size + 1);
	if (buf == NULL)
		return 0;
	memcpy(buf, data, size);
	buf[size] = '\0';

	image = nsvgParse(buf, "px", 96.0f);
	free(buf);

	if (image != NULL) {
		/* Secondary stage: rasterize parsed geometry into the fixed RGBA
		 * buffer. w=256, h=256, stride = w*4 (matches the documented usage
		 * in nanosvgrast.h: `malloc(w*h*4); nsvgRasterize(..., w, h, w*4)`).
		 * Fixed transform: no translation, unit scale. */
		nsvgRasterize(g_rast, image, 0.0f, 0.0f, 1.0f,
		              g_dst, RASTER_W, RASTER_H, RASTER_W * 4);

		nsvgDelete(image);
	}

	return 0;
}

#ifdef __cplusplus
} /* extern "C" */
#endif
