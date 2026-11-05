/*
 * quirc fuzz harness
 *
 * Primary target : quirc_decode()  (lib/decode.c:883)
 *   The primary untrusted parser: caller-controlled QR cell bitmap in
 *   struct quirc_code -> read_format -> de-mask -> read_data ->
 *   codestream_ecc (Reed-Solomon) -> decode_numeric/alpha/byte/kanji/eci.
 *
 * Secondary      : full image pipeline (rank 2 surface)
 *   quirc_new -> quirc_resize -> quirc_begin/fill -> quirc_end ->
 *   quirc_count -> quirc_extract -> quirc_decode, which also drives
 *   quirc_flip() on the ISO 18004 mirrored-code retry path.
 *
 * Input layout (structure aware):
 *   data[0]                         mode selector
 *                                   (data[0] & 0x03) == 0x03 -> image mode
 *                                   otherwise                -> bitmap mode
 *
 *   bitmap mode:
 *     version = 1 + ((data[0] >> 2) % 40)   -> size = 17 + 4*version
 *     so code.size is ALWAYS a syntactically valid QR size (21..177).
 *     This is required because quirc_decode() rejects any other size
 *     with QUIRC_ERROR_INVALID_GRID_SIZE before parsing.
 *     data[1 ..] -> cell_bitmap bytes (zero padded)
 *
 *   image mode:
 *     data[1] -> width  = 1 + (data[1] & 0x7f)     (1..128)
 *     data[2] -> height = 1 + (data[2] & 0x7f)     (1..128)
 *     data[3 ..] -> grayscale pixels (rest filled with 0xff = white)
 *
 * Build against: lib/quirc.c lib/identify.c lib/decode.c lib/version_db.c
 * (core library needs only libc/libm).
 *
 * Optional: compile with -DQUIRC_FUZZ_UNVALIDATED_FLIP to additionally
 * drive quirc_flip() with an unvalidated code.size, exercising the
 * missing QUIRC_MAX_GRID_SIZE check at lib/decode.c:935. That path is
 * expected to trip ASan (stack buffer overflow) and is therefore OFF by
 * default so the main campaign stays focused and deterministic.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "quirc.h"

/* Persistent recognizer reused across inputs (no malloc/free churn). */
static struct quirc *g_q;

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;

	/* One-time setup: allocate the recognizer object. It is resized
	 * per input in image mode; no database/files/global parser state
	 * exists in quirc, so nothing else is needed here. */
	g_q = quirc_new();
	return 0;
}

/* ------------------------------------------------------------------ */
/* Direct bitmap decode -- primary target (quirc_decode)               */
/* ------------------------------------------------------------------ */
static void fuzz_decode(const uint8_t *data, size_t size)
{
	struct quirc_code code;
	struct quirc_data out;
	size_t bitmap_bytes;
	size_t avail;
	size_t n;
	unsigned version;

	memset(&code, 0, sizeof(code));

	/* Map the selector onto a valid QR version 1..40 -> size 21..177.
	 * quirc_decode() checks size <= 177 and (size - 17) % 4 == 0 before
	 * any parsing, so clamping here is what lets the fuzzer reach
	 * read_format/read_data/codestream_ecc/decode_payload. */
	version = 1u + ((unsigned)(data[0] >> 2) % 40u);
	code.size = 17 + 4 * (int)version;

	bitmap_bytes = ((size_t)code.size * (size_t)code.size + 7u) / 8u;
	avail = size - 1; /* data[0] is the selector */
	n = avail < bitmap_bytes ? avail : bitmap_bytes;
	if (n > sizeof(code.cell_bitmap))
		n = sizeof(code.cell_bitmap);
	if (n > 0)
		memcpy(code.cell_bitmap, data + 1, n);

	if (quirc_decode(&code, &out) == QUIRC_ERROR_DATA_ECC) {
		/* ISO 18004:2015 mirrored-code retry. code.size is 21..177
		 * here, so quirc_flip() stays inside cell_bitmap[]. */
		quirc_flip(&code);
		(void)quirc_decode(&code, &out);
	}
}

/* ------------------------------------------------------------------ */
/* Full image pipeline (rank-2 surface)                               */
/* ------------------------------------------------------------------ */
static void fuzz_image(const uint8_t *data, size_t size)
{
	int w, h, bw = 0, bh = 0, count, i;
	uint8_t *image;
	size_t npix, avail, n;

	if (!g_q)
		return;

	w = 1 + (int)(data[1] & 0x7f); /* 1..128 */
	h = 1 + (int)(data[2] & 0x7f); /* 1..128 */

	/* quirc_resize() MUST succeed before quirc_end(): otherwise the
	 * flood-fill work area (q->flood_fill_vars) is NULL and
	 * flood_fill_line() dereferences NULL. */
	if (quirc_resize(g_q, w, h) < 0)
		return;

	image = quirc_begin(g_q, &bw, &bh);
	if (!image)
		return;

	npix = (size_t)bw * (size_t)bh;
	avail = size - 3; /* data[0..2] are the mode/dimension bytes */
	n = avail < npix ? avail : npix;
	if (n > 0)
		memcpy(image, data + 3, n);
	if (n < npix)
		memset(image + n, 0xff, npix - n); /* white background */

	quirc_end(g_q);

	count = quirc_count(g_q);
	for (i = 0; i < count; i++) {
		struct quirc_code code;
		struct quirc_data out;

		memset(&code, 0, sizeof(code));
		quirc_extract(g_q, i, &code);

		if (quirc_decode(&code, &out) == QUIRC_ERROR_DATA_ECC &&
		    code.size > 0 && code.size <= QUIRC_MAX_GRID_SIZE) {
			quirc_flip(&code);
			(void)quirc_decode(&code, &out);
		}
	}
}

#ifdef QUIRC_FUZZ_UNVALIDATED_FLIP
/* Opt-in only: quirc_flip() does NOT validate code->size, so an
 * oversized size overflows the stack-local struct quirc_code inside
 * lib/decode.c:937. Kept behind a macro so the default harness does not
 * deterministically crash before the parser campaign makes progress. */
static void fuzz_flip_unvalidated(const uint8_t *data, size_t size)
{
	struct quirc_code code;
	size_t avail, n, bitmap_bytes;

	memset(&code, 0, sizeof(code));
	code.size = (int)data[1]; /* 0..255, deliberately NOT clamped */

	bitmap_bytes = ((size_t)code.size * (size_t)code.size + 7u) / 8u;
	avail = size - 2;
	n = avail < bitmap_bytes ? avail : bitmap_bytes;
	if (n > sizeof(code.cell_bitmap))
		n = sizeof(code.cell_bitmap);
	if (n > 0)
		memcpy(code.cell_bitmap, data + 2, n);

	quirc_flip(&code);
}
#endif

/* ------------------------------------------------------------------ */
/* libFuzzer entry point                                              */
/* ------------------------------------------------------------------ */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (data == NULL || size < 2)
		return 0;

#ifdef QUIRC_FUZZ_UNVALIDATED_FLIP
	/* Reserved selector 0xfe: unvalidated-size quirc_flip() path. */
	if (data[0] == 0xfe && size >= 2) {
		fuzz_flip_unvalidated(data, size);
		return 0;
	}
#endif

	if ((data[0] & 0x03) == 0x03) {
		if (size < 4)
			return 0;
		fuzz_image(data, size);
	} else {
		fuzz_decode(data, size);
	}

	return 0;
}
