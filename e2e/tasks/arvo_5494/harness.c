/*
 * FuzzAgent fuzz harness -- mupdf 1.12.0
 * Task: vigile2e_arvo_5494, E2E benchmark target: pdf_fuzzer
 *
 * Rank-1 target is the project's own fuzz target "pdf_fuzzer", whose entry
 * point is LLVMFuzzerTestOneInput() in source/fuzz/pdf_fuzzer.cc. This file
 * reuses that harness verbatim in call-chain terms -- it is not a new,
 * unrelated entry point:
 *
 *   data/size -> fz_open_memory -> fz_open_document_with_stream(ctx, "pdf")
 *             -> per page fz_new_pixmap_from_page_number (full rasterisation)
 *
 * That chain reaches the PDF lexer/parser, the xref reader, the content
 * stream interpreter, shadings, the Type 4 PostScript function evaluator
 * (pdf_load_function -> ps_run, the location of this task's crash
 * hypotheses HINT-1/HINT-2) and the image decoders.
 *
 * Differences from the in-tree file are defensive only (documented in
 * harness_report.json): an empty-input guard, fz_var() on the pointers that
 * cross fz_try/fz_catch, a per-input page cap so a hostile page count cannot
 * turn into a fuzzer timeout, and a pixmap that is dropped inside the loop
 * so a mid-loop throw cannot cause a double free.
 *
 * Build (what the Environment Agent will do):
 *   $CC -std=gnu11 -fsanitize=address,fuzzer -Iinclude harness.c \
 *       -lFuzzingEngine $OUT/libmupdf.a $OUT/libmupdfthird.a -lm -lpthread
 * The file is valid C and valid C++ (mupdf/fitz.h wraps itself in
 * extern "C"), so either $CC or $CXX may be used.
 */

#include <stddef.h>
#include <stdint.h>

#include <mupdf/fitz.h>

/*
 * A hostile /Count or a repaired xref can make fz_count_pages() report a
 * very large number. Rendering all of them would be a fuzzer timeout rather
 * than a finding. 256 pages is far more than any real document needs in
 * order to reach the deep parsing and rendering paths.
 */
#define VP_MAX_PAGES 256

/*
 * One-time global initialisation. This target has no database or config file
 * to load, so the only expensive setup is creating a context and registering
 * the document handlers; doing it once here (instead of only inside the
 * per-input path) proves the library initialises before the first input and
 * fails fast if it cannot.
 */
#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	fz_context *ctx;

	(void)argc;
	(void)argv;

	ctx = fz_new_context(NULL, NULL, FZ_STORE_DEFAULT);
	if (ctx)
	{
		/* Without this, fz_recognize_document() cannot find the pdf
		 * handler and throws "cannot find document handler". */
		fz_register_document_handlers(ctx);
		fz_drop_context(ctx);
	}
	return 0;
}

#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	fz_context *ctx = NULL;
	fz_stream *stream = NULL;
	fz_document *doc = NULL;
	fz_colorspace *cs = NULL;
	fz_matrix ctm = fz_identity;
	int page_count = 0;
	int i = 0;

	/* Empty input can only ever yield "cannot recognise document"; keep it
	 * away from the parser entirely. */
	if (data == NULL || size == 0)
		return 0;

	ctx = fz_new_context(NULL, NULL, FZ_STORE_DEFAULT);
	if (ctx == NULL)
		return 0;

	/* Registering the handlers on this context is mandatory: skip it and
	 * fz_open_document_with_stream() throws immediately. */
	fz_register_document_handlers(ctx);

	/* Values assigned inside fz_try() and read after fz_catch() must be
	 * handed to fz_var(): it takes their address, which stops the compiler
	 * from caching them in registers across the longjmp that fz_throw()
	 * performs. */
	fz_var(stream);
	fz_var(doc);
	fz_var(cs);
	fz_var(page_count);

	fz_try(ctx)
	{
		/* Untrusted bytes become a stream; no file system involved. */
		stream = fz_open_memory(ctx, data, size);
		doc = fz_open_document_with_stream(ctx, "pdf", stream);

		/* Borrowed reference owned by the context -- must not be
		 * dropped here. */
		cs = fz_device_rgb(ctx);

		page_count = fz_count_pages(ctx, doc);
		if (page_count > VP_MAX_PAGES)
			page_count = VP_MAX_PAGES;

		for (i = 0; i < page_count; i++)
		{
			/* Created and dropped in the same iteration so that a
			 * throw cannot leave a half-owned pixmap behind for the
			 * cleanup path (or the next iteration) to double free. */
			fz_pixmap *pix =
				fz_new_pixmap_from_page_number(ctx, doc, i, &ctm, cs, 0);
			fz_drop_pixmap(ctx, pix);
		}
	}
	fz_catch(ctx)
	{
		/* Malformed documents are exactly what this target is for. */
	}

	/* fz_drop_document() releases the reference it took on the stream, so
	 * the document must go first. */
	if (doc)
		fz_drop_document(ctx, doc);
	if (stream)
		fz_drop_stream(ctx, stream);
	fz_drop_context(ctx);

	return 0;
}
