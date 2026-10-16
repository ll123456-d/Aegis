/*
 * VulnPilot fuzz harness for redcarpet (Ruby gem, C extension)
 *
 * TARGET (rank 1)
 *   void sd_markdown_render(struct buf *ob,
 *                           const uint8_t *document,
 *                           size_t doc_size,
 *                           struct sd_markdown *md);
 *   ext/redcarpet/markdown.c:2883  (declared in ext/redcarpet/markdown.h)
 *
 * The whole untrusted document is a raw (pointer, length) pair that drives the
 * block parser, the span parser, the reference/footnote tables, the table
 * parser, fenced-code handling, the autolink handlers and every HTML renderer
 * callback.  No length cap or validation exists in the library.
 *
 * BUILD (Environment Agent) - 8 translation units, no Ruby runtime:
 *   clang -g -O1 -fsanitize=fuzzer,address,undefined -I ext/redcarpet \
 *     harness.c \
 *     ext/redcarpet/markdown.c ext/redcarpet/html.c \
 *     ext/redcarpet/html_smartypants.c ext/redcarpet/autolink.c \
 *     ext/redcarpet/buffer.c ext/redcarpet/stack.c \
 *     ext/redcarpet/houdini_href_e.c ext/redcarpet/houdini_html_e.c \
 *     -o redcarpet_fuzzer
 *
 * INPUT MAPPING
 *   size <  4 : document = data[0 .. size), default extensions,
 *               max_nesting = 16, render_flags = 0
 *   size >= 4 : data[0..1] -> extension bitmask (13 valid bits, masked)
 *               data[2]    -> max_nesting = 1 + (data[2] % 32)
 *               data[3]    -> HTML renderer flags (HTML_ESCAPE, HTML_SAFELINK,
 *                             ... ; exercises the CVE-2020-26298 path)
 *               document   = data[4 .. size)
 *
 * This file is valid C99 and valid C++ (the extern "C" guards below are
 * conditional so that the same source can be compiled either way).
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "markdown.h"
#include "html.h"
#include "buffer.h"

/* every extension bit that exists in this revision (MKDEXT_* 1<<0 .. 1<<12) */
#define MKD_KNOWN_EXTENSIONS ((unsigned int)((1u << 13) - 1))

/* extensions used for the short-input fallback (no room for a config header) */
#define MKD_DEFAULT_EXTENSIONS (unsigned int)( \
	MKDEXT_TABLES | MKDEXT_FENCED_CODE | MKDEXT_AUTOLINK | \
	MKDEXT_STRIKETHROUGH | MKDEXT_SUPERSCRIPT | MKDEXT_FOOTNOTES | \
	MKDEXT_QUOTE | MKDEXT_LAX_SPACING | MKDEXT_SPACE_HEADERS)

/* upper bound for the fuzzed nesting limit (Ruby hardcodes 16) */
#define MAX_NESTING_FUZZED 32u

/* document cap: keeps exec/s bounded, far above any parser-relevant length */
#define MAX_DOC_SIZE ((size_t)1 << 17) /* 128 KiB */

/* Shared output buffer.  sd_markdown_render() appends to it, so its size is
 * reset before every call; the allocation itself is reused across iterations. */
static struct buf *g_ob = NULL;

#ifdef __cplusplus
extern "C"
#endif
int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;

	/* one-time setup: the output buffer is cheap but is not worth
	 * allocating on every iteration */
	g_ob = bufnew(128);
	return 0;
}

#ifdef __cplusplus
extern "C"
#endif
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct sd_callbacks cb;
	struct html_renderopt opt;
	struct sd_markdown *md;
	unsigned int extensions;
	unsigned int render_flags;
	size_t max_nesting;
	const uint8_t *doc;
	size_t doc_size;

	/* guard against a zero-length input (and a NULL data pointer) */
	if (size == 0 || data == NULL)
		return 0;

	/* LLVMFuzzerInitialize is optional for some drivers; be defensive */
	if (g_ob == NULL) {
		g_ob = bufnew(128);
		if (g_ob == NULL)
			return 0;
	}

	/* ---- decode the 4-byte configuration header ---- */
	if (size >= 4) {
		extensions = ((unsigned int)data[0] |
			      ((unsigned int)data[1] << 8)) & MKD_KNOWN_EXTENSIONS;
		max_nesting = (size_t)(1u + ((unsigned int)data[2] % MAX_NESTING_FUZZED));
		render_flags = (unsigned int)data[3];
		doc = data + 4;
		doc_size = size - 4;
	} else {
		extensions = MKD_DEFAULT_EXTENSIONS;
		max_nesting = 16; /* same value rc_markdown.c uses */
		render_flags = 0;
		doc = data;
		doc_size = size;
	}

	if (doc_size > MAX_DOC_SIZE)
		doc_size = MAX_DOC_SIZE;

	/* ---- required initialisation ----
	 * struct html_renderopt opt: zeroed, then filled by sdhtml_renderer()
	 * struct sd_callbacks  cb : filled by sdhtml_renderer()
	 * struct sd_markdown *md  : sd_markdown_new(ext, nesting, &cb, &opt) */
	memset(&opt, 0x0, sizeof(opt));
	sdhtml_renderer(&cb, &opt, render_flags);

	md = sd_markdown_new(extensions, max_nesting, &cb, &opt);
	if (md == NULL) /* malloc failure inside the library: nothing to drive */
		return 0;

	/* ---- drive the target ----
	 * ob is the output buffer; md->opaque points at opt, which is still
	 * alive here.  sd_markdown_render() resets md->refs and the footnote
	 * lists itself, and it asserts that both work-buffer stacks are empty
	 * on exit. */
	g_ob->size = 0;
	sd_markdown_render(g_ob, doc, doc_size, md);

	/* ---- teardown: releases the pooled work buffers and the parser ---- */
	sd_markdown_free(md);

	return 0;
}
