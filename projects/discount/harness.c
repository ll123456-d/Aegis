/*
 * harness.c -- libFuzzer entry point for discount (libmarkdown 3.0.2.0)
 *
 * Target: mkd_string() (mkdio.c:181, symbol mkd3_string) -- the primary
 * buffer entry point, plus the two other high-value buffer entry points
 * ranked by the Target Discovery Agent:
 *
 *   rank 1  Document *mkd_string(const char *buf, int len, mkd_flag_t *flags)
 *   rank 2  Document *gfm_string(const char *buf, int len, mkd_flag_t *flags)
 *   rank 3  int       mkd_line(char *bfr, int size, char **res, mkd_flag_t *flags)
 *
 * One input drives all three entry points so the block-level state machine
 * (mkd_compile, markdown.c:1553), the render stage (mkd_document,
 * generate.c:2141), the TOC/anchor string munging (toc.c uniquename) and the
 * single-line inline grammar (generate.c ___mkd_reparse) are all reachable
 * from a single corpus.
 *
 * Input layout (byte 0 is a control byte, the rest is the Markdown document):
 *
 *   data[0]      control byte. Low 3 bits select one of 8 curated flag
 *                combinations (see apply_flag_set). The remaining 5 bits are
 *                reserved / ignored so future extensions stay compatible.
 *   data[1..]    raw untrusted Markdown, forwarded verbatim to the parser.
 *
 * The control byte lets the fuzzer steer the flag bitmap (MKD_TOC,
 * MKD_FENCEDCODE, MKD_EXTENDED_ATTR, MKD_STRICT, MKD_EXTRA_FOOTNOTE, ...)
 * while every remaining byte still reaches the parser as literal input.
 *
 * Build (the Environment Agent links this against the libmarkdown objects):
 *   clang -fsanitize=fuzzer,address -I <source_root> harness.c *.o -o fuzz_mkd
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "mkdio.h"   /* public API: MMIOT (== Document), mkd_flag_t, MKD_* flags */

/*
 * Upper bound on the document length handed to the parser.  The Cstring
 * size/alloc counters inside the library are plain `int` (cstring.h:19), so
 * unbounded input sizes turn benign growth arithmetic into integer overflow
 * and multi-GB allocations.  Capping keeps each iteration fast and keeps the
 * fuzzer focused on parser logic rather than allocator exhaustion.  The cap is
 * well below INT_MAX, so the (int) casts below are always lossless.
 */
#define MKD_FUZZ_MAX_INPUT (1024u * 1024u)

/* Pristine flag blob allocated once in LLVMFuzzerInitialize; copied per input
 * so that no flag state can leak between iterations (reproducibility). */
static mkd_flag_t *g_flags_template = NULL;

#ifdef __cplusplus
extern "C" {
#endif

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#ifdef __cplusplus
}
#endif

/*
 * One-time global setup.  mkd_initialize() seeds the library RNG (setup.c:24);
 * it is idempotent and mkd_compile() also calls it, but doing it here keeps
 * the per-input path free of one-time work.
 */
int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;

    mkd_initialize();
    g_flags_template = mkd_flags();   /* calloc()'d, zero-initialised bitmap */
    return 0;
}

/*
 * Map the low 3 bits of the control byte onto a curated set of flag
 * combinations.  All of these enable parser features that the profile
 * flagged as interesting sinks:
 *
 *   0  no flags                       -- baseline
 *   1  MKD_FENCEDCODE                 -- fenced code blocks
 *   2  MKD_TOC + MKD_IDANCHOR         -- toc.c uniquename/decollide + anchors
 *   3  MKD_EXTENDED_ATTR + MKD_GITHUBTAGS
 *   4  MKD_STRICT                     -- strict Markdown.pl semantics
 *   5  MKD_EXTRA_FOOTNOTE + MKD_DLEXTRA + MKD_DLDISCOUNT
 *   6  MKD_LATEX + MKD_AUTOLINK + MKD_SAFELINK + MKD_URLENCODEDANCHOR
 *   7  all of the above combined
 */
static void
apply_flag_set(mkd_flag_t *flags, unsigned ctrl)
{
    switch (ctrl & 7u) {
    case 0:
        break;
    case 1:
        mkd_set_flag_num(flags, MKD_FENCEDCODE);
        break;
    case 2:
        mkd_set_flag_num(flags, MKD_TOC);
        mkd_set_flag_num(flags, MKD_IDANCHOR);
        break;
    case 3:
        mkd_set_flag_num(flags, MKD_EXTENDED_ATTR);
        mkd_set_flag_num(flags, MKD_GITHUBTAGS);
        break;
    case 4:
        mkd_set_flag_num(flags, MKD_STRICT);
        break;
    case 5:
        mkd_set_flag_num(flags, MKD_EXTRA_FOOTNOTE);
        mkd_set_flag_num(flags, MKD_DLEXTRA);
        mkd_set_flag_num(flags, MKD_DLDISCOUNT);
        break;
    case 6:
        mkd_set_flag_num(flags, MKD_LATEX);
        mkd_set_flag_num(flags, MKD_AUTOLINK);
        mkd_set_flag_num(flags, MKD_SAFELINK);
        mkd_set_flag_num(flags, MKD_URLENCODEDANCHOR);
        break;
    case 7:
    default:
        mkd_set_flag_num(flags, MKD_FENCEDCODE);
        mkd_set_flag_num(flags, MKD_TOC);
        mkd_set_flag_num(flags, MKD_IDANCHOR);
        mkd_set_flag_num(flags, MKD_EXTENDED_ATTR);
        mkd_set_flag_num(flags, MKD_GITHUBTAGS);
        mkd_set_flag_num(flags, MKD_STRICT);
        mkd_set_flag_num(flags, MKD_EXTRA_FOOTNOTE);
        mkd_set_flag_num(flags, MKD_DLEXTRA);
        mkd_set_flag_num(flags, MKD_DLDISCOUNT);
        mkd_set_flag_num(flags, MKD_LATEX);
        mkd_set_flag_num(flags, MKD_AUTOLINK);
        mkd_set_flag_num(flags, MKD_SAFELINK);
        mkd_set_flag_num(flags, MKD_URLENCODEDANCHOR);
        break;
    }
}

/*
 * Full parse -> compile -> render -> teardown pipeline.
 * `gfm` selects gfm_string() (rank 2, hard-newline + pandoc header path)
 * instead of mkd_string() (rank 1).
 *
 * Buffer ownership:
 *   mkd_document() returns a pointer INTO the Document's own output Cstring
 *   -> must NOT be freed by the caller.
 *   mkd_toc() and mkd_css() strdup() a fresh heap buffer
 *   -> MUST be freed by the caller.
 *   mkd_cleanup() releases everything the Document owns.
 */
static void
run_document_pipeline(mkd_flag_t *flags, const uint8_t *buf, size_t len, int gfm)
{
    MMIOT *doc;
    char *out = NULL;

    doc = gfm ? gfm_string((const char *)buf, (int)len, flags)
              : mkd_string((const char *)buf, (int)len, flags);
    if (!doc)
        return;                 /* only fails on allocation failure */

    if (mkd_compile(doc, flags)) {
        /* render stage (generate.c:2141) -- drives the inline/span generator */
        out = NULL;
        mkd_document(doc, &out);        /* owned by doc; not freed here */

        /* toc.c uniquename/decollide string path, only when MKD_TOC is set */
        out = NULL;
        mkd_toc(doc, &out);
        free(out);

        /* css.c style-block extraction */
        out = NULL;
        mkd_css(doc, &out);
        free(out);
    }

    /* teardown: exercises the recursive ___mkd_freeLines/___mkd_freeParagraph
     * walk (resource.c:29, resource.c:36) */
    mkd_cleanup(doc);
}

/*
 * Single-line inline parser (rank 3).  mkd_line() takes a non-const `char *`,
 * so hand it a private, NUL-terminated copy: the library provably only reads
 * the buffer (push() at generate.c:35 copies it into a Cstring), but a private
 * copy keeps the harness free of any const-casting UB and guarantees the
 * trailing NUL that some inline helpers expect.
 */
static void
run_line_pipeline(mkd_flag_t *flags, const uint8_t *buf, size_t len)
{
    char *copy;
    char *res = NULL;

    copy = (char *)malloc(len + 1);
    if (!copy)
        return;

    if (len)
        memcpy(copy, buf, len);
    copy[len] = '\0';

    mkd_line(copy, (int)len, &res, flags);   /* res is strdup()'d by the lib */
    free(res);
    free(copy);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const uint8_t *buf;
    size_t len;
    unsigned ctrl;
    mkd_flag_t *flags;

    /*
     * Byte 0 is the control byte; bytes 1.. are the Markdown document.
     * size == 0 is handled without dereferencing `data`, which keeps the
     * historical zero-length regression case (tests/crash.t) reachable.
     */
    if (size > 0) {
        ctrl = data[0];
        buf  = data + 1;
        len  = size - 1;
    } else {
        ctrl = 0;
        buf  = (const uint8_t *)"";
        len  = 0;
    }

    if (len > MKD_FUZZ_MAX_INPUT)
        len = MKD_FUZZ_MAX_INPUT;

    flags = g_flags_template ? mkd_copy_flags(g_flags_template) : mkd_flags();
    if (!flags)
        return 0;

    apply_flag_set(flags, ctrl);

    /* rank 1 (+ rank 4 mkd_compile, rank 5 mkd_document) */
    run_document_pipeline(flags, buf, len, 0);
    /* rank 2: different input-assembly path (hard newlines + pandoc header) */
    run_document_pipeline(flags, buf, len, 1);
    /* rank 3: inline parser without the block-level state machine */
    run_line_pipeline(flags, buf, len);

    mkd_free_flags(flags);
    return 0;
}
