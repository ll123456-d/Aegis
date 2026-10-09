/*
 * harness.c - libFuzzer / AFL++ entry point for libfyaml
 *
 * Target (rank 1): fy_document_build_from_string()
 *   struct fy_document *fy_document_build_from_string(const struct fy_parse_cfg *cfg,
 *                                                     const char *str, size_t len)
 *   (src/lib/fy-doc.c:3401, verified with clang_ast_extract.py)
 *
 * Design notes
 * ------------
 *  - Layout of the fuzz buffer: the LAST byte is a flag selector, the remaining
 *    bytes are the YAML payload.  Putting the selector at the end keeps an
 *    unmodified YAML seed file (the 185 in-tree *.yaml files) directly usable as
 *    a corpus entry; only the trailing byte is spent on flag selection.
 *  - The payload is passed with its REAL length, never FY_NT.  FY_NT == (size_t)-1
 *    would make the callee call strlen() (unsafe for non-NUL-terminated fuzz data)
 *    and would hide embedded NULs; the true length exercises embedded-NUL and
 *    mid-UTF-8 truncation paths.
 *  - The non-NULL path sweeps the flag combinations named in
 *    target_functions.json[recommended_flag_values]; the library's historical
 *    crashes required specific flag combinations, so flags must vary, not only bytes.
 *  - cfg == NULL is exercised for a single rare selector value (0xff); the library
 *    then applies doc_parse_default_cfg (fy-doc.c:3340-3341).  It is kept rare
 *    because that path builds its own internal diagnostic object (fy-parse.c:783),
 *    whose error output cannot be redirected and would otherwise flood stderr.
 *  - fy_document_destroy() is called on every non-NULL result, so the historical
 *    parse/emit error-path leaks are not carried across iterations.
 *
 * Build: needs only the public headers (-I include) plus the library objects.
 *
 * Language: C.  A C++ translation unit cannot be used here because including
 * <libfyaml.h> from C++ fails inside the library header itself
 * (include/libfyaml/libfyaml-atomics.h:436 -> the atomic_fetch_* fallback macro
 * at :162 references the undeclared identifier __ptr instead of _ptr).  That is
 * a pre-existing library header bug; the harness must not patch library sources,
 * so the harness stays in C.
 */

/* Keep posix_memalign() (used by include/libfyaml/libfyaml-align.h) visible
 * when compiling with a strict -std=cNN. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include <libfyaml.h>

/* ------------------------------------------------------------------ */
/* One-time global state                                              */
/* ------------------------------------------------------------------ */

/*
 * A single process-wide diagnostic object whose output callback discards
 * everything, so parsing errors probed by the fuzzer do not flood stderr.
 *
 * NOTE: fy-diag.c:402-404 tests `cfg.fp` BEFORE `cfg.output_fn`, and
 * fy_diag_cfg_default() sets fp = stderr (fy-diag.c:661-...).  The fp must
 * therefore be cleared explicitly, otherwise stderr still wins and the sink is
 * never reached.
 *
 * The object is refcounted by fy_parse_setup()/fy_parse_cleanup()
 * (fy-parse.c:781-789), so it is safe to hand to every iteration.
 */
static struct fy_diag *fuzz_diag;

static void fuzz_diag_sink(struct fy_diag *diag, void *user,
			   const char *buf, size_t len)
{
	(void)diag;
	(void)user;
	(void)buf;
	(void)len;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	struct fy_diag_cfg dcfg;

	(void)argc;
	(void)argv;

	fy_diag_cfg_default(&dcfg);
	dcfg.fp = NULL;				/* must precede output_fn: fy-diag.c:402 */
	dcfg.user = NULL;
	dcfg.output_fn = fuzz_diag_sink;
	fuzz_diag = fy_diag_create(&dcfg);	/* may be NULL -> library default */

	return 0;
}

/* ------------------------------------------------------------------ */
/* Flag sweep                                                         */
/* ------------------------------------------------------------------ */

/*
 * Struct fy_parse_cfg has exactly 4 fields (clang-verified):
 *   { const char *search_path; enum fy_parse_cfg_flags flags;
 *     void *userdata; struct fy_diag *diag; }
 * It is zero-initialized with memset() exactly as the in-tree regression suite
 * test/libfyaml-test-fuzzing.c does with `struct fy_parse_cfg cfg = {0};`.
 *
 * FYPCF_DISABLE_DEPTH_LIMIT is deliberately NOT swept: it disables the guard
 * that prevents stack exhaustion on deeply nested input, which would turn every
 * deeply-nested case into an expected stack-overflow crash and drown the real
 * signal.
 */
static const unsigned int flag_sets[] = {
	FYPCF_RESOLVE_DOCUMENT | FYPCF_YPATH_ALIASES,
	FYPCF_RESOLVE_DOCUMENT | FYPCF_DISABLE_BUFFERING | FYPCF_YPATH_ALIASES |
		FYPCF_ALLOW_DUPLICATE_KEYS,
	FYPCF_RESOLVE_DOCUMENT | FYPCF_PREFER_RECURSIVE | FYPCF_YPATH_ALIASES,
	FYPCF_COLLECT_DIAG | FYPCF_RESOLVE_DOCUMENT | FYPCF_DISABLE_RECYCLING |
		FYPCF_DISABLE_BUFFERING | FYPCF_YPATH_ALIASES |
		FYPCF_ALLOW_DUPLICATE_KEYS,
	FYPCF_DISABLE_BUFFERING | FYPCF_DISABLE_ACCELERATORS | FYPCF_PARSE_COMMENTS,
	FYPCF_JSON_FORCE | FYPCF_RESOLVE_DOCUMENT,
	FYPCF_DEFAULT_VERSION_1_1 | FYPCF_RESOLVE_DOCUMENT |
		FYPCF_ALLOW_DUPLICATE_KEYS,
	FYPCF_SLOPPY_FLOW_INDENTATION | FYPCF_PREFER_RECURSIVE |
		FYPCF_RESOLVE_DOCUMENT,
	FYPCF_DEFAULT_VERSION_1_2 | FYPCF_DISABLE_BUFFERING | FYPCF_YPATH_ALIASES,
};

#define FLAG_SET_COUNT (sizeof(flag_sets) / sizeof(flag_sets[0]))

/* Selector value that routes to the cfg == NULL code path. */
#define NULL_CFG_SELECTOR 0xff

/* ------------------------------------------------------------------ */
/* Fuzz entry point                                                   */
/* ------------------------------------------------------------------ */

#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const struct fy_parse_cfg *cfgp = NULL;
	struct fy_parse_cfg cfg;
	struct fy_document *fyd;
	unsigned int sel;
	size_t plen;

	/* Need at least one payload byte plus the flag-selector byte. */
	if (size < 2)
		return 0;

	sel = (unsigned int)data[size - 1];
	plen = size - 1;

	if (sel != NULL_CFG_SELECTOR) {
		memset(&cfg, 0, sizeof(cfg));		/* as the in-tree tests do */
		cfg.flags = (enum fy_parse_cfg_flags)flag_sets[sel % FLAG_SET_COUNT];
		cfg.search_path = NULL;
		cfg.userdata = NULL;
		cfg.diag = fuzz_diag;
		cfgp = &cfg;
	}
	/* sel == NULL_CFG_SELECTOR -> cfgp stays NULL: library defaults apply */

	/*
	 * One-shot parse of the untrusted buffer through the whole
	 * scanner/parser state machine (fy_parse_private, fy-parse.c).
	 * plen is the real length; deliberately not FY_NT.
	 */
	fyd = fy_document_build_from_string(cfgp, (const char *)data, plen);

	/* NULL on parse error; guard before destroying. */
	if (fyd)
		fy_document_destroy(fyd);

	return 0;
}
