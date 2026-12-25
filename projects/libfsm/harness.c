/*
 * libFuzzer harness for libfsm's regex front end: re_comp().
 *
 * Target (rank 1, src/libre/re.c:177, declared in include/re/re.h:136):
 *
 *   struct fsm *re_comp(enum re_dialect dialect, re_getchar_fun *f, void *opaque,
 *                       const struct fsm_alloc *alloc, enum re_flags flags,
 *                       struct re_err *err);
 *
 * This is the single untrusted-input entry point above every dialect parser
 * (src/libre/dialect/{pcre,native,sql,glob,like,literal}/parser.c) and above
 * ast_compile(). The high-risk sinks recorded for this project all live below
 * this call:
 *
 *   - sprintf(err->set, ...)  into char set[128]  (struct re_err)
 *   - sprintf/strcpy into char esc[32] via the shared escchar()/snprintdots()
 *     helper (src/libre/dialect/<dialect>/parser.c)
 *   - xmalloc/xcalloc driven by attacker-controlled repeat counts and classes
 *
 * The project's own fuzzer (fuzz/target.c) hard-codes RE_PCRE and passes
 * err == NULL. This harness deliberately differs in two ways, so that the
 * recorded error-buffer sinks are actually exercised:
 *
 *   1. all six dialects are driven, selected by the first fuzz byte, so
 *      coverage spans every generated dialect parser;
 *   2. a real, zeroed `struct re_err` is passed, so the sprintf/strcpy writes
 *      go into a buffer that lives in *this* harness frame (where ASan can
 *      see a stack-buffer-overflow) instead of the parser's internal `dummy`.
 *
 * The harness only forwards bytes: it performs no parsing or transformation
 * of the input beyond NUL-terminating a capped copy of it, which is required
 * because libfsm's fsm_sgetc() reads until it sees '\0'.
 *
 * Build (see the project's fuzz/Makefile): compiled as C99 with the project
 * headers on the include path and linked against libfsm.a + libre.a.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <fsm/fsm.h>   /* fsm_sgetc(), fsm_free() */
#include <re/re.h>     /* re_comp(), enum re_dialect, enum re_flags, struct re_err */

/* The project's own harness caps the pattern at 64 KiB (fuzz/target.c:
 * MAX_FUZZER_DATA). Keep the same bound so the fuzzer cannot be turned into a
 * memory-exhaustion vector by the harness itself. */
#define MAX_PATTERN (64 * 1024)

/* Scratch buffer holding the NUL-terminated copy of the fuzz input.
 * Static (not stack) because it is 64 KiB, and pre-zeroed so that the byte at
 * index `n` is already '\0'; we still write it explicitly for clarity. */
static uint8_t pattern_buf[MAX_PATTERN + 1];

/* Every dialect parser is reachable from re_comp(); index by the first byte so
 * that a mutation of byte 0 switches which generated parser is exercised. */
static const enum re_dialect dialects[] = {
	RE_LIKE,
	RE_LITERAL,
	RE_GLOB,
	RE_NATIVE,
	RE_SQL,
	RE_PCRE
};

/*
 * Flag bits the fuzzer is allowed to set. RE_SAVE_LINKAGE_INFO is deliberately
 * excluded: it only changes internal bookkeeping for later FSM operations and
 * is not part of the untrusted parse surface.
 */
#define FUZZABLE_FLAGS ((unsigned) ( \
	RE_ICASE    | \
	RE_TEXT     | \
	RE_MULTI    | \
	RE_REVERSE  | \
	RE_SINGLE   | \
	RE_ZONE     | \
	RE_ANCHORED | \
	RE_EXTENDED))

/*
 * No global state has to be set up for re_comp(): passing a NULL
 * struct fsm_alloc selects libc malloc/free, and every dialect parser
 * initialises its own lexer/AST state on the stack per call. The entry point
 * is still defined explicitly, as libFuzzer's documented one-time hook, so
 * that any future expensive setup (e.g. a preloaded pattern corpus) has an
 * obvious home rather than being done per input.
 */
int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void) argc;
	(void) argv;

	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct re_err err;
	struct fsm *fsm;
	enum re_dialect dialect;
	enum re_flags flags;
	const char *p;
	size_t n;

	/* An empty input cannot carry a dialect selector; nothing to parse. */
	if (size < 1) {
		return 0;
	}

	n = size;
	if (n > MAX_PATTERN) {
		n = MAX_PATTERN;
	}

	/* Byte 0 chooses the dialect; all six generated parsers are reachable. */
	dialect = dialects[data[0] % (sizeof dialects / sizeof *dialects)];

	/* Byte 1 (when present) chooses the parse flags. */
	flags = 0;
	if (size >= 2) {
		flags = (enum re_flags) (data[1] & FUZZABLE_FLAGS);
	}

	/*
	 * fsm_sgetc() reads through a char ** until it returns EOF at the first
	 * '\0', so the input has to be copied out and NUL-terminated. Cap and
	 * terminate explicitly: the fuzz buffer is not NUL-terminated and may
	 * contain embedded NULs (which simply truncate the pattern, as the real
	 * API would see it).
	 */
	memcpy(pattern_buf, data, n);
	pattern_buf[n] = '\0';

	/*
	 * Zero the error struct before every call. It is written only on the
	 * error paths, but a stale/undefined value would make the parser's
	 * `err->e == RE_ESUCCESS` bookkeeping depend on the previous iteration.
	 */
	memset(&err, 0, sizeof err);
	err.e = RE_ESUCCESS;

	p = (const char *) pattern_buf;

	fsm = re_comp(dialect, fsm_sgetc, &p, NULL, flags, &err);

	/*
	 * NULL is the normal result for a pattern the dialect does not accept;
	 * it is not an error and must not be treated as one.
	 */
	if (fsm != NULL) {
		fsm_free(fsm);
	}

	/*
	 * `err` is only meaningful when the call failed (fsm == NULL) and is
	 * deliberately not inspected here: the harness must not turn a parser
	 * diagnostic into a fuzzer-level assertion.
	 */

	return 0;
}
