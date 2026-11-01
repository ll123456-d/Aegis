/*
 *  libFuzzer harness for Duktape (https://duktape.org/)
 *
 *  Target function: duk_eval_raw()
 *    duk_int_t duk_eval_raw(duk_context *ctx, const char *src_buffer,
 *                           duk_size_t src_length, duk_uint_t flags);
 *    Implemented in src-input/duk_api_compile.c (public line 15).
 *
 *  The harness feeds the raw fuzz input bytes as ECMAScript source text into
 *  duk_eval_raw() with the same flags the public duk_peval_lstring() macro
 *  uses (DUK_COMPILE_EVAL | DUK_COMPILE_SAFE | DUK_COMPILE_NOSOURCE |
 *  DUK_COMPILE_NOFILENAME).  This exercises the full engine pipeline:
 *  lexer -> parser -> bytecode compiler -> executor -> garbage collector,
 *  including all built-ins reachable from script code.
 *
 *  Build (Environment Agent):
 *    clang -fsanitize=fuzzer,address -I prep/nondebug \
 *          harness.c prep/nondebug/duktape.c -lm -o duk_fuzzer
 *
 *  Recommended run flags:
 *    -timeout=10 -rss_limit_mb=2048 -max_len=262144
 *    The per-input timeout is required because ECMAScript source can encode
 *    unbounded loops (e.g. "while(1){}"); the stock prep/nondebug config has
 *    DUK_USE_EXEC_TIMEOUT_CHECK undefined, so the engine itself cannot
 *    interrupt such programs.  Rebuilding the library with a config that
 *    enables DUK_USE_EXEC_TIMEOUT_CHECK (and a hook that returns true after
 *    N ticks) removes the need for the fuzzer-level timeout.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include "duktape.h"

/* Hard cap on input length: keeps memory use of a single eval bounded. */
#define DUK_FUZZ_MAX_INPUT ((size_t) 256 * 1024)

/* Recreate the heap every N inputs to bound accumulated global state. */
#define DUK_FUZZ_HEAP_RESET_EVERY 4096UL

/* Flags used by duk_peval_lstring(); safe (no longjmp escapes the call). */
#define DUK_FUZZ_EVAL_FLAGS \
	(DUK_COMPILE_EVAL | DUK_COMPILE_SAFE | DUK_COMPILE_NOSOURCE | DUK_COMPILE_NOFILENAME)

static duk_context *g_ctx = NULL;
static unsigned long g_iterations = 0;

/*
 *  Create a fresh heap.  Called once at startup from LLVMFuzzerInitialize()
 *  and periodically from LLVMFuzzerTestOneInput() to drop accumulated state
 *  (globals added by previously executed scripts, cached interned strings,
 *  etc.).  Heap creation is ~40x more expensive than a single eval, so it is
 *  never done per input.
 */
static int fuzz_heap_create(void)
{
	g_ctx = duk_create_heap_default();
	return (g_ctx != NULL);
}

/* Release the process-lifetime heap on normal exit so that LeakSanitizer
 * does not report it as a leak. */
static void fuzz_heap_destroy(void)
{
	if (g_ctx != NULL) {
		duk_destroy_heap(g_ctx);
		g_ctx = NULL;
	}
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void) argc;
	(void) argv;

	/* A failed initial heap is reported by TestOneInput as a no-op. */
	(void) fuzz_heap_create();
	(void) atexit(fuzz_heap_destroy);
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	duk_idx_t top;
	duk_int_t rc;

	/* Empty input carries no source text; oversize input is rejected to
	 * keep a single evaluation bounded in time/memory. */
	if (data == NULL || size == 0 || size > DUK_FUZZ_MAX_INPUT) {
		return 0;
	}
	if (g_ctx == NULL) {
		return 0;
	}

	/* Periodically recycle the heap.  Skipped on the first input so the
	 * heap created in LLVMFuzzerInitialize() is actually used. */
	if (g_iterations > 0 && (g_iterations % DUK_FUZZ_HEAP_RESET_EVERY) == 0) {
		duk_destroy_heap(g_ctx);
		g_ctx = NULL;
		if (!fuzz_heap_create()) {
			return 0;
		}
	}
	g_iterations++;

	/* Balance the value stack regardless of what the script leaves behind. */
	top = duk_get_top(g_ctx);

	/* The target call.  rc == 0 on success, non-zero on a caught error
	 * (error value, or undefined for no-result errors, stays on the stack).
	 * DUK_COMPILE_SAFE guarantees no longjmp escapes this call. */
	rc = duk_eval_raw(g_ctx, (const char *) data, (duk_size_t) size, DUK_FUZZ_EVAL_FLAGS);
	(void) rc;

	duk_set_top(g_ctx, top);

	return 0;
}
