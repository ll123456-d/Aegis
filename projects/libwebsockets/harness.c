/*
 * libwebsockets fuzz harness -- LEJP incremental JSON parser
 *
 * Target function (clang-AST-verified public API):
 *   int lejp_parse(struct lejp_ctx *ctx, const unsigned char *json, int len)
 *     include/libwebsockets/lws-lejp.h  (impl: lib/misc/lejp.c)
 *
 * This harness adapts the upstream in-tree target fuzz/fuzz-lejp/main.c
 * (CC0 1.0 public domain).  The whole input is handed to the parser in two
 * chunks at a size/2 split so that both single-shot and partial-input parser
 * states get coverage.  A size_t -> int guard is added so an oversized fuzz
 * input can never turn the parser's "while (len--)" length negative (which
 * would walk off the end of the buffer inside the library).
 *
 * Build notes (syntax / object check only, no full fuzz build):
 *   clang -fsyntax-only -I<src>/include -I<build-with-lws_config.h> harness.c
 */

#include <libwebsockets.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>

/*
 * Fuzzing means constantly feeding the parser garbage, so its rejection
 * logs are expected noise that dominates the runtime.  Set LWS_FUZZ_VERBOSE=1
 * to get them back (eg, when replaying a crash artifact).
 */

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;

	if (!getenv("LWS_FUZZ_VERBOSE"))
		lws_set_log_level(0, NULL);

	return 0;
}

/* path templates exercised while parsing (same as upstream fuzz-lejp) */
static const char * const paths[] = {
	"schema",
	"targets[].name",
	"x.*",
};

static signed char
cb(struct lejp_ctx *ctx, char reason)
{
	(void)ctx;
	(void)reason;

	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct lejp_ctx ctx;
	size_t half;

	/*
	 * lejp_parse() takes an int length.  Cap oversized inputs up front so
	 * the narrowing can never produce a negative len.
	 */
	if (size > (size_t)INT_MAX)
		return 0;

	half = size / 2;

	lejp_construct(&ctx, cb, NULL, paths, LWS_ARRAY_SIZE(paths));

	if (half)
		lejp_parse(&ctx, (const unsigned char *)data, (int)half);
	lejp_parse(&ctx, (const unsigned char *)(data + half), (int)(size - half));

	lejp_destruct(&ctx);

	return 0;
}
