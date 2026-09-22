/*
 * harness.c -- libFuzzer entry point for libplist's JSON parser
 *
 * Equivalent to the existing fuzz/jplist_fuzzer.cc in the source tree (E2E/OSS-Fuzz rank-1 target
 * "jplist_fuzzer"), only C-ification rewriting (reinterpret_cast -> (const char *) explicit cast),
 * Semantics and call sequence are completely identical:
 *
 *     LLVMFuzzerTestOneInput  ->  plist_from_json(data, size, &root)
 *                                 -> jsmn_parse
 *                                 -> parse_primitive / parse_string / parse_array / parse_object
 *                                 -> plist_free(root)
 *
 * API under test:
 *     plist_err_t plist_from_json(const char *json, uint32_t length, plist_t *plist)
 *     Implementation src/jplist.c:674, declaration include/plist/plist.h:725
 *
 * ★ Key constraint (do not modify): absolutely do not copy input into a NUL-terminated temporary buffer, and do not zero-pad.
 *   "buffer not NUL-terminated" is precisely the sole trigger precondition for H1 (parse_primitive line 446 strtol() on token
 *   The sole trigger precondition for pointer out-of-bounds read, heap-buffer-overflow READ). Any strndup/memset
 *   zero-padding would mask this defect.
 *
 * Reproduction: single byte '3' (fuzz/jplist-crashes/clusterfuzz-testcase-minimized-jplist_fuzzer-5486807695884288)
 *
 * Build (Environment Agent reference, verified working):
 *   for f in src/base64.c src/bytearray.c src/hashtable.c src/ptrarray.c src/time64.c \
 *            src/xplist.c src/bplist.c src/jsmn.c src/jplist.c src/plist.c \
 *            libcnary/node_list.c libcnary/node.c; do
 *     clang -g -O1 -fsanitize=address -fno-omit-frame-pointer \
 *           -I include -I src -I libcnary/include -c $f -o .../$f.o
 *   done
 *   # Note 1: src/jplist.c requires an additional -DHAVE_STRNDUP=1, otherwise it errors with
 *   #         "static declaration of 'strndup' follows non-static declaration"
 *   # Note 2: libcnary/cnary.c has its own main(), must be excluded, otherwise it conflicts with libFuzzer's main
 *   clang -g -O1 -fsanitize=fuzzer,address \
 *         -I include -I src -I libcnary/include \
 *         harness.c <objects> -lm -o jplist_fuzzer
 *
 * No global state requiring one-time initialization: plist_from_json does not depend on plist library-level init
 * (no call such as plist_init), therefore LLVMFuzzerInitialize is an empty implementation, used only for
 * Explicitly declare "no build step needed", to prevent future maintainers from assuming an initialization step was missed.
 */

#include <stddef.h>
#include <stdint.h>

#include <plist/plist.h>

/*
 * Wrap the declaration with extern "C" to ensure that even if this file is compiled by clang++,
 * The exported symbol name is still the C symbol LLVMFuzzerTestOneInput expected by libFuzzer.
 */
#ifdef __cplusplus
extern "C" {
#endif

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#ifdef __cplusplus
}
#endif

/*
 * One-time initialization hook. This target has no global state to establish, keep an empty implementation to conform to the entry point convention.
 */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	return 0;
}

/*
 * Called by libFuzzer on each iteration: feeds (data, size) as-is to plist_from_json.
 * Does not parse, does not modify, does not zero-pad — the harness only forwards.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	plist_t root_node = NULL;

	/* Zero-length input has no parsing meaning, and some parsing paths have undefined behavior for empty input, so skip directly */
	if (size == 0) {
		return 0;
	}
	/* plist_from_json's length parameter is uint32_t; overly long input is silently truncated, so skip directly */
	if (size > (size_t)UINT32_MAX) {
		return 0;
	}

	/*
	 * Directly pass the fuzz buffer pointer: this buffer is allocated by libFuzzer and is not guaranteed NUL-terminated,
	 * This is precisely the necessary condition to reach the out-of-bounds read at src/jplist.c:446 strtol (see file header notes).
	 */
	plist_from_json((const char *)data, (uint32_t)size, &root_node);

	/* Unconditional free: on parse failure root_node remains NULL, plist_free(NULL) has an internal null check, safe */
	plist_free(root_node);

	return 0;
}
