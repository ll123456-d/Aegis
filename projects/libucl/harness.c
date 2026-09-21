/*
 * libucl fuzz harness -- central format-dispatch entry point.
 *
 * Target: ucl_parser_add_chunk_full()
 *   bool ucl_parser_add_chunk_full(struct ucl_parser *parser,
 *                                  const unsigned char *data, size_t len,
 *                                  unsigned priority,
 *                                  enum ucl_duplicate_strategy strat,
 *                                  enum ucl_parse_type parse_type);
 *
 * UCL_PARSE_AUTO routes the untrusted bytes to all three in-tree parsers
 * based on the first byte:
 *   - 0x80..0xff -> MessagePack           (ucl_parse_msgpack)
 *   - '('        -> Canonical S-expressions (ucl_parse_csexp)
 *   - anything else -> UCL/JSON text      (ucl_state_machine)
 * so a single harness covers the full untrusted-input surface (incl. the
 * historically buggy msgpack decoder and UCL text number/multiline paths).
 *
 * Allocation fidelity (CRITICAL):
 *   ucl_parser_add_chunk_full consumes exactly `len` bytes from `data`
 *   (src/ucl_parser.c: chunk->begin = data; chunk->end = begin + len) and
 *   never NUL-terminates or over-reads by contract. We therefore forward the
 *   fuzzer buffer verbatim with its exact size -- no padding, no +N guard
 *   slack, no NUL terminator -- so ASan observes the real allocation boundary
 *   and any out-of-bounds read/write in the parsers fires.
 *
 *   len == 0 is handled gracefully by the library (creates an empty top
 *   object, src/ucl_parser.c:3100-3111), so no size guard is required and the
 *   empty-input path is itself exercised.
 *
 * Global state: none required. Each iteration creates a fresh parser with
 * ucl_parser_new() and frees it with ucl_parser_free(). LLVMFuzzerInitialize
 * is provided (empty) for symmetry; libFuzzer calls it when present.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>

#include "ucl.h"

#ifdef __cplusplus
extern "C" {
#endif

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	/* No expensive one-time setup required: ucl_parser_new() is cheap and
	 * owns all parser state per input. */
	(void)argc;
	(void)argv;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct ucl_parser *parser = ucl_parser_new(UCL_PARSER_KEY_LOWERCASE);
	if (parser == NULL) {
		return 0;
	}

	if (ucl_parser_add_chunk_full(parser, (const unsigned char *)data, size,
					0, UCL_DUPLICATE_APPEND, UCL_PARSE_AUTO)) {
		/* Exercise the constructed object tree + refcount lifecycle. */
		ucl_object_t *obj = ucl_parser_get_object(parser);
		if (obj != NULL) {
			ucl_object_unref(obj);
		}
	}

	ucl_parser_free(parser);
	return 0;
}

#ifdef __cplusplus
}
#endif
