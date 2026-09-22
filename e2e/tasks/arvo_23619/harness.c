/*
 * Fuzz harness for json-c -- E2E benchmark target: tokener_parse_ex_fuzzer
 *
 * Driven API:
 *   struct json_object *json_tokener_parse_ex(struct json_tokener *tok,
 *                                             const char *str, int len)
 *
 * This is a 1:1 C translation of the in-tree OSS-Fuzz harness
 * (json-c/fuzz/tokener_parse_ex_fuzzer.cc and src/tokener_parse_ex_fuzzer.cc),
 * so it can be compiled as harness.c as well as harness.cc.
 *
 * Per the benchmark instruction, the ready-made in-tree harness is REUSED
 * verbatim in semantics: the fuzzer's raw bytes are handed to the parser
 * directly.  'str' is deliberately NOT NUL-terminated and 'len' comes from the
 * fuzzer-supplied size, which is exactly what the OSS-Fuzz target does and is
 * required to reach the bug at json_tokener.c:800.
 */
#include <stddef.h>
#include <stdint.h>

#include <json.h>

#ifdef __cplusplus
extern "C" {
#endif

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#ifdef __cplusplus
}
#endif

/*
 * One-time global setup.
 *
 * json-c needs no expensive global initialisation for this target:
 * json_tokener_new() is a cheap calloc() of a small struct (~few dozen bytes)
 * and the parser has no database / config file / locale table to preload.
 * The object is stateful (char_offset, depth, pb, ucs_char, surrogates) and is
 * fully re-initialised by json_tokener_new() for every input, so it must be
 * created inside LLVMFuzzerTestOneInput rather than here -- keeping it global
 * would leak state across inputs and break reproducibility.
 * The symbol is defined anyway so libFuzzer / AFL++ always find an initialiser.
 */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	return 0;
}

/*
 * Fuzz entry point.
 *
 * data/size are the untrusted fuzz bytes: passed straight through as
 * (const char *)data / (int)size.  No NUL termination, no string preprocessing.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct json_tokener *tok;
	struct json_object *obj;

	/* An empty buffer cannot drive any parser state machine branch. */
	if (size == 0)
		return 0;

	tok = json_tokener_new();
	if (tok == NULL)
		return 0;

	/* The (int) cast mirrors the original harness: json_tokener_parse_ex()
	 * takes an int len and libFuzzer's max_len stays far below INT_MAX. */
	obj = json_tokener_parse_ex(tok, (const char *)data, (int)size);

	json_object_put(obj); /* NULL-safe: json_object_put() returns 0 on NULL */
	json_tokener_free(tok);

	return 0;
}
