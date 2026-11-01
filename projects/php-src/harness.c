/*
 * Fuzz harness for the PHP unserialize engine: php_var_unserialize().
 *
 * Target:   PHPAPI int php_var_unserialize(zval *rval, const unsigned char **p,
 *                                           const unsigned char *max,
 *                                           php_unserialize_data_t *var_hash);
 *           (ext/standard/php_var.h, implemented in ext/standard/var_unserializer.re)
 *
 * This target is the parser behind unserialize(); it consumes attacker controlled
 * bytes and is a directly reachable memory-safety surface. The structure below
 * mirrors the upstream in-tree harness sapi/fuzzer/fuzzer-unserialize.c so that it
 * links against the project's own fuzzer SAPI support library (fuzzer-sapi.c):
 * build it together with sapi/fuzzer/fuzzer-sapi.c, exactly like the in-tree
 * php-fuzz-unserialize target.
 *
 * Build/link requirement:
 *   link with sapi/fuzzer/fuzzer-sapi.c (FUZZER_COMMON_OBJS) and the PHP core.
 */

/* System headers first: PHP's headers rely on libc declarations already being
 * present (e.g. strnlen) when not configured with feature-test macros. */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fuzzer.h"

#include "Zend/zend.h"
#include <main/php_config.h>
#include "main/php_main.h"

#include "fuzzer-sapi.h"

#include "ext/standard/php_var.h"

/* Bound per-input work: the fuzzer only needs the prefix to reach parser paths. */
#define MAX_INPUT_SIZE (64 * 1024)

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	/* One-time global startup: SAPI module registration, INI defaults,
	 * extension/module startup. Must NOT run per input. */
	fuzzer_init_php(NULL);

	/* Intentionally no fuzzer_shutdown_php(): the process is short lived. */
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0) {
		return 0;
	}

	if (size > MAX_INPUT_SIZE) {
		size = MAX_INPUT_SIZE;
	}

	if (fuzzer_request_startup() == FAILURE) {
		return 0;
	}

	/* php_var_unserialize() works on a NUL terminated copy; the engine still
	 * bounds all reads by `max`, but keeping the trailing byte makes the
	 * payload also safe for any strlen-style diagnostic path. */
	unsigned char *payload = malloc(size + 1);
	if (payload == NULL) {
		fuzzer_request_shutdown();
		return 0;
	}
	memcpy(payload, data, size);
	payload[size] = '\0';

	/* Gives the engine a valid execute_data frame for error/exception paths. */
	fuzzer_setup_dummy_frame();

	{
		const unsigned char *cursor = payload;
		const unsigned char *end = payload + size;
		zval result;
		ZVAL_UNDEF(&result);

		php_unserialize_data_t var_hash;
		PHP_VAR_UNSERIALIZE_INIT(var_hash);

		php_var_unserialize(&result, &cursor, end, &var_hash);

		PHP_VAR_UNSERIALIZE_DESTROY(var_hash);

		/* Safe for IS_UNDEF (nothing to release) and for fully parsed values. */
		zval_ptr_dtor(&result);
	}

	free(payload);

	fuzzer_request_shutdown();
	return 0;
}
