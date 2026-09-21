/*
 * Fuzz harness for madmurphy/libconfini (github.com/madmurphy/libconfini).
 *
 * Covers the ranked entry points from target_functions.json:
 *   1. strip_ini_cache   -- primary parser entry (rank 1). Takes a raw writable
 *                           buffer + length, segments the INI source into nodes
 *                           and dispatches each node to f_foreach. Reaches the
 *                           deepest parsing state machine (further_cuts, uncomment,
 *                           unescape_cr_lf, sanitize_section_path, collapse_*,
 *                           qultrim_h, dqultrim_*).
 *   2. load_ini_file     -- FILE* entry point (rank 2), exercised via fmemopen()
 *                           over the fuzz buffer (covers the fseek/ftell/fread path
 *                           in addition to the core parser).
 *   3. ini_string_parse  -- single-node in-place string parser (rank 3).
 *   4. ini_array_split   -- in-place delimiter splitter + per-member callback
 *                           (rank 4).
 *   5. ini_unquote       -- quote/escape processor (rank 5).
 *
 * BUFFER ALLOCATION FIDELITY (CRITICAL -- reproduced verbatim):
 *   Machine finding (static_analysis/static_evidence) flagged strip_ini_cache:
 *     "strip_ini_cache writes ini_source[ini_length] = '\0' unconditionally
 *      (src/confini.c:2621) - a caller buffer of exactly ini_length bytes is
 *      over-written by 1 byte."
 *     "UTF-8 BOM probe reads ini_source[0..2] (src/confini.c:2636-2640) before
 *      ini_length is consulted - potential out-of-bounds read for buffers
 *      smaller than 3 bytes."
 *   The library's own bundled example examples/utilities/load_ini_buffer.h
 *   documents the exact caller contract: `malloc(ini_length)` + `memcpy` +
 *   `strip_ini_cache(ini_cache, ini_length, ...)`. This harness REPRODUCES that
 *   contract verbatim for the rank-1 call: the buffer handed to strip_ini_cache
 *   is malloc(size) -- EXACTLY size bytes, no +1/+8 safety slack -- so the
 *   unconditional `ini_source[ini_length] = '\0'` (confini.c:2621) is a real
 *   1-byte heap over-write that ASan catches at the true boundary. The 3-byte
 *   BOM probe for size<3 is likewise not masked.
 *   Padding/slack here would silently hide the flagged OOB from the fuzzer, so
 *   NONE is added to the strip_ini_cache buffer.
 *
 *   The C-string APIs (ini_unquote / ini_string_parse / ini_array_split) are a
 *   DIFFERENT, explicitly documented contract: they read up to the first NUL
 *   and mutate in place, so they receive a separate NUL-terminated copy
 *   (malloc(size+1), str[size] = '\0'). size+1 is the exact C-string contract,
 *   NOT safety padding. load_ini_file internally mallocs file_size+1 (confini.c
 *   :3205) and owns its own terminator, so the FILE* path is fed a stream of
 *   exactly size bytes via fmemopen.
 *
 * GLOBAL STATE (CRITICAL under UBSAN):
 *   libconfini's INI_IS_IMPLICIT_SUBSTR() macro (confini.h:107) expands to
 *   `CHAR_PTR >= INI_GLOBAL_IMPLICIT_VALUE && CHAR_PTR <=
 *   INI_GLOBAL_IMPLICIT_VALUE + INI_GLOBAL_IMPLICIT_V_LEN`. The two globals
 *   default to NULL / 0 (confini.c:5764-5766), so every call to the C-string
 *   entry points performs `NULL + 0`, which UBSAN flags as "applying zero
 *   offset to null pointer" and aborts under -fno-sanitize-recover=all. We
 *   point the implicit-value globals at a real (zero-length) static buffer once
 *   in LLVMFuzzerInitialize via ini_global_set_implicit_value().
 *
 * DIALECT COVERAGE:
 *   The IniFormat bitfield is not fuzzed as a parameter (the fuzzer only
 *   mutates bytes), so the dialect is derived from the first input byte and
 *   toggles between the two documented extremes INI_DEFAULT_FORMAT and
 *   INI_UNIXLIKE_FORMAT. Mutating data[0] flips the dialect, doubling parser
 *   branch coverage.
 *
 * CALL ORDER:
 *   strip_ini_cache (rank 1) is deliberately called LAST. Under ASan every
 *   non-empty input aborts at the confirmed 1-byte heap over-write (confini.c
 *   :2621); placing it last means the four safe entry points above still run to
 *   completion on every input, feeding coverage feedback to the fuzzer before
 *   the reproduced bug trips the sanitizer.
 */

#define _GNU_SOURCE /* fmemopen() for the load_ini_file path (glibc extension) */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

#include "confini.h"

/* No-op dispatcher. Must return 0 so PART TWO dispatch logic actually runs
 * (if f_foreach were NULL, parsing would stop after PART ONE). */
static int disp_cb(IniDispatch *dispatch, void *user_data)
{
	(void)dispatch;
	(void)user_data;
	return 0;
}

/* No-op per-member callback for ini_array_split. */
static int str_cb(char *ini_string, size_t string_length, size_t string_num,
                  IniFormat format, void *user_data)
{
	(void)ini_string;
	(void)string_length;
	(void)string_num;
	(void)format;
	(void)user_data;
	return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;

	/* Point libconfini's implicit-value globals at a real, zero-length buffer.
	 * This keeps INI_IS_IMPLICIT_SUBSTR() free of NULL-pointer arithmetic
	 * (UBSAN abort otherwise) without changing parse semantics. The library
	 * documents this function as "use only once at beginning of execution". */
	static char implicit_value[1] = { '\0' };
	ini_global_set_implicit_value(implicit_value, 0);

	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *buf = NULL;
	char *str = NULL;
	IniFormat format;

	if (size == 0) {
		return 0;
	}

	/* Dialect toggle: flip between the two documented format presets by
	 * mutating the first byte. data[0] is valid because size == 0 returned
	 * above. */
	format = (data[0] & 1) ? INI_DEFAULT_FORMAT : INI_UNIXLIKE_FORMAT;

	/* Rank 1 / rank 2 buffer: EXACTLY `size` bytes -- the caller contract
	 * documented by the bundled examples/utilities/load_ini_buffer.h.
	 * No +1/+8 slack: strip_ini_cache unconditionally writes
	 * ini_source[ini_length] = '\0' (confini.c:2621) and probes up to 3 bytes
	 * for a UTF-8 BOM before consulting ini_length (confini.c:2636-2640);
	 * an exact-size allocation reproduces the flagged heap over-write / OOB
	 * read at the true boundary so ASan can catch it. */
	buf = (char *)malloc(size);
	if (buf == NULL) {
		return 0;
	}
	memcpy(buf, data, size);

	/* NUL-terminated copy for the C-string APIs (ini_unquote, ini_string_parse,
	 * ini_array_split). size+1 is the exact C-string contract (data + NUL),
	 * not padding. */
	str = (char *)malloc(size + 1);
	if (str == NULL) {
		free(buf);
		return 0;
	}
	memcpy(str, data, size);
	str[size] = '\0';

	/* Rank 2: FILE* I/O path via a seekable in-memory stream. load_ini_file
	 * mallocs file_size+1 internally (confini.c:3205) and owns its own NUL, so
	 * feeding it a stream of exactly `size` bytes is the correct contract. */
	{
		FILE *stream = fmemopen(buf, size, "rb");
		if (stream != NULL) {
			load_ini_file(stream, format, NULL, disp_cb, NULL);
			fclose(stream);
		}
	}

	/* Rank 3: single-node string parser (in place). */
	ini_string_parse(str, format);

	/* Rank 5: quote/escape processor (in place). */
	ini_unquote(str, format);

	/* Rank 4: delimiter split + per-member callback. */
	ini_array_split(str, INI_COMMA, format, str_cb, NULL);

	/* Rank 1: full INI document parser over the exact-size buffer + length.
	 * Called LAST: under ASan every non-empty input aborts at the confirmed
	 * 1-byte heap over-write ini_source[ini_length] = '\0' (confini.c:2621). */
	strip_ini_cache(buf, size, format, NULL, disp_cb, NULL);

	free(str);
	free(buf);
	return 0;
}

#ifdef __cplusplus
}
#endif
