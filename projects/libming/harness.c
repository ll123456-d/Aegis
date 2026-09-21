/*
 * <system> fuzz harness for libming (SWF output library)
 *
 * Target function: newSWFPrebuiltClip_fromInput(SWFInput)
 *   - Complete SWF parsing entry point: openswf() header parsing + zlib
 *     inflate (CWS) + full tag dispatch (shape/text/placeobject/button/
 *     sprite/morphshape/...).
 *   - Historical CVE rich code: fromswf.c openswf fsize underflow
 *     (z.avail_out = res->fsize - 8 -> oversized alloc), CVE-2017-16883,
 *     CVE-2018-6315, CVE-2018-7876 related paths.
 *
 * Initialization (LLVMFuzzerInitialize):
 *   - Ming_init()              : reset global counters (SWF_gNumCharacters
 *                                = 0, SWF_versionNum = 5, ...).
 *   - Ming_setErrorFunction()  : replace the default error handler that
 *                                calls exit(EXIT_FAILURE) with a no-op, so
 *                                malformed SWF input reports an error and
 *                                returns instead of killing the fuzzer.
 *   - Ming_setWarnFunction()   : silence stderr warnings (optional).
 *
 * Input mapping:
 *   fuzz bytes -> newSWFInput_bufferCopy(data, size) -> SWFInput
 *             -> newSWFPrebuiltClip_fromInput(input)  -> full parse
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "ming.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- no-exit error/warn handlers --------------------------------------- */

static void
fuzz_error_handler(const char *msg, ...)
{
	/* libming's default error handler (_SWF_error -> error_default)
	 * calls exit(EXIT_FAILURE). During fuzzing parse errors are
	 * expected on arbitrary inputs, so we must NOT exit: just swallow
	 * the message and let the caller return/clean up. */
	(void)msg;
}

static void
fuzz_warn_handler(const char *msg, ...)
{
	(void)msg;
}

/* ---- one-time setup ----------------------------------------------------- */

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	Ming_init();
	Ming_setErrorFunction(fuzz_error_handler);
	Ming_setWarnFunction(fuzz_warn_handler);
	return 0;
}

/* ---- per-input fuzz entry ---------------------------------------------- */

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	SWFInput input;
	SWFPrebuiltClip clip;

	/* Minimum valid SWF header is 8 bytes:
	 *   'FWS'|'CWS' (3) + version (1) + fsize (4).
	 * Below that openswf() would read uninitialized header bytes. */
	if (size < 8)
		return 0;

	/* newSWFInput_bufferCopy() takes an `int length` and does
	 * malloc(length) + memcpy. Cap input so the size_t->int cast can
	 * never wrap to a negative/huge allocation (1 MiB is plenty for a
	 * single SWF test case). */
	if (size > 0x100000)
		return 0;

	input = newSWFInput_bufferCopy((unsigned char *)data, (int)size);
	if (input == NULL)
		return 0;

	clip = newSWFPrebuiltClip_fromInput(input);
	if (clip != NULL)
		destroySWFPrebuiltClip(clip);

	/* NOTE on ownership:
	 *   - Uncompressed (FWS): swf->input == `input`; readtag_file has
	 *     finished consuming it by the time fromInput returns, so
	 *     destroying it here is safe.
	 *   - Compressed (CWS): openswf() replaces `input` with a new
	 *     allocedBuffer and newSWFPrebuiltClip_fromInput destroys that
	 *     new one itself (swf->compressed branch); the bufferCopy input
	 *     we created is independent and safe to destroy here. */
	destroySWFInput(input);

	return 0;
}

#ifdef __cplusplus
} /* extern "C" */
#endif
