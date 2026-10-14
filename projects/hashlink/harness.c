/*
 * VulnPilot fuzz harness -- HashLink (Haxe VM) bytecode loader
 * ============================================================
 *
 * Target      : hl_code_read
 * Declared in : src/hlmodule.h:156
 * Defined in  : src/code.c:424
 * Signature   : hl_code *hl_code_read(const unsigned char *data, int size, char **error_msg)
 *
 * hl_code_read() is the primary untrusted-input entry point of the whole VM: it
 * parses an in-memory ".hl" bytecode blob (HLB header, version, ints, floats,
 * string blob, bytes, debug info, types, globals, natives, functions, opcodes,
 * constants) into an hl_code structure. It takes a raw byte pointer + length and
 * needs no global initialization, so it can be driven directly from a single
 * LLVMFuzzerTestOneInput call.
 *
 * Build (done by the Environment agent, shown for reference):
 *   clang -fsanitize=fuzzer,address -I<srcdir>/src -I<srcdir>/include \
 *         harness.c <libhl objects> -lpcre2-16 -lm -lpthread -o hl_code_read_fuzzer
 *
 * This harness only *calls* the library; it never modifies library source.
 */

#include <stdint.h>
#include <stddef.h>
#include <limits.h>
#include <stdlib.h>

#include "hlmodule.h"   /* hl_code_read, hl_code_free, hl_module_alloc,
                           hl_module_init, hl_module_free, hl_code_hash_alloc,
                           hl_code_hash_free, hl_free, hl_global_init (via <hl.h>) */

/* -------------------------------------------------------------------------
 * Optional deeper stages (discovery-agent rank 2 / rank 3 targets).
 *
 * They are OFF by default and opt-in via environment variables, because
 * hl_module_init() calls hl_module_init_natives(), which dlopen()s the Haxe
 * hdll libraries named *inside the bytecode* and calls hl_fatal2() -> abort()
 * for any missing NON-optional native (src/module.c:709-710). Leaving that path
 * enabled by default would turn most crafted inputs into abort()s and drown
 * real memory-safety findings in false positives. Stage 2 also requires a full
 * x86_64 JIT build and a one-time hl_global_init().
 *
 *   HL_FUZZ_STAGE2=1  -> also run hl_module_alloc + hl_module_init(m, 0)
 *   HL_FUZZ_STAGE3=1  -> also run hl_code_hash_alloc + hl_code_hash_free
 * ------------------------------------------------------------------------- */
static int g_stage2 = 0;
static int g_stage3 = 0;

/*
 * libFuzzer entry point for one-time setup. Called once before the first
 * LLVMFuzzerTestOneInput(). We only read the opt-in env vars and, when the
 * module path is requested, bring up the runtime GC once.
 *
 * In C the fuzz entry points already have C linkage; when this file is compiled
 * as C++ it must be declared extern "C" (see harness_report.json).
 */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	const char *e;

	(void)argc;
	(void)argv;

	e = getenv("HL_FUZZ_STAGE2");
	if (e != NULL && e[0] != '\0' && e[0] != '0')
		g_stage2 = 1;

	e = getenv("HL_FUZZ_STAGE3");
	if (e != NULL && e[0] != '\0' && e[0] != '0')
		g_stage3 = 1;

	/* hl_module_init() touches the runtime GC (hl_add_root, JIT helper
	 * allocation, ...), and src/main.c calls hl_global_init() before it.
	 * Stage 1 (hl_code_read) uses a private hl_alloc and needs none of this,
	 * so we only pay for the global GC state when stage 2 is opted in. */
	if (g_stage2)
		hl_global_init();

	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *error_msg = NULL;
	hl_code *code;

	/* Nothing to parse for an empty input: hl_code_read would fail the very
	 * first READ() anyway, so bail out early to avoid spurious noise. */
	if (data == NULL || size == 0)
		return 0;

	/* hl_code_read takes a SIGNED int length. Clamp the size_t to INT_MAX so
	 * the cast is well-defined and we never trigger UB on the conversion. */
	if (size > (size_t)INT_MAX)
		size = (size_t)INT_MAX;

	/* -------- Stage 1 (primary target): parse the bytecode blob ---------- */
	/* error_msg receives a pointer to a STATIC string on failure; it is never
	 * freed by the caller. The input buffer is not retained: hl_code_read
	 * copies out of it via memcpy, so `data` must stay valid only during the
	 * call (libFuzzer guarantees that). */
	code = hl_code_read(data, (int)size, &error_msg);
	if (code == NULL)
		return 0;   /* parse error: hl_code_read already freed its own state */

	/* -------- Stage 2 (opt-in): build and initialize the runtime --------- */
	if (g_stage2) {
		hl_module *m = hl_module_alloc(code);
		if (m != NULL) {
			hl_module_init(m, 0);   /* 0 = no HOT_RELOAD / DUMP / DEBUG */
			hl_module_free(m);
		}
	}

	/* -------- Stage 3 (opt-in): hot-reload hashing ----------------------- */
	if (g_stage3) {
		hl_code_hash *h = hl_code_hash_alloc(code);
		if (h != NULL)
			hl_code_hash_free(h);
	}

	/* -------- Teardown -------------------------------------------------- */
	/* Full teardown idiom used by the project itself (src/main.c:310 and
	 * src/main.c:314): hl_code_free() releases the function allocator, and
	 * hl_free(&code->alloc) releases the block that also holds `code` itself.
	 * Doing both keeps LeakSanitizer quiet across fuzz iterations. After this
	 * `code` is dangling and must not be touched. */
	hl_code_free(code);
	hl_free(&code->alloc);

	return 0;
}
