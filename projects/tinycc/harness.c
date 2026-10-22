/*
 * Aegis fuzz harness -- TinyCC / libtcc
 *
 * Target : int tcc_compile_string(TCCState *s, const char *buf)
 *          libtcc.c:846 -- public, exported entry point of the compiler front
 *          end. It is a one-line forward to static tcc_compile(), which wraps
 *          the whole parse in setjmp/longjmp so malformed input returns -1
 *          instead of aborting the process.
 *
 * Reaches: preprocess() token loop (tccpp.c), recursive-descent parser and
 *          code generator decl()/unary()/expr() (tccgen.c), inline assembler
 *          (tccasm.c), token/symbol tables (tcc_malloc/tcc_mallocz).
 *
 * Input  : raw C source text (the fuzz bytes are the translation unit).
 *
 * Build  : clang -fsanitize=fuzzer,address -I<tinycc-root> harness.c \
 *              <tinycc-root>/libtcc.a -lm -ldl -lpthread
 *
 * Notes  : TCCState is an OPAQUE type (only forward-declared in libtcc.h), so
 *          all initialisation goes through the public API -- there are no
 *          struct fields for the harness to poke at.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include "libtcc.h"

/* libFuzzer's default -max_len is 4096; this is only a hard ceiling so a
 * single input can never make the harness itself allocate pathologically. */
#define FUZZ_MAX_INPUT_SIZE (1u << 20)   /* 1 MiB */

/* ---- process-wide state set up once in LLVMFuzzerInitialize ------------ */
static char *g_lib_path     = NULL;  /* TCC_FUZZ_LIB_PATH     -> -B  */
static char *g_include_path = NULL;  /* TCC_FUZZ_INCLUDE_PATH -> -I  */
static char *g_library_path = NULL;  /* TCC_FUZZ_LIBRARY_PATH -> -L  */

/* Mandatory no-op diagnostic sink.
 * Without an error callback TCC prints every malformed-input diagnostic to
 * stderr (which makes fuzzing unusably slow) and any diagnostic raised while
 * error_set_jmp_enabled == 0 reaches exit(1), killing the fuzzer. */
static void fuzz_error_cb(void *opaque, const char *msg)
{
    (void)opaque;
    (void)msg;
}

static char *dup_env(const char *name)
{
    const char *v = getenv(name);
    char *r;
    size_t n;

    if (v == NULL || *v == '\0')
        return NULL;
    n = strlen(v);
    r = (char *)malloc(n + 1);
    if (r == NULL)
        return NULL;
    memcpy(r, v, n + 1);
    return r;
}

/* One-time setup, run exactly once before any LLVMFuzzerTestOneInput call. */
#if defined(__cplusplus)
extern "C"
#endif
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;

    g_lib_path     = dup_env("TCC_FUZZ_LIB_PATH");
    g_include_path = dup_env("TCC_FUZZ_INCLUDE_PATH");
    g_library_path = dup_env("TCC_FUZZ_LIBRARY_PATH");

    /* Self-test: fail loudly here if the environment cannot even create and
     * configure a TCCState, so a broken build shows up as an initialisation
     * error rather than as a silent no-op fuzzer. */
    {
        TCCState *probe = tcc_new();
        if (probe == NULL) {
            fprintf(stderr, "[harness] FATAL: tcc_new() returned NULL\n");
            return 0;
        }
        tcc_set_error_func(probe, NULL, fuzz_error_cb);
        if (tcc_set_output_type(probe, TCC_OUTPUT_MEMORY) != 0)
            fprintf(stderr, "[harness] warning: tcc_set_output_type() reported errors\n");
        tcc_delete(probe);
    }

    return 0;
}

/* Fuzz entry point. The fuzzer mutates bytes; this harness just forwards them
 * into the compiler front end -- no per-input parsing logic here. */
#if defined(__cplusplus)
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    TCCState *s;
    char *buf;

    /* Guard the empty input: tcc_compile_string() does strlen() on the buffer,
     * so a 0-byte input would be a degenerate no-op. */
    if (data == NULL || size == 0 || size > FUZZ_MAX_INPUT_SIZE)
        return 0;

    /* tcc_compile_string() takes a NUL-terminated string and internally does
     * strlen() + memcpy(), so never hand it libFuzzer's Data pointer directly
     * (it is not NUL-terminated and may contain embedded NULs). */
    buf = (char *)malloc(size + 1);
    if (buf == NULL)
        return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';

    s = tcc_new();
    if (s != NULL) {
        /* MANDATORY: install the no-op error callback before anything that can
         * raise a diagnostic. */
        tcc_set_error_func(s, NULL, fuzz_error_cb);

        /* Optional one-time path overrides (only applied if the env vars are
         * set, so the normal case stays cheap). */
        if (g_lib_path != NULL)
            tcc_set_lib_path(s, g_lib_path);
        if (g_include_path != NULL)
            tcc_add_include_path(s, g_include_path);
        if (g_library_path != NULL)
            tcc_add_library_path(s, g_library_path);

        /* MUST be called before any compilation; also installs the default
         * system include paths. TCC_OUTPUT_MEMORY keeps the whole thing in
         * memory -- no output file is ever produced. */
        tcc_set_output_type(s, TCC_OUTPUT_MEMORY);

        /* ---- the target call ------------------------------------------- */
        /* The return value is intentionally ignored: -1 is the expected,
         * non-crashing result for malformed input and is not a finding. */
        tcc_compile_string(s, buf);

        /* Never call tcc_run() or tcc_relocate() -- compile only. */
        tcc_delete(s);
    }

    free(buf);
    return 0;
}
