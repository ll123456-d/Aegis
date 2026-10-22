/*
 * libFuzzer harness for the Berry scripting language (berry-lang/berry).
 *
 * TARGET (rank 1): be_loadbuffer()
 *     int be_loadbuffer(bvm *vm, const char *name,
 *                       const char *buffer, size_t length);
 *     defined at  src/be_exec.c:213
 *     declared at src/berry.h:2227
 *
 * be_loadbuffer() compiles an in-memory source buffer of arbitrary length and
 * pushes the resulting closure onto the VM stack.  It drives the complete
 * one-pass front end of the interpreter:
 *     be_lexer.c   - scanner, string/number literal decoding
 *     be_parser.c  - recursive-descent parser (depth-bounded by
 *                    BE_MAX_PARSER_DEPTH via enter_recursion/leave_recursion)
 *     be_code.c    - register-allocating code generator
 *
 * NO protected-call scaffolding is required in this harness: be_loadbuffer()
 * calls be_protectedparser() (src/be_exec.c:171), which installs its own
 * be_execprotected() setjmp/longjmp frame around the parser.  A malformed
 * program therefore comes back as a non-zero int error code instead of
 * reaching be_throw()'s _os_abort() path, so the process never aborts on
 * invalid input.
 *
 * The length parameter is authoritative, so the raw fuzz buffer is forwarded
 * verbatim: no NUL termination is needed and embedded NUL bytes / non-UTF-8
 * bytes are treated by the scanner as ordinary source characters.
 *
 * BUILD NOTES (for the Environment Agent):
 *   - Link against the WHOLE libberry static library (every .c file under src/).
 *     be_loadbuffer pulls in be_lexer / be_parser / be_code, and those pull in
 *     be_string / be_gc / be_mem / be_class, so partial linkage will not
 *     resolve.
 *   - Include paths: -Isrc -Idefault   (berry.h lives in src/, berry_conf.h in
 *     default/).
 *   - The generate/ directory is a build-time artifact produced by
 *     "python3 tools/coc/coc -o generate src -c default/berry_conf.h"
 *     (Makefile target `prebuild`, or the CMake target `berry-coc`).
 *     src/be_string.h includes ../generate/be_const_strtab.h, so the coc step
 *     MUST run before anything in src/ compiles.
 *   - Recommended flags mirror the project's own `make test` target:
 *     -fsanitize=address -fsanitize=undefined -fno-omit-frame-pointer -g
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "berry.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Single long-lived VM shared by every fuzz iteration.
 *
 * be_vm_new() allocates the VM, the value stack, the global table and calls
 * be_loadlibs(), which registers baselib/listlib/maplib/rangelib/filelib/
 * byteslib.  That is far too expensive to repeat for every input, so it is
 * done once in LLVMFuzzerInitialize(). */
static bvm *g_vm = NULL;

/* One-time global setup, executed by libFuzzer/AFL++ before the fuzzing loop. */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    g_vm = be_vm_new();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (g_vm == NULL || data == NULL || size == 0) {
        /* Empty input cannot be a program; skip it so we do not report a
         * spurious crash on a zero-length seed. */
        return 0;
    }

    /* Compile the untrusted source text.  The compiler is self-protecting:
     * a syntax error returns a non-zero code (BE_SYNTAX_ERROR etc.) rather
     * than aborting, so the return value is informational only. */
    (void)be_loadbuffer(g_vm, "fuzz", (const char *)data, size);

    /* On success the compiler leaves the new closure on top of the VM stack
     * (m_parser -> var_setclosure + be_incrtop).  On a parse error
     * vm_state_restore() has already reset the stack.  Clearing the frame
     * unconditionally keeps the value stack from growing without bound across
     * iterations.  be_top()/be_pop() are relative to the current frame base. */
    be_pop(g_vm, be_top(g_vm));

    return 0;
}

#ifdef __cplusplus
} /* extern "C" */
#endif
