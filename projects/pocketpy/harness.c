/*
 * VulnPilot fuzz harness -- pocketpy
 * ------------------------------------------------------------------
 * Target : bool py_exec(const char* source, const char* filename,
 *                       enum py_CompileMode mode, py_Ref module)
 *          src/public/CodeExecution.c:144  (declared include/pocketpy/pocketpy.h:187)
 *
 * Path   : source (NUL-terminated) -> SourceData__ctor -> pk_compile
 *          (Lexer__process + Compiler) -> pk_exec -> VM__run_top_frame
 *
 * Build  : must be linked against the pocketpy static objects built from
 *          the C sources under src/ (e.g. `clang -std=c11 -Iinclude
 *          $(find src -name '*.c')`) together with a libFuzzer/AFL++ driver
 *          providing main(). Compile this file as C:
 *          `clang -std=c11 -Iinclude harness.c` (the extern "C" guard below
 *          keeps the entry symbols unmangled if it is built as C++ instead).
 *
 * Notes
 *  - py_initialize() is one-shot and guarded by a static flag; it MUST be
 *    called once here and py_finalize() MUST NEVER be called, otherwise the
 *    pk_finalized flag makes any later py_initialize() abort.
 *  - module == NULL makes py_exec substitute vm->main automatically
 *    (src/public/CodeExecution.c:146 -> pk_exec src/public/CodeExecution.c:39).
 *  - The source string is copied out of the fuzz buffer and NUL-terminated:
 *    SourceData__ctor (src/common/sourcedata.c) stops at the first '\0' and
 *    c11_string__new() uses strlen(), so the fuzz buffer is treated as a
 *    C string truncated at the first embedded NUL byte.
 *  - EXEC_MODE actually *runs* the parsed program, so it can allocate, print
 *    and loop. stdin/stdout are detached from the terminal below so that
 *    print()-heavy inputs do not flood the log and input() returns EOF
 *    instead of blocking on a read.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include "pocketpy.h"

/* Upper bound on the accepted source size. Keeps a single execution cheap
 * (compile + run) and stops the fuzzer from spending seconds inside the
 * compiler on giant inputs. */
#ifndef PK_FUZZ_MAX_SOURCE
#define PK_FUZZ_MAX_SOURCE (64 * 1024)
#endif

/* Wall-clock bound (ms) for one EXEC_MODE run. Only effective when the
 * library is built with -DPK_ENABLE_WATCHDOG=1; otherwise rely on the
 * fuzzer's own -timeout=<n>. Either way an infinite loop in a fuzz input
 * is turned into a TimeoutError / a fuzzer timeout, not a hang. */
#ifndef PK_FUZZ_WATCHDOG_MS
#define PK_FUZZ_WATCHDOG_MS 2000
#endif

/* libFuzzer entry points. Declaring them with C language linkage keeps the
 * symbol names unmangled even if this file is compiled as C++. */
#ifdef __cplusplus
extern "C" {
#endif
int LLVMFuzzerInitialize(int* argc, char*** argv);
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);
#ifdef __cplusplus
}
#endif

/* Expensive, one-time global runtime setup. */
int LLVMFuzzerInitialize(int* argc, char*** argv) {
    (void)argc;
    (void)argv;

    /* One-shot. Never pair with py_finalize(). */
    py_initialize();

#ifndef PK_FUZZ_KEEP_STDIO
    /*
     * EXEC_MODE really executes the program, so `print()` output and
     * `input()` prompts would otherwise dominate the fuzz loop (and
     * `input()` would block forever on a tty stdin). Detach both from the
     * harness: print output is dropped, getchr() sees EOF. Crashes and
     * sanitizer reports are written to stderr and are unaffected.
     */
    if(freopen("/dev/null", "w", stdout) == NULL) { /* non-fatal */ }
    if(freopen("/dev/null", "r", stdin) == NULL) { /* non-fatal */ }
#endif

    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Oversized inputs are not interesting for this target (a huge source
     * only makes the compiler slow). An empty source is a *valid* Python
     * program, so size == 0 is deliberately not skipped. */
    if(size > PK_FUZZ_MAX_SOURCE) return 0;

    /* NUL-terminate a private copy: py_exec requires a C string
     * (SourceData__ctor copies until '\0', c11_string__new uses strlen). */
    char* source = (char*)malloc(size + 1);
    if(source == NULL) return 0;
    if(size > 0) memcpy(source, data, size);
    source[size] = '\0';

    /* Unwinding point: py_clearexc() restores vm->stack.sp and drops any
     * pending unhandled exception, keeping the VM stack balanced across
     * the whole fuzzing session. */
    py_StackRef p0 = py_peek(0);

#if PK_ENABLE_WATCHDOG
    py_watchdog_begin(PK_FUZZ_WATCHDOG_MS);
#endif

    /* Target call. filename is only used in error messages / tracebacks;
     * module == NULL selects vm->main. The return value is irrelevant
     * because py_clearexc() below resets the interpreter state either way. */
    py_exec(source, "<fuzz>", EXEC_MODE, NULL);

#if PK_ENABLE_WATCHDOG
    py_watchdog_end();
#endif

    /* Drop the exception raised by the input and unroll the value stack. */
    py_clearexc(p0);

    free(source);
    return 0;
}
