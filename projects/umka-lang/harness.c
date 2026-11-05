// libFuzzer harness for the Umka compiler front end.
//
// Target: umkaCompile(Umka *) -- the public embedding entry point that takes an
// in-memory Umka program from umkaInit() and runs it through the complete
// compiler front end: lexer, recursive-descent parser, type checker, static
// printf/scanf format validation and bytecode generation.
//
// The fuzzer bytes are used verbatim as the source text of the main program.
// A fresh Umka context is built for every input because compile errors unwind
// with longjmp() (umka_api.c:compileError) and leave the context partially
// built; reusing it across inputs is not supported by the library.
//
// Sandboxing: umkaInit() is called with fileSystemEnabled = false and
// implLibsEnabled = false, matching the CLI "-sandbox" mode. The rtl file and
// system externs become refusal stubs and .umi native libraries are never
// dlopen()ed, so the fuzzer cannot execute native code or write files through
// the script. (Import statements of modules that are not registered in memory
// still fall back to fopen() during compilation; those reads are bounded and
// failures are reported through the normal compile-error longjmp path.)

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "umka_api.h"

// The CLI interpreter uses 1 * 1024 * 1024 stack slots (8 MB). Here only
// compilation happens -- no bytecode is executed -- so the VM stack is never
// used; its entire 8 MB page is nevertheless zeroed by chunkAlloc() on every
// umkaInit(). Keeping the CLI size therefore costs ~85% of the fuzz budget
// (measured: 148 exec/s vs 998 exec/s at 64K slots). 64K slots (512 KB) leave
// ample headroom for any compile-time evaluation while keeping iteration cost
// low. Override with -DFUZZ_STACK_SIZE=... if the harness is ever extended to
// call umkaRun().
#ifndef FUZZ_STACK_SIZE
#define FUZZ_STACK_SIZE (64 * 1024)
#endif

// Reject absurdly large inputs so a single iteration cannot pin gigabytes.
#ifndef FUZZ_MAX_SOURCE
#define FUZZ_MAX_SOURCE (1u << 20)
#endif

#if defined(__cplusplus)
extern "C"
#endif
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!data || size == 0 || size > FUZZ_MAX_SOURCE)
        return 0;

    // lexInit() copies the source with strlen()/strcpy(), so the buffer must be
    // NUL-terminated. Embedded NUL bytes are handled by the library itself and
    // simply truncate the program text.
    char *source = (char *)malloc(size + 1);
    if (!source)
        return 0;
    memcpy(source, data, size);
    source[size] = '\0';

    Umka *umka = umkaAlloc();
    if (!umka)
    {
        free(source);
        return 0;
    }

    // umkaInit() installs the setjmp() trap that covers every later compiler
    // call, so umkaCompile() below cannot escape as an unhandled longjmp.
    if (umkaInit(umka, "<fuzz>", source, FUZZ_STACK_SIZE,
                 NULL, 0, NULL, false, false, NULL))
    {
        // Full front end on attacker-controlled source. A false return value is
        // a normal compile error for malformed input, not a harness failure.
        (void)umkaCompile(umka);
    }

    // Always tear down, including after a failed umkaInit()/umkaCompile():
    // umkaInit() memsets the whole Umka context before touching it, and the
    // error paths only kill the VM, so umkaFree() is safe in every case.
    umkaFree(umka);
    free(source);
    return 0;
}

#if defined(__cplusplus)
extern "C"
#endif
int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    // Nothing global to set up: all compiler state lives in the Umka context
    // and is recreated per input (required because of longjmp-based errors).
    (void)argc;
    (void)argv;
    return 0;
}
