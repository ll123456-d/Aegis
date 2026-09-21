//
// <system> libFuzzer/AFL++ fuzz harness for Gravity (marcobambini/gravity)
// Target (rank 1): gravity_compiler_run()
//   gravity_closure_t *gravity_compiler_run(gravity_compiler_t *compiler,
//                                           const char *source, size_t len,
//                                           uint32_t fileid, bool is_static, bool add_debug)
//
// Attack surface:
//   Untrusted source buffer goes directly into the full compilation pipeline:
//   lexer -> parser -> AST -> semacheck1 -> semacheck2 -> IR codegen -> optimizer -> closure
//   internally gravity_vm_newmini() builds its own mini VM and registers core, with GC involved throughout.
//   The recursive-descent parser has a history of SIGSEGV/hangs on pathological inputs such as deep nesting/exponential expansion (0.9.6 infinite recursion fix).
//   The workspace root 4-byte crashing input '.1%0' proves the compiler's early stages can be broken by a tiny input.
//
// Design notes (reusing the structure of repo fuzz/fuzz_compiler.c and fuzz/gravity_compiler_fuzzer.c):
//   1. LLVMFuzzerInitialize creates the "anchor" VM once and registers core, so that gravity_core_free()
//      refcount stays >= 1 -- avoid repeatedly rebuilding the core class hierarchy on every iteration (performance),
//      also ensures the core global class pointer is always valid.
//   2. Delegate zero-init + no-op error_callback: compile errors don't spam stdout.
//   3. The compiler is a recursive-descent implementation; alarm(2) prevents pathological inputs (deep nesting/exponential expansion) from
//      the process into infinite compilation and hangs. After iteration returns normally, alarm(0) cancels it.
//   4. Input is copied with NUL termination: during the parser stage, token.value points into the source and will read
//      value[0]/value[1] (e.g. parse_number_expression checks for 0x/0b/0o prefixes),
//      relies on NUL termination; libFuzzer's data buffer is not guaranteed to be NUL-terminated, and passing it through directly will
//      triggers ASAN heap-buffer-overflow (.1%0 input hits it). NUL-terminated copy matches
//      the real source form read in by file_read.

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// __lsan_disable(): the anchor VM's one-time global object lives forever, not a leak.
// Only available under ASAN/LSAN environments; conditionally skipped elsewhere.
#if defined(__has_include)
#  if __has_include(<sanitizer/lsan_interface.h>)
#    include <sanitizer/lsan_interface.h>
#    define <system>_HAVE_LSAN 1
#  endif
#endif

#include "gravity_compiler.h"
#include "gravity_delegate.h"
#include "gravity_core.h"
#include "gravity_vm.h"

// no-op error callback: avoid compiler error messages flooding stdout
static void fuzz_error_callback (gravity_vm *vm, error_type_t error_type,
                                 const char *description, error_desc_t error_desc, void *xdata) {
    (void)vm; (void)error_type; (void)description; (void)error_desc; (void)xdata;
}

static gravity_delegate_t fuzz_delegate;
static gravity_vm *g_anchor_vm = NULL;   // anchor VM: keeps the core class hierarchy alive

// Global one-time initialization
int LLVMFuzzerInitialize (int *argc, char ***argv) {
    (void)argc; (void)argv;

#ifdef <system>_HAVE_LSAN
    __lsan_disable();   // anchor VM's one-time global object lives forever, not a leak; disable LSAN to avoid false positives from forked child processes
#endif

    memset(&fuzz_delegate, 0, sizeof(fuzz_delegate));
    fuzz_delegate.error_callback = fuzz_error_callback;

    g_anchor_vm = gravity_vm_new(&fuzz_delegate);
    if (g_anchor_vm) gravity_core_register(g_anchor_vm);

    return 0;
}

// Single fuzz call: feed the fuzz buffer as Gravity source code to the compiler
int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    if (size > (1u << 20)) return 0;   // cap at 1 MiB to avoid huge inputs slowing down compilation

    char *src = (char *)malloc(size + 1);
    if (!src) return 0;
    memcpy(src, data, size);
    src[size] = '\0';

    gravity_compiler_t *compiler = gravity_compiler_create(&fuzz_delegate);
    if (!compiler) { free(src); return 0; }

    alarm(2);   // hang guard: compile exceeding 2s gets killed by SIGALRM (AFL/libFuzzer records as hang/crash)
    gravity_closure_t *closure = gravity_compiler_run(compiler,
                                                      src, size,
                                                      0, true, true);
    alarm(0);

    (void)closure;   // closure is held by the compiler's mini VM and freed along with compiler_free

    gravity_compiler_free(compiler);
    free(src);
    return 0;
}
