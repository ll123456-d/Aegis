/*
 * VulnPilot fuzz harness for WebAssembly Micro Runtime (WAMR).
 *
 * Target: wasm_runtime_load(uint8_t *buf, uint32_t size,
 *                           char *error_buf, uint32_t error_buf_size)
 *   - core/iwasm/common/wasm_runtime_common.c:1562
 *   - declared in core/iwasm/include/wasm_export.h:607
 *
 * Untrusted bytes flow straight into WAMR's top-level loader, which performs a
 * 4-byte magic check (get_package_type) and then dispatches either to the
 * interpreter bytecode loader (wasm_loader_load -> section/opcode validation)
 * or to the AOT loader (aot_load_from_aot_file -> relocation/code/data
 * sections). One harness therefore exercises both untrusted-bytecode parsers.
 *
 * Build/run contract (libFuzzer / AFL++): provides LLVMFuzzerInitialize for
 * one-time global setup and LLVMFuzzerTestOneInput for the per-input loop.
 * The runtime is initialized exactly once (wasm_runtime_init) and never
 * destroyed mid-run; only the loaded module is unloaded per input.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "wasm_export.h"

/* Writable buffer for the human-readable loader error message. */
#define ERROR_BUF_SIZE 256

/* wasm_runtime_init() is process-global and must run once before any input. */
int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;

    /* Initializes the running mode and the system allocator used by
     * wasm_runtime_malloc inside the loader. Must NOT be called per input. */
    if (!wasm_runtime_init())
        return -1;
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint8_t *buf;
    char error_buf[ERROR_BUF_SIZE];
    wasm_module_t module;

    /* get_package_type()/the loaders need at least the 4-byte magic; below
     * that the call can only fail, so skip it. Also guard the uint32 truncation
     * of the length argument. */
    if (size == 0 || size < 4 || size > UINT32_MAX)
        return 0;

    /* wasm_runtime_load() may modify the buffer in place and (in some
     * configurations) keeps referencing it until unload, so hand it a private
     * writable copy instead of libFuzzer's const input. malloc() returns
     * suitably aligned memory for the AOT path's 4-byte alignment requirement. */
    buf = (uint8_t *)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    error_buf[0] = '\0';
    module = wasm_runtime_load(buf, (uint32_t)size, error_buf,
                               (uint32_t)ERROR_BUF_SIZE);

    if (module != NULL) {
        /* Release the module before the backing buffer goes away. */
        wasm_runtime_unload(module);
    }

    free(buf);
    return 0;
}
