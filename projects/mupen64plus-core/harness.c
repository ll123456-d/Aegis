/*
 * Fuzz harness for Mupen64Plus-Core: scan_and_expand_disk_format()
 *
 * Target: src/device/dd/disk.c
 *   uint8_t *scan_and_expand_disk_format(uint8_t *data, size_t size,
 *       unsigned int *format, unsigned int *development,
 *       size_t *offset_sys, size_t *offset_id,
 *       size_t *offset_ram, size_t *size_ram)
 *
 * The function is a pure parser of 64DD disk images (MAME / SDK / D64 dumps).
 * It has no global state, so no CoreStartup() is required. DebugMessage()
 * returns immediately when no callback is registered.
 *
 * Ownership note: the D64 branch calls free(data) and returns a newly
 * malloc'ed, zero-filled buffer. Therefore the harness always hands the
 * parser a private heap copy and frees exactly one of the two pointers.
 *
 * Build (environment agent): link this file together with
 *   src/device/dd/disk.c and src/api/callbacks.c
 * using -I src -I src/api.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "device/dd/disk.h"

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    /* No global setup needed: scan_and_expand_disk_format() is stateless. */
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned int format = 0;
    unsigned int development = 0;
    size_t offset_sys = 0;
    size_t offset_id = 0;
    size_t offset_ram = 0;
    size_t size_ram = 0;
    uint8_t *buffer;
    uint8_t *result;

    /* Nothing to scan in an empty input. */
    if (size == 0)
        return 0;

    /* The parser takes ownership of the buffer on the D64 path (free(data)),
     * so work on a private heap copy of the fuzz input. */
    buffer = (uint8_t *)malloc(size);
    if (buffer == NULL)
        return 0;
    memcpy(buffer, data, size);

    result = scan_and_expand_disk_format(buffer, size,
                                         &format, &development,
                                         &offset_sys, &offset_id,
                                         &offset_ram, &size_ram);

    /* MAME/SDK paths return the original pointer; the D64 path frees the
     * original and returns a new allocation. Free whichever pointer owns
     * the memory, never both. */
    if (result != NULL && result != buffer)
        free(result);
    else
        free(buffer);

    return 0;
}
