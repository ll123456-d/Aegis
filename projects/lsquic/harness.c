/*
 * libFuzzer harness for lsquic_decompress_certs().
 *
 * Target: src/liblsquic/lsquic_crt_compress.c:693
 *     int lsquic_decompress_certs(const unsigned char *in,
 *                                 const unsigned char *in_end,
 *                                 struct lsquic_str *cached_certs,
 *                                 size_t cached_certs_count,
 *                                 struct lsquic_str **out_certs,
 *                                 size_t *out_certs_count);
 *
 * The whole fuzz buffer is treated as a serialized certificate entry list
 * (ENTRY_COMPRESSED / ENTRY_CACHED / ENTRY_COMMON, terminated by 0x00),
 * optionally followed by a uint32 uncompressed size and a zlib stream, i.e.
 * the format produced by lsquic_compress_certs() and consumed by
 * parse_entries() and the inflate path of lsquic_decompress_certs().
 *
 * out_certs_count is the caller-provided capacity.  It is derived from the
 * first input byte (1..64, as recommended by the target analysis) while the
 * pointer pool handed to the library is larger.  Consequently the heap block
 * the library allocates for its own cert_entry_t array is the first object it
 * can index past -- which is exactly the missing guard documented at
 * lsquic_crt_compress.c:511 ("no guard that idx does not exceed
 * out_certs_count").
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "lsquic_crt_compress.h"
#include "lsquic_str.h"

#define CERT_SLOT_COUNT    256
#define CERT_MAX_CAPACITY   64

static lsquic_str_t s_certs[CERT_SLOT_COUNT];
static lsquic_str_t *s_out_certs[CERT_SLOT_COUNT];

/* Free any strings the library attached to our slots.  lsquic_str_d() is
 * NULL-safe and every slot is zeroed before the first call, so this can be
 * invoked at the start and at the end of each iteration. */
static void
reset_certs (void)
{
    size_t i;

    for (i = 0; i < CERT_SLOT_COUNT; ++i)
        lsquic_str_d(&s_certs[i]);
}

#ifdef __cplusplus
extern "C"
#endif
int
LLVMFuzzerInitialize (int *argc, char ***argv)
{
    size_t i;

    (void) argc;
    (void) argv;

    /* No expensive global state is required: the common-certificate sets are
     * static tables and lsquic_crt_init() is only needed by the compression
     * side.  Just build the stable pool of output lsquic_str_t objects. */
    memset(s_certs, 0, sizeof(s_certs));
    for (i = 0; i < CERT_SLOT_COUNT; ++i)
        s_out_certs[i] = &s_certs[i];
    return 0;
}

#ifdef __cplusplus
extern "C"
#endif
int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
    size_t capacity;
    size_t out_certs_count;
    int rv;

    /* An empty buffer carries no entry list; skip it so a zero-length input
     * cannot be mistaken for a harness defect.  The unguarded in[0] read in
     * parse_entries() is still reachable with any non-empty buffer whose
     * entry list is not 0x00-terminated. */
    if (size == 0)
        return 0;

    capacity = 1 + (size_t) (data[0] % CERT_MAX_CAPACITY);   /* 1 .. 64 */

    reset_certs();

    out_certs_count = capacity;
    rv = lsquic_decompress_certs(data, data + size,
                                 NULL, 0,       /* cached_certs, count */
                                 s_out_certs, &out_certs_count);
    (void) rv;

    reset_certs();
    return 0;
}
