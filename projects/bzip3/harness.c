/*
 * libFuzzer harness for bzip3 (libbz3) -- target: bz3_decompress()
 * =================================================================
 *
 * Target under test
 * -----------------
 *   int bz3_decompress(const uint8_t * in, uint8_t * out,
 *                      size_t in_size, size_t * out_size);
 *   (declared in include/libbz3.h, defined in src/libbz3.c:936)
 *
 * bz3_decompress() is the high-level bzip3 frame decoder and the primary
 * untrusted-input attack surface of the library.  It parses the "BZ3v1"
 * signature, the block size and the block count straight out of the
 * attacker-controlled header, calls bz3_new(block_size) to build a decoder
 * state, and then loops over the per-block size / orig_size fields, feeding
 * every block into bz3_decode_block() (-> libsais_unbwt(), lzp_decompress(),
 * mrled()).
 *
 * Input format (matches the bzip3 frame format, doc/bzip3_format.md)
 * ------------------------------------------------------------------
 *   offset 0  : 5 bytes  "BZ3v1"
 *   offset 5  : u32 LE   max block size
 *   offset 9  : u32 LE   block count
 *   offset 13 : block chunks: [u32 LE compressed size][u32 LE orig size][data]
 *
 * The entire testcase is passed to bz3_decompress() verbatim (in_size = size),
 * so the fuzzer mutates the frame header, the per-block headers and the
 * compressed payload all at once.
 *
 * Output buffer
 * -------------
 * A single 16 MiB output buffer is allocated once in LLVMFuzzerInitialize()
 * and reused for every call; *out_size is set to that capacity before the
 * call.  bz3_decompress() never writes more than *out_size bytes (it returns
 * BZ3_ERR_DATA_TOO_BIG otherwise), so the harness cannot overflow it.  The
 * buffer is deliberately NOT sized from the fuzz input: the input must never
 * drive a harness-side allocation.
 *
 * Block size guard
 * ----------------
 * bz3_new() accepts block sizes in [65 KiB, 511 MiB].  A frame declaring a
 * 511 MiB block size makes bz3_new() allocate ~2.6 GiB (swap buffer plus
 * BWT_BOUND*sizeof(s32) suffix-array scratch), which would trip libFuzzer's
 * RSS limit and yield spurious OOM "crashes" that are not memory-safety bugs.
 * Frames declaring more than 16 MiB are therefore skipped before the call.
 * That keeps peak per-call memory near 100 MiB while still covering every
 * real-world block size (the in-tree seed uses 4 MiB blocks) and the whole
 * relative-size validation logic in bz3_decompress()/bz3_decode_block(),
 * whose checks are all expressed relative to state->block_size.  Out-of-range
 * block sizes *below* 65 KiB are still forwarded: bz3_new() returns NULL and
 * bz3_decompress() returns BZ3_ERR_INIT, which is a path worth covering.
 *
 * Build
 * -----
 *   clang -fsanitize=fuzzer,address -O1 -g -I <source_root>/include \
 *         harness.c <built libbz3> -o fuzz_bz3_decompress
 * The library needs -DVERSION="<project version>" when compiled, matching
 * CMakeLists.txt (target_compile_definitions(bz3 PUBLIC VERSION="${PROJECT_VERSION}")).
 *
 * Suggested seed corpus
 * ---------------------
 * examples/shakespeare.txt.bz3 is in the CLI *file* format (9-byte header, no
 * block count), so convert it to a frame by inserting a 4-byte LE block count
 * at offset 9 (value 2 for shakespeare.txt) before using it as a seed.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "libbz3.h" /* -I <source_root>/include */

/* Capacity of the reusable output buffer handed to bz3_decompress().
 * Large enough to decompress the in-tree shakespeare.txt seed (5,458,199 B)
 * in a single call, small enough to keep RSS bounded. */
#define BZ3_FUZZ_OUT_CAP ((size_t)16 * 1024 * 1024)

/* Largest block size (as declared by the frame header) that we forward to the
 * library.  See "Block size guard" above. */
#define BZ3_FUZZ_MAX_BLOCK_SIZE ((uint32_t)16 * 1024 * 1024)

/* "BZ3v1" (5) + block size (4) + block count (4). */
#define BZ3_FRAME_HEADER_SIZE ((size_t)13)

static uint8_t * g_out = NULL;

static uint32_t bz3_fuzz_read_le32(const uint8_t * p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* One-time global setup: allocate the reusable output buffer.
 * bz3_decompress() needs no caller-provided state, so nothing else is
 * required here. */
int LLVMFuzzerInitialize(int * argc, char *** argv) {
    (void)argc;
    (void)argv;
    g_out = (uint8_t *)malloc(BZ3_FUZZ_OUT_CAP);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
    if (g_out == NULL) return 0;

    /* A bzip3 frame needs at least the 13-byte frame header. */
    if (size < BZ3_FRAME_HEADER_SIZE) return 0;

    /* Cheap fast path: the library checks this too, but skipping early keeps
     * non-frame inputs from costing a full call. */
    if (memcmp(data, "BZ3v1", 5) != 0) return 0;

    /* Do not let the frame header force a multi-gigabyte bz3_new() allocation. */
    if (bz3_fuzz_read_le32(data + 5) > BZ3_FUZZ_MAX_BLOCK_SIZE) return 0;

    /* bz3_decompress() overwrites *out_size with the produced size; it must
     * be pre-set to the buffer capacity. */
    size_t out_size = BZ3_FUZZ_OUT_CAP;
    (void)bz3_decompress(data, g_out, size, &out_size);

    return 0;
}
