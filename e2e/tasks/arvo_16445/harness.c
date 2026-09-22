/*
 * FuzzAgent -- Harness Generation Agent
 * Task: vigile2e_arvo_16445            Project: zstd v1.4.3
 * Target: simple_decompress            Entry: LLVMFuzzerTestOneInput
 *
 * This harness is a faithful, self-contained reproduction of the authoritative
 * in-tree fuzz target `tests/fuzz/simple_decompress.c` (its
 * LLVMFuzzerTestOneInput is the rank-1 target selected by Target Discovery and
 * required by E2E_TARGET.txt). The helper macros normally pulled in from
 * `fuzz_helpers.h` are inlined below so the file only needs `zstd.h` and
 * `xxhash.h` from the zstd source tree.
 *
 * Behaviour (identical to the in-tree target):
 *   - The first FUZZ_RNG_SEED_SIZE (4) bytes of the input are consumed by
 *     FUZZ_seed() to derive a deterministic RNG seed. The real zstd frame
 *     therefore starts at byte 5.
 *   - The same input is decompressed 10 times through ZSTD_decompressDCtx()
 *     with a fresh output buffer whose capacity is
 *     FUZZ_rand32(&seed, 0, 2*size) -- deliberately covering the
 *     dstSize_tooSmall / output-buffer boundary branches.
 *   - Unless STATEFUL_FUZZING is defined, the ZSTD_DCtx is freed and reset
 *     after every call. It is lazily re-created on the next call.
 *
 * Build requirements (must be preserved, see tests/fuzz/Makefile:28-30):
 *   -DZSTD_MULTITHREAD -DZSTD_LEGACY_SUPPORT=1
 *   and link every library translation unit: the sources under lib/common,
 *   lib/compress, lib/decompress, lib/dictBuilder and lib/legacy.
 *
 * This file contains NO library modification and NO per-input logic beyond
 * forwarding the fuzzer bytes to the decompressor.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "xxhash.h"   /* XXH32   -- lib/common/xxhash.h */
#include "zstd.h"     /* ZSTD_*  -- lib/zstd.h          */

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* Helpers inlined from tests/fuzz/fuzz_helpers.h (kept semantically   */
/* identical so that the RNG-driven output-size sequence is unchanged).*/
/* ------------------------------------------------------------------ */

#ifndef FUZZ_RNG_SEED_SIZE
#  define FUZZ_RNG_SEED_SIZE 4
#endif

#define FUZZ_QUOTE_IMPL(str) #str
#define FUZZ_QUOTE(str) FUZZ_QUOTE_IMPL(str)

/* Asserts that stay enabled in release/fuzz builds. */
#define FUZZ_ASSERT_MSG(cond, msg)                                             \
  ((cond) ? (void)0                                                            \
          : (fprintf(stderr, "%s: %u: Assertion: `%s' failed. %s\n", __FILE__, \
                     __LINE__, FUZZ_QUOTE(cond), (msg)),                       \
             abort()))
#define FUZZ_ASSERT(cond) FUZZ_ASSERT_MSG((cond), "")

#if defined(__GNUC__)
#  define FUZZ_STATIC static __inline __attribute__((unused))
#else
#  define FUZZ_STATIC static inline
#endif

/*
 * Deterministically derives an RNG seed from the fuzz input.
 * Consumes up to the first FUZZ_RNG_SEED_SIZE bytes of the input.
 */
FUZZ_STATIC uint32_t FUZZ_seed(uint8_t const **src, size_t *size) {
    uint8_t const *data = *src;
    size_t const toHash = (FUZZ_RNG_SEED_SIZE < *size) ? FUZZ_RNG_SEED_SIZE : *size;
    *size -= toHash;
    *src += toHash;
    return XXH32(data, toHash, 0);
}

#define FUZZ_rotl32(x, r) (((x) << (r)) | ((x) >> (32 - (r))))

FUZZ_STATIC uint32_t FUZZ_rand(uint32_t *state) {
    static const uint32_t prime1 = 2654435761U;
    static const uint32_t prime2 = 2246822519U;
    uint32_t rand32 = *state;
    rand32 *= prime1;
    rand32 += prime2;
    rand32 = FUZZ_rotl32(rand32, 13);
    *state = rand32;
    return rand32 >> 5;
}

/* Returns a random number in the range [min, max]. */
FUZZ_STATIC uint32_t FUZZ_rand32(uint32_t *state, uint32_t min, uint32_t max) {
    uint32_t random = FUZZ_rand(state);
    return min + (random % (max - min + 1));
}

/* ------------------------------------------------------------------ */
/* Global state (mirrors tests/fuzz/simple_decompress.c:21)            */
/* ------------------------------------------------------------------ */

static ZSTD_DCtx *dctx = NULL;

/*
 * One-time global setup. Expensive/global objects belong here, not in
 * LLVMFuzzerTestOneInput. ZSTD_createDCtx() allocates the ~100 KB decode
 * context and its entropy workspace; creating it here removes that cost from
 * the first iteration. The lazy `if (!dctx)` path in the entry point is kept
 * as well, so the harness still works with engines that never call this.
 */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    if (!dctx) {
        dctx = ZSTD_createDCtx();
        if (dctx == NULL) {
            fprintf(stderr, "harness: ZSTD_createDCtx() failed during init\n");
            return 1;
        }
    }
    return 0;
}

/*
 * Fuzz entry point. `src`/`size` come straight from the fuzzer.
 * NOTE: the in-tree target intentionally has no minimum-size guard -- a
 * 0-length input is handled safely (FUZZ_seed consumes min(4, size) bytes, the
 * loop then mutates a zero-filled buffer with dstCapacity 0 and
 * ZSTD_decompressDCtx returns dstSize_tooSmall). The NULL check below is
 * purely defensive bookkeeping.
 */
int LLVMFuzzerTestOneInput(const uint8_t *src, size_t size)
{
    uint32_t seed;
    int i;

    if (src == NULL) return 0;

    seed = FUZZ_seed(&src, &size);

    if (!dctx) {
        dctx = ZSTD_createDCtx();
        FUZZ_ASSERT(dctx);
    }
    /* Run it 10 times over 10 output sizes. Reuse the context. */
    for (i = 0; i < 10; ++i) {
        size_t const bufSize = FUZZ_rand32(&seed, 0, 2 * size);
        void *rBuf = malloc(bufSize);
        FUZZ_ASSERT(rBuf);
        ZSTD_decompressDCtx(dctx, rBuf, bufSize, src, size);
        free(rBuf);
    }

#ifndef STATEFUL_FUZZING
    ZSTD_freeDCtx(dctx); dctx = NULL;
#endif
    return 0;
}

#ifdef __cplusplus
} /* extern "C" */
#endif
