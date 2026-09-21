/**
 * <system> fuzz harness for LZ4 decompression APIs.
 *
 * Focus: the deprecated / unsafe `LZ4_decompress_fast` family (currently NOT
 * covered by the 10 upstream OSS-Fuzz targets) plus the core safe entry
 * `LZ4_decompress_safe` and the frame-format entry `LZ4F_decompress`.
 *
 * Target functions (signatures verified with clang AST tools):
 *   1. int  LZ4_decompress_fast(const char* src, char* dst, int originalSize)
 *   2. int  LZ4_decompress_fast_usingDict(const char* src, char* dst,
 *                                         int originalSize,
 *                                         const char* dictStart, int dictSize)
 *   3. int  LZ4_decompress_safe(const char* src, char* dst,
 *                               int compressedSize, int dstCapacity)
 *   4. size_t LZ4F_decompress(LZ4F_dctx* dctx, void* dstBuffer,
 *                             size_t* dstSizePtr, const void* srcBuffer,
 *                             const size_t* srcSizePtr,
 *                             const LZ4F_decompressOptions_t* dOptPtr)
 *
 * Fuzz input layout (little-endian):
 *   [0..3]  seed0 : derives originalSize / dstCapacity, clamped to [0, 4*size]
 *   [4..7]  seed1 : reserved (dict-mode selector; currently unused, kept for
 *                   future expansion / parity with FUZZ_dataProducer style)
 *   [8..]   compressed payload used as `src`
 *
 * Note: this harness intentionally depends only on the public headers
 * (lz4.h / lz4frame.h) and libc, so the Environment Agent can link it against
 * `liblz4.a` with `-lFuzzingEngine` without pulling in ossfuzz helpers.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#include "lz4.h"
#define LZ4F_STATIC_LINKING_ONLY
#include "lz4frame.h"

/* ------------------------------------------------------------------ */
/* Minimal deterministic byte helpers (no external ossfuzz deps).      */
/* ------------------------------------------------------------------ */

static uint32_t FUZZ_readLE32(const uint8_t* p)
{
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

/* Map a 32-bit seed to the range [0, max]. 64-bit arithmetic keeps the
 * distribution fair for any `max` without modulo bias. */
static size_t FUZZ_getRange(uint32_t seed, size_t max)
{
    return (size_t)(((uint64_t)seed * (uint64_t)(max + 1)) >> 32);
}

/* Clamp a size_t to a non-negative int (protects the `int` size parameters). */
static int FUZZ_clampToInt(size_t v)
{
    return (v > (size_t)INT_MAX) ? INT_MAX : (int)v;
}

/* ------------------------------------------------------------------ */
/* Global one-time state.                                              */
/* ------------------------------------------------------------------ */

static LZ4F_dctx* g_dctx = NULL;

/* Expensive one-time setup: create the LZ4F decompression context once and
 * reuse it across iterations (via LZ4F_resetDecompressionContext()). */
int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    (void)argc; (void)argv;
    if (g_dctx == NULL) {
        LZ4F_errorCode_t const err =
            LZ4F_createDecompressionContext(&g_dctx, LZ4F_VERSION);
        if (LZ4F_isError(err)) return 1;   /* fail fast */
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Need at least 8 control bytes + 1 payload byte. */
    if (size < 9) return 0;

    uint32_t const seed0 = FUZZ_readLE32(data);
    uint32_t const seed1 = FUZZ_readLE32(data + 4);
    (void)seed1;   /* reserved */
    data += 8;
    size -= 8;

    /* Derive the output-buffer capacity. Clamp so 4*size cannot overflow and
     * the int API parameters stay representable. */
    size_t const capMax =
        (size > (size_t)(INT_MAX / 4)) ? (size_t)INT_MAX : 4 * size;
    size_t const dstCapacity = FUZZ_getRange(seed0, capMax);
    int    const originalSize = (int)dstCapacity;   /* int-cast safe: <= INT_MAX */

    /* Allocate the output buffer (>= 1 byte so malloc(0) is never relied on). */
    size_t const allocSize = (dstCapacity < 1) ? 1 : dstCapacity;
    char* const dst = (char*)malloc(allocSize);
    if (dst == NULL) return 0;

    /* Dictionary buffers, modeled on ossfuzz/decompress_fuzzer.c:
     * one contiguous allocation that hosts both the (zeroed) dictionary and a
     * copy of the payload placed right after it, so we can exercise both
     * "external dictionary" and "prefix" addressing from a single buffer. */
    size_t const smallDictSize = size + 1;
    size_t const largeDictSize = 64 * 1024 - 1;
    size_t const dictSize =
        (smallDictSize > largeDictSize) ? smallDictSize : largeDictSize;
    char* const dict = (char*)malloc(dictSize + size);
    if (dict == NULL) { free(dst); return 0; }

    char* const dataAfterDict = dict + dictSize;
    char* const smallDict    = dataAfterDict - smallDictSize;
    memset(dict, 0, dictSize);
    memcpy(dataAfterDict, data, size);

    int const srcSize = FUZZ_clampToInt(size);

    /* ---- 1) LZ4_decompress_safe : core safe entry (rank 3). ----------- */
    LZ4_decompress_safe((const char*)data, dst, srcSize,
                        FUZZ_clampToInt(dstCapacity));

    /* ---- 2) LZ4_decompress_fast : unsafe deprecated (rank 1). --------- */
    LZ4_decompress_fast((const char*)data, dst, originalSize);

    /* ---- 3) LZ4_decompress_fast_usingDict : unsafe + dict (rank 2). --- */
    /* no dict */
    LZ4_decompress_fast_usingDict((const char*)data, dst, originalSize,
                                  NULL, 0);
    /* small external dictionary */
    LZ4_decompress_fast_usingDict((const char*)data, dst, originalSize,
                                  smallDict, FUZZ_clampToInt(smallDictSize));
    /* large external dictionary */
    LZ4_decompress_fast_usingDict((const char*)data, dst, originalSize,
                                  dict, FUZZ_clampToInt(largeDictSize));
    /* prefix mode: dictionary immediately precedes the output buffer (the
     * only arrangement that reaches unsafe_generic's prefixStart path). */
    {
        char* const prefixBuf = (char*)malloc(dictSize + allocSize);
        if (prefixBuf != NULL) {
            char* const prefixDst  = prefixBuf + dictSize;
            /* dictStart + dictSize == prefixDst -> withPrefix64k/small-prefix */
            LZ4_decompress_fast_usingDict((const char*)data, prefixDst,
                                          originalSize, prefixBuf,
                                          FUZZ_clampToInt(dictSize));
            free(prefixBuf);
        }
    }

    /* ---- 4) LZ4F_decompress : frame-format entry (rank 4). ------------ */
    if (g_dctx == NULL) {
        /* Backstop for engines that never call LLVMFuzzerInitialize
         * (e.g. the standaloneengine used by AFL-style builds). */
        LZ4F_createDecompressionContext(&g_dctx, LZ4F_VERSION);
    }
    if (g_dctx != NULL) {
        LZ4F_decompressOptions_t opts;
        size_t dstSize;
        size_t srcSize;
        memset(&opts, 0, sizeof(opts));

        /* stableDst = 0 */
        LZ4F_resetDecompressionContext(g_dctx);
        dstSize = dstCapacity;
        srcSize = size;
        LZ4F_decompress(g_dctx, dst, &dstSize, data, &srcSize, &opts);

        /* stableDst = 1 */
        LZ4F_resetDecompressionContext(g_dctx);
        opts.stableDst = 1;
        dstSize = dstCapacity;
        srcSize = size;
        LZ4F_decompress(g_dctx, dst, &dstSize, data, &srcSize, &opts);
    }

    free(dict);
    free(dst);
    return 0;
}
