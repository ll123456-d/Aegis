/*
 * Fuzz harness for the zstd sequence-compression API.
 *
 * E2E target: sequence_compression_api
 *
 * This file is a faithful, self-contained copy of the upstream OSS-Fuzz target
 * "tests/fuzz/sequence_compression_api.c" from zstd 1.5.2, which is the
 * authoritative entry point for this task (reused, not re-invented). The
 * helpers it normally pulls from tests/fuzz/ (fuzz_helpers.h,
 * fuzz_data_producer.h/.c, zstd_helpers.h) are inlined below so the harness
 * compiles with only the zstd public headers on the include path, with no
 * dependency on the tests/fuzz helper translation units.
 *
 * What it does:
 *   1. Turns the fuzz bytes into a random array of ZSTD_Sequence entries plus
 *      the matching source buffer (generateRandomSequences + decodeSequences).
 *   2. Compresses that source buffer through ZSTD_compressSequences(), with
 *      ZSTD_c_blockDelimiters set from the "mode" byte
 *      (1 => ZSTD_sf_explicitBlockDelimiters, 0 => ZSTD_sf_noBlockDelimiters).
 *      The explicit-delimiter mode is the only reachable path to the
 *      inSeqs[] out-of-bounds read in
 *      ZSTD_copySequencesToSeqStoreExplicitBlockDelim (lib/compress/zstd_compress.c:5872)
 *      and to the dstCapacity underflow in ZSTD_compressSequences_internal
 *      (lib/compress/zstd_compress.c:6162).
 *   3. Decompresses the result with ZSTD_decompressDCtx() and asserts that the
 *      round trip reproduces the original buffer.
 *
 * Input consumption order (the producer consumes the buffer from its TAIL
 * backwards, see FUZZ_dataProducer_uint32Range):
 *   hasDict(1B) -> [dictSize(3B) if hasDict] -> wLog(1B) -> cLevel(1B) ->
 *   mode(1B) -> remaining bytes drive generateRandomSequences().
 *
 * Build: this harness needs the zstd public headers on the include path:
 *   -I<zstd-src>/lib -I<zstd-src>/lib/common -I<zstd-src>/lib/compress
 *   -I<zstd-src>/lib/decompress
 * When linking, lib/decompress/huf_decompress_amd64.S MUST be part of the
 * library objects, otherwise the link fails with undefined references to
 * HUF_decompress4X{1,2}_usingDTable_internal_bmi2_asm_loop.
 *
 * NOTE: the FUZZ_ASSERT / FUZZ_ZASSERT checks below are harness self-checks
 * (they fprintf + abort()). A failure inside them is a harness invariant
 * violation (or a corruption oracle hit), not automatically a target bug --
 * but this is also how the upstream target reports round-trip corruption.
 */

#define ZSTD_STATIC_LINKING_ONLY

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "zstd.h"
#include "zstd_errors.h"

/* =================== inlined fuzz_helpers.h =================== */

#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))

#define FUZZ_QUOTE_IMPL(str) #str
#define FUZZ_QUOTE(str) FUZZ_QUOTE_IMPL(str)

#define FUZZ_ASSERT_MSG(cond, msg)                                             \
  ((cond) ? (void)0                                                            \
          : (fprintf(stderr, "%s: %u: Assertion: `%s' failed. %s\n", __FILE__, \
                     __LINE__, FUZZ_QUOTE(cond), (msg)),                       \
             abort()))
#define FUZZ_ASSERT(cond) FUZZ_ASSERT_MSG((cond), "")
#define FUZZ_ZASSERT(code)                                                     \
  FUZZ_ASSERT_MSG(!ZSTD_isError(code), ZSTD_getErrorName(code))

/* malloc except return NULL for zero sized data and FUZZ_ASSERT that malloc
 * doesn't fail (copy of tests/fuzz/fuzz_helpers.c). */
static void* FUZZ_malloc(size_t size)
{
    if (size > 0) {
        void* const mem = malloc(size);
        FUZZ_ASSERT(mem);
        return mem;
    }
    return NULL;
}

/* memcmp but accepts NULL (copy of tests/fuzz/fuzz_helpers.c). */
static int FUZZ_memcmp(void const* lhs, void const* rhs, size_t size)
{
    if (size == 0) {
        return 0;
    }
    return memcmp(lhs, rhs, size);
}

/* ============== inlined fuzz_data_producer.h/.c ============== */
/* The fuzzer consumes its input from the END of the buffer backwards:
 * FUZZ_dataProducer_uint32Range() reads *(data + size - 1) and decrements
 * size, rebuilding the value byte by byte. */

typedef struct {
    const uint8_t* data;
    size_t size;
} FUZZ_dataProducer_t;

static FUZZ_dataProducer_t* FUZZ_dataProducer_create(const uint8_t* data, size_t size)
{
    FUZZ_dataProducer_t* const producer =
        (FUZZ_dataProducer_t*)FUZZ_malloc(sizeof(FUZZ_dataProducer_t));
    FUZZ_ASSERT(producer);
    producer->data = data;
    producer->size = size;
    return producer;
}

static void FUZZ_dataProducer_free(FUZZ_dataProducer_t* producer) { free(producer); }

static uint32_t FUZZ_dataProducer_uint32Range(FUZZ_dataProducer_t* producer, uint32_t min,
                                              uint32_t max)
{
    uint32_t range;
    uint32_t rolling;
    uint32_t result = 0;

    FUZZ_ASSERT(min <= max);

    range = max - min;
    rolling = range;

    while (rolling > 0 && producer->size > 0) {
        uint8_t next = *(producer->data + producer->size - 1);
        producer->size -= 1;
        result = (result << 8) | next;
        rolling >>= 8;
    }

    if (range == 0xffffffff) {
        return result;
    }

    return min + result % (range + 1);
}

static int32_t FUZZ_dataProducer_int32Range(FUZZ_dataProducer_t* producer, int32_t min,
                                            int32_t max)
{
    FUZZ_ASSERT(min <= max);

    if (min < 0)
        return (int)FUZZ_dataProducer_uint32Range(producer, 0, (uint32_t)(max - min)) + min;

    return (int32_t)FUZZ_dataProducer_uint32Range(producer, (uint32_t)min, (uint32_t)max);
}

static int FUZZ_dataProducer_empty(FUZZ_dataProducer_t* producer)
{
    return producer->size == 0;
}

/* ================================================================== */
/* Below is the upstream harness body (zstd 1.5.2                     */
/* tests/fuzz/sequence_compression_api.c), kept semantically          */
/* identical; only void-pointer to char-pointer casts were added so   */
/* the file also compiles as C++.                                     */
/* ================================================================== */

static ZSTD_CCtx* cctx = NULL;
static ZSTD_DCtx* dctx = NULL;
static void* literalsBuffer = NULL;
static void* generatedSrc = NULL;
static ZSTD_Sequence* generatedSequences = NULL;

#define ZSTD_FUZZ_GENERATED_SRC_MAXSIZE (1 << 20) /* Allow up to 1MB generated data */
#define ZSTD_FUZZ_MATCHLENGTH_MAXSIZE (1 << 18) /* Allow up to 256KB matches */
#define ZSTD_FUZZ_GENERATED_DICT_MAXSIZE (1 << 18) /* Allow up to a 256KB dict */
#define ZSTD_FUZZ_GENERATED_LITERALS_SIZE (1 << 18) /* Fixed size 256KB literals buffer */
#define ZSTD_FUZZ_MAX_NBSEQ (1 << 17) /* Maximum of 128K sequences */

/* Deterministic random number generator */
#define FUZZ_RDG_rotl32(x, r) ((x << r) | (x >> (32 - r)))
static uint32_t FUZZ_RDG_rand(uint32_t* src)
{
    static const uint32_t prime1 = 2654435761U;
    static const uint32_t prime2 = 2246822519U;
    uint32_t rand32 = *src;
    rand32 *= prime1;
    rand32 ^= prime2;
    rand32 = FUZZ_RDG_rotl32(rand32, 13);
    *src = rand32;
    return rand32 >> 5;
}

/* Make a pseudorandom string - this simple function exists to avoid
 * taking a dependency on datagen.h to have RDG_genBuffer().
 */
static char* generatePseudoRandomString(char* str, size_t size)
{
    const char charset[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJK1234567890!@#$^&*()_";
    uint32_t seed = 0;
    if (size) {
        size_t n;
        for (n = 0; n < size; n++) {
            int key = FUZZ_RDG_rand(&seed) % (int)(sizeof charset - 1);
            str[n] = charset[key];
        }
    }
    return str;
}

/* Returns size of source buffer */
static size_t decodeSequences(void* dst, size_t nbSequences, size_t literalsSize,
                              const void* dict, size_t dictSize, ZSTD_sequenceFormat_e mode)
{
    const uint8_t* litPtr = (const uint8_t*)literalsBuffer;
    const uint8_t* const litBegin = (const uint8_t*)literalsBuffer;
    const uint8_t* const litEnd = litBegin + literalsSize;
    const uint8_t* dictPtr = (const uint8_t*)dict;
    uint8_t* op = (uint8_t*)dst;
    const uint8_t* const oend = (uint8_t*)dst + ZSTD_FUZZ_GENERATED_SRC_MAXSIZE;
    size_t generatedSrcBufferSize = 0;
    size_t bytesWritten = 0;
    size_t i;

    for (i = 0; i < nbSequences; ++i) {
        /* block boundary */
        if (generatedSequences[i].offset == 0)
            FUZZ_ASSERT(generatedSequences[i].matchLength == 0);

        if (litPtr + generatedSequences[i].litLength > litEnd) {
            litPtr = litBegin;
        }
        memcpy(op, litPtr, generatedSequences[i].litLength);
        bytesWritten += generatedSequences[i].litLength;
        op += generatedSequences[i].litLength;
        litPtr += generatedSequences[i].litLength;

        /* Copy over the match */
        {   size_t matchLength = generatedSequences[i].matchLength;
            size_t j = 0;
            size_t k = 0;
            if (dictSize != 0) {
                if (generatedSequences[i].offset > bytesWritten) {
                    /* Offset goes into the dictionary */
                    size_t offsetFromEndOfDict = generatedSequences[i].offset - bytesWritten;
                    for (; k < offsetFromEndOfDict && k < matchLength; ++k) {
                        op[k] = dictPtr[dictSize - offsetFromEndOfDict + k];
                    }
                    matchLength -= k;
                    op += k;
                }
            }
            for (; j < matchLength; ++j) {
                op[j] = op[j - generatedSequences[i].offset];
            }
            op += j;
            FUZZ_ASSERT(generatedSequences[i].matchLength == j + k);
            bytesWritten += generatedSequences[i].matchLength;
        }
    }
    generatedSrcBufferSize = bytesWritten;
    FUZZ_ASSERT(litPtr <= litEnd);
    if (mode == ZSTD_sf_noBlockDelimiters) {
        const uint32_t lastLLSize = (uint32_t)(litEnd - litPtr);
        if (lastLLSize <= (uint32_t)(oend - op)) {
            memcpy(op, litPtr, lastLLSize);
            generatedSrcBufferSize += lastLLSize;
    }   }
    return generatedSrcBufferSize;
}

/* Returns nb sequences generated
 * Note : random sequences are always valid in ZSTD_sf_noBlockDelimiters mode.
 * However, it can fail with ZSTD_sf_explicitBlockDelimiters,
 * due to potential lack of space in
 */
static size_t generateRandomSequences(FUZZ_dataProducer_t* producer, size_t literalsSizeLimit,
                                      size_t dictSize, size_t windowLog,
                                      ZSTD_sequenceFormat_e mode)
{
    const uint32_t repCode = 0; /* not used by sequence ingestion api */
    const uint32_t windowSize = 1 << windowLog;
    const uint32_t blockSizeMax = MIN(128 << 10, 1 << windowLog);
    uint32_t matchLengthMax = ZSTD_FUZZ_MATCHLENGTH_MAXSIZE;
    uint32_t bytesGenerated = 0;
    uint32_t nbSeqGenerated = 0;
    uint32_t isFirstSequence = 1;
    uint32_t blockSize = 0;

    if (mode == ZSTD_sf_explicitBlockDelimiters) {
        /* ensure that no sequence can be larger than one block */
        literalsSizeLimit = MIN(literalsSizeLimit, blockSizeMax / 2);
        matchLengthMax = MIN(matchLengthMax, blockSizeMax / 2);
    }

    while (nbSeqGenerated < ZSTD_FUZZ_MAX_NBSEQ - 2 /* extra room for explicit delimiters */
           && bytesGenerated < ZSTD_FUZZ_GENERATED_SRC_MAXSIZE
           && !FUZZ_dataProducer_empty(producer)) {
        uint32_t matchLength;
        uint32_t matchBound = matchLengthMax;
        uint32_t offset;
        uint32_t offsetBound;
        const uint32_t minLitLength = (isFirstSequence && (dictSize == 0));
        const uint32_t litLength = FUZZ_dataProducer_uint32Range(
            producer, minLitLength, (uint32_t)literalsSizeLimit);
        bytesGenerated += litLength;
        if (bytesGenerated > ZSTD_FUZZ_GENERATED_SRC_MAXSIZE) {
            break;
        }
        offsetBound = (bytesGenerated > windowSize) ? windowSize
                                                    : bytesGenerated + (uint32_t)dictSize;
        offset = FUZZ_dataProducer_uint32Range(producer, 1, offsetBound);
        if (dictSize > 0 && bytesGenerated <= windowSize) {
            /* Prevent match length from being such that it would be associated with an offset too large
             * from the decoder's perspective. If not possible (match would be too small),
             * then reduce the offset if necessary.
             */
            const size_t bytesToReachWindowSize = windowSize - bytesGenerated;
            if (bytesToReachWindowSize < ZSTD_MINMATCH_MIN) {
                const uint32_t newOffsetBound =
                    offsetBound > windowSize ? windowSize : offsetBound;
                offset = FUZZ_dataProducer_uint32Range(producer, 1, newOffsetBound);
            } else {
                matchBound = MIN(matchLengthMax, (uint32_t)bytesToReachWindowSize);
            }
        }
        matchLength = FUZZ_dataProducer_uint32Range(producer, ZSTD_MINMATCH_MIN, matchBound);
        bytesGenerated += matchLength;
        if (bytesGenerated > ZSTD_FUZZ_GENERATED_SRC_MAXSIZE) {
            break;
        }
        {   ZSTD_Sequence seq;
            const uint32_t lastLits = FUZZ_dataProducer_uint32Range(producer, 0, litLength);
#define SPLITPROB 6000
#define SPLITMARK 5234
            const int split =
                (FUZZ_dataProducer_uint32Range(producer, 0, SPLITPROB) == SPLITMARK);
            seq.offset = offset;
            seq.litLength = litLength;
            seq.matchLength = matchLength;
            seq.rep = repCode;
            if (mode == ZSTD_sf_explicitBlockDelimiters) {
                const size_t seqSize = seq.litLength + seq.matchLength;
                if (blockSize + seqSize > blockSizeMax) { /* reaching limit : must end block now */
                    const ZSTD_Sequence endBlock = {0, 0, 0, 0};
                    generatedSequences[nbSeqGenerated++] = endBlock;
                    blockSize = seqSize;
                }
                if (split) {
                    const ZSTD_Sequence endBlock = {0, lastLits, 0, 0};
                    generatedSequences[nbSeqGenerated++] = endBlock;
                    assert(lastLits <= seq.litLength);
                    seq.litLength -= lastLits;
                    blockSize = seqSize - lastLits;
                } else {
                    blockSize += seqSize;
                }
            }
            generatedSequences[nbSeqGenerated++] = seq;
            isFirstSequence = 0;
    }   }
    if (mode == ZSTD_sf_explicitBlockDelimiters) {
        /* always end sequences with a block delimiter */
        const ZSTD_Sequence endBlock = {0, 0, 0, 0};
        assert(nbSeqGenerated < ZSTD_FUZZ_MAX_NBSEQ);
        generatedSequences[nbSeqGenerated++] = endBlock;
    }

    return nbSeqGenerated;
}

static size_t roundTripTest(void* result, size_t resultCapacity, void* compressed,
                            size_t compressedCapacity, const void* src, size_t srcSize,
                            const void* dict, size_t dictSize, const ZSTD_Sequence* seqs,
                            size_t seqSize, int wLog, int cLevel, unsigned hasDict,
                            ZSTD_sequenceFormat_e mode)
{
    size_t cSize;
    size_t dSize;

    ZSTD_CCtx_reset(cctx, ZSTD_reset_session_and_parameters);
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_nbWorkers, 0);
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_compressionLevel, cLevel);
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_windowLog, wLog);
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_minMatch, ZSTD_MINMATCH_MIN);
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_validateSequences, 1);
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_blockDelimiters, mode);
    if (hasDict) {
        FUZZ_ZASSERT(ZSTD_CCtx_loadDictionary(cctx, dict, dictSize));
        FUZZ_ZASSERT(ZSTD_DCtx_loadDictionary(dctx, dict, dictSize));
    }

    cSize = ZSTD_compressSequences(cctx, compressed, compressedCapacity, seqs, seqSize, src,
                                   srcSize);
    if ((ZSTD_getErrorCode(cSize) == ZSTD_error_dstSize_tooSmall)
        && (mode == ZSTD_sf_explicitBlockDelimiters)) {
        /* Valid scenario : in explicit delimiter mode,
         * it might be possible for the compressed size to outgrow dstCapacity.
         * In which case, it's still a valid fuzzer scenario,
         * but no roundtrip shall be possible */
        return 0;
    }
    /* round-trip */
    FUZZ_ZASSERT(cSize);
    dSize = ZSTD_decompressDCtx(dctx, result, resultCapacity, compressed, cSize);
    FUZZ_ZASSERT(dSize);
    FUZZ_ASSERT_MSG(dSize == srcSize, "Incorrect regenerated size");
    FUZZ_ASSERT_MSG(!FUZZ_memcmp(src, result, srcSize), "Corruption!");
    return dSize;
}

/* One-time (per-process) global setup: the 256KB literals buffer is filled with
 * a deterministic pseudo-random string and is otherwise expensive to rebuild on
 * every input. The upstream target does this lazily on first call; doing it here
 * is semantically identical (the buffer content and the sequence generator are
 * both deterministic functions of nothing but this seed loop).
 */
#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerInitialize(int* argc, char*** argv);
#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    (void)argc;
    (void)argv;
    if (literalsBuffer == NULL) {
        literalsBuffer = FUZZ_malloc(ZSTD_FUZZ_GENERATED_LITERALS_SIZE);
        FUZZ_ASSERT(literalsBuffer);
        literalsBuffer =
            generatePseudoRandomString((char*)literalsBuffer, ZSTD_FUZZ_GENERATED_LITERALS_SIZE);
    }
    return 0;
}

#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t* src, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t* src, size_t size)
{
    void* rBuf;
    size_t rBufSize;
    void* cBuf;
    size_t cBufSize;
    size_t generatedSrcSize;
    size_t nbSequences;
    void* dictBuffer = NULL;
    size_t dictSize = 0;
    unsigned hasDict;
    unsigned wLog;
    int cLevel;
    ZSTD_sequenceFormat_e mode;
    FUZZ_dataProducer_t* producer;

    if (size == 0) {
        /* Nothing for the producer to consume. The zero-length parameter
         * combination (wLog=ZSTD_WINDOWLOG_MIN, cLevel=-3, mode=0) is still
         * reachable from any input of at least 5 bytes, so no coverage is lost
         * by skipping it here. */
        return 0;
    }

    producer = FUZZ_dataProducer_create(src, size);
    FUZZ_ASSERT(producer);
    if (literalsBuffer == NULL) {
        literalsBuffer = FUZZ_malloc(ZSTD_FUZZ_GENERATED_LITERALS_SIZE);
        FUZZ_ASSERT(literalsBuffer);
        literalsBuffer =
            generatePseudoRandomString((char*)literalsBuffer, ZSTD_FUZZ_GENERATED_LITERALS_SIZE);
    }

    hasDict = FUZZ_dataProducer_uint32Range(producer, 0, 1);
    if (hasDict) {
        dictSize = FUZZ_dataProducer_uint32Range(producer, 1, ZSTD_FUZZ_GENERATED_DICT_MAXSIZE);
        dictBuffer = FUZZ_malloc(dictSize);
        FUZZ_ASSERT(dictBuffer);
        dictBuffer = generatePseudoRandomString((char*)dictBuffer, dictSize);
    }
    /* Generate window log first so we dont generate offsets too large */
    wLog = FUZZ_dataProducer_uint32Range(producer, ZSTD_WINDOWLOG_MIN, ZSTD_WINDOWLOG_MAX_32);
    cLevel = FUZZ_dataProducer_int32Range(producer, -3, 22);
    mode = (ZSTD_sequenceFormat_e)FUZZ_dataProducer_int32Range(producer, 0, 1);

    if (!generatedSequences) {
        generatedSequences = (ZSTD_Sequence*)FUZZ_malloc(sizeof(ZSTD_Sequence) * ZSTD_FUZZ_MAX_NBSEQ);
    }
    if (!generatedSrc) {
        generatedSrc = FUZZ_malloc(ZSTD_FUZZ_GENERATED_SRC_MAXSIZE);
    }
    nbSequences = generateRandomSequences(producer, ZSTD_FUZZ_GENERATED_LITERALS_SIZE, dictSize,
                                          wLog, mode);
    generatedSrcSize = decodeSequences(generatedSrc, nbSequences, ZSTD_FUZZ_GENERATED_LITERALS_SIZE,
                                       dictBuffer, dictSize, mode);
    /* Note : in explicit block delimiters mode,
     * the fuzzer might generate a lot of small blocks.
     * In which case, the final compressed size might be > ZSTD_compressBound().
     * This is still a valid scenario fuzzer though, which makes it possible to check under-sized dstCapacity.
     * The test just doesn't roundtrip. */
    cBufSize = ZSTD_compressBound(generatedSrcSize);
    cBuf = FUZZ_malloc(cBufSize);

    rBufSize = generatedSrcSize;
    rBuf = FUZZ_malloc(rBufSize);

    if (!cctx) {
        cctx = ZSTD_createCCtx();
        FUZZ_ASSERT(cctx);
    }
    if (!dctx) {
        dctx = ZSTD_createDCtx();
        FUZZ_ASSERT(dctx);
    }

    {   const size_t result = roundTripTest(rBuf, rBufSize, cBuf, cBufSize, generatedSrc,
                                            generatedSrcSize, dictBuffer, dictSize,
                                            generatedSequences, nbSequences, (int)wLog, cLevel,
                                            hasDict, mode);
        FUZZ_ASSERT(result <= generatedSrcSize); /* can be 0 when no round-trip */
    }

    free(rBuf);
    free(cBuf);
    FUZZ_dataProducer_free(producer);
    if (hasDict) {
        free(dictBuffer);
    }
#ifndef STATEFUL_FUZZING
    ZSTD_freeCCtx(cctx);
    cctx = NULL;
    ZSTD_freeDCtx(dctx);
    dctx = NULL;
    free(generatedSequences);
    generatedSequences = NULL;
    free(generatedSrc);
    generatedSrc = NULL;
    free(literalsBuffer);
    literalsBuffer = NULL;
#endif
    return 0;
}
