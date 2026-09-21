/*
 * <system> fuzz harness for OpenJPEG 2.5.2
 * Target: opj_read_header (CVE-2024-56827, PPM/PPT heap-buffer-overflow)
 *
 * Structure based on upstream OSS-Fuzz harness
 *   tests/fuzzers/opj_decompress_fuzzer_J2K.cpp / opj_decompress_fuzzer_JP2.cpp
 *
 * Improvements over the upstream harness:
 *   - Accepts BOTH J2K (0xff 0x4f) and JP2 ('jP  ' at offset 4) codestreams,
 *     selected by magic bytes, maximizing coverage of the marker parsing paths.
 *   - SkipCallback is clamped to the file length instead of blindly
 *     advancing nCurPos past nLength (upstream harness risk, see
 *     target_functions.json notes).
 *   - SeekCallback rejects negative / out-of-range positions instead of
 *     turning them into a huge size_t offset.
 *
 * This file is valid C (C99) and also compiles as C++11, so it can be built
 * either by clang as a C harness or by the OSS-Fuzz build script as a C++
 * harness.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "openjpeg.h"

#if defined(__cplusplus)
#define FUZZ_EXTERN extern "C"
#else
#define FUZZ_EXTERN
#endif

FUZZ_EXTERN int LLVMFuzzerInitialize(int *argc, char ***argv);
FUZZ_EXTERN int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

typedef struct {
    const uint8_t *pabyData;
    size_t nCurPos;
    size_t nLength;
} MemFile;

static void ErrorCallback(const char *msg, void * /*client_data*/)
{
    (void)msg;
}

static void WarningCallback(const char *msg, void * /*client_data*/)
{
    (void)msg;
}

static void InfoCallback(const char *msg, void * /*client_data*/)
{
    (void)msg;
}

static OPJ_SIZE_T ReadCallback(void *pBuffer, OPJ_SIZE_T nBytes,
                               void *pUserData)
{
    MemFile *memFile = (MemFile *)pUserData;

    /* EOF or zero-byte request -> error, like the upstream harness */
    if (memFile->nCurPos >= memFile->nLength || nBytes == 0) {
        return (OPJ_SIZE_T)-1;
    }

    /* Never read past the end of the fuzz buffer */
    OPJ_SIZE_T nToRead = nBytes;
    if (nToRead > memFile->nLength - memFile->nCurPos) {
        nToRead = memFile->nLength - memFile->nCurPos;
    }
    memcpy(pBuffer, memFile->pabyData + memFile->nCurPos, nToRead);
    memFile->nCurPos += nToRead;
    return nToRead;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T nBytes, void *pUserData)
{
    MemFile *memFile = (MemFile *)pUserData;

    /* Reject negative or out-of-range seeks instead of corrupting nCurPos */
    if (nBytes < 0 || (OPJ_UINT64)nBytes > memFile->nLength) {
        return OPJ_FALSE;
    }
    memFile->nCurPos = (size_t)nBytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T nBytes, void *pUserData)
{
    MemFile *memFile = (MemFile *)pUserData;

    /* opj_stream_skip() asserts p_size >= 0, but keep the guard for safety */
    if (nBytes < 0) {
        return (OPJ_OFF_T)-1;
    }

    /* Clamp to the remaining length so nCurPos never exceeds nLength */
    if (memFile->nCurPos + (size_t)nBytes > memFile->nLength) {
        OPJ_OFF_T nSkip = (OPJ_OFF_T)(memFile->nLength - memFile->nCurPos);
        memFile->nCurPos = memFile->nLength;
        /* Mirror cio.c semantics: skipping 0 bytes means EOF */
        return nSkip ? nSkip : (OPJ_OFF_T)-1;
    }
    memFile->nCurPos += (size_t)nBytes;
    return nBytes;
}

int LLVMFuzzerInitialize(int * /*argc*/, char *** /*argv*/)
{
    /* OpenJPEG is a pure library: no global state to set up. */
    return 0;
}

static const unsigned char jpc_header[] = {0xff, 0x4f};   /* SOC marker */
static const unsigned char jp2_box_jp[] = {0x6a, 0x50, 0x20, 0x20}; /* 'jP  ' */

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    /* Need at least the SOC magic to pick a format */
    if (len == 0) {
        return 0;
    }

    OPJ_CODEC_FORMAT eCodecFormat;
    if (len >= sizeof(jpc_header) &&
            memcmp(buf, jpc_header, sizeof(jpc_header)) == 0) {
        eCodecFormat = OPJ_CODEC_J2K;
    } else if (len >= 4 + sizeof(jp2_box_jp) &&
               memcmp(buf + 4, jp2_box_jp, sizeof(jp2_box_jp)) == 0) {
        eCodecFormat = OPJ_CODEC_JP2;
    } else {
        /* Unknown format: nothing to parse */
        return 0;
    }

    opj_codec_t *pCodec = opj_create_decompress(eCodecFormat);
    if (pCodec == NULL) {
        return 0;
    }
    opj_set_info_handler(pCodec, InfoCallback, NULL);
    opj_set_warning_handler(pCodec, WarningCallback, NULL);
    opj_set_error_handler(pCodec, ErrorCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    if (!opj_setup_decoder(pCodec, &parameters)) {
        opj_destroy_codec(pCodec);
        return 0;
    }

    opj_stream_t *pStream = opj_stream_create(1024, OPJ_TRUE);
    if (pStream == NULL) {
        opj_destroy_codec(pCodec);
        return 0;
    }

    MemFile memFile;
    memFile.pabyData = buf;
    memFile.nLength = len;
    memFile.nCurPos = 0;
    opj_stream_set_user_data_length(pStream, len);
    opj_stream_set_read_function(pStream, ReadCallback);
    opj_stream_set_seek_function(pStream, SeekCallback);
    opj_stream_set_skip_function(pStream, SkipCallback);
    opj_stream_set_user_data(pStream, &memFile, NULL);

    /* == TARGET: opj_read_header ==
     * Parses the codestream main header (SIZ/COD/TLM/PPM/PPT markers).
     * This is where CVE-2024-56827's PPM/PPT memcpy chain is reached. */
    opj_image_t *psImage = NULL;
    if (!opj_read_header(pStream, pCodec, &psImage)) {
        opj_destroy_codec(pCodec);
        opj_stream_destroy(pStream);
        opj_image_destroy(psImage);
        return 0;
    }

    OPJ_UINT32 width = psImage->x1 - psImage->x0;
    OPJ_UINT32 height = psImage->y1 - psImage->y0;

    /* Cap the decode area so pathological header sizes cannot cause huge
     * allocations; the full image still has to be decoded for tile data. */
    OPJ_UINT32 width_to_read = width;
    if (width_to_read > 1024) {
        width_to_read = 1024;
    }
    OPJ_UINT32 height_to_read = height;
    if (height_to_read > 1024) {
        height_to_read = 1024;
    }

    /* Continue the decode chain to also cover opj_set_decode_area,
     * opj_decode (tile data / PPT handling) and opj_end_decompress. */
    if (opj_set_decode_area(pCodec, psImage,
                            psImage->x0, psImage->y0,
                            psImage->x0 + width_to_read,
                            psImage->y0 + height_to_read)) {
        opj_decode(pCodec, pStream, psImage);
    }

    opj_end_decompress(pCodec, pStream);

    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    opj_image_destroy(psImage);

    return 0;
}
