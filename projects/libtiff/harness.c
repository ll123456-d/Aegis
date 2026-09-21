/* Copyright (c) 2026 <system>
 *
 * libtiff comprehensive in-memory fuzz harness (Harness Generation Agent output)
 *
 * Entry: TIFFClientOpen + custom in-memory IO callbacks, directly establishing from an untrusted byte buffer
 *       TIFF state machine, independent of the file system. Mode "r" automatically triggers at open time
 *       TIFFReadDirectory parses the first IFD (covers header parsing + directory parsing).
 *
 * Covered paths:
 *   1. TIFFClientOpen   -- in-memory IO callbacks, 8-byte header parsing (magic/byte order/BigTIFF)
 *   2. TIFFReadDirectory -- call it manually once more after opening, covering the multi-directory / second IFD path
 *   3. TIFFReadScanline -- row-by-row decoding (internally TIFFSeek -> TIFFFillStrip -> tif_decoderow)
 *   4. TIFFReadEncodedStrip -- targeted strip compressed-data decoding (triggers each codec path)
 *   5. TIFFReadRGBAImage -- full RGBA decode pipeline (reuses the OSS-Fuzz-validated entry point)
 *
 * OOM prevention / timeout prevention:
 *   - MAX_SIZE = 500MB upper bound (matches contrib/oss-fuzz/tiff_read_rgba_fuzzer.cc)
 *   - Iteration upper bounds on row count / strip count, to avoid malicious wide/height tags causing long O(n) loops
 *   - tilewidth/imagewidth doubled-multiplication guard (tif_fax3.c OOM workaround)
 *   - All multiplications go through safe_mul to prevent integer overflow
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdio.h>

#include <tiffio.h>

/* ---------------------------------------------------------------- */
/* Constants and helpers                                                       */
/* ---------------------------------------------------------------- */

/* Max bytes per single allocation / decode buffer (consistent with existing OSS-Fuzz fuzzers) */
#define MAX_SIZE 500000000ULL

/* Iteration cap: malicious tags can make rows/strips huge, limit the number of iterations to prevent timeouts */
#define MAX_SCAN_ROWS 16u
#define MAX_STRIPS 64u

/* safe 32-bit multiply: overflow returns 0 (refer to __TIFFSafeMultiply in tiffiop.h) */
static uint32_t safe_mul_u32(uint32_t a, uint32_t b)
{
    uint64_t r = (uint64_t)a * (uint64_t)b;
    if (r > UINT32_MAX)
        return 0;
    return (uint32_t)r;
}

/* ---------------------------------------------------------------- */
/* In-memory IO callbacks (libtiff custom clientdata IO)                      */
/* ---------------------------------------------------------------- */

typedef struct {
    const uint8_t *data;
    size_t size;
    size_t offset;
} TIFFInputBuffer;

/* readproc: copy at most size bytes from the input buffer, return the actual number read */
static tmsize_t fuzz_read(thandle_t clientdata, void *buf, tmsize_t size)
{
    TIFFInputBuffer *fb = (TIFFInputBuffer *)clientdata;

    if (size <= 0 || fb->offset >= fb->size)
        return 0;

    size_t avail = fb->size - fb->offset;
    size_t n = ((size_t)size < avail) ? (size_t)size : avail;
    if (n > 0)
        memcpy(buf, fb->data + fb->offset, n);
    fb->offset += n;
    return (tmsize_t)n;
}

/* writeproc: read-only fuzz buffer, reject writes */
static tmsize_t fuzz_write(thandle_t clientdata, void *buf, tmsize_t size)
{
    (void)clientdata;
    (void)buf;
    (void)size;
    return (tmsize_t)-1;
}

/* seekproc: supports SEEK_SET/SEEK_CUR/SEEK_END. off is unsigned toff_t,
 * Negative offsets are implemented via uint64 wraparound semantics (consistent with other memory fuzzer implementations). */
static toff_t fuzz_seek(thandle_t clientdata, toff_t off, int whence)
{
    TIFFInputBuffer *fb = (TIFFInputBuffer *)clientdata;
    uint64_t newpos;

    switch (whence) {
    case SEEK_SET:
        newpos = (uint64_t)off;
        break;
    case SEEK_CUR:
        newpos = (uint64_t)((uint64_t)fb->offset + off);
        break;
    case SEEK_END:
        newpos = (uint64_t)((uint64_t)fb->size + off);
        break;
    default:
        return (toff_t)-1;
    }

    /* Clamp to [0, size] to prevent out-of-bounds offset */
    if (newpos > fb->size)
        newpos = fb->size;
    fb->offset = (size_t)newpos;
    return (toff_t)fb->offset;
}

/* closeproc: the buffer is managed by the harness, no need to free */
static int fuzz_close(thandle_t clientdata)
{
    (void)clientdata;
    return 0;
}

/* sizeproc: return the total size of the input buffer */
static toff_t fuzz_size(thandle_t clientdata)
{
    TIFFInputBuffer *fb = (TIFFInputBuffer *)clientdata;
    return (toff_t)fb->size;
}

/* mapproc: no memory mapping provided (returns 0 = failure); libtiff automatically falls back to disk IO */
static int fuzz_map(thandle_t clientdata, void **base, toff_t *size)
{
    (void)clientdata;
    (void)base;
    (void)size;
    return 0;
}

/* ---------------------------------------------------------------- */
/* Silence errors / warnings (libtiff's default handler writes to stderr and may abort) */
/* ---------------------------------------------------------------- */

static void fuzz_error_handler(const char *module, const char *fmt, va_list ap)
{
    (void)module;
    (void)fmt;
    (void)ap;
}

static void fuzz_warning_handler(const char *module, const char *fmt, va_list ap)
{
    (void)module;
    (void)fmt;
    (void)ap;
}

/* ---------------------------------------------------------------- */
/* libFuzzer entry point                                                   */
/* ---------------------------------------------------------------- */

/* One-time global initialization: silence libtiff error output */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    TIFFSetErrorHandler(fuzz_error_handler);
    TIFFSetWarningHandler(fuzz_warning_handler);
#if defined(__has_feature)
#  if __has_feature(memory_sanitizer)
    /* libjpeg-turbo's SIMD produces false positives under MSAN (refer to the existing fuzzer) */
    setenv("JSIMD_FORCENONE", "1", 1);
#  endif
#endif
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* TIFF header is at least 8 bytes (2-byte magic + 2-byte version + 4-byte diroff) */
    if (size < 8)
        return 0;

    TIFFInputBuffer fb;
    fb.data = data;
    fb.size = size;
    fb.offset = 0;

    /* Open with "r" mode: automatically parses the file header + triggers TIFFReadDirectory for the first IFD */
    TIFF *tif = TIFFClientOpen("fuzz-memory", "r", (thandle_t)&fb,
                               fuzz_read, fuzz_write, fuzz_seek,
                               fuzz_close, fuzz_size, fuzz_map, NULL);
    if (tif == NULL)
        return 0;

    /* Manually trigger directory parsing once more to cover the second IFD / directory chain path of multi-page TIFF */
    TIFFReadDirectory(tif);

    uint32_t w = 0, h = 0;
    TIFFGetField(tif, TIFFTAG_IMAGEWIDTH, &w);
    TIFFGetField(tif, TIFFTAG_IMAGELENGTH, &h);

    /* ---- Path 1: line-by-line decoding (covers tif_decoderow / tif_postdecode) ---- */
    uint64_t scanline_size = TIFFScanlineSize64(tif);
    if (scanline_size > 0 && scanline_size <= MAX_SIZE) {
        void *rowbuf = _TIFFmalloc((tmsize_t)scanline_size);
        if (rowbuf != NULL) {
            uint32_t nrows = (h < MAX_SCAN_ROWS) ? h : MAX_SCAN_ROWS;
            for (uint32_t row = 0; row < nrows; row++) {
                TIFFReadScanline(tif, rowbuf, row, 0);
            }
            _TIFFfree(rowbuf);
        }
    }

    /* ---- Path 2: targeted strip decoding (triggers each compression codec path) ---- */
    uint32_t nstrips = TIFFNumberOfStrips(tif);
    uint64_t strip_size = TIFFStripSize64(tif);
    if (nstrips > 0 && nstrips <= MAX_STRIPS &&
        strip_size > 0 && strip_size <= MAX_SIZE) {
        void *stripbuf = _TIFFmalloc((tmsize_t)strip_size);
        if (stripbuf != NULL) {
            for (uint32_t s = 0; s < nstrips; s++) {
                TIFFReadEncodedStrip(tif, s, stripbuf, (tmsize_t)strip_size);
            }
            _TIFFfree(stripbuf);
        }
    }

    /* ---- Path 3: full RGBA decoding (reuses the OSS-Fuzz-validated entry point) ---- */
    /* tif_fax3.c OOM workaround: tilewidth/imagewidth doubling multiply check */
    uint32_t tilewidth = 0, imagewidth = 0;
    TIFFGetField(tif, TIFFTAG_TILEWIDTH, &tilewidth);
    TIFFGetField(tif, TIFFTAG_IMAGEWIDTH, &imagewidth);
    tilewidth = safe_mul_u32(tilewidth, 2);
    imagewidth = safe_mul_u32(imagewidth, 2);
    if (tilewidth == 0 || imagewidth == 0 ||
        (uint64_t)tilewidth * 2 > MAX_SIZE ||
        (uint64_t)imagewidth * 2 > MAX_SIZE) {
        TIFFClose(tif);
        return 0;
    }

    /* Pixel count = w*h, overflow guard + OOM guard */
    uint32_t npixels = safe_mul_u32(w, h);
    if (npixels == 0 || (uint64_t)npixels > MAX_SIZE) {
        TIFFClose(tif);
        return 0;
    }

    uint32_t *raster = (uint32_t *)_TIFFmalloc((tmsize_t)((uint64_t)npixels * sizeof(uint32_t)));
    if (raster != NULL) {
        TIFFReadRGBAImage(tif, w, h, raster, 0);
        _TIFFfree(raster);
    }

    TIFFClose(tif);
    return 0;
}

/* ---------------------------------------------------------------- */
/* STANDALONE smoke test mode: can be driven by a real TIFF file (for local verification,    */
/* When building the fuzz target, compile with -DSTANDALONE or ignore)                   */
/* ---------------------------------------------------------------- */
#ifdef STANDALONE

int main(int argc, char *argv[])
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <file.tif> [<file2.tif> ...]\n", argv[0]);
        return 1;
    }

    LLVMFuzzerInitialize(&argc, &argv);

    for (int i = 1; i < argc; i++) {
        FILE *f = fopen(argv[i], "rb");
        if (f == NULL) {
            fprintf(stderr, "cannot open %s\n", argv[i]);
            return 1;
        }
        fseek(f, 0, SEEK_END);
        long len = ftell(f);
        fseek(f, 0, SEEK_SET);
        if (len <= 0) {
            fclose(f);
            continue;
        }
        uint8_t *buf = (uint8_t *)malloc((size_t)len);
        if (buf == NULL) {
            fclose(f);
            return 1;
        }
        if (fread(buf, 1, (size_t)len, f) != (size_t)len) {
            free(buf);
            fclose(f);
            return 1;
        }
        fclose(f);

        fprintf(stderr, "testing %s (%ld bytes)\n", argv[i], len);
        LLVMFuzzerTestOneInput(buf, (size_t)len);
        free(buf);
    }

    /* Empty input and short input guard test */
    LLVMFuzzerTestOneInput(NULL, 0);
    uint8_t tiny[4] = {0};
    LLVMFuzzerTestOneInput(tiny, 4);

    fprintf(stderr, "ALL SMOKE TESTS PASSED\n");
    return 0;
}

#endif /* STANDALONE */
