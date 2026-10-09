/*------------------------------------------------------------------------
 * VulnPilot libFuzzer harness -- ZBar 0.23.93
 *
 * Target (rank 1, fuzzability_score 10):
 *   int zbar_scan_image(zbar_image_scanner_t *scanner, zbar_image_t *image)
 *   declared  include/zbar.h:1347
 *   defined   zbar/img_scanner.c:1123
 *
 * zbar_scan_image() is the top level decoding entry.  From one call it drives
 *   _zbar_scan_image()      raster scan loop (zbar/img_scanner.c:868)
 *   zbar_scan_y()           per-sample edge detector (zbar/scanner.c:216)
 *   symbol_handler()        symbol allocation (zbar/img_scanner.c:462-464)
 *   every 1D decoder        ean, code128/39/93, codabar, i25, databar,
 *                           qr_finder, sq_finder
 *   _zbar_qr_decode()       QR Code decoder (zbar/qrcode/qrdec.c:4354)
 *   _zbar_sq_decode()       SQ Code decoder  (zbar/sqcode.c)
 * and, when ZBAR_CFG_TEST_INVERTED is on and nothing was found, it re-runs
 * the whole pipeline on an inverted copy of the image (_zbar_image_copy()),
 * which also drives the symbol recycle machinery
 * (_zbar_image_scanner_recycle_syms(), zbar/img_scanner.c:136).
 *
 * INPUT LAYOUT (every byte after the 2 byte header is grayscale Y800 pixel
 * data, exactly like the payload zbarimg.c:198 hands to the library):
 *   data[0]      width seed   -> width = 1 + (data[0] % payload_len)
 *   data[1]      flags, bit0  -> 1 = enable ZBAR_CFG_TEST_INVERTED
 *                                 (exercise the inverted retry path)
 *   data[2..end] 8bpp grayscale pixels
 *
 * WHY THE IMAGE IS ALWAYS Y800: _zbar_scan_image() returns NULL for every
 * format other than fourcc('Y','8','0','0') / 'GREY'
 * (zbar/img_scanner.c:916), so any other format would make the fuzzer test
 * nothing at all.
 *
 * WHY width/height ARE DERIVED, NOT TRUSTED: the raster loop dereferences
 * exactly width*height pixel bytes (each row and each column is walked once
 * forwards and once backwards; see the traces in harness_report.json).  The
 * height is therefore computed as payload_len / width so that
 * width*height <= payload_len can never be violated by the fuzzer.
 *
 * The pixel buffer given to the library is an 8 byte aligned, heap allocated
 * copy of the payload that the image owns (cleanup = zbar_image_free_data,
 * the documented built-in handler, cf. examples/scan_image.c:97 and
 * zbarimg/zbarimg.c:198).  Allocating a dedicated right-sized buffer -- as
 * opposed to handing the raw fuzzer pointer to the library -- means an
 * out-of-bounds read or write inside the decoder is reported by ASan against
 * the library instead of being masked by slack in the fuzzer's own input
 * allocation.  In inverted mode the buffer is grown to a multiple of
 * sizeof(long) (see the comment at datalen below).
 *------------------------------------------------------------------------*/

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <zbar.h>

#ifdef __cplusplus
/* zbar.h wraps the entire C API in `namespace zbar' when it is compiled as
 * C++ (include/zbar.h:1574).  Pull it into scope so that this harness is
 * valid C and C++ alike -- libzbar itself is C, but a build pipeline that
 * drives every fuzz source through clang++ still works. */
using namespace zbar;
#endif

/* header: data[0] = width seed, data[1] = flags */
#define HARNESS_HEADER_LEN 2
/* header + at least a handful of pixel bytes */
#define HARNESS_MIN_SIZE (HARNESS_HEADER_LEN + 8)

#ifdef __cplusplus
extern "C" {
#endif

/* One time global setup.
 *
 * No expensive state has to be prepared: ZBar has no database, no
 * configuration file and no global parser context to load, so there is
 * nothing to hoist out of the per input path.  The image scanner is created
 * and destroyed per input on purpose, because it carries per scan state
 * (recycled symbols, the symbol cache, the QR/SQ reader state); handing each
 * input a fresh object keeps every result deterministic and reproducible
 * regardless of what the fuzzer did in previous iterations.
 *
 * The only process wide setting that is worth doing once is turning the
 * library's zprintf() debug output off so sanitizer traces are not buried in
 * scanner chatter (ZBAR_DEBUG can otherwise be inherited from the
 * environment). */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    zbar_set_verbosity(0);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    zbar_image_t *img = NULL;
    zbar_image_scanner_t *iscn = NULL;
    uint8_t *pixbuf = NULL;
    uint32_t w, h;
    size_t payload_len, pixlen, datalen;
    int inverted;

    /* guard tiny / empty input: no valid Y800 image can be described */
    if (size < HARNESS_MIN_SIZE)
        return 0;

    payload_len = size - HARNESS_HEADER_LEN;

    /* width in [1, payload_len]; the height is whatever number of whole rows
     * fits in the remaining payload, so width*height <= payload_len always
     * holds and the raster loop can never walk off the buffer. */
    w = 1u + (uint32_t)(data[0] % payload_len);
    h = (uint32_t)(payload_len / (size_t)w);
    if (h == 0)
        h = 1;
    pixlen = (size_t)w * (size_t)h;

    inverted = data[1] & 1;

    /* datalen is the byte count the library copies when it builds the
     * inverted image: zbar/image.h:_zbar_image_copy() walks datalen bytes
     * sizeof(long) at a time, so a datalen that is not a multiple of
     * sizeof(long) makes it read and write up to sizeof(long)-1 bytes past
     * the end of both the source and the destination buffer.  For the
     * inverted path round datalen up to a whole number of words so that
     * pre-existing (real) library bug does not fire on essentially every
     * input and mask everything else; the plain path keeps
     * datalen == width*height so the sanitizers stay tight to the image. */
    datalen = pixlen;
    if (inverted)
        datalen = (pixlen + sizeof(long) - 1) & ~((size_t)sizeof(long) - 1);

    if (datalen == 0)
        return 0;

    pixbuf = (uint8_t *)calloc(datalen, 1);
    if (!pixbuf)
        return 0;
    memcpy(pixbuf, data + HARNESS_HEADER_LEN, pixlen);

    img = zbar_image_create();
    iscn = zbar_image_scanner_create();
    if (!img || !iscn)
        goto done;

    /* grayscale image: the only format _zbar_scan_image() will scan */
    zbar_image_set_format(img, zbar_fourcc('Y', '8', '0', '0'));
    zbar_image_set_size(img, w, h);
    zbar_image_set_data(img, pixbuf, (unsigned long)datalen,
                        zbar_image_free_data);
    pixbuf = NULL; /* the image owns the buffer from here on */

    /* widest decoder coverage: switch every symbology on (ZBAR_NONE is the
     * "all symbologies" pseudo-argument used by zbar_image_scanner_create(),
     * zbar/img_scanner.c:501; spelled as the enumerator instead of a bare 0
     * so the file also compiles as C++) ... */
    zbar_image_scanner_set_config(iscn, ZBAR_NONE, ZBAR_CFG_ENABLE, 1);
    /* ... and let the fuzzer decide whether the inverted-image retry runs */
    zbar_image_scanner_set_config(iscn, ZBAR_NONE, ZBAR_CFG_TEST_INVERTED,
                                  inverted ? 1 : 0);

    zbar_scan_image(iscn, img);

done:
    if (img)
        zbar_image_destroy(img);
    if (iscn)
        zbar_image_scanner_destroy(iscn);
    free(pixbuf); /* only non-NULL if we bailed out before handing it over */
    return 0;
}

#ifdef __cplusplus
}
#endif
