/*
 * libFuzzer harness for libjpeg-turbo tj3LoadImage12() / tj3LoadImage16()
 *
 * These are the TurboJPEG packed-pixel image loaders with 9-12 bit and
 * 13-16 bit data precision respectively.  They parse PNG and PBMPLUS
 * (PPM/PGM) files from disk and convert them to packed-pixel buffers, going
 * through src/turbojpeg-mp.c (GET_NAME macro dispatch) into rdpng.c (with the
 * vendored libspng decoder) and rdppm.c.  Neither variant is covered by any
 * existing OSS-Fuzz target in this tree: fuzz/tj3loadimage_harness.c only
 * covers the 8-bit variant tj3LoadImage8().  This is also the exact attack
 * surface of the most recent security fix in the project (3.2.1: integer
 * overflow / buffer overrun in tj3LoadImage12()/tj3LoadImage16() on 32-bit
 * builds when loading images with more than 2^31 components).
 *
 * The public API takes a *filename*, so the harness writes each fuzzer input
 * to a reusable temp file (created once in LLVMFuzzerInitialize) and feeds
 * that path to both loaders.  The temp file is truncated/re-written every
 * iteration, so no unbounded disk growth occurs.  Both variants share the same
 * TurboJPEG compression instance (as the public tjLoadImage() wrapper does).
 */

#include "../src/turbojpeg.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* TurboJPEG instance used only for parameter retrieval by tj3LoadImage12/16.
   It must be a compression instance (same as the public tjLoadImage()
   wrapper uses).  Both loaders are invoked against this single handle; each
   call creates and destroys its own internal decompression instance, so the
   shared handle is never mutated in a way that breaks the other call. */
static tjhandle handle = NULL;

/* Reusable temp file for fuzzer inputs.  mkstemp() rewrites the XXXXXX suffix
   and creates the file once; we overwrite it in every iteration. */
static char filename[] = "/tmp/libjpeg_turbo_loadimage_1216_XXXXXX";

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
  int fd;

  (void)argc;
  (void)argv;

  handle = tj3Init(TJINIT_COMPRESS);
  if (handle == NULL)
    return -1;

  /* Refuse to load images larger than 16 megapixels, so the fuzzer cannot
     drive unbounded memory allocation through crafted PNG/PPM dimensions.
     (Decompression limit used by the existing OSS-Fuzz harness is 1 MP; the
     image *loaders* need a bit more headroom but 16 MP is still well below
     the point where a single allocation would stall the fuzzer.) */
  tj3Set(handle, TJPARAM_MAXPIXELS, 16 * 1024 * 1024);
  tj3Set(handle, TJPARAM_MAXMEMORY, 256);

  fd = mkstemp(filename);
  if (fd < 0)
    return -1;
  close(fd);

  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  int width = 0, height = 0, pixelFormat = TJPF_UNKNOWN;
  short *dstBuf12 = NULL;
  unsigned short *dstBuf16 = NULL;
  FILE *file = NULL;

  /* Need at least one byte to dispatch on the file-type magic ('P' for
     PPM/PGM or 0x89 for PNG).  Guard small inputs so the harness does not do
     useless work on empty/magic-less buffers. */
  if (size < 2)
    return 0;
  if (handle == NULL || filename[0] == '\0')
    return 0;

  if ((file = fopen(filename, "wb")) == NULL)
    return 0;
  if (fwrite(data, 1, size, file) != size) {
    fclose(file);
    return 0;
  }
  fclose(file);
  file = NULL;

  /* TJPF_UNKNOWN lets the loader pick the output pixel format from the file
     contents.  Both loaders return NULL (without crashing) on malformed
     input, so no special error handling is required. */

  /* 12-bit variant (9-12 bits/sample). */
  width = 0; height = 0; pixelFormat = TJPF_UNKNOWN;
  dstBuf12 = tj3LoadImage12(handle, filename, &width, 1, &height, &pixelFormat);
  if (dstBuf12 != NULL)
    tj3Free(dstBuf12);

  /* 16-bit variant (13-16 bits/sample). */
  width = 0; height = 0; pixelFormat = TJPF_UNKNOWN;
  dstBuf16 = tj3LoadImage16(handle, filename, &width, 1, &height, &pixelFormat);
  if (dstBuf16 != NULL)
    tj3Free(dstBuf16);

  return 0;
}
