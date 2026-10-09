/* -*- C++ -*-
 * LibRaw fuzz harness -- VulnPilot Harness Generation Agent
 *
 * Project        : LibRaw 0.22.0-Release (parser library, C++)
 * Primary target : LibRaw::open_buffer(const void *buffer, size_t size)
 *                  (rank 1 in target_functions.json, src/utils/open.cpp:221)
 *
 * Chained targets, reached only after a successful open:
 *   rank 2  LibRaw::unpack()        (src/decoders/unpack.cpp:22)
 *   rank 3  LibRaw::unpack_thumb()  (src/decoders/unpack_thumb.cpp:50)
 *   rank 4  LibRaw::dcraw_process() (src/postprocessing/dcraw_process.cpp:17)
 *
 * Entry points exported:
 *   LLVMFuzzerInitialize   - one-time global setup (run once, before any input)
 *   LLVMFuzzerTestOneInput - libFuzzer / AFL++ per-input entry point
 *
 * NOTE ON FILE NAME: this harness is C++ because the target is a C++ method
 * (LibRaw::open_buffer) and because LibRaw reports many errors by *throwing*
 * C++ exceptions, which cannot be caught from C.  See harness.c, which is a
 * byte-identical copy of this file kept only so that build scripts that
 * hard-code "harness.c" still find the source.  Compile with a C++ compiler
 * (clang++/g++).  Never compile both copies into the same binary.
 *
 * The Environment Agent performs the real build (library + this harness linked
 * against $LIB_FUZZING_ENGINE).  This file only syntax-checks against the
 * in-tree headers.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <time.h>

#include "libraw/libraw.h"

/* ---------------------------------------------------------------------------
 * One-time global setup.
 *
 * dcraw compatibility (mirrors samples/simple_dcraw.cpp and
 * samples/mem_image_sample.cpp): pin the timezone so that TIFF/EXIF date
 * fields computed from attacker data are deterministic and the library does
 * not have to re-resolve TZ state on every iteration.
 * ------------------------------------------------------------------------ */
extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
  (void)argc;
  (void)argv;

  putenv((char *)"TZ=UTC");
  tzset();

  return 0;
}

/* ---------------------------------------------------------------------------
 * Per-input entry point.
 * ------------------------------------------------------------------------ */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  /* A zero-length buffer carries no parseable header.  Skip it instead of
   * feeding it to the parser: open_buffer() would return LIBRAW_IO_ERROR
   * anyway and doing so just adds noise.  This is a guard, not a filter --
   * everything else is forwarded verbatim. */
  if (data == NULL || size == 0)
    return 0;

  /* LibRaw throws C++ exceptions - LIBRAW_EXCEPTION_IO_CORRUPT,
   * LIBRAW_EXCEPTION_TOOBIG, LIBRAW_EXCEPTION_ALLOC and std::bad_alloc from
   * attacker-sized allocations - and those throws are NOT error codes.
   * An uncaught exception would std::terminate() the fuzzer and be reported
   * as a false-positive crash, so every library call lives inside this
   * try/catch(...). */
  try
  {
    /* A fresh LibRaw instance per input: the constructor performs all the
     * required default/global setup (no separate open/init call is needed),
     * and a fresh instance guarantees that no state from the previous fuzzer
     * iteration can leak into this one.  Its destructor recycles on the way
     * out, including on the exception path below. */
    LibRaw processor;

    /* Broaden decoder coverage; these mirror the flags the in-tree reference
     * drivers set (samples/simple_dcraw.cpp, samples/mem_image_sample.cpp). */
    processor.imgdata.params.use_camera_wb = 1;
    processor.imgdata.params.no_auto_bright = 1;
    processor.imgdata.params.output_bps = 8;

    /* Allow the JPEG XL preview path so that codepath is reachable too. */
    processor.imgdata.rawparams.options |= LIBRAW_RAWOPTIONS_ALLOW_JPEGXL_PREVIEWS;

    /* Bound allocations that are sized directly from untrusted header fields:
     * src/decoders/unpack.cpp:56-61 checks the header-declared meta_length
     * against this value and throws LIBRAW_EXCEPTION_TOOBIG when it is
     * exceeded.  512 MB keeps the fuzzer from spending its whole memory
     * budget on a single hostile declaration. */
    processor.imgdata.rawparams.max_raw_memory_mb = 512;

    /* ---- rank 1: the primary target -------------------------------------
     * Attacker-controlled bytes -> LibRaw_buffer_datastream ->
     * open_datastream() -> identify(): TIFF/EXIF/IFD sniffing, vendor
     * makernote dispatch (parse_makernote / parse_exif) and decoder
     * selection.  Every downstream parser hangs off this one call. */
    int ret = processor.open_buffer((const void *)data, size);
    if (ret != LIBRAW_SUCCESS)
    {
      /* open_buffer() has already recycled itself and released the stream on
       * the error path; nothing left to do for this input. */
      return 0;
    }

    /* ---- rank 2: the vendor decoder selected by identify() --------------
     * Allocates buffers whose sizes come straight from untrusted header
     * fields, then decompresses raw pixel data. */
    if (processor.unpack() == LIBRAW_SUCCESS)
    {
      /* ---- rank 3: embedded thumbnail (usually JPEG/TIFF) -------------- */
      processor.unpack_thumb();

      /* ---- rank 4: post-processing (raw2image / demosaic / curves) ----- */
      processor.dcraw_process();
    }

    /* Release every per-input buffer and delete the internal datastream. */
    processor.recycle();
  }
  catch (...)
  {
    /* Expected for malformed input: LibRaw signals many errors by throwing.
     * Never let an exception escape into libFuzzer.  The stack LibRaw object
     * has already been destroyed (and recycled) while unwinding. */
    return 0;
  }

  return 0;
}
