/*
 * libheif fuzz harness — heif_context_read_from_memory (rank 1 target)
 *
 * Goal: parse attacker-controlled input through libheif C API top-level entry heif_context_read_from_memory
 * Controls the entire HEIF/AVIF file, triggering the full parse chain:
 *   heif_context_read_from_memory
 *     -> HeifContext::read_from_memory
 *     -> HeifFile::read_from_memory (file.cc:124)
 *     -> FileLayout::read (file_layout.cc:38)
 *     -> Box::read (box.cc:451)
 *     -> Box_*::parse (box.cc:993 all dispatch)
 *     -> parse_heif_file (file.cc:414)
 *     -> interpret_heif_file (context.cc:564)
 * After parsing succeeds, continue decoding the main image to cover the decoder (libde265/aom/dav1d/OpenJPEG, etc.) attack surface.
 *
 * Initialization pattern references existing OSS-Fuzz harness fuzzing/file_fuzzer.cc：
 *   - LLVMFuzzerInitialize: one-time heif_init(), avoid reloading plugins per iteration
 *   - tighten heif_security_limits (max_total_memory / max_memory_block_size),
 *      Prevent malicious files from causing excessive memory allocation (libheif historical OOM risk point)
 *
 * Language: C (targets pure C API, symbols without C++ mangling, can be directly linked by libFuzzer/AFL++)
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <limits.h>

#include <libheif/heif.h>

/*
 * One-time global initialization. libFuzzer/AFL++ calls it once at process startup.
 * heif_init() loads external decoding plugins （libde265/aom/dav1d etc.），reference counting，needs to be paired with deinit。
 * A non-zero return on failure aborts the fuzz process—here treated as an unrecoverable error.
 */
int LLVMFuzzerInitialize(int* argc, char*** argv) {
  (void)argc;
  (void)argv;

  heif_error init_err = heif_init(NULL);
  if (init_err.code != heif_error_Ok) {
    return -1;
  }
  return 0;
}

/* C APIs such as heif_check_filetype accept int length; truncate when exceeding INT_MAX. */
static int clip_int(size_t size) {
  return size > (size_t)INT_MAX ? INT_MAX : (int)size;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  struct heif_context* ctx = NULL;
  struct heif_error err;
  struct heif_security_limits* limits = NULL;
  struct heif_image_handle* primary_handle = NULL;
  struct heif_image* image = NULL;

  /* Return directly on empty input, avoiding 0-length input triggering meaningless early branches. */
  if (size == 0) {
    return 0;
  }

  /* Preliminary fast detection：only reads the file header magic number（~12 bytes），no side effects，provides coverage for the brand detection path。 */
  (void)heif_check_filetype(data, clip_int(size));

  ctx = heif_context_alloc();
  if (!ctx) {
    return 0;
  }

  /* Tighten security limits to prevent malicious files from causing oversized memory allocations (see file_fuzzer.cc). */
  limits = heif_context_get_security_limits(ctx);
  if (limits) {
    limits->max_total_memory = UINT64_C(2) * 1024 * 1024 * 1024; /* 2 GB */
    limits->max_memory_block_size = 128U * 1024 * 1024;          /* 128 MB */
  }

  /* === Target call: parse the entire file from memory (attacker-controlled byte stream) === */
  err = heif_context_read_from_memory(ctx, data, size, NULL);
  if (err.code != heif_error_Ok) {
    /* Invalid HEIF file (most common during fuzzing), exit immediately. */
    goto quit;
  }

  /* After parsing succeeds, obtain the main image and decode, covering the decoder path. */
  err = heif_context_get_primary_image_handle(ctx, &primary_handle);
  if (err.code != heif_error_Ok || primary_handle == NULL) {
    goto quit;
  }

  err = heif_decode_image(primary_handle, &image,
                          heif_colorspace_YCbCr, heif_chroma_420, NULL);
  if (err.code == heif_error_Ok && image != NULL) {
    /* trigger image size/plane access path. */
    (void)heif_image_get_width(image, heif_channel_Y);
    (void)heif_image_get_height(image, heif_channel_Y);
    (void)heif_image_get_colorspace(image);
    (void)heif_image_get_chroma_format(image);
  }

quit:
  heif_image_release(image);
  heif_image_handle_release(primary_handle);
  heif_context_free(ctx);
  return 0;
}
