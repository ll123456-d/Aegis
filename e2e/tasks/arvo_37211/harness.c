/*
 * exif_loader_fuzzer -- libexif ExifLoader entry point (arvo_37211 / OSS-Fuzz issue 37211)
 *
 * Reuse the authoritative harness in the source tree: src/exif_loader_fuzzer.cc
 *   exif_loader_new() -> exif_loader_write(all input bytes) -> exif_loader_get_data()
 *     -> exif_data_load_data() -> interpret_maker_note() -> exif_mnote_data_apple_load()
 *
 * This path is the only entry point that feeds the entire input buffer as-is to the loader state machine; it is what triggers
 * The path to heap-buffer-overflow READ in libexif/apple/exif-mnote-data-apple.c.
 *
 * Code remains compilable as both C / C++ (.c and .cc both build).
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <limits.h>

#include <libexif/exif-loader.h>
#include <libexif/exif-data.h>
#include <libexif/exif-content.h>
#include <libexif/exif-entry.h>
#include <libexif/exif-mnote-data.h>

/*
 * One-time global initialization.
 * exif_loader_fuzzer does not depend on any expensive global state (no magic database, no config file,
 * no locale/network dependencies), so no actual action is needed here; this symbol is retained to comply with
 * LLVMFuzzerInitialize convention, and reserves a place for possible future global setup.
 */
#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  return 0;
}

/* Iterate over each entry in the EXIF content, extracting the formatted string.
 * Consistent with the upstream OSS-Fuzz harness: downstream exif_entry_get_value will keep accessing
 * Entry data read out-of-bounds in apple_load, to widen the observable surface of the crash. */
static void content_func(ExifEntry *entry, void *user_data) {
  char buf[10000];
  (void)user_data;
  exif_entry_get_value(entry, buf, (unsigned int)sizeof(buf));
}

static void data_func(ExifContent *content, void *user_data) {
  (void)user_data;
  exif_content_foreach_entry(content, content_func, NULL);
}

/* Iterate over maker note entries, reading name/title/description/value. */
static void test_exif_data(ExifData *d) {
  unsigned int i, c;
  char v[1024];
  ExifMnoteData *md;

  md = exif_data_get_mnote_data(d);
  if (!md) {
    return;
  }

  exif_mnote_data_ref(md);
  exif_mnote_data_unref(md);

  c = exif_mnote_data_count(md);
  for (i = 0; i < c; i++) {
    const char *name = exif_mnote_data_get_name(md, i);
    if (!name) {
      break;
    }
    exif_mnote_data_get_title(md, i);
    exif_mnote_data_get_description(md, i);
    exif_mnote_data_get_value(md, i, v, (unsigned int)sizeof(v));
  }
}

#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  ExifLoader *loader;
  ExifData *exif_data;

  /* Skip empty input directly to avoid pointless loader creation/destruction. */
  if (size == 0) {
    return 0;
  }
  /* The length parameter of exif_loader_write is an unsigned int; oversized input is not truncated to avoid
   * Produces parsing semantics inconsistent with size. libFuzzer's default max_len is far smaller than this. */
  if (size > (size_t)UINT_MAX) {
    return 0;
  }

  loader = exif_loader_new();
  if (!loader) {
    return 0;
  }

  /* The signature requires a non-const unsigned char *; internally the loader only takes the bytes
   * memcpy to its own buffer, never writes back to the input buffer, so discarding const is safe. */
  exif_loader_write(loader, (unsigned char *)data, (unsigned int)size);

  exif_data = exif_loader_get_data(loader);
  if (!exif_data) {
    exif_loader_unref(loader);
    return 0;
  }

  exif_data_foreach_content(exif_data, data_func, NULL);
  test_exif_data(exif_data);

  exif_loader_unref(loader);
  exif_data_unref(exif_data);
  return 0;
}
