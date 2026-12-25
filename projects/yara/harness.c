/*
 * AEGIS fuzz harness for YARA (VirusTotal/yara) 4.5.x.
 *
 * Target   : yr_rules_load_stream(YR_STREAM* stream, YR_RULES** rules)
 *            Deserialization entry point for compiled YARA rule files (.yrc);
 *            the primary attack surface.
 *
 * Attack surface:
 *   - Internal call chain: yr_rules_load_stream
 *                          -> yr_arena_load_stream  (parse file header, allocate
 *                                                    each buffer, fix up
 *                                                    relocation pointers)
 *                          -> yr_rules_from_arena   (rebuild YR_RULES / YR_RULE /
 *                                                    YR_OBJECT from the arena)
 *                          -> yr_object_create
 *   - An attacker fully controls the magic/version/num_buffers in .yrc, the size
 *     of each buffer, and relocation records (buffer_id/offset). None of the
 *     nine official OSS-Fuzz targets covered this entry point.
 *
 * Harness logic:
 *   - LLVMFuzzerInitialize: one-time yr_initialize().
 *   - LLVMFuzzerTestOneInput: treat fuzz input (data,size) as a .yrc byte
 *     stream and build a YR_STREAM whose read callback has fread semantics
 *     (size_t(*)(void*,size_t,size_t,void*)); it reads from the input buffer
 *     sequentially by offset and returns 0 (EOF) when exhausted.
 *   - On successful deserialization (ERROR_SUCCESS), destroy the returned
 *     YR_RULES*.
 *
 * Language: C (compatible with libFuzzer/AFL++ built with clang/clang++).
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#include <yara.h>

#ifdef __cplusplus
}
#endif

/* ------------------------------------------------------------------ */
/* In-memory stream reader context: simulates a read-only file made of */
/* fuzz input bytes.                                                   */
/* ------------------------------------------------------------------ */

typedef struct
{
  const uint8_t* data;
  size_t size;
  size_t offset;
} FuzzInput;

/*
 * Memory read callback with fread semantics.
 * Returns the number of complete elements read; returns 0 when fewer than one
 * element is available or EOF has been reached.
 */
static size_t fuzz_stream_read(
    void* ptr,
    size_t size,
    size_t count,
    void* user_data)
{
  if (size == 0 || count == 0)
    return 0;

  FuzzInput* input = (FuzzInput*) user_data;

  if (input->offset >= input->size)
    return 0;

  size_t avail = input->size - input->offset;
  size_t total = size * count;

  /* Guard against size*count overflow: on overflow, read all remaining bytes. */
  if (total / size != count)
    total = avail;

  size_t to_read = (total < avail) ? total : avail;

  if (to_read > 0)
    memcpy(ptr, input->data + input->offset, to_read);

  input->offset += to_read;

  return to_read / size;
}

/* ------------------------------------------------------------------ */
/* One-time global initialization: YARA library initialization is     */
/* needed only once per process.                                      */
/* ------------------------------------------------------------------ */

#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerInitialize(int* argc, char*** argv)
{
  (void) argc;
  (void) argv;

  /* yr_initialize() is idempotent; repeated calls are safe. */
  yr_initialize();
  return 0;
}

/* ------------------------------------------------------------------ */
/* Fuzz entry for each iteration: feed input bytes to the deserializer */
/* as a compiled rule file (.yrc).                                    */
/* ------------------------------------------------------------------ */

#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  /* Skip empty input; the deserialization path returns ERROR_INVALID_FILE for
   * zero-length input. */
  if (size == 0)
    return 0;

  FuzzInput input;
  input.data = data;
  input.size = size;
  input.offset = 0;

  YR_STREAM stream;
  stream.user_data = &input;
  stream.read = fuzz_stream_read;
  stream.write = NULL;

  YR_RULES* rules = NULL;

  int result = yr_rules_load_stream(&stream, &rules);

  /* yr_rules_destroy does not check for NULL, so guard it. */
  if (result == ERROR_SUCCESS && rules != NULL)
    yr_rules_destroy(rules);

  return 0;
}
