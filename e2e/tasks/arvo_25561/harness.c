/*
 * libsndfile fuzz harness -- REUSE of the upstream OSS-Fuzz target
 *
 *   Upstream source : ossfuzz/sndfile_fuzzer.cc : LLVMFuzzerTestOneInput (line 97)
 *   Target          : sndfile_fuzzer  (rank-1 fuzz target specified by E2E_TARGET.txt)
 *   Project         : libsndfile
 *   Language        : C (also compiles as C++, extern "C" wrapped in __cplusplus conditional)
 *
 * Why reuse instead of writing anew:
 *   E2E_TARGET.txt explicitly requires reusing an existing fuzz target in the source tree, and the ground-truth
 *   crash must be triggered through this path. This harness, while preserving the original file structure/function names/call order,
 *   premise, only applied boundary hardening to the SF_VIRTUAL_IO callbacks that "does not change normal path semantics,"
 *   and filled in the missing <stdio.h> / <inttypes.h> dependencies of the original file.
 *
 * Driven library-side call chain (untrusted input controllable throughout):
 *   sf_open_virtual(vio, SFM_READ, &info, &vio_data)
 *     -> psf_open_file -> guess_file_type -> <fmt>_read_header
 *        (wav / rf64 / w64 / aiff / au / caf / voc / ... 30+ format header parsers)
 *   sf_readf_float(sndfile, buf, 1)  frame-by-frame decode, driving the block decoder
 *        (pcm / ima_adpcm / ms_adpcm / nms_adpcm / gsm610 / g72x / dwvw / ...)
 *        These *_decode_block / *_read_block functions are historical hotspots for heap-buffer-overflow
 *   sf_close(sndfile)                resource cleanup
 *
 * Buffer fidelity:
 *   The read buffer is exactly sizeof(float) * channels (exactly one frame), with no padding left over;
 *   Any out-of-bounds write in the decoder will directly hit the ASan redzone.
 *  Skip directly when channels == 0 or channels > 1024*1024 (consistent with the original harness),
 *   Prevent malicious channel counts from making the harness itself allocate a huge amount of memory (that's a harness bug, not a library bug).
 *
 * Build (consistent with ossfuzz/ossfuzz.sh):
 *   ./autogen.sh && ./configure --disable-shared --enable-ossfuzzers && make V=1
 *   Artifact: ossfuzz/sndfile_fuzzer
 */

#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sndfile.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* In-memory virtual IO (corresponding to the SF_VIRTUAL_IO callbacks in upstream ossfuzz/sndfile_fuzzer.cc) */
/* ------------------------------------------------------------------ */

typedef struct
{
  sf_count_t offset;
  sf_count_t length;
  const unsigned char *data;
} VIO_DATA;

static sf_count_t vfget_filelen (void *user_data)
{
  VIO_DATA *vf = (VIO_DATA *) user_data;
  return vf->length;
}

static sf_count_t vfseek (sf_count_t offset, int whence, void *user_data)
{
  VIO_DATA *vf = (VIO_DATA *) user_data;
  sf_count_t new_offset = 0;

  switch (whence)
  {
    case SEEK_SET:
      new_offset = offset;
      break;

    case SEEK_CUR:
      new_offset = vf->offset + offset;
      break;

    case SEEK_END:
      new_offset = vf->length + offset;
      break;

    default:
      /* The upstream original file uses an uninitialized new_offset in the default branch (UB).
         Here we explicitly reject unknown whence values such as SEEK_DATA / SEEK_HOLE. */
      errno = EINVAL;
      return -1;
  }

  /* Not allowed to seek outside the data range (consistent with upstream semantics: clamp to boundary on out-of-range). */
  if (new_offset > vf->length)
    new_offset = vf->length;
  else if (new_offset < 0)
    new_offset = 0;

  vf->offset = new_offset;

  return vf->offset;
}

static sf_count_t vfread (void *ptr, sf_count_t count, void *user_data)
{
  VIO_DATA *vf = (VIO_DATA *) user_data;

  /* Upstream writes `vf->offset + count > vf->length` as a signed addition, offset>length
     or when count is extremely large it overflows to a negative number, then memcpy receives a huge size_t and reads
     outside the input buffer (harness's own defect, would mask real library-level vulnerabilities).
     Below, use an overflow-free equivalent check to preserve the original semantics of "truncate upon reaching end of file". */
  if (count <= 0 || vf->offset < 0 || vf->offset > vf->length)
    return 0;

  if (count > vf->length - vf->offset)
    count = vf->length - vf->offset;

  if (count > 0)
    memcpy (ptr, vf->data + (size_t) vf->offset, (size_t) count);

  vf->offset += count;

  return count;
}

static sf_count_t vfwrite (const void *ptr, sf_count_t count, void *user_data)
{
  (void) ptr;
  (void) count;
  (void) user_data;

  /* Virtual file is read-only. */
  return 0;
}

static sf_count_t vftell (void *user_data)
{
  VIO_DATA *vf = (VIO_DATA *) user_data;
  return vf->offset;
}

/* ------------------------------------------------------------------ */
/* libFuzzer / AFL++ one-time initialization hook                                    */
/* ------------------------------------------------------------------ */

/* All state in this harness is stack-local/argument-local (VIO_DATA + SF_VIRTUAL_IO),
   No global resource preparation needed; this hook is kept as an explicit extension point (if shared magic is needed in the future
   database, config loading, or scratch buffer should go here, not inside TestOneInput). */
int LLVMFuzzerInitialize (int *argc, char ***argv)
{
  (void) argc;
  (void) argv;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Fuzz entry point: parse an arbitrary byte stream completely as an audio file                        */
/* ------------------------------------------------------------------ */

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  VIO_DATA vio_data;
  SF_VIRTUAL_IO vio;
  SF_INFO sndfile_info;
  SNDFILE *sndfile = NULL;
  float *read_buffer = NULL;

  /* Empty input cannot form any container header, return directly (avoid a meaningless null-pointer path). */
  if (size == 0)
    return 0;

  /* Initialize the virtual IO callback table (AST confirms SF_VIRTUAL_IO field order:
     get_filelen / seek / read / write / tell). */
  vio.get_filelen = vfget_filelen;
  vio.seek = vfseek;
  vio.read = vfread;
  vio.write = vfwrite;
  vio.tell = vftell;

  /* Initialize VIO private data: the entire fuzz input is an untrusted audio file byte stream. */
  vio_data.data = data;
  vio_data.length = (sf_count_t) size;
  vio_data.offset = 0;

  memset (&sndfile_info, 0, sizeof (SF_INFO));

  /* === Target call 1: format probing + container header parsing (the mandatory gateway for all parsing paths) === */
  sndfile = sf_open_virtual (&vio, SFM_READ, &sndfile_info, &vio_data);

  if (sndfile == NULL)
    goto EXIT_LABEL;

  if (sndfile_info.channels == 0)
  {
    /* There is no audio channel in the file. */
    goto EXIT_LABEL;
  }
  else if (sndfile_info.channels > 1024 * 1024)
  {
    /* Too many channels, rejected (otherwise the harness itself would allocate a massive amount of memory). */
    goto EXIT_LABEL;
  }

  /* Space for exactly one frame: sizeof(float) * channels, with no padding whatsoever. */
  read_buffer = (float *) malloc (sizeof (float) * sndfile_info.channels);
  if (read_buffer == NULL)
  {
    abort ();
  }

  /* === Target call 2: decode frame by frame until end of file (drives all block decoders) === */
  while (sf_readf_float (sndfile, read_buffer, 1))
  {
    /* The data itself is not used; here we only care whether the decoding process goes out of bounds. */
  }

EXIT_LABEL:

  /* === Target call 3: free === */
  if (sndfile != NULL)
  {
    sf_close (sndfile);
  }

  free (read_buffer);

  return 0;
}

#ifdef __cplusplus
} /* extern "C" */
#endif
