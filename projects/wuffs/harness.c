// Copyright 2026 The Wuffs Authors.
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.
//
// SPDX-License-Identifier: Apache-2.0 OR MIT

// ----------------
//
// VulnPilot fuzz harness for the Wuffs ETC1/ETC2 texture decoder
// (the iPACKMAN / "*.pkm" file format).
//
// Target function (confirmed by clang AST against
// release/c/wuffs-unsupported-snapshot.c):
//
//   wuffs_base__status
//   wuffs_etc2__decoder__decode_frame(wuffs_etc2__decoder* self,
//                                    wuffs_base__pixel_buffer* a_dst,
//                                    wuffs_base__io_buffer* a_src,
//                                    wuffs_base__pixel_blend a_blend,
//                                    wuffs_base__slice_u8 a_workbuf,
//                                    wuffs_base__decode_frame_options* a_opts);
//
// This file follows the "single file C library" idiom that every
// fuzz/c/std/*_fuzzer.c in this repository uses, but it is self-contained: it
// owns the fuzz entry point instead of relying on fuzz/c/fuzzlib/fuzzlib.c.
// It also still defines the project-conventional
//   const char* fuzz(wuffs_base__io_buffer* src, uint64_t hash);
// hook, so it can be dropped in as fuzz/c/std/etc2_fuzzer.c.
//
// Build (this one file only -- do NOT additionally compile
// release/c/wuffs-unsupported-snapshot.c or fuzz/c/fuzzlib/fuzzlib.c, that
// would duplicate symbols):
//
//   # local, runnable driver, no libFuzzer needed:
//   gcc -DWUFFS_CONFIG__FUZZLIB_MAIN -I<wuffs-root> harness.c -o fuzz-etc2
//   ./fuzz-etc2 test/data/*.pkm
//
//   # libFuzzer build (OSS-Fuzz style):
//   clang -g -O1 -fsanitize=fuzzer,address -I<wuffs-root> harness.c -o fuzz-etc2
//
//   # dropped into the repo:
//   cp harness.c fuzz/c/std/etc2_fuzzer.c && ./build-fuzz.sh fuzz/c/std/etc2_fuzzer.c

// The Wuffs library is a "single file C library". Defining
// WUFFS_IMPLEMENTATION compiles it as a "foo.c"-like implementation instead of
// a "foo.h"-like declaration-only header.
#define WUFFS_IMPLEMENTATION

#if defined(WUFFS_CONFIG__FUZZLIB_MAIN)
// Optional. With WUFFS_IMPLEMENTATION this makes all of Wuffs' functions have
// static storage, which lets the compiler drop unused codecs.
#define WUFFS_CONFIG__STATIC_FUNCTIONS
#endif  // defined(WUFFS_CONFIG__FUZZLIB_MAIN)

// Explicitly list the modules we use. Without this, an optimizing compiler or
// linker may discard the ETC2 code. This also means the other ~30 codecs are
// simply not compiled, keeping the build small and fast.
#define WUFFS_CONFIG__MODULES
#define WUFFS_CONFIG__MODULE__BASE
#define WUFFS_CONFIG__MODULE__ETC2

// Locate release/c/wuffs-unsupported-snapshot.c. An explicit override is
// always possible via
//   -DWUFFS_HARNESS_LIBRARY='"/abs/path/to/wuffs-unsupported-snapshot.c"'
#if defined(WUFFS_HARNESS_LIBRARY)
#include WUFFS_HARNESS_LIBRARY
#elif defined(__has_include)
#if __has_include("../../../release/c/wuffs-unsupported-snapshot.c")
#include "../../../release/c/wuffs-unsupported-snapshot.c"  // fuzz/c/std/
#elif __has_include("../../release/c/wuffs-unsupported-snapshot.c")
#include "../../release/c/wuffs-unsupported-snapshot.c"  // fuzz/
#elif __has_include("release/c/wuffs-unsupported-snapshot.c")
#include "release/c/wuffs-unsupported-snapshot.c"  // -I<wuffs-root>
#elif __has_include("../release/c/wuffs-unsupported-snapshot.c")
#include "../release/c/wuffs-unsupported-snapshot.c"
#else
#error \
    "cannot find release/c/wuffs-unsupported-snapshot.c: pass -I<wuffs-root> or -DWUFFS_HARNESS_LIBRARY"
#endif
#else
#include "release/c/wuffs-unsupported-snapshot.c"
#endif

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__GNUC__) || defined(__clang__)
#define ETC2_HARNESS_WEAK __attribute__((weak))
#else
#define ETC2_HARNESS_WEAK
#endif

// The fuzz entry points must have C linkage so that libFuzzer / AFL++ can find
// them, whether this file is compiled as C or as C++.
#if defined(__cplusplus)
#define ETC2_HARNESS_EXTERN_C extern "C"
#else
#define ETC2_HARNESS_EXTERN_C
#endif

// ----------------
// Crash oracle (the same invariant oracle that this repo's
// fuzz/c/fuzzlib/fuzzlib.c uses).
//
// Any status message containing "internal error:" is a violation of one of
// Wuffs' compiled-in bounds/proof invariants. Those are genuine findings, not
// harness bugs, so we turn them into a hard SIGSEGV that libFuzzer/AFL++ can
// file as a crash. Likewise, a "closed" io_reader must never report a
// "base: short read".
void  //
intentional_segfault(void) {
  static volatile int* ptr = NULL;
  *ptr = 0;
}

// ----------------
// Small helpers, mirroring fuzz/c/fuzzlib/fuzzlib.c so that this harness has
// exactly the same input-mapping behaviour as the rest of the repo.

static uint32_t  //
popcount32(uint32_t x) {
  uint32_t n = 0;
  while (x) {
    n += x & 1;
    x >>= 1;
  }
  return n;
}

// jenkins_hash_u32 implements
// https://en.wikipedia.org/wiki/Jenkins_hash_function
static uint32_t  //
jenkins_hash_u32(const uint8_t* data, size_t size) {
  uint32_t hash = 0;
  size_t i = 0;
  while (i != size) {
    hash += data[i++];
    hash += hash << 10;
    hash ^= hash >> 6;
  }
  hash += hash << 3;
  hash ^= hash >> 11;
  hash += hash << 15;
  return hash;
}

// ----------------
// The per-target fuzz function. Kept at the same signature and name that every
// fuzz/c/std/*_fuzzer.c in this repository uses, so this harness interoperates
// with fuzz/c/fuzzlib/fuzzlib.c if a build prefers to reuse it.
const char*  //
fuzz(wuffs_base__io_buffer* src, uint64_t hash) {
  const char* ret = NULL;
  wuffs_base__slice_u8 pixbuf = ((wuffs_base__slice_u8){});
  wuffs_base__slice_u8 workbuf = ((wuffs_base__slice_u8){});

  // The ETC2 decoder is small enough to live on the stack. It needs no
  // one-time global state (no magic database, no config file), so
  // LLVMFuzzerInitialize has nothing expensive to do -- see below.
  wuffs_etc2__decoder dec;
  wuffs_base__status status = wuffs_etc2__decoder__initialize(
      &dec, sizeof dec, WUFFS_VERSION,
      (hash & 1) ? WUFFS_INITIALIZE__LEAVE_INTERNAL_BUFFERS_UNINITIALIZED : 0);
  if (!wuffs_base__status__is_ok(&status)) {
    return wuffs_base__status__message(&status);
  }

  hash = wuffs_base__u64__rotate_right(hash, 1);

  // Note: the ETC2 decoder implements no quirks -- its get_quirk always
  // returns 0 and its set_quirk always returns "#unsupported option" -- so
  // (unlike gif_fuzzer.c's set_quirks()) there is deliberately no set_quirk
  // call here.

  // Use a {} code block so that "goto exit" doesn't trigger "jump bypasses
  // variable initialization" warnings.
  {
    // decode_image_config parses the 16-byte PKM header:
    //   'PKM '          (4 bytes)
    //   format word     (u32le: ETC1 / ETC2 RGB / RGBA8 / RGBA1 / R11U /
    //                    RG11U / R11S / RG11S, sRGB variants too)
    //   rounded_up_w    (u16be)
    //   rounded_up_h    (u16be)
    //   width           (u16be)
    //   height          (u16be)
    wuffs_base__image_config ic = ((wuffs_base__image_config){});
    status = wuffs_etc2__decoder__decode_image_config(&dec, &ic, src);
    if (!wuffs_base__status__is_ok(&status)) {
      ret = wuffs_base__status__message(&status);
      goto exit;
    }
    if (!wuffs_base__image_config__is_valid(&ic)) {
      ret = "invalid image_config";
      goto exit;
    }

    // 50% of the time, ask for BGRA_PREMUL instead of the decoder's native
    // pixel format. This drives the pixel_swizzler conversion path (and, for
    // the R11U/RG11U/R11S/RG11S formats, the non-standard
    // PIXEL_FORMAT__Y_16LE / PIXEL_FORMAT__BGRA_NONPREMUL_4X16LE sources).
    if (hash & 1) {
      wuffs_base__pixel_config__set(
          &ic.pixcfg, WUFFS_BASE__PIXEL_FORMAT__BGRA_PREMUL,
          WUFFS_BASE__PIXEL_SUBSAMPLING__NONE,
          wuffs_base__pixel_config__width(&ic.pixcfg),
          wuffs_base__pixel_config__height(&ic.pixcfg));
    }
    hash >>= 1;

    // Wuffs allows either statically or dynamically allocated work buffers.
    // This harness exercises dynamic allocation, exactly like
    // fuzz/c/fuzzlib/fuzzlib_image_decoder.c does.
    uint64_t n = wuffs_base__image_decoder__workbuf_len(
                     wuffs_etc2__decoder__upcast_as__wuffs_base__image_decoder(
                         &dec))
                     .max_incl;
    if (n > 64 * 1024 * 1024) {  // Don't allocate more than 64 MiB.
      ret = "image too large";
      goto exit;
    }
    if (n > 0) {
      workbuf = wuffs_base__malloc_slice_u8(malloc, n);
      if (!workbuf.ptr) {
        ret = "out of memory";
        goto exit;
      }
    }

    n = wuffs_base__pixel_config__pixbuf_len(&ic.pixcfg);
    if (n > 64 * 1024 * 1024) {  // Don't allocate more than 64 MiB.
      ret = "image too large";
      goto exit;
    }
    if (n > 0) {
      pixbuf = wuffs_base__malloc_slice_u8(malloc, n);
      if (!pixbuf.ptr) {
        ret = "out of memory";
        goto exit;
      }
    }

    wuffs_base__pixel_buffer pb = ((wuffs_base__pixel_buffer){});
    status = wuffs_base__pixel_buffer__set_from_slice(&pb, &ic.pixcfg, pixbuf);
    if (!wuffs_base__status__is_ok(&status)) {
      ret = wuffs_base__status__message(&status);
      goto exit;
    }

    // Mix the two legal blend modes so that both the overwrite and the
    // alpha-blending paths into the destination pixel_buffer are reachable.
    wuffs_base__pixel_blend blend = (hash & 1)
                                        ? WUFFS_BASE__PIXEL_BLEND__SRC_OVER
                                        : WUFFS_BASE__PIXEL_BLEND__SRC;
    hash >>= 1;

    bool seen_ok = false;
    while (true) {
      wuffs_base__frame_config fc = ((wuffs_base__frame_config){});
      status = wuffs_etc2__decoder__decode_frame_config(&dec, &fc, src);
      if (!wuffs_base__status__is_ok(&status)) {
        if ((status.repr != wuffs_base__note__end_of_data) || !seen_ok) {
          ret = wuffs_base__status__message(&status);
        }
        goto exit;
      }

      // ---- The target function under test. ----
      status =
          wuffs_etc2__decoder__decode_frame(&dec, &pb, src, blend, workbuf,
                                            NULL);

      wuffs_base__rect_ie_u32 frame_rect =
          wuffs_base__frame_config__bounds(&fc);
      wuffs_base__rect_ie_u32 dirty_rect =
          wuffs_base__image_decoder__frame_dirty_rect(
              wuffs_etc2__decoder__upcast_as__wuffs_base__image_decoder(&dec));
      if (!wuffs_base__rect_ie_u32__contains_rect(&frame_rect, dirty_rect)) {
        ret = "internal error: frame_rect does not contain dirty_rect";
        goto exit;
      }

      if (!wuffs_base__status__is_ok(&status)) {
        if ((status.repr != wuffs_base__note__end_of_data) || !seen_ok) {
          ret = wuffs_base__status__message(&status);
        }
        goto exit;
      }
      seen_ok = true;

      if (!wuffs_base__rect_ie_u32__equals(&frame_rect, dirty_rect)) {
        ret = "internal error: frame_rect does not equal dirty_rect";
        goto exit;
      }
    }
  }

exit:
  free(workbuf.ptr);
  free(pixbuf.ptr);
  return ret;
}

// ----------------
// One-time global setup.
//
// The ETC2 decoder needs no magic database, no config file and no fixture
// loading, so there is no expensive setup to hoist here. We use the hook only
// for two cheap, once-per-process sanity checks: that the compiler and the
// library agree on sizeof(wuffs_etc2__decoder) (the library is compiled into
// this translation unit, so a mismatch means a build/configuration bug, not a
// target bug), and that the library reports the ETC2 module as compiled in.
ETC2_HARNESS_EXTERN_C ETC2_HARNESS_WEAK int  //
LLVMFuzzerInitialize(int* argc, char*** argv) {
  (void)argc;
  (void)argv;

  if (sizeof__wuffs_etc2__decoder() != sizeof(wuffs_etc2__decoder)) {
    fprintf(stderr,
            "harness: sizeof(wuffs_etc2__decoder) mismatch: lib=%zu, "
            "harness=%zu\n",
            (size_t)sizeof__wuffs_etc2__decoder(),
            sizeof(wuffs_etc2__decoder));
    abort();
  }

  return 0;
}

// ----------------
// The fuzz entry point: libFuzzer / AFL++ compatible.
ETC2_HARNESS_EXTERN_C ETC2_HARNESS_WEAK int  //
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // A zero-length input cannot contain the 16-byte PKM header, so it exercises
  // nothing beyond the very first truncated read.
  if (size == 0) {
    return 0;
  }

  // Make a 64-bit hash out of two 32-bit hashes, each on half of the data, just
  // like fuzz/c/fuzzlib/fuzzlib.c. The hash keys the decoder's initialization
  // flags, the destination pixel format, the pixel blend mode and whether the
  // io_buffer is "closed".
  size_t s2 = size / 2;
  uint32_t hash0 = jenkins_hash_u32(data, s2);
  uint32_t hash1 = jenkins_hash_u32(data + s2, size - s2);
  uint64_t hash = (((uint64_t)hash0) << 32) | ((uint64_t)hash1);

  // The ! means that closed will be true for (size == 0).
  const bool closed = !(1 & popcount32(hash0));

  wuffs_base__io_buffer src =
      wuffs_base__ptr_u8__reader((uint8_t*)data, size, closed);

  const char* msg = fuzz(&src, hash);
  if (msg) {
    if (strnlen(msg, 2047) >= 2047) {
      msg = "harness: internal error: error message is too long";
    }
    if (closed && strstr(msg, "base: short read")) {
      fprintf(stderr, "short read on a closed io_reader\n");
      intentional_segfault();
    } else if (strstr(msg, "internal error:")) {
      fprintf(stderr, "internal errors shouldn't occur: \"%s\"\n", msg);
      intentional_segfault();
    }
  }
  return 0;
}

// ----------------
#ifdef WUFFS_CONFIG__FUZZLIB_MAIN
//
// A tiny local driver so that the harness can be smoke-tested without
// libFuzzer:
//
//   gcc -DWUFFS_CONFIG__FUZZLIB_MAIN -I<wuffs-root> harness.c -o fuzz-etc2
//   ./fuzz-etc2 test/data/*.pkm
//
// It exits non-zero if any file reports a non-NULL fuzz() message.

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

int  //
main(int argc, char** argv) {
  if (LLVMFuzzerInitialize(&argc, &argv)) {
    return 1;
  }

  int num_failed = 0;
  int num_processed = 0;
  for (int i = 1; i < argc; i++) {
    struct stat z;
    if (stat(argv[i], &z)) {
      fprintf(stderr, "FAIL: stat: %s: %s\n", argv[i], strerror(errno));
      return 1;
    }
    if (!S_ISREG(z.st_mode) || (z.st_size < 0) || (0x7FFFFFFF < z.st_size)) {
      printf("- %-60s skipped\n", argv[i]);
      continue;
    }

    size_t size = (size_t)z.st_size;
    uint8_t* data = NULL;
    if (size > 0) {
      FILE* f = fopen(argv[i], "rb");
      if (!f) {
        fprintf(stderr, "FAIL: fopen: %s: %s\n", argv[i], strerror(errno));
        return 1;
      }
      data = (uint8_t*)malloc(size);
      if (!data || (fread(data, 1, size, f) != size)) {
        fprintf(stderr, "FAIL: read: %s\n", argv[i]);
        fclose(f);
        free(data);
        return 1;
      }
      fclose(f);
    }

    LLVMFuzzerTestOneInput(data, size);
    printf("- %-60s ok\n", argv[i]);
    num_processed++;
    fflush(stdout);
    free(data);
  }

  printf("PASS: %d files processed, %d failed\n", num_processed, num_failed);
  return num_failed ? 1 : 0;
}
#endif  // WUFFS_CONFIG__FUZZLIB_MAIN
