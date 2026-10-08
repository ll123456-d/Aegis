// VulnPilot fuzz harness — woff2 encoding direction (TTF -> WOFF2)
//
// Target function: woff2::ConvertTTFToWOFF2(const uint8_t* data, size_t length,
//                                     uint8_t* result, size_t* result_length,
//                                     const WOFF2Params& params)
// Declared in include/woff2/encode.h:37, defined in src/woff2_enc.cc:214.
//
// Coverage value: this is currently the only direction in the woff2 project not covered by existing fuzz harnesses.
// Existing src/convert_woff2ttf_fuzzer.cc and convert_woff2ttf_fuzzer_new_entry.cc
// Both only cover decoding (WOFF2 -> TTF); encoding direction (TTF -> WOFF2) takes a completely different code path:
//   ReadFontCollection -> ReadTrueTypeFont (TTF table directory parsing/interval overlap validation)
//     -> ReadGlyph (simple/composite glyph outline parsing, endPtsOfContours monotonicity
//        check at glyph.cc:98-104, reject non-monotonic to prevent contours[i].resize from performing a huge allocation)
//     -> NormalizeFontCollection -> TransformGlyfAndLocaTables
//     -> BrotliEncoderCompress
//
// Initialization requirements:
//   * result buffer: after using woff2::MaxWOFF2CompressedSize(data, length) to find the upper bound
//     preallocate with std::vector<uint8_t> (this function is pure arithmetic: length+1024+metadata,
//     Does not parse input, no memory risk).
//   * *result_length initial value must be >= MaxWOFF2CompressedSize return value (here set equal).
//   * WOFF2Params can be default-constructed (extended_metadata="", brotli_quality=11,
//     allow_transforms=true), no global state needed, so LLVMFuzzerInitialize is not required.

#include <stddef.h>
#include <stdint.h>

#include <vector>

#include <woff2/encode.h>

// Defensive input cap: avoid oversized fuzz input causing result buffer and library internals
// compression_buffer (~1.2x total table length) allocation is too large and causes OOM.
// valid TTF fonts are far smaller than this value, so normal fuzz coverage is unaffected.
static const size_t kMaxInputSize = 64 * 1024 * 1024;  // 64 MB
static const size_t kMaxResultSize = 64 * 1024 * 1024; // 64 MB

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > kMaxInputSize) {
    return 0;
  }

  // Upper bound = length + 1024 + extended_metadata.length(), pure arithmetic, does not parse input.
  size_t result_length = woff2::MaxWOFF2CompressedSize(data, size);
  if (result_length == 0 || result_length > kMaxResultSize) {
    return 0;
  }
  std::vector<uint8_t> result(result_length);

  woff2::WOFF2Params params;  // default parameters: allow_transforms=true
  (void)woff2::ConvertTTFToWOFF2(data, size, result.data(), &result_length,
                                 params);
  return 0;
}
