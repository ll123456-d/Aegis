// simdjson::dom::parser::parse_unpadded fuzz harness
// (c) <system> Harness Generation Agent
//
// comprehensive harness covering the three targets rank 1-3 of target_functions.json:
//   rank 1: simdjson::dom::parser::parse_unpadded(const uint8_t*, size_t)
//   rank 2: simdjson::dom::parser::parse_into_document_unpadded(document&, const uint8_t*, size_t)
//   rank 3: simdjson::dom::parser::parse_many(..., simdjson::stream_format)
//           contains a comma_delimited_array hand-written leading/trailing whitespace/bracket strip branch (not covered by the official fuzz_ndjson)
//
// signature confirmed via clang -ast-dump (include/simdjson/dom/parser.h):
//   line:286 parse_unpadded 'simdjson_result<dom::element> (const uint8_t*, size_t) & noexcept'
//   line:307 parse_into_document_unpadded 'simdjson_result<dom::element> (dom::document&, const uint8_t*, size_t) & noexcept'
//   line:542 parse_many 'simdjson_result<dom::document_stream> (const uint8_t*, size_t, size_t) noexcept'
//   line:574 parse_many 'simdjson_result<dom::document_stream> (const uint8_t*, size_t, size_t, simdjson::stream_format) noexcept'
//
// dispatch strategy: the low 2 bits of the input's first byte Data[0] select the entry (0=rank1, 1=rank2, 2/3=rank3),
// the remaining bytes serve as the JSON payload; rank3 then derives stream_format and batch_size from the first 3 data bytes.
// globally reuse dom::parser and dom::document, exposing the internal tape/scratch buffer reuse across calls
// boundary path (consistent with the init requirements of target_functions.json).
#include "simdjson.h"
#include <cstddef>
#include <cstdint>

namespace {

// global parser: reused across calls for internal tape/scratch buffer, covering boundary paths under buffer reuse.
simdjson::dom::parser g_parser;
// global document: rank2 explicit external document reuse, covering the document internal buffer capacity grow/shrink path.
simdjson::dom::document g_doc;

// rank 1: parse_unpadded zero-copy direct pass of Data/Size.
// (& qualified member function, can only be called on the lvalue g_parser)
inline void fuzz_parse_unpadded(const uint8_t *buf, size_t len) {
  simdjson::dom::element elem;
  simdjson_unused auto error = g_parser.parse_unpadded(buf, len).get(elem);
}

// rank 2: parse_into_document_unpadded, explicit external document& (g_doc).
// covers the implementation->_unpadded flag set/restore state machine and document buffer reuse.
inline void fuzz_parse_into_document_unpadded(const uint8_t *buf, size_t len) {
  simdjson::dom::element elem;
  simdjson_unused auto error =
      g_parser.parse_into_document_unpadded(g_doc, buf, len).get(elem);
}

// rank 3: parse_many single stream_format.
// document_stream internally assumes SIMDJSON_PADDING bytes at the end of the input,
// hence it must first be wrapped with padded_string (padded_string construction is noexcept, nothrow allocation).
// iterate the returned document_stream to reach the lazy stage2 parse.
inline void fuzz_parse_many(const uint8_t *buf, size_t len, size_t batch_size,
                            simdjson::stream_format fmt) {
  simdjson::padded_string ps(reinterpret_cast<const char *>(buf), len);
  simdjson::dom::document_stream docs;
  if (g_parser.parse_many(ps.data(), ps.length(), batch_size, fmt).get(docs)) {
    return; // parse error (TAPE_ERROR/CAPACITY/MEMALLOC, etc.), return directly
  }
  for (auto doc_iter : docs) {
    simdjson_unused auto _ = doc_iter.is_bool();
  }
}

} // namespace

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  // parse_unpadded has no expensive/global initialization: both parser and document are ready with default construction.
  // no dictionary, database, or config file needs to be loaded.
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // empty input goes straight to the core target: len=0 is exactly the boundary path of parse_unpadded
  // (#2815 fixed the truncated nested-JSON OOB and the empty-input semantics), a correct implementation should return an error safely.
  if (Size == 0) {
    fuzz_parse_unpadded(Data, 0);
    return 0;
  }

  // control-byte dispatch: the low 2 bits of Data[0] select the entry (0=rank1, 1=rank2, 2/3=rank3).
  const uint8_t mode = Data[0] & 0x03U;
  const uint8_t *json = Data + 1;
  const size_t json_len = Size - 1;

  if (mode == 0) {
    fuzz_parse_unpadded(json, json_len);
  } else if (mode == 1) {
    fuzz_parse_into_document_unpadded(json, json_len);
  } else {
    // rank3: parse_many. The first 3 bytes derive stream_format + batch_size, the rest is data.
    if (json_len < 4) {
      // input too short: fall back to the core target, preserving coverage of all input lengths.
      fuzz_parse_unpadded(json, json_len);
      return 0;
    }
    const simdjson::stream_format fmt =
        static_cast<simdjson::stream_format>(json[0] & 0x03U);
    const size_t batch_size =
        32U + (static_cast<size_t>(json[1]) * 256U + json[2]) % 2048U;
    fuzz_parse_many(json + 3, json_len - 3, batch_size, fmt);
  }
  return 0;
}
