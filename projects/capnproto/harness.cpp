// Cap'n Proto multi-target fuzz harness
//
// Target source: target_functions.json (selected by Target Discovery Agent, in this task's workspace by
// agent_memory.json / verify/signature_check.c++ recovery). Covers 5 targets:
//   rank 1: capnp::FlatArrayMessageReader   —— core deserialization, segment table parsing (2026-03
//            segment-count-overflow announcement-related), getRoot traversal touches layout.c++ memcpy
//   rank 2: capnp::PackedMessageReader      —— packed run-length decoding + memcpy
//            (serialize-packed.c++:148/153, path adjacent to CVE-2023-48230), not covered by existing harness
//   rank 3: kj::HttpHeaders::tryParseRequest—— HTTP request header parsing（2026-03 http-size-validation
//            Notice：Content-Length negative/chunked truncation → request smuggling）
//   rank 4: capnp::JsonCodec::decodeRaw     —— JSON text recursive-descent parser (json.c++:874)
//   rank 5: kj::Url::tryParse               —— URL parsing (zero-initialized static method)
//
// Dispatch strategy: data[0] as selector (data[0] % 5 selects target), remaining bytes as input to that target.
// All parsing is wrapped with kj::runCatchingExceptions—capnp/kj parser throws kj::Exception on malformed input.
// This is expected behavior; real memory errors (ASAN/SEGV) won't be caught, but the fuzzer can still find them.

#include <capnp/serialize.h>
#include <capnp/serialize-packed.h>
#include <capnp/message.h>
#include <capnp/compat/json.h>
#include <kj/compat/http.h>
#include <kj/compat/url.h>
#include <kj/array.h>
#include <kj/string.h>
#include <kj/io.h>
#include <kj/exception.h>

#include <cstdint>
#include <cstring>
#include <cstdlib>

namespace {

// ---------------------------------------------------------------------------
// One-time global state (created in LLVMFuzzerInitialize, with lazy fallback to run even without Initialize)
// ---------------------------------------------------------------------------
kj::HttpHeaderTable* g_headerTable = nullptr;
kj::HttpHeaders* g_headers = nullptr;
capnp::JsonCodec* g_jsonCodec = nullptr;

kj::HttpHeaders& httpHeaders() {
  if (g_headers == nullptr) {
    g_headerTable = new kj::HttpHeaderTable();
    g_headers = new kj::HttpHeaders(*g_headerTable);
  }
  return *g_headers;
}

capnp::JsonCodec& jsonCodec() {
  if (g_jsonCodec == nullptr) {
    g_jsonCodec = new capnp::JsonCodec();
  }
  return *g_jsonCodec;
}

// ---------------------------------------------------------------------------
// Complete object graph traversal (modeled after traverse in capnp/fuzz-test.c++, reverse traversal so when out of bounds, first
// segfault rather than throwing an exception). The result is accumulated into uint64, preventing the compiler from optimizing away the access.
// ---------------------------------------------------------------------------
uint64_t traverse(capnp::AnyPointer::Reader reader);
uint64_t traverse(capnp::AnyStruct::Reader reader);
uint64_t traverse(capnp::AnyList::Reader reader);

template <typename ListType>
uint64_t traverseList(ListType list) {
  uint64_t result = 0;
  for (size_t i = list.size(); i != 0; i--) {
    result += traverse(list[i - 1]);
  }
  return result;
}

uint64_t traverse(capnp::AnyStruct::Reader reader) {
  uint64_t result = 0;
  for (auto b : reader.getDataSection()) {
    result += b;
  }
  result += traverseList(reader.getPointerSection());
  return result;
}

uint64_t traverse(capnp::AnyList::Reader reader) {
  uint64_t result = 0;
  switch (reader.getElementSize()) {
    case capnp::ElementSize::VOID: break;
    case capnp::ElementSize::BIT:
      for (auto e : reader.as<capnp::List<bool>>()) result += e; break;
    case capnp::ElementSize::BYTE:
      for (auto e : reader.as<capnp::List<uint8_t>>()) result += e; break;
    case capnp::ElementSize::TWO_BYTES:
      for (auto e : reader.as<capnp::List<uint16_t>>()) result += e; break;
    case capnp::ElementSize::FOUR_BYTES:
      for (auto e : reader.as<capnp::List<uint32_t>>()) result += e; break;
    case capnp::ElementSize::EIGHT_BYTES:
      for (auto e : reader.as<capnp::List<uint64_t>>()) result += e; break;
    case capnp::ElementSize::POINTER:
      traverseList(reader.as<capnp::List<capnp::AnyPointer>>());
      break;
    case capnp::ElementSize::INLINE_COMPOSITE:
      traverseList(reader.as<capnp::List<capnp::AnyStruct>>());
      break;
  }
  return result;
}

uint64_t traverse(capnp::AnyPointer::Reader reader) {
  if (reader.isStruct()) {
    return traverse(reader.getAs<capnp::AnyStruct>());
  } else if (reader.isList()) {
    return traverse(reader.getAs<capnp::AnyList>());
  } else {
    return 0;
  }
}

// ---------------------------------------------------------------------------
// Target fuzz functions
// ---------------------------------------------------------------------------

// rank 1: non-packed serialization/deserialization + full object graph traversal
void fuzzFlatArray(const uint8_t* data, size_t size) {
  kj::ArrayPtr<const kj::byte> bytes(data, size);
  capnp::FlatArrayMessageReader reader(bytes);
  auto root = reader.getRoot<capnp::AnyPointer>();
  // Full traversal + target-size calculation, covering segment table parsing and layout.c++ copy paths.
  if (traverse(root) != 0) {
    root.targetSize();
  }
}

// rank 2: packed format decoding (run-length + memcpy path)
void fuzzPacked(const uint8_t* data, size_t size) {
  kj::ArrayPtr<const kj::byte> bytes(data, size);
  kj::ArrayInputStream ais(bytes);
  kj::BufferedInputStreamWrapper buf(ais);
  capnp::PackedMessageReader reader(buf);
  traverse(reader.getRoot<capnp::AnyPointer>());
}

// rank 4: JSON text parsing
void fuzzJson(const uint8_t* data, size_t size) {
  capnp::MallocMessageBuilder builder;
  auto value = builder.initRoot<capnp::JsonValue>();
  // heapString guarantees NUL termination, preventing out-of-bounds reads inside the parser.
  kj::String text = kj::heapString(
      kj::ArrayPtr<const char>(reinterpret_cast<const char*>(data), size));
  jsonCodec().decodeRaw(text.asArray(), value);
}

// rank 3: HTTP request header parsing（tryParseRequest will modify content in place，requiring a writable copy）
void fuzzHttp(const uint8_t* data, size_t size) {
  // place NUL at size+1: tryParseRequest internally constructs a StringPtr slice from content
  // (StringPtr(const char*, size_t) requires a trailing NUL byte)
  kj::Array<char> buf = kj::heapArray<char>(size + 1);
  if (size > 0) memcpy(buf.begin(), data, size);
  buf[size] = '\0';
  httpHeaders().tryParseRequest(buf.slice(0, size));
}

// rank 5: URL parsing
void fuzzUrl(const uint8_t* data, size_t size) {
  // heapString guarantees NUL termination: StringPtr(const char*, size_t) reads during construction
  // value[size] as NUL terminator byte; passing the fuzz buffer directly would read out of bounds.
  kj::String text = kj::heapString(
      kj::ArrayPtr<const char>(reinterpret_cast<const char*>(data), size));
  kj::Url::tryParse(text);
}

}  // namespace

// one-time global initialization：HttpHeaderTable / HttpHeaders / JsonCodec
extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
  (void)argc;
  (void)argv;
  httpHeaders();
  jsonCodec();
  return 0;
}

// Unified fuzz entry: data[0] selects target, remaining bytes as input
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) {
    return 0;
  }

  const uint8_t selector = data[0];
  const uint8_t* payload = data + 1;
  const size_t payloadSize = size - 1;

  kj::runCatchingExceptions([&]() {
    switch (selector % 5) {
      case 0: fuzzFlatArray(payload, payloadSize); break;
      case 1: fuzzPacked(payload, payloadSize); break;
      case 2: fuzzJson(payload, payloadSize); break;
      case 3: fuzzHttp(payload, payloadSize); break;
      default: fuzzUrl(payload, payloadSize); break;
    }
  });
  return 0;
}
