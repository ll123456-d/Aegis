// VulnPilot libFuzzer harness for snappy 1.2.2 decompression code.
//
// Covers all five ranked decompression entry points in one harness:
//   rank 1: snappy::Uncompress               (std::string sink)
//   rank 2: snappy::IsValidCompressedBuffer  (validation-only tag loop)
//   rank 3: snappy::RawUncompress            (flat array writer)
//   rank 4: snappy::RawUncompressToIOVec     (scatter I/O writer)
//   rank 5: snappy::GetUncompressedLength    (varint length-header parser)
//
// The fuzz input is the compressed buffer itself (direct_buffer).  Output
// size is bounded to 1 MiB to avoid self-crafted decompression bombs, mirroring
// the upstream snappy_uncompress_fuzzer.cc.  All return values are ignored:
// returning false on malformed input is expected library behaviour, not a crash.

#include <stddef.h>
#include <stdint.h>

#include <sys/uio.h>

#include <string>
#include <vector>

#include "snappy.h"

namespace {

// Upper bound on declared uncompressed length.  Guards every allocation-driven
// path against decompression bombs while keeping the interesting tag-loop
// logic (DecompressAllTags, AppendFromSelf, ...) fully reachable.
constexpr size_t kMaxUncompressedSize = 1 << 20;  // 1 MiB

}  // namespace

// No global one-time setup is required: snappy's decompression routines keep
// all state on the stack / in the caller-provided buffers.
extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
  (void)argc;
  (void)argv;
  return 0;
}

// Entry point for libFuzzer / AFL++.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) {
    return 0;
  }
  const char* compressed = reinterpret_cast<const char*>(data);

  // rank 5: varint uncompressed-length header parser.  O(1) and always safe to
  // call on attacker-controlled bytes; exercises Varint::Parse32WithLimit and
  // the LeftShiftOverflows check.
  size_t ulength = 0;
  const bool got_length =
      snappy::GetUncompressedLength(compressed, size, &ulength);

  // rank 2: full validation tag loop (InternalUncompress +
  // SnappyDecompressionValidator).  No writes and no output allocation, so it
  // is safe to run even for inputs that declare a huge output length.
  (void)snappy::IsValidCompressedBuffer(compressed, size);

  // Malformed length header or decompression bomb: stop before any
  // allocation-driven path.
  if (!got_length || ulength > kMaxUncompressedSize) {
    return 0;
  }

  // rank 1: std::string sink.  The library resizes the string to ulength
  // internally (STLStringResizeUninitialized).
  std::string uncompressed;
  (void)snappy::Uncompress(compressed, size, &uncompressed);

  // rank 3: flat array writer (SnappyArrayWriter, the CVE-2013-2154 area).
  // Allocate exactly ulength bytes; use 1 byte minimum so a zero-length output
  // still yields a valid non-null pointer.
  std::vector<char> raw(ulength > 0 ? ulength : 1);
  (void)snappy::RawUncompress(compressed, size, raw.data());

  // rank 4: scatter I/O writer (SnappyIOVecWriter).  Split the output across
  // two iovecs whose cumulative length is exactly ulength, exercising the
  // multi-buffer boundary arithmetic and cross-iovec AppendFromSelf path.
  const size_t first = ulength / 2;
  struct iovec iov[2];
  iov[0].iov_base = raw.data();
  iov[0].iov_len = first;
  iov[1].iov_base = raw.data() + first;
  iov[1].iov_len = ulength - first;
  (void)snappy::RawUncompressToIOVec(compressed, size, iov, 2);

  return 0;
}
