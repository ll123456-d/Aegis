//
// libFuzzer harness for dsda-doom UDMF TEXTMAP parsing.
//
// Target: dsda_ParseUDMF(const unsigned char* buffer, size_t length,
//                        udmf_errorfunc err)
//         prboom2/src/dsda/udmf.cpp
//
// The UDMF TEXTMAP lump is attacker-controlled WAD data, so this harness feeds
// arbitrary bytes straight into the parser.
//

#include <cstddef>
#include <cstdint>

#include "dsda/udmf.h"

// z_zone.c is compiled as C; declare its level allocator with C linkage.
// Z_FreeLevel releases every allocation made by Z_MallocLevel/Z_StrdupLevel,
// which the UDMF parser uses for strings stored inside the udmf_*_t records.
extern "C" void Z_FreeLevel(void);

// Thrown by the parser error callback. udmf.h documents that the error
// callback "must not return"; throwing lets C++ unwind the Scanner object so
// its heap buffer and parser state are released instead of leaked.
struct UdmfParseError {};

extern "C" void HarnessUdmfError(const char* /*fmt*/, ...) {
  throw UdmfParseError();
}

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/) {
  // The zone allocator is malloc-backed and needs no explicit init, and the
  // UDMF globals are statically initialised, so no expensive setup is needed.
  udmf_namespace = UDMF_NONE;
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (data == nullptr || size == 0)
    return 0;

  // Scanner::Scanner copies the input and takes an int length; keep the
  // allocation bounded for pathologically large inputs.
  if (size > (size_t)(1u << 24))
    return 0;

  // Parser state that survives between calls: reset it for determinism.
  udmf_namespace = UDMF_NONE;

  try {
    dsda_ParseUDMF(reinterpret_cast<const unsigned char*>(data), size,
                   HarnessUdmfError);
  } catch (const UdmfParseError&) {
    // Malformed input: this is the parser's normal error path.
  }

  // Free the level-tagged strings allocated for this input so repeated
  // iterations do not accumulate memory.
  Z_FreeLevel();

  return 0;
}
