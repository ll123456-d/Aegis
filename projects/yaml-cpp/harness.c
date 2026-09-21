// <system> fuzz harness for yaml-cpp 0.9.0
// Target: YAML::Load(const std::string&) / YAML::LoadAll(const std::string&)
// (rank 1 + rank 2, sharing the same fuzz buffer, direct_buffer zero-initialized)
//
// Note: although this file is named harness.c, the target is a C++ library (yaml-cpp),
//       Therefore it must be compiled with clang++ (or clang -x c++), not a C compiler.

#include <stddef.h>
#include <stdint.h>

#include <string>
#include <vector>

#include "yaml-cpp/yaml.h"

// yaml-cpp parsing is purely functional with no global state, so no need to load databases/config files.
// Keep LLVMFuzzerInitialize as an extension point (in line with libFuzzer convention).
extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
  (void)argc;
  (void)argv;
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) {
    return 0;
  }

  // Use (const char*, size_t) two-argument construction, preserving NUL bytes (0x00),
  // Avoid single-argument C string construction truncating at NUL and losing malformed/binary input.
  std::string input(reinterpret_cast<const char*>(data), size);

  // Single-document parsing entry point (rank 1)
  try {
    YAML::Node node = YAML::Load(input);
    (void)node;
  } catch (const YAML::Exception&) {
    // Parse errors (ParserException/DeepRecursion/...) are expected behavior, not crashes
  }

  // Multi-document parsing entry point (rank 2), covering the Parser::HandleNextDocument loop and multi-document boundaries
  try {
    std::vector<YAML::Node> docs = YAML::LoadAll(input);
    (void)docs;
  } catch (const YAML::Exception&) {
    // Same as above, multi-document parsing errors are expected
  } catch (const std::exception&) {
    // Fallback: standard exceptions like std::bad_alloc / std::length_error should not terminate the harness
  } catch (...) {
    // Final fallback to ensure the harness never aborts with an uncaught exception
  }

  return 0;
}
