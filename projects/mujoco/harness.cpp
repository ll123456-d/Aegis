// MuJoCo MJCF/URDF XML parsing fuzz harness
//
// Target function chain: mj_parseXMLString (XML string -> mjSpec) + mj_compile (mjSpec -> mjModel)
// Overrides handwritten parsers and compilers in src/xml/ (xml_native_reader.cc / xml_urdf.cc)
// (src/user/user_api.cc -> mj_compile / mj_sizeModel and other array allocation/boundary calculation paths).
//
// Key initialization：
//   1. Intercept mju_user_error / mju_user_warning to avoid the default handler being called on parse errors
//      exit(EXIT_FAILURE) directly kills the fuzz process (see engine_util_errmem.c:299).
//   2. Use mj_defaultVFS to initialize an empty VFS, preventing the parser from falling back to reading external resources from disk,
//      Ensure fuzz input is self-contained and reproducible.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

#include "mujoco/mujoco.h"

namespace {

// global empty virtual filesystem: initialize once, use for every fuzz call.
mjVFS g_vfs;
// parse error buffer (overwritten on each call).
char g_error[1024];

// Take over MuJoCo error callback: parse/compile failures are reflected in return values; the process must survive.
// Note: mju_error internally continues execution after the callback returns (does not exit), which is exactly what we need.
void MuJoCoErrorCallback(const char* /*msg*/) {
  // no-op：prevent the default log handler from reaching exit(EXIT_FAILURE)。
}

// Take over MuJoCo's warning callback (also to avoid the default handler printing massive logs).
void MuJoCoWarningCallback(const char* /*msg*/) {
  // no-op
}

}  // namespace

// libFuzzer one-time initialization: set error callback + empty VFS.
extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/) {
  mju_user_error = MuJoCoErrorCallback;
  mju_user_warning = MuJoCoWarningCallback;

  std::memset(&g_vfs, 0, sizeof(g_vfs));
  mj_defaultVFS(&g_vfs);
  return 0;
}

// Each fuzz iteration: parse and compile the input bytes as an MJCF/URDF XML string.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) {
    return 0;
  }

  // mj_parseXMLString requires a NUL-terminated C string; fuzz bytes are not guaranteed to include NUL.
  char* xml = static_cast<char*>(std::malloc(size + 1));
  if (!xml) {
    return 0;
  }
  std::memcpy(xml, data, size);
  xml[size] = '\0';

  // XML string -> spec (covering xml_native_reader / xml_urdf handwritten parsers).
  mjSpec* spec = mj_parseXMLString(xml, &g_vfs, g_error, sizeof(g_error));
  if (spec) {
    // spec -> model (coverage compiler: array allocation/bounds calculation, historical integer-overflow hot paths).
    mjModel* model = mj_compile(spec, &g_vfs);
    if (model) {
      mj_deleteModel(model);
    }
    mj_deleteSpec(spec);
  }

  std::free(xml);
  return 0;
}
