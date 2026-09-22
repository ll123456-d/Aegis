/*
 * yara dotnet_fuzzer harness -- reused from the repo's existing tests/oss-fuzz/dotnet_fuzzer.cc
 * (see https://github.com/VirusTotal/yara tests/oss-fuzz/dotnet_fuzzer.cc)
 *
 * Target: E2E arvo_11945 -- dotnet module .NET metadata parsing (#~ / #US / #GUID / #Strings)
 * Call chain: LLVMFuzzerTestOneInput -> yr_rules_scan_mem
 *         -> dotnet module_load -> dotnet_parse_com
 *         -> dotnet_parse_tilde_2 / dotnet_parse_us / dotnet_parse_guid
 *
 * This file maintains exactly the same semantics as the upstream harness (rules, scan flags, and callbacks are all unchanged),
 * Only adds a C/C++-compatible extern "C" macro, so it can be compiled as either .c or .cc.
 */

#include <stdint.h>
#include <stddef.h>

#include <yara.h>

#ifdef __cplusplus
#define FUZZ_ENTRY extern "C"
#else
#define FUZZ_ENTRY
#endif

static const char* RULES = \
  "import \"dotnet\""
  "rule test {"
  " condition:"
  "   dotnet.module_name == \"foo.exe\""
  "}";

YR_RULES* rules = NULL;

FUZZ_ENTRY int LLVMFuzzerInitialize(int* argc, char*** argv)
{
  YR_COMPILER* compiler;

  /* One-time global initialization: yr_initialize + compile rules containing import "dotnet" */
  if (yr_initialize() != ERROR_SUCCESS)
    return 0;

  if (yr_compiler_create(&compiler) != ERROR_SUCCESS)
    return 0;

  /* Only take rules when the rules compile successfully (return 0 errors), to avoid scanning with half-finished rules */
  if (yr_compiler_add_string(compiler, RULES, NULL) == 0)
    yr_compiler_get_rules(compiler, &rules);

  yr_compiler_destroy(compiler);

  return 0;
}


static int callback(int message, void* message_data, void* user_data)
{
  return CALLBACK_CONTINUE;
}


FUZZ_ENTRY int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  /* On initialization failure (e.g., rule compilation failure), return directly without producing a harness-side crash */
  if (rules == NULL)
    return 0;

  /* Empty input has no meaning for dotnet parsing, skip directly to avoid unnecessary noise crashes */
  if (size == 0)
    return 0;

  /* Directly hand the fuzz byte stream to the memory scanner; the dotnet module will, in module_load,
   * After MZ/PE validation via pe_get_header, enter dotnet_parse_com.
   * SCAN_FLAGS_NO_TRYCATCH: prevent yara's internal try/catch from swallowing exceptions/errors,
   * Enables ASAN to directly catch the out-of-bounds read. */
  yr_rules_scan_mem(
      rules,
      data,
      size,
      SCAN_FLAGS_NO_TRYCATCH,
      callback,
      NULL,
      0);

  return 0;
}
