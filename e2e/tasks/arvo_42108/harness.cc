/*  LibRaw fuzz harness -- libraw_fuzzer (ARVO 42108 / OSS-Fuzz)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

      http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

/*
 * The logic of this file matches the authoritative harness in the source tree, /root/cge2e/work/arvo_42108/src/libraw_fuzzer.cc
 * Completely identical (the libraw_fuzzer entry point specified by the E2E benchmark). Only three behavior-neutral enhancements were made:
 *   1. Explicitly #include <vector> (upstream relies on an indirect include via FuzzedDataProvider.h; making it explicit is more robust);
 *   2. Early return for size==0 / payload.empty() (upstream at this point calls open_buffer(nullptr,0),
 *       Likewise returns 0 after getting LIBRAW_IO_ERROR, the two are equivalent);
 *   3. Add the LLVMFuzzerInitialize skeleton (LibRaw needs no process-level one-time init; the function body is a no-op).
 *
 * input model (FuzzedDataProvider hybrid model):
 *   first ~17 fields -> lib_raw.output_params_ptr() (aber[4]/user_mul[4]/gamm[2]/bright/
 *   threshold/use_auto_wb/output_color/user_flip/user_black/user_sat/auto_bright_thr/
 *   adjust_maximum_thr/fbdd_noiserd);
 *   all remaining bytes -> payload, passed as RAW file content into LibRaw::open_buffer;
 *   followed by unpack(), and dcraw_process() is called in a loop with 7 interpolation algorithms
 *   (Linear=0, Vng=1, Ppg=2, Ahd=3, Dcb=4, Dht=11, AhdModified=12).
 *
 * Build (consistent with build.sh):
 *   clang++ $CXXFLAGS -std=c++11 -Ilibraw harness.cc -o libraw_fuzzer \
 *       $LIB_FUZZING_ENGINE lib/.libs/libraw.a
 */

#include <stddef.h>
#include <stdint.h>

#include <string>
#include <vector>
#include <fuzzer/FuzzedDataProvider.h>

#include <libraw.h>

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};
static const InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

/* Process-level one-time initialization. */
 * LibRaw does not need to load a magic library/config file: the LibRaw instance is created inside LLVMFuzzerTestOneInput
 * Default construction on the stack already performs all initialization, so this is a no-op here (kept consistent with the upstream OSS-Fuzz harness). */
extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb
  if (size == 0 || size > 15000000) {
    return 0;
  }

  FuzzedDataProvider fdp(data, size);
  LibRaw lib_raw;
  for (int i = 0; i < 4; i++)
    lib_raw.output_params_ptr()->aber[i] = fdp.ConsumeFloatingPoint<double>();
  for (int i = 0; i < 4; i++)
    lib_raw.output_params_ptr()->user_mul[i] = fdp.ConsumeFloatingPoint<float>();
  for (int i = 0; i < 2; i++)
    lib_raw.output_params_ptr()->gamm[i] = fdp.ConsumeFloatingPoint<double>();
  lib_raw.output_params_ptr()->bright = fdp.ConsumeFloatingPoint<float>();
  lib_raw.output_params_ptr()->threshold = fdp.ConsumeFloatingPoint<float>();
  lib_raw.output_params_ptr()->use_auto_wb = fdp.ConsumeIntegral<int>();
  lib_raw.output_params_ptr()->output_color = fdp.ConsumeIntegralInRange<int>(0, 6);
  lib_raw.output_params_ptr()->user_flip = fdp.ConsumeIntegralInRange<int>(0, 7);
  lib_raw.output_params_ptr()->user_black = fdp.ConsumeIntegral<int>();
  lib_raw.output_params_ptr()->user_sat = fdp.ConsumeIntegral<int>();
  lib_raw.output_params_ptr()->auto_bright_thr = fdp.ConsumeFloatingPoint<float>();
  lib_raw.output_params_ptr()->adjust_maximum_thr = fdp.ConsumeFloatingPointInRange<float>(0.f, 1.f);
  lib_raw.output_params_ptr()->fbdd_noiserd = fdp.ConsumeIntegralInRange<int>(0, 5);

  std::vector<char> payload = fdp.ConsumeRemainingBytes<char>();
  if (payload.empty()) {
    return 0;
  }

  int result = lib_raw.open_buffer(payload.data(), payload.size());
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  for (size_t i = 0; i < sizeof(options) / sizeof(*options); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
  }

  return 0;
}
