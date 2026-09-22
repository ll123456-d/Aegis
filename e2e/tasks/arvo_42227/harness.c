// Reuse the existing benchmark fuzz target in the source tree: /root/cge2e/work/arvo_42227/src/cmsIT8_load_fuzzer.c
// Only change: wrap the function declaration with #ifdef __cplusplus extern "C" (without changing any call semantics).
//
// Copyright 2016 Google Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////

#include <stdint.h>
#include <stddef.h>

#include "lcms2.h"

// The main sink
#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  cmsHANDLE handle = cmsIT8LoadFromMem(0, (void *)data, size);
  if (handle)
    cmsIT8Free(handle);

  return 0;
}
