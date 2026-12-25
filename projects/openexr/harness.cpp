//
// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) Contributors to the OpenEXR Project.
//

//
// AEGIS fuzz harness for OpenEXR
//
// Target function: checkOpenEXRFile (in-memory buffer overload from
//   ImfCheckFile.h)
//   bool checkOpenEXRFile(const char* data, size_t numBytes,
//                         bool reduceMemory, bool reduceTime, bool runCoreCheck);
//
// Strategy:
//   - Use the libFuzzer-provided (data, size) directly as an in-memory EXR
//     file with no extra initialization.
//   - reduceMemory=true and reduceTime=true limit max_image_width/height to
//     2048 and max_tile to 512 internally, preventing out-of-memory issues on
//     oversized images.
//   - Alternate between the OpenEXRCore (C) read path (runCoreCheck=true) and
//     the C++ API read path (runCoreCheck=false) using the low bit of the
//     input length, so one fuzz target exercises both parsing pipelines.
//   - Skip inputs shorter than 4 bytes (the EXR magic length) to avoid invalid
//     parsing.
//

#include "ImfNamespace.h"
#include "ImfCheckFile.h"
#include <stdint.h>

using OPENEXR_IMF_NAMESPACE::checkOpenEXRFile;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // The EXR magic is 4 bytes; shorter inputs cannot form a valid file.
    if (size < 4) return 0;

    // Alternate between the C Core and C++ read pipelines.
    bool runCoreCheck = ((size & 1u) != 0u);

    checkOpenEXRFile((const char*)data, size, true, true, runCoreCheck);
    return 0;
}
