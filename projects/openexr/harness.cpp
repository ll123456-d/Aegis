//
// SPDX-License-Identifier: BSD-3-Clause
// <system> fuzz harness -- OpenEXR (arvo_59070, 3.2.0-dev)
//
// target (target_functions.json rank 1): openexr_exrcorecheck_fuzzer
//   entry_symbol : LLVMFuzzerTestOneInput
//   underlying   : checkOpenEXRFile((const char*)data, size, true, true, true)
//                  ^ the 5th argument runCoreCheck = true, forces the OpenEXRCore (C) path
//
// this file is equivalent to the ready-made harness in the source tree
//   src/test/OpenEXRFuzzTest/oss-fuzz/openexr_exrcorecheck_fuzzer.cc
// and keep byte-for-byte identical call semantics (reduceMemory=true / reduceTime=true /
// runCoreCheck=true), so that the ground-truth crash path specified by the E2E benchmark is reachable:
//
//   LLVMFuzzerTestOneInput
//     -> checkOpenEXRFile(data, size, true, true, true)   [ImfCheckFile.cpp:1640]
//        -> runCoreChecks(data, size, ...)                [ImfCheckFile.cpp:1584]
//           -> exr_start_read("<memstream>", cinit)       [custom memstream_read/size]
//              -> checkCoreFile(f, ...)                   [ImfCheckFile.cpp:1475]
//                 -> readCoreScanlinePart / readCoreTiledPart
//                    -> exr_decoding_run                   [decoding.c:620]
//                       -> decompress_data                 [decoding.c:204]
//                          -> zip/zips, rle, piz, pxr24, b44, b44a, dwaa, dwab
//
// input contract: the raw bytes of the fuzz buffer are the entire content of an .exr file, length = size.
//   runCoreChecks internally wraps (data, size) into memdata{data, bytes}, then via
//   read_fn=memstream_read / size_fn=memstream_size disguise it as a file stream handed to
//   exr_start_read -- hence no disk I/O is needed, and no NUL termination either.
//
// init requirements: none. checkOpenEXRFile builds its own EXR_DEFAULT_CONTEXT_INITIALIZER
//   + memdata + callbacks, no global state, no database, no file handle, so LLVMFuzzerInitialize
//   keeps only an empty implementation (ensures the symbol exists, and leaves room for a possible one-time setup appended later).
//
// note: via checkCoreFile's EXR_STORAGE_DEEP_SCANLINE / EXR_STORAGE_DEEP_TILED
//   is explicitly skipped with continue, so this path covers both SCANLINE and TILED storage.
//

#include <ImfNamespace.h>
#include <ImfCheckFile.h>

#include <stddef.h>
#include <stdint.h>

using OPENEXR_IMF_NAMESPACE::checkOpenEXRFile;

// one-time init: this target needs no global setup (no magic library, no config loading, no external file).
// keep this symbol for OSS-Fuzz / libFuzzer to call, and for future extension.
extern "C" int
LLVMFuzzerInitialize (int* argc, char*** argv)
{
    (void) argc;
    (void) argv;
    return 0;
}

extern "C" int
LLVMFuzzerTestOneInput (const uint8_t* data, size_t size)
{
    // the EXR magic number is 4 bytes (0x76 0x2f 0x31 0x01); shorter input cannot form a
    // parseable file header; skip directly to avoid a meaningless parse attempt.
    if (size < 4) return 0;

    // rank-1 target entry: memory-buffer overload, runCoreCheck=true -> OpenEXRCore path.
    // a return value of false means the file is judged invalid (a normal path), no handling needed.
    checkOpenEXRFile (reinterpret_cast<const char*> (data), size, true, true, true);

    return 0;
}
