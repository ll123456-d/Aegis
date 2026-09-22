//
// SPDX-License-Identifier: BSD-3-Clause
// FuzzAgent fuzz harness -- OpenEXR (arvo_59070, 3.2.0-dev)
//
// Target (target_functions.json rank 1): openexr_exrcorecheck_fuzzer
//   entry_symbol : LLVMFuzzerTestOneInput
//   underlying   : checkOpenEXRFile((const char*)data, size, true, true, true)
//                  ^ the 5th parameter runCoreCheck = true, forcing the OpenEXRCore (C) path
//
// This file is equivalent to the ready-made harness in the source tree
//   src/test/OpenEXRFuzzTest/oss-fuzz/openexr_exrcorecheck_fuzzer.cc
// and preserve byte-for-byte identical call semantics (reduceMemory=true / reduceTime=true /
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
// Input contract: the raw bytes of the fuzz buffer are the entire content of an .exr file, length = size.
//   Inside runCoreChecks, (data, size) is wrapped into memdata{data, bytes}, then passed through
//   read_fn=memstream_read / size_fn=memstream_size disguised as a file stream handed to
//   exr_start_read — therefore no disk I/O is needed, nor NUL termination.
//
// Initialization requirement: none. checkOpenEXRFile constructs EXR_DEFAULT_CONTEXT_INITIALIZER itself
//   + memdata + callback, no global state, no database, no file handles, so LLVMFuzzerInitialize
//   Keep only an empty implementation (ensures the symbol exists, and reserves a place for any one-time setup that may be appended later).
//
// Note: goes through checkCoreFile's EXR_STORAGE_DEEP_SCANLINE / EXR_STORAGE_DEEP_TILED
//   will be explicitly skipped via `continue`, so this path covers both SCANLINE and TILED storage.
//

#include <ImfNamespace.h>
#include <ImfCheckFile.h>

#include <stddef.h>
#include <stdint.h>

using OPENEXR_IMF_NAMESPACE::checkOpenEXRFile;

// One-time init: this target requires no global setup whatsoever (no magic-number library, no config loading, no external files).
// Keep this symbol to facilitate OSS-Fuzz / libFuzzer invocation, and to facilitate future extension.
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
    // EXR magic number is 4 bytes (0x76 0x2f 0x31 0x01); shorter inputs cannot constitute
    // Parseable file header, skip directly to avoid meaningless parse attempts.
    if (size < 4) return 0;

    // rank-1 target entry point: in-memory buffer overload, runCoreCheck=true -> OpenEXRCore path.
    // A return value of false indicates the file is judged invalid (a normal path), no handling needed.
    checkOpenEXRFile (reinterpret_cast<const char*> (data), size, true, true, true);

    return 0;
}
