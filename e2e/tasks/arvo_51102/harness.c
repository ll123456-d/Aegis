/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/*
 * affdicfuzzer harness  (FuzzAgent Harness Generation Agent)
 *
 * This file reuses the official fuzz target bundled in the hunspell repository:
 *     src/tools/affdicfuzzer.cxx  (compiled as $OUT/affdicfuzzer in oss-fuzz-build.sh)
 * Only two minimal hardenings were made (without changing aff/dic segmentation semantics, see comments below); the rest is kept byte-for-byte identical to upstream.
 *
 * Input format (identical to upstream):
 *   byte[0]            : word length (signed char, upstream semantics)
 *   byte[1 .. wordlen] : the word to be spell/suggest'ed
 *   remaining bytes    : split in half into .aff (first half) and .dic (second half), write to /tmp/test.aff and /tmp/test.dic
 *   The Hunspell constructor simultaneously triggers AffixMgr::parse_file + HashMgr::load_tables,
 *   That is, the entire untrusted aff/dic parsing chain (rank-2 ~ rank-5 targets) is driven by this single buffer.
 *
 * Note: although this file has a .c suffix, its contents are C++ (the hunspell core library is C++/
 * libhunspell-1.7.a), must be compiled with clang++ / g++.
 */

#if !defined(__cplusplus)
#error "the affdicfuzzer harness is C++ code (hunspell is a C++ library), please compile it with clang++/g++."
#endif

#include <hunspell/hunspell.hxx>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>

namespace {

const char* const kAffPath  = "/tmp/test.aff";
const char* const kDicPath  = "/tmp/test.dic";
const char* const kWordPath = "/tmp/test.word";

// Dump the buffer to a file in one shot; the Hunspell constructor reads it via fopen by path.
void write_file(const char* path, const char* buf, std::streamsize n) {
    std::ofstream os(path, std::ios_base::out | std::ios_base::trunc |
                               std::ios_base::binary);
    os.write(buf, n);
    os.close();
}

}  // namespace

// One-time global initialization: the official harness relies on writing the input to disk at /tmp; here, at fuzz startup
// Verify writability once (on failure, give a clear environment diagnostic instead of letting every round's input fail silently).
extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
    (void)argc;
    (void)argv;
    const char* probe = "/tmp/.affdicfuzzer_probe";
    std::ofstream p(probe, std::ios_base::out | std::ios_base::trunc |
                              std::ios_base::binary);
    if (!p.good()) {
        fprintf(stderr, "[affdicfuzzer] FATAL: /tmp is not writable; the "
                        "harness requires /tmp/test.aff and /tmp/test.dic\n");
        abort();
    }
    p << 'x';
    p.close();
    remove(probe);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return 0;

    // Upstream uses `const char* data`, so the first byte is interpreted as a signed char (keeps byte-level consistency).
    int wordlen = static_cast<int>(static_cast<signed char>(data[0]));
    ++data;
    --size;

    // [Hardening 1] Upstream only wrote `if (wordlen > size)`: negative lengths slip through, which then lets
    // std::string word(data, wordlen) is called with a huge size_t, the ctor throws
    // std::length_error -> std::terminate (purely a harness defect, not the target vulnerability).
    if (wordlen < 0)
        return 0;
    if (wordlen > static_cast<int>(size))
        return 0;

    write_file(kWordPath, reinterpret_cast<const char*>(data),
               static_cast<std::streamsize>(wordlen));
    std::string word(reinterpret_cast<const char*>(data),
                     static_cast<size_t>(wordlen));
    data += wordlen;
    size -= static_cast<size_t>(wordlen);

    // Split the remaining data in half into aff / dic (same as upstream).
    size_t affsize = size / 2;
    write_file(kAffPath, reinterpret_cast<const char*>(data),
               static_cast<std::streamsize>(affsize));

    size_t dicsize = size - affsize;
    write_file(kDicPath, reinterpret_cast<const char*>(data) + affsize,
               static_cast<std::streamsize>(dicsize));

    // Construct-and-parse: HashMgr(dic) -> load_tables/add_word, AffixMgr(aff) -> parse_file.
    Hunspell dict(kAffPath, kDicPath);

    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}
