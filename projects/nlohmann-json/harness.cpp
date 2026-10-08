//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT
//
// VulnPilot comprehensive fuzz harness: covers all 5 target functions in target_functions.json.
//
//   rank 1  json::parse        — text JSON parsing (recursive descent parser; risk of stack overflow from deep nesting)
//   rank 2  json::from_cbor    —— CBOR binary parsing (indefinite-length recursion)
//   rank 3  json::from_msgpack —— MessagePack binary parsing (recursive, historical issue #537)
//   rank 4  json::from_ubjson  —— UBJSON binary parsing (container size unconstrained -> OOM/oversized allocation)
//   rank 5  json::from_bson    —— BSON binary parsing（document_size trusts input）
//
// Each target retains round-trip (to_* / dump then re-parse) assertions to cover output-side serialization code.
// All targets are static methods of basic_json<>, zero-initialized state; exception path (allow_exceptions
// default true will throw exception) must all be caught.

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

using json = nlohmann::json;

// global one-time initialization hook.
// nlohmann/json is a header-only library; all 5 target functions are basic_json<> (nlohmann::json)
// The static method can be called directly with the raw byte stream; no need to pre-build state objects (database/config, etc.).
// Keep this hook to conform to libFuzzer conventions and reserve a future extension point.
extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/)
{
    return 0;
}

// ---------------------------------------------------------------------------
// rank 1: json::parse —— text JSON parsing
// Input is raw byte range iterators (const uint8_t* iterator pair), no vector wrapping needed.
// ---------------------------------------------------------------------------
static void fuzz_parse_json(const uint8_t* data, size_t size)
{
    try
    {
        // directly use data/data+size as the input iterator range
        json const j1 = json::parse(data, data + size);

        try
        {
            // round-trip: serialize -> re-parse -> re-serialize; the two serializations must be identical.
            std::string const s1 = j1.dump();
            json const j2 = json::parse(s1);
            std::string const s2 = j2.dump();
            assert(s1 == s2);
        }
        catch (const json::parse_error&)
        {
            // Dumping and re-parsing a valid parse result should not fail.
            assert(false);
        }
    }
    catch (const json::parse_error&)
    {
        // Random byte input producing parse_error is expected.
    }
    catch (const json::out_of_range&)
    {
        // may throw out_of_range on abnormal size
    }
}

// ---------------------------------------------------------------------------
// Binary round-trip helper: unified try/catch skeleton + round-trip assertion.
//   parse_impl:  std::vector<uint8_t> const& -> json
//   dump_impl:   json const& -> std::vector<uint8_t>
// ---------------------------------------------------------------------------
template <typename ParseFn, typename DumpFn>
static void binary_roundtrip(const uint8_t* data, size_t size,
                             ParseFn parse_impl, DumpFn dump_impl)
{
    try
    {
        std::vector<uint8_t> const vec1(data, data + size);
        json const j1 = parse_impl(vec1);

        try
        {
            std::vector<uint8_t> const vec2 = dump_impl(j1);
            json const j2 = parse_impl(vec2);
            assert(dump_impl(j2) == vec2);
        }
        catch (const json::parse_error&)
        {
            // serializing and re-parsing a valid parse result should not fail
            assert(false);
        }
    }
    catch (const json::parse_error&)
    {
        // Random byte input producing parse_error is expected.
    }
    catch (const json::type_error&)
    {
        // Type errors (e.g., unsupported tag/type) may occur during parsing.
    }
    catch (const json::out_of_range&)
    {
        // may throw out_of_range on abnormal size
    }
}

// ---------------------------------------------------------------------------
// rank 2: json::from_cbor —— CBOR binary parsing
// ---------------------------------------------------------------------------
static void fuzz_from_cbor(const uint8_t* data, size_t size)
{
    binary_roundtrip(
        data, size,
        [](const std::vector<uint8_t>& v) { return json::from_cbor(v); },
        [](const json& j) { return json::to_cbor(j); });
}

// ---------------------------------------------------------------------------
// rank 3: json::from_msgpack — MessagePack binary parsing
// ---------------------------------------------------------------------------
static void fuzz_from_msgpack(const uint8_t* data, size_t size)
{
    binary_roundtrip(
        data, size,
        [](const std::vector<uint8_t>& v) { return json::from_msgpack(v); },
        [](const json& j) { return json::to_msgpack(j); });
}

// ---------------------------------------------------------------------------
// rank 4: json::from_ubjson —— UBJSON binary parsing
// Additionally covers 3 serialization combinations: no annotation / only size / size+type (corresponding to existing harness).
// ---------------------------------------------------------------------------
static void fuzz_from_ubjson(const uint8_t* data, size_t size)
{
    try
    {
        std::vector<uint8_t> const vec1(data, data + size);
        json const j1 = json::from_ubjson(vec1);

        try
        {
            // round-trip for three annotation combinations
            std::vector<uint8_t> const vec2 = json::to_ubjson(j1, false, false);
            std::vector<uint8_t> const vec3 = json::to_ubjson(j1, true, false);
            std::vector<uint8_t> const vec4 = json::to_ubjson(j1, true, true);

            json const j2 = json::from_ubjson(vec2);
            json const j3 = json::from_ubjson(vec3);
            json const j4 = json::from_ubjson(vec4);

            assert(json::to_ubjson(j2, false, false) == vec2);
            assert(json::to_ubjson(j3, true, false) == vec3);
            assert(json::to_ubjson(j4, true, true) == vec4);
        }
        catch (const json::parse_error&)
        {
            assert(false);
        }
    }
    catch (const json::parse_error&)
    {
    }
    catch (const json::type_error&)
    {
    }
    catch (const json::out_of_range&)
    {
    }
}

// ---------------------------------------------------------------------------
// rank 5: json::from_bson —— BSON binary parsing
// Note: from_bson returns a discarded JSON value for invalid input; must explicitly check and skip.
// ---------------------------------------------------------------------------
static void fuzz_from_bson(const uint8_t* data, size_t size)
{
    try
    {
        std::vector<uint8_t> const vec1(data, data + size);
        json const j1 = json::from_bson(vec1);

        if (j1.is_discarded())
        {
            return;
        }

        try
        {
            std::vector<uint8_t> const vec2 = json::to_bson(j1);
            json const j2 = json::from_bson(vec2);
            assert(json::to_bson(j2) == vec2);
        }
        catch (const json::parse_error&)
        {
            assert(false);
        }
    }
    catch (const json::parse_error&)
    {
    }
    catch (const json::type_error&)
    {
    }
    catch (const json::out_of_range&)
    {
    }
}

// ---------------------------------------------------------------------------
// fuzz entry: one input sequentially drives all 5 target parsers.
// When any parser exposes a real memory safety defect (ASAN/UBSAN report), the process terminates; that is correct behavior.
// ---------------------------------------------------------------------------
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0)
    {
        return 0;
    }

    // rank 1: text JSON
    fuzz_parse_json(data, size);

    // rank 2-5: binary format (the same byte stream is independently tried against each format parser)
    fuzz_from_cbor(data, size);
    fuzz_from_msgpack(data, size);
    fuzz_from_ubjson(data, size);
    fuzz_from_bson(data, size);

    // 0 indicates success; non-zero return values are reserved for future use
    return 0;
}
