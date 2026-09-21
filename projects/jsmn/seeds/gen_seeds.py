#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
<system> jsmn seed generator
Target chain: LLVMFuzzerTestOneInput -> jsmn_init -> jsmn_parse(jsmn.h:268)
          -> (r>=0) dump(harness.c:32)  [recursive traversal of the token tree]

Each seed targets one or more jsmn_parse parsing branches or dump out-of-bounds read candidate structures.
Use struct.pack to construct binary fragments (NUL/control characters); text fragments are encoded with utf-8.
"""
import os
import struct

OUT = os.path.dirname(os.path.abspath(__file__))

def w(name: str, data: bytes) -> None:
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(data)
    print(f"{name}\t{len(data)} bytes")

def ctrl(*bs: int) -> bytes:
    """Control character binary block: struct.pack packs each one into raw bytes"""
    return b"".join(struct.pack("B", b) for b in bs)

# ---- 000 Empty input (harness size==0 early-return branch) ----
w("seed_000_empty.bin", b"")

# ---- 001-006 Valid JSON: covers { [ " : , whitespace and all four token types happy path ----
w("seed_001_empty_object.bin", b"{}")                       # OBJ empty container
w("seed_002_empty_array.bin", b"[]")                        # ARRAY empty container
w("seed_003_kv_pair.bin", b'{"key":"value"}')               # STRING key+value
w("seed_004_primitives.bin", b'[0,1,-1,3.14,true,false,null]')  # all primitive types
w("seed_005_nested.bin", b'{"a":{},"b":[1,2,{"c":null}]}')  # nested OBJ/ARRAY mix
w("seed_006_whitespace.bin", b'{ "a" : 1 , "b" : [ 2 , 3 ] }')  # whitespace-skip branch

# ---- 007-012 String escape branches (jsmn_parse_string: jsmn.h:193-263) ----
w("seed_007_escapes.bin",
  b'["\\\"","\\\\","\\/","\\b","\\f","\\n","\\r","\\t"]')   # all single-character escapes
w("seed_008_unicode_valid.bin",
  b'["\\u0041","\\u00e9","\\uffff"]')                       # valid \uXXXX
w("seed_009_unicode_trunc.bin",
  b'["\\u12"]')                                             # fewer than 4 hex after \u -> INVAL
w("seed_010_unicode_badhex.bin",
  b'["\\u12g4"]')                                           # non-hex after \u -> INVAL
w("seed_011_unicode_eof.bin",
  b'["\\u123')                                              # \u truncated at end of input -> PART
w("seed_012_bad_escape.bin",
  b'["\\x"]')                                               # invalid escape character -> INVAL

# ---- 013-016 Error branches: INVAL / PART / control characters ----
w("seed_013_unclosed_string.bin",
  b'{"a":"unterminated')                                    # string not closed -> PART
w("seed_014_mismatched_bracket.bin",
  b'[1,2}')                                                 # bracket type mismatch -> INVAL
w("seed_015_unclosed_nested.bin",
  b'{"a":[1,2}')                                            # array incorrectly closed by } -> INVAL/PART
w("seed_016_control_chars.bin",
  b'[1,' + ctrl(0x01, 0x02, 0x1f, 0x7f, 0x80) + b']')        # control/high-byte primitive -> INVAL

# ---- 017-023 dump OOB candidate structures (static analysis recommended_seed_strategies) ----
w("seed_017_obj_double_value.bin", b'{"a":{}{}}')           # single key with two object values (missing comma)
w("seed_018_multi_val_key.bin", b'{"a":1 2}')               # single key with two primitives
w("seed_019_double_colon.bin", b'{"a":1:2}')                # duplicate colon
w("seed_020_missing_comma.bin", b'{"a":1 "b":2}')           # missing comma between key-value pairs
w("seed_021_dangling_colon.bin", b'{"a":,}')                # no value after colon
w("seed_022_colon_after_container.bin", b'[1]:2')           # stray colon after container close
w("seed_023_trailing_top_level.bin", b'{"a":1},2')          # multiple top-level values

# ---- 024-027 Resource/boundary: recursion depth and 1024 token pool ----
w("seed_024_deep_array.bin", b'[' * 900 + b']' * 900)       # 900 levels of array nesting -> deep recursion in dump
w("seed_025_deep_object.bin", b'{"a":' * 500 + b'}' * 500)  # 500 levels of objects (1000 tokens) -> deep recursion in dump
w("seed_026_tokens_1024.bin", b'[' + b'1,' * 1022 + b'1]')  # exactly 1024 tokens, success boundary
w("seed_027_tokens_1025_nomem.bin", b'[' + b'1,' * 1023 + b'1]')  # 1025 token -> JSMN_ERROR_NOMEM

# ---- 028-030 Embedded NUL / oversized primitive ----
w("seed_028_embedded_nul.bin",
  b'{"a":1}' + ctrl(0x00) + b'JUNKDATA')                    # valid JSON followed by NUL terminates parsing early
w("seed_029_nul_in_string.bin",
  b'{"a":"b' + ctrl(0x00) + b'c"}')                         # NUL inside string -> PART
w("seed_030_huge_number.bin",
  b'[' + b'1' * 1000 + b']')                                # 1000-digit numeric primitive long loop

print("OK: generated 31 seeds")
