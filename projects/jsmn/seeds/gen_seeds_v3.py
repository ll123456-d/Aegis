#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
AEGIS Seed Planning Agent — jsmn (jsmn.h) seed generator v3
============================================================
Target chain: LLVMFuzzerTestOneInput -> jsmn_init -> jsmn_parse(data,size,toks[1024])
          -> (r>=0) dump(js, toks, p.toknext, 0)

Design rationale:
  - static_analysis.json dangerous_sites:
      dump OBJECT/ARRAY branch t+1+j out-of-bounds + count-j size_t underflow (harness.c:51/68)
      printf("%.*s", end-start, js+start) OOB read (harness.c:38/42)
      tokens[toksuper].size++ OOB write (jsmn.h:368)
  - fuzz_report.json confirmed crash (afl_crashes_r3/id:000002):
      512-level-deep object {"a":   {...}} with spaces, parse succeeds r=1024 exactly fills toks[1024],
      dump recurses to innermost key->size>0 branch accessing t[1024] out-of-bounds -> ASAN stack-buffer-overflow
  - seed refinement feedback suggestion: focus on token pool boundaries (500-520 levels deep objects/arrays)
    + Combos of inconsistent container sizes (missing commas/duplicate colons), to explore independent crash variants

Seed family design (grouped by target_path):
  A. Basic path exploration —— dump each branch / parse each state-machine branch
  B. String escapes    —— jsmn_parse_string \uXXXX and escape boundaries
  C. Token pool boundary  —— 1023/1024/1025 token exact boundaries + crash-family deep nesting
  D. toksuper malformed —— missing comma/duplicate colon/bare value/stray after container -> size inflated
  E. Byte boundaries      —— embedded NUL/control chars/high bytes/oversized numbers
"""

import os
import struct

SEED_DIR = os.path.dirname(os.path.abspath(__file__))

# --------------------------------------------------------------------------
# Simplified jsmn token counter (only counts tokens allocated on successfully parsed paths)
# Used to verify the precision of the 1023/1024/1025 token boundary seeds
# --------------------------------------------------------------------------
def jsmn_count(js: bytes) -> int:
    n = 0
    i = 0
    L = len(js)
    while i < L and js[i] != 0:
        c = js[i]
        if c in (0x7B, 0x5B):            # { [
            n += 1
            i += 1
        elif c in (0x7D, 0x5D):          # } ]
            i += 1
        elif c == 0x22:                  # " string
            n += 1
            i += 1
            while i < L and js[i] != 0:
                if js[i] == 0x5C:        # backslash
                    i += 1
                    if i >= L:
                        break
                    if js[i] == 0x75:    # \u
                        i += 1
                        for _ in range(4):
                            if i < L and js[i] != 0:
                                i += 1
                    else:
                        i += 1
                elif js[i] == 0x22:
                    i += 1
                    break
                else:
                    i += 1
        elif c in (0x20, 0x09, 0x0D, 0x0A, 0x3A, 0x2C):
            i += 1
        else:                             # primitive
            n += 1
            while i < L and js[i] != 0 and js[i] not in (
                    0x20, 0x09, 0x0D, 0x0A, 0x2C, 0x5D, 0x7D):
                i += 1
    return n


written = []


def write(name: str, data: bytes, desc: str):
    path = os.path.join(SEED_DIR, name)
    with open(path, "wb") as f:
        f.write(data)
    written.append((name, len(data), jsmn_count(data), desc))


# ==========================================================================
# A. Basic path exploration — dump each branch / parse each state
# ==========================================================================

# A1. Empty input: harness size==0 returns immediately, tests minimal input handling
write("seed_000_empty.bin", b"",
      "Empty input (0 bytes): LLVMFuzzerTestOneInput size==0 early-return branch, minimal input boundary")

# A2. Top-level primitive value 42: covers parse default->jsmn_parse_primitive + dump PRIMITIVE branch
write("seed_001_top_primitive.bin", b"42",
      "Top-level number raw value: jsmn_parse_primitive main path + dump JSMN_PRIMITIVE printf('%.*s')")

# A3. Top-level string "hello": parse '\"' -> jsmn_parse_string + dump STRING branch
write("seed_002_top_string.bin", b'"hello"',
      "Top-level string: jsmn_parse_string regular quote close + dump JSMN_STRING printf('\\'%.*s\\'')")

# A4. Empty object {}: dump OBJECT branch size==0 empty loop
write("seed_003_empty_object.bin", b"{}",
      "Empty object: case '{' allocates OBJECT token + case '}' reverse-scan close + dump OBJECT size=0")

# A5. Empty array []: dump ARRAY branch size==0 empty loop
write("seed_004_empty_array.bin", b"[]",
      "Empty array: case '[' allocates ARRAY token + case ']' close + dump ARRAY size=0")

# A6. Mixed key-value object: OBJECT+STRING+PRIMITIVE+nested ARRAY, dump key->size>0 double recursion
write("seed_005_kv_object.bin",
      b'{"key":"value","num":123,"flag":true,"nil":null,"list":[1,2,3]}',
      "Mixed-type key-value object: OBJECT size++ / STRING / PRIMITIVE(true/null/number) / nested ARRAY, "
      "dump OBJECT branch key->size>0 triggers key+value double recursion")

# A7. All-whitespace variant: \t\r\n space skip branch
write("seed_006_whitespace.bin",
      b"  \t{\r\n \"a\" \t:\r\n [ 1 , 2 ] \n}\t ",
      "Whitespace-padded JSON: case '\\t'/'\\r'/'\\n'/' ' skip branches, verify parsing with mixed delimiters and whitespace")

# A8. All simple escapes + number forms
write("seed_007_primitives_and_escapes.bin",
      b'["\\"\\/\\\\\\b\\f\\r\\n\\t","\\u0041\\u00e9",true,false,null,-1,3.14,1e10,-0.5e-3]',
      "Array mix: all simple escapes (\\\" \\/ \\\\ \\b \\f \\r \\n \\t) + \\uXXXX + true/false/null "
      "+ negative integer/decimal/exponent/negative exponent number forms, dump multi-branch mixed traversal")

# ==========================================================================
# B. String/escape boundaries — jsmn_parse_string
# ==========================================================================

# B1. Fewer than 4 hex after \u -> JSMN_ERROR_INVAL
write("seed_008_unicode_short.bin", b'"\\u12"',
      "\\u followed by only 2 hex digits: jsmn_parse_string \\uXXXX loop i<4 hits quote early -> INVAL, "
      "Escape boundary error path")

# B2. Illegal hex g after \u -> INVAL
write("seed_009_unicode_badhex.bin", b'"\\u12g4"',
      "\\u12g4: 3rd digit non-hex (g) -> jsmn_parse_string hex validation fails return INVAL")

# B3. \u surrogate pair (two valid \uXXXX)
write("seed_010_unicode_surrogate.bin", b'"\\uD83D\\uDE00"',
      "Legal \\uD83D\\uDE00 surrogate pair: two consecutive \\uXXXX escapes both pass hex validation, parses successfully")

# B4. Trailing backslash at end of string (pos+1 >= len) -> PART
write("seed_011_backslash_end.bin", b'"abc\\',
      "Unterminated string trailing backslash: c=='\\\\' but pos+1>=len skips the escape, loop ends naturally -> PART")

# B5. Illegal escape \x -> INVAL
write("seed_012_bad_escape.bin", b'"\\x"',
      "Illegal escape \\x: jsmn_parse_string switch default -> INVAL, escape whitelist boundary")

# ==========================================================================
# C. token pool boundary + crash family (targeted seeds for confirmed crashes)
# ==========================================================================

# C1. 511 levels {"a": + inner {} : 1023 token, success (one notch above the safe boundary)
write("seed_013_deep_obj_511_tokens1023.bin",
      b'{"a":' * 511 + b'{}' + b'}' * 511,
      "511-level object chain + inner empty object = 1023 tokens success: just below the 1024 limit, dump recursion 511-level OBJ, "
      "token pool boundary safety variant")

# C2. 512 levels {"a": (no inner) : 1024 token exactly fills, success (crash boundary)
write("seed_014_deep_obj_512_tokens1024.bin",
      b'{"a":' * 512 + b'}' * 512,
      "512-level object chain = 1024 tokens exactly fills toks[1024]: same token count as confirmed crash, innermost STRING "
      "key without value, dump recurses to deepest then key->size determination provides critical token layout for out-of-bounds recursion")

# C3. 512 levels + inner {} : 1025 token -> NOMEM
write("seed_015_deep_obj_512_nomem.bin",
      b'{"a":' * 512 + b'{}' + b'}' * 512,
      "512 levels + inner empty object = 1025 tokens: jsmn_alloc_token toknext>=1024 -> NOMEM, r<0 so dump is not executed, "
      "covers NOMEM early-return boundary")

# C4. Exact replica of crash family: 511 levels with 3 spaces + 1 missing-colon level (corresponding to id:000002's 512brace/511key/510colon)
write("seed_016_crash_family_spaced.bin",
      b'{"a":   ' * 511 + b'{"a"   ' + b'}' * 512,
      "Crash family replica (with spaces): 511 levels of '{\"a\":   ' (3 spaces) + 1 level missing colon '{\"a\"   ' = 512 OBJ + 512 "
      "STRING = 1024 tokens fills pool, innermost key missing colon causes STRING.size and token layout misalignment, "
      "dump recursion deepest key->size>0 branch accesses t[1024] out-of-bounds (same family as confirmed crash)")

# C5. Crash-family array chain: 1023 levels [ nested + inner 0 = 1024 token
write("seed_017_deep_arr_1024.bin",
      b'[' * 1023 + b'0' + b']' * 1023,
      "1023-level array chain + inner raw value 0 = 1024 tokens filled: dump ARRAY branch 1023-level recursion, "
      "Crash family array-form variant (known crash is an OBJ chain, this is an independent ARRAY form)")

# C6. Crash-family OBJ/ARRAY alternation: {"a": alternating [ ... mixed nesting up to 1024 token
write("seed_018_deep_mixed_obj_arr.bin",
      b'{"a":[' * 341 + b'0' + b']}' * 341,
      "341-level '{\"a\":[' alternating object/array nesting + inner 0 = 1024 tokens: each level OBJ(size++) and ARRAY as value, "
      "dump alternately walks OBJECT/ARRAY recursion, mixed-form crash variant")

# C7. Crash-family OBJ chain + [0] leaf = 1024 token
write("seed_019_deep_obj_arr_leaf.bin",
      b'{"a":' * 511 + b'[0]' + b'}' * 511,
      "511-level object chain + array leaf [0] = 1024 tokens: each level OBJ key STRING.size filled by inner OBJ/ARRAY, "
      "dump recursion 511 levels then ARRAY leaf takes size=1 branch, token pool boundary + container size counting combination")

# ==========================================================================
# D. toksuper state machine malformation — inflated container size drives dump t+1+j out-of-bounds / count-j underflow
# ==========================================================================

# D1. Missing comma: single key directly followed by a new key -> the second key counts into the previous value subtree
write("seed_020_missing_comma.bin", b'{"a":1 "b":2}',
      "Missing-comma object: value 1 of \"a\" followed directly by \"b\": toksuper still points to STRING, second key's size++ "
      "falls onto wrong token, creating OBJECT.size and subtree inconsistency (static_analysis recommended malformed case 1)")

# D2. Single key multiple values: {"a":1 2} -> two primitives count into the same STRING
write("seed_021_double_value.bin", b'{"a":1 2}',
      "Single key multiple values (missing comma): values 1 and 2 are consecutive primitives, toksuper state machine counts both under the same key, "
      "STRING.size inflated (static_analysis recommended malformation 1)")

# D3. Duplicate colons: {"a":1:2:3} -> ':' unconditionally sets toksuper=toknext-1
write("seed_022_repeated_colon.bin", b'{"a":1:2:3}',
      "Repeated colon: case ':' sets toksuper to toknext-1 (already-closed primitive) each time, subsequent token's "
      "size++ lands on an already-closed token (jsmn.h:377 suspicious point, static_analysis recommends malformed variant 1)")

# D4. Bare value padding: {1 2 3 4 5 6 7 8} -> non-strict mode default branch repeatedly ++ OBJECT.size
write("seed_023_bare_values.bin", b'{1 2 3 4 5 6 7 8 9 10}',
      "Bare value sequence inside object: in non-strict mode each bare primitive does ++ tokens[toksuper=OBJECT].size, "
      "OBJECT.size inflated to 10 while actually only 10 child primitives, dump top-level OBJECT large loop")

# D5. Stray value after container: {"a":{}}1 -> after '}' toksuper falls back to OBJECT, bare value 1 then ++ OBJECT.size
write("seed_024_trailing_after_container.bin", b'{"a":{}}1',
      "Stray value after container: after inner {} closes, toksuper falls back to top-level OBJECT, bare value 1 inflates OBJECT.size, "
      "Top-level container size and subtree inconsistency (static_analysis recommended malformed case 3)")

# D6. Colon + stray after array: [1,2]:3 -> ':' makes toksuper point to an already-closed primitive
write("seed_025_array_then_colon.bin", b'[1,2]:3',
      "Colon + stray after array: after top-level ARRAY closes, ':' sets toksuper=toknext-1 (already-closed PRI), value 3's "
      "size++ lands on PRI (static_analysis recommends malformed variant 3)")

# D7. Unclosed container + normal fragment: {"a":[1,2} -> mixed closure creates inconsistent token tree before PART
write("seed_026_unclosed_mixed.bin", b'{"a":[1,2}',
      "Unterminated mix: [ unterminated followed by }: backward-scan close logic's handling of a partially filled token tree, triggers PART/INVAL "
      "boundary (static_analysis recommended malformed case 4)")

# D8. Empty container chain: {"a":{}{}{}} -> consecutive empty objects make toksuper repeatedly fall back
write("seed_027_empty_container_chain.bin", b'{"a":{}{}{}}',
      "Empty container chain: after consecutive {} closures, toksuper falls back to STRING key, each empty object's size count is misaligned, "
      "dump recursion empty container returns +1 cumulative offset (static_analysis recommended malformation 1)")

# D9. Colon pollution between nested objects: [{"a":1}:{"b":2}]
write("seed_028_colon_pollution_nested.bin", b'[{"a":1}:{"b":2}]',
      "Colon contamination between nested objects: after the first {} closes, ':' sets toksuper pointing to an already-closed PRI, the second {'s "
      "size++ lands on PRI, OBJECT subtree token layout inconsistent with dump expectation (jsmn.h:377 suspicious point)")

# D10. Empty key separator anomaly: {"a":,"b":1} + array [:]
write("seed_029_missing_sep.bin", b'{"a":,"b":1}',
      "Empty value separator: \"a\": followed directly by comma: parse encounters ',' updates toksuper, valueless key makes OBJECT.size and "
      "token count relationship broken (static_analysis recommends malformed variant 2)")

# D11. Array missing elements: [,][:]
write("seed_030_array_missing_elem.bin", b'[,][:]',
      "Array missing elements: [,] and [:] cause ',' backward scan to update toksuper on an empty ARRAY, array size count anomaly")

# D12. Colon chain after top-level container: {"a":1}:[2]:3
write("seed_031_top_container_colon_chain.bin", b'{"a":1}:[2]:3',
      "Colon chain after top-level container: ':' after already-closed object + array + ':' + stray, toksuper cross-container pollution chain, "
      "dump top-level structure size inflation candidate")

# ==========================================================================
# E. Deep malformed combinations — crash family extension (missing comma / duplicate colon layered on deep nesting)
# ==========================================================================

# E1. Deep object + missing comma: each level separated by space instead of comma (missing comma between object keys)
deep_mc = b'{"a":1 "a":1 ' * 40 + b'{"a":1}'
write("seed_032_deep_missing_comma.bin", deep_mc,
      "40-level missing-comma object group: no comma between each pair '{\"a\":1', toksuper accumulates errors, deep-scale OBJ.size inflated "
      "(seed refinement feedback suggested missing comma + deep nesting combination)")

# E2. Deep object + duplicate colon: double colon at each deep level
deep_dc = b'{"a":1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1}'
write("seed_033_deep_double_colon.bin", deep_dc,
      "Single level with 32 repeated colons: ':' triggers toksuper=toknext-1 every 2 characters, large number of size++ on a single key chain "
      "falls onto already-closed primitive, deep STRING.size explosion (repeated-colon deep-scale version)")

# E3. Deep array + trailing stray value: bare value at top level after array close -> top-level ARRAY.size inflated
write("seed_034_deep_arr_trailing.bin",
      b'[' * 600 + b'1' * 200 + b']' * 600 + b'9',
      "600-level array + trailing bare value 9: top-level stray value after array closes, if tokens not full then ++ top-level container size, "
      "dump large-scale ARRAY loop + trailing out-of-bounds candidate")

# E4. Container size inconsistency composite: 512-level OBJ chain + trailing bare value (token 1023+1=1024, size inflated)
write("seed_035_deep_obj_size_mismatch.bin",
      b'{"a":' * 511 + b'{}' + b'x' + b'}' * 511,
      "511-level object chain + inner empty object + stray x: after inner {} closes toksuper falls back, bare value x makes current OBJ.size "
      "inflated, total tokens 1024 filling the pool, dump at deepest layers has size misaligned with actual subtree -> count-j underflow candidate")

# ==========================================================================
# F. Byte boundaries — embedded NUL / control chars / high bytes / huge numbers
# ==========================================================================

# F1. Embedded NUL: parse bounded by len but js[pos]!='\0' terminates early
write("seed_036_embedded_nul.bin",
      b'{"a":1}\x00{"b":2}',
      "Embedded NUL: jsmn_parse main loop js[parser->pos]!='\\0' terminates early at NUL, only parses the first half, "
      "verify len boundary and NUL terminator interaction (harness does not rely on NUL termination)")

# F2. NUL inside string: NUL inside quotes truncates string early
write("seed_037_nul_in_string.bin",
      b'"ab\x00cd"',
      "NUL inside string: jsmn_parse_string stops at pos<len but js[pos]=='\\0' -> PART, "
      "Double boundary of string scanning (NUL+len)")

# F3. Control chars: bytes <32 in primitive trigger INVAL
write("seed_038_control_chars.bin",
      b'{\x01\x02\x1f}',
      "Control character: in non-strict mode primitive encounters a byte <32 -> jsmn_parse_primitive returns INVAL, "
      "verify js[parser->pos]<32 branch (jsmn.h:161)")

# F4. High bytes / non-ASCII: bytes >=127 always INVAL
write("seed_039_high_bytes.bin",
      b'{\xa0\xff\x7f}',
      "High bytes 0xA0/0xFF/0x7F: signed char evaluation makes >=127 bytes always trigger INVAL (jsmn.h:161), "
      "non-ASCII input error path")

# F5. Huge number: 1000-digit decimal -> long primitive scan
write("seed_040_huge_number.bin",
      b'1' * 1000,
      "1000-digit ultra-long number: jsmn_parse_primitive long-distance scan until len, number length extreme value + "
      "dump printf('%.*s', 1000) large precision output")

# F6. Negative float + exponent: numeric form boundaries
write("seed_041_negative_float.bin",
      b'-0.123e-45',
      "Negative decimal exponent: primitive continuous scan of '-'/'.'/'e'/'-', numeric delimiter boundary forms")

# ==========================================================================
# G. Deep + whitespace combinations (whitespace role exploration for the crash family)
# ==========================================================================

# G1. 512-level deep object, \t indent between each level
write("seed_042_deep_obj_tabbed.bin",
      b'{"a":\t' * 512 + b'}' * 512,
      "512-level object chain + \\t indentation: 1024 tokens filled, crash family variant with whitespace as \\t (known crash uses spaces, "
      "Explore the impact of whitespace types on dump out-of-bounds)")

# G2. 512-level deep array, with \n newline between each level
write("seed_043_deep_arr_newline.bin",
      b'[\n' * 511 + b'0' + b'\n]' * 511,
      "511-level array chain + \\n newline + inner 0 = 1024 tokens: array crash family variant with whitespace as \\n")

# G3. Alternating whitespace: space+\\t+\\r cyclically filling a 512-level object
alt = b'{"a":  ' * 170 + b'{"a":\t' * 170 + b'{"a":\r' * 170 + b'{}' + b'}' * 510
write("seed_044_deep_obj_alt_ws.bin", alt,
      "510-level object chain alternating space/\\t/\\r padding: crash family variant with three whitespace types mixed, byte length not an integer multiple of 3, "
      "dump recursion + whitespace skipping interaction")

# ==========================================================================
# H. Counting/performance stress
# ==========================================================================

# H1. Large number of string keys to rapidly exhaust the token pool
kvs = ",".join('"key%03d":"v"' % i for i in range(340))
write("seed_045_many_strings.bin",
      b'{' + kvs.encode() + b'}',
      "340 string KV pairs = 1021 tokens near limit: string-dense input rapidly fills pool, dump for 340 "
      "key->size>0 STRING value double-recursive traversal, large-scale OBJECT loop")

# H2. Large number of bare number arrays = 1024 token boundary
nums = ",".join(str(i % 10) for i in range(1023))
write("seed_046_array_nums_1024.bin",
      b'[' + nums.encode() + b']',
      "1023 number-element array = 1024 tokens filled: dump ARRAY branch 1023 times PRIMITIVE recursion, "
      "Maximum token scale for full array traversal (success variant)")

# H3. Large number of bare number arrays = 1025 token NOMEM
nums2 = ",".join(str(i % 10) for i in range(1024))
write("seed_047_array_nums_1025_nomem.bin",
      b'[' + nums2.encode() + b']',
      "1024 number-element array = 1025 tokens: jsmn_alloc_token NOMEM at last element, r<0 early return, "
      "NOMEM variant for full array traversal")

# Output summary
print("=" * 70)
print(f"Generation complete: {len(written)} seeds")
print(f"{'file':<40} {'size':>6} {'token':>5}  description")
print("-" * 70)
for name, size, tok, desc in written:
    print(f"{name:<40} {size:>6} {tok:>5}  {desc[:50]}")
