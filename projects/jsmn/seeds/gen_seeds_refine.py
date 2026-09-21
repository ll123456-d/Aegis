#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
<system> jsmn seed refinement generator (feedback_refinement round)
task: 3a8df7f8f2874697 -- coverage plateau (246/451 edges, 54.55%)

based on refinement_suggestions from coverage_feedback.json and fuzz_report.json,
Generate new seeds only for uncovered/low-coverage paths (seed_refine_ prefix, numbering starts at 031, avoiding collision with existing 000-030):

Suggestion ① stacking of multiple malformations (breaks the jsmn toksuper state machine -> dump's t+1+j out-of-bounds / count-j underflow):
  *Combine and stack* repeated colons, missing commas, stray values after containers, and multiple top-level values (existing 017-023 are all single malformations),
  craft structures where the container size is inflated and severely inconsistent with the actual token subtree.

Suggestions ②③ critically deep nesting (dump recursion approaches the ASAN stack limit while parsing still succeeds):
  500~512 levels of objects (1000~1024 tokens) and combination structures with exactly 1023/1024 tokens;
  513-level object -> 1026 tokens triggers JSMN_ERROR_NOMEM (NOMEM boundary in object form; existing 027 is array form).

All seeds expect exit=0 (no crash); whether the dump OOB candidate paths actually go out of bounds is left for the fuzzer to explore during mutation.
"""
import os

OUT = os.path.dirname(os.path.abspath(__file__))


def w(name: str, data: bytes) -> None:
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(data)
    print(f"{name}\t{len(data)} bytes")


# ============================================================
# Combined malformed type —— multiple malformations stacked to attack the toksuper state machine / dump OOB
# Existing 017-023 are single malformations; the following stack 2-4 corruption elements, making the container size
# Inflated counts, inconsistent token subtrees, triggering the dump's key=t+1+j out-of-bounds and count-j underflow
# ============================================================

# 031 feedback raw text first recommendation: {\"a\":1 \"b\":{}[]::2}
#   Combination = missing comma (020) + empty object {} + empty array [] + duplicate colon :: + multiple top-level stray values 2
w("seed_refine_031_mixed_malformed.bin", b'{"a":1 "b":{}[]::2}')

# 032 single key with two object values(017) + key pair missing comma(020) + colon after array close(022) + top-level stray value 3
w("seed_refine_032_obj_arr_colon_mix.bin", b'{"a":{}{} "b":[1,2]:3}')

# 033 duplicate colon(019) + missing comma(020) + no comma between objects inside array + top-level duplicate colon + multiple top-level values 4
w("seed_refine_033_double_colon_missing_comma.bin", b'{"a":1:2 "b":3,"c":[{}{}]::4}')

# 034 empty array inside array without comma (size spuriously inflated) + colon after container close(022) + object + duplicate colon + multiple top-level values
w("seed_refine_034_multi_container_no_comma.bin", b'[[][]]:{}:1,2')

# 035 missing comma(020) + deeply nested object inside array -> dump misaligned index at deeper level
w("seed_refine_035_deep_kv_missing_comma.bin", b'{"a":[{"b":{}}] "c":{}}')

# 036 triple missing comma: all three keys are treated as the preceding value, OBJ size severely inconsistent with actual subtree
w("seed_refine_036_triple_missing_comma.bin", b'{"a":1 "b":2 "c":3}')

# 037 colon after container close(022) + object + duplicate colon + multiple top-level values(023)
w("seed_refine_037_colon_chain_trailing.bin", b'[1]:{2}::3')

# ============================================================
# Boundary deep-nesting type —— dump recursively approaches the stack limit and parses successfully
# Existing 025 is a 500-level object (1000 tokens); the following cover the 511/512 level critical boundary and
# Combination structure of exactly 1023/1024 tokens, plus object-form NOMEM boundary
# ============================================================

# 038 511 levels of nested objects -> 511 OBJ + 511 STRING = 1022 tokens succeed
#    (feedback suggestion ② original text: 511 levels {\"a\": nested object 1022 tokens)
w("seed_refine_038_deep_obj_511.bin", b'{"a":' * 511 + b'}' * 511)

# 039 512 levels of nested objects -> exactly 1024 tokens fill the token pool and succeed, dump recurses to deepest level (512 levels)
#    Closer to the ASAN stack limit than the existing 025 (500 levels) and parses successfully
w("seed_refine_039_deep_obj_512.bin", b'{"a":' * 512 + b'}' * 512)

# 040 513 levels of nested objects -> 1026 tokens, when allocating the 1025th token toknext=1024>=1024
#    -> JSMN_ERROR_NOMEM (object-form NOMEM boundary; existing 027 is array-form)
w("seed_refine_040_deep_obj_513_nomem.bin", b'{"a":' * 513 + b'}' * 513)

# 041 1023-element array containing nested objects, exactly 1024 tokens succeed:
#     1019 primitives(1) + OBJ{ + STRING"a" + ARRAY[ + PRIM(1) = 1023
#     internal tokens, plus the outer ARRAY = 1024. dump traverses everything and includes object subtrees,
#     Cover nested object combinations beyond the existing 026 (pure digits)
w("seed_refine_041_arr_1023_nested_obj.bin",
  b'[' + b'1,' * 1019 + b'{"a":[1]}]')

# 042 array wrapping 511 levels of objects -> 1 outer ARRAY + 1022 = 1023 tokens succeed;
#     dump first goes through the ARRAY branch then recurses 511 levels of OBJ, combining deep recursion with multiple container types
w("seed_refine_042_arr_wrap_deep_obj.bin",
  b'[' + b'{"a":' * 511 + b'}' * 511 + b']')

print("OK: generated 12 refined seeds (seed_refine_031..042)")
