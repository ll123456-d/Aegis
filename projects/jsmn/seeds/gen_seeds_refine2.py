#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
<system> jsmn seed_refine2 generation script (feedback suggestion ③: large buffer seed >4KB)

Based on coverage_feedback.json suggestion ③ "large buffer seeds: >4KB extremely long nesting/extremely long numbers,
trigger jsmn deep boundaries and dump recursion pressure".

Key constraints (from seed_plan.json dispatch chain):
  - The harness fixes toks[1024]; when token count >= 1024, jsmn_parse returns NOMEM,
    If r<0 then dump is not executed. Therefore a seed with >4KB and "success + dump executed" must:
      A) Shallow large token: overlong primitive / overlong string / long \uXXXX sequence
      B) Shallow many tokens: hundreds of long string elements, total tokens still <1024
      C) Deep nesting + inter-level whitespace padding: tokens <=1024 but byte volume >4KB
  - dump recursion, on successful parse, iterates over all p.toknext tokens,
    %.*s is printed with precision t->end - t->start; long tokens trigger large-precision output.

File: seeds/gen_seeds_refine2.py
artifacts: seed_refine_043.bin .. seed_refine_055.bin (13 total)
"""
import os

OUT = os.path.dirname(os.path.abspath(__file__))

def write(name, data):
    path = os.path.join(OUT, name)
    with open(path, "wb") as f:
        f.write(data)
    print(f"{name:48s} {len(data):6d} bytes")

# ---------- A. Oversized primitive (success, dump %.*s high-precision printing) ----------

# 043: single 8000-digit numeric primitive inside array
# jsmn_parse_primitive loops byte-by-byte over 8000 '1' characters, stops at ']'; token start/end span is 8000
write("seed_refine_043_huge_number.bin", b"[" + b"1" * 8000 + b"]")

# 044: 8KB exponential-form number (mixed e+/digits/decimal point), primitive long loop + boundary character diversity
# Content "1.5e+999999...", verifying the start/end offsets of the exponent digit token and the long-precision dump printing
write("seed_refine_044_huge_exp.bin", b"[" + b"1.5e+" + b"9" * 8000 + b"]")

# 045: 8KB negative decimal \"-3.14159...\", primitive contains '-' '.' and a long digit sequence, dump prints negative precision boundary
write("seed_refine_045_huge_float.bin", b"[" + b"-3." + b"14159" * 1600 + b"]")

# ---------- B. Extremely long string (success, single STRING token, jsmn_parse_string long loop) ----------

# 046: 8000-byte ordinary string content (mixed alphanumeric)
write("seed_refine_046_huge_string.bin", b'["' + b"abcdefghij0123456789" * 400 + b'"]')

# 047: lots of \n \t escapes inside an 8KB string (one escape sequence every 4 bytes)
# Repeatedly hits the '\\' escape switch branch of jsmn_parse_string, processing escapes one by one in a long loop
esc_body = (b"aaaa\\nbbbb\\tcccc\\r" * 500)
write("seed_refine_047_long_escapes.bin", b'["' + esc_body + b'"]')

# 048: large number of valid \uXXXX (about 1200 groups >4KB), repeatedly hits the 4-hex loop branch
uni_body = b"".join(b"\\u%04x" % (0x4E00 + (i % 0x100)) for i in range(1200))
write("seed_refine_048_long_unicode.bin", b'["' + uni_body + b'"]')

# ---------- C. Shallow large token count (success, dump full traversal) ----------

# 049: array containing 800 6-byte string elements => 801 tokens <1024 succeed, total length >4KB
# dump traverses all 800 STRINGs, covering recursive accumulation and printing of long arrays
els = ",".join('"aaaaaa"' for _ in range(800))
write("seed_refine_049_big_arr_longstr.bin", b"[" + els.encode() + b"]")

# 050: object containing 400 long key-value pairs => 1 + 800 = 801 tokens succeed
# dump OBJ branch triggers double recursion for each pair with key->size>0; covers more large-scale OBJ path traversal than 049
kvs = ",".join('"key%03d":"val%03d_%s"' % (i, i, "z" * 12) for i in range(400))
write("seed_refine_050_big_obj_kv.bin", b"{" + kvs.encode() + b"}")

# ---------- D. Large-scale dump OOB malformed (missing comma + duplicate colon overlaid on 400 KV pairs) ----------

# 051: large object with 400 KV pairs, with missing comma + duplicate colon inserted in the middle, breaking the toksuper state machine
# Inflates the outer OBJ size, so dump goes out-of-bounds on t+1+j / underflows count-j at the scale of traversing ~800 tokens
parts = []
for i in range(400):
    parts.append('"k%03d":"v%03d"' % (i, i))
# After 200 pairs, insert malformed data: missing comma + duplicate colon (constructing "k200":"v200" "k201"::"v201")
mal = '"k200":"v200" "k201"::"v201"'
parts[200] = mal
# Missing comma causes the following 200 key pairs to all be counted into the previous token's subtree, OBJ size severely mismatches the real subtree
kvs2 = ",".join(parts)
write("seed_refine_051_big_obj_malformed.bin", b"{" + kvs2.encode() + b"}")

# ---------- E. Deep nesting success form (inter-layer whitespace padding so byte count >4KB and token<=1024) ----------

# 052: 1024 levels of nested empty arrays, each level '[' followed by 4 spaces => 5 bytes/level * 1024 = 5120 bytes
# 1024 ARRAY tokens succeed right at the tier just before NOMEM; dump recurses 1024 levels deep (the deepest ARRAY branch)
deep_arr = b"    ".join(b"[" for _ in range(1024)) + b"    " * 0
# Construct: each '[' followed by 4 spaces, finally pad with 1024 ']'
arr_spaced = b"".join(b"[    " for _ in range(1024)) + b"]" * 1024
write("seed_refine_052_deep_arr_spaced.bin", arr_spaced)

# 053: 511 levels of nested objects {\"a\":{...}} with whitespace padding between each level => 1022 tokens succeed, byte count >4KB
# dump recurses 511 levels of OBJ, each level triggers the key->size>0 branch; whitespace between levels makes total length >4KB
obj_spaced = b"{\"a\":   " * 511 + b"{}" + b"}" * 511
write("seed_refine_053_deep_obj_spaced.bin", obj_spaced)

# ---------- F. Mixed large structure ----------

# 054: array with 300 numbers + 300 strings + 100 nested objects mixed, about 901 tokens succeed, >4KB
# dump sequentially walks ARRAY/PRIMITIVE/STRING/OBJ branches in a large-scale mixed traversal
mixed = []
for i in range(300):
    mixed.append(str(i))
for i in range(300):
    mixed.append('"s%d_%s"' % (i, "x" * 20))
for i in range(100):
    mixed.append('{"n":%d}' % i)
write("seed_refine_054_big_mixed.bin", b"[" + ",".join(mixed).encode() + b"]")

# 055: deeply nested array triggers NOMEM (>1024 tokens) followed by 4KB of trailing data
# parse returns early at NOMEM with r<0, dump is not executed; covers the "token pool exhausted mid-parse" edge case
# + long tail of unconsumed behavior. Also >4KB satisfies the large buffer recommendation.
nomem_tail = b"[" * 1100 + b"1" * 4000 + b"]" * 1100
write("seed_refine_055_nomem_deep_tail.bin", nomem_tail)

print("\nGeneration complete: 13 seeds seed_refine_043..055")
