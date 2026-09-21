#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""Exact reproduction of crash family + system variants (fixed version: close=key_count byte-for-byte identical to crash file)"""
import os
SEED_DIR = os.path.dirname(os.path.abspath(__file__))

def jsmn_count(js: bytes) -> int:
    n = 0; i = 0; L = len(js)
    while i < L and js[i] != 0:
        c = js[i]
        if c in (0x7B, 0x5B): n += 1; i += 1
        elif c in (0x7D, 0x5D): i += 1
        elif c == 0x22:
            n += 1; i += 1
            while i < L and js[i] != 0:
                if js[i] == 0x5C:
                    i += 1
                    if i >= L: break
                    if js[i] == 0x75:
                        i += 1
                        for _ in range(4):
                            if i < L and js[i] != 0: i += 1
                    else: i += 1
                elif js[i] == 0x22: i += 1; break
                else: i += 1
        elif c in (0x20, 0x09, 0x0D, 0x0A, 0x3A, 0x2C): i += 1
        else:
            n += 1
            while i < L and js[i] != 0 and js[i] not in (
                    0x20, 0x09, 0x0D, 0x0A, 0x2C, 0x3A, 0x5D, 0x7D): i += 1
    return n

def crash_seed(d_pos, key_count=511, d_char=b'd', leaf=b'{}', close=None):
    if close is None:
        close = key_count
    base = b'{"a":   '
    d_layer = b'{"a"' + d_char + b'   '
    return base * d_pos + d_layer + base * (key_count - 1 - d_pos) + leaf + b'}' * close

def write(name, data, desc):
    with open(os.path.join(SEED_DIR, name), 'wb') as f:
        f.write(data)
    print(f"{name:<42} {len(data):>6} {jsmn_count(data):>5}  {desc}")

write("seed_049_crash_exact.bin", crash_seed(d_pos=410),
      "Precise crash replica: 410 levels +{\"a\"d(colon→d)+100 levels+{}+511} = 4601B 1024 tokens triggers dump out-of-bounds")
write("seed_050_crash_d_first.bin", crash_seed(d_pos=0),
      "Crash variant: d mutation on the outermost layer, newly discovered crash triggers (independent of mutation position)")
write("seed_051_crash_d_last.bin", crash_seed(d_pos=510),
      "Crash family boundary: d mutation on the innermost layer (adjacent to {}), control group that does not trigger the crash")
write("seed_052_crash_x.bin", crash_seed(d_pos=300, d_char=b'x'),
      "Crash variant: mutation byte uses x, newly discovered crash triggers (any bare value as extra token)")
write("seed_053_crash_arr_leaf.bin", crash_seed(d_pos=400, key_count=510, leaf=b'[0]', close=510),
      "Array leaf variant: innermost layer [0] replaces {}, 1023 tokens succeeds, dump takes the ARRAY leaf path")
write("seed_054_crash_510key.bin", crash_seed(d_pos=400, key_count=510, leaf=b'{}', close=510),
      "Crash control safety variant: 510 levels of key with 1022 tokens succeeds, compared against the 1024 crash variant")
write("seed_055_crash_512key_nomem.bin", crash_seed(d_pos=400, key_count=512, leaf=b'{}', close=512),
      "Crash control NOMEM variant: 512 levels of key, 1026 tokens -> NOMEM, dump not executed")
print("Crash-family seed generation complete")
