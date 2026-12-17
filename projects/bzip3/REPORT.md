# Bzip3

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-190
**Upstream report**: [#191](https://github.com/iczelia/bzip3/issues/191), [#192](https://github.com/iczelia/bzip3/issues/192)
**Evidence type**: UndefinedBehaviorSanitizer

---

## Finding 1: Signed integer overflow in the LZP length extender (lzp_decode_block, `len += *in`) on attacker-controlled compressed data

- **Severity**: medium
- **CWE**: CWE-190
- **Location**: `src/libbz3.c:220:25 in lzp_decode_block (static function defined at src/libbz3.c:200; inlined into lzp_decompress at src/libbz3.c:256)`

**Root cause.** lzp_decode_block() expands an LZP back-reference length with a variable-length extender: `while (1) { if (UNLIKELY(in == in_end)) return -1; len += *in; if (*in++ != 254) break; }` (src/libbz3.c:218-222). `len` is a signed 32-bit `s32` initialised to LZP_MIN_MATCH, and every byte of the attacker-supplied LZP stream that equals 0xFE adds another 254 to it with no upper-bound or saturation check. A stream containing roughly 8.4 million consecutive 0xFE bytes therefore drives `len` past INT_MAX, which is signed-integer overflow and undefined behaviour in C. The decoded LZP size (and hence `size_before_bwt`) is fully attacker-controlled: the block header fields (bwt_idx, model, lzp_size) are validated only against bz3_bound(state->block_size), so a 16 MiB block may legitimately declare an ~8.4 MB LZP stream that the arithmetic coder expands out of a few hundred compressed bytes.

**Impact.** Any application that decompresses untrusted bzip3 data (the bzip3/bunzip3 CLI, bz3cat, or any program linking libbz3 and calling bz3_decompress()) can be driven into undefined behaviour by a ~800-byte crafted file. Demonstrated impact: a deterministic process abort (SIGILL, exit 132) on any build compiled with UBSAN, and silent wrong-value propagation (a wrapped, bogus `len`) on builds without it -- i.e. denial of service plus decompression-integrity loss. The same `len` value is used to compute the copy end pointer `oe = out + len`, so a compiler that exploits the 'signed overflow cannot happen' assumption is entitled to eliminate the `if (oe > out_end) oe = out_end;` clamp and the `while (out < oe)` guard, which would turn the bug into an out-of-bounds write on the heap (memory corruption, potentially RCE in a long-lived decoder service). No such memory-safety violation was observed for this particular input -- the honest, demonstrated impact today is DoS + data corruption, with a credible path to heap corruption under different code generation/optimisation.

**Remediation.** Do not let an untrusted byte count accumulate without a bound. Compute the extended length in a wider unsigned type and saturate/clamp it before use, e.g.: `size_t len = LZP_MIN_MATCH; while (1) { if (UNLIKELY(in == in_end)) return -1; len += *in; if (*in++ != 254) break; if (len > (size_t)(out_end - outs)) { len = (size_t)(out_end - outs); break; } }` and keep the existing `if (UNLIKELY(oe > out_end)) oe = out_end;` clamp as defence in depth. Equivalently, reject any length-extender chain longer than the remaining output capacity. The same pattern must be applied to mrled() (see vuln-2). Add a regression test that decodes an LZP/mRLE stream consisting of a long run of 0xFE/0xFF bytes and assert that the decoder returns an error instead of trapping under UBSAN. Building the whole library with `-fsanitize=undefined -fno-sanitize-recover=all` in CI (as the fuzz target already does) is what surfaced this defect and should be kept.

**Exploitation.** ATTACKER-CONTROLLED INPUT: the entire byte stream handed to bz3_decompress() -- the 'BZ3v1' frame header, the per-block sizes, the block model byte and the compressed payload. No privileges or prior state are needed; the only precondition is that the victim decodes an attacker-supplied .bz3 file/stream (file upload, archive decompression service, mail gateway, bz3cat pipe, any library consumer).

CONCRETE EXPLOIT STEPS (the PoC in this report performs exactly these):
1. Build a BZ3v1 frame: 'BZ3v1' + u32 LE block_size = 0x01000000 (16 MiB) + u32 LE n_blocks = 1. 16 MiB is the largest block size that keeps the bz3_new() allocation modest, so the frame is accepted by any caller.
2. Emit one block: u32 LE compressed_size = 774, u32 LE orig_size = 4096, then the block body.
3. Block body header (9 bytes): crc32 = 0, bwt_idx = 12, model = 0x02 (bit 1 set -> LZP stage enabled), followed by the u32 LE lzp_size = 8460007. All of these pass the library's own validation (bwt_idx <= size_before_bwt; lzp_size <= bz3_bound(16 MiB)).
4. Append a BCM/arithmetic-coded payload of 774-13 = 761 bytes that decodes to an 8460007-byte buffer whose post-BWT-inversion content is (almost) entirely 0xFE bytes. Because BWT+BCM compress long runs to almost nothing, ~761 bytes are sufficient to materialise an 8.4 MB run of 0xFE.
5. Call bz3_decompress(frame, out, 795, &out_size). The chain is bz3_decompress (src/libbz3.c:981) -> bz3_decode_block (src/libbz3.c:769) -> lzp_decompress (src/libbz3.c:256) -> lzp_decode_block (src/libbz3.c:218-222). The extender loop adds 254 per 0xFE byte; after ~8.45 million bytes `len` = 2147483426 and the next `len += *in` overflows INT_MAX.

MINIMAL EXPLOIT CODE / PoC: the 795-byte file embedded in this report (trigger_paths[0].poc / poc_hex, sha256 d9ab3869e7a97078ba05f77607699589128efac16d5bca57983ea198cbed5972). A one-liner attacker delivery is simply: write those bytes to poc.bz3 and have the victim run `bzip3 -d poc.bz3` (or feed it to any libbz3 consumer). No scripting, no multi-stage payload -- a single static file triggers it.

ESCALATION TO MEMORY CORRUPTION (why this is more than a crash): `len` is used directly as a copy length:
    const u8 * ref = outs + val;      /* val comes from the attacker-seeded LZP dictionary */
    const u8 * oe  = out + len;       /* len is the overflowed value */
    if (UNLIKELY(oe > out_end)) oe = out_end;   /* pointer arithmetic already UB if len wrapped */
    while (out < oe) *out++ = *ref++;
Because signed overflow is UB, the compiler may legally assume `len` never wraps and therefore that `oe > out_end` is unreachable, deleting the clamp; `out` then walks past the swap buffer. An attacker who can reach that code generation gets a heap out-of-bounds write whose contents (`*ref++`) and length are both input-influenced -- a classic heap-corruption primitive that in a network-facing decoder (e.g. a service that accepts .bz3 uploads and keeps the process alive) is a plausible RCE foothold.

HONEST LIMITATION: with the compiler/optimisation actually used for the shipped artifact (-O1, and with UBSAN trap instrumentation present) the wrapped `len` is negative, `oe < out`, and both the clamp and the copy loop degenerate harmlessly -- the recoverable ASAN+UBSAN rebuild reports NO AddressSanitizer memory error for this input, only the UBSAN overflow. So the guaranteed, reproducible impact is denial of service (SIGILL/abort) and decompression-integrity loss; the heap-corruption/RCE outcome is a genuine consequence of the undefined behaviour but is not demonstrated by this input on this build. It should not be dismissed: UB in a decoder for untrusted data is exactly the class of defect that becomes exploitable on the next compiler upgrade or at -O2/-O3.

---

## Finding 2: Signed integer overflow in the mRLE run-length extender (mrled, `run += 255`) on attacker-controlled compressed data

- **Severity**: medium
- **CWE**: CWE-190
- **Location**: `src/libbz3.c:320:69 in mrled (static function defined at src/libbz3.c:303)`

**Root cause.** mrled() decodes the mRLE stage with a run-length extender that accumulates 255 per 0xFF byte: `for (run = 0; ip < maxin && (pc = in[ip++]) == 255; run += 255) ; run += pc + 1;` (src/libbz3.c:320-322). `run` is a signed 32-bit `s32`, and the number of consecutive 0xFF bytes is entirely attacker-controlled (the mRLE stream is produced by the arithmetic decoder + libsais_unbwt from the compressed block body, and the block only has to declare `model & 4` with an rle_size that passes bz3_bound(state->block_size)). A run of ~8.4 million 0xFF bytes makes `run += 255` exceed INT_MAX -- signed-integer overflow, undefined behaviour. Note that `run` directly drives the write loop `for (; run > 0 && op < outlen; --run) out[op++] = c;`, so an incorrectly optimised value controls how much of the output buffer is filled.

**Impact.** Same exposure as vuln-1 and reachable from the same single entry point: any consumer of untrusted bzip3 data aborts deterministically (SIGILL, exit 132) when built with UBSAN, and on a non-UBSAN build silently computes a wrapped run length that corrupts the decompressed output (the function returns `op != outlen`, so the frame is normally rejected afterwards, but the UB has already executed). The write loop is bounded by `op < outlen`, so no out-of-bounds write was observed for this input; however, because the loop bound depends on a value whose computation is undefined, a compiler that assumes `run` cannot overflow is free to transform the loop (e.g. into a bulk memset-style fill) in ways that can escape the `op < outlen` guard. Demonstrated impact: denial of service + decompression-integrity loss; potential memory corruption is a real but undemonstrated escalation.

**Remediation.** Bound the run-length accumulation the same way as vuln-1: accumulate into a wider unsigned type and clamp to the remaining output space, e.g. `size_t run = 0; for (; ip < maxin && in[ip] == 255; ip++) { run += 255; if (run >= (size_t)(outlen - op)) { run = (size_t)(outlen - op); break; } }` then add the final `pc + 1` with a saturating add. Also initialise `pc` on every iteration (it is currently carried across loop iterations, so a trailing 0xFF chain can use a stale value). Add a regression test that decodes an mRLE stream of a long 0xFF run and asserts a clean error return under UBSAN.

**Exploitation.** ATTACKER-CONTROLLED INPUT: the whole bz3_decompress() byte stream. Same trust model as vuln-1 -- the victim must decode attacker-supplied bzip3 data.

CONCRETE EXPLOIT STEPS (exactly what the embedded PoC does):
1. BZ3v1 frame: 'BZ3v1' + u32 LE block_size = 0x01000000 (16 MiB) + u32 LE n_blocks = 1.
2. One block: u32 LE compressed_size = 826, u32 LE orig_size = 4096, then the body.
3. Block body header: crc32 = 0, bwt_idx = 34, model = 0x04 (bit 2 set -> mRLE stage enabled), then u32 LE rle_size = 8430034. This passes every header check in bz3_decode_block().
4. Append 826-13 = 813 bytes of arithmetic-coded payload. After BCM decode + libsais_unbwt the mRLE input stream is an ~8.43 MB run of 0xFF bytes; the first 32 bytes seed mrled()'s 256-entry bit table so that the repeat byte is taken from the RLE path.
5. bz3_decompress() -> bz3_decode_block (src/libbz3.c:786) -> mrled (src/libbz3.c:320). The extender loop adds 255 per 0xFF byte; at 2147483520 the next `run += 255` overflows INT_MAX.

MINIMAL EXPLOIT CODE / PoC: the 847-byte file embedded in this report (trigger_paths[0].poc / poc_hex, sha256 e12dbdd85c0fbefe7ad74e006222f18be1e2ff6fbdcb3f1c1d749760ae82c541). Delivery: write it to poc.bz3 and have the victim decompress it (`bzip3 -d poc.bz3`, `bz3cat`, or any libbz3 consumer).

WHY IT IS WORTH REPORTING: `run` is the loop counter of the output-fill loop
    for (; run > 0 && op < outlen; --run) out[op++] = c;
The only thing preventing an over-long fill is the `op < outlen` test. With `run` computed through signed overflow the value is undefined, and a compiler permitted to assume no overflow may rewrite this loop in ways that no longer honour the guard; the fill byte `c` and the run length both come from attacker data, so the outcome would be an attacker-shaped heap overwrite of the block output buffer. In a daemon that decodes untrusted archives and stays alive, that is a realistic memory-corruption/RCE path.

HONEST LIMITATION: on the shipped -O1 UBSAN-trap build the demonstrated effect is a deterministic SIGILL (exit 132); the recoverable ASAN+UBSAN rebuild prints only the UBSAN message and NO AddressSanitizer memory error, and bz3_decompress returns rc=-3 afterwards. So today the concrete impact is denial of service and decompression-integrity loss, with memory corruption as the credible (but unproven) escalation.

---
