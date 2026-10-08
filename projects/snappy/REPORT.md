# Snappy 1.2.2

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-476
**Upstream report**: (withheld for double-blind review)
**Evidence type**: UndefinedBehaviorSanitizer

---

## Finding 1: snappy::Uncompress feeds a NULL output buffer to SnappyArrayWriter when ulength=0; AppendFromSelf computes op+len on a null pointer (UBSan: applying non-zero offset to null pointer)

- **Severity**: low
- **CWE**: CWE-476
- **Location**: `snappy.cc:2349 in SnappyArrayWriter::AppendFromSelf`

**Root cause.** snappy::Uncompress() (snappy.cc:2383) first parses the attacker-controlled varint uncompressed length ulength, then resizes the output std::string to ulength via STLStringResizeUninitialized. When ulength==0 the string is empty and string_as_array() (snappy-stubs-internal.h:527) returns NULL for an empty string; this NULL is then passed as the output buffer into RawUncompress/SnappyArrayWriter (base_=op_=op_limit_=NULL). When the decompression tag loop DecompressAllTags hits a COPY tag it calls AppendFromSelf (snappy.cc:2349), where `char* const op_end = op + len` performs non-zero-offset (len>0) pointer arithmetic on the NULL pointer op, triggering UBSan-reported undefined behavior. The actual write is blocked by the following `op_end > op_limit_` guard (returns false), so it never becomes memory corruption.

**Impact.** All actual memory writes are blocked by the SnappyArrayWriter guards, so there is no memory corruption, no info leak, and no RCE. Real impact: (1) the behavior violates the C++ standard (pointer arithmetic on a null pointer is undefined behavior), so compilers may optimize on that assumption and future builds can behave unpredictably; (2) in any process/CI running with UBSan halt_on_error (or -fno-sanitize-recover=undefined), a 3-byte attacker input reliably terminates the process (denial of service) — measured exit code 1. Any entry point that accepts attacker-controlled snappy-compressed data (network messages, uploaded files, DB blobs, cache payloads) is an attack surface.

**Remediation.** Preferred fix in snappy::Uncompress: handle ulength==0 explicitly — `if (ulength == 0) { uncompressed->clear(); return true; }` — and return an empty string without entering the decompression path. Alternatively ensure string_as_array never returns NULL (e.g. resize the string to max(ulength,1)). Defense-in-depth: reject NULL output buffers in RawUncompress/SnappyArrayWriter. Also consider running the fuzzer with UBSan halt_on_error so this class of UB is surfaced in CI.

**Exploitation.** The attacker fully controls the snappy-compressed stream. Build a stream that declares an uncompressed length of 0: varint header 0x00 followed by a COPY tag (e.g. 0x05 0x00 → COPY_1_BYTE_OFFSET, len=5; or 0x01 0xf0 → len=4; the fuzz logs also saw a len=64 variant). When the application calls snappy::Uncompress(): the output string is emptied, string_as_array returns NULL, SnappyArrayWriter is constructed with NULL base/op/op_limit, and the COPY branch of DecompressAllTags evaluates `op + len` in AppendFromSelf → UBSan reports undefined behavior.

Exploit steps:
1) Craft the 3-byte payload \x00\x05\x00 (hex 00 05 00).
2) Deliver it as a snappy-compressed block to the target entry point (network body / uploaded file / cache value).
3) The target calls snappy::Uncompress:
   - If the target runs with UBSan halt_on_error → the process dies immediately (measured exit 1); attacker gets stable DoS with a tiny payload;
   - On a release build (no UBSan) → returns false, decompression fails, writes are blocked by guards, nothing else happens.

Working PoC (driver command in reproducer_command):
    printf '\x00\x05\x00' > ul0_copy1.snappy
    UBSAN_OPTIONS=halt_on_error=1 ./snappy_decompress_fuzzer -runs=0 ul0_copy1.snappy; echo $?   # exit 1

Honest conclusion: not RCE and not memory corruption; the maximum realistic impact is denial of service on sanitizer(halt_on_error) deployments and unpredictable optimized behavior on non-sanitizer builds.

---

## Finding 2: snappy::Uncompress passes NULL as the first argument of std::memcpy in SnappyArrayWriter::Append when ulength=0, violating memcpy's nonnull contract (UBSan: null pointer passed to memcpy)

- **Severity**: low
- **CWE**: CWE-476
- **Location**: `snappy.cc:2325 in SnappyArrayWriter::Append`

**Root cause.** Same root cause as UB-01: Uncompress passes NULL as the output buffer into SnappyArrayWriter via string_as_array() (snappy-stubs-internal.h:527) when ulength==0. When the stream carries a LITERAL tag with insufficient data, DecompressAllTags (around snappy.cc:1720) enters the `while (avail < literal_length)` loop and calls `writer->Append(ip, 0, &op)` with avail=0; inside Append, `std::memcpy(op, ip, len)` (snappy.cc:2325) passes op==NULL as the first memcpy argument, violating the nonnull attribute declared in string.h, which UBSan reports as undefined behavior. Since len==0, memcpy does not actually touch memory, so there is no memory corruption.

**Impact.** Same as UB-01. memcpy has length 0 and does not touch memory — no corruption, no info leak, no RCE. Real impact: (1) it violates the C standard's requirement that memcpy pointer arguments be valid (UBSan reports it based on the nonnull attribute in string.h), so it is genuine UB; (2) under UBSan halt_on_error a 2-byte input reliably kills the process (DoS, measured exit 1).

**Remediation.** Same as UB-01. Fixing the ulength==0 empty-buffer path (Uncompress returns an empty string directly) removes both the 2325 and 2349 UB sites. Defense-in-depth: SnappyArrayWriter::Append can return false when op==NULL.

**Exploitation.** Trigger condition: the stream declares ulength=0 (varint 0x00) and carries a LITERAL tag with insufficient data. For example \x00\x00 (LITERAL len=1 but no data byte, avail=0) or \x00\x80 (LITERAL len=33 but no data). DecompressAllTags enters `while (avail < literal_length)` and calls Append(NULL, 0) with avail=0, triggering memcpy(NULL, ...) UB.

Exploit steps:
1) Craft the 2-byte payload \x00\x00 (hex 00 00).
2) Deliver it to a snappy decompression entry point.
3) Under UBSan halt_on_error → process terminates (exit 1) for stable DoS; on release → returns false with no impact.

PoC (driver command in reproducer_command):
    printf '\x00\x00' > ul0_literal1.snappy
    UBSAN_OPTIONS=halt_on_error=1 ./snappy_decompress_fuzzer -runs=0 ul0_literal1.snappy; echo $?   # exit 1

Honest conclusion: same as UB-01 — no RCE / memory corruption; the maximum realistic impact is DoS on sanitizer deployments plus UB optimization risk.

---
