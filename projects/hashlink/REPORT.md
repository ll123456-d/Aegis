# HashLink

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-476, CWE-758
**Upstream report**: [#996](https://github.com/HaxeFoundation/hashlink/issues/996)
**Evidence type**: UndefinedBehaviorSanitizer

---

## Finding 1: UBSAN: NULL pointer passed to memcpy() in hl_read_bytes() when hl_read_strings() parses a zero-length string section

- **Severity**: low
- **CWE**: CWE-476
- **Location**: `src/code.c:66 in hl_read_bytes (the memcpy call), reached from src/code.c:366 in hl_read_strings <- src/code.c:466 in hl_code_read`

**Root cause.** hl_read_strings() (src/code.c:357) first reads the string-blob length with `int size = hl_read_i32(r)` and allocates the blob with `char *sbase = hl_malloc(&c->alloc, sizeof(char) * size)`. When the attacker sets that length to 0, hl_malloc() returns NULL, because hl_malloc() (src/gc.c:1260) begins with `if( !size ) return NULL;`. hl_read_strings() then unconditionally calls `hl_read_bytes(r, sdata /* == NULL */, size /* == 0 */)` (src/code.c:366). hl_read_bytes() performs `memcpy(data, r->b + r->pos, size)` (src/code.c:66) with data == NULL and size == 0. memcpy's pointer parameters are declared `__nonnull`, so passing NULL is undefined behavior regardless of the zero length; UBSAN flags it and, because the build uses -fsanitize-trap=undefined, the process aborts with SIGILL. The zero-length read should have been short-circuited before calling memcpy.

**Impact.** Deterministic denial of service: any application that hands attacker-supplied bytes to hl_code_read() (the `hl` CLI loading a .hl file, or any server/library that loads Haxe bytecode) is aborted as soon as it parses a bytecode blob whose string-section length is 0. In the shipped sanitizer/fortified build this is an immediate SIGILL/abort (shell exit 132); a hardened libc can likewise trip a fortify abort. There is no memory corruption, no out-of-bounds access and no information disclosure: glibc's memcpy does not dereference either pointer when the length is 0, so a plain release build without UB instrumentation does not crash. Practical severity is therefore low (code defect plus availability impact in instrumented builds), not memory corruption.

**Remediation.** Do not call memcpy when the length is zero, and never hand a possibly-NULL buffer to a nonnull routine. Minimal fix in src/code.c: either guard the call in hl_read_strings() (`if( size > 0 ) hl_read_bytes(r, sdata, size);`), or make hl_read_bytes() itself a no-op for zero length (`if( size == 0 ) return;` right after the negative-size check, before the bounds check and memcpy). hl_read_strings() should additionally treat a 0-byte string blob as a hard parse error when nstrings > 0. Documenting that `hl_malloc(...,0)` returns NULL and must never reach memcpy() with a defensive assert (`assert(data != NULL || size == 0)`) eliminates the whole class.

**Exploitation.** ATTACKER CONTROL: the attacker fully controls the raw bytes fed to hl_code_read() -- for the `hl` CLI that is a .hl file, for a service it is any uploaded or streamed bytecode buffer. The trigger is a 26-byte input: the 'HLB' magic, version 6, a flags/count header that decodes to c->nstrings == 0, and a zero-length string section.
WHY IT FIRES: hl_read_strings(r, 0, ...) reads size = hl_read_i32() == 0, hl_malloc(&c->alloc, 0) returns NULL (src/gc.c:1260 `if(!size) return NULL;`), and hl_read_bytes() then executes memcpy(NULL, src, 0).
EXPLOIT STEPS (concrete):
  1. Build the payload: echo 484c4206c5c10000000000000000000000000000000000000000 | xxd -r -p > poc.bin (26 bytes: 48 4c 42 06 c5 c1 followed by 20 zero bytes).
  2. ./hl_code_read_fuzzer poc.bin  -> process dies with SIGILL, shell exit code 132.
  3. Against a real target, deliver poc.bin to whatever endpoint performs hl_code_read() on untrusted data; the target process aborts.
PRACTICAL IMPACT / HONESTY: this is a remotely triggerable DoS (process abort) in any sanitizer or fortified build, and a latent C-standard UB defect in every build. It is NOT exploitable for code execution or memory corruption: glibc memcpy with n == 0 touches nothing, and the NULL destination is never dereferenced. There is no controllable write, no length confusion, and no pointer that survives the call. An attacker who wants to crash a HashLink-based service (or its subprocess that handles untrusted bytecode) can do so reliably and cheaply with this 26-byte input; nothing beyond availability is achievable from this bug alone.

---

## Finding 2: UBSAN: signed left-shift overflow in hl_read_i32() when decoding a .hl 32-bit integer whose high byte is >= 0x80

- **Severity**: low
- **CWE**: CWE-758
- **Location**: `src/code.c:86 in hl_read_i32, reached from src/code.c:460 in hl_code_read (c->ints[i] = hl_read_i32(r))`

**Root cause.** hl_read_i32() decodes a 32-bit integer byte by byte (src/code.c:83-87):
    a = r->b[r->pos++]; b = r->b[r->pos++]; c = r->b[r->pos++]; d = r->b[r->pos++];
    return a | (b<<8) | (c<<16) | (d<<24);
a..d are `unsigned char`, which are integer-promoted to *signed* int before the shift. When the most-significant input byte d is >= 0x80, `d<<24` sets the sign bit of a signed int and overflows the representable range of int -- undefined behavior per C11 6.5.7p4 (left shift of a value not representable in the result type). UBSAN's shift check flags it ("Shift exponent is too large for the type" in trap mode, or "left shift of 235 by 24 places cannot be represented in type 'int'" in a non-trap build) and the trap build aborts with SIGILL. hl_read_i32() is called for every entry of the ints table (src/code.c:460) and for several count/length fields, so the flaw sits in the parser core.

**Impact.** Two effects. (1) Availability: in the shipped -fsanitize-trap=undefined build the whole process is killed (SIGILL, exit 132) on essentially ANY valid .hl file that contains a 32-bit integer whose high byte is >= 0x80 -- which covers ordinary signed ints and many hashes/addresses, so this is far more reachable than a hand-crafted edge case. A service that parses attacker bytecode therefore aborts trivially. (2) Diagnostics: because trap-mode UBSAN stops the parse at this first (benign) UB, it masks the deeper, potentially memory-unsafe parser bugs the static analysis predicted (e.g. the count*sizeof(T) overflows at src/code.c:338/342 and the sizeof(int)*nassigns*3 overflow at src/code.c:510). On a normal x86_64 release build the emitted shift produces exactly the intended bit pattern, so the decoded value is correct and there is no memory-safety consequence.

**Remediation.** Assemble the value in an unsigned type so the shift can never overflow a signed int, then convert once: `return (int)((unsigned)a | ((unsigned)b<<8) | ((unsigned)c<<16) | ((unsigned)d<<24));` (or build it as a uint32_t / memcpy the four bytes out of r->b). The same pattern appears in the 4-byte form of hl_read_index() (`((b & 31) << 24) | ...`, src/code.c:101) and should be fixed identically. Adding a non-trap UBSAN build to CI catches future signed-shift regressions at build time rather than at parse time.

**Exploitation.** ATTACKER CONTROL: any four consecutive bytes sitting at an integer-decode position inside the .hl blob; the attacker only needs the fourth (most-significant) byte to be >= 0x80.
WHY IT FIRES: `d<<24` with d >= 0x80 shifts a 1 into the sign bit of a signed int -> signed overflow -> UB; in the trap build that is an immediate SIGILL.
EXPLOIT STEPS (concrete):
  1. Build the payload: echo 484c420600c100000000000000000000000000000000000000eb | xxd -r -p > poc.bin (26 bytes; the trailing 0xEB is the high byte that triggers the overflow, as proven by the message "left shift of 235 by 24 places").
  2. ./hl_code_read_fuzzer poc.bin  -> SIGILL, shell exit code 132.
  3. For a real target, any .hl file containing an int with a high byte >= 0x80 (i.e. a large or negative 32-bit constant) suffices; a remote attacker delivers that file to the endpoint performing hl_code_read().
PRACTICAL IMPACT / HONESTY: as with vuln-1 this is a denial-of-service / code-quality defect, not memory corruption. On x86_64 the shift yields the intended bit pattern, so no attacker-influenced bad value escapes and there is no path to code execution from this bug by itself. Its real danger is that (a) it aborts any hardened build that parses untrusted bytecode, and (b) it short-circuits sanitizer coverage, so the genuinely dangerous downstream parser overflows are never reached -- an attacker who knows a target runs a UBSAN-trap build can thereby mask a more severe bug. The fix should still be applied, because signed-shift UB may be miscompiled by an optimizer (a compiler is entitled to assume it never happens); on other targets or compilers that could yield a wrong decoded length or count and then a genuine out-of-bounds access.

---
