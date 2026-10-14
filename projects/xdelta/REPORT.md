# Xdelta3

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-469 / CWE-758
**Upstream report**: (withheld)
**Evidence type**: UndefinedBehaviorSanitizer

---

## Finding 1: xd3_decode_section: NULL pointer arithmetic on a zero-length VCDIFF section (undefined behavior; UBSan pointer-overflow)

- **Severity**: low
- **CWE**: CWE-469 / CWE-758
- **Location**: `xdelta3/xdelta3-decode.h:225:35 in xd3_decode_section`

**Root cause.** xd3_decode_section() copies a VCDIFF section (DATA/INST/ADDR) out of the untrusted delta stream into section->buf while section->pos < section->size, and on completion unconditionally executes section->buf_max = section->buf + section->size; (xdelta3-decode.h:225). When the delta declares a window section of length zero, section->size == 0, so the copy-loop body never runs and section->buf keeps its zero-initialised value NULL. NULL + 0 is technically undefined behavior under C11 6.5.6p8 and UBSan pointer-overflow reports 'applying zero offset to null pointer'. The sections live inside the xd3_stream, which xd3_decode_memory memset()s to zero before decoding, so buf/pos/size all start at 0; only the untrusted section length decides whether the loop ever runs. Because the section is empty the resulting NULL is never dereferenced.

**Impact.** No memory corruption and no information leak in a normal (non-sanitized) build: the computed pointer is NULL, the section is empty, and buf_max is only ever compared against buf (NULL == NULL -> 'section exhausted', the correct result). Full sweep confirmed 0 ASAN/LSan/MSan/TSan findings over all 16 artifacts and the full seed/corpus. Security-relevant impact is therefore limited to hardening / UB-conformance: (1) any build that enables the UBSan pointer-overflow check with -fno-sanitize-recover=all turns a 30-43 byte attacker-controlled delta into a hard process abort (SIGILL, exit 1) -> remote Denial-of-Service against an xdelta3-based delta-decoding service/daemon compiled that way; (2) ongoing reliance on undefined pointer arithmetic is a UB-contract risk if a future compiler exploits the assumption that the operand was a valid object.

**Remediation.** Do not form the out-of-object pointer when the section is empty. Replace line 225 (section->buf_max = section->buf + section->size;) with a guarded form such as section->buf_max = (section->size == 0) ? section->buf : section->buf + section->size;  or always set section->buf to a valid non-NULL sentinel even for zero-length sections (keep section->buf = stream->next_in; in the zero-size case). Equivalently, initialise the desect buffers to a non-NULL base pointer at stream reset so that buf + 0 is well-defined. Upstream xdelta3 already disables the UBSan pointer-overflow check in its OSS-Fuzz build for exactly this reason; fixing the expression removes the need for that workaround and prevents the -fno-sanitize=pointer-overflow exclusion from masking a future genuine non-zero-offset NULL bug.

**Exploitation.** ATTACKER CONTROL AND REACH: an attacker who supplies the VCDIFF delta bytes to any xdelta3 decode path -- xd3_decode_memory(), the xdelta3 CLI (xdelta3 -d -s source target delta), libxd3, or an embedding application -- fully controls the window header and therefore the declared length of each DATA/INST/ADDR section. Setting a section length to 0 reaches the vulnerable statement. CONCRETE STEPS: (1) call xd3_decode_memory(input=delta, source=..., output=..., flags=0) or run the CLI on a crafted delta; (2) inside the delta, encode a window (with or without VCD_SOURCE) whose section size is 0 so xd3_decode_sections -> xd3_decode_section is entered with section->size == 0; (3) the copy loop is skipped, line 225 evaluates NULL + 0, UBSan reports it, and with -fno-sanitize-recover=all the process traps (SIGILL). MINIMAL PoC: the 43-byte input in poc_hex (see trigger_paths / reproducer_command). HONEST IMPACT: this is NOT a memory-corruption primitive. The result is NULL and is never dereferenced because the section length is zero; a non-zero length would instead take the allocate/copy path (which either allocates a real buffer or returns XD3_INPUT), and a genuine non-zero-offset NULL store would be caught by ASAN as a null write -- none was observed. Hence no RCE, no out-of-bounds read/write, no info leak is obtainable from this bug. The realistic exploitation is Denial-of-Service only, and only against builds that enable the UBSan pointer-overflow check with trapping (hardened / CI / OSS-Fuzz-style builds): one tiny malformed delta aborts the decoder. In a normal release build (no UBSan) the bug has no security impact. It is reported because it is genuine undefined behavior in library code reachable from untrusted input.

---
