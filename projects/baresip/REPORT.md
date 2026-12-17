# Baresip

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-130 (Improper Handling of Length Parameter Inconsistency) / CWE-20 (Improper Input Validation), CWE-787 (Out-of-bounds Write) / CWE-193 (Off-by-one Error)
**Upstream report**: [#3867](https://github.com/baresip/baresip/issues/3867)
**Evidence type**: AddressSanitizer, libre

---

## Finding 1: Off-by-one out-of-bounds write in sdp_fingerprint_decode() hex decoder (fingerprint digest buffer overflow)

- **Severity**: high
- **CWE**: CWE-787 (Out-of-bounds Write) / CWE-193 (Off-by-one Error)
- **Location**: `src/sdp.c:44 in sdp_fingerprint_decode (size guard at src/sdp.c:40)`

**Root cause.** sdp_fingerprint_decode() decodes the RFC 4572 a=fingerprint value with a hand-rolled hex loop `for (p = f.p; p < (f.p + f.l); p += 3) *md++ = ch_hex(p[0]) << 4 | ch_hex(p[1]);` (src/sdp.c:44). The loop advances by 3 bytes per iteration but writes one byte per iteration, so it performs ceil(f.l/3) writes.  The buffer-size guard one line above, `if (*sz < (f.l+1)/3) return EOVERFLOW;` (src/sdp.c:40), only requires floor((f.l+1)/3) bytes.  The two expressions disagree by exactly one whenever f.l % 3 == 1, and the regex that produces f, `"[^ ]+ [0-9A-F:]+"` (src/sdp.c:35), makes that trivially reachable because the character class [0-9A-F:] accepts a trailing ':' with no hex digit after it (e.g. the value "0:1:" yields f.l == 4 -> guard allows *sz == 1, loop writes 2 bytes).  The same off-by-one also makes the final iteration read p[1] one byte past the end of the regex match.

**Impact.** A one-byte heap (or stack, for the in-tree caller) out-of-bounds write with attacker-influenced content into a buffer that is normally followed by other live data.  The written byte is ch_hex(p[0])<<4 | ch_hex(p[1]) -- i.e. an arbitrary 8-bit value chosen by the remote peer's SDP attribute.  Reachable pre-authentication from the network: modules/dtls_srtp/dtls_srtp.c:130 passes the remote peer's a=fingerprint attribute straight into this public API (include/baresip.h:1711).  Consequences range from a crash (DoS) of the SIP endpoint to corruption of the adjacent stack variable, which is a realistic path to control-flow subversion in a process that terminates media and DTLS for the call.

**Remediation.** Make the guard and the loop agree.  Either size the guard with ceil semantics -- `if (*sz < (f.l + 2) / 3) return EOVERFLOW;` -- or, preferably, restructure the loop so it writes exactly the number of bytes the guard reserved, e.g.
    size_t n = (f.l + 2) / 3;
    if (*sz < n) return EOVERFLOW;
    for (p = f.p; p < (f.p + f.l); p += 3, md++)
        *md = (uint8_t)(ch_hex(p[0]) << 4 |
                        ((p + 1 < f.p + f.l) ? ch_hex(p[1]) : 0));
    *sz = n;
and set *sz to the same n that was checked.  Rejecting a trailing ':' (tightening the regex to `[^ ]+ [0-9A-F]{2}(:[0-9A-F]{2})*`) removes the ambiguous odd-length case entirely and additionally fixes the 1-byte over-read.

**Exploitation.** ATTACKER CONTROL: the entire attribute value.  The attribute text comes from the remote peer's SDP: modules/dtls_srtp/dtls_srtp.c:130 calls sdp_fingerprint_decode(sdp_media_session_rattr(media, sess, "fingerprint"), &hash, md_sdp, &sz_sdp) on the negotiated session, and the SDP body itself arrives in an inbound INVITE / 18x / 200 OK, i.e. before any authentication of the SIP peer.  The attacker therefore fully controls both the regex match length f.l and the two hex characters that become the overwritten byte.

PRACTICAL IMPACT: in the in-tree caller the destination buffer is a STACK array, `uint8_t md_sdp[32]; size_t sz_sdp = sizeof(md_sdp);` (modules/dtls_srtp/dtls_srtp.c:125), so the one-byte overflow lands on the stack frame of verify_fingerprint() and can clobber an adjacent local (or, with a compiler that lays locals out differently, a saved register spill).  With the shipped caller the digest size is fixed at 32, so the overflow is a single byte, and it is followed immediately by tls_peer_fingerprint()/memcmp() on the same buffer.  A single attacker-chosen byte written past a stack buffer is not by itself a reliable code-execution primitive; the honest impact assessment is therefore: (a) deterministic out-of-bounds write confirmed by ASAN, (b) reachable pre-authentication from the network, (c) realistic outcomes are memory corruption of an adjacent stack object, an ASAN-instrumented-build abort (DoS), or a crash in a hardened build, with full RCE requiring a favourable stack layout plus a second primitive.  In the fuzz harness the destination is a heap buffer sized exactly to the declared sz, which is why ASAN reports it as a heap-buffer-overflow and why the same defect is reported for several different sz values (1 and 16 in the artifacts here, 32 for the real caller).

EXPLOIT STEPS (realistic, network-facing):
  1. Establish a SIP dialog with the victim so that the DTLS-SRTP module runs: send an INVITE whose      SDP carries `a=fingerprint:sha-256 <value>`.  No credentials are needed for the fingerprint      attribute to be parsed.
  2. Choose <value> so that the hex/colon run has length f.l with f.l % 3 == 1 and the final byte      of the run is a ':' (no hex digit after it).  For the in-tree caller, which declares sz = 32,      use f.l = 97: (97+1)/3 == 32, so the guard passes with *sz == 32, and ceil(97/3) == 33 writes      are performed -- exactly one byte past md_sdp[32].
  3. Control the overflow byte by picking the hex characters at the end of the run: the 33rd write is      ch_hex(p[0])<<4 | ch_hex(p[1]) for p = f.p + 96, so the low nibble comes from the last matched      character and the high nibble from the one before it.
  4. The corrupted byte sits immediately after md_sdp[32] on the stack of verify_fingerprint(); with      a matching frame layout this is the byte that would be consumed as a return address / saved      register on function exit.

MINIMAL EXPLOIT POC (self-contained, no baresip required -- see reproducer_command for the full source): the single input line
  SHA-256 0:1:;:3:4:5:6:7:8:9:A:B:C:D:E:F
already overflows a 1-byte digest buffer, and the 97-character value
  SHA-256 0:0:0:0:0:...:0   (97 hex/colon characters, i.e. "0" followed by 48 x ":0")
overflows the 32-byte md_sdp[32] of the real DTLS-SRTP caller.  Both were executed and produced an AddressSanitizer heap-buffer-overflow in sdp_fingerprint_decode at src/sdp.c:44.

---

## Finding 2: mbuf position overshoot / invariant violation in sdp_decode_multipart() via embedded NUL in the multipart boundary (SIGTRAP DoS, logic bug in release builds)

- **Severity**: medium
- **CWE**: CWE-130 (Improper Handling of Length Parameter Inconsistency) / CWE-20 (Improper Input Validation)
- **Location**: `src/sdp.c:129 (mbuf_advance) rooted at src/sdp.c:116 (re_snprintf(bnd_str, sizeof(bnd_str), "--%r", &bnd))`

**Root cause.** sdp_decode_multipart() builds the MIME delimiter with `int bnd_slen = re_snprintf(bnd_str, sizeof(bnd_str), "--%r", &bnd);` (src/sdp.c:116).  re_snprintf() returns the number of RAW bytes written, so an embedded NUL inside the remote boundary token is counted.  Every later use of bnd_str goes through pl_strstr() -> str_len(), which stops at the first NUL.  The two lengths therefore disagree by exactly the number of NUL bytes in the boundary, and that inflated value is added straight to the mbuf position: `mbuf_advance(mb, s - (char *)mbuf_buf(mb) + bnd_slen);` (src/sdp.c:129).  There is no clamp against mb->size or mb->end anywhere on this write path, so mb->pos ends up greater than mb->end.  The boundary token comes from the remote Content-Type parameter (`re_regex(ctype_prm->p, ctype_prm->l, "boundary=[~]+", &bnd)`, src/sdp.c:112), and the SIP parser does not strip embedded NUL bytes from a header parameter, so the input is fully remote-controlled.

**Impact.** In the default libre configuration (include/re_mbuf.h defines MBUF_DEBUG 1, making MBUF_CHECK_POS an active RE_BREAKPOINT) the next mbuf operation on the corrupted mbuf traps: the baresip process aborts with SIGTRAP, giving a remote, pre-authentication denial of service.  In a -DRELEASE build the check is compiled out, mb->end never exceeds mb->size and pl_set_mbuf()/mbuf_get_left() clamps the negative left value to 0, so no out-of-bounds read occurs -- but the function then returns 0 ('success') after silently skipping the entire multipart body, and src/call.c:2615 treats that as 'SDP decoded', while src/call.c:1993 discards the return value with (void) and hands the repositioned mbuf to sdp_decode() unconditionally.  The result is incorrect session state (a call answered with no negotiated media) rather than memory corruption.  This is the exact code touched by the HEAD commit 2cbfd21 ('sdp: refactor sdp_decode_multipart handling and add test').

**Remediation.** Derive the advance from the same length pl_strstr() actually matched, i.e. use the NUL-terminated length of bnd_str instead of re_snprintf()'s raw byte count:
    size_t bnd_slen = str_len(bnd_str);
    if (bnd_slen < 2 || bnd_slen >= sizeof(bnd_str)) return EBADMSG;
    ...
    mbuf_advance(mb, s - (char *)mbuf_buf(mb) + bnd_slen);
and additionally validate the token right after the re_regex, e.g. reject a boundary that contains NUL or any non-printable byte:
    for (size_t i = 0; i < bnd.l; i++)
        if ((unsigned char)bnd.p[i] < 0x21 || (unsigned char)bnd.p[i] > 0x7e)
            return EBADMSG;
Defence in depth: add an explicit `if (mb->pos > mb->end) mb->pos = mb->end;` style clamp in decode_part_next() before writing mb->end (src/sdp.c:86), and make src/call.c:1993 stop discarding the sdp_decode_multipart() return value.

**Exploitation.** ATTACKER CONTROL: the `boundary=` parameter of the Content-Type header of a SIP body, plus the body itself.  src/call.c:1993 (SDP answer) and src/call.c:2615 (18x/183 progress) call sdp_decode_multipart(&msg->ctyp.params, msg->mb) whenever the message Content-Type is multipart/mixed, so the input arrives in an inbound INVITE / 18x / 200 OK before any authentication.

PRACTICAL IMPACT -- be precise about what is and is not achievable:
  * This is NOT a memory-corruption primitive.  mbuf_get_left() clamps (end - pos) to 0 when pos > end, pl_strstr() then returns NULL, the do/while loop breaks, and mb->end is never assigned a value greater than mb->size.  There is no out-of-bounds read and no out-of-bounds write.
  * It IS a remotely triggered abort in every build where libre's MBUF_DEBUG is left at its default of 1 (the header ships with `#define MBUF_DEBUG 1`): the mbuf operation that follows the overshoot hits MBUF_CHECK_POS, which executes RE_BREAKPOINT (`int $0x03`), raising SIGTRAP and killing the process.  That is a reliable pre-authentication DoS against a SIP endpoint, and it can be repeated per INVITE.
  * In a -DRELEASE build the same input degrades to a silent logic failure: the parser reports success while skipping the body, so a call can be answered with no negotiated SDP -- a state/integrity bug usable for call-setup manipulation.

EXPLOIT STEPS (DoS variant):
  1. Craft a SIP request with Content-Type: multipart/mixed;boundary=a\x00b (the boundary token      carries one embedded NUL byte, which the SIP header parser passes through unchanged).
  2. Give the message a body containing the ASCII prefix of the boundary, e.g. `--a` (the fuzzer's      minimal POC is the 8 bytes 61 00 62 0a 2d 2d 61 0a -- the first line is the boundary token      "a\0b", the rest is the body).
  3. re_snprintf writes "--a\0b" and returns 5, while pl_strstr matches only "--a" (str_len == 3).      The overshoot is 5 - 3 = 2, so mb->pos is advanced 2 bytes beyond where the match ended; measured      on the real function the mbuf ends up pos=5, end=4, size=5 (pos > end).
  4. The next mbuf access hits MBUF_CHECK_POS and the process aborts with SIGTRAP (exit 133).  Replay      the same INVITE to keep the endpoint down.

EXPLOIT POC (the fuzzer's minimal input, reproduced verbatim):
  printf 'a\x00b\n--a\n' > poc_mp.bin && ./sdp_decode_multipart_fuzzer poc_mp.bin
  -> Trace/breakpoint trap, exit 133
  Equivalent SIP-level POC:
    INVITE sip:victim@example.com SIP/2.0
    Content-Type: multipart/mixed;boundary=a\0b
    Content-Length: 6

    --a\0b
  An honest note on escalation: no path from this defect to code execution was found.  mb->pos > mb->end is self-healing (clamped to 0 remaining) and nothing downstream indexes with the inflated offset, so the security impact is DoS plus session-state manipulation, not RCE.

---
