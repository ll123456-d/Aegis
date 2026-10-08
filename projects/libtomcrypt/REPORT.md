# LibTomCrypt

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-125 (Out-of-bounds Read) / CWE-191 (Integer Underflow)
**Upstream report**: (withheld for double-blind review)
**Evidence type**: AddressSanitizer

---

## Finding 1: UTCTIME/GeneralizedTime length recomputation over-estimates the consumed size, underflowing inlen and causing heap OOB reads in der_decode_asn1_identifier and other sinks

- **Severity**: high
- **CWE**: CWE-125 (Out-of-bounds Read) / CWE-191 (Integer Underflow)
- **Location**: `src/pk/asn1/der/sequence/der_decode_sequence_flexi.c:385 (case 0x17 UTCTIME) / :408 (case 0x18 GeneralizedTime) -- root cause; observed sinks: src/pk/asn1/der/general/der_decode_asn1_identifier.c:74:17, src/pk/asn1/der/object_identifier/der_decode_object_identifier.c:61:23, src/pk/asn1/der/sequence/der_decode_sequence_flexi.c:449:14, src/pk/asn1/der/general/der_decode_asn1_length.c:29:15`

**Root cause.** When handling a UTCTIME (tag 0x17), s_der_decode_sequence_flexi first calls der_decode_utctime() with `len = *inlen` so that len becomes the number of bytes actually consumed, then immediately calls der_length_utctime() at line 385 which OVERWRITES len with the length of the canonicalized encoding (always 15 for the with-seconds Z form, 19 when a non-zero timezone offset is present). case 0x18 (GeneralizedTime) has the identical pattern at line 408. When the input uses a legal but shorter form -- UTCTIME without seconds, 'YYMMDDhhmmZ' (11 characters, 13 bytes of TLV) -- the recomputed len (15) exceeds the bytes really consumed (13), so `in += len; *inlen -= len;` at lines 510-511 moves the input pointer 2 bytes past the end of the buffer, while the unsigned long *inlen underflows from 13 minus 15 to 0xFFFFFFFFFFFFFFFE (~2^64) and the `while (*inlen)` at line 74 keeps looping. The next iteration calls der_decode_asn1_identifier() on the out-of-bounds pointer, whose line 74 `id->klass = (in[0] >> 6) & 0x3;` reads past the end of the allocation, producing the heap OOB read.

**Impact.** Any DER/BER byte stream supplied by an attacker (X.509 certificates, PKCS#1/PKCS#8 private keys, CMS/PKCS#7 structures, OpenSSH keys after PEM decoding, ...) that contains, at any nesting depth, a UTCTIME without seconds or a GeneralizedTime with a non-canonical length pushes the decoder out of bounds. The direct consequence is a crash (DoS -- immediate abort in ASAN builds; in non-ASAN builds the few out-of-bounds bytes usually do not fault, but the parse state is corrupted by garbage). More seriously, *inlen underflows to ~2^64, so the decoder believes an astronomically large number of bytes remain: the loop keeps XMALLOC-ing and XMEMCPY-ing out-of-bounds heap data into freshly allocated ltc_asn1_list nodes. That both causes massive allocation (memory-exhaustion DoS) and interprets bytes of adjacent heap objects as ASN.1 tags/lengths/content that are stored in the parse result, forming a heap-memory information-disclosure channel. Because the function is the common base of every upper-layer parser, the exposure covers all library entry points.

**Remediation.** Core fix: never overwrite the consumed length len with the result of der_length_utctime()/der_length_generalizedtime() -- they mean different things (canonical output length vs. input bytes consumed). Keep the consumed length and add underflow protection, e.g.:
  case 0x17: {
     unsigned long consumed, norm;
     consumed = *inlen;
     if ((err = der_decode_utctime(in, &consumed, l->data)) != CRYPT_OK) goto error;
     if ((err = der_length_utctime(l->data, &norm)) != CRYPT_OK) goto error;
     (void)norm;      /* if you want a canonicality check, compare norm against the real TLV length; never write it back into len */
     len = consumed;
     break;
  }
Apply the same treatment to case 0x18. In addition, guard the pointer advance so no path can wrap an unsigned length: `if (len > *inlen) { err = CRYPT_INVALID_PACKET; goto error; }` before `in += len; *inlen -= len;`. Audit all `*inlen -= ...` sites the same way. Verified by a logical fix: after removing the length overwrite at lines 385/408 and rebuilding, all 25 crashes disappeared (clean=25, still_crashing=0).

**Exploitation.** [What the attacker controls] Fully controllable: every path that hands untrusted bytes to libtomcrypt passes through der_decode_sequence_flexi -- validating a third-party X.509 chain, importing a user-uploaded PKCS#8/PKCS#1 or OpenSSH private key, parsing CMS/PKCS#7 signatures, or any code calling this public API directly. The attacker only has to place, at any nesting level, a tag=0x17 element with length 0x0B (the 'YYMMDDhhmmZ' form, 11 characters) or the 15-character 'YYMMDDhhmm+hhmm' form.

[Concrete exploit steps]
1. Build the minimal input: `17 0B 32 30 30 30 30 30 30 30 30 30 5A` (13 bytes: tag=UTCTIME, len=11, content "2000000000Z").
2. Embed it in a larger legitimate structure (the more realistic, the more likely the upper layer accepts it), e.g. inside a SEQUENCE: `30 0F 17 0B 32 30 30 30 30 30 30 30 30 30 5A`, or in the validity field of an X.509 certificate.
3. Trigger: after advancing by the 13 bytes actually consumed, the decoder advances again by the canonical length 15, stepping 2 bytes past the end of the buffer, and *inlen underflows to 0xFFFFFFFFFFFFFFFE.
4. Effect A (DoS): the next loop iteration calls der_decode_asn1_identifier() and reads out of bounds -- immediate SIGABRT under ASAN/hardened builds; in a non-ASAN production build the same crash occurs whenever the out-of-bounds address lands on an unmapped page (common when the input sits near a page boundary).
5. Effect B (info leak): after the underflow the decoder believes ~2^64 bytes remain. The out-of-bounds bytes are interpreted as new TLV headers, and every successfully parsed element has its content copied into ltc_asn1_list via XMALLOC+XMEMCPY (SIG-C shows `XMEMCPY(l->data, in, len)` with READ size 50 from a 76-byte input), i.e. adjacent heap objects are copied into the parse result. If the upper layer echoes, logs, or re-encodes those fields, heap memory is disclosed to the attacker.
6. Effect C (resource exhaustion): the continuing iteration keeps allocating nodes, yielding a memory-exhaustion DoS on a server.

[Exploit code / PoC] Python snippet that generates the POC files:
```python
import struct
def tlv(tag, body): return bytes([tag, len(body)]) + body
# UTCTIME without seconds: 'YYMMDDhhmmZ', 11 bytes really consumed but 13 canonical -> 2-byte over-estimate
poc = tlv(0x17, b"2000000000Z")
# wrapping in a SEQUENCE makes it more likely to pass upper-layer checks
wrapped = tlv(0x30, poc)
open("poc.bin","wb").write(poc)          # 13-byte minimal POC
open("poc_wrapped.bin","wb").write(wrapped)
```

[Honest assessment] This is an out-of-bounds READ; no out-of-bounds write was observed, so it is not a direct RCE. When the out-of-bounds bytes are reused as a length, the destination buffer is allocated with that same length, so no size mismatch write occurs. The realistic impact ranking is: denial of service (reliably reproducible crash) > heap info leak (requires the upper layer to echo/re-encode the field) > parse-state spoofing. Escalation to something worse would require an additional flaw in the caller (e.g. treating the parse result as trusted); no such chain was found in this verification.

---
