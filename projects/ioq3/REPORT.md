# ioquake3

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-119
**Upstream report**: filed upstream (issue numbers are listed in Section 8 of the top-level README)
**Evidence type**: -

---

## Finding 1: Heap-buffer-overflow read in Huff_Decompress: unchecked bit read in get_bit() during the adaptive-Huffman tree walk (CWE-119)

- **Severity**: medium
- **CWE**: CWE-119
- **Location**: `code/qcommon/huffman.c:73 get_bit <- huffman.c:268 Huff_Receive <- huffman.c:379 Huff_Decompress <- harness.c:88 LLVMFuzzerTestOneInput`

**Root cause.** Huff_Decompress() clamps the attacker-supplied 16-bit output length to mbuf->maxsize - offset instead of to size = mbuf->cursize - offset, and its only input bound is the per-symbol check at huffman.c:375 `if ((bloc >> 3) > size)`. The bit reader get_bit() (huffman.c:73) never bounds `bloc`, so a single Huff_Receive() tree walk started with bloc>>3 == size reads fin[size] and then fin[size+1], one byte past the 16385-byte engine receive buffer (byte bufData[MAX_MSGLEN + 1]). The NYT escape loop at huffman.c:382-384 performs eight further unchecked get_bit() calls with the same root cause.

---
