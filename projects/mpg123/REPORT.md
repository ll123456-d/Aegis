# mpg123 1.14.0

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-125
**Upstream report**: (withheld for double-blind review)
**Evidence type**: AddressSanitizer

---

## Finding 1: mpg123 III_i_stereo out-of-bounds read of global tables pow1_2/pow2_2 (unchecked is_p index)

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `src/libmpg123/layer3.c:1236 (short-block branch) / layer3.c:1311 (long-block branch) in III_i_stereo`

**Root cause.** In the joint-stereo decoder III_i_stereo (src/libmpg123/layer3.c:1167) the code indexes 16-element global tables (pow1_2[2][16]/pow2_2[2][16] etc., layer3.c:44) as tab1[is_p]/tab2[is_p]. is_p comes from a scalefac-decoded value: in the short-block branch (block_type==2) it is scalefac[sfb*3+lwin-mixed_block_flag] (layer3.c:1231, used at line 1236); in the long-block branch (block_type!=2) it is scalefac[sfb] (layer3.c:1305, used at line 1311). The comment claims is_p is 0-15, but there is no upper-bound check. When attacker-controlled MPEG input makes scalefac decode to is_p>15, the code reads 0-24 bytes past the 16-element table (ASAN reports the address in the redzone between pow1_2 and pow2_2). This build contains the CVE-2006-1655 fix (if(sfb>21) return; at layer3.c:1278/1299), but that only closes the write path; the is_p index itself is unvalidated -- a read-overflow variant of the same attack surface as CVE-2006-1655.

**Impact.** A remote attacker needs only a crafted MP3 file (MPEG layer3 frame with malicious scalefac) to deterministically trigger an AddressSanitizer global-buffer-overflow read and abort the process (DoS) during playback/decode. In a non-instrumented production build the OOB read does not always crash, but it can leak adjacent global data and, when is_p is large enough to cross into an unmapped page, cause SIGSEGV. Any user-space program embedding libmpg123 (media players, audio backends, web decoders) is exposed.

**Remediation.** Add an explicit range check on is_p in III_i_stereo and skip the sub-band when it is out of range, e.g. clamp `if(is_p > 15) is_p = 15;` or `if((unsigned)is_p >= 16) continue;` at both indexing sites (layer3.c:1231 for short-block and layer3.c:1305 for long-block). More robustly, clamp every scalefac-decoded value to [0,15] in the style used by III_dequantize_sample, and add the POC inputs from this report as regression tests.

**Exploitation.** Attacker-controlled surface: MPEG Layer III frames in an MP3 file (frame header plus side-info fields scalefac_compress/block_type and the scalefac data). Exploit steps: (1) craft a layer3 frame whose scalefac decodes is_p above 15 (AFL proved values that give an OOB offset of 0-24 bytes); (2) place the frame in an MP3/audio container; (3) when the victim decodes with libmpg123, get_next_frame -> decode_the_frame -> INT123_do_layer3 -> III_i_stereo performs the OOB read at layer3.c:1236/1311. Real impact: primarily a reliable DoS (ASAN builds abort; production builds SIGSEGV for very large is_p). The OOB read (READ of size 4, 0-24 bytes) pulls adjacent global decode-table bytes, which are only used as stereo scale factors (REAL_MUL_15), so the leak surface is limited and this is not a direct RCE (it is not a write overflow). It is the same attack surface as CVE-2006-1655 (III_i_stereo overflow); this build fixed the sfb>21 write path but not the is_p index. The 120-byte MPEG frame POC below is a complete exploit input: running `./mpg123_feed_fuzzer poc.bin` on an ASAN build reproduces the crash immediately (exit 134).

---

## Finding 2: mpg123 ID3v2 RVA2 frame de-unsync buffer lacks NUL terminator -> strlen heap OOB read

- **Severity**: medium
- **CWE**: CWE-125
- **Location**: `src/libmpg123/id3.c:764:19 in INT123_parse_new_id3（allocation point id3.c:723:38 malloc）`

**Root cause.** When INT123_parse_new_id3 (src/libmpg123/id3.c:527) parses an ID3v2 tag whose frame has the UNSYNC flag set, it allocates a de-unsync working buffer realdata = malloc(framesize) (id3.c:723) and copies bytes without appending a NUL terminator. For an RVA2 frame the code then executes pos += strlen((char*)realdata) + 1 (id3.c:764) to skip the identification string. When the frame payload is entirely non-zero (e.g. 64 bytes of 0x41 'A'), strlen finds no terminator and reads past the 64-byte malloc block (ASAN: READ of size 65, located 0 bytes after a 64-byte region). The non-de-unsync path points realdata at tagdata, which is protected by tagdata[length]=0, so only the UNSYNC path is affected.

**Impact.** An attacker crafts an audio file with an ID3v2 tag (RVA2 frame + UNSYNC flag + all-non-zero payload) that deterministically triggers an ASAN heap-buffer-overflow read in metadata parsing and aborts the process (DoS). In a non-instrumented build, strlen keeps scanning adjacent heap memory until it hits a zero byte, which can leak heap contents or fault on an unmapped page. The crash needs only ID3v2 header parsing, not actual audio decoding, so the attack surface is any player/decoder's automatic metadata path.

**Remediation.** NUL-terminate the de-unsync buffer: change malloc(framesize) at id3.c:723 to malloc(framesize+1) and write realdata[realsize]=0 after the copy (realsize<framesize<=length, so the write cannot overflow); alternatively replace strlen with an explicit length-bounded search (memchr). Also consider bounding ID3v2 frame sizes to reduce the malloc(framesize) resource-exhaustion surface.

**Exploitation.** Attacker-controlled surface: ID3v2 tag frame type, size, flags and content. Exploit steps: (1) craft an ID3v2.3 tag: tag size 74 bytes, frame id 'RVA2', frame size 64 bytes, frame flags 0x0002 (UNSYNC); (2) fill the payload with 64 bytes of 0x41 ('A') -- de-unsync has nothing to strip so realdata stays 64 'A's; (3) the RVA2 branch of parse_new_id3 runs strlen(realdata), reading past the 64-byte heap block. Real impact: reliable DoS (ASAN abort / exit 134); in non-instrumented builds strlen scans adjacent heap until a zero byte, leaking heap data or faulting. This is a read overflow, not a direct RCE. The 84-byte POC below is a complete exploit input that reproduces on an ASAN build immediately. Family evidence: the AFL session also produced several ID3v2 text-frame OOB reads (convert_utf16bom id3.c:929, id3.c:663, both ASAN-confirmed heap-buffer-overflow), showing multiple similar defects in the ID3v2 text/comment/RVA frame parsing family.

---
