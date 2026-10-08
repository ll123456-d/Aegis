# libheif

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-628
**Upstream report**: (withheld for double-blind review)
**Evidence type**: UndefinedBehaviorSanitizer

---

## Finding 1: libheif passes NULL pointer to memcpy while parsing avcC / empty-payload boxes, triggering UBSAN nonnull-attribute violation (deterministic crash)

- **Severity**: medium
- **CWE**: CWE-628
- **Location**: `libheif/bitstream.cc:116 (StreamReader_memory::read) <- avc_boxes.cc:48/56/72 (Box_avcC::parse) / box.cc:1217 (Box_other::parse)`

**Root cause.** Box_avcC::parse reads the 16-bit SPS/PPS/SPS-ext length fields from an avcC box and constructs std::vector<uint8_t>(length). When the length field is 0, the empty vector's data() returns NULL, and range.read(data(), 0) propagates down to StreamReader_memory::read, which executes memcpy(NULL, &m_data[m_position], 0). memcpy's first argument is declared nonnull, so passing NULL is undefined behavior per the C standard. Box_other::parse triggers the same issue when a box's payload length is exactly 0 (box size == header size): m_data.data()==NULL leads to range.read(NULL, 0). The root cause is that BitstreamRange::read / StreamReader_memory::read lack a defensive short-circuit for a NULL data pointer (with n==0).

**Impact.** An attacker only needs to provide a crafted HEIF/AVIF image (an avcC box whose SPS/PPS/SPS-ext length fields are 0, or an unknown box with an empty payload) to deterministically trigger the bug at the parse entry point heif_context_read_from_memory. In OSS-Fuzz / UBSAN trap builds (-fno-sanitize-recover=all) the process dies immediately with SIGILL -> deterministic denial of service (DoS) for any application parsing untrusted images. In normal release builds this is C-standard undefined behavior; most libcs' memcpy(NULL,*,0) returns without touching memory so it usually does not crash, but the behavior is undefined and unpredictable across platforms. Current evidence does not support direct code execution.

**Remediation.** 1) Short-circuit BitstreamRange::read / StreamReader_memory::read when n==0 (return true), or check data==nullptr before memcpy (return false when data is NULL and n>0); 2) Skip zero-length entries in Box_avcC::parse / Box_other::parse (continue without allocating when the length field is 0); 3) Upgrade to an upstream libheif release that hardens these read paths.

**Exploitation.** Attack scenario: any application that parses untrusted HEIF/AVIF files via libheif's heif_context_read_from_memory is exposed -- browser image decoding, IM image preview, file-conversion services, attachment thumbnails in mail/social media, etc. An attacker only needs to deliver a malicious image (via a web page, email, or upload endpoint); parsing it crashes the client/server.
What the attacker controls: the full HEIF/AVIF byte stream. Concretely, the avcC box (AVCDecoderConfigurationRecord of ISO/IEC 14496-15): numOfSequenceParameterSets / numOfPictureParameterSets / numOfSequenceParameterSetExt and each 16-bit SPS/PPS/SPS-ext length field; or any unknown box whose box size equals its header size (zero-length payload).
Exploit steps:
  1) Take any AVC-encoded HEIC/AVIF file that contains an avcC box (AFL mutated the seed avc32.heif);
  2) Patch one of the 16-bit SPS/PPS/SPS-ext length fields inside avcC to 0x0000;
  3) Victim app calls heif_context_read_from_memory(ctx, data, size, NULL);
  4) Parse chain Box::read -> Box_meta::parse -> Box_avcC::parse builds an empty vector; range.read(NULL, 0) reaches BitstreamRange::read -> StreamReader_memory::read -> memcpy(NULL, src, 0);
  5) In UBSAN trap builds the ud2 instruction -> SIGILL (si_code=ILL_ILLOPN), process dies; with ASAN_OPTIONS=handle_sigill=1 it reports 'Passing null pointer as an argument which is declared to never be null'.
Exploit code/PoC: full HEIF/AVIF binaries are embedded in the trigger_paths below as xxd hex. Minimal mutation sketch (avcC with one zero-length SPS):
  0x18 0x00 ... [avcC box header] 0x01 0x4d 0x40 0x0a 0xff 0x01 0x00 0x00 ...
  (after configuration, numSPS=1 followed by a 16-bit length of 0x0000 and no SPS data)
Honest assessment: with length==0 the memcpy size is always 0; the vector allocates no memory and nothing is written to the heap, and NULL is only passed as an argument, so this cannot currently be escalated to heap corruption / RCE. Real impact is deterministic DoS in UBSAN builds and undefined behavior in release builds. If libheif later changes the length interpretation or a lower-level reader dereferences data even when size==0, it could escalate to a NULL-dereference crash.

---
