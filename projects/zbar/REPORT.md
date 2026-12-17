# ZBar

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-125, CWE-617, CWE-758
**Upstream report**: [#336](https://github.com/mchehab/zbar/issues/336)
**Evidence type**: AddressSanitizer, None, UndefinedBehaviorSanitizer

---

## Finding 1: ZBar zbar_image_convert heap-buffer-overflow read in convert_uv_resample (odd-width packed 4:2:2 source)

- **Severity**: medium
- **CWE**: CWE-125
- **Location**: `convert_uv_resample @ zbar/convert.c:561 (read loop; reached via zbar_image_convert_resize zbar/convert.c:1059)`

**Root cause.** zbar_image_convert_resize() sizes the source buffer as width*height*2 for a packed 4:2:2 format and then calls convert_uv_resample(), which walks a single running read pointer srcp over the source: each 2-pixel group unconditionally dereferences 4 consecutive bytes (Y0,U,Y1,V), while the per-row rewind distance srcl is derived from the chroma subsampling factor (width + (width>>xsub2)). When the source width is odd, the trailing group that contains only one real pixel still consumes 4 bytes, so the read pointer drifts 2 bytes per row ahead of the true row stride (2*width); after enough rows it passes the end of the source heap allocation and reads poisoned redzone memory.

**Impact.** An attacker who supplies a packed 4:2:2 image with an odd width and requests a packed-YUV conversion makes the process read up to 2*height bytes past the end of the source heap buffer. It is a read-only over-read: the practical impact is information disclosure (the out-of-bounds bytes feed the conversion output) and a deterministic crash (DoS) under ASAN / hardened builds. There is no out-of-bounds write and no direct path to code execution.

**Remediation.** Guard the read pointer against the true remaining length in convert_uv_resample() (and every packed 4:2:2 reader), e.g. if (srcp + 4 <= (const uint8_t *)src->data + src->datalen) before each group dereference, or compute the row stride as the real 2*width and dereference only the pixels that actually exist for odd widths. More robustly, recompute the required source length per format at the top of zbar_image_convert_resize() and bounds-check src->datalen.

**Exploitation.** Attack scenario: a target that feeds externally-sourced camera frames or uploaded images into zbar_image_convert() (exactly what zbar's video/camera and image-import code does) is reachable by the attacker. The attacker controls the 4-byte header (source format index, destination format index, width seed, height seed) and the pixel bytes that follow. Exploit steps: (1) pick source format = a packed 4:2:2 format (YUYV/UYVY/YVYU/YUY2) and destination format = another packed YUV format so conversions[group][group].func resolves to convert_uv_resample; (2) make the width odd (e.g. width seed 0x18 -> w=25); (3) choose height large enough that the accumulated pointer drift leaves the buffer (in the PoC w=25,h=4, buffer=200 bytes, drift=2*4=8 bytes). PoC: the 10 bytes of convert_002.bin (embedded below); run ./fuzz_convert convert_002.bin and ASAN reports heap-buffer-overflow READ. Honest assessment: this is a read-only over-read; it cannot corrupt memory and does not give code execution, but it reliably crashes the process (DoS) and can leak a small number of bytes from the redzone / adjacent heap object.

---

## Finding 2: ZBar zbar_image_convert heap-buffer-overflow read in convert_yuv_unpack (odd-width packed 4:2:2 source)

- **Severity**: medium
- **CWE**: CWE-125
- **Location**: `convert_yuv_unpack @ zbar/convert.c:502:8 (reached via zbar_image_convert_resize zbar/convert.c:1059)`

**Root cause.** convert_yuv_unpack() unpacks a packed 4:2:2 source into a planar/gray destination. Its inner loop unconditionally reads 4 consecutive bytes per 2-pixel group (y0 = *(srcp++); srcp++; y1 = *(srcp++); srcp++;), while the source buffer is allocated as width*height*2 and the per-row rewind magnitude srcl = width + (width>>xsub2) does not match the per-row consumption. When the source width is odd, the trailing group that contains only one real pixel still consumes 4 bytes, so the running pointer drifts 2 bytes per row ahead of the true row stride (2*width) and eventually walks off the end of the source heap allocation.

**Impact.** Same class as vuln-1: a read-only heap over-read (CWE-125). An attacker triggers a deterministic ASAN crash (DoS) with an odd-width packed 4:2:2 source image and can leak a few bytes past the buffer. No out-of-bounds write, no direct RCE.

**Remediation.** Add a remaining-length bounds check to the convert_yuv_unpack() inner loop (verify srcp+4 <= src->data + src->datalen before each group read), or use the true row stride 2*width and consume only the pixels that actually exist when the width is odd.

**Exploitation.** Attack scenario and steps match vuln-1, but the dispatch lands on a different handler, convert_yuv_unpack (packed 4:2:2 source -> planar Y800/GREY destination). The attacker controls the 4-byte header and the pixel payload: choose a packed 4:2:2 source format, a Y800/GREY destination, and an odd width. PoC: convert_003.bin (source YVYU 27x35 -> Y800, source buffer 1890 bytes). Honest assessment: read-only over-read; impact is DoS and information disclosure, not RCE.

---

## Finding 3: ZBar zbar_image_convert reachable assertion abort (and latent heap over-read) in convert_yuv_pack (gray source -> packed YUV)

- **Severity**: medium
- **CWE**: CWE-617
- **Location**: `convert_yuv_pack @ zbar/convert.c:408 (called from zbar_image_convert_resize zbar/convert.c:1056)`

**Root cause.** The library's own conversion dispatch table advertises 8-bit gray sources (Y800/GREY) to packed YUV destinations (YUYV/UYVY/YVYU/YUY2) as supported (conversions[GRAY][YUV_PACKED] = {24, convert_yuv_pack}), but convert_yuv_pack() assumes a 3-plane YUV source: it asserts src->datalen >= srcn + 2*srcn (srcn = width*height) because it then reads chroma planes at src->data+srcn and +srcm. For a gray source that invariant can never hold. With asserts enabled the process aborts (DoS); compiled with -DNDEBUG (the usual release setting) the guard is removed and the same code reads color planes past the end of the 1-byte-per-pixel gray buffer, becoming a genuine heap-buffer-overflow read.

**Impact.** An attacker who submits a grayscale image and requests conversion to a packed YUV format can (a) abort the process on assert-enabled builds (deterministic DoS), or (b) cause a heap-buffer-overflow read on NDEBUG release builds (information disclosure plus potential crash). It is reached directly from a legal public-API call advertised by the library's own dispatch table, with no malformed input required.

**Remediation.** Either remove the unsupported gray->packed-YUV combinations from the dispatch table, or make convert_yuv_pack() handle a single-plane (gray) source correctly (treat U/V as neutral 0x80 instead of reading at src->data+srcn). Do not rely on assert() for a security-relevant bound; use an explicit length check in all builds.

**Exploitation.** Attack scenario: any program that accepts external images and calls zbar_image_convert(). The attacker crafts a gray source (Y800/GREY) with a packed YUV destination (YUYV/UYVY/YVYU/YUY2). Steps: set header byte data[0] to Y800/GREY and data[1] to a packed YUV format; this hits convert_yuv_pack and fails the assertion -> SIGABRT (rc=134). PoC: convert_000.bin (GREY 64x6 -> YUYV). Honest assessment: the directly demonstrated effect is a deterministic process abort (DoS). The out-of-bounds read only manifests in a -DNDEBUG build and is derived from source analysis (the pipeline did not build an NDEBUG binary in-container to capture it live; rebuild_ndebug.sh is provided with the exact same flags plus -DNDEBUG to reproduce it).

---

## Finding 4: ZBar DataBar Expanded decoder undefined behavior: shift exponent out of range (databar_postprocess_exp)

- **Severity**: medium
- **CWE**: CWE-758
- **Location**: `databar_postprocess_exp (inlined) <-> match_segment_exp @ zbar/decoder/databar.c:789, reached from _zbar_decode_databar zbar/decoder/databar.c:1230`

**Root cause.** The DataBar Expanded post-processor databar_postprocess_exp() extracts variable-length bit fields from the symbol's element-width sequence. The bit-feed macro FEED_BITS(b) replenishes the accumulator with while (i < b && len), where len is the symbol length budget; once len is drained to 0 the replenish loop stops, yet subsequent fixed bit-field extractions still evaluate (d >> i) / (d >> (--i)) where i is derived from the encodation nibble and can be decremented below zero (or reach/pass 64). Shifting a 64-bit unsigned long by an out-of-range exponent is undefined behavior (CWE-758); this build uses -fsanitize-trap=undefined, so the check compiles to a UBSAN trap instruction (ud1, imm 0x14 = shift-exponent) and the process dies with SIGILL.

**Impact.** An attacker who feeds a barcode (or a raw scan sample) that is recognised as DataBar Expanded drives the decoder into this path and performs an out-of-range shift. On hardened builds with UBSAN trap the process dies with SIGILL (DoS); on ordinary builds the shift yields a garbage value that is fed back into the decoder's width/index arithmetic, which can produce incorrect decodes or a downstream memory-safety issue. It is genuine undefined behavior per UBSAN.

**Remediation.** Clamp the variable-length bit-field shift amount i to [0,63] in databar_postprocess_exp(), or route every (d >> i) extraction through a helper that verifies 0 <= i < 64. Also make FEED_BITS signal an error (rather than letting the code proceed) when the length budget len is exhausted. This mirrors upstream hardening of the DataBar bit-field reads around CVE-2023-40889.

**Exploitation.** Attack scenario: a scanner or decoding service processes an attacker-controllable barcode image; the fuzz_scan_y harness feeds each byte directly as an intensity sample to zbar_scan_y(), i.e. a pure decode path with no image geometry gate. Steps: craft an element-width sequence that is recognised as a DataBar Expanded segment and make the length budget len run out early, so control reaches the out-of-range shift. PoC: scan_y_000.bin (614-byte sample). Honest assessment: this entry proves undefined behavior (out-of-range shift). It is real UB and crashes trap-instrumented builds, but it has not been weaponised into controllable memory corruption or code execution; the practical impact is primarily DoS plus potential downstream arithmetic/memory issues.

---
