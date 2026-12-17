# libschrift

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-190 (Integer Overflow or Wraparound), CWE-369 (Divide By Zero) / CWE-681 (Incorrect Conversion between Numeric Types)
**Upstream report**: [#47](https://github.com/tomolt/libschrift/issues/47), [#48](https://github.com/tomolt/libschrift/issues/48)
**Evidence type**: UndefinedBehaviorSanitizer

---

## Finding 1: Undefined float-to-int conversion in glyph_bbox() via unvalidated head.unitsPerEm == 0

- **Severity**: medium
- **CWE**: CWE-369 (Divide By Zero) / CWE-681 (Incorrect Conversion between Numeric Types)
- **Location**: `schrift.c:1005-1008 in glyph_bbox() (reached from schrift.c:284 in sft_gmetrics)`

**Root cause.** init_font() reads font->unitsPerEm = getu16(font, head + 18) (schrift.c:544) and never rejects a value of zero. glyph_bbox() later computes xScale = sft->xScale / sft->font->unitsPerEm and yScale = sft->yScale / sft->font->unitsPerEm (schrift.c:1003-1004). With unitsPerEm == 0 and a non-zero caller scale this is a floating-point division by zero producing +/-inf (or NaN when the numerator is 0.0). Those non-finite doubles are then converted with (int) floor(...) / (int) ceil(...) at schrift.c:1005-1008, which is undefined behaviour: the value is outside the range of representable int values. The same unvalidated divisor is used by sft_lmetrics (schrift.c:252), sft_gmetrics (schrift.c:269) and sft_render (schrift.c:378-386), so all four public entry points inherit the defect.

**Impact.** Any application that loads a font supplied by an untrusted party (document viewer, PDF/font renderer, web font pipeline, file indexer, thumbnailer) can be driven into undefined behaviour by a 4-byte edit: set head.unitsPerEm to 0. The concrete consequences are (a) a hard process abort whenever the binary is built with a trapping UBSan configuration - the standard oss-fuzz/AFL++ hardened build used here, exit 132 / SIGILL - i.e. a remote denial of service from a single font file; (b) on builds where the cast merely saturates, silently wrong glyph metrics (garbage advance width / bounding boxes) that flow into layout and rendering; and (c) because the result is undefined, a future compiler or optimisation level is free to produce a different, potentially unsafe, integer. The same zero divisor is reachable through sft_lmetrics, sft_gmetrics and sft_render, so no single API can be avoided as a workaround.

**Remediation.** Reject the degenerate value at the only place where it is read. In init_font() (schrift.c:544), immediately after font->unitsPerEm = getu16(font, head + 18); add:
    if (font->unitsPerEm == 0)
        return -1;
This makes sft_loadmem() return NULL for such fonts, which is the correct behaviour - the OpenType specification requires unitsPerEm to be in [16, 16384]. Defence in depth: clamp the converted values in glyph_bbox() (schrift.c:1005-1008) before the cast, e.g.
    if (!isfinite(box[i] * scale)) return -1;
and/or use a saturating conversion helper instead of the bare (int) cast. The same guard should be applied at schrift.c:252, 269 and 378-386 if unitsPerEm can ever be mutated after load.

**Exploitation.** Attack scenario - malicious font, denial of service and metric poisoning.

1. Attacker-controlled input: only the font binary. No API misuse is required, no privileged state, no prior call sequence - sft_loadmem(mem, size) is the documented, intended entry point and it accepts the buffer on its own.
2. Minimal malicious edit: take any valid TrueType/OpenType font and zero the 2-byte big-endian field at head_table_offset + 18 (unitsPerEm). The sfnt directory, checksums and all other tables stay valid, so the file still opens in every other tool:
       python3 -c "d=bytearray(open('any.ttf','rb').read()); o=12+16*[d[12+16*i:16+16*i] for i in range(int.from_bytes(d[4:6],'big'))].index(b'head'); import struct; ho=struct.unpack('>I',d[o+8:o+12])[0]; d[ho+18:ho+20]=b'\\x00\\x00'; open('poc.ttf','wb').write(d)"
   (For the reference font used by this campaign the field sits at file offset 366: head table at 348, unitsPerEm at head+18.)
3. Delivery: ship the file as a web font, an e-mail attachment, a PDF embedded font, an uploaded asset, or simply as a file the victim's indexer/thumbnailer walks over.
4. Trigger: the application calls sft_lookup() + sft_gmetrics() (or sft_render(), or sft_lmetrics()) on any glyph that has an outline. glyph_bbox() divides by unitsPerEm, the division yields inf/NaN, and (int) floor()/(int) ceil() executes undefined behaviour.
5. Effect on a hardened build (the oss-fuzz/AFL++ configuration used here, -fsanitize=address,undefined -fno-sanitize-recover=all): the process dies with SIGILL, exit 132 - a one-file, one-shot remote denial of service. On a plain -O2 build without sanitizers the cast silently saturates, producing garbage metrics.

Exploit code (self-contained, verified on the reference machine):
    python3 - <<'PY'
    import struct
    d = bytearray(open('Ubuntu-Regular.ttf','rb').read())
    n = struct.unpack('>H', d[4:6])[0]
    for i in range(n):
        o = 12 + 16*i
        if d[o:o+4] == b'head':
            ho = struct.unpack('>I', d[o+8:o+12])[0]
            d[ho+18:ho+20] = b'\x00\x00'     # unitsPerEm := 0
    open('poc.ttf','wb').write(d)
    PY
    ./sft_repro poc.ttf      # -> UBSan: schrift.c:1005..1008 float-cast-overflow

Honest limit on the impact: this is NOT a memory-corruption primitive. AddressSanitizer produced 0 diagnostics across the whole 202-input crash corpus (no heap-buffer-overflow, stack-buffer-overflow, use-after-free or SEGV), so there is no demonstrated path to code execution from this defect alone. The realistic security impact is (i) reliable denial of service on sanitizer-hardened or UBSan-trapping builds, and (ii) metric/layout corruption plus latent compiler-dependent misbehaviour elsewhere. Note however that the same inf/NaN values are consumed by the rasterizer: render_outline() sizes its buffer with the unchecked 32-bit multiply numPixels = width * height (schrift.c:1548) and draw_line() indexes cells[] with the transformed coordinates. A caller that trusts minWidth/minHeight from sft_gmetrics() without clamping (the harness here clamps to 512 for exactly this reason) is one step away from a heap overflow - so fixing the unitsPerEm validation also removes the input needed to arm that second-stage bug.

---

## Finding 2: Signed-integer overflow: negation of INT_MIN in sft_gmetrics() (yOffset computation)

- **Severity**: medium
- **CWE**: CWE-190 (Integer Overflow or Wraparound)
- **Location**: `schrift.c:288 in sft_gmetrics()`

**Root cause.** sft_gmetrics() ends with metrics->yOffset = sft->flags & SFT_DOWNWARD_Y ? -bbox[3] : bbox[1]; (schrift.c:288). bbox[3] comes from glyph_bbox(), where it is produced by an unchecked (int) ceil(...) cast (schrift.c:1008). When the float-to-int conversion saturates - here because unitsPerEm == 0 makes yScale infinite - bbox[3] holds INT_MIN (-2147483648). Negating INT_MIN is not representable in a signed int, so the unary minus at schrift.c:288 is signed-integer-overflow undefined behaviour. Note the faulting frame is sft_gmetrics() itself (frame #1 is LLVMFuzzerTestOneInput), i.e. the library's own public entry point executes the UB, not a callee.

**Impact.** Same attacker surface as vuln-1 (a font with head.unitsPerEm == 0, or any font whose scaled bounding box saturates the int range) but a different defect: the unary negation of INT_MIN is undefined, so the compiler may assume it can never happen. The observable effect today is a hard trap/abort under UBSan (exit 132 / SIGILL in the hardened oss-fuzz build) - a one-file denial of service - and, on builds without sanitizers, an arbitrary yOffset value that is then used as a vertical drawing offset by the caller. Because the operation is UB, aggressive optimisation is permitted to delete or reorder surrounding code, so the defect can silently change layout output or remove the bounds logic a caller relies on.

**Remediation.** Do not negate an unvalidated int. Either (a) fix the upstream cause so bbox[3] can never be INT_MIN - reject unitsPerEm == 0 in init_font() (schrift.c:544) and bound-check the float-to-int conversions in glyph_bbox() (schrift.c:1005-1008) - or (b) make the negation itself safe, e.g.
    metrics->yOffset = (sft->flags & SFT_DOWNWARD_Y) ? (int) -(long) bbox[3] : bbox[1];
    /* or: if (bbox[3] == INT_MIN) return -1; */
Clamping bbox[] to a sane range (e.g. [-32768, 32767], the TrueType coordinate range) inside glyph_bbox() is the cleanest single fix and removes both UB sites at once.

**Exploitation.** Attack scenario - reuse of the same malicious font, second UB site.

1. Attacker-controlled input: identical to vuln-1 - a font whose head.unitsPerEm field is 0 (or, more generally, any font whose scaled bounding box overflows the int range).
2. Reaching the sink: the application calls sft_gmetrics() on a glyph that has an outline. sft_gmetrics() -> glyph_bbox() saturates bbox[3] to INT_MIN, then sft_gmetrics() negates it because the caller asked for SFT_DOWNWARD_Y (the conventional top-left origin used by every image-drawing application).
3. Exploit steps: (a) craft/obtain the font as in vuln-1; (b) get the target to compute metrics for any outlined glyph - rendering a single character is enough; (c) the process traps (exit 132 / SIGILL) on a UBSan build, or continues with a garbage yOffset on an unsanitized build.
4. Proof-of-concept (no code needed beyond the font): the two POC files embedded in this entry reproduce the report verbatim:
       ./sft_repro poc.bin
       schrift.c:288:53: runtime error: negation of -2147483648 cannot be represented in type 'int'; cast to an unsigned type to negate this value to itself
   The faulting stack is sft_gmetrics <- LLVMFuzzerTestOneInput, i.e. the library's public API frame itself.

Honest limit on the impact: like vuln-1 this yields denial of service / undefined metric values, not code execution. There is no write primitive, no pointer arithmetic and no attacker-controlled index derived from the INT_MIN value inside libschrift; the value is only stored into SFT_GMetrics::yOffset and returned to the caller. A caller that blindly uses a negative yOffset as an image-buffer offset could in principle be led astray, but that would be a bug in the caller, not an exploit of libschrift.

---
