# LVGL

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-125, CWE-758, CWE-789
**Upstream report**: [#10844](https://github.com/lvgl/lvgl/issues/10844), [#10845](https://github.com/lvgl/lvgl/issues/10845), [#10846](https://github.com/lvgl/lvgl/issues/10846), [#10847](https://github.com/lvgl/lvgl/issues/10847), [#10848](https://github.com/lvgl/lvgl/issues/10848), [#10849](https://github.com/lvgl/lvgl/issues/10849)
**Evidence type**: AddressSanitizer, UndefinedBehaviorSanitizer

---

## Finding 1: Heap-buffer-overflow READ of the fmt_txt glyph-descriptor array in lv_font_get_glyph_dsc_fmt_txt (crafted LVGL binary font)

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `src/font/fmt_txt/lv_font_fmt_txt.c:252 in lv_font_get_glyph_dsc_fmt_txt`

**Root cause.** The binary-font loader (lv_binfont_create_from_buffer -> load_font -> load_glyph) allocates the glyph-descriptor array from the attacker-controlled 'loca' table entry count (lv_zalloc(loca_count * sizeof(lv_font_fmt_txt_glyph_dsc_t)) at src/font/binfont_loader/lv_binfont_loader.c:561), but it never validates that the glyph ids produced by the attacker-controlled 'cmap' table are smaller than loca_count. The rendering path then evaluates gdsc = &fdsc->glyph_dsc[gid] at lv_font_fmt_txt.c:252 with an out-of-range gid, so the 4-byte read of gdsc->adv_w lands past the end of the heap array. ASan reports 'READ of size 4 ... located 0 bytes after 24-byte region' allocated in load_glyph; with a larger over-index the same instruction faults as a raw SEGV.

**Impact.** An attacker who can supply a .bin font (LVGL image/font asset, theme file, OTA update, downloaded resource, or any place where untrusted data is passed to lv_binfont_create_from_buffer) causes an out-of-bounds heap read in the graphics stack. Practical impact is a reliable denial of service (process abort under ASan; a wild read / crash in production) and an information leak of adjacent heap memory into glyph metrics (adv_w / box_w / box_h), which the renderer then uses for further out-of-bounds reads and writes of the glyph bitmap.

**Remediation.** Bound the glyph id before indexing: in lv_font_get_glyph_dsc_fmt_txt() (and get_glyph_dsc_id()) reject or clamp any gid >= fdsc->glyph_dsc_count / fdsc->cmaps[i].list_length, and validate the cmap-produced gid against loca_count in load_cmaps()/load_glyph(). The loader should also reject a cmap whose (range_start + range_length) or glyph_id_start + max(offset) exceeds loca_count. Treat the font as untrusted input and enforce the table cross-consistency (cmap -> loca -> glyf) at load time instead of trusting the file.

**Exploitation.** Attacker controls: the whole font blob, therefore every field of the head/cmap/loca/glyf tables, and in particular the codepoint->glyph-id mapping (cmap) and the number of glyph descriptors (loca_count).
Attack scenario: a victim application loads an attacker-supplied LVGL binary font (e.g. a UI theme, a downloaded asset, or any file routed to lv_binfont_create_from_buffer). Rendering any text with that font triggers the bug.
Concrete steps (as demonstrated by the embedded POC):
  1. Craft a font whose head table declares a small loca_count (here the descriptor array is only 24 bytes = 3 entries, allocated at lv_binfont_loader.c:561).
  2. Craft a cmap subtable that maps a printable codepoint (the harness renders U+0020..U+007E, and a real UI renders arbitrary text) to a glyph id >= loca_count, e.g. via a FORMAT0_FULL / SPARSE_FULL subtable with a large glyph_id_start or a large per-codepoint offset byte.
  3. Call lv_binfont_create_from_buffer() and then lv_font_get_glyph_dsc()/lv_font_get_glyph_bitmap() (i.e. draw text). lv_font_fmt_txt.c:252 reads fdsc->glyph_dsc[gid] out of bounds.
Exploit value: the read is 4 bytes (adv_w) at a fully attacker-controlled positive index, so it is a strong heap info-leak primitive that also corrupts the derived glyph geometry (box_w/box_h) used by the bitmap copy -- which is exactly what turns into the write-side/overflow variants (RC-2, RC-5). Turning the read into control-flow hijack would additionally require defeating ASLR and finding a useful heap layout; on a plain (non-ASan) build the realistic outcome is a crash / DoS or a leak, not RCE. This is therefore reported as a high-severity out-of-bounds read, honestly not as a proven RCE.

---

## Finding 2: Heap-buffer-overflow READ of the glyph bitmap buffer in lv_font_get_bitmap_fmt_txt (glyph box vs. bitmap length mismatch)

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `src/font/fmt_txt/lv_font_fmt_txt.c:150/163/172 in lv_font_get_bitmap_fmt_txt`

**Root cause.** load_glyph() allocates the glyph bitmap buffer with the size accumulated from the attacker-controlled per-glyph box_w/box_h and bpp (uint8_t * glyph_bmp = lv_malloc(LV_MAX(cur_bmp_size, 1)) at lv_binfont_loader.c:650), but the bitmap writer in lv_font_get_bitmap_fmt_txt() (fmt_txt.c:150 for bpp=8, :163 for bpp=1/2, :172 for bpp=4) walks exactly gdsc->box_w * gdsc->box_h worth of source bytes. When the descriptor's box dimensions are inconsistent with the accumulated bitmap length (which the file itself defines), the copy runs past the end of the heap buffer. ASan reports 'READ of size 1 ... located 0 bytes after 252-byte region' allocated in load_glyph:650.

**Impact.** Out-of-bounds heap read of the glyph bitmap during normal text rendering. It aborts the process in an instrumented build and reads attacker-uncontrolled neighbouring heap bytes into the rendered glyph in production (information disclosure into the framebuffer) while risking a crash. As with RC-1 it is a DoS + heap info-leak primitive.

**Remediation.** Make the descriptor self-consistent at load time: in load_glyph() compute the bitmap length from the same box_w/box_h/stride/bpp that the writer will use, or store the allocated bitmap length in the glyph descriptor and have lv_font_get_bitmap_fmt_txt() copy min(allocated_len, box_w*box_h*bytes_per_pixel). Reject glyphs whose declared bitmap size does not match box_w*box_h*bpp.

**Exploitation.** Attacker controls the per-glyph box_w/box_h/bpp and the glyph bitmap length recorded in the font.
Steps: craft a font in which a glyph's descriptor advertises a large box (e.g. 32x32 at bpp=4) while the glyf payload only supplies a much smaller number of bytes, then draw that glyph. lv_font_get_bitmap_fmt_txt() copies box_w*box_h bytes from the shorter heap buffer -> OOB read.
Impact: the leaked heap bytes are written into the A8/RGBA draw buffer and become visible pixels, so with enough glyphs an attacker can exfiltrate heap contents (pointers, keys) rendered on screen or into a screenshot / framebuffer readback; the read also crashes the process (DoS). Not a code-execution primitive by itself.

---

## Finding 3: Heap-buffer-overflow READ in get_kern_value (kerning table indexed with unvalidated glyph ids / class ids)

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `src/font/fmt_txt/lv_font_fmt_txt.c:430/431/436 in get_kern_value`

**Root cause.** load_kern() sizes the kerning arrays from untrusted table fields: kern_left/kern_right are lv_malloc(kern_class_mapping_length) and the class-pair matrix is lv_malloc(sizeof(int8_t)*kern_table_rows*kern_table_cols) (lv_binfont_loader.c:912/914). get_kern_value() then indexes them with the glyph ids produced by the cmap (left_class_mapping[gid_left], right_class_mapping[gid_right] at fmt_txt.c:430/431) and with the class ids (class_pair_values[(left_class-1)*right_class_cnt + (right_class-1)] at :436) without any bounds check against those sizes. ASan reports 'READ of size 1' immediately after the 4-byte kern_left allocation (or at a wild pointer for the class-pair matrix).

**Impact.** Out-of-bounds heap read while computing kerning for a pair of characters. Aborts the process under ASan and in production leaks adjacent heap data into glyph spacing (and can crash). DoS + info-leak.

**Remediation.** Validate before indexing: reject the font unless every class value in the mapping arrays is < kern_table_rows / kern_table_cols, and bounds-check gid_left/gid_right against kern_class_mapping_length and the cmap/loca glyph count in get_kern_value(). Alternatively store the array lengths in the kern descriptor and check them at every access.

**Exploitation.** Attacker controls the kern table dimensions, the class mapping bytes and the glyph ids produced by the cmap.
Steps: craft a font with a tiny kern_class_mapping_length (the POC drives a 4-byte kern_left buffer) but a cmap that maps a rendered codepoint to a glyph id larger than that length, then render text that triggers the kerning lookup (any adjacent character pair). get_kern_value() reads past the buffer.
Impact: attacker-chosen OOB read offset (the glyph id is attacker-controlled), so this is an information-leak primitive; the returned 'kerning' value also shifts glyph positions, and the same out-of-range index on a different table layout can be steered. Realistic outcome: crash / DoS or heap leak, not proven RCE.

---

## Finding 4: Heap-buffer-overflow READ of a cmap FORMAT0_FULL glyph_id_ofs_list in get_glyph_dsc_id

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `src/font/fmt_txt/lv_font_fmt_txt.c:353 in get_glyph_dsc_id`

**Root cause.** For a LV_FONT_FMT_TXT_CMAP_FORMAT0_FULL subtable, load_cmaps_tables() allocates the per-codepoint offset list as lv_malloc(sizeof(uint8_t) * data_entries_count) using the untrusted data_entries_count (lv_binfont_loader.c:325). get_glyph_dsc_id() later indexes it with the relative codepoint position rcp (gid_ofs_8[rcp] at fmt_txt.c:353), and rcp can exceed data_entries_count because the codepoint range actually searched (range_start..range_start+range_length) is a separate, independently attacker-controlled field. ASan reports 'READ of size 1 ... located 0 bytes after 94-byte region' allocated in load_cmaps_tables:325.

**Impact.** Out-of-bounds heap read during codepoint->glyph-id resolution, i.e. on every character drawn with the crafted font. Aborts the process under ASan; in production it leaks heap bytes into the computed glyph id, which then drives further OOB accesses (RC-1). DoS + info-leak.

**Remediation.** Validate that data_entries_count matches the declared codepoint range when parsing the cmap subtable, and clamp rcp to the allocated list length in get_glyph_dsc_id() before dereferencing gid_ofs_8[rcp].

**Exploitation.** Attacker controls range_start, range_length and data_entries_count of a FORMAT0_FULL cmap subtable.
Steps: declare a long codepoint range but a small data_entries_count, then request a codepoint near the end of the declared range so that rcp >= data_entries_count; get_glyph_dsc_id() reads gid_ofs_8[rcp] past the 94-byte heap allocation. Because the leaked byte becomes the glyph-id offset, the attacker chains this leak directly into RC-1's descriptor over-index.
Impact: heap info-leak plus a stepping stone to the larger OOB reads; DoS on crash.

---

## Finding 5: Heap-buffer-overflow READ in the compressed-glyph RLE decoder (get_bits / rle_next / decompress)

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `src/font/fmt_txt/lv_font_fmt_txt.c:591 in get_bits (reached from rle_next:648 / decompress_line:552 / decompress:529)`

**Root cause.** When a glyph's bitmap_format selects a compressed encoding, lv_font_get_bitmap_fmt_txt() calls decompress() -> decompress_line() -> rle_next() -> get_bits(), which reads bits out of the compressed-glyph buffer allocated in load_glyph() (lv_malloc(LV_MAX(cur_bmp_size,1)) at lv_binfont_loader.c:650). The compressed payload length stored in the font is never reconciled with the size of that buffer, and the bit reader's bounds check ('if(bit_pos + len > 8)') only decides between the 1-byte and 2-byte read paths -- it does not stop the reader from advancing past the end of the buffer. ASan reports 'READ of size 1 ... located 0 bytes after 8-byte region' at fmt_txt.c:591 (in[byte_pos] / in[byte_pos + 1]).

**Impact.** Out-of-bounds heap read of the compressed glyph payload while drawing a glyph, i.e. on normal text rendering with an attacker-supplied font. Aborts the process under ASan and leaks heap bytes into the decoded bitmap in production (framebuffer disclosure / crash). DoS + info-leak.

**Remediation.** Pass the compressed payload length into decompress()/get_bits() and stop (or fail the glyph) when byte_pos or byte_pos+1 exceeds it; make load_glyph() reject a compressed glyph whose declared compressed size is larger than the buffer it allocated. Do not rely on bit_pos arithmetic alone for bounds checking.

**Exploitation.** Attacker controls bitmap_format (to select the compressed path) and the compressed payload bytes/length.
Steps: set the glyph's bitmap_format to a compressed value (LV_USE_FONT_COMPRESSED / LV_USE_RLE are enabled in the shipped fuzz lv_conf.h), give the glyph a compressed payload that decodes to more bits than the 8-byte buffer holds, then draw the glyph. get_bits() walks off the end of the heap buffer.
Impact: attacker-controlled OOB read; the leaked bytes are expanded into the rendered bitmap, so an attacker can exfiltrate heap contents as pixels, and the read length is driven by the RLE control stream (repeated reads). Primarily DoS/info-leak; no proven write primitive.

---

## Finding 6: Out-of-bounds read via the unchecked memfs short read (lv_fs_read with a NULL bytes-read out-parameter) in the font table reader

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `src/stdlib/clib/lv_string_clib.c:44 lv_memcpy <- src/fs/lv_fs.c:794 lv_fs_read_cached <- src/fs/lv_fs.c:247 lv_fs_read <- src/font/binfont_loader/lv_binfont_loader.c:256 read_bits`

**Root cause.** Every table read in the loader goes through lv_fs_read(fp, buf, n, NULL): the number of bytes actually read is discarded (NULL out-parameter), so a truncated font silently leaves the destination buffer partially filled or entirely uninitialised while the parser treats it as valid head/cmap/loca/glyf/kern data. Worse, when the requested read runs past the end of the memfs file, lv_fs_read_cached() (lv_fs.c:794) memcpy's from the backing buffer past its end. ASan flags 'use-after-poison' inside lv_memcpy (lv_string_clib.c:44) at offset == size, i.e. exactly one byte past the end of the blob handed to lv_binfont_create_from_buffer(). This is the project's HINT-2 (unchecked short-read) path.

**Impact.** Out-of-bounds read of the caller's backing buffer and use of uninitialised heap memory as font tables. The attacker-controlled 'garbage' bytes that the parser reads become glyph ids, offsets and lengths, which is precisely what feeds the OOB reads of RC-1..RC-5. Impact: memory disclosure (heap/buffer contents interpreted and rendered) and a crash / DoS; on a real device it is the entry point that turns a truncated file into arbitrary parser state.

**Remediation.** Always pass a real out-parameter and check it: size_t br = 0; if(lv_fs_read(fp, buf, n, &br) != LV_FS_RES_OK || br != n) return error;  (or zero the buffer and treat a short read as a fatal parse error). Harden lv_fs_read_cached() so it never memcpy's more than the remaining bytes of the file, and have read_bits()/read_label() propagate the short-read error instead of continuing with stale data.

**Exploitation.** Attacker controls the font blob length (truncation) and its content.
Steps: supply a font that is truncated inside a table the loader reads with read_bits()/read_label(); the memfs read runs past the end of the buffer (ASan: use-after-poison at offset == size) and the parser then consumes whatever bytes follow the allocation as table data.
Impact: the uninitialised/OOB bytes are attacker-influenced only indirectly, but they deterministically drive the downstream OOB reads (RC-1..RC-5), so this is the cheapest single trigger for the whole family: a truncated file plus the natural font structure is enough. Practically a DoS / info-leak and a parser-state corruption primitive, not direct RCE.

---

## Finding 7: Uncontrolled memory allocation / resource exhaustion in the binary-font loader (multi-GB allocation from a tiny font)

- **Severity**: medium
- **CWE**: CWE-789
- **Location**: `src/font/binfont_loader/lv_binfont_loader.c:396 load_cmaps, :561 load_glyph, :749 load_font`

**Root cause.** The loader turns untrusted 32-bit count/size fields straight into allocation sizes without any upper bound: lv_zalloc(cmaps_subtables_count * sizeof(*cmaps)) at lv_binfont_loader.c:396, lv_zalloc(loca_count * sizeof(*glyph_dsc)) at :561 and lv_malloc(sizeof(uint32_t) * loca_count) at :749. A few-hundred-byte font whose count field is huge (e.g. 0x354000000 = ~14.3 GB, or 0x1c135e7d00) makes the allocator request an enormous buffer. ASan aborts with 'out of memory: allocator is trying to allocate 0x354000000 bytes'.

**Impact.** Denial of service / resource exhaustion: a small malicious font forces a multi-gigabyte allocation, causing allocation failure, an abort, or (on an embedded/constrained device such as a typical LVGL target) memory pressure, OOM-killer activation and a device reboot. Repeated loads multiply the effect. On 32-bit MCU targets the multiplication can also wrap, producing a small buffer that is then indexed with the original large count (a classic integer-overflow-to-heap-overflow pattern).

**Remediation.** Reject fonts whose count/size fields exceed the file size or a sane maximum (e.g. cmaps_subtables_count, loca_count, kern rows/cols must be <= the remaining file bytes), use overflow-checked multiplication (lv_malloc with an explicit size cap or __builtin_mul_overflow) and check the return value of every allocation. Do not allocate before validating the count against the actual data present in the blob.

**Exploitation.** Attacker controls the 32-bit count fields in the font header (cmaps_subtables_count / loca_count).
Steps: write a ~100-byte font whose count field is 0x0D500000 (or similar), then have the victim application load it via lv_binfont_create_from_buffer(). The loader immediately attempts a ~14.3 GB lv_zalloc and the process dies (or the device OOMs).
Impact: trivially repeatable remote/local DoS against any product that parses untrusted LVGL fonts or images. No code execution; the security impact is availability. On memory-constrained targets the same bug can also produce a wrapped (too small) allocation that later becomes a heap overflow -- that is the path worth auditing on 32-bit builds.

---

## Finding 8: Undefined behavior: shift exponent out of range in the binary-font bit reader (read_bits / read_bits_signed)

- **Severity**: medium
- **CWE**: CWE-758
- **Location**: `src/font/binfont_loader/lv_binfont_loader.c:263 read_bits and :274 read_bits_signed`

**Root cause.** read_bits() (lv_binfont_loader.c:263) computes 'value |= (bit << n_bits)' and read_bits_signed() (:274) computes 'value & (1 << (n_bits - 1))' / 'value |= ~0u << n_bits' with n_bits taken from the untrusted font (bit widths are read out of the file). n_bits can be 0, negative, or larger than the 32-bit int width, so the shift exponent is out of range. UBSan aborts with 'shift exponent 169 is too large for 32-bit type int', 'shift exponent -1 is negative' and 'left shift of 1 by 31 places cannot be represented in type int'. This is the project's HINT-3 bit reader (the ubsan-visible half of it).

**Impact.** Undefined behavior in the core table parser: the shift result is not defined by the C standard, so the parsed values (glyph ids, offsets, lengths, advance widths) can differ arbitrarily between compilers/optimization levels and can be constant-folded or removed by the optimizer. That makes the parser's behavior unpredictable and is the root enabler of the memory-safety bugs above: an attacker who controls the bit width controls the value that is later used as an index/size. Even without a memory corruption by itself, UB in a security-critical parser is a real defect (miscompilation, inconsistent validation, and a foundation for the OOB reads).

**Remediation.** Validate the bit width before shifting: if(n_bits <= 0 || n_bits > 32) return error; use unsigned shifts (1u << n_bits) with the width checked, avoid shifting by 32 (UB even for unsigned), and use an explicit mask/accumulator instead of relying on shift semantics. Clamp/deny attacker-provided bit widths at every read_bits()/read_bits_signed() call site.

**Exploitation.** Attacker controls the bit widths consumed by the font parser (they are fields of the file).
Steps: craft a font whose glyph record makes the parser call read_bits_signed() with n_bits = -1 or read_bits() with n_bits = 169 (as in the embedded POCs). The shift is UB; the resulting value flows into the glyph descriptor fields (box_w/box_h/adv_w/offsets) that the renderer then uses as buffer indices and sizes.
Impact: this is not a memory-corruption write by itself -- it is undefined behavior that (a) makes the parser's validation unpredictable and compiler-dependent and (b) is the direct source of the attacker-controlled values used by the OOB reads of RC-1..RC-5. Realistic exploitation is 'steer the parser into the memory-safety bugs'; reported honestly as UB / DoS-class with high relevance as a root enabler.

---
