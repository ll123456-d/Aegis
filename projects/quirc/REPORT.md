# Quirc

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-119, CWE-758
**Upstream report**: filed upstream (issue numbers are listed in Section 8 of the top-level README)
**Evidence type**: AddressSanitizer, UndefinedBehaviorSanitizer

---

## Finding 1: Stack-buffer-overflow (out-of-bounds read) in quirc_flip: code->size is not validated before the bitmap mirror

- **Severity**: high
- **CWE**: CWE-119
- **Location**: `lib/decode.c:412 grid_bit <- lib/decode.c:941 quirc_flip`

**Root cause.** quirc_flip() (lib/decode.c:935-948) mirrors a caller-supplied QR bitmap but never checks code->size against QUIRC_MAX_GRID_SIZE, unlike quirc_decode() (lib/decode.c:889) and quirc_extract() (lib/identify.c:1148). grid_bit() indexes code->cell_bitmap[(y*size+x)>>3]; with size=205 the access reaches index 3920 of the 3917-byte array (indices 3917-3919 still lie in the struct's tail padding, so 3920 is the first byte past the object), and flipped.cell_bitmap[offset>>3] writes past the stack-local copy at the same offsets.

**Impact.** Caller-controlled size via the public quirc_flip() API yields an out-of-bounds read (and, for the same offsets, an out-of-bounds write of caller-chosen bits) in library and caller stack frames. In-tree quirc_extract()->quirc_decode() flows clamp the size, so the bug is specific to direct use of quirc_flip().

**Remediation.** Reject code->size < 0 or > QUIRC_MAX_GRID_SIZE at the top of quirc_flip() before iterating, mirroring the check already present in quirc_decode().

---

## Finding 2: Float-cast-overflow (undefined behavior) in perspective_map: non-finite coordinates cast to int without a check

- **Severity**: medium
- **CWE**: CWE-758
- **Location**: `lib/identify.c:107-108 perspective_map`

**Root cause.** perspective_map() (lib/identify.c:100-109) casts rint(x)/rint(y) to int with no finite/range check. A degenerate perspective transform built by perspective_setup() from flood-fill-derived ring corners makes the denominators at lib/identify.c:82-83 zero, producing inf/NaN coefficients and NaN coordinates, which is undefined behavior at lines 107 and 108. The same values feed signed-integer overflow in find_alignment_pattern() (lib/identify.c:602-603, 616) on other inputs.

**Impact.** Untrusted image content triggers undefined behavior in the public quirc_end() image pipeline. Coordinates are bounds-checked before pixel indexing (lib/identify.c:703, 722), so no memory corruption was observed, but UB permits miscompilation and the dependent size_estimate arithmetic overflows int.

**Remediation.** Sanitize/clamp the projected coordinates (fold NaN, +/-inf and out-of-int-range values to a saturating sentinel) before the int cast in perspective_map(), and widen size_estimate and its loop condition to 64-bit arithmetic.

---
