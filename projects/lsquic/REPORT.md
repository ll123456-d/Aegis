# lsquic

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-119, CWE-476
**Upstream report**: filed upstream (issue numbers are listed in Section 8 of the top-level README)
**Evidence type**: AddressSanitizer, UndefinedBehaviorSanitizer

---

## Finding 1: [lsquic] Out-of-bounds read in parse_entries: the entry type is read before the in < in_end check (CWE-119)

- **Severity**: medium
- **CWE**: CWE-119
- **Location**: `src/liblsquic/lsquic_crt_compress.c:503 (parse_entries, type_byte = in[0]), reached from lsquic_decompress_certs:724`

**Root cause.** `in` and `in_end` delimit the peer-supplied buffer. `in_end` is only used to bound the optional zlib stream that follows the entry list; `parse_entries()` itself never compares `in` against `in_end` before dereferencing it. The loop terminates only when it decodes a `0x00` type byte, so a buffer whose last byte is a valid non-zero entry type (for example `0x01`, `ENTRY_COMPRESSED`) causes `in[0]` to be evaluated at `in == in_end`. The same file already contains the correct pattern: `lsquic_get_certs_count()` (`src/liblsquic/lsquic_crt_compress.c:449-452`) begins each iteration with `if (in >= in_end) return -1;`. `parse_entries()` is missing that check. The in-tree handshake caller (`lsquic_handshake.c:2848`) first runs `lsquic_get_certs_count()` over the same buffer and only calls the decoder when the count is positive, so the defect is only reachable through callers that invoke `lsquic_decompress_certs()` directly without that pre-validation.

**Impact.** 1-byte out-of-bounds read past an attacker-supplied buffer (crash / minor information disclosure) for unterminated entry-list buffers. The in-tree caller rejects such buffers via lsquic_get_certs_count(); direct API callers are exposed.

---

## Finding 2: [lsquic] Out-of-bounds read in parse_entries: the ENTRY_COMMON set_hash memcpy is not bounded by in_end (CWE-119)

- **Severity**: medium
- **CWE**: CWE-119
- **Location**: `src/liblsquic/lsquic_crt_compress.c:550 (parse_entries, ENTRY_COMMON memcpy of the 8-byte set_hash), reached from lsquic_decompress_certs:724`

**Root cause.** The `ENTRY_COMMON` record layout is `type (1 byte) || set_hash (8 bytes) || index (4 bytes)`. `parse_entries()` consumes the type byte and immediately copies 8 bytes for `set_hash`, using only the (unchecked) progression of `in`; `in_end` is not consulted inside the switch. The sibling function `lsquic_get_certs_count()` does perform exactly this check (`if (in_end - in < (int)sizeof(uint64_t)) return -1;`, `src/liblsquic/lsquic_crt_compress.c:462-465` for `ENTRY_CACHED` and `:469-473` for `ENTRY_COMMON`). `parse_entries()` lost the equivalent validation. The in-tree handshake caller runs `lsquic_get_certs_count()` first (`lsquic_handshake.c:2848`), so this path is reachable through direct API callers that skip that pre-validation.

**Impact.** 8-byte out-of-bounds read past an attacker-supplied buffer (crash / information disclosure) with a truncated ENTRY_COMMON record; direct API callers are exposed, the in-tree caller pre-validates via lsquic_get_certs_count().

---

## Finding 3: [lsquic] Heap-buffer-overflow write in parse_entries: out_entries[idx]/out_certs[idx] is not bounded by the caller-supplied capacity (CWE-119)

- **Severity**: high
- **CWE**: CWE-119
- **Location**: `src/liblsquic/lsquic_crt_compress.c:517 (parse_entries, write of out_entries[idx]/out_certs[idx]), reached from lsquic_decompress_certs:724; entries[] allocated at :720`

**Root cause.** `*out_certs_count` is an input to `parse_entries()` and is used only as an output at the end of the function (`*out_certs_count = idx;`). The loop indexes three caller arrays with the peer-controlled `idx`: - `out_entries[idx]` -- the `malloc(count * sizeof(cert_entry_t))` block from :720;
- `out_certs[idx]` -- the caller's pointer array, which the caller is expected to size from the same capacity;
- the subsequent `entry->type` / `entry->hash` / `entry->set_hash` stores. The only contract is the assert at :706-707, which asks the caller to size both arrays using `lsquic_get_certs_count()`; nothing in the parsing loop enforces it. In this PoC the capacity is 2, so `entries[]` is a 48-byte block (2 x 24-byte `cert_entry_t`); the third serialized entry reaches `&out_entries[2]` and `entry->type = type_byte` writes 4 bytes past the block. Reachability: the in-tree handshake caller (`lsquic_handshake.c:2848-2862`) derives the capacity from `lsquic_get_certs_count()` over the same buffer and rejects invalid returns, so the shipped engine path is not directly reachable without a count/parse divergence. The `lsquic_decompress_certs()` API itself, however, trusts the capacity blindly and can be called by embedders and bindings; the missing check is flagged in-tree as dangerous.

**Impact.** Attacker-controlled entry count produces a 4-byte heap out-of-bounds write past a malloc'd cert_entry_t array. Requires the caller to pass a capacity smaller than the number of serialized entries. The in-tree handshake caller (lsquic_handshake.c:2848) derives the capacity from lsquic_get_certs_count(), which validates the same buffer, so the shipped engine path is not directly reachable; direct/external API callers that do not pre-validate are exposed.

---

## Finding 4: [lsquic] Undefined behavior in lsquic_decompress_certs: NULL pointer passed to memcpy when building the zlib preset dictionary (CWE-476)

- **Severity**: medium
- **CWE**: CWE-476
- **Location**: `src/liblsquic/lsquic_str.c:63:32 (lsquic_str_append, memcpy(newstr + lstr->len, str, len) with str=NULL) <- src/liblsquic/lsquic_crt_compress.c:308 make_zlib_dict_for_entries <- src/liblsquic/lsquic_crt_compress.c:760 lsquic_decompress_certs (Z_NEED_DICT branch)`

**Root cause.** `out_certs` slots are owned by the caller and are expected to be valid, initially empty `lsquic_str_t` objects. `parse_entries()` fills a slot only when it can resolve an entry: `ENTRY_CACHED` copies the matching cached certificate into the slot, `ENTRY_COMMON` resolves it through `lsquic_get_common_cert()`, and `ENTRY_COMPRESSED` is filled later from the inflate output. A cached-certificate hash that matches none of the caller's cached certificates is not an error (the code even asks ``/* XXX: return -1 if not found? */``), so the slot is left untouched: `str == NULL`, `len == 0`. If the following zlib stream has the FDICT bit set in its CMF/FLG header, `inflate()` returns `Z_NEED_DICT` and `lsquic_decompress_certs()` calls `make_zlib_dict_for_entries(entries, out_certs, count, dict)` at :760. The dictionary builder appends every non-`ENTRY_COMPRESSED` slot, including the empty one, and `lsquic_str_append()` calls `memcpy(newstr + lstr->len, str, len)` with `str == NULL` and `len == 0`. C99 7.1.4 and the `nonnull` attribute on `memcpy`'s second parameter make a null pointer argument undefined behavior even when the size is zero; UBSan instruments and reports the call. Unlike the out-of-bounds read/write reports, this path *is* reachable from the shipped in-tree caller: `ENTRY_CACHED` hash misses are normal, and the FDICT flag is peer controlled.

**Impact.** Reachable in-tree: a peer-supplied compressed-cert list containing an ENTRY_CACHED entry with a hash that does not match any locally cached certificate leaves the corresponding out_certs slot empty; a following zlib stream whose header requests a preset dictionary (FDICT, Z_NEED_DICT) triggers the dictionary construction and the NULL argument. Undefined behavior is a vulnerability class in its own right (data corruption / instability), hence ub_issue = confirmed vulnerability.

---

## Finding 5: [lsquic] Out-of-bounds read in parse_entries: the ENTRY_COMMON index memcpy is not bounded by in_end (CWE-119)

- **Severity**: medium
- **CWE**: CWE-119
- **Location**: `src/liblsquic/lsquic_crt_compress.c:552 (parse_entries, ENTRY_COMMON memcpy of the 4-byte index), reached from lsquic_decompress_certs:724`

**Root cause.** The 8-byte `set_hash` copy consumes the last bytes of the record and the code immediately performs the 4-byte `index` copy from the advanced pointer. No length check exists between the two copies, so a record truncated after `set_hash` reads past the buffer. `lsquic_get_certs_count()` validates the complete `ENTRY_COMMON` payload in one test (`if (in_end - in < (int)(sizeof(uint64_t) + sizeof(uint32_t))) return -1;`, `src/liblsquic/lsquic_crt_compress.c:469-473`); `parse_entries()` has no equivalent check for either half. The in-tree handshake caller pre-validates with `lsquic_get_certs_count()` (`lsquic_handshake.c:2848`); direct API callers are exposed.

**Impact.** 4-byte out-of-bounds read past an attacker-supplied buffer (crash / information disclosure) with a truncated ENTRY_COMMON record; direct API callers are exposed, the in-tree caller pre-validates via lsquic_get_certs_count().

---

## Finding 6: [lsquic] Out-of-bounds read in parse_entries: the ENTRY_CACHED hash memcpy is not bounded by in_end (CWE-119)

- **Severity**: medium
- **CWE**: CWE-119
- **Location**: `src/liblsquic/lsquic_crt_compress.c:524 (parse_entries, ENTRY_CACHED memcpy of the 8-byte hash), reached from lsquic_decompress_certs:724`

**Root cause.** An `ENTRY_CACHED` record is `type (1 byte) || hash (8 bytes)`. After consuming the type byte, `parse_entries()` immediately copies 8 bytes without consulting `in_end`. A record whose type byte is the last byte of the buffer therefore reads 8 bytes past the input. Again, `lsquic_get_certs_count()` performs this check (`if (in_end - in < (int)sizeof(uint64_t)) return -1;`, `src/liblsquic/lsquic_crt_compress.c:462-465`) and `parse_entries()` omits it. The in-tree handshake caller pre-validates with `lsquic_get_certs_count()` (`lsquic_handshake.c:2848`); direct API callers are exposed. The same missing check is reported separately for the `ENTRY_COMMON` copies at :550 and :552.

**Impact.** 8-byte out-of-bounds read past an attacker-supplied buffer (crash / information disclosure) with a truncated ENTRY_CACHED record; direct API callers are exposed, the in-tree caller pre-validates via lsquic_get_certs_count().

---
