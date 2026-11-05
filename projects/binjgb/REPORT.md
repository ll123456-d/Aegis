# BinjGB

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-416
**Upstream report**: filed upstream (issue numbers are listed in Section 8 of the top-level README)
**Evidence type**: AddressSanitizer

---

## Finding 1: heap-use-after-free in emulator_new ROM parser: MMM01 cart slot keeps a stale CartInfo->data pointer after file_data_resize()

- **Severity**: high
- **CWE**: CWE-416
- **Location**: `src/emulator.c:4768 log_cart_info (memchr on cart_info->data + TITLE_START_ADDR 0x134); free site src/common.c:71 file_data_resize (realloc), called from src/emulator.c:1208 get_cart_infos`

**Root cause.** get_cart_infos() (src/emulator.c:1181) computes max_file_size from the header-declared ROM size and calls file_data_resize(&e->file_data, max_file_size) (src/emulator.c:1208) when it exceeds the actual file size; the xrealloc in file_data_resize() (src/common.c:71) moves/frees the ROM buffer. The MMM01 branch executes 'goto done;' (src/emulator.c:1193) before 'e->cart_info_count++' (src/emulator.c:1195), so the selected MMM01 cart slot is never covered by the post-resize pointer-fix loop (src/emulator.c:1210) and keeps a data pointer into the freed buffer. set_cart_info() installs that stale CartInfo as e->cart_info, and init_emulator() immediately calls log_cart_info() (src/emulator.c:4836), whose memchr() (src/emulator.c:4768) reads freed heap memory. AddressSanitizer reports a heap-use-after-free (READ of size 10, 308 bytes inside a 32768-byte region).

**Impact.** A crafted Game Boy ROM (MMM01 cart type plus a header-declared ROM size larger than the padded input) deterministically aborts emulator_new() under ASan (denial of service). In a non-sanitizer build the same stale pointer is used by memchr()/memcpy(), up to TITLE_MAX_LENGTH (16) bytes of stale heap are copied and printed to stdout (stale-memory disclosure), and later ROM reads through cart_info->data keep using the freed buffer.

**Remediation.** Increment e->cart_info_count before the MMM01 'goto done;' so the post-resize pointer-fix loop also rebases the MMM01 CartInfo's data pointer onto the new allocation; optionally assert cart_infos[i].data == file_data.data + offset after the loop.

---
