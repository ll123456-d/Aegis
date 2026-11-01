# Mupen64Plus-Core

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-119, CWE-758
**Upstream report**: (withheld)
**Evidence type**: AddressSanitizer, UndefinedBehaviorSanitizer

---

## Finding 1: [Mupen64Plus-Core] Heap-buffer-overflow read in D64 system-data parsing: missing length check before reading ram_lba_start (CWE-119)

- **Severity**: high
- **CWE**: CWE-119
- **Location**: `scan_and_expand_disk_format /src/mupen64plus/src/device/dd/disk.c:544:34`

**Root cause.** `scan_and_expand_disk_format()` in `src/device/dd/disk.c` classifies a 64DD disk image from its total file length. Any length that is not exactly the MAME dump size (`0x0435B0C0`) or the SDK dump size (`0x03DEC800`) is treated as a D64 image, and the D64 branch reads the 16-bit big-endian `ram_lba_start` field at offset `0xE2` of `struct dd_sys_data` directly from the caller's buffer. The only preceding bound check (`disk.c:440`) proves that the first `0x20` bytes of a block exist, not that the `0xE8`-byte system-data block does, so a 227-byte input makes the 2-byte load at `0xE2` straddle the end of the heap allocation. AddressSanitizer reports a heap-buffer-overflow READ of size 2 at `disk.c:544`.

**Impact.** likely -- attacker-controlled file length determines how far past the file-sized heap allocation the D64 branch reads (1..24 bytes observed); reachable from the production loaders with an exactly file-sized buffer

---

## Finding 2: [Mupen64Plus-Core] Out-of-bounds array index in LBAToByteA: unchecked virtual-zone sentinel indexes DiskTypeZones and zone_sec_size_phys (CWE-758)

- **Severity**: high
- **CWE**: CWE-758
- **Location**: `LBAToByteA /src/mupen64plus/src/device/dd/disk.c:142:25 (VZoneToPZone -> DiskTypeZones[disktype][4294967295]), called from /src/mupen64plus/src/device/dd/disk.c:551:24`

**Root cause.** In the D64 path of `scan_and_expand_disk_format()` the RAM area size is computed with `LBAToByteA(disk_type, 24 + ram_lba_start, ram_lba_end + 1 - ram_lba_start)`, where `ram_lba_start` and `ram_lba_end` are fully attacker-controlled 16-bit big-endian fields. `LBAToByteA()` calls `LBAToVZoneA()`, which returns `(uint32_t)-1` when the LBA is not smaller than any of the 16 `VZoneLBATable` entries; that sentinel is passed unchanged to `VZoneToPZone(vzone, disktype)`, i.e. `DiskTypeZones[disktype][4294967295]`, an out-of-bounds read of a `const uint32_t[16]` array. The resulting `pzone` is then used to index `zone_sec_size_phys[9]`. UBSan reports `index 4294967295 out of bounds for type 'const uint32_t[16]'` at `disk.c:142:25`.

**Impact.** likely -- ram_lba_start/ram_lba_end (16-bit fields) select an LBA past the last VZoneLBATable entry, so LBAToVZoneA returns (uint32_t)-1 and VZoneToPZone indexes a const uint32_t[16] table out of bounds; the resulting pzone also indexes zone_sec_size_phys out of bounds, corrupting the computed blocksize/offset

---

## Finding 3: [Mupen64Plus-Core] Heap-buffer-overflow read in D64 system-data parsing: missing length check before reading ram_lba_end (CWE-119)

- **Severity**: high
- **CWE**: CWE-119
- **Location**: `scan_and_expand_disk_format /src/mupen64plus/src/device/dd/disk.c:545:32`

**Root cause.** `scan_and_expand_disk_format()` in `src/device/dd/disk.c` treats every file length that is not exactly the MAME dump size (`0x0435B0C0`) or the SDK dump size (`0x03DEC800`) as a D64 image. In the D64 branch it reads the 16-bit big-endian `ram_lba_end` field at offset `0xE4` of `struct dd_sys_data` from the caller's buffer without verifying that the buffer contains the `0xE8`-byte structure. A 228-byte input passes the 32-byte header check and then performs a 2-byte load at `0xE4`, entirely past the end of the 228-byte heap allocation. AddressSanitizer reports a heap-buffer-overflow READ of size 2 at `disk.c:545`.

**Impact.** likely -- attacker-controlled file length determines how far past the file-sized heap allocation the D64 branch reads (1..24 bytes observed); reachable from the production loaders with an exactly file-sized buffer

---

## Finding 4: [Mupen64Plus-Core] Heap-buffer-overflow read in D64 system-data parsing: missing length check before reading rom_lba_end (CWE-119)

- **Severity**: high
- **CWE**: CWE-119
- **Location**: `scan_and_expand_disk_format /src/mupen64plus/src/device/dd/disk.c:543:32`

**Root cause.** `scan_and_expand_disk_format()` in `src/device/dd/disk.c` treats every file length that is not exactly the MAME dump size (`0x0435B0C0`) or the SDK dump size (`0x03DEC800`) as a D64 image. In the D64 branch it reads the 16-bit big-endian `rom_lba_end` field at offset `0xE0` of `struct dd_sys_data` from the caller's buffer without verifying that the buffer contains the `0xE8`-byte structure. A 219-byte input passes the 32-byte header check and then performs a 2-byte load at `0xE0`, five bytes past the end of the 219-byte heap allocation. AddressSanitizer reports a heap-buffer-overflow READ of size 2 at `disk.c:543`.

**Impact.** likely -- attacker-controlled file length determines how far past the file-sized heap allocation the D64 branch reads (1..24 bytes observed); reachable from the production loaders with an exactly file-sized buffer

---
