# miniz

**Reproduced from**: oss-fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-190
**Upstream report**: [#387](https://github.com/richgel999/miniz/issues/387)
**Evidence type**: UBSAN

---


## Finding 1: miniz ZIP parser EOCD back-scan loop signed/unsigned promotion bug yields negative file offset -> UBSAN pointer-overflow (undefined behavior)

- **Severity**: medium
- **CWE**: CWE-190 (Integer Overflow) / CWE-682 (Incorrect Calculation) -> CWE-786 (Access of Memory Location Before Start of Buffer)
- **Sanitizer**: UndefinedBehaviorSanitizer (UBSAN)
- **Location**: `miniz_zip.c:643 mz_zip_reader_locate_header_sig() 'cur_file_ofs = MZ_MAX(cur_file_ofs - (sizeof(buf_u32) - 3), 0)'; trigger point miniz_zip.c:1040-1041 mz_zip_mem_read_func() 'memcpy(pBuf, pMem + file_ofs, s)'`

**Root cause.** mz_zip_reader_locate_header_sig() scans backward from the end of the archive for the End-Of-Central-Directory signature. Line 643 computes cur_file_ofs = MZ_MAX(cur_file_ofs - (sizeof(buf_u32) - 3), 0), where buf_u32 is a 4096-byte stack buffer and the subtrahend (sizeof(buf_u32)-3)=4093 is of type size_t (unsigned 64-bit). When the mz_int64 cursor cur_file_ofs is mixed with unsigned 4093, the usual arithmetic conversions evaluate the subtraction in the unsigned 64-bit domain: as soon as the cursor steps below 4093 (e.g. 4081), 4081-4093 underflows to a huge value such as 0xfffffffffffffff4. MZ_MAX(((a)>(b))?(a):(b)) also compares in the unsigned domain, mistakes that huge value for being >0 and does not clamp it; assigned back to mz_int64 it becomes a negative offset (-12/-24/-4092 depending on archive_size mod 4093). On the next iteration the negative offset is handed to the read callback mz_zip_mem_read_func() (whose file_ofs parameter is mz_uint64, re-materializing -12 as 0xfffffffffffffff4); the memcpy source-address expression pMem+file_ofs at lines 1040-1041 performs pointer arithmetic before the start of the allocated object -- C undefined behavior that UBSAN reports as 'Pointer arithmetic overflowed bounds' and, with -fno-sanitize-recover=all, turns into __builtin_trap -> SIGILL.

**Impact.** Any miniz application that hands attacker-controlled in-memory bytes to mz_zip_reader_init_mem() for ZIP parsing (online archive preview/scanners, OTA/firmware unpackers, document decoders, ...) crashes deterministically in the library when given a malformed archive whose back-scan windows contain no valid EOCD -- the smallest trigger is only 4097 bytes and needs no ZIP structure at all. In builds that enable UBSAN/CFI the process dies with SIGILL (denial of service). The s=(file_ofs>=m_archive_size)?0:... guard at mz_zip_mem_read_func line 1040 keeps the actual memcpy length at 0, so no ASAN-level out-of-bounds read/write or info leak was observed; nevertheless the negative-offset pointer arithmetic is genuine undefined behavior in library code, and compiler no-wrap assumptions (or other read callbacks / call paths without this guard) could turn it into an out-of-bounds read in the future.

**Remediation.** Fix the type-promotion underflow in the back-scan loop. Do either or both: 1) At miniz_zip.c:643 perform the subtraction explicitly in the signed domain and clamp there, e.g. cur_file_ofs = cur_file_ofs - (mz_int64)(sizeof(buf_u32) - 3); if (cur_file_ofs < 0) cur_file_ofs = 0; (or write cur_file_ofs = MZ_MAX(cur_file_ofs - (mz_int64)(sizeof(buf_u32)-3), 0) so MZ_MAX compares signed values too); 2) In mz_zip_mem_read_func() and other read callbacks, treat file_ofs as signed and return 0 immediately when it is negative, so a negative offset can never reach the pMem+file_ofs pointer arithmetic. Adding an explicit (mz_int64) cast plus a signed zero-clamp in locate_header_sig is the minimal robust fix.

**Reproduction.**

- Exit code: `132`

```
== AFL+ASAN+UBSAN build build/zip_fuzzer measured ==
$ env ASAN_OPTIONS=abort_on_error=1:symbolize=0:detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./build/zip_fuzzer /tmp/poc_min.bin
/bin/bash: line N: 3582869 Illegal instruction     (stdout/stderr empty: UBSAN inline __builtin_trap, -fno-sanitize-recover=all has no text)
exit_code=132

== self-contained UBSAN text-mode repro measured (same defect, different termination style) ==
$ ./repro_zip /tmp/poc_min.bin
miniz_zip.c:1040:63: runtime error: addition of unsigned offset to 0x621000001500 overflowed to 0x621000000504
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior miniz_zip.c:1040:63 in
exit_code=1 (exits after the UBSAN recover mode report)

== gdb -batch capture (same-origin evidence as the AFL build) ==
Program received signal SIGILL, Illegal instruction.
__clang_trap_msg$Undefined Behavior Sanitizer$Pointer arithmetic overflowed bounds () at /src/miniz_zip.c:1041
#0 __clang_trap_msg$Undefined Behavior Sanitizer$Pointer arithmetic overflowed bounds (miniz_zip.c:1041)
#1 mz_zip_mem_read_func (file_ofs=18446744073709547524 /* -4092 = 0xfffffffffffff004 */) at miniz_zip.c:1040
#2 mz_zip_reader_locate_header_sig (record_sig=101010256 /* PK\x05\x06 */, record_size=22) at miniz_zip.c:620
#3 mz_zip_reader_read_central_dir at miniz_zip.c:685
#4 mz_zip_reader_init_mem (pZip=..., pMem=..., size@entry=4097, flags@entry=0) at miniz_zip.c:1069
#5 LLVMFuzzerTestOneInput (data=..., size=4097) at tests/zip_fuzzer.c:24
```

**Reproducer command.**

```bash
set -e
# =====================================================================
# standalone reproduction of miniz 3.1.2 VUL-001 (EOCD back-scan unsigned underflow -> UBSAN pointer-overflow)
# runnable on any machine. Requires: clang + python3 + miniz 3.1.2 source
# (https://github.com/richgel999/miniz , version 3.1.2).
# =====================================================================

# 1) generate the minimal trigger input: 4097 bytes all 'A', containing no ZIP signature
python3 -c "open('poc.bin','wb').write(b'A'*4097)"

# 2) self-contained reproducer (only calls the public API mz_zip_reader_init_mem + reader_end)
cat > repro.c <<'CEOF'
#include <stdio.h>
#include <stdlib.h>
#include "miniz.h"
int main(int argc, char **argv)
{
    if (argc < 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    unsigned char *buf = (unsigned char *)malloc((size_t)n);
    if (!buf) return 2;
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) return 2;
    fclose(f);
    mz_zip_archive zip;
    mz_zip_zero_struct(&zip);
    mz_zip_reader_init_mem(&zip, buf, (size_t)n, 0);   /* trigger point */
    mz_zip_reader_end(&zip);
    free(buf);
    return 0;
}
CEOF

# 3) generate an empty export header in the miniz source tree (same as the upstream ossfuzz.sh), then compile
printf '#ifndef MINIZ_EXPORT\n#define MINIZ_EXPORT\n#endif\n' > miniz_export.h
clang -O1 -g -fsanitize=address -fsanitize=undefined -fsanitize-undefined-trap-on-error \
      -I. repro.c miniz.c miniz_zip.c miniz_tinfl.c miniz_tdef.c -o repro

# 4) run -> UBSAN 'Pointer arithmetic overflowed bounds' -> SIGILL, exit 132
./repro poc.bin
echo "repro exit_code=$? (expected 132 = SIGILL)"
```

---
