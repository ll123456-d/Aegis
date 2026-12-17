# libxls

**Reproduced from**: oss-fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-125
**Upstream report**: [#161](https://github.com/libxls/libxls/issues/161), [#162](https://github.com/libxls/libxls/issues/162)
**Evidence type**: ASAN

---


## Finding 1: xls_getCSS uses an unchecked file-controlled font index: heap-buffer-overflow / use-after-free / null-pointer-offset

- **Severity**: high
- **CWE**: CWE-125
- **Sanitizer**: AddressSanitizer (+ UndefinedBehaviorSanitizer)
- **Location**: `src/xlstool.c:822 in xls_getCSS (inline xls_getColor at :461, :847)`

**Root cause.** xls_getCSS walks pWB->xfs.count XF format records while generating CSS and, for each record, reads fields (color/flag/bold/underline/height/name) of pWB->fonts.font[xf->font-1] using xf->font as an index with no bounds check (xlstool.c lines 822, 847). xf->font comes verbatim from the BIFF XF record's font field, stored by xls_addXF8 (xls.c:691), so it is fully attacker-controlled. The font/xf arrays are realloc-grown during parsing (xls_addFont xls.c:645, xls_addXF8 xls.c:691), so an out-of-range xf->font can read: (1) heap memory beyond the array or from a region already freed by realloc (heap-buffer-overflow / use-after-free); (2) when xf->font==0, xf->font-1 underflows to a huge unsigned value, triggering a UBSAN 'applying non-zero offset to null pointer' and then a zero-page SEGV; the inlined xls_getColor (xlstool.c:461) also crashes on the wild pointer.

**Impact.** An attacker only needs a malformed .xls file (BIFF XF/FONT records) to trigger, in any application using libxls (the xls2csv tool, a web document parser, etc.), upon parsing: (1) process crash/abort (ASAN-confirmed SEGV and abort) i.e. denial of service; (2) out-of-bounds reads that can leak adjacent heap data (font names, color values, format-string pointers, etc.), i.e. information disclosure. Because the defect is a read-only out-of-bounds access (no direct write), full arbitrary code execution is generally not reachable; in production builds (without ASAN) it manifests as predictable crashes or memory-content disclosure.

**Remediation.** In xls_getCSS, validate 1 <= xf->font <= pWB->fonts.count before touching pWB->fonts.font[xf->font-1]; in xls_addXF8, validate the xf->font field while parsing each XF record and reject invalid values. More robustly: run a consistency check over the xfs table after parsing, and ensure the fonts.font array is no longer realloc-moved before xls_open_buffer returns (or cache the actual font pointer each xf references instead of an index). Also replace xls_getCSS's fixed 65535-byte buffer + strcat with a dynamically growing buffer to avoid future out-of-bounds writes.

**Reproduction.**

- PoC file: `id:000001,sig:06,src:000010,time:14190,execs:78226,op:havoc,rep:12`
- Exit code: `1`

```
=================================================================
==1066544==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7d4ff70e2dcc at pc 0x55555567d166 bp 0x7fffffffdbd0 sp 0x7fffffffdbc8
READ of size 2 at 0x7d4ff70e2dcc thread T0
    #0 0x55555567d165 in xls_getCSS /src/libxls/src/xlstool.c:822:100
    #1 0x55555567571c in LLVMFuzzerTestOneInput /src/AEGIS_task/harness.c:43:17
    #2 0x55555569e9d9 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:267:7
    #3 0x55555569e7d9 in LLVMFuzzerRunDriver /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c
    #4 0x55555569e37b in main /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:323:10
    #5 0x7ffff7c89d8f  (/lib/x86_64-linux-gnu/libc.so.6+0x29d8f) (BuildId: 22ca0a83a4004122e30a69b597be96e134068616)
    #6 0x7ffff7c89e3f in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29e3f) (BuildId: 22ca0a83a4004122e30a69b597be96e134068616)
    #7 0x55555558f52d in _start (/work

0x7d4ff70e2dcc is located 3412 bytes after 504-byte region [0x7d4ff70e1e80,0x7d4ff70e2078)
freed by thread T0 here:
    #0 0x55555563309c in realloc /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:81:3
    #1 0x55555568c744 in xls_addXF8 /src/libxls/src/xls.c:691:18
    #2 0x55555568c744 in xls_parseWorkBook /src/libxls/src/xls.c:993:19
    #3 0x55555569acd4 in xls_open_ole /src/libxls/src/xls.c:1507:14
    #4 0x5555556756f8 in LLVMFuzzerTestOneInput /src/AEGIS_task/harness.c:30:24
    #5 0x55555569e9d9 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:267:7

previously allocated by thread T0 here:
    #0 0x55555563309c in realloc /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:81:3
    #1 0x55555568c744 in xls_addXF8 /src/libxls/src/xls.c:691:18
    #2 0x55555568c744 in xls_parseWorkBook /src/libxls/src/xls.c:993:19
    #3 0x55555569acd4 in xls_open_ole /src/libxls/src/xls
```

**Reproducer command.**

```bash
See the top-level reproducer_build_and_run generic steps; this vulnerability command:
# 1) restore the POC
xxd -r -p > poc.bin <<'HEX'
d0cf11e0a1b11ae1000000000000000000000000000000003e000300feff0900060000000000000000000000010000000100000000000000001000002000000001000000feffffff0000000000000000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdffffff23000000030000000400000005000000060000000700000008000000090000000a0000000b0000000c0000000d0000000e0000000f000000100000001100000012000000130000001400000015000000160000001700000018000000190000001a0000001b0000001c0000001d0000001e0000001f000000fefffffffeffffff22000000fefffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff52006f006f007400200045006e00740072007900000000000000000000000000000000000000000000000000000000000000000000000000000000000000000016000500ffffffffffffffff020000002008020000000000c00000000000004600000000000000000000000040d0c69d35a4d20121000000000300000000000057006f0072006b0062006f006f006b000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001200020104000000ffffffffffffffff00000000000000000000000000000000000000000000000000000000000000000000000002000000993b0000000000000500530075006d006d0061007200790049006e0066006f0072006d006100740069006f006e000000000000000000000000000000000000000000000000000000280002010100000003000000ffffffff00000000000000000000000000000000000000000000000000000000000000000000000000000000f000000000000000050044006f00630075006d0065006e007400530075006d006d0061007200790049006e0066006f0072006d006100740069006
```

---

## Finding 2: xls_dumpSummary performs unchecked pointer arithmetic on file-controlled offsets while parsing the OLE summary property set: out-of-bounds read / SEGV

- **Severity**: high
- **CWE**: CWE-125
- **Sanitizer**: AddressSanitizer
- **Location**: `src/xls.c:1771 in xls_dumpSummary (called via xls_summaryInfo xls.c:1711)`

**Root cause.** xls_dumpSummary parses the OLE SummaryInformation/DocumentSummaryInformation property sets using pointer arithmetic and reads driven entirely by file-controlled fields with no bounds checks: head->count drives the secList[] loop (xls.c:1751), secList->offset selects the sectionHeader pointer (xls.c:1758), secHead->numProperties drives the properties[] loop (xls.c:1760), plist->sectionOffset selects the property pointer (xls.c:1766), which is then dereferenced in switch(prop->propertyID) (xls.c:1771) and strdup((char*)prop->data+4) (xls.c:1800). The summary/docSummary buffers are a fixed calloc(4096); malformed offsets/counts can move the pointers outside those buffers, causing SEGV (OOB read, 44 cases) and heap-buffer-overflow (READ size 4 wild pointer, 9 cases). This path is reached by the harness via xls_summaryInfo (xls.c:1711) and is a real library bug in a previously uncovered fuzz gap (target rank 3).

**Impact.** An attacker crafts an .xls file with a malicious SummaryInformation property stream and triggers it in any application that calls xls_summaryInfo: (1) process crash/abort (ASAN-confirmed SEGV and abort, 53 crashes) i.e. denial of service; (2) out-of-bounds reads that leak memory beyond the fixed 4096-byte buffer (summary text, heap metadata, adjacent objects), i.e. information disclosure. As with VUL-1, this path is read-only with no direct write primitive, so full RCE is not realistic; the practical impact is DoS + information disclosure.

**Remediation.** Add bounds checks to every pointer operation in xls_dumpSummary: secList->offset must keep secHead fully inside [0, buf_size); secHead->numProperties must keep the properties[] array within the buffer; plist->sectionOffset must keep prop and prop->data+4 fully inside the buffer — on any failure, return without accessing. Also allocate the summary buffer to the stream's actual size (instead of a fixed 4096), carry its length for validation, and cap the string length before strdup.

**Reproduction.**

- PoC file: `id:000000,sig:06,src:000010,time:13311,execs:76370,op:havoc,rep:13`
- Exit code: `1`

```
AddressSanitizer:DEADLYSIGNAL
=================================================================
==1066541==ERROR: AddressSanitizer: SEGV on unknown address 0x7e0ff7242940 (pc 0x55555569d7e3 bp 0x7fffffffdcb0 sp 0x7fffffffdbe0 T0)
==1066541==The signal is caused by a READ memory access.
    #0 0x55555569d7e3 in xls_dumpSummary /src/libxls/src/xls.c:1771:4
    #1 0x55555569d01f in xls_summaryInfo /src/libxls/src/xls.c:1711:2
    #2 0x55555567570c in LLVMFuzzerTestOneInput /src/AEGIS_task/harness.c:38:27
    #3 0x55555569e9d9 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:267:7
    #4 0x55555569e7d9 in LLVMFuzzerRunDriver /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c
    #5 0x55555569e37b in main /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:323:10
    #6 0x7ffff7c89d8f  (/lib/x86_64-linux-gnu/libc.so.6+0x29d8f) (BuildId: 22ca0a83a4004122e30a69b597be96e134068616)
    #7 0x7ffff7c89e3f in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29e3f) (BuildId: 22ca0a83a4004122e30a69b597be96e134068616)
    #8 0x55555558f52d in _start (/work

==1066541==Register values:
rax = 0x00007e0ff70e2948  rbx = 0xffff81f008f1d6b7  rcx = 0x00007e0ff7242943  rdx = 0x0000000000000000  
rdi = 0x00007e0ff7242940  rsi = 0x00007e0ff70e291c  rbp = 0x00007fffffffdcb0  rsp = 0x00007fffffffdbe0  
 r8 = 0x0000000000000001   r9 = 0x00005555556ec3a8  r10 = 0x0000000000130000  r11 = 0x00007e0ff70e2948  
r12 = 0x0000000000000001  r13 = 0x0000000000000000  r14 = 0x00007e0ff70e2940  r15 = 0xffff81f008f1d6bf  
AddressSanitizer can not provide additional info.
SUMMARY: AddressSanitizer: SEGV /src/libxls/src/xls.c:1771:4 in xls_dumpSummary
==1066541==ABORTING
```

**Reproducer command.**

```bash
See the top-level reproducer_build_and_run generic steps; this vulnerability command:
# 1) restore the POC
xxd -r -p > poc.bin <<'HEX'
d0cf11e0a1b11ae1000000000000000000000000000000003e000300feff0900060000000000000000000000010000000100000000000000001000002000000001000000feffffff0000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff14fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdffffff23000000030000000400000005000000060000000700000008000000090000000a0000000b0000000c0000000d0000000e0000000f000000100000001100000012000000130000001400000015000000160000001700000018000000190000001a0000001b0000001c0000001d0000001e0000001f000000fefffffffeffffff22000000fefffffffefffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff52006f006f007400200045006e00740072007900000000000000000000000000000000000000000000000000000000000000000000000000000000000000000016000500ffffffffffffffff020000002008020000000000c00000000000004600000000000000000000000040d0c69d35a4d20121000000000300000000000057006f0072006b0062006f006f006b000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001200020104000000ffffffffffffffff00000000000000000000000000000000000000000000000000000000000000000000000002000000993b0000000000000500530075006d006d0061007200790049006e0066006f0072006d006100740069006f006e000000000000000000000000000000000000000000000000000000280002010100000003000000ffffffff00000000000000000000000000000000000000000000000000000000000000000000000000000000f000000000000000050044006f00630075006d0065006e007400530075006d006d0061007200790049006e0066006f0072006d006100740069006
```

---
