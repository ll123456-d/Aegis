# libming

**Reproduced from**: oss-fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-787, CWE-770
**Upstream report**: [#448](https://github.com/libming/libming/issues/448), [#449](https://github.com/libming/libming/issues/449)
**Evidence type**: ASAN

---


## Finding 1: Heap out-of-bounds write in SWF header RECT parsing (unbounded rectlen in r_readc)

- **Severity**: high
- **CWE**: CWE-787
- **Sanitizer**: AddressSanitizer
- **Location**: `src/blocks/fromswf.c:264 (r_readc), triggered from rect() at fromswf.c:169 via getbits() at fromswf.c:143`

**Root cause.** newSWFPrebuiltClip_fromInput() parses the SWF file header by calling rect() in fromswf.c to decode the frame rectangle (RECT). rect() uses getbits() to read nbits and each coordinate bit-by-bit from the input stream. getbits() keeps calling the readc callback (r_readc) to refill bytes even after the input stream is exhausted (EOF), and r_readc() writes every byte it reads into the fixed 9-byte char rect[9] array inside struct swfile, indexing it with rectlen which only ever increments and has no upper bound check. By controlling the input so that the nbits width is large / the input is truncated early, an attacker can make the getbits loop call r_readc indefinitely, writing 0xFF (EOF bytes) past the end of the rect array — a heap out-of-bounds write.

**Impact.** An attacker only needs an 8-byte malformed SWF (or any truncated SWF header) to make libming perform a heap out-of-bounds write while parsing the header RECT, overwriting the fields following the rect array inside struct swfile (rectlen, the input pointer, frames/rate, compressed, zbuf/zptr/zend, etc.). Observed: (1) ASAN reports a WRITE of size 1 that lands 199 bytes past the 88-byte allocation, and after the OOB write clobbers the swfile input pointer a later SWFInput_getChar dereferences a wild pointer and causes a SEGV; (2) the same input crashes with SIGSEGV under a non-sanitizer build, proving real memory corruption rather than pure UB. Applications that embed libming to parse untrusted SWF (server-side processing of user-uploaded Flash, browser plugins) can be remotely crashed with a single malicious file (DoS); combined with heap-layout control the OOB write has potential for arbitrary code execution.

**Remediation.** Add an upper bound check for rectlen in the r_readc()/getbits() path: reset rectlen before rect() parses and check rectlen < sizeof(sp->rect) before writing in r_readc; or remove the storage of read bytes into sp->rect entirely (the array is only a temporary record). A more robust fix is to validate the input length in openswf() before reading the RECT and to stop parsing on EOF instead of continuing with 0xFF padding. Also detect the EOF return of getbits()'s readc and break the loop.

**Reproduction.**

- PoC file: `fuzz_out/default/crashes/id:000001,sig:04,src:000000,time:7,execs:62,op:havoc,rep:16 (SHA1 c8aa6cbb8e7b1001...)`
- Exit code: `1`

```
=================================================================
==3342068==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60800000013f at pc 0x55555564cd27 bp 0x7fffffffdc60 sp 0x7fffffffdc58
WRITE of size 1 at 0x60800000013f thread T0
    #0 0x55555564cd26 in r_readc /work:264:34
    #1 0x55555564d0ed in getbits /work:143:18
    #2 0x55555564d0ed in rect /work:169:9
    #3 0x55555564be76 in openswf /work:303:2
    #4 0x55555564be76 in newSWFPrebuiltClip_fromInput /work:1302:8
    #5 0x5555556592d9 in LLVMFuzzerTestOneInput /work:92:9
    #6 0x555555688b13 in main /work:20:17

0x60800000013f is located 199 bytes to the right of 88-byte region [0x608000000020,0x608000000078)
allocated by thread T0 here:
    #0 0x5555555fb28e in __interceptor_malloc
    #1 0x55555564bc5d in openswf /work:271:41

SUMMARY: AddressSanitizer: heap-buffer-overflow /work:264:34 in r_readc
==3342068==ABORTING
```

**Reproducer command.**

```bash
# reproduce vuln-1: run the 8-byte POC on the ASAN-built libming SWF parser
# (verify_asan_only is an ASAN-only build: clang -O1 -g -fsanitize=address compiles libming src/*.c and blocks/*.c,
#   link harness.c (LLVMFuzzerTestOneInput) + verify_main.c file driver)
printf '\x00\x08\x00\x08\x00\x01\x64\xd7' > poc_rect_hbo.bin
./verify_asan_only poc_rect_hbo.bin
# expected: AddressSanitizer: heap-buffer-overflow ... in r_readc (fromswf.c:264), exit 1 (134 with abort_on_error=1)
# you can also reproduce directly against the original fuzz target (ASAN+UBSAN, AFL++ build): ./ming_swf_parser_fuzzer poc_rect_hbo.bin -> SIGILL exit 132
```

---

## Finding 2: readtag_file performs oversized allocation from unvalidated extended tag length (allocation-size-too-big)

- **Severity**: medium
- **CWE**: CWE-770
- **Sanitizer**: AddressSanitizer
- **Location**: `src/blocks/fromswf.c:347 (readtag_file, malloc(res->size)), called from newSWFPrebuiltClip_fromInput at fromswf.c:1313/1320`

**Root cause.** The low 6 bits of an SWF tag header encode the length; when equal to 63 it signals a long tag requiring a 4-byte extended length. readtag_common() reads that extended length with readint4(); when the input is at EOF, SWFInput_getChar returns -1 which is cast to unsigned char 0xFF, and four 0xFF bytes assemble to 0xFFFFFFFF (int -1). readtag_file() then calls malloc(res->size) without any validation; res->size is sign-extended from int -1 to size_t 0xFFFFFFFFFFFFFFFF, requesting ~16 EiB. ASAN reports requested allocation size 0xffffffffffffffff (allocation-size-too-big) and aborts; under a non-sanitizer build malloc fails and returns NULL, and the subsequent SWFInput_read(input, NULL, huge length) hits memcpy → SIGSEGV. This is the same class as the historical CVE-2018-7876 (libming memory exhaustion on malformed tags).

**Impact.** An attacker who crafts an SWF with a long-tag header (low 6 bits = 63) followed by a truncated body makes libming attempt to allocate ~16 EiB: under ASAN the process aborts immediately with allocation-size-too-big (crash); under a non-sanitizer build malloc returns NULL and the subsequent SWFInput_read(input, NULL, huge) memcpy triggers SIGSEGV. The real impact is denial of service (parsing a malicious SWF crashes / fails allocation). Since the crash happens at the allocation stage, no information leak or code execution was observed; however on 32-bit / memory-limited systems the oversized allocation request can crash the process or exhaust system memory — a DoS vulnerability. This location corresponds directly to the historical libming CVE-2018-7876 (readtag_file memory exhaustion).

**Remediation.** Validate res->size in readtag_file() (or readtag_common()): reject negative sizes, 0xFFFFFFFF, or sizes exceeding the remaining input length / a sane cap (e.g. 64MB) and skip the tag instead of calling malloc. More fundamentally, make readint4() distinguish EOF from real data and add a consistency check on input length at the openswf()/readtag layer; also use size_t unsigned semantics instead of int to avoid sign-extension of -1 to size_t.

**Reproduction.**

- PoC file: `fuzz_out/default/crashes/id:000002,sig:04,src:000000,time:22,execs:76,op:havoc,rep:2 (32 bytes, SHA1 6070416fc0b590bd...)`
- Exit code: `134`

```
=================================================================
==3343195==ERROR: AddressSanitizer: requested allocation size 0xffffffffffffffff (0x800 after adjustments for alignment, red zones etc.) exceeds maximum supported size of 0x10000000000 (thread T0)
    #0 0x5555555fb28e in __interceptor_malloc (/tmp/verify_asan_only+0xa728e)
    #1 0x55555564c34b in readtag_file /work:347:49
    #2 0x55555564c34b in newSWFPrebuiltClip_fromInput /work:1320:9
    #3 0x5555556592d9 in LLVMFuzzerTestOneInput /work:92:9
    #4 0x555555688b13 in main /work:20:17

==3343195==HINT: if you don't care about these errors you may set allocator_may_return_null=1
SUMMARY: AddressSanitizer: allocation-size-too-big (/tmp/verify_asan_only+0xa728e) in __interceptor_malloc
==3343195==ABORTING
```

**Reproducer command.**

```bash
# reproduce vuln-2 (both POCs work):
printf '\x01\x00\xca\x09\x01\x00\x01\x00\x3f\x00' > poc_allocsize.bin
./verify_asan_only poc_allocsize.bin
# expected: AddressSanitizer: requested allocation size 0xffffffffffffffff ... in readtag_file (fromswf.c:347), exit 134
# 32-byte variant:
printf 'FWSSSSSSSSSSSSSSSSSSTSSSSSSSSSSS\x05' > poc_allocsize32.bin
./verify_asan_only poc_allocsize32.bin
```

---
