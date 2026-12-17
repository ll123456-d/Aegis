# libconfini

**Reproduced from**: oss-fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-122
**Upstream report**: [#20](https://github.com/madmurphy/libconfini/issues/20)
**Evidence type**: ASAN

---


## Finding 1: Heap buffer overflow in libconfini strip_ini_cache: unconditional 1-byte write at ini_source[ini_length]

- **Severity**: high
- **CWE**: CWE-122
- **Sanitizer**: AddressSanitizer
- **Location**: `src/confini.c:2621:25 in strip_ini_cache`

**Root cause.** strip_ini_cache() executes `ini_source[ini_length] = '\0'` (src/confini.c:2621) as its first statement, appending a NUL terminator at the end of the caller's buffer before any bounds check. The function's own documentation (src/confini.c:2556-2570) requires the caller to provide a buffer of at least ini_length+1 bytes, but the library's own bundled utility example examples/utilities/load_ini_buffer.h allocates exactly `malloc(ini_length)` bytes. So any consumer who follows the official example contract over-writes the heap by exactly 1 byte (always a '\0') past the end of the allocation on every non-empty input. AddressSanitizer reports the write landing '0 bytes to the right of N-byte region'.

**Impact.** Any application that uses the library the way the bundled load_ini_buffer.h utility does will deterministically corrupt 1 heap byte immediately after the input allocation on every non-empty INI parse. The written value is always NUL, but it tramples adjacent heap chunk metadata/redzones, causing crashes (DoS), heap-layout corruption, and potentially feeding further out-of-bounds access or undefined behavior.

**Remediation.** Fix the contract mismatch at the library level: (1) correct the bundled utility examples/utilities/load_ini_buffer.h to allocate `malloc(ini_length + 1)` so it matches the documented API requirement (ini_length+1 bytes); (2) make the `ini_source[ini_length] = '\0'` write safe — enforce and document that callers must pass a buffer with capacity >= ini_length+1 and fix every bundled caller; if the API cannot change, validate ini_length against the actual buffer capacity at entry; (3) also fix the UTF-8 BOM probe (src/confini.c:2636-2640), which can read out of bounds for ini_length < 3, by gating the probe behind an `ini_length >= 3` check.

**Reproduction.**

Trigger path 1: Primary trigger: 1-byte input '[' (0x5b) → INI_DEFAULT_FORMAT branch
- PoC file: `crash-1e5c2f367f02e47a8c160cda1cd9d91decbac441`
- PoC note: The crash file is exactly 1 byte: 0x5b. The harness allocates a malloc(size)=1-byte buffer, copies the byte in, then calls strip_ini_cache with ini_length=1; the function writes ini_source[1]='\0', which lands past the 1-byte allocation. First byte 0x5b & 1 == 1 selects the INI_DEFAULT_FORMAT dialect branch.
- Exit code: `134`

```
=================================================================
==692673==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000051 at pc 0x55ef59ca6731 bp 0x7ffe768c2390 sp 0x7ffe768c2388
WRITE of size 1 at 0x602000000051 thread T0
    #0 0x55ef59ca6730 in strip_ini_cache /src/libconfini/src/confini.c:2621:25
    #1 0x55ef59ca292a in LLVMFuzzerTestOneInput /tmp/vulnpilot_v2/tasks/03050f8278cd4b1b/harness.c:182:2
    #2 0x55ef59bcb3a3 in fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) (/tmp/vulnpilot_v2/tasks/03050f8278cd4b1b/build/confini_fuzzer+0x4c3a3)
    #3 0x55ef59bb511f in fuzzer::RunOneTest(fuzzer::Fuzzer*, char const*, unsigned long) (/tmp/vulnpilot_v2/tasks/03050f8278cd4b1b/build/confini_fuzzer+0x3611f)
    #4 0x55ef59bbae76 in fuzzer::FuzzerDriver(int*, char***, int (*)(unsigned char const*, unsigned long)) (/tmp/vulnpilot_v2/tasks/03050f8278cd4b1b/build/confini_fuzzer+0x3be76)
    #5 0x55ef59be4c92 in main (/tmp/vulnpilot_v2/tasks/03050f8278cd4b1b/build/confini_fuzzer+0x65c92)

0x602000000051 is located 0 bytes to the right of 1-byte region [0x602000000050,0x602000000051)
allocated by thread T0 here:
    #0 0x55ef59c67a1e in malloc (/tmp/vulnpilot_v2/tasks/03050f8278cd4b1b/build/confini_fuzzer+0xe8a1e)
    #1 0x55ef59ca281a in LLVMFuzzerTestOneInput /tmp/vulnpilot_v2/tasks/03050f8278cd4b1b/harness.c:142:16

SUMMARY: AddressSanitizer: heap-buffer-overflow .../src/confini.c:2621:25 in strip_ini_cache
==692673==ABORTING
```


Trigger path 2: Duplicate trigger: 1-byte input LF (0x0a) → INI_UNIXLIKE_FORMAT branch (same root cause)
- PoC file: `crash-adc83b19e793491b1c6ea0fd8b46cd9f32e592fc`
- PoC note: The crash file is exactly 1 byte: 0x0a (newline). Identical to the primary trigger: strip_ini_cache writes ini_source[1]='\0' past a 1-byte allocation. First byte 0x0a & 1 == 0 selects the INI_UNIXLIKE_FORMAT dialect branch, confirming the defect is dialect-independent and fires on every non-empty input.
- Exit code: `134`

```
=================================================================
==692678==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000051 at pc 0x55c4d1e77731 bp 0x7ffd20888bb0 sp 0x7ffd20888ba8
WRITE of size 1 at 0x602000000051 thread T0
    #0 0x55c4d1e77730 in strip_ini_cache /src/libconfini/src/confini.c:2621:25
    #1 0x55c4d1e7392a in LLVMFuzzerTestOneInput /tmp/vulnpilot_v2/tasks/03050f8278cd4b1b/harness.c:182:2
    #2 0x55c4d1d9c3a3 in fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) (/tmp/vulnpilot_v2/tasks/03050f8278cd4b1b/build/confini_fuzzer+0x4c3a3)
    #3 0x55c4d1d8611f in fuzzer::RunOneTest(fuzzer::Fuzzer*, char const*, unsigned long) (/tmp/vulnpilot_v2/tasks/03050f8278cd4b1b/build/confini_fuzzer+0x3611f)
    #4 0x55c4d1d8be76 in fuzzer::FuzzerDriver(int*, char***, int (*)(unsigned char const*, unsigned long)) (/tmp/vulnpilot_v2/tasks/03050f8278cd4b1b/build/confini_fuzzer+0x3be76)
    #5 0x55c4d1db5c92 in main (/tmp/vulnpilot_v2/tasks/03050f8278cd4b1b/build/confini_fuzzer+0x65c92)

0x602000000051 is located 0 bytes to the right of 1-byte region [0x602000000050,0x602000000051)
allocated by thread T0 here:
    #0 0x55c4d1e38a1e in malloc (/tmp/vulnpilot_v2/tasks/03050f8278cd4b1b/build/confini_fuzzer+0xe8a1e)
    #1 0x55c4d1e7381a in LLVMFuzzerTestOneInput /tmp/vulnpilot_v2/tasks/03050f8278cd4b1b/harness.c:142:16

SUMMARY: AddressSanitizer: heap-buffer-overflow .../src/confini.c:2621:25 in strip_ini_cache
==692678==ABORTING
```

**Reproducer command.**

```bash
# Reproduce: Heap buffer overflow in libconfini strip_ini_cache: unconditional 1-byte write a
# POC was extracted from the actual crash/seed input file and embedded
# below so you can replay it on your own machine. Save it and run:
#
#   printf '<base64>' | base64 -d > poc.txt
#   ./a -runs=1 poc.txt
#
printf '%s' 'Ww==' | base64 -d > poc.txt
# Trigger the bug with your locally built target (same sanitizer config as the analysis):
./a -runs=1 poc.txt
```

---
