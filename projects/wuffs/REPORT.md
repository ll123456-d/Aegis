# wuffs

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-476
**Upstream report**: [#178](https://github.com/google/wuffs/issues/178)
**Evidence type**: UBSAN

---


## Finding 1: Wuffs Netpbm decoder accepts width=0; NULL+0 pointer arithmetic on an empty pixel row in swizzle_hard (UBSan UB, SIGILL crash under sanitizer builds)

- **Severity**: low
- **CWE**: CWE-476
- **Sanitizer**: UndefinedBehaviorSanitizer (pointer-overflow); manifested as SIGILL (ud1 trap) in the AFL++ ASan/UBSan build
- **Location**: `release/c/wuffs-unsupported-snapshot.c:1920 in wuffs_base__slice_u8__subslice_i, called from wuffs_netpbm__decoder__swizzle_hard at :67152 (DSL: std/netpbm/decode_netpbm.wuffs swizzle_hard)`

**Root cause.** The Netpbm header parser (do_decode_frame_config in decode_netpbm.wuffs) only bounds width/height/max_value to 24-bit ranges and never rejects 0, so a P6 file with width=0 is treated as a legitimate image. For a P6 file with maxval 65535 the decoder uses BGRA_NONPREMUL_4X16LE as the source pixel format and takes the swizzle_hard path: width=0 makes the pixel buffer length 0, so tab.row_u32() returns an empty row slice (ptr=NULL, len=0); then i = dst_x * dst_bytes_per_pixel = 0, the condition i <= dst.length() holds, and dst = dst[0..] is executed, which evaluates s.ptr + i (i.e. NULL + 0) inside the generated wuffs_base__slice_u8__subslice_i. Pointer arithmetic on a null pointer (even adding 0) is undefined behavior in C; UBSan reports 'applying zero offset to null pointer'. In the sanitizer build (-fno-sanitize-recover=all) the check is lowered to a ud1 trap and the process dies with SIGILL; in a normal build NULL+0 simply yields NULL on x86-64, the swizzler writes 0 bytes, and the call returns ok — harmless.

**Impact.** Any attacker-controlled PPM/P6 input with maxval 65535 and width 0 (as small as 21 bytes) crashes the sanitizer-instrumented process with SIGILL (denial of service). In normal release builds there is no memory corruption and no code execution — only the UBSan-flagged undefined behavior remains, so the practical risk is low.

**Remediation.** Fix on the decoder side: (1) explicitly reject width==0 / height==0 after the header parse in do_decode_frame_config (return an error status such as '#unsupported Netpbm file'); (2) additionally harden the base helper wuffs_base__slice_u8__subslice_i so that when s.ptr is NULL it returns the empty slice without computing s.ptr + i, eliminating NULL-pointer-arithmetic UB for any caller. Both are recommended — the first rejects malformed images at the source, the second defends future codecs.

**Reproduction.**

Trigger path 1: Primary trigger: 21-byte P6/PPM, width=0, maxval=65535
- PoC file: `id:000000,sig:04,src:000005,time:3841,execs:84981,op:havoc,rep:4`
- Exit code: `132`

```
=== AFL++ build (build/out/wuffs_netpbm_fuzzer) ===
$ build/out/wuffs_netpbm_fuzzer <crash file>
Illegal instruction     (shell: "Illegal instruction", exit=132 = 128+4, SIGILL)
(no stdout/stderr output: the UB check is lowered to a silent ud1 trap)

=== Plain clang-14 ASan+UBSan build (build/out/netpbm_plain_asan) ===
$ build/out/netpbm_plain_asan <crash file>
- <crash file> fuzz/c/std/../../../release/c/wuffs-unsupported-snapshot.c:1920:44: runtime error: applying zero offset to null pointer
    #0 0x55555563e03b in wuffs_base__slice_u8__subslice_i .../release/c/wuffs-unsupported-snapshot.c:1920:44
    #1 0x55555563e03b in wuffs_netpbm__decoder__swizzle_hard .../release/c/wuffs-unsupported-snapshot.c:67152:15
    #2 0x55555563e03b in wuffs_netpbm__decoder__do_decode_frame .../release/c/wuffs-unsupported-snapshot.c:66976:20
    #3 0x55555563e03b in wuffs_netpbm__decoder__decode_frame .../release/c/wuffs-unsupported-snapshot.c:66888:34
    #4 0x555555641660 in wuffs_base__image_decoder__decode_frame .../release/c/wuffs-unsupported-snapshot.c:19777:14
    #5 0x555555641660 in fuzz_image_decoder .../fuzz/c/std/../fuzzlib/fuzzlib_image_decoder.c:94:16
    #6 0x555555641660 in fuzz .../fuzz/c/std/netpbm_fuzzer.c:60:10
    #7 0x55555563f651 in llvmFuzzerTestOneInput .../fuzz/c/std/../fuzzlib/fuzzlib.c:97:21
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior .../wuffs-unsupported-snapshot.c:1920:44 in
exit=134 (SIGABRT from UBSan)
```


Trigger path 2: Trigger 2: 26-byte P6/PPM, width=0, height=2, maxval=65535
- PoC file: `id:000001,sig:04,src:000116,time:7724,execs:201822,op:havoc,rep:2`
- Exit code: `132`

```
Same as primary: SIGILL (exit 132) on the AFL++ build; UBSan 'applying zero offset to null pointer' at wuffs-unsupported-snapshot.c:1920:44 on the plain ASan+UBSan build.
```


Trigger path 3: Trigger 3: 47-byte P6/PPM, width=0 (15 zeros), height=3, maxval=65535
- PoC file: `id:000002,sig:04,src:000196,time:10087,execs:294663,op:havoc,rep:1`
- Exit code: `132`

```
Same as primary: SIGILL (exit 132) on the AFL++ build; UBSan 'applying zero offset to null pointer' at wuffs-unsupported-snapshot.c:1920:44 on the plain ASan+UBSan build.
```


Trigger path 4: Trigger 4: 45-byte P6/PPM, width=0, height=1 (whitespace-padded header), maxval=65535
- PoC file: `id:000003,sig:04,src:000209,time:13383,execs:421703,op:havoc,rep:1`
- Exit code: `132`

```
Same as primary: SIGILL (exit 132) on the AFL++ build; UBSan 'applying zero offset to null pointer' at wuffs-unsupported-snapshot.c:1920:44 on the plain ASan+UBSan build.
```


Trigger path 5: Trigger 5: 41-byte P6/PPM, width=0, height=11, maxval=65535
- PoC file: `id:000004,sig:04,src:000208,time:22780,execs:832655,op:havoc,rep:6`
- Exit code: `132`

```
Same as primary: SIGILL (exit 132) on the AFL++ build; UBSan 'applying zero offset to null pointer' at wuffs-unsupported-snapshot.c:1920:44 on the plain ASan+UBSan build.
```


Trigger path 6: Trigger 6: 135-byte P6/PPM, width=0, height=26 (comments/whitespace fuzz), maxval=65535
- PoC file: `id:000005,sig:04,src:000278,time:31395,execs:1137539,op:havoc,rep:5`
- Exit code: `132`

```
Same as primary: SIGILL (exit 132) on the AFL++ build; UBSan 'applying zero offset to null pointer' at wuffs-unsupported-snapshot.c:1920:44 on the plain ASan+UBSan build.
```


Trigger path 7: Trigger 7: 93-byte P6/PPM, width=0 ("00"), height=11, maxval=65535
- PoC file: `id:000006,sig:04,src:000200,time:64615,execs:2302859,op:havoc,rep:7`
- Exit code: `132`

```
Same as primary: SIGILL (exit 132) on the AFL++ build; UBSan 'applying zero offset to null pointer' at wuffs-unsupported-snapshot.c:1920:44 on the plain ASan+UBSan build.
```

**Reproducer command.**

```bash
# Reproduce: Wuffs Netpbm decoder accepts width=0; NULL+0 pointer arithmetic on an empty pixe
# POC was extracted from the actual crash/seed input file and embedded
# below so you can replay it on your own machine. Save it and run:
#
#   printf '<base64>' | base64 -d > poc.bin
#   ./wuffs_netpbm_fuzzer poc.bin
#
printf '%s' 'UDYKMCAKNSAKCQoKNjU1MzUKEjRWAAAGCAn3CQkJCQkJCQkJFjI1NekAWA==' | base64 -d > poc.bin
# Trigger the bug with your locally built target (same sanitizer config as the analysis):
./wuffs_netpbm_fuzzer poc.bin
```

---
