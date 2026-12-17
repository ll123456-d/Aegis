# libucl

**Reproduced from**: oss-fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-843
**Upstream report**: [#399](https://github.com/vstakhov/libucl/issues/399)
**Evidence type**: UBSAN

---


## Finding 1: Unaligned 4/8-byte reads in libucl's mum.h hash function on unaligned object keys (UBSAN misaligned-load; SIGILL DoS in sanitizer builds)

- **Severity**: low
- **CWE**: CWE-843
- **Sanitizer**: UndefinedBehaviorSanitizer
- **Location**: `src/mum.h:246,255,260 in _mum_hash_aligned (reached via ucl_hash_func -> mum_hash from the UCL text parser)`

**Root cause.** libucl bundles a murmur-style hash implementation, mum.h. When the parser looks up or inserts an object key, ucl_hash_func() (src/ucl_hash.c:102) calls mum_hash(o->key, o->keylen) to hash the key. On x86-64 _MUM_UNALIGNED_ACCESS is defined to 1, so _mum_hash_default always calls _mum_hash_aligned, which treats the key buffer as uint64_t*/uint32_t* and reads 4 or 8 bytes directly at the key's current position (mum.h:246/255 load uint64_t, mum.h:260 loads uint32_t). When the key's offset inside the parser's input chunk (a malloc'd buffer) is not a multiple of 4/8, the pointer is misaligned, which is undefined behavior per the C standard. UBSAN's alignment check reports 'load of misaligned address'; because the OSS-Fuzz/AFL build used for this fuzzing run enables -fsanitize=address,undefined -fno-sanitize-recover=all (trap mode), this UB aborts the process with SIGILL (exit 132). Note this is only a misaligned access, not an out-of-bounds read: ASAN reports nothing for any crash sample, and mainstream x86-64 release builds tolerate unaligned loads in hardware, so they do not actually crash or corrupt memory.

**Impact.** Parsing an untrusted config file whose keys land at unaligned offsets aborts UBSAN-instrumented builds (especially trap-mode builds such as OSS-Fuzz) with SIGILL — a denial-of-service vector. It may also fault on strict-alignment platforms (e.g. some ARM cores). There is no effect on mainstream x86-64 release builds, and no memory corruption or information disclosure.

**Remediation.** Do not dereference potentially-unaligned key pointers via (uint64_t*)/(uint32_t*) casts in the hash function. Copy the bytes into a local aligned uint64_t/uint32_t variable with memcpy before reading (memcpy is defined and safe for unaligned access), or fix the branch logic in _mum_hash_default so that memcpy-based reads are used even when _MUM_UNALIGNED_ACCESS=1, avoiding misaligned cast dereferences.

**Reproduction.**

Trigger path 1: Primary trigger: ucl_parser_add_chunk_full(UCL_PARSE_AUTO) parses 198-byte UCL/JSON (uint32_t tail-block load at mum.h:260)
- PoC file: `id:000190,sig:04,src:001913,time:434934,execs:3243894,op:havoc,rep:6`
- Exit code: `132`

```
--- Recoverable UBSAN build (UBSAN_OPTIONS=print_stacktrace=1) ---
/src/libucl/src/mum.h:260:19: runtime error: load of misaligned address 0x6110000000c3 for type 'uint32_t' (aka 'unsigned int'), which requires 4 byte alignment
    #0 0x5555556b8789 in _mum_hash_aligned  src/mum.h:260:19
    #1 0x5555556b8789 in _mum_hash_default  src/mum.h:347:12
    #2 0x5555556b8789 in mum_hash          src/mum.h:437:9
    #3 0x5555556c47c4 in ucl_state_machine src/ucl_parser.c:2662:7
    #4 0x5555556bb010 in ucl_parser_add_chunk_full src/ucl_parser.c:3093:12
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior src/mum.h:260:19

--- Trap-mode UBSAN AFL fuzzer (./build/out/ucl_auto_fuzzer <poc>) ---
Running LLVMFuzzerInitialize ...
continue...
Illegal instruction (core dumped)
EXIT=132 (SIGILL)
```


Trigger path 2: ucl_parser_add_chunk_full(UCL_PARSE_AUTO) parses 161-byte UCL/JSON (uint64_t tail-block load at mum.h:255)
- PoC file: `id:000191,sig:04,src:000807,time:479045,execs:3686553,op:havoc,rep:7`
- Exit code: `132`

```
--- Recoverable UBSAN build (UBSAN_OPTIONS=print_stacktrace=1) ---
/src/libucl/src/mum.h:255:26: runtime error: load of misaligned address 0x60f0000000c5 for type 'uint64_t' (aka 'unsigned long'), which requires 8 byte alignment
    #0 0x5555556b8096 in _mum_hash_aligned  src/mum.h:255:26
    #1 0x5555556b8096 in _mum_hash_default  src/mum.h:347:12
    #2 0x5555556b8096 in mum_hash          src/mum.h:437:9
    #3 0x5555556c47c4 in ucl_state_machine src/ucl_parser.c:2662:7
    #4 0x5555556bb010 in ucl_parser_add_chunk_full src/ucl_parser.c:3093:12
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior src/mum.h:255:26

--- Trap-mode UBSAN AFL fuzzer (./build/out/ucl_auto_fuzzer <poc>) ---
Illegal instruction (core dumped)
EXIT=132 (SIGILL)
```


Trigger path 3: ucl_parser_add_string parses 42-byte UCL (uint32_t tail-block load at mum.h:260)
- PoC file: `id:000194,sig:04,src:001566,time:352950,execs:2567955,op:havoc,rep:1`
- Exit code: `132`

```
--- Recoverable UBSAN build (UBSAN_OPTIONS=print_stacktrace=1) ---
/src/libucl/src/mum.h:260:19: runtime error: load of misaligned address 0x6040000000a9 for type 'uint32_t' (aka 'unsigned int'), which requires 4 byte alignment
    #0 0x5555556b8789 in _mum_hash_aligned  src/mum.h:260:19
    #1 0x5555556b8789 in _mum_hash_default  src/mum.h:347:12
    #2 0x5555556b8789 in mum_hash          src/mum.h:437:9
    #3 0x5555556c47c4 in ucl_state_machine src/ucl_parser.c:2662:7
    #4 0x5555556bb010 in ucl_parser_add_chunk_full src/ucl_parser.c:3093:12
    #5 ... in ucl_parser_add_string_priority src/ucl_parser.c:3187 / ucl_parser_add_string src/ucl_parser.c:3198
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior src/mum.h:260:19

--- Trap-mode UBSAN AFL fuzzer (./build/out/ucl_add_string_fuzzer <poc>) ---
Illegal instruction (core dumped)
EXIT=132 (SIGILL)
```


Trigger path 4: ucl_parser_add_string parses 309-byte UCL; .inherit handler drives ucl_hash_search (uint64_t unroll-loop load at mum.h:246)
- PoC file: `id:000193,sig:04,src:000983,time:352575,execs:2564883,op:havoc,rep:3`
- Exit code: `132`

```
--- Recoverable UBSAN build (UBSAN_OPTIONS=print_stacktrace=1) ---
/src/libucl/src/mum.h:246:27: runtime error: load of misaligned address 0x6120000000e9 for type 'uint64_t' (aka 'unsigned long'), which requires 8 byte alignment
    #0 0x5555557008f7 in _mum_hash_aligned  src/mum.h:246:27
    #1 0x5555557008f7 in _mum_hash_default  src/mum.h:347:12
    #2 0x5555557008f7 in mum_hash          src/mum.h:437:9
    #3 0x5555557008f7 in ucl_hash_func     src/ucl_hash.c:104:9
    #4 0x5555556f3f94 in kh_get_ucl_hash_node src/ucl_hash.c:116:1
    #5 0x5555556f3106 in ucl_hash_search    src/ucl_hash.c:483:7
    #6 0x5555557140ef in ucl_object_lookup_len src/ucl_util.c:2665:8
    #7 0x5555557137d1 in ucl_inherit_handler src/ucl_util.c:1937:11
    #8 0x5555556cdbd8 in ucl_state_machine src/ucl_parser.c:2716:12
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior src/mum.h:246:27

--- Trap-mode UBSAN AFL fuzzer (./build/out/ucl_add_string_fuzzer <poc>) ---
Illegal instruction (core dumped)
EXIT=132 (SIGILL)
```

**Reproducer command.**

```bash
# Reproduce: Unaligned 4/8-byte reads in libucl's mum.h hash function on unaligned object key
# POC was extracted from the actual crash/seed input file and embedded
# below so you can replay it on your own machine. Save it and run:
#
#   printf '<base64>' | base64 -d > poc.txt
#   ./ucl_auto_fuzzer poc.txt
#
printf '%s' 'ewoia2X/MSI6IHZhbHVlOwoia2V5MSI6IHZhbHVlMjsKImtleTEiOiAidmEiCiJrZXl5eXR5eXl5
eXl5jXl5eXl5eXl5eXl5eXl5eXl5eXl5eTIiOiAtMWUtMTAxa2JtOiAsCiJrZXlleTEiOiAweHJl
ZWYKImtlejEiOiAtMW9iCi5/bmMxIjplKGdsb2I9dHJ1ZSxzb21ldGhpbiAsCiJrZXlleTEiOiAw
eHIKImtlejEiOiAvMWUtMTAxa2JtYSIKIgoi' | base64 -d > poc.txt
# Trigger the bug with your locally built target (same sanitizer config as the analysis):
./ucl_auto_fuzzer poc.txt
```

---
