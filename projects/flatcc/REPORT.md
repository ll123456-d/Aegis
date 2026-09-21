# flatcc

**Reproduced from**: oss-fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-122, CWE-617, CWE-401
**Upstream report**: (withheld for double-blind review)
**Evidence type**: ASAN, LSAN

---


## Finding 1: flatcc JSON parser 1-byte heap out-of-bounds read at EOF after object field colon

- **Severity**: high
- **CWE**: CWE-125
- **Sanitizer**: AddressSanitizer
- **Location**: `src/runtime/json_parser.c:667 in flatcc_json_parser_generic_json`

**Root cause.** In flatcc_json_parser_generic_json, while parsing a field value inside an object, the cursor is advanced with buf = flatcc_json_parser_space(ctx, buf + 1, end) (json_parser.c:665). That call can move the cursor all the way to end (e.g. input {S: or {"a": has nothing after the colon). The subsequent switch (*buf) at line 667 then dereferences buf without checking buf == end, reading 1 byte past the right boundary of the malloc(size)-exact buffer. Because the parser API is explicitly (buf, end) cursor-driven and the README documents support for non-NUL-terminated input, this is a missing bounds check in the library itself, violating its own buffer contract.

**Impact.** An attacker can reliably trigger a 1-byte heap OOB read by supplying JSON that ends inside an object right after a colon (e.g. {S: or {"a":). In ASan-instrumented builds this aborts the process (SIGABRT); repeated submissions cause denial of service. AFL++ found 12 independent crashes within 80 seconds, all 100% reproducible, showing how easily remote input triggers it. In production builds the out-of-bounds byte only feeds a parsing branch decision — undefined behavior, but generally not direct memory corruption or code execution.

**Remediation.** Add a buf == end check before the switch (*buf) at json_parser.c:667 and return normally on EOF (or report an error such as unbalanced_object via flatcc_json_parser_set_error). Audit every cursor advance followed by an immediate dereference (including __flatcc_json_parser_number:541, the e/E exponent branch, string/bool/null branches) and add the same boundary check. The upstream #223 fix approach (EOF guard for unterminated JSON) should be extended to every read path.

**Reproduction.**

- PoC file: `id:000011,sig:06,src:000032,time:15237,execs:96885,op:havoc,rep:5`
- Exit code: `134`

```
Running LLVMFuzzerInitialize ...
continue...
=================================================================
==1463437==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7b4f884e0013 at pc 0x562d861cd14b bp 0x7ffda22b4370 sp 0x7ffda22b4368
READ of size 1 at 0x7b4f884e0013 thread T0
    #0 0x562d861cd14a in flatcc_json_parser_generic_json /src/proj/src/runtime/json_parser.c:667:13
    #1 0x562d8618bb7d in permissive_json_table_parser /src/proj/harness.c:109:11
    #2 0x562d861dde9f in flatcc_json_parser_table_as_root /src/proj/src/runtime/json_parser.c:1270:11
    #3 0x562d8618b7ac in LLVMFuzzerTestOneInput /src/proj/harness.c:168:15
    #4 0x562d8625c519 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:267:7
    #5 0x562d8625c319 in LLVMFuzzerRunDriver /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c
    #6 0x562d8625bebb in main /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:323:10
    #7 0x7f2f890c5d8f  (/lib/x86_64-linux-gnu/libc.so.6+0x29d8f) (BuildId: 22ca0a83a4004122e30a69b597be96e134068616)
    #8 0x7f2f890c5e3f in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29e3f) (BuildId: 22ca0a83a4004122e30a69b597be96e134068616)
    #9 0x562d860a54bd in _start (/work

0x7b4f884e0013 is located 0 bytes after 3-byte region [0x7b4f884e0010,0x7b4f884e0013)
allocated by thread T0 here:
    #0 0x562d86148c44 in malloc /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:67:3
    #1 0x562d8618b628 in LLVMFuzzerTestOneInput /src/proj/harness.c:147:11
    #2 0x562d8625c519 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:267:7

SUMMARY: AddressSanitizer: heap-buffer-overflow /src/proj/src/runtime/json_parser.c:667:13 in flatcc_json_parser_generic_json
Shadow bytes around the buggy address:
  0x7b4f884dfd80: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
  0x7b4f884dfe00: 00 00 00 00 00 00 00 00 00 00 00 00 00 
```

**Reproducer command.**

```bash
# ============ reproduce the flatcc JSON parser EOF out-of-bounds read (json_parser.c:667) ============
# method one: use this report's POC content directly (runnable on any machine, needs an ASan-built fuzzer)
printf '{S:' > poc.bin
ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 ./flatcc_runtime_fuzzer poc.bin
# expected: AddressSanitizer heap-buffer-overflow @ src/runtime/json_parser.c:667, exit 134

# method two: build the fuzzer (AFL++ 4.34a + ASan; also works for a direct clang + ASan build)
# source: flatcc (gh-5e364db447775821), harness see harness.c, target: flatcc_json_parser_table_as_root
export CC=/src/aflplusplus/afl-clang-fast
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a
export CFLAGS='-fsanitize=address,undefined -fno-sanitize-recover=all -fno-sanitize=alignment -g -O1'
for f in builder emitter refmap verifier json_parser json_printer; do
  $CC $CFLAGS -I include -c src/runtime/$f.c -o /tmp/$f.o
done
$CC $CFLAGS -I include -c harness.c -o /tmp/harness.o
$CC $CFLAGS /tmp/harness.o /tmp/builder.o /tmp/emitter.o /tmp/refmap.o /tmp/verifier.o \
    /tmp/json_parser.o /tmp/json_printer.o $LIB_FUZZING_ENGINE -o flatcc_runtime_fuzzer
printf '{S:' > poc.bin && ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 ./flatcc_runtime_fuzzer poc.bin
```

---

## Finding 2: flatcc JSON number parser 1-byte heap out-of-bounds read at EOF after decimal point

- **Severity**: high
- **CWE**: CWE-125
- **Sanitizer**: AddressSanitizer
- **Location**: `src/runtime/json_parser.c:541 in __flatcc_json_parser_number`

**Root cause.** In the number state machine of __flatcc_json_parser_number, line 538 guards *buf == '.' with buf != end, but after ++buf at line 540 the check at line 541 (if (*buf < '0' || *buf > '9')) dereferences buf without re-checking buf == end. When the input ends with '.' (e.g. 1.), the cursor advances to end and reads 1 byte past the malloc(size)-exact buffer boundary. Same class as vuln-1: a missing EOF bounds check under the library's explicit (buf, end) contract.

**Impact.** An attacker can reliably trigger a 1-byte heap OOB read with a JSON number ending in a decimal point (e.g. 1., [1., {"a":-0.). In ASan builds the process aborts with SIGABRT and can be loop-triggered for denial of service (AFL++ found 3 independent crashes in 80 seconds, all 100% reproducible). In production builds the OOB byte only affects numeric-validity decisions — undefined behavior, generally not memory corruption or code execution.

**Remediation.** Add a buf == end check after ++buf at json_parser.c:541: if the cursor reached end, return an invalid_numeric error or finish parsing normally instead of dereferencing. Audit the same 'advance-then-dereference' pattern in the e/E exponent branch (lines 550-558) and elsewhere.

**Reproduction.**

- PoC file: `id:000010,sig:06,src:000032,time:15127,execs:95425,op:havoc,rep:6`
- Exit code: `134`

```
Running LLVMFuzzerInitialize ...
continue...
=================================================================
==1463433==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7bb005ce0012 at pc 0x56353b884f7f bp 0x7ffd8db259b0 sp 0x7ffd8db259a8
READ of size 1 at 0x7bb005ce0012 thread T0
    #0 0x56353b884f7e in __flatcc_json_parser_number /src/proj/src/runtime/json_parser.c:541:17
    #1 0x56353b884f7e in flatcc_json_parser_generic_json /src/proj/src/runtime/json_parser.c:682:15
    #2 0x56353b843b7d in permissive_json_table_parser /src/proj/harness.c:109:11
    #3 0x56353b895e9f in flatcc_json_parser_table_as_root /src/proj/src/runtime/json_parser.c:1270:11
    #4 0x56353b8437ac in LLVMFuzzerTestOneInput /src/proj/harness.c:168:15
    #5 0x56353b914519 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:267:7
    #6 0x56353b914319 in LLVMFuzzerRunDriver /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c
    #7 0x56353b913ebb in main /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:323:10
    #8 0x7f9006813d8f  (/lib/x86_64-linux-gnu/libc.so.6+0x29d8f) (BuildId: 22ca0a83a4004122e30a69b597be96e134068616)
    #9 0x7f9006813e3f in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29e3f) (BuildId: 22ca0a83a4004122e30a69b597be96e134068616)
    #10 0x56353b75d4bd in _start (/work

0x7bb005ce0012 is located 0 bytes after 2-byte region [0x7bb005ce0010,0x7bb005ce0012)
allocated by thread T0 here:
    #0 0x56353b800c44 in malloc /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:67:3
    #1 0x56353b843628 in LLVMFuzzerTestOneInput /src/proj/harness.c:147:11
    #2 0x56353b914519 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:267:7

SUMMARY: AddressSanitizer: heap-buffer-overflow /src/proj/src/runtime/json_parser.c:541:17 in __flatcc_json_parser_number
Shadow bytes around the buggy address:
  0x7bb005cdfd80: 00 00 00 00 
```

**Reproducer command.**

```bash
# ============ reproduce the flatcc JSON number parser EOF out-of-bounds read (json_parser.c:541) ============
printf '1.' > poc.bin
ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 ./flatcc_runtime_fuzzer poc.bin
# expected: AddressSanitizer heap-buffer-overflow @ src/runtime/json_parser.c:541, exit 134

# build method see vuln-1 reproducer_command (the same fuzzer binary reproduces both vulnerabilities)
```

---
