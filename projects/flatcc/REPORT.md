# flatcc

**Reproduced from**: oss-fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-122, CWE-401, CWE-617
**Upstream report**: [#384](https://github.com/dvidelabs/flatcc/issues/384), [#385](https://github.com/dvidelabs/flatcc/issues/385), [#386](https://github.com/dvidelabs/flatcc/issues/386), [#387](https://github.com/dvidelabs/flatcc/issues/387), [#388](https://github.com/dvidelabs/flatcc/issues/388), [#389](https://github.com/dvidelabs/flatcc/issues/389)
**Evidence type**: ASAN, ASSERT, LSAN

---


## Finding 1: Heap buffer over-read in lex() integer digit-scan loop when a trailing digit ends the exact-length schema buffer

- **Severity**: high
- **CWE**: CWE-122
- **Sanitizer**: AddressSanitizer
- **Location**: `external/lex/luthor.c:1376 in lex (reached from src/compiler/parser.c:1489 __flatcc_fb_parse)`

**Root cause.** The schema lexer's integer token scan is `while (++p && lex_isdigit(*p))`, with no `p != q` end-of-buffer bound at all. When the last byte of the exact-length (non-NUL-terminated) input is a digit — here a trailing '6' appended after `root_type DoubleVec;` — the loop advances the pointer past the allocation and dereferences one byte beyond the end. That byte is the ASan poison boundary, so it is reported as use-after-poison / heap-buffer-overread.

**Impact.** An attacker-supplied .fbs schema (a valid schema with a single extra trailing digit) triggers a stable 1-byte heap over-read in the schema compiler, crashing the process (DoS); if the out-of-bounds byte is later used as a value it can also leak heap contents.

**Remediation.** Add the end-of-buffer bound to the digit scan, e.g. `while (++p != q && lex_isdigit(*p))`, matching the `p != q` bound already used by the fraction/exponent scans in the same lexer (luthor.c:1372-1381).

**Reproduction.**

- **Trigger**: Primary trigger — 57-byte valid schema with a single trailing digit '6'
- PoC file: `id:000001,sig:06,src:000000,time:220,execs:1238,op:flip4,pos:56`
- Exit code: `134`

```
Running LLVMFuzzerInitialize ...
continue...
=================================================================
==1952737==ERROR: AddressSanitizer: use-after-poison on address 0x7bfff54c4839 at pc 0x555555718f62 bp 0x7fffffffdc30 sp 0x7fffffffdc28
READ of size 1 at 0x7bfff54c4839 thread T0
    #0 0x555555718f61 in lex /src/flatcc/external/lex/luthor.c:1376:27
    #1 0x555555718f61 in __flatcc_fb_parse /src/flatcc/src/compiler/parser.c:1489:5
    #2 0x55555568540c in flatcc_parse_buffer /src/flatcc/src/compiler/flatcc.c:113:12
    #3 0x5555556846f3 in LLVMFuzzerTestOneInput /task/harness.c:66:5
    #4 0x555555752269 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:267:7
    #5 0x555555752069 in LLVMFuzzerRunDriver /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c
    #6 0x555555751c0b in main /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:323:10
    #7 0x7ffff7c89d8f  (/lib/x86_64-linux-gnu/libc.so.6+0x29d8f)
    #8 0x7ffff7c89e3f in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29e3f)
    #9 0x55555559e55d in _start (/tmp/vulnpilot_v2/tasks/78687755a7614b86/build/flatcc_schema_parser_fuzzer+0x4a55d)

0x7bfff54c4839 is located 57 bytes inside of 1048576-byte region [0x7bfff54c4800,0x7bfff55c4800)
allocated by thread T0 here:
    #0 0x555555641ce4 in malloc /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:67:3
    #1 0x5555557521a1 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:233:41

SUMMARY: AddressSanitizer: use-after-poison /src/flatcc/external/lex/luthor.c:1376:27 in lex
Shadow bytes around the buggy address:
  0x7bfff54c4780: fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa
=>0x7bfff54c4800: 00 00 00 00 00 00 00[01]f7 f7 f7 f7 f7 f7 f7 f7
  0x7bfff54c4880: f7 f7 f7 f7 f7 f7 f7 f7 f7 f7 f7 f7 f7 f7 f7 f7
  ...
==1952737==ABORTING
```

**Reproducer command.**

```bash
# Reproduce: Heap buffer over-read in lex() integer digit-scan loop when a trailing digit end
# POC was extracted from the actual crash/seed input file and embedded
# below so you can replay it on your own machine. Save it and run:
#
#   printf '<base64>' | base64 -d > poc.txt
#   ./flatcc_schema_parser_fuzzer poc.txt
#
printf '%s' 'dGFibGUgRG91YmxlVmVjIHsKICBhOiBbZG91YmxlXTsKfQoKcm9vdF90eXBlIERvdWJsZVZlYzs2' | base64 -d > poc.txt
# Trigger the bug with your locally built target (same sanitizer config as the analysis):
./flatcc_schema_parser_fuzzer poc.txt
```

---

## Finding 2: Heap buffer over-read in lex() C-string scan: *p dereferenced after reaching end of buffer on an unterminated trailing quote

- **Severity**: high
- **CWE**: CWE-122
- **Sanitizer**: AddressSanitizer
- **Location**: `external/lex/luthor.c:330 in lex (reached from src/compiler/parser.c:1489 __flatcc_fb_parse)`

**Root cause.** While scanning a C-style string, the loop `while (++p != q && *p != '\\' && *p != '\"' && !lex_isctrl(*p))` exits as soon as p reaches the end-of-buffer pointer q, but the following test `if (*p == '\"')` at luthor.c:330 dereferences `*p` before the `p == q` check on the next line (guard-after-dereference). A schema ending in an opening quote therefore reads exactly one byte past the allocation.

**Impact.** A .fbs schema with an unterminated string token (trailing quote) causes a stable 1-byte heap over-read in the schema lexer, crashing the process (DoS) with potential heap information disclosure.

**Remediation.** Reorder the checks so the end-of-buffer test happens before dereferencing `*p`: check `if (p == q) { lex_emit_string_unterminated(p); goto lex_mode_normal; }` first, then `if (*p == '\"') { ... }`.

**Reproduction.**

- **Trigger**: Primary trigger — 57-byte schema ending with an unterminated quote '"'
- PoC file: `id:000002,sig:06,src:000000,time:460,execs:2778,op:arith8,pos:56,val:+24`
- Exit code: `134`

```
Running LLVMFuzzerInitialize ...
continue...
=================================================================
==1952744==ERROR: AddressSanitizer: use-after-poison on address 0x7bfff54c4839 at pc 0x555555719127 bp 0x7fffffffdc30 sp 0x7fffffffdc28
READ of size 1 at 0x7bfff54c4839 thread T0
    #0 0x555555719126 in lex /src/flatcc/external/lex/luthor.c:330:13
    #1 0x555555719126 in __flatcc_fb_parse /src/flatcc/src/compiler/parser.c:1489:5
    #2 0x55555568540c in flatcc_parse_buffer /src/flatcc/src/compiler/flatcc.c:113:12
    #3 0x5555556846f3 in LLVMFuzzerTestOneInput /task/harness.c:66:5
    #4 0x555555752269 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:267:7
    #5 0x555555752069 in LLVMFuzzerRunDriver /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c
    #6 0x555555751c0b in main /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:323:10
    #7 0x7ffff7c89d8f  (/lib/x86_64-linux-gnu/libc.so.6+0x29d8f)
    #8 0x7ffff7c89e3f in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29e3f)
    #9 0x55555559e55d in _start (/tmp/vulnpilot_v2/tasks/78687755a7614b86/build/flatcc_schema_parser_fuzzer+0x4a55d)

0x7bfff54c4839 is located 57 bytes inside of 1048576-byte region [0x7bfff54c4800,0x7bfff55c4800)
allocated by thread T0 here:
    #0 0x555555641ce4 in malloc /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:67:3
    #1 0x5555557521a1 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:233:41

SUMMARY: AddressSanitizer: use-after-poison /src/flatcc/external/lex/luthor.c:330:13 in lex
Shadow bytes around the buggy address:
  0x7bfff54c4780: fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa fa
=>0x7bfff54c4800: 00 00 00 00 00 00 00[01]f7 f7 f7 f7 f7 f7 f7 f7
  0x7bfff54c4880: f7 f7 f7 f7 f7 f7 f7 f7 f7 f7 f7 f7 f7 f7 f7 f7
  ...
==1952744==ABORTING
```

**Reproducer command.**

```bash
# Reproduce: Heap buffer over-read in lex() C-string scan: *p dereferenced after reaching end
# POC was extracted from the actual crash/seed input file and embedded
# below so you can replay it on your own machine. Save it and run:
#
#   printf '<base64>' | base64 -d > poc.txt
#   ./flatcc_schema_parser_fuzzer poc.txt
#
printf '%s' 'dGFibGUgRG91YmxlVmVjIHsKICBhOiBbZG91YmxlXTsKfQoKcm9vdF90eXBlIERvdWJsZVZlYzsi' | base64 -d > poc.txt
# Trigger the bug with your locally built target (same sanitizer config as the analysis):
./flatcc_schema_parser_fuzzer poc.txt
```

---

## Finding 3: Reachable assertion `assert(0)` in parser next() aborts the process when an embedded NUL byte exhausts the token table

- **Severity**: medium
- **CWE**: CWE-617
- **Sanitizer**: None (assertion abort / SIGABRT)
- **Location**: `src/compiler/parser.c:357 in next() (reached from src/compiler/parser.c:1489 __flatcc_fb_parse)`

**Root cause.** The parser's `next()` helper assumes a next token always exists. When an embedded NUL byte in the schema text (here inserted between 'root_type' and 'DoubleVec') makes the lexer end the token stream prematurely, the token pointer reaches the end of the token table (`P->token == P->te`) and the function executes `assert(0)` instead of returning a graceful end-of-file. The abort is in library code and is reachable directly from untrusted schema input.

**Impact.** Malformed schema text containing an embedded NUL aborts the compiler process with SIGABRT (exit 134) — a denial-of-service on any service that compiles untrusted .fbs files.

**Remediation.** In `next()`, replace `assert(0)` with a proper recovery path: when `P->token == P->te`, fall through to the existing `LEX_TOK_EOF` handling in the switch and let the caller report a parse error instead of aborting.

**Reproduction.**

- **Trigger**: Primary trigger — 57-byte schema with an embedded NUL after 'root_type'
- PoC file: `id:000000,sig:06,src:000000,time:113,execs:686,op:flip1,pos:45`
- Exit code: `134`

```
Running LLVMFuzzerInitialize ...
continue...
flatcc_schema_parser_fuzzer: /src/flatcc/src/compiler/parser.c:357: fb_token_t *next(fb_parser_t *): Assertion `0' failed.
```

**Reproducer command.**

```bash
# Reproduce: Reachable assertion `assert(0)` in parser next() aborts the process when an embe
# POC was extracted from the actual crash/seed input file and embedded
# below so you can replay it on your own machine. Save it and run:
#
#   printf '<base64>' | base64 -d > poc.txt
#   ./flatcc_schema_parser_fuzzer poc.txt
#
printf '%s' 'dGFibGUgRG91YmxlVmVjIHsKICBhOiBbZG91YmxlXTsKfQoKcm9vdF90eXBlAERvdWJsZVZlYzsK' | base64 -d > poc.txt
# Trigger the bug with your locally built target (same sanitizer config as the analysis):
./flatcc_schema_parser_fuzzer poc.txt
```

---

## Finding 4: Reachable assertion `k > 0` in align_order_members() aborts schema build when a table member is declared twice

- **Severity**: medium
- **CWE**: CWE-617
- **Sanitizer**: None (assertion abort / SIGABRT)
- **Location**: `src/compiler/semantics.c:1059 in align_order_members() (reached via __flatcc_fb_build_schema)`

**Root cause.** After the parser reports a duplicate table member ('say'), the semantic build phase still runs `align_order_members()` on the table. For the already-defined duplicate member the alignment key `k` collapses to 0 during the sort, so `assert(k > 0)` at semantics.c:1059 aborts the process instead of the compiler discarding the erroneous schema.

**Impact.** A .fbs schema that redeclares a table field aborts the compiler with SIGABRT (exit 134) — denial of service for services compiling untrusted .fbs input.

**Remediation.** Guard `align_order_members()` against members with a zero alignment key (return the original member order, as the `vt_invalid` branch already does), and/or skip alignment sorting when the schema already contains errors.

**Reproduction.**

- **Trigger**: Primary trigger — schema with duplicate member 'say' (mutated from eclectic.fbs)
- PoC file: `id:000042,sig:06,src:000001,time:13100,execs:78564,op:havoc,rep:1`
- Exit code: `134`

```
Running LLVMFuzzerInitialize ...
continue...
test:7:5: error: 'say': table member already defined here: test:6:5: 'say'
flatcc_schema_parser_fuzzer: /src/flatcc/src/compiler/semantics.c:1059: fb_member_t *align_order_members(fb_parser_t *, fb_member_t *): Assertion `k > 0' failed.
```

**Reproducer command.**

```bash
# Reproduce: Reachable assertion `k > 0` in align_order_members() aborts schema build when a 
# POC was extracted from the actual crash/seed input file and embedded
# below so you can replay it on your own machine. Save it and run:
#
#   printf '<base64>' | base64 -d > poc.txt
#   ./flatcc_schema_parser_fuzzer poc.txt
#
printf '%s' 'ICAgIG5hbWVzcGFjZSBFY2xlY3RpYzsKIGVudW0gRnJ1aXQgOiBieXRlIHsgQmFuYW5hID0gLTEs
IE9yYW5nZSA9IDQyIH0KdGFibGUgRm9vQmFyIHsKICAgIG1lYWwgIDogRnJ1aXQgPSBCYW5hbmE7
CiAgICBkZW5zaXR5ICAgOiBsb25nIChkZXByZWNhdGVkKTsKICAgIHNheSAgIDogc3RyaW5nOwog
ICAgc2F5ICAgOiBzdHJpbjsgfQogICAgICAgIGZpbGVfaWRlbnRpZmllciAiTk9PQiI7CiAgICAg
ICAgcm9vdF90eXBlIEZvb0JhcjsKCg==' | base64 -d > poc.txt
# Trigger the bug with your locally built target (same sanitizer config as the analysis):
./flatcc_schema_parser_fuzzer poc.txt
```

---

## Finding 5: Reachable assertion abort in analyze_struct() on mutually-referential struct definitions

- **Severity**: medium
- **CWE**: CWE-617
- **Sanitizer**: None (assertion abort / SIGABRT)
- **Location**: `src/compiler/semantics.c:695 in analyze_struct() (reached via __flatcc_fb_build_schema)`

**Root cause.** FlatBuffers structs are value types that cannot be recursive, but the parser does not reject mutually-referential struct definitions up front. During depth-first analysis, `analyze_struct` is re-entered for a struct whose `fb_circular_open` flag is still set (Foo references Bar, and Bar references back to Foo via `parent`), failing `assert(!(ct->symbol.flags & fb_circular_open))` at semantics.c:695.

**Impact.** A crafted circular struct definition aborts the compiler with SIGABRT (exit 134) — denial of service on compilation of untrusted schemas.

**Remediation.** Detect circular struct references during symbol/reference resolution and emit a proper parser error instead of letting the recursion-guard assertion fire (add cycle detection for forward references among struct members).

**Reproduction.**

- **Trigger**: Primary trigger — mutually-referential structs Foo{... presibling:Bar;} / Bar{... parent:Foo;}
- PoC file: `id:000092,sig:06,src:000003,time:29582,execs:159166,op:havoc,rep:1`
- Exit code: `134`

```
Running LLVMFuzzerInitialize ...
continue...
test:18:3: error: 'parent': circular reference to struct at: test:9:8: 'Foo'
flatcc_schema_parser_fuzzer: /src/flatcc/src/compiler/semantics.c:695: int analyze_struct(fb_parser_t *, fb_compound_type_t *): Assertion `!(ct->symbol.flags & fb_circular_open)' failed.
```

**Reproducer command.**

```bash
# Reproduce: Reachable assertion abort in analyze_struct() on mutually-referential struct def
# POC was extracted from the actual crash/seed input file and embedded
# below so you can replay it on your own machine. Save it and run:
#
#   printf '<base64>' | base64 -d > poc.txt
#   ./flatcc_schema_parser_fuzzer poc.txt
#
printf '%s' 'Ly8gdHJ5aW5yZXNlbnQgYSB0eXBpY2FsIG1peCBvZiBkYXRhdHlwZXM6Ci8vIDEgYXJyYXkgb2YK
Ly8gcm9vdCBlbGVtZW50IGhhcyB0aGUgYXJyYXksIGFkZGl0aW9uYWwgc3RyaW5nIGFuZCBhbiBl
bnVtCgpuYW1lc3BhY2UgYmVuY2hmYjsKCmVudW0gRW51bSA6IHNob3J0IHsgQXBwbGVzLCBQZWFy
cywgQmFuYW5hcyB9CgpzdHJ1Y3QgRm9vIHsKICBpZDp1bG9uZzsKICBjb3VudDpzaG9ydDsKICBw
cmVzaWJsaW5nOkJhcjsKICBmaXg6Ynl0ZTsKICBsZW5ndGg6dWludDsKfQoKc3RydWN0IEJhciB7
CiAgcGFyZW50OkZvbzsKICB0aW1lOmludDsKICByYXRpbzpmbG9hdDsKICBzaXplOnVzaG9ydDsK
fQoKdGFibGUgRm9vQmFyIHsKICBzaWJsaW5nOkJhcjsKICBuYW1lOnN0cmluZzsKICByYXRpbmc6
ZG91YmxlOwogIHBvc3RmaXg6dWJ5dGU7Cn0KCnRhYmxlIEZvb0JhckNvbnRhaW5lciB7CiAgbGlz
dDpbRm9vQmFyXTsgIC8vIDMgY29waWVzIG9mIHRoZSBhYm92ZQogIGluaXRpYWxpemVkOmJvb2w7
CiAgZnJ1aXQ6RW51bTsKICBsaW9uOnN0cmluZzsKfQoKcm9vdF90eXBlIEZvb0JhckNvbnRhaW5l
cjsK' | base64 -d > poc.txt
# Trigger the bug with your locally built target (same sanitizer config as the analysis):
./flatcc_schema_parser_fuzzer poc.txt
```

---

## Finding 6: Per-parse 1024-byte memory leak of the reserved-keyword hash table (LeakSanitizer)

- **Severity**: medium
- **CWE**: CWE-401
- **Sanitizer**: LeakSanitizer
- **Location**: `src/compiler/semantics.c:260 (define_fb_name) / external/hash/hash_table_impl.h:74 (ht_init), reached via install_reserved_keyword_table (semantics.c:491) -> install_reserved_keywords (semantics.c:505) -> __flatcc_fb_build_schema (semantics.c:2014)`

**Root cause.** Every schema build calls `__flatcc_fb_build_schema -> install_reserved_keywords -> install_reserved_keyword_table`, inserting ~1KB of keyword names into `P->schema.root_schema->keyword_index` (a hash table whose backing array is `calloc`'d in `ht_init`, grown here via `ht_insert`/`ht_resize`). `fb_clear_parser` clears the sibling `attribute_index` and `include_index` tables but never `keyword_index`, and `flatcc_destroy_context` only calls `fb_clear_parser` + `free(P)`. Every schema parse that reaches the build phase therefore leaks 1024 bytes; it fires on any valid schema.

**Impact.** In a persistent process (a CLI compiling many schemas, a host embedding the library, or persistent-mode fuzzing) each parse leaks 1KB, causing unbounded memory growth and eventual resource exhaustion / OOM.

**Remediation.** In `fb_clear_parser`, alongside the existing `attribute_index`/`include_index` cleanup, call `fb_name_table_clear(&P->schema.root_schema->keyword_index)` (freeing the table's backing array) so `flatcc_destroy_context` reclaims the reserved-keyword table allocated per build.

**Reproduction.**

- **Trigger**: Any valid schema (monster.fbs seed) — leaks 1024 bytes on every parse
- PoC file: `monster.fbs`
- Exit code: `1`

```
Running LLVMFuzzerInitialize ...
continue...

=================================================================
==1957246==ERROR: LeakSanitizer: detected memory leaks

Direct leak of 1024 byte(s) in 1 object(s) allocated from:
    #0 0x555555641ea9 in calloc /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:74:3
    #1 0x555555744531 in ht_init /src/flatcc/external/hash/hash_table_impl.h:74:17
    #2 0x555555744531 in ht_resize /src/flatcc/external/hash/hash_table_impl.h:94:9
    #3 0x555555744c2c in ht_insert /src/flatcc/external/hash/hash_table_impl.h:120:13
    #4 0x55555573f408 in define_fb_name /src/flatcc/src/compiler/semantics.c:260:12
    #5 0x55555573f408 in install_reserved_keyword_table /src/flatcc/src/compiler/semantics.c:491:9
    #6 0x55555572d113 in install_reserved_keywords /src/flatcc/src/compiler/semantics.c:505:5
    #7 0x55555572d113 in __flatcc_fb_build_schema /src/flatcc/src/compiler/semantics.c:2014:5
    #8 0x55555568548e in flatcc_parse_buffer /src/flatcc/src/compiler/flatcc.c:113:43
    #9 0x5555556846f3 in LLVMFuzzerTestOneInput /task/harness.c:66:5
    #10 0x555555752269 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:267:7

SUMMARY: AddressSanitizer: 1024 byte(s) leaked in 1 allocation(s).
```

**Reproducer command.**

```bash
# Reproduce: Per-parse 1024-byte memory leak of the reserved-keyword hash table (LeakSanitize
# POC was extracted from the actual crash/seed input file and embedded
# below so you can replay it on your own machine. Save it and run:
#
#   printf '<base64>' | base64 -d > poc.txt
#   ./flatcc_schema_parser_fuzzer poc.txt
#
printf '%s' 'Ly8gRXhhbXBsZSBJREwgZmlsZSBmb3Igb3VyIG1vbnN0ZXIncyBzY2hlbWEuCgpuYW1lc3BhY2Ug
TXlHYW1lLlNhbXBsZTsKCmVudW0gQ29sb3I6Ynl0ZSB7IFJlZCA9IDAsIEdyZWVuLCBCbHVlID0g
MiB9Cgp1bmlvbiBFcXVpcG1lbnQgeyBXZWFwb24gfSAvLyBPcHRpb25hbGx5IGFkZCBtb3JlIHRh
Ymxlcy4KCnN0cnVjdCBWZWMzIHsKICB4OmZsb2F0OwogIHk6ZmxvYXQ7CiAgejpmbG9hdDsKfQoK
dGFibGUgTW9uc3RlciB7CiAgcG9zOlZlYzM7IC8vIFN0cnVjdC4KICBtYW5hOnNob3J0ID0gMTUw
OwogIGhwOnNob3J0ID0gMTAwOwogIG5hbWU6c3RyaW5nOwogIGZyaWVuZGx5OmJvb2wgPSBmYWxz
ZSAoZGVwcmVjYXRlZCk7CiAgaW52ZW50b3J5Olt1Ynl0ZV07ICAvLyBWZWN0b3Igb2Ygc2NhbGFy
cy4KICBjb2xvcjpDb2xvciA9IEJsdWU7IC8vIEVudW0uCiAgd2VhcG9uczpbV2VhcG9uXTsgICAv
LyBWZWN0b3Igb2YgdGFibGVzLgogIGVxdWlwcGVkOkVxdWlwbWVudDsgLy8gVW5pb24uCn0KCnRh
YmxlIFdlYXBvbiB7CiAgbmFtZTpzdHJpbmc7CiAgZGFtYWdlOnNob3J0Owp9Cgpyb290X3R5cGUg
TW9uc3RlcjsK' | base64 -d > poc.txt
# Trigger the bug with your locally built target (same sanitizer config as the analysis):
./flatcc_schema_parser_fuzzer poc.txt
```

---
