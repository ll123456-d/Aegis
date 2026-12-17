# libwebsockets

**Reproduced from**: oss-fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-787, CWE-125
**Upstream report**: [#3663](https://github.com/warmcat/libwebsockets/issues/3663), [#3664](https://github.com/warmcat/libwebsockets/issues/3664)
**Evidence type**: UBSAN

---


## Finding 1: LEJP incremental JSON parser index-stack off-by-one OOB write: i[64]=0 clobbers adjacent wild[0]

- **Severity**: medium
- **CWE**: CWE-787
- **Sanitizer**: UndefinedBehaviorSanitizer
- **Location**: `lib/misc/lejp.c:507 (LEJP_MP_VALUE case '[' branch, `ctx->i[ctx->ipos++] = 0;`; same off-by-one pattern at :286/:304) in lejp_parse`

**Root cause.** lejp_parse tracks array/object nesting depth with an index stack ctx->i (uint16_t[64], LEJP_MAX_INDEX_DEPTH=64). Three sites in lib/misc/lejp.c (lines 286, 304, 507) use the same write-then-check off-by-one pattern: `ctx->i[ctx->ipos++] = 0; if (ctx->ipos > LWS_ARRAY_SIZE(ctx->i)) reject;`. Once ipos has reached 64 (the 64th nested '['), the write i[64]=0 executes first (a 2-byte OOB write landing in the adjacent wild[0]), then ipos becomes 65 and the `65 > 64` check rejects — the check lags behind the write and must be `>=`. It is triggered purely by an input with 64+ levels of nested arrays (library defect, independent of the caller).

**Impact.** Any JSON handed to lejp_parse (in libwebsockets this covers external inputs such as secure-streams policy JSON, JWT/JOSE, ACME and RPC payloads) with 64+ levels of nested '[' arrays triggers it reliably. In defensive builds with UBSan trap / -fno-sanitize-recover=all the OOB site executes ud2 -> SIGILL and the process dies (remote DoS). In normal release builds the 2-byte fixed-zero write silently lands in the adjacent wildcard-match array wild[0] (wildcard tracking is active because the harness/parse paths include 'x.*'), corrupting parser state and potentially breaking later wildcard/path matching or causing further inconsistency. The written value (0) and offset are fixed, so direct control-flow RCE is not realistic, but this is a genuine memory-safety defect confirmed by UBSan array bounds checking.

**Remediation.** Change the three sites lib/misc/lejp.c:286/:304/:507 from `if (ctx->ipos > LWS_ARRAY_SIZE(ctx->i))` to `if (ctx->ipos >= LWS_ARRAY_SIZE(ctx->i))`, or better check before writing: `if (ctx->ipos >= LWS_ARRAY_SIZE(ctx->i)) { reject } ctx->i[ctx->ipos++] = 0;` so element i[64] can never be written.

**Reproduction.**

- PoC file: `crashrep/crash_2.bin  (= afl_crashes/id:000002,sig:04,src:000343,time:22907,execs:1106306,op:havoc,rep:2)`
- Exit code: `132`

```
$ ./out/fuzz-lejp <crashfile>      # -fno-sanitize-recover=all (trap) build: UBSan OOB point executes ud2 -> SIGILL
Running LLVMFuzzerInitialize ...
continue...
Illegal instruction
$ echo $? -> 132
# crash_2.bin equivalent trap reproduction rc=132
# recover print build (same library, plain-clang + recover UBSan) actual output:
/work:507:5: runtime error: index 64 out of bounds for type 'uint16_t[64]' (aka 'unsigned short[64]')
    #0 0x564bbaaed5ba in lejp_parse /work:507:25
    #1 0x564bbaad33dc in LLVMFuzzerTestOneInput /work:77:2
    #2 0x... in main /tmp/rec/driver_main.c:14:13
    #3 0x... in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16
SUMMARY: UndefinedBehaviorSanitizer: out-of-bounds-index /work:507:5 in 

```

**Reproducer command.**

```bash
# == standalone reproduction guide (any machine) ==
# 1) build libwebsockets (consistent with the task oss-fuzz-build.sh): use AFL++ afl-clang-fast or any clang,
#    compiled with ASAN+UBSAN, with the default LWS_WITH_LEJP enabled:
#      export CC=clang CXX=clang++
#      export CFLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all"   # trap build (reproduces SIGILL)
#      # to see the UBSan text, remove -fno-sanitize-recover=all, and at runtime use UBSAN_OPTIONS=halt_on_error=1
#      cmake -S <lws-src> -B build -DCMAKE_C_FLAGS="$CFLAGS" -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined" \
#            -DLWS_WITH_SHARED=OFF -DLWS_WITH_STATIC=ON -DLWS_WITH_SSL=OFF -DLWS_WITH_ZLIB=OFF \
#            -DLWS_WITH_HTTP2=OFF -DLWS_WITH_HTTP3=OFF -DLWS_WITH_FUZZERS=OFF
#      cmake --build build --parallel 4
# 2) compile the harness and link the driver (lejp_harness.c see task harness_code; the isomorphic official version fuzz/fuzz-lejp/main.c):
#      clang $CFLAGS -Ibuild/include -I<lws-src>/include -c lejp_harness.c -o lejp_harness.o
#      clang++ $CFLAGS lejp_harness.o -Wl,--start-group build/lib/libwebsockets.a -lFuzzingEngine -Wl,--end-group -lm -lpthread -ldl -o fuzz-lejp
#    (the libFuzzer link library can replace -lFuzzingEngine with -fsanitize=fuzzer; AFL++ libAFLDriver.a also works)
# 3) rebuild the POC file and replay (POC content=embedded in this report trigger_paths, hex see poc_hex):
xxd -r -p <<'EOF' > crash_2.bin
5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b2261696e227d2c5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b2261696e227d2c742c7b226b227b226b22
EOF
./fuzz-lejp crash_2.bin
# expected: trap build -> "Illegal instruction" (SIGILL), echo $? = 132
#       recover build -> lib/misc/lejp.c:507:5: runtime error: index 64 out of bounds for type 'uint16_t[64]'
# note: crash_10/crash_13/crash_14 also trigger 507 in a single segment; crash_1/crash_5 need the two-stage harness (the official fuzz-lejp main.c is a 50/50 two-segment feed).
```

---

## Finding 2: LEJP parser leaves ctx->sp=64 after REJECT_STACK_OVERFLOW; next incremental feed OOB-reads st[64] at entry

- **Severity**: medium
- **CWE**: CWE-125
- **Sanitizer**: UndefinedBehaviorSanitizer
- **Location**: `lib/misc/lejp.c:252 and :268 (entry `s = (unsigned char)ctx->st[ctx->sp].s`) in lejp_parse; root cause add_stack_level check at :861-865 leaves sp==64 on reject (:898-902 does not roll back)`

**Root cause.** The object stack st is struct _lejp_stack[64] (LEJP_MAX_DEPTH=64). add_stack_level rejects with `if (++ctx->sp == LWS_ARRAY_SIZE(ctx->st)) { ret = LEJP_REJECT_STACK_OVERFLOW; goto reject; }` (lejp.c:861-865): overflow is only detected after sp has already incremented from 63 to 64, leaving ctx->sp stuck at 64. The reject path (lejp.c:898-902) only calls callback(LEJPCB_FAILED) and returns without rolling back ctx->sp. lejp_parse is an incremental streaming API, so the same ctx is legitimately fed again; on the next entry the main loop unconditionally executes `s = (unsigned char)ctx->st[ctx->sp].s` (:252) and :268, reading st[64] — past the end of st[] into the adjacent ctx->i[0] (a small, partially input-controlled index value). The official fuzz/fuzz-lejp harness feeds input in two halves and does not check the first call's negative return, so the bug is reliably reached.

**Impact.** An attacker who sends deeply-nested JSON to drive the first incremental segment into REJECT_STACK_OVERFLOW, and then keeps supplying bytes in the same incremental parse session, reliably triggers an OOB read of st[64] at lejp_parse entry. The byte read is the low byte of the adjacent i[0] (a small index value filled by prior parsing) and is used as the next parser state; its limited value range can push the parser into branches inconsistent with the real state, causing wrong parses / state corruption, and under UBSan trap builds it aborts with SIGILL (remote DoS). This is a genuine memory-safety defect; because the corrupted state can steer later parsing it could in principle evolve into further OOB in a release build, but full RCE is not realistic given the small state value space.

**Remediation.** Roll back the object stack on the reject path: when REJECT_STACK_OVERFLOW fires with ctx->sp == LWS_ARRAY_SIZE(ctx->st), do ctx->sp-- (or reorder to check-then-increment: `if (ctx->sp + 1 >= LWS_ARRAY_SIZE(ctx->st)) reject;` then ++ctx->sp) so every return path leaves ctx->sp < LEJP_MAX_DEPTH. Also add a defensive entry check in lejp_parse (reject if sp is out of range). Callers/harnesses should stop feeding the same ctx after a negative (reject) return, or reset it with lejp_construct.

**Reproduction.**

- PoC file: `crashrep/crash_0.bin  (= afl_crashes/id:000000,sig:04,src:000008,time:5351,execs:258957,op:havoc,rep:6)`
- Exit code: `132`

```
$ ./out/fuzz-lejp <crashfile>      # -fno-sanitize-recover=all (trap) build: UBSan OOB point executes ud2 -> SIGILL
Running LLVMFuzzerInitialize ...
continue...
Illegal instruction
$ echo $? -> 132
# crash_0.bin equivalent trap reproduction rc=132 (depends on two-stage incremental feeding)
# recover print build actual output:
/work:252:22: runtime error: index 64 out of bounds for type 'struct _lejp_stack[64]'
    #0 0x... in lejp_parse /work:252:39
    #1 0x... in LLVMFuzzerTestOneInput /work:77:2
    #2 0x... in main /tmp/rec/driver_main.c:14:13
    #3 0x... in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16
SUMMARY: UndefinedBehaviorSanitizer: out-of-bounds-index /work:252:22 in 

```

**Reproducer command.**

```bash
# == standalone reproduction guide (any machine) ==
# 1) build libwebsockets (consistent with the task oss-fuzz-build.sh): use AFL++ afl-clang-fast or any clang,
#    compiled with ASAN+UBSAN, with the default LWS_WITH_LEJP enabled:
#      export CC=clang CXX=clang++
#      export CFLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all"   # trap build (reproduces SIGILL)
#      # to see the UBSan text, remove -fno-sanitize-recover=all, and at runtime use UBSAN_OPTIONS=halt_on_error=1
#      cmake -S <lws-src> -B build -DCMAKE_C_FLAGS="$CFLAGS" -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined" \
#            -DLWS_WITH_SHARED=OFF -DLWS_WITH_STATIC=ON -DLWS_WITH_SSL=OFF -DLWS_WITH_ZLIB=OFF \
#            -DLWS_WITH_HTTP2=OFF -DLWS_WITH_HTTP3=OFF -DLWS_WITH_FUZZERS=OFF
#      cmake --build build --parallel 4
# 2) compile the harness and link the driver (lejp_harness.c see task harness_code; the isomorphic official version fuzz/fuzz-lejp/main.c):
#      clang $CFLAGS -Ibuild/include -I<lws-src>/include -c lejp_harness.c -o lejp_harness.o
#      clang++ $CFLAGS lejp_harness.o -Wl,--start-group build/lib/libwebsockets.a -lFuzzingEngine -Wl,--end-group -lm -lpthread -ldl -o fuzz-lejp
#    (the libFuzzer link library can replace -lFuzzingEngine with -fsanitize=fuzzer; AFL++ libAFLDriver.a also works)
# 3) rebuild the POC file and replay (POC content=embedded in this report trigger_paths, hex see poc_hex):
xxd -r -p <<'EOF' > crash_0.bin
5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b315d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d4a5d5d5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5e5b5b5b5b5b5b5b5d5d5d
EOF
./fuzz-lejp crash_0.bin
# expected: trap build -> SIGILL rc=132; recover build -> lib/misc/lejp.c:252:22: index 64 out of bounds for 'struct _lejp_stack[64]'
# important: this defect depends on "two-stage incremental feeding" (first feed until REJECT_STACK_OVERFLOW, sp residual 64, then feed the second segment).
#       the harness is exactly the upstream fuzz/fuzz-lejp/main.c: half=size/2, two consecutive lejp_parse calls before/after, without checking the first negative return value.
#       build with this report's lejp_harness.c; fuzz-lejp-single (single whole-segment feed) reproduces as rc=0 (does not trigger).
# other F2 samples: crash_3/4/6/7/8/9/11/12 same root cause.
```

---
