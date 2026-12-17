# Espruino

**Reproduced from**: oss-fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-121, CWE-787, CWE-476
**Upstream report**: [#2743](https://github.com/espruino/Espruino/issues/2743), [#2744](https://github.com/espruino/Espruino/issues/2744), [#2745](https://github.com/espruino/Espruino/issues/2745)
**Evidence type**: ASAN

---


## Finding 1: Stack-buffer-overflow in jsvGetLineAndCol: 8-byte write clobbers 4-byte stack 'int col' on the JS error stack-trace printing path

- **Severity**: high
- **CWE**: CWE-121
- **Sanitizer**: AddressSanitizer
- **Location**: `src/jsvar.c:1857 jsvGetLineAndCol ('*col = x'); caller src/jslex.c:1526 jslPrintTokenLineMarker; chain jslPrintStackTrace(jslex.c:1576) <- jspAppendStackTrace(jsparse.c:240) <- _jswrap_error_constructor(jswrap_error.c:62) <- jsExceptionHere(jsutils.c:281)`

**Root cause.** jslPrintTokenLineMarker (src/jslex.c:1523-1526) declares a 4-byte local 'int col = 1' but passes its address cast to (size_t*)&col into jsvGetLineAndCol(). That function takes 'size_t *col' (an 8-byte pointer target on 64-bit) and at jsvar.c:1857 performs '*col = x', i.e. an 8-byte store into a 4-byte stack object that overruns into adjacent stack memory (ASAN shadow shows 'col' at [64,68), WRITE of size 8 partially overflows it). It is invoked whenever the engine prints a JS exception stack trace / source line marker, so any input that raises a JS exception and needs line/column info reaches it.

**Impact.** Under an ASAN build, any input that makes the engine print a JS exception stack trace (261 fuzz crashes; even the minimal console.log("hi") reproduces deterministically) triggers the 8-byte stack out-of-bounds write and aborts with SIGABRT (exit 134): a memory-corruption denial of service reachable by remotely submitted JS. On production firmware without ASAN (Espruino mostly runs on embedded devices) this is undefined behaviour that clobbers adjacent stack data in the caller's frame; depending on compiler layout it may corrupt state or, potentially, control flow.

**Remediation.** Fix the type mismatch: change 'int col' in jslPrintTokenLineMarker to 'size_t col' (or pass a real size_t colTemp to jsvGetLineAndCol and assign to int afterwards) so the store width matches the object. Consider adding a compile-time/static assertion that line/col out-parameters are size_t.

**Reproduction.**

- PoC file: `simple_ZZ_simple_input.js`
- Exit code: `134`

```
=================================================================
==7549==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7b4103bd0a40 at pc 0x55d54a572a23 bp 0x7ffd3675e670 sp 0x7ffd3675e668
WRITE of size 8 at 0x7b4103bd0a40 thread T0
    #0 0x55d54a572a22 in jsvGetLineAndCol /src/espruino/src/jsvar.c:1857:12
    #1 0x55d54a506749 in jslPrintTokenLineMarker /src/espruino/src/jslex.c:1526:3
    #2 0x55d54a506fa9 in jslPrintStackTrace /src/espruino/src/jslex.c:1576:5
    #3 0x55d54a50ab95 in jspAppendStackTrace /src/espruino/src/jsparse.c:240:3
    #4 0x55d54a5d63e3 in _jswrap_error_constructor /src/espruino/src/jswrap_error.c:62:7
    #5 0x55d54a53dcaa in jsExceptionHere /src/espruino/src/jsutils.c:281:35
    #6 0x55d54a516051 in jspCheckStackPosition /src/espruino/src/jsparse.c:223:5
    #7 0x55d54a516051 in jspeFactor /src/espruino/src/jsparse.c
    #8 0x55d54a511272 in jspeFactorFunctionCall /src/espruino/src/jsparse.c:1260:24
    #9 0x55d54a516c02 in jspePostfixExpression /src/espruino/src/jsparse.c:1924:9
    #10 0x55d54a519fcb in jspeBinaryExpression /src/espruino/src/jsparse.c:2114:33
    #11 0x55d54a519fcb in jspeConditionalExpression /src/espruino/src/jsparse.c:2150:38
    #12 0x55d54a519fcb in jspeAssignmentExpression /src/espruino/src/jsparse.c:2217:37
    #13 0x55d54a519fcb in jspeStatementVar /src/espruino/src/jsparse.c:2374:34
    #14 0x55d54a51983c in jspParse /src/espruino/src/jsparse.c:2323:9
    #15 0x55d54a520562 in jspEvaluateVar /src/espruino/src/jsparse.c:3264:14
    #16 0x55d54a5207ac in jspEvaluate /src/espruino/src/jsparse.c:3295:9
    #17 0x55d54a3c413b in LLVMFuzzerTestOneInput /src/espruino/harness_fuzz.c:174:21
    #18 0x55d54a621009 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:267:7
    #19 0x55d54a620e09 in LLVMFuzzerRunDriver /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c
    #20 0x55d54a6209ab in main /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:323:10
    #21 0x7f410594b082 in __li
```

**Reproducer command.**

```bash
# [build prerequisite] the reproduction uses the same ASAN harness as fuzz/verification (source + harness.c, the task environment has already built
# afl_work/espruino_jspEvaluate_asan). Equivalent steps to build from the Espruino source on your own machine:
#   1) obtain the Espruino source (the defective code is in src/jsvar.c:1857, src/jslex.c:1526/1140/608, any recent version);
#   2) copy this task's harness.c (LLVMFuzzerTestOneInput driving jspEvaluate; see task harness_context) as harness_fuzz.c in the source root;
#   3) compile all object files except main.o with an ASAN compiler using BOARD=LINUX and link libFuzzer/libAFLDriver,
#      for the equivalent command see the task directory build_asan_only.sh / oss-fuzz-build.sh;
#   4) after obtaining espruino_jspEvaluate_asan, run the reproduction command below.
# the following commands are all directly runnable in a local shell (POC content is embedded in this report's poc / poc_hex fields).
cat > poc_v1.js <<'POC_EOF'
console.log("hi")
POC_EOF
ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 ./espruino_jspEvaluate_asan poc_v1.js
# expected: AddressSanitizer: stack-buffer-overflow @ jsvar.c:1857, the process exits with SIGABRT, exit code 134
```

---

## Finding 2: jslGetTokenValueAsString writes token[64] when tokenl==64 for >=64-byte tokens: 1-byte out-of-bounds write (masked by assert; real struct OOB write under RELEASE/NO_ASSERT)

- **Severity**: medium
- **CWE**: CWE-787
- **Sanitizer**: None (engine assert abort in fuzz build; AddressSanitizer-relevant OOB write only when NO_ASSERT is defined)
- **Location**: `src/jslex.c:1140 jslGetTokenValueAsString (assert(lex->tokenl < JSLEX_MAX_TOKEN_LENGTH=64) fails; then lex->token[lex->tokenl]=0 runs when NO_ASSERT); JsLex.token[64] at jslex.h:155 followed by JsVar *tokenValue; NO_ASSERT macro at jsutils.h:350-368, Makefile:114-116 adds -DNO_ASSERT for RELEASE builds`

**Root cause.** On the lexer error/diagnostic path, jslGetTokenValueAsString() (src/jslex.c:1136-1140) copies the current token into the fixed 64-byte buffer JsLex.token[64]: for a string token of length >= 64, jsvGetString(..., JSLEX_MAX_TOKEN_LENGTH) fills all 64 bytes and returns 64, so tokenl == 64. The guard assert(lex->tokenl < 64) then fails; that assert is compiled out when NO_ASSERT is defined (jsutils.h:350-368, and Makefile:116 adds -DNO_ASSERT automatically for RELEASE=1 builds). In such builds, lex->token[lex->tokenl]=0 at jslex.c:1140 executes with tokenl==64 and writes one NUL byte past char token[64] into the JsVar *tokenValue member that immediately follows in the JsLex struct, corrupting parser state. The current fuzz build (NO_ASSERT not defined) deterministically exposes the defect as an assert abort.

**Impact.** In the current debug/assert build this is a deterministic parser abort (denial of service): all 8 distinct AFL crash inputs reproduce the same assert. In official Espruino RELEASE firmware (Makefile RELEASE=1 automatically defines -DNO_ASSERT) the assert disappears and an over-long token really writes 1 byte past token[64] into the adjacent JsLex member (low byte of the tokenValue pointer) - a genuine memory-corruption defect masked by the assert, able to corrupt pointers, crash on later dereference, and potentially be leveraged further.

**Remediation.** Bound the terminating NUL in jslGetTokenValueAsString: when tokenl == JSLEX_MAX_TOKEN_LENGTH do not write token[tokenl], or enlarge token to JSLEX_MAX_TOKEN_LENGTH+1 and treat a full 64-byte buffer as legal; add an explicit guard for the write path instead of relying on assert.

**Reproduction.**

- PoC file: `2026-09-07-153329__id:000000,sig:00,src:000001,time:58678,execs:61004,op:flip2,pos:123`
- Exit code: `1`

```
Reading 236 bytes from <crash_file>
ASSERT(lex->tokenl < 64) FAILED AT src/jslex.c:1140
  #1[r1,l2] Object { 
    #2[r1,l2] Name String [1 blocks] "\xFF"      #3[r1,l1] Object { 
        #6[r1,l2] Name String [1 blocks] "timers"          #7[r1,l1] Array(0) [ ] 
        #8[r1,l2] Name String [1 blocks] "watches"          #9[r1,l1] Array(0) [ ] 
      } 
    #11[r1,l2] Name String [1 blocks] "quit"      #10[r1,l0] NativeFunction 0x75b344e0 (0) { } 
    #13[r1,l2] Name String [1 blocks] "interrupt"      #12[r1,l0] NativeFunction 0x75b34510 (0) { } 
    #28[r1,l2] Name String [1 blocks] "s"      #29[r1,l0] String [5 blocks] "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"  
    #34[r1,l2] Name String [1 blocks] "t"      undefined 
    #35[r1,l2] Name String [1 blocks] "String"      #36[r2,l0] NativeFunction 0x75d7c750 (17) { ... } 
  }
EXITING.
```

**Reproducer command.**

```bash
# [build prerequisite] the reproduction uses the same ASAN harness as fuzz/verification (source + harness.c, the task environment has already built
# afl_work/espruino_jspEvaluate_asan). Equivalent steps to build from the Espruino source on your own machine:
#   1) obtain the Espruino source (the defective code is in src/jsvar.c:1857, src/jslex.c:1526/1140/608, any recent version);
#   2) copy this task's harness.c (LLVMFuzzerTestOneInput driving jspEvaluate; see task harness_context) as harness_fuzz.c in the source root;
#   3) compile all object files except main.o with an ASAN compiler using BOARD=LINUX and link libFuzzer/libAFLDriver,
#      for the equivalent command see the task directory build_asan_only.sh / oss-fuzz-build.sh;
#   4) after obtaining espruino_jspEvaluate_asan, run the reproduction command below.
# the following commands are all directly runnable in a local shell (POC content is embedded in this report's poc / poc_hex fields).
python3 - <<'PY'
import binascii
open('poc_v2.bin','wb').write(binascii.unhexlify('7661722073203d202241414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141223b0a7661722074203d20732e6ca56e6774683b0a2241414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141223b0a743b'))
PY
ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 ./espruino_jspEvaluate_asan poc_v2.bin
# expected: ASSERT(lex->tokenl < 64) FAILED AT src/jslex.c:1140, exit code 1
```

---

## Finding 3: Malformed raw-string makes jslGetRawString call jsvLockAgain on a NULL iterator target: NULL pointer dereference (masked by assert; real NULL deref under RELEASE/NO_ASSERT)

- **Severity**: medium
- **CWE**: CWE-476
- **Sanitizer**: None (engine assert abort in fuzz build; NULL-pointer write/SEGV when NO_ASSERT is defined)
- **Location**: `src/jslex.c:608 jslGetRawString (raw-string declared length > JSVAR_DATA_STRING_LEN branch) -> src/jsvar.c:846/848 jsvLockAgain (assert(var); var->flags += JSV_LOCK_ONE); jsvLockAgainSafe exists at jsvar.c:845`

**Root cause.** In the lexer, jslGetRawString() (src/jslex.c:590-610) handles raw strings (binary/wide string literals) whose declared length exceeds JSVAR_DATA_STRING_LEN: it builds the token value with jsvNewFromStringVar and then calls the unsafe jsvLockAgain(lex->it.var) directly on the string-iterator target (jsvar.c:844-849). Under malformed/short input lex->it.var is NULL, so assert(var) at jsvar.c:846 fails. The assert is governed by the NO_ASSERT macro (jsutils.h:350-368; Makefile:116 defines -DNO_ASSERT for RELEASE=1 builds): in such builds jsvar.c:848 (var->flags += JSV_LOCK_ONE) dereferences and writes through a NULL pointer -> SEGV. The developers already provide the NULL-safe jsvLockAgainSafe at jsvar.c:845 but the unsafe variant was used here.

**Impact.** In the current debug/assert build this is a deterministic lexer abort (denial of service): all 6 distinct AFL crash inputs reproduce the same assert(var). On RELEASE production firmware (-DNO_ASSERT) it becomes a real NULL-pointer dereference write at ~0x0 (at the var->flags offset) -> SEGV. On MMU-less embedded targets the low-address write may hit the vector table / reserved memory, which is more severe.

**Remediation.** Use the NULL-safe jsvLockAgainSafe(lex->it.var) (jsvar.c:845) in jslGetRawString and check lex->it.var is non-NULL before use (the long-raw-string branch assumes the iterator is positioned); add explicit error handling for malformed inputs that leave the iterator target NULL.

**Reproduction.**

- PoC file: `2026-09-07-153501__id:000016,sig:00,src:001250,time:107704,execs:143773,op:havoc,rep:9`
- Exit code: `1`

```
Reading 106 bytes from <crash_file>
ASSERT(var) FAILED AT src/jsvar.c:846
  #1[r1,l2] Object { 
    #2[r1,l2] Name String [1 blocks] "\xFF"      #3[r1,l1] Object { 
        #6[r1,l2] Name String [1 blocks] "timers"          #7[r1,l1] Array(0) [ ] 
        #8[r1,l2] Name String [1 blocks] "watches"          #9[r1,l1] Array(0) [ ] 
      } 
    #11[r1,l2] Name String [1 blocks] "quit"      #10[r1,l0] NativeFunction 0xf869e4e0 (0) { } 
    #13[r1,l2] Name String [1 blocks] "interrupt"      #12[r1,l0] NativeFunction 0xf869e510 (0) { } 
  }
EXITING.
```

**Reproducer command.**

```bash
# [build prerequisite] the reproduction uses the same ASAN harness as fuzz/verification (source + harness.c, the task environment has already built
# afl_work/espruino_jspEvaluate_asan). Equivalent steps to build from the Espruino source on your own machine:
#   1) obtain the Espruino source (the defective code is in src/jsvar.c:1857, src/jslex.c:1526/1140/608, any recent version);
#   2) copy this task's harness.c (LLVMFuzzerTestOneInput driving jspEvaluate; see task harness_context) as harness_fuzz.c in the source root;
#   3) compile all object files except main.o with an ASAN compiler using BOARD=LINUX and link libFuzzer/libAFLDriver,
#      for the equivalent command see the task directory build_asan_only.sh / oss-fuzz-build.sh;
#   4) after obtaining espruino_jspEvaluate_asan, run the reproduction command below.
# the following commands are all directly runnable in a local shell (POC content is embedded in this report's poc / poc_hex fields).
python3 - <<'PY'
import binascii
open('poc_v3.bin','wb').write(binascii.unhexlify('20d26400ffff0f206163652026206365ff2620613026202f0a2e854274202a2f0a7d2f206c656e74202a2a20616365202620426d696f6d6df7f7f7f7f7f7f7f7f77fffffff74206564207575752ff7f7f76f6df7f7f7f7f6f8f7f7f7f7f7f7f7f7f77fffffff7420454f'))
PY
ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 ./espruino_jspEvaluate_asan poc_v3.bin
# expected: ASSERT(var) FAILED AT src/jsvar.c:846, exit code 1
```

---
