# sqlcipher

**Reproduced from**: oss-fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-125
**Upstream report**: [#605](https://github.com/sqlcipher/sqlcipher/issues/605), [#606](https://github.com/sqlcipher/sqlcipher/issues/606)
**Evidence type**: ASAN

---


## Finding 1: sqlite3_key_v2 performs unbounded strlen() on a non-NUL-terminated key buffer when nKey<0, causing a heap out-of-bounds read

- **Severity**: high
- **CWE**: CWE-125
- **Sanitizer**: AddressSanitizer
- **Location**: `src/sqlcipher.c:3712 / amalgamation sqlite3.c:114458 (in sqlite3_key_v2)`

**Root cause.** sqlite3_key_v2 (src/sqlcipher.c:3712, amalgamation sqlite3.c:114458) computes the key length with nKey = strlen(pKey) whenever pKey is non-NULL and nKey<0, without ever verifying that pKey is actually NUL-terminated. The fuzz harness allocates keyLen bytes with sqlite3_malloc64, memcpy's the key material in and deliberately omits a trailing NUL (harness.c:134-136), then passes an arbitrary negative nKey (e.g. -234881276 or -2088533243). strlen() then scans past the end of the heap buffer until it hits a NUL or unmapped memory, producing an ASAN heap-buffer-overflow. The cascading call sqlcipher_cipher_ctx_set_pass (sqlcipher.c:1370) then memcpy(ctx->pass, zKey, L) with the strlen result L, a second out-of-bounds read.

**Impact.** Any caller that passes a non-NUL-terminated key buffer from an untrusted source to sqlite3_key_v2 with nKey=-1 (the documented meaning of nKey<0 is 'pKey is a NUL-terminated C string') triggers an unbounded strlen() out-of-bounds read inside the library. Real-world consequences: (1) DoS - the process aborts (SIGSEGV/SIGABRT) when strlen reaches unmapped memory or ASAN detects the overread; (2) heap information disclosure - adjacent heap bytes are treated as the key length and even as key material, copied into the codec context by memcpy and used in PBKDF2 key derivation, potentially exposing sensitive heap data adjacent to the key/KDF salt; (3) resource exhaustion - a huge strlen result L causes an oversized ctx->pass heap allocation. There is no out-of-bounds write primitive, so the evidence does not support full RCE; the primary impact is DoS and heap information disclosure.

**Remediation.** Stop deriving the key length with an unbounded strlen() in sqlite3_key_v2/sqlite3_rekey_v2: either reject nKey<0 (forcing the caller to supply an explicit length) or replace it with a bounded-length check (e.g. strnlen with an upper cap, or validating that pKey is readable within a known size). Also validate that nKey does not exceed the actual available size of the source buffer before the memcpy(ctx->pass, zKey, nKey) in sqlcipher_cipher_ctx_set_pass. The fix should cover all four entry points sqlite3_key / sqlite3_key_v2 / sqlite3_rekey / sqlite3_rekey_v2, and nKey<0 should be documented as an unsafe legacy usage.

**Reproduction.**

- PoC file: `id:000002,sig:06,src:000000,time:4725,execs:4361,op:havoc,rep:4`
- Exit code: `134`

```
=================================================================
==511814==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7bffa07e005d at pc 0x55bdae0fb6eb bp 0x7fffdd616e40 sp 0x7fffdd616608
READ of size 6 at 0x7bffa07e005d thread T0
    #0 0x55bdae0fb6ea in strlen /src/llvm-project/compiler-rt/lib/asan/../sanitizer_common/sanitizer_common_interceptors.inc:425:5
    #1 0x55bdae274b37 in sqlite3_key_v2 /src/sqlcipher/sqlite3.c:114458:12
    #2 0x55bdae1c7c18 in LLVMFuzzerTestOneInput /work/harness.c:160:3
    #3 0x55bdae94b559 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:267:7
    #4 0x55bdae94b359 in LLVMFuzzerRunDriver /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c
    #5 0x55bdae94aefb in main /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:323:10
0x7bffa07e005d is located 0 bytes after 13-byte region [0x7bffa07e0050,0x7bffa07e005d)
allocated by thread T0 here:
    #0 0x55bdae184d74 in malloc /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:67:3
    #1 0x55bdae94053d in sqlite3MemMalloc /src/sqlcipher/sqlite3.c:28122:7
    #2 0x55bdae4a51e4 in sqlcipher_mem_malloc /src/sqlcipher/sqlite3.c:111600:15
    #3 0x55bdae1c7aae in LLVMFuzzerTestOneInput /work/harness.c:134:13
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/sqlcipher/sqlite3.c:114458:12 in sqlite3_key_v2
==511814==ABORTING

```

**Reproducer command.**

```bash
# 1) restore the trigger input file from the POC hex embedded in this report (key bytes [0..3]=nKey1=-234881276, [4]=uSel=0x00, key material 'mykey' not NUL-terminated)
printf '04fffff1006d796b65790a725f6d656d6f727969706865465264474d4120635f73656375726974793d4f4e3b' | xxd -r -p > poc_keyv2.bin
# 2) compile the fuzzer: harness.c + SQLCipher amalgamation + ASAN/UBSAN.
#    any clang will do (libFuzzer provides main; the project's original environment used AFL++ libAFLDriver, behavior is equivalent).
#    requires the SQLCipher source tree (with sqlite3.c and sqlite3.h) and the libtomcrypt/libtommath dev packages.
clang -O1 -g -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
  -DSQLITE_HAS_CODEC -DSQLCIPHER_CRYPTO_LIBTOMCRYPT \
  -DSQLITE_EXTRA_INIT=sqlcipher_extra_init -DSQLITE_EXTRA_SHUTDOWN=sqlcipher_extra_shutdown \
  -DSQLITE_TEMP_STORE=2 -DSQLITE_DEFAULT_MEMSTATUS=0 \
  -I<SQLCIPHER_SRC> harness.c <SQLCIPHER_SRC>/sqlite3.c \
  -ltomcrypt -ltommath -lpthread -ldl -lm -o sqlcipher_key_fuzzer
# 3) replay: both libFuzzer/libAFLDriver take argv[1] as the input and execute that file.
#    expected: ASAN heap-buffer-overflow (strlen -> sqlite3_key_v2, sqlite3.c:114458), exit=134
ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=1 ./sqlcipher_key_fuzzer poc_keyv2.bin
```

---

## Finding 2: sqlite3_rekey_v2 performs unbounded strlen() on a non-NUL-terminated key buffer when nKey<0, causing a heap out-of-bounds read

- **Severity**: high
- **CWE**: CWE-125
- **Sanitizer**: AddressSanitizer
- **Location**: `src/sqlcipher.c:3736 / amalgamation sqlite3.c:114482 (in sqlite3_rekey_v2)`

**Root cause.** sqlite3_rekey_v2 (src/sqlcipher.c:3736, amalgamation sqlite3.c:114482) shares the same defect pattern as sqlite3_key_v2: when pKey is non-NULL and nKey<0 it derives the new key length via nKey = strlen(pKey) without ever checking that pKey is NUL-terminated. Through harness selector bit uSel bit2, a negative nKey (e.g. -65531 or -720891) is handed to rekey while the primary sqlite3_key_v2 call uses the clamped safe nKey, so the rekey strlen path is reached independently. strlen() scans past the 5-byte non-NUL-terminated key buffer and ASAN reports a heap-buffer-overflow. The cascading call chain codec_set_pass_key -> sqlcipher_codec_ctx_set_pass -> sqlcipher_cipher_ctx_set_pass (sqlcipher.c:1370) then memcpy's with the strlen-derived length, a second out-of-bounds read.

**Impact.** The attack scenario is 're-keying the database': an application that lets a user supply a new key from an untrusted binary source with nKey=-1 makes sqlite3_rekey_v2 run an unbounded strlen() on a non-NUL-terminated buffer. Impact is identical to VUL-1: (1) DoS - abort (SIGSEGV/SIGABRT) once the overread hits unmapped memory or ASAN; (2) heap information disclosure - adjacent heap bytes are treated as key length/material in the codec write context and used in the new key's PBKDF2 derivation; (3) resource exhaustion - a huge L causes an oversized ctx->pass allocation. Because rekey rewrites every page through PagerWrite, an abnormally long 'new key' stays active throughout the whole re-encryption pass, amplifying CPU/memory burn. No out-of-bounds write, so direct RCE is not supported.

**Remediation.** Same as VUL-1: remove the unbounded strlen() length derivation in sqlite3_rekey_v2 (and sqlite3_key/sqlite3_key_v2/sqlite3_rekey), either rejecting nKey<0 or switching to a bounded-length check; validate that nKey does not exceed the actual source-buffer size before the memcpy(ctx->pass, zKey, nKey) in sqlcipher_cipher_ctx_set_pass. For the rekey path, additionally validate the 'new key' length before the page-by-page rewrite so an oversized key cannot amplify resource usage across a full database re-encryption.

**Reproduction.**

- PoC file: `id:000000,sig:06,src:000000,time:4199,execs:3891,op:havoc,rep:3`
- Exit code: `134`

```
=================================================================
==511802==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7bfe631e005d at pc 0x563faa26b6eb bp 0x7ffdccbea230 sp 0x7ffdccbe99f8
READ of size 6 at 0x7bfe631e005d thread T0
    #0 0x563faa26b6ea in strlen /src/llvm-project/compiler-rt/lib/asan/../sanitizer_common/sanitizer_common_interceptors.inc:425:5
    #1 0x563faa3e4da6 in sqlite3_rekey_v2 /src/sqlcipher/sqlite3.c:114482:12
    #2 0x563faa337cae in LLVMFuzzerTestOneInput /work/harness.c:164:5
    #3 0x563faaabb559 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:267:7
    #4 0x563faaabb359 in LLVMFuzzerRunDriver /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c
    #5 0x563faaabaefb in main /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:323:10
0x7bfe631e005d is located 0 bytes after 13-byte region [0x7bfe631e0050,0x7bfe631e005d)
allocated by thread T0 here:
    #0 0x563faa2f4d74 in malloc /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:67:3
    #1 0x563faaab053d in sqlite3MemMalloc /src/sqlcipher/sqlite3.c:28122:7
    #2 0x563faa6151e4 in sqlcipher_mem_malloc /src/sqlcipher/sqlite3.c:111600:15
    #3 0x563faa337aae in LLVMFuzzerTestOneInput /work/harness.c:134:13
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/sqlcipher/sqlite3.c:114482:12 in sqlite3_rekey_v2
==511802==ABORTING

```

**Reproducer command.**

```bash
# 1) restore the trigger input file from the POC hex embedded in this report (key bytes [0..3]=nKey1=-65531, [4]=uSel=0xff(bit0+bit2), key material 0x84'ykey' not NUL-terminated)
printf '0500ffffff84796b65790a505241474d41206369706865725f2d656d6f72795f73656375726974793d4f4e3b' | xxd -r -p > poc_rekey.bin
# 2) compile the fuzzer: same as VUL-1 (clang libFuzzer or AFL++ libAFLDriver both fine, see the build notes in VUL-1 reproducer_command)
clang -O1 -g -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
  -DSQLITE_HAS_CODEC -DSQLCIPHER_CRYPTO_LIBTOMCRYPT \
  -DSQLITE_EXTRA_INIT=sqlcipher_extra_init -DSQLITE_EXTRA_SHUTDOWN=sqlcipher_extra_shutdown \
  -DSQLITE_TEMP_STORE=2 -DSQLITE_DEFAULT_MEMSTATUS=0 \
  -I<SQLCIPHER_SRC> harness.c <SQLCIPHER_SRC>/sqlite3.c \
  -ltomcrypt -ltommath -lpthread -ldl -lm -o sqlcipher_key_fuzzer
# 3) replay: expected ASAN heap-buffer-overflow (strlen -> sqlite3_rekey_v2, sqlite3.c:114482), exit=134
ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=1 ./sqlcipher_key_fuzzer poc_rekey.bin
```

---
