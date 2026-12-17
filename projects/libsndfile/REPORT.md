# libsndfile

**Reproduced from**: oss-fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-704, CWE-190
**Upstream report**: [#1150](https://github.com/libsndfile/libsndfile/issues/1150), [#1151](https://github.com/libsndfile/libsndfile/issues/1151)
**Evidence type**: UBSAN

---


## Finding 1: Signed integer negation overflow in psf_log_printf triggered by WAV fmt Subchunk1Size=0x80000000

- **Severity**: low
- **CWE**: CWE-190
- **Sanitizer**: UndefinedBehaviorSanitizer
- **Location**: `src/common.c:189 in psf_log_printf`

**Root cause.** psf_log_printf is libsndfile's log formatter; its %d branch computes d = -d to obtain the absolute value when the argument is negative. The WAV parser wav_read_header passes the file-controlled fmt chunk_size (uint32, settable to 0x80000000) as an int to %d. When d = INT_MIN (-2147483648), negating a signed int (d = -d) is undefined behavior (UBSAN: "negation of -2147483648 cannot be represented in type 'int'"). The call chain runs unconditionally when sf_open_virtual parses an in-memory WAV header, so the input is controllable and the trigger is stable.

**Impact.** An attacker only needs a malformed WAV with a valid prefix (fmt chunk Subchunk1Size = 0x80000000) to stably trigger the UBSAN undefined behavior in any application that parses the file through libsndfile. In builds with UBSAN and -fno-sanitize-recover=all the process aborts immediately (DoS). In ordinary production builds the negation itself causes no out-of-bounds memory access (on x86 the result stays INT_MIN and only the log output value is wrong), so the practical harm is corrupted logging; it nonetheless indicates the parser lacks integer-range validation of header fields and is a weak point for further fuzzing. No path to code execution was observed; rated low.

**Remediation.** In the %d branch of psf_log_printf, avoid negating the signed minimum: convert to unsigned before negating (e.g. unsigned int u = (unsigned int)d; d = (int)(-u);), or use a safe absolute-value helper. More fundamentally, each format parser should validate file-controlled fields such as chunk_size into a safe int range and clamp before passing them to %d.

**Reproduction.**

- PoC file: `id:000000,sig:06,src:000000,time:2253,execs:10915,op:int32,pos:16,val:-2147483648 (afl_crashes_t1/) and verify/crash1.bin, verify/crash_official.bin (4454 bytes, same root cause, both are WAV with fmt Subchunk1Size=0x80000000)`
- Exit code: `1`

```
Running LLVMFuzzerInitialize ...
continue...
src/common.c:189:12: runtime error: negation of -2147483648 cannot be represented in type 'int'; cast to an unsigned type to negate this value to itself
    #0 0x5555557a64c2 in psf_log_printf /src/libsndfile/src/common.c:189:12
    #1 0x55555575bc99 in wav_read_header /src/libsndfile/src/wav.c:379:6
    #2 0x55555575bc99 in wav_open /src/libsndfile/src/wav.c:171:17
    #3 0x5555556d8e81 in psf_open_file /src/libsndfile/src/sndfile.c:3153:13
    #4 0x5555556d3d2e in LLVMFuzzerTestOneInput /src/harness.cpp:216:12
    #5 0x5555558c04e9 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:267:7
    #6 0x5555558c02e9 in LLVMFuzzerRunDriver /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c
    #7 0x5555558bfe8b in main /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:323:10
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior src/common.c:189:12
```

**Reproducer command.**

```bash
# 1) restore the trigger input from the hex embedded in this report (or use the original crash file id:000000):
printf '52494646f8ffff7f57415645666d7420000000800100020044ac000010b1020004001000646174610400000000000000' | xxd -r -p > poc.wav
# 2) build the fuzzer (AFL++ 4.34a + ASAN+UBSAN, see oss-fuzz-build.sh in build_report.json):
#    export CC=/src/aflplusplus/afl-clang-fast CXX=/src/aflplusplus/afl-clang-fast++ AFL_USE_ASAN=1 AFL_USE_UBSAN=1 AFL_UBSAN_VERBOSE=1
#    export CFLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all"
#    sh ./autogen.sh && ./configure --disable-shared --enable-ossfuzzers && make -j$(nproc)
#    /src/aflplusplus/afl-clang-fast++ $CXXFLAGS -Iinclude harness.cpp src/.libs/libsndfile.a /src/aflplusplus/libAFLDriver.a -lm -o libsndfile_sf_open_virtual_fuzzer
# 3) replay (libFuzzer mode can equivalently pass the same file with -runs=0):
./libsndfile_sf_open_virtual_fuzzer poc.wav
# expected output: src/common.c:189:12 runtime error: negation of -2147483648 ... exit code 1
```

---

## Finding 2: Negative MAT4 rows passes validation causing signed integer overflow in mat4_open blockwidth

- **Severity**: medium
- **CWE**: CWE-190
- **Sanitizer**: UndefinedBehaviorSanitizer
- **Location**: `src/mat4.c:107 in mat4_open`

**Root cause.** mat4_read_header validates the second-pass rows field (row/channel count of the MAT4 audio block) only against rows==0 and rows>SF_MAX_CHANNELS(1024), missing a rows<0 check. A negative rows value (e.g. -453050368 = 0xe4ff0000) is assigned directly to psf->sf.channels. mat4_open then executes psf->blockwidth = psf->bytewidth * psf->sf.channels at mat4.c:107; for double data bytewidth=8, 8 * -453050368 exceeds the int range and UBSAN reports signed integer overflow. The input is controllable and the trigger is stable.

**Impact.** An attacker crafts a MATLAB v4 file whose second data-block rows field is negative to trigger stably. The negative channel count passes header validation and enters the blockwidth calculation, producing a negative blockwidth. libsndfile clamps blockwidth in some paths ((blockwidth>0)?blockwidth:1, sndfile.c:1709), so no direct OOB write, but the negative blockwidth corrupts seek/position/frame arithmetic based on it, potentially reading wrong amounts of data or breaking boundary checks. In this fuzz harness the channels<=0 check after sf_open_virtual exits early, limiting deeper exploitation; callers without that check can reach deeper read paths. Rated medium (real UB + corrupted boundary logic, no direct memory corruption evidence).

**Remediation.** In mat4_read_header add a lower-bound check for rows (and cols): if (rows <= 0 || rows > SF_MAX_CHANNELS) return SFE_CHANNEL_COUNT; likewise ensure cols (frames) is non-negative. Also compute/validate blockwidth in mat4_open with sf_count_t arithmetic or a channel-range check to avoid int multiplication overflow.

**Reproduction.**

- PoC file: `id:000030,sig:06,src:001020,time:167004,execs:1123397,op:havoc,rep:5 (afl_crashes_t2/)`
- Exit code: `1`

```
Running LLVMFuzzerInitialize ...
continue...
src/mat4.c:107:35: runtime error: signed integer overflow: 8 * -453050368 cannot be represented in type 'int'
    #0 0x55555571f71d in mat4_open /src/libsndfile/src/mat4.c:107:35
    #1 0x5555556d8d3e in psf_open_file /src/libsndfile/src/sndfile.c:3218:13
    #2 0x5555556d3d2e in LLVMFuzzerTestOneInput /src/harness.cpp:216:12
    #3 0x5555558c04e9 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:267:7
    #4 0x5555558c02e9 in LLVMFuzzerRunDriver /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c
    #5 0x5555558bfe8b in main /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:323:10
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior src/mat4.c:107:35
```

**Reproducer command.**

```bash
# 1) restore the trigger input from the hex embedded in this report:
printf '00000000010000000100000000000000000000000000000000000000000000000000ffe4000000000000000000000000' | xxd -r -p > poc_mat4_blockwidth.bin
# 2) build the fuzzer (same as vuln-1, AFL++ + ASAN+UBSAN):
#    ... see oss-fuzz-build.sh ...
# 3) replay:
./libsndfile_sf_open_virtual_fuzzer poc_mat4_blockwidth.bin
# expected output: src/mat4.c:107:35 runtime error: signed integer overflow: 8 * -453050368 ... exit code 1
```

---

## Finding 3: Negative MAT4 rows/cols cause sf_count_t overflow in truncation-check multiplication

- **Severity**: medium
- **CWE**: CWE-190
- **Sanitizer**: UndefinedBehaviorSanitizer
- **Location**: `src/mat4.c:318 in mat4_read_header`

**Root cause.** mat4_read_header computes the expected data byte count psf->sf.channels * psf->sf.frames * psf->bytewidth from file-controlled rows/cols for the truncation check. Because rows/cols can be negative (missing lower-bound validation, same as vuln-2) and frames is sf_count_t(long), channels(int)*frames(long)*bytewidth(int) overflows 64-bit long (e.g. -2147479552 * 1957109760 * 8). UBSAN reports "signed integer overflow: ... cannot be represented in type 'sf_count_t'". The input is controllable and the trigger is stable.

**Impact.** This multiplication's result is central to the truncation check: if ((filelength-dataoffset) < channels*frames*bytewidth) decides whether a file is truncated. When the product overflows negative, the right-hand side is always negative while filelength-dataoffset is normally non-negative, so the condition is always false — the truncation check is silently bypassed. An attacker can make libsndfile believe a data-short file is complete; subsequent reads then expect full frame counts and hit EOF (short read/0) in real-file/VIO scenarios, potentially making decode logic process inconsistent data amounts. Under this harness (VIO callbacks clamped) no OOB read/write occurs. Rated medium (real UB + disabled truncation check).

**Remediation.** Add non-negative lower-bound validation for rows/cols in mat4_read_header, and make the multiplication defensive: check rows>0 && cols>0 and that the product fits (e.g. frames <= (SF_COUNT_MAX / bytewidth / channels)) before computing, so the truncation check and dataend calculation cannot overflow signed types.

**Reproduction.**

- PoC file: `id:000043,sig:06,src:001028,time:200228,execs:1421875,op:havoc,rep:6 (afl_crashes_t2/)`
- Exit code: `1`

```
Running LLVMFuzzerInitialize ...
continue...
src/mat4.c:318:78: runtime error: signed integer overflow: -4202821125333319680 * 8 cannot be represented in type 'sf_count_t' (aka 'long')
    #0 0x55555571f8ed in mat4_read_header /src/libsndfile/src/mat4.c:318:78
    #1 0x55555571f8ed in mat4_open /src/libsndfile/src/mat4.c:80:17
    #2 0x5555556d8d3e in psf_open_file /src/libsndfile/src/sndfile.c:3218:13
    #3 0x5555556d3d2e in LLVMFuzzerTestOneInput /src/harness.cpp:216:12
    #4 0x5555558c04e9 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:267:7
    #5 0x5555558c02e9 in LLVMFuzzerRunDriver /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c
    #6 0x5555558bfe8b in main /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:323:10
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior src/mat4.c:318:78
```

**Reproducer command.**

```bash
# 1) restore the trigger input from the hex embedded in this report:
printf '0000000001000000010000000000000000000000000000000000000000000000005000800020a7740000000000000000' | xxd -r -p > poc_mat4_318.bin
# 2) build the fuzzer (same as vuln-1):
#    ... see oss-fuzz-build.sh ...
# 3) replay:
./libsndfile_sf_open_virtual_fuzzer poc_mat4_318.bin
# expected output: src/mat4.c:318:78 runtime error: signed integer overflow: -4202821125333319680 * 8 ... exit code 1
```

---

## Finding 4: MAT4 rows/cols cause int overflow in dataend calculation

- **Severity**: medium
- **CWE**: CWE-190
- **Sanitizer**: UndefinedBehaviorSanitizer
- **Location**: `src/mat4.c:323 in mat4_read_header`

**Root cause.** mat4_read_header computes psf->dataend = psf->dataoffset + rows * cols * psf->bytewidth at mat4.c:323, where rows and cols are file-controlled local ints that may be negative (missing lower-bound validation). rows * cols overflows in int arithmetic (e.g. -385875968 * 254, -1056964607 * 8, -16711711 * 14483694, -458783 * 14548974, -1901464576 * 4), and UBSAN reports "signed integer overflow: ... cannot be represented in type 'int'". This value feeds dataend and thus datalength = filelength - dataoffset - dataend, corrupting the data boundary. The input is controllable and the trigger is stable.

**Impact.** dataend/datalength form the data boundary for the MAT4 read path. The overflow corrupts dataend and thus datalength, which may make read logic treat non-data regions as data (or vice versa), returning wrong lengths. Under this harness (early exit on channels<=0 + clamped VIO) no OOB memory access was observed. Rated medium (real UB + corrupted data-boundary arithmetic).

**Remediation.** Same fix as vuln-3: add non-negative lower-bound validation for rows/cols in mat4_read_header, and compute rows * cols * bytewidth with sf_count_t after a range check (or use overflow-safe multiplication) to avoid int overflow.

**Reproduction.**

- PoC file: `id:000031,sig:06,src:001020,time:167009,execs:1123406,op:havoc,rep:10 (afl_crashes_t2/), same root cause also includes id:000032/000033/000036/000041 (5 unique crash files)`
- Exit code: `1`

```
Running LLVMFuzzerInitialize ...
continue...
src/mat4.c:323:41: runtime error: signed integer overflow: -385875968 * 254 cannot be represented in type 'int'
    #0 0x55555571f9a1 in mat4_read_header /src/libsndfile/src/mat4.c:323:41
    #1 0x55555571f9a1 in mat4_open /src/libsndfile/src/mat4.c:80:17
    #2 0x5555556d8d3e in psf_open_file /src/libsndfile/src/sndfile.c:3218:13
    #3 0x5555556d3d2e in LLVMFuzzerTestOneInput /src/harness.cpp:216:12
    #4 0x5555558c04e9 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:267:7
    #5 0x5555558c02e9 in LLVMFuzzerRunDriver /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c
    #6 0x5555558bfe8b in main /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:323:10
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior src/mat4.c:323:41
```

**Reproducer command.**

```bash
# 1) restore the trigger input from the hex embedded in this report (any variant works, representative sample below):
printf '0000000001000000010000000000000000000000000000000000000000000000000000e9fe0000000000000000000000' | xxd -r -p > poc_mat4_323.bin
# 2) build the fuzzer (same as vuln-1):
#    ... see oss-fuzz-build.sh ...
# 3) replay:
./libsndfile_sf_open_virtual_fuzzer poc_mat4_323.bin
# expected output: src/mat4.c:323:41 runtime error: signed integer overflow: -385875968 * 254 ... exit code 1
```

---
