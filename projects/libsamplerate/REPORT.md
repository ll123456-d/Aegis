# libsamplerate

**Reproduced from**: oss-fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-125
**Upstream report**: [#234](https://github.com/libsndfile/libsamplerate/issues/234)
**Evidence type**: ASAN

---


## Finding 1: Out-of-bounds read in SRC_LINEAR converter (linear_vari_process) on a 1-frame first call to src_process

- **Severity**: high
- **CWE**: CWE-125
- **Sanitizer**: AddressSanitizer
- **Location**: `src/src_linear.c:122 in linear_vari_process`

**Root cause.** linear_vari_process computes output in two loops. The first loop (src_linear.c:86-102) synthesizes samples before the first input sample and its break condition (line 88) demands at least (1.0+input_index) frames of head-room. When a state is freshly created/reset (state->last_position==0 so input_index==0) and the current call has input_frames==1, in_count==channels, so line 88 (0+channels*1.0>=channels) breaks immediately without consuming anything and in_used stays 0. The second, main loop (line 109) then enters whenever in_used+channels*input_index < in_count, which is true for any channels>=1 when both are 0, and executes line 122: data->data_in[in_used - channels + ch] -- a read at a negative offset (channels*4 bytes) before the start of the input buffer. The two loops disagree on how much frame head-room is required (first loop >=1.0 frame, second loop allows 0), and a single-frame input exposes the case in_used==0. The only guards are assert() and an SRC_DEBUG-only block, both stripped in Release builds (-DNDEBUG, autotools configure.ac:272 / CMake default).

**Impact.** The defect is an out-of-bounds read (no write primitive, so no direct code execution), but under attacker-reachable conditions it gives a deterministic process crash (denial of service) and a limited memory disclosure: (1) Crash/DoS -- any host that uses the SRC_LINEAR converter and calls src_process/src_simple for the first time on a fresh/reset state with input_frames==1 while the input buffer lives on the heap triggers the read. With a large channel count (e.g. 128) the negative offset is 512 bytes and frequently lands on an unmapped page -- we measured a direct SIGSEGV / ASAN abort, so one malicious input can crash the host process. (2) Information leak -- the 4..N bytes read are treated as floats, fed into the linear interpolation and written to data_out; if the bytes just before the input buffer belong to another heap object (last_value, an adjacent audio stream, sensitive data), their value leaks into output samples that the application may persist/stream, a limited side channel. Real impact depends on how the host feeds untrusted audio into libsamplerate (transcoding/streaming services, audio plug-ins, etc.) and whether channel count / converter type are exposed to untrusted input.

**Remediation.** Make sure the main loop never references the "previous frame" with in_used < channels; when less than one full frame is available, fall back to last_value instead of reading data_in at a negative index. Minimal fix around src/src_linear.c lines 121-123:
  const float prev = (priv->in_used >= state->channels)
      ? data->data_in[priv->in_used - state->channels + ch]
      : priv->last_value[ch] ;
and interpolate from prev. A more robust upstream approach is: when the first loop breaks for lack of head-room and in_used==0, do not enter the second loop; instead finish the samples that cannot reference a second frame using the first loop's last_value formula and return (or require callers to supply >=2 frames). Also keep a runtime guard (not just assert) for entering the main loop with in_used==0, and add a regression test for "fresh state + input_frames==1".

**Reproduction.**

- PoC file: `seeds/seed_002_linear_ch1_if1_negidx.bin / t_linear_ch1_if1.bin (trigger files of the static_analysis stage, workspace root)`
- Exit code: `141`

```
=================================================================
==3644950==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60200000002c at pc 0x560f0ec084b3 bp 0x7ffd0362c1c0 sp 0x7ffd0362c1b8
READ of size 4 at 0x60200000002c thread T0
    #0 0x560f0ec084b2 in linear_vari_process /tmp/repro_official/src/src_linear.c:122:47
    #1 0x560f0ebf9ffd in src_process /tmp/repro_official/src/samplerate.c
    #2 0x560f0ebf9186 in main /tmp/repro_official/poc_linear_oob.c:19:13
    #3 0x7ff88e2c1d8f in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16
    #4 0x7ff88e2c1e3f in __libc_start_main csu/../csu/libc-start.c:392:3
    #5 0x560f0eb3b304 in _start (/tmp/repro_official/poc_linear_oob+0x29304) (BuildId: ffda9115c35c53f10273a9d5e7667cdefc561163)

0x60200000002c is located 4 bytes to the left of 4-byte region [0x602000000030,0x602000000034)
allocated by thread T0 here:
    #0 0x560f0ebbe338 in __interceptor_calloc (/tmp/repro_official/poc_linear_oob+0xac338) (BuildId: ffda9115c35c53f10273a9d5e7667cdefc561163)
    #1 0x560f0ebf9004 in main /tmp/repro_official/poc_linear_oob.c:11:28
    #2 0x7ff88e2c1d8f in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16

SUMMARY: AddressSanitizer: heap-buffer-overflow /tmp/repro_official/src/src_linear.c:122:47 in linear_vari_process
(the process terminates with SIGABRT; the shell reports exit code 141.)
```

**Reproducer command.**

```bash
# independently reproduce the libsamplerate 0.2.2 SRC_LINEAR single-frame out-of-bounds read on any machine with clang.
# requires: clang (with libasan), git, make not needed (compile the 4 .c files directly).
# 0) prepare the source
git clone --depth 1 --branch 0.2.2 https://github.com/libsndfile/libsamplerate.git /tmp/libsamplerate
cd /tmp/libsamplerate
# 1) save the poc_linear_oob.c embedded in this report trigger_paths[].poc to the current directory
#    (cat > poc_linear_oob.c <<'EOF'  ...  EOF)
# 2) generate a config.h equivalent to the upstream autotools/CMake Release (with -DNDEBUG to disable assert protection)
cat > config.h <<'EOF'
#define PACKAGE "libsamplerate"
#define VERSION "0.2.2"
#define CPU_CLIPS_NEGATIVE 0
#define CPU_CLIPS_POSITIVE 0
#define HAVE_STDBOOL_H 1
#define HAVE_IMMINTRIN_H 1
#define HAVE_VISIBILITY 1
#define ENABLE_SINC_FAST_CONVERTER 1
#define ENABLE_SINC_MEDIUM_CONVERTER 1
#define ENABLE_SINC_BEST_CONVERTER 1
EOF
# 3) ASAN+UBSAN compile (consistent with the sanitizer combination in oss-fuzz-build.sh)
clang -O1 -g -DNDEBUG -DHAVE_CONFIG_H -I. -Isrc -Iinclude \
      -fsanitize=address,undefined -fno-sanitize-recover=all \
      poc_linear_oob.c src/samplerate.c src/src_sinc.c src/src_linear.c src/src_zoh.c \
      -lm -o poc_linear_oob
# 4) trigger
./poc_linear_oob 1     # expected: AddressSanitizer heap-buffer-overflow @ src/src_linear.c:122
./poc_linear_oob 128   # expected: OOB read (SIGSEGV directly under some heap layouts) @ src/src_linear.c:122
# additional note: the same semantic input can also be triggered via src_simple(&data, SRC_LINEAR, channels) (which internally does src_new + src_process).
```

---
