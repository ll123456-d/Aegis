# libass

**Reproduced from**: oss-fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-190, CWE-681
**Upstream report**: [#947](https://github.com/libass/libass/issues/947), [#948](https://github.com/libass/libass/issues/948)
**Evidence type**: UBSAN

---


## Finding 1: Signed integer subtraction overflow in ass_outline_construct (outline/bbox extreme subtraction) in libass renderer -> UBSAN SIGILL crash

- **Severity**: medium
- **CWE**: CWE-190
- **Sanitizer**: UndefinedBehaviorSanitizer (UBSAN) -- -fno-sanitize-recover=all turns it into a trap (SIGILL), captured by the ASAN DEADLYSIGNAL ILL report
- **Location**: `libass/ass_render.c:1239-1240 in ass_outline_construct (OUTLINE_DRAWING branch: v->advance = bbox.x_max - bbox.x_min; v->asc = bbox.y_max - bbox.y_min); call chain ass_render_frame -> ass_render_event -> retrieve_glyphs -> get_outline_glyph -> ass_cache_get -> ass_outline_construct`

**Root cause.** Extreme style/override values in ASS subtitle input (e.g. \p drawing commands, outlines scaled by huge \pos/\fscx, extreme PlayResX/PlayResY or style numerics) reach the renderer. In ass_outline_construct's OUTLINE_DRAWING branch, the outline bounding-box width v->advance = bbox.x_max - bbox.x_min and height v->asc = bbox.y_max - bbox.y_min are computed. When the extremes differ by more than the 32-bit signed integer range, the subtraction is undefined behavior (UB). Under the -fno-sanitize-recover=all build this is trapped by UBSAN as a __builtin_trap/ud1 instruction, crashing the process with SIGILL.

**Impact.** An attacker only needs to supply a malicious .ass/.ssa subtitle file (or a Matroska embedded subtitle stream) to reliably trigger a SIGILL crash when libass renders it, causing a denial-of-service of the rendering process (player crash, interrupted transcode job). In non-UBSAN normal builds the overflow wraps to a wrong value that can further corrupt glyph layout, outline allocation sizes and bitmap generation, a potential attack surface to escalate into heap memory corruption (no direct ASAN memory corruption observed in current evidence).

**Remediation.** Use a 64-bit intermediate type (int64_t) with clamping in ass_outline_construct's OUTLINE_DRAWING branch for the bbox differences, or validate/clamp bbox extremes right after ass_drawing_parse (e.g. reject/clamp when |x_max - x_min| exceeds a sane bound). Also consider building with -fwrapv to give signed overflow defined (wrapping) semantics, and keep a UBSAN build for continuous regression testing.

**Reproduction.**

- PoC file: `id:000000,sig:04,src:000740,time:2301062,execs:214145,op:havoc,rep:13`
- Exit code: `134`

```
Running LLVMFuzzerInitialize ...
continue...
AddressSanitizer:DEADLYSIGNAL
=================================================================
==1076819==ERROR: AddressSanitizer: ILL on unknown address 0x555555695146 (pc 0x555555695146 bp 0x7fffffffd560 sp 0x7fffffffd4a0 T0)
    #0 0x555555695146 in __clang_trap_msg$Undefined Behavior Sanitizer$Integer subtraction overflowed /src/libass/ass_render.c
    #1 0x555555695146 in ass_outline_construct /src/libass/ass_render.c
    #2 0x5555556f1309 in ass_cache_get /src/libass/ass_cache.c:424:18
    #3 0x5555556a1696 in get_outline_glyph /src/libass/ass_render.c:1184:15
    #4 0x5555556a1696 in retrieve_glyphs /src/libass/ass_render.c:2188:13
    #5 0x5555556a1696 in ass_render_event /src/libass/ass_render.c:2838:5
    #6 0x55555569adf5 in ass_render_frame /src/libass/ass_render.c:3392:17
    #7 0x5555556733ca in consume_track /src/harness.c:128:23
    #8 0x5555556733ca in LLVMFuzzerTestOneInput /src/harness.c:168:13
    #9 0x55555575e5e9 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:267:7
    #10 0x55555575e3e9 in LLVMFuzzerRunDriver /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c
    #11 0x55555575df8b in main /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:323:10
    #12 0x7ffff7a49d8f  (/lib/x86_64-linux-gnu/libc.so.6+0x29d8f) (BuildId: 22ca0a83a4004122e30a69b597be96e134068616)
    #13 0x7ffff7a49e3f in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29e3f) (BuildId: 22ca0a83a4004122e30a69b597be96e134068616)
    #14 0x55555558cbbd in _start (/work
Register values:
rax = 0x0000000000000cc7  rbx = 0x00007fffffffd4a0  rcx = 0x0000555556121430  rdx = 0x0000000000000001
rdi = 0x00000f7ffebbbc00  rsi = 0x0000000000000001  rbp = 0x00007fffffffd560  rsp = 0x00007fffffffd4a0
 r8 = 0x00007fffffffff01   r9 = 0x0000000000000001  r10 = 0x00000000f1f1f100  r11 = 0x00005555557b00e8
AddressSanitizer can not pr
```

**Reproducer command.**

```bash
# ===== standalone reproduction command (any machine, requires libass 0.17.5 + an ASAN/UBSAN-built fuzzer) =====
# prerequisite: obtain ./libass_read_memory_fuzzer via the 'build the fuzzer' steps below (AFL++ libAFLDriver provides main, file mode reads argv[1]).
# 1) save the POC of any trigger_path of this vulnerability as poc.ass (plain text saved directly;
#    for inputs containing control bytes please use poc_hex: printf '<hex>' | xxd -r -p > poc.bin).
# 2) run:
ASAN_OPTIONS=handle_sigill=1:abort_on_error=1:detect_leaks=0 \
UBSAN_OPTIONS=halt_on_error=1:abort_on_error=1 \
./libass_read_memory_fuzzer poc.ass
# expected exit code 134, output ASAN: DEADLYSIGNAL ILL + SUMMARY ... Integer subtraction overflowed
#
# ---- build the fuzzer (see build_report.json) ----
#   git clone https://github.com/libass/libass.git && cd libass && git checkout v0.17.5
#   # requires freetype/fribidi/harfbuzz/fontconfig dev packages; AFL++ provides afl-clang-fast and libAFLDriver.a
#   autoreconf -ivf
#   CC=afl-clang-fast CFLAGS="-O1 -gline-tables-only -fsanitize=address,undefined -fno-sanitize-recover=all -DASS_FUZZMODE=2 -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION" \
#     ./configure --disable-shared --enable-static --disable-asm --disable-test --disable-compare --disable-profile
#   make -j4 libass/libass_internal.la
#   afl-clang-fast $CFLAGS -I. -Ilibass harness.c libass/.libs/libass_internal.a \
#     $(pkg-config --libs freetype2 fribidi harfbuzz fontconfig libunibreak) -lm libAFLDriver.a -o libass_read_memory_fuzzer
#   # harness.c is this task's harness (LLVMFuzzerTestOneInput: ass_read_memory + ass_render_frame three-point render)

```

---

## Finding 2: Floating-point to integer conversion overflow in ass_render_event in libass renderer (extreme override params \pos/\fscx/\fs/\frx) -> UBSAN SIGILL crash

- **Severity**: medium
- **CWE**: CWE-681
- **Sanitizer**: UndefinedBehaviorSanitizer (UBSAN) -- -fno-sanitize-recover=all turns it into a trap (SIGILL), captured by the ASAN DEADLYSIGNAL ILL report
- **Location**: `libass/ass_render.c: ass_render_event and its sub-paths (ass_lrint/lround float to int; code points include the bbox/advance conversion in retrieve_glyphs 1221-1231, lround(x2scr_pos_scaled(...)) at 2953/2955, ass_lrint for the transform matrix at 545/605/632); call chain ass_render_frame -> ass_render_event`

**Root cause.** Float parameters of ASS override tags (e.g. \pos(2000000000,1000000000), \fscx(2147483646), \fs(2147483647), \frx(1000000), \fax/\fay, ...) are parsed as double by ass_parse_tags and, during ass_render_event, are scaled/rotated and finally converted to integers via ass_lrint(=lrint)/lround. When the intermediate double exceeds the representable range of the target integer type (long), the C standard makes the float-to-integer conversion undefined behavior; UBSAN's float-cast-overflow check traps (SIGILL) under -fno-sanitize-recover=all.

**Impact.** A single Dialogue line with an out-of-range float override in a malicious subtitle reliably crashes the libass rendering process (SIGILL) — a DoS. In normal builds, the x86 cvttsd2si instruction converts such overflows to a sentinel value like 0x8000000000000000 (INT64_MIN), producing severely wrong coordinates/scales/rotation geometry (e.g. abnormal bitmap allocation sizes, misplaced clip/stroke), a potential risk of further memory corruption (no ASAN memory corruption observed in current evidence).

**Remediation.** Clamp float parameters to a sane range (e.g. [INT64_MIN, INT64_MAX] or [INT_MIN, INT_MAX]) before ass_lrint/lround calls, or use overflow-checked conversions (compare the double against integer bounds first, or use llrint and check errno). Add sanity upper/lower bounds for \pos/\fscx/\fs/\frx override parameters at parse/use time.

**Reproduction.**

- PoC file: `SEED_TRIGGERED_seed_019_numeric_extremes.bin`
- Exit code: `134`

```
Running LLVMFuzzerInitialize ...
continue...
AddressSanitizer:DEADLYSIGNAL
=================================================================
==1076793==ERROR: AddressSanitizer: ILL on unknown address 0x5555556b7672 (pc 0x5555556b7672 bp 0x7fffffffdb50 sp 0x7fffffffd600 T0)
    #0 0x5555556b7672 in __clang_trap_msg$Undefined Behavior Sanitizer$Floating-point to integer conversion overflowed /src/libass/ass_render.c
    #1 0x5555556b7672 in ass_render_event /src/libass/ass_render.c
    #2 0x55555569adf5 in ass_render_frame /src/libass/ass_render.c:3392:17
    #3 0x5555556733ca in consume_track /src/harness.c:128:23
    #4 0x5555556733ca in LLVMFuzzerTestOneInput /src/harness.c:168:13
    #5 0x55555575e5e9 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:267:7
    #6 0x55555575e3e9 in LLVMFuzzerRunDriver /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c
    #7 0x55555575df8b in main /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:323:10
    #8 0x7ffff7a49d8f  (/lib/x86_64-linux-gnu/libc.so.6+0x29d8f) (BuildId: 22ca0a83a4004122e30a69b597be96e134068616)
    #9 0x7ffff7a49e3f in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29e3f) (BuildId: 22ca0a83a4004122e30a69b597be96e134068616)
    #10 0x55555558cbbd in _start (/work
Register values:
rax = 0x0000000000000001  rbx = 0x00007fffffffd600  rcx = 0x0000555556121430  rdx = 0x000000000000157e
rdi = 0x00007d9ff6ae01b8  rsi = 0x0000000000000001  rbp = 0x00007fffffffdb50  rsp = 0x00007fffffffd600
 r8 = 0x0000000000000001   r9 = 0x00007e0ff6ae3d27  r10 = 0x00005555557b4380  r11 = 0x00005555557b00e8
AddressSanitizer can not provide additional information.
SUMMARY: AddressSanitizer: ILL /src/libass/ass_render.c in __clang_trap_msg$Undefined Behavior Sanitizer$Floating-point to integer conversion overflowed
==1076793==ABORTING
```

**Reproducer command.**

```bash
# ===== standalone reproduction command (any machine, requires libass 0.17.5 + an ASAN/UBSAN-built fuzzer) =====
# prerequisite: obtain ./libass_read_memory_fuzzer via the build steps in vuln-1 reproducer_command.
# 1) save the POC of any trigger_path of this vulnerability as poc.ass (refine_014/refine_016 are plain text).
# 2) run:
ASAN_OPTIONS=handle_sigill=1:abort_on_error=1:detect_leaks=0 \
UBSAN_OPTIONS=halt_on_error=1:abort_on_error=1 \
./libass_read_memory_fuzzer poc.ass
# expected exit code 134, output ASAN: DEADLYSIGNAL ILL + SUMMARY ... Floating-point to integer conversion overflowed
#   (refine_014/refine_016 are inline ud1 trap: SUMMARY ... in ass_render_event, no UBSAN message)
# it can also be verified directly with ffmpeg:
#   ffmpeg -f lavfi -i 'color=black:s=854x480' -vf 'ass=poc.ass' -frames:v 1 out.png

```

---
