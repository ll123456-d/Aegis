# minimp3

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-190, CWE-789
**Upstream report**: [#151](https://github.com/lieff/minimp3/issues/151)
**Evidence type**: AddressSanitizer, UndefinedBehaviorSanitizer

---

## Finding 1: Signed integer overflow (undefined left shift) parsing the APEv2 tag size in mp3dec_skip_id3v1

- **Severity**: low
- **CWE**: CWE-190
- **Location**: `minimp3_ex.h:153:47 in mp3dec_skip_id3v1() (APEv2 tag-size parse)`

**Root cause.** In mp3dec_skip_id3v1() the 4-byte APEv2 tag size is assembled with `uint32_t tag_size = (uint32_t)(tag[3] << 24) | (tag[2] << 16) | (tag[1] << 8) | tag[0];`. Each tag[i] is a uint8_t that is integer-promoted to a *signed* int before the shift, so when tag[3] >= 0x80 the expression `tag[3] << 24` (e.g. 0xFD << 24) overflows the range of int and is undefined behavior (CWE-190 / CWE-758). The intended result is a uint32_t, but the (uint32_t) cast is applied one step too late -- after the shift. The function is reached from entirely untrusted input: mp3dec_skip_id3v1() is called by mp3dec_skip_id3(), which is called by mp3dec_iterate_buf(), which is driven by mp3dec_load_buf() and mp3dec_ex_open_buf().

**Impact.** Undefined behavior on attacker-controlled bytes. In this project's own hardened sanitizer config (-fsanitize=address,undefined -fno-sanitize-recover=all) the target aborts (SIGILL / exit 132), i.e. an attacker who can supply the MP3 buffer causes a deterministic crash (denial of service). On a release build that does not trap, the shift wraps to the intended bit pattern on x86-64, so the practical effect is a correctness/robustness defect plus a real UB hazard: a compiler is free to assume tag[3] < 0x80 and optimize the tag_size/bounds arithmetic on that false assumption, which can mis-drive the `if (buf_size >= tag_size) buf_size -= tag_size;` skip logic. No memory corruption or code execution was demonstrated for this specific defect.

**Remediation.** Cast every operand to unsigned *before* shifting, exactly as the code intended: `uint32_t tag_size = ((uint32_t)tag[3] << 24) | ((uint32_t)tag[2] << 16) | ((uint32_t)tag[1] << 8) | (uint32_t)tag[0];`. Alternatively decode the field with a helper that reads bytes into a uint32_t without signed shifts (e.g. memcpy into a uint32_t on a little-endian-safe path). A local patched build with this one-line change makes the representative input exit 0 with no sanitizer output.

**Exploitation.** ATTACKER CONTROL: the entire MP3 byte buffer. Any application that parses an untrusted MP3 -- a media player, an audio transcoder, a cloud media pipeline, or the mp3dec_load_buf/mp3dec_ex_open_buf API of this library -- lets the attacker choose the bytes.
REACHING THE SINK: mp3dec_iterate_buf() first strips trailing metadata with mp3dec_skip_id3(). For APEv2 it checks `buf_size > 32 && !memcmp(buf + buf_size - 32, "APETAGEX", 8)`. If the attacker places the 8-byte string "APETAGEX" exactly 32 bytes before the end of the buffer, the function computes `tag = buf + buf_size + 8 + 4`, i.e. 20 bytes before the end, and reads tag[0..3]. Setting tag[3] >= 0x80 (e.g. 0xA6, 0xFD, 0xFF) makes the shift `tag[3] << 24` overflow int -> UB.
CONCRETE EXPLOIT / PoC (33 bytes, given in the trigger paths below):
    python3 -c "open('poc.bin','wb').write(bytes.fromhex('00415045544147455800000000000000a600000000000000000000000000000000'))"
  Byte 1..8 = 'APETAGEX' (so buf[size-32] matches), byte 16 = 0xA6 = tag[3].
    ./mini_repro poc.bin
  -> 'minimp3_ex.h:153:47: runtime error: left shift of 166 by 24 places cannot be represented in type int' and the process aborts under -fno-sanitize-recover.
PRACTICAL IMPACT / HONESTY: this is a robustness/DoS-class defect. I could NOT turn it into memory corruption or code execution: on a normal x86-64 build the wrap-around yields the value the code intended, so the only guaranteed effect is the sanitizer abort (DoS). The residual risk is that an optimizing compiler legally assumes the shift is in range (tag[3] < 0x80) and mis-compiles the subsequent bounds arithmetic; treat it as a real UB bug to fix, not as an RCE primitive.
ALTERNATIVE REACHABILITY (larger real-world inputs, same sink): the full 487-byte AFL crash crash_0000 triggers the same line through mp3dec_ex_open_buf -> mp3dec_iterate_buf; any stream that carries an APEv2 tag with a high top byte reproduces it.

---

## Finding 2: Signed integer overflow (undefined left shift) parsing the Xing/Info frame-count in mp3dec_check_vbrtag

- **Severity**: low
- **CWE**: CWE-190
- **Location**: `minimp3_ex.h:229:33 in mp3dec_check_vbrtag() (Xing/Info/VBRI frame-count parse)`

**Root cause.** Same defect class as vuln-1, in a second copy of the pattern. mp3dec_check_vbrtag() decodes the VBR frame count from a Xing/Info tag with `*frames = (uint32_t)(tag[0] << 24) | (tag[1] << 16) | (tag[2] << 8) | tag[3];`. tag[0] is uint8_t, promoted to signed int before `tag[0] << 24`; when tag[0] >= 0x80 the shift overflows int and is undefined behavior (CWE-190 / CWE-758). Again the (uint32_t) cast is applied after the shift instead of before. This is reached from untrusted input because mp3dec_check_vbrtag() is called by mp3dec_iterate_buf(), driven by mp3dec_load_buf() and mp3dec_ex_open_buf().

**Impact.** Undefined behavior on an attacker-controlled field inside the first MP3 frame. Under the project's -fno-sanitize-recover sanitizer build it aborts (SIGILL / exit 132) -> denial of service. Unlike vuln-1 this value is security-relevant downstream: `*frames` becomes the Xing frame count that mp3dec_iterate_buf() stores and mp3dec_load_cb() later multiplies into the PCM allocation size (see vuln-3, minimp3_ex.h:436), so a mis-decoded/overflowed frame count can also drive the attacker-sized malloc. In the representative AFL input the SAME bytes produce both the :229 UBSan report and the :436 allocation-size-too-big ASan report. No memory corruption or RCE demonstrated.

**Remediation.** Cast before shifting, as in vuln-1: `*frames = ((uint32_t)tag[0] << 24) | ((uint32_t)tag[1] << 16) | ((uint32_t)tag[2] << 8) | (uint32_t)tag[3];`. Additionally validate the decoded frame count against the actual buffer size before using it to size an allocation (this also fixes vuln-3).

**Exploitation.** ATTACKER CONTROL: the bytes of the first MPEG frame header/body, specifically the Xing/Info tag payload. Any untrusted MP3 stream.
REACHING THE SINK: mp3dec_check_vbrtag() locates a Xing/Info 4-byte magic inside the first frame, checks the FRAMES_FLAG, then reads the frame count from the next 4 bytes into `*frames` via the overflowing shift. Setting the top byte >= 0x80 (e.g. 0xDD, 0xFF) triggers UB.
CONCRETE PoC: the 431-byte AFL crash crash_0001 below embeds 'Xing' (offset 0x08) and the tag bytes at offset 0x28 (0xdd 0x00 0x04 0x00) -> tag[0]=0xDD -> 'left shift of 221 by 24 places'.
    printf '<hex from this report>' | xxd -r -p > poc.bin && ./mini_repro poc.bin
CHAIN TO A LARGER EFFECT (exploit sketch): because the same `*frames` value sizes the PCM buffer in mp3dec_load_cb() (vuln-3), a single crafted Xing frame count lets the attacker request an arbitrarily large allocation (0xAD400000000 bytes = ~11.6 TB was observed). The chain is: craft Xing FRAMES field -> mp3dec_check_vbrtag stores attacker value in frames -> detected_samples = frames * samples -> malloc(detected_samples * 2 + 2304) at :436.
HONESTY: the :229 shift itself only yields UB/abort -- it is not a memory-corruption primitive; its real value is that it removes the guard rail on the frame count that then feeds the sizing math.

---

## Finding 3: Uncontrolled resource consumption: attacker-controlled VBR frame count drives an unbounded malloc in mp3dec_load_cb

- **Severity**: medium
- **CWE**: CWE-789
- **Location**: `minimp3_ex.h:436:36 in mp3dec_load_cb() (malloc sized from attacker-controlled VBR frame count)`

**Root cause.** mp3dec_load_cb() sizes the PCM output allocation from metadata taken out of the untrusted stream. The Xing/Info frame count parsed by mp3dec_check_vbrtag() (vuln-2) is stored in frames, multiplied into detected_samples, and at minimp3_ex.h:436 the code does `size_t allocated = MINIMP3_MAX_SAMPLES_PER_FRAME*sizeof(mp3d_sample_t); if (detected_samples) allocated += detected_samples*sizeof(mp3d_sample_t); ... info->buffer = malloc(allocated);`. Nothing bounds the attacker-supplied frame count against the real size of the input buffer, so a 4-byte field in the first frame controls a multi-terabyte allocation request. The multiplication detected_samples * sizeof(mp3d_sample_t) is also unguarded against overflow on 32-bit size_t.

**Impact.** Denial of service through memory exhaustion. Any application that decodes an untrusted MP3 buffer via mp3dec_load_buf() can be forced to request an enormous allocation. Under AddressSanitizer the process aborts with 'requested allocation size ... exceeds maximum supported size' (exit 1) or 'out of memory' -- a hard, deterministic crash. On a production build without ASan (and with allocator overcommit) the huge malloc may succeed as a reservation and then be touched/realloc-doubled by the decode loop, exhausting RAM/swap and getting the process OOM-killed, or starving other tenants on the host. This is confirmed resource-consumption, NOT memory corruption: with ASAN_OPTIONS=allocator_may_return_null=1 the malloc returns NULL, mp3dec_load_cb's own NULL-check returns MP3D_E_MEMORY and the process exits 0 -- i.e. the allocation never succeeds, so there is no write primitive and no RCE.

**Remediation.** Validate the Xing/Info/VBRI frame count against the real stream before using it to size an allocation: accept the tag frame count only if it is plausible for the buffer length (e.g. frames <= buf_size / minimum_frame_size), otherwise ignore it. Also perform the size computation in size_t/uint64_t with an explicit overflow check and a sane upper bound before calling malloc/realloc, and prefer growing the buffer incrementally as frames are actually decoded (the loop already reallocs with `allocated *= 2`).

**Exploitation.** ATTACKER CONTROL: the 4-byte Xing/Info (or VBRI) frame-count field inside the first MPEG frame of an untrusted MP3. No privileges required -- only that the victim decodes the file.
REACHING THE SINK: mp3dec_load_cb() -> mp3dec_iterate_buf() -> mp3dec_check_vbrtag() reads the frame count into *frames; mp3dec_load_cb() stores it as detected_samples and calls malloc(2304*2 + detected_samples*2) at minimp3_ex.h:436.
CONCRETE EXPLOIT / PoC (417 bytes, embedded below): set the frame-count field so that detected_samples*2 + 4608 = 0x30600001200 (~3.3 TB). The file crash_0003 has the Xing tag with the corresponding 4-byte count:
    printf '<hex from this report>' | xxd -r -p > poc.bin
    ASAN_OPTIONS=abort_on_error=1 ./mini_repro poc.bin
  -> 'ERROR: AddressSanitizer: requested allocation size 0x30600001200 ... exceeds maximum supported size' -> ABORTING (exit 134). A second variant, crash_0004, requests 0x469802400 bytes (~18.9 GB) and aborts with 'allocator is out of memory'.
AMPLIFICATION / DoS SCENARIO: in a media-processing service, a single ~0.4 KB malicious upload causes a multi-terabyte allocation request per decode attempt. On ASan/hardened builds this is an immediate crash of the worker; on plain builds it is a memory-exhaustion / OOM-kill vector, and repeated uploads keep workers down (resource-exhaustion DoS).
HONESTY: I could NOT escalate this to memory corruption or RCE. The oversized allocation is checked (malloc returns NULL -> MP3D_E_MEMORY) and, when it is honoured under overcommit, the decode loop writes only real decoded samples into the region it grows -- there is no attacker-controlled index or length that writes out of bounds in this path. Report it as a high-confidence resource-consumption (DoS) vulnerability, not as RCE.

---
