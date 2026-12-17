# Vgmstream

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-190
**Upstream report**: [#2048](https://github.com/vgmstream/vgmstream/issues/2048), [#2049](https://github.com/vgmstream/vgmstream/issues/2049), [#2050](https://github.com/vgmstream/vgmstream/issues/2050)
**Evidence type**: UndefinedBehaviorSanitizer

---

## Finding 1: Undefined behaviour (out-of-range shift) in AIFC/AIFF 80-bit extended float reader read_f80be

- **Severity**: high
- **CWE**: CWE-190
- **Location**: `src/meta/aifc.c:21:34 in read_f80be`

**Root cause.** read_f80be() decodes an Apple 80-bit extended-precision float from the attacker-supplied AIFF/AIFC 'COMM' chunk sample-rate field. It computes shift = exponent - 7 - i*8 where exponent is derived from the attacker-controlled 15-bit field (buf[0]<<8 | buf[1]) & 0x7fff, minus 16383. The only guard is 'if (shift >= 0)', with no upper bound, so shift can reach 16377 (or 13403 etc.) and the expression 'mantissa |= buf[i+2] << shift' shifts a 32-bit int by far more than 31. Shifting a 32-bit int by >= 32 is undefined behaviour in C; because the target is built with -fno-sanitize-recover=all the UBSAN check calls abort() and the process dies with SIGABRT.

**Impact.** Any program that opens an untrusted .aifc/.aiff file through libvgmstream (media players, game-asset tools, file-upload / transcoding services) is killed by SIGABRT in the shipped UBSAN-hardened build: a trivially reachable remote denial of service with a 61-byte file. In a non-UBSAN build the same expression is still UB, so the compiler is free to assume shift < 32; on x86-64 the hardware masks the shift count to 5 bits (13403 & 31 = 27), so the returned sample_rate becomes an attacker-influenced garbage value that is then propagated into the VGMSTREAM's sample_rate, resampling ratio, loop-point and duration arithmetic for the chosen codec.

**Remediation.** Bound the shift explicitly, e.g. clamp the exponent or reject out-of-range values: after computing exponent, return 0 (or a defined fallback) unless -16383 <= exponent <= 16384, and additionally guard the loop with 'if (shift >= 0 && shift < 32)'. Perform the arithmetic in unsigned 32-bit (uint32_t mantissa; mantissa |= (uint32_t)buf[i+2] << shift;) so the shift is well defined. AIFC sample rates above ~1e9 Hz are nonsense, so validating sample_rate < 0x7FFFFFFF after read_f80be() is also appropriate.

**Exploitation.** ATTACKER CONTROL: the 10-byte 'sample rate' field of the AIFF/AIFC COMM chunk inside an otherwise well-formed 'FORM....AIFC' file, plus the FORM size field. No privileges, no user interaction, no companion files.
STEP-BY-STEP EXPLOIT (denial of service, CWE-190):
  1. Craft a minimal AIFC: 'FORM' + size + 'AIFC' + FVER(4, 0xA2805140) + COMM(27 bytes) and set the 80-bit extended sample-rate bytes to 7F FF 00 00 00 00 00 00 00 00 (exponent = 0x7FFF - 16383 = 16384).
  2. Set the FORM size so that FORM_size + 8 == file_size (the harness reads the two trailing control bytes as part of the stream, so a 61-byte file needs FORM size 0x35).
  3. Deliver the file to any consumer that calls libvgmstream_open_stream() on untrusted media.
  4. init_vgmstream_aifc() reaches the COMM case, calls read_f80be() at aifc.c:196, computes shift = 16384-7 = 16377 and executes 'buf[i+2] << 16377'. UBSAN fires at aifc.c:21:34 and, because the build uses -fno-sanitize-recover=all, the process aborts (exit 134 / SIGABRT).
EXPLOIT PoC (creates the crashing file and runs it):
  python3 -c "open('poc.bin','wb').write(bytes.fromhex('464f524d00000035414946434656455200000004a2805140434f4d4d0000001b00010000100000107fff00000000000000004e4f4e45046e6f6e650000'))"
  ./vgmstream_fuzzer poc.bin     # -> runtime error: shift exponent 16377 is too large for 32-bit type 'int'
HONEST LIMITATION: this is a DoS / UB-class bug, not a memory-corruption primitive. There is no out-of-bounds write and no attacker-controlled pointer, so full code execution is NOT realistic from this site alone. Its real value is (a) guaranteed remote DoS against UBSAN/hardened builds and (b) a compiler-dependent correctness hazard for the derived sample_rate in production builds.

---

## Finding 2: Undefined behaviour (signed left shift overflow) in RIFF WAVEFORMATEXTENSIBLE GUID parsing

- **Severity**: high
- **CWE**: CWE-190
- **Location**: `src/meta/riff.c:447:59 in parse_fmt`

**Root cause.** When a WAV 'fmt ' chunk declares wFormatTag == 0xFFFE (WAVEFORMATEXTENSIBLE) and extra_size >= 0x16, parse_fmt() rebuilds the second GUID half with 'guid2 = (read_u16(offset + 0x1C,sf) << 16) | read_u16(offset + 0x1E,sf)'. read_u16() returns uint16_t, which integer-promotes to signed int, so a value such as 0xFE00 (65024) is shifted left by 16 in a 32-bit int and overflows the signed range (0xFE00 << 16 = 0xFE000000, not representable in int). That is undefined behaviour in C. The result is assigned to uint32_t guid2, which masks the symptom on x86-64 but leaves the compiler free to assume the shift never overflows.

**Impact.** The shipped UBSAN build (-fno-sanitize-recover=all) aborts with SIGABRT on a 66-byte WAV, giving a trivially reachable denial of service in every consumer that parses untrusted WAV/RIFF data (media players, DAW importers, browser-side transcode workers, upload-validation services). In a non-UBSAN build the UB is an optimisation hazard: the GUID comparison that selects the codec (PCM vs. IEEE float vs. other WAVEFORMATEXTENSIBLE GUIDs) is computed from a value the compiler may legally assume is in range, so a hostile WAV can steer codec dispatch in a build-dependent way, producing mismatched codec/block-size assumptions during decoding.

**Remediation.** Force unsigned arithmetic for the shift: 'uint32_t guid2 = ((uint32_t)read_u16(offset + 0x1C,sf) << 16) | (uint32_t)read_u16(offset + 0x1E,sf);' (or read the whole 32 bits with read_u32(offset + 0x1C,sf) directly, which is equivalent on the wire and removes the shift entirely). Apply the same fix to the sibling 16-bit+16-bit reconstruction sites in riff.c (the big-endian .at3/.at9 path at riff.c:1468 area).

**Exploitation.** ATTACKER CONTROL: the fmt chunk's wFormatTag (0xFFFE), extra_size (>= 0x16), and the 4 GUID bytes at fmt+0x1C/0x1E inside a WAV file.
STEP-BY-STEP EXPLOIT (denial of service / codec-dispatch steering, CWE-190):
  1. Build a 66-byte RIFF/WAVE: 'RIFF' + size + 'WAVE' + 'fmt ' chunk of 0x20 bytes with wFormatTag = 0xFFFE, extra_size = 0x16, and the two bytes at fmt+0x1C set to 00 FE (little-endian 0xFE00).
  2. Add a 'data' chunk so the file looks like a real WAV, and set the RIFF size field to file_size - 8 (the harness treats the two trailing control bytes as part of the stream).
  3. Feed the file to libvgmstream_open_stream(). detect_vgmstream_format() dispatches to init_vgmstream_riff() -> parse_riff() -> parse_fmt(), which executes 'read_u16(...) << 16' with the value 65024.
  4. UBSAN reports 'left shift of 65024 by 16 places cannot be represented in type int' at riff.c:447:59 and abort() is called -> exit 134 (SIGABRT).
EXPLOIT PoC (creates the crashing file and runs it):
  python3 -c "open('poc.bin','wb').write(bytes.fromhex('524946463a00000057415645666d742020000000feff010044ac0000000000000100080016000800000000000000000000fe00006461746104000000000000000000'))"
  ./vgmstream_fuzzer poc.bin     # -> runtime error: left shift of 65024 by 16 places ... type 'int'
HONEST LIMITATION: no memory corruption - the shifted value is truncated into a uint32_t and the GUID is only compared against constants. Realistic outcomes are guaranteed DoS on hardened/UBSAN builds and build-dependent mis-dispatch of the WAVE codec on optimising builds; RCE is not achievable through this site by itself.

---

## Finding 3: Undefined behaviour (1 << 31) in TXTP playlist channel-mask parser get_mask

- **Severity**: high
- **CWE**: CWE-190
- **Location**: `src/meta/txtp_parser.c:226:24 in get_mask`

**Root cause.** get_mask() parses a TXTP '#c' (channel mask) command such as '#c32' or '#c1~32'. The bounds check on line 222 accepts channel numbers up to 32 ('r2 > 31' only breaks for 33 and above), so the loop at line 225 runs with i == 31 and evaluates 'mask |= (1 << i)'. The literal '1' has type int, so '1 << 31' produces 0x80000000, which is not representable in a 32-bit signed int: undefined behaviour. The result is stored into uint32_t mask, which hides the symptom on x86-64 but does not make the shift defined.

**Impact.** A 12-byte .txtp playlist is enough to abort the shipped UBSAN build with SIGABRT (exit 134), i.e. a trivially reachable denial of service. TXTP playlists are resolved automatically by vgmstream from the same directory as the media being opened, so simply placing a crafted .txtp next to (or in place of) an audio file crashes any application that scans that folder - a realistic attack for game-asset pipelines, media players and batch converters. In a non-UBSAN build the UB is an optimisation hazard: the compiler may assume i never reaches 31 and delete or mis-vectorise the mask loop, silently producing a wrong channel_mask that is later used to select and mix channels.

**Remediation.** Use an unsigned operand so the shift is well defined: 'mask |= (1u << i);' (or 'mask |= (uint32_t)1 << i;'). Optionally also make the intent explicit by tightening the bound check to 'r2 > 31' -> reject 32-channel masks unless bit 31 is genuinely intended, and assert that i < 32 inside the loop.

**Exploitation.** ATTACKER CONTROL: the full text of a .txtp playlist file (the harness/consumer picks the .txtp extension automatically, and real applications resolve .txtp files found next to the media they are asked to open).
STEP-BY-STEP EXPLOIT (denial of service / channel-mask corruption, CWE-190):
  1. Write a 12-byte playlist: the single line 'a.wav#c32' followed by the two harness control bytes 00 02 (0x02 selects the '.txtp' fake extension; in a real application just name the file 'anything.txtp').
  2. Open it: txtp_parse() -> add_entry() -> parse_params() sees the '#c' command and calls get_mask() with '32'.
  3. get_mask() sets r1 = r2 = 32 - 1 = 31, passes the 'r1 > 31 || r2 > 31' guard, and executes '1 << 31'.
  4. UBSAN reports 'left shift of 1 by 31 places cannot be represented in type int' at txtp_parser.c:226:24 and abort() is called -> exit 134 (SIGABRT).
EXPLOIT PoC (creates the crashing file and runs it):
  printf 'a.wav#c32\n\x00\x02' > poc.bin      # or the exact hex '612e776176236333320a0002'
  ./vgmstream_fuzzer poc.bin     # -> runtime error: left shift of 1 by 31 places ... type 'int'
HONEST LIMITATION: the shifted result is stored in a uint32_t and only used as a channel-selection bitmask, so there is no out-of-bounds access here. The realistic impacts are guaranteed DoS on UBSAN/hardened builds and, on optimising builds, a compiler-dependent wrong channel mask; remote code execution is not achievable through this site alone.

---
