# TinySoundFont

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-125, CWE-129, CWE-476, CWE-704, CWE-758
**Upstream report**: filed upstream (issue numbers are listed in Section 8 of the top-level README)
**Evidence type**: AddressSanitizer, UndefinedBehaviorSanitizer

---

## Finding 1: Heap buffer overflow (OOB read) in tsf_voice_render() interpolated sample fetch

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `tsf.h:1295 in tsf_voice_render() (reached from tsf_render_float -> tsf_render_short)`

**Root cause.** tsf_voice_render() performs linear interpolation between two samples of the decoded float sample buffer: `unsigned int pos = (unsigned int)tmpSourceSamplePosition, nextPos = (pos >= tmpLoopEnd && isLooping ? tmpLoopStart : pos + 1); ... input[pos] ... input[nextPos]`. Neither `pos` nor `nextPos` is checked against the allocated length of the sample buffer (`f->fontSamples`, allocated in tsf_load_samples() as `(chunk.size/2)*4` bytes). The loop condition only compares the double source position against `tmpSampleEndDbl`, and the SoundFont-controlled `shdr` fields (start/end/startLoop/endLoop) are added to the region offsets without any validation against the real sample count, so a crafted SF2 makes `pos`/`nextPos` land one element past the end of the heap buffer.

**Impact.** A malicious SoundFont file (e.g. a .sf2 downloaded from an untrusted soundfont site and loaded by any application built on tsf.h: games, DAWs, MIDI players, emulators) makes the synth renderer read 4 bytes past a heap allocation. This is an out-of-bounds READ, so the practical impact is a deterministic crash / denial of service (SIGABRT under ASan, plain SIGSEGV in an unsanitized release build once the read crosses into an unmapped page) plus a possible information leak: the interpolated value is scaled by the note gain and written into the audio output buffer, so heap bytes adjacent to the sample buffer can be exfiltrated as audible/recordable samples. It is not directly a write primitive, so it does not by itself give code execution.

**Remediation.** Clamp both indices to the real sample-buffer length before dereferencing, e.g. keep a `fontSampleCount` on the voice/region and use `pos = min(pos, fontSampleCount-1)` and `nextPos = min(nextPos, fontSampleCount-1)`, or reject/skip a voice whose `tmpSourceSamplePosition` is outside [0, fontSampleCount]. Additionally validate the shdr offsets at load time in tsf_load_presets(): after `zoneRegion.offset += pshdr->start; zoneRegion.end += pshdr->end;` (tsf.h:826-829) clamp offset/end/loop_start/loop_end to [0, fontSampleCount] exactly as the existing `loop_end` clamp already does.

**Exploitation.** Attacker controls the complete SF2 byte stream. Exploit chain:
1. Craft the `shdr` (sample header) list so that a sample's `end`/`endLoop` exceeds the real number of frames in the `smpl` chunk (the POC below sets end=0x0000C620 and endLoop=0xAC44 while the `smpl` chunk only holds 512 bytes).
2. tsf_load_samples() allocates `fontSamples` from the smpl chunk size only, so the declared end is far beyond the allocation.
3. tsf_load_presets() copies `pshdr->end` into `zoneRegion.end` with no clamp, and tsf_note_on() starts a voice on that region.
4. tsf_voice_render() advances tmpSourceSamplePosition up to tmpSampleEndDbl and reads `input[pos]` / `input[nextPos]` past the end of the allocation -> ASan heap-buffer-overflow (READ of size 4, 0 bytes after the 1024-byte region).
The leaked heap bytes are multiplied by the voice gain and mixed into the output buffer, so a host that records or streams the rendered audio turns this into a heap-disclosure oracle. A minimal exploit harness is the reproducer below with the loop count raised so the interpolator walks as far past the buffer as possible; replacing tsf_render_short with tsf_render_float and dumping the output buffer shows the out-of-bounds words directly.
Honest limitation: without an adjacent controllable object this stays a read; the realistic worst case is remote DoS plus a partial heap leak, not RCE.

---

## Finding 2: Heap buffer overflow / SEGV in tsf_load_presets() from an unvalidated SoundFont sample-header (shdr) index

- **Severity**: high
- **CWE**: CWE-129
- **Location**: `tsf.h:825 in tsf_load_presets() (pshdr = &hydra->shdrs[pigen->genAmount.wordAmount])`

**Root cause.** While building regions, tsf_load_presets() takes the generator amount of a GenSampleID generator and uses it directly as an index into the hydra sample-header array: `pshdr = &hydra->shdrs[pigen->genAmount.wordAmount];` (tsf.h:825), followed by `zoneRegion.offset += pshdr->start;` etc. There is no comparison against `hydra->shdrNum`, even though the very same loop validates the *instrument* index (`if (ppgen->genAmount.wordAmount >= hydra->instNum) continue;` at tsf.h:750). A 16-bit generator value (up to 65535) therefore indexes far past the shdr array, which was allocated from the shdr chunk size.

**Impact.** Loading a crafted .sf2 gives a 4-byte out-of-bounds read (heap-buffer-overflow) or a hard SEGV when the index lands in an unmapped page. Deterministic denial of service for any application that parses untrusted SoundFonts; the values read are then used as sample offsets, so the subsequent reads can be redirected to attacker-chosen offsets relative to the heap, and the resulting audio output can leak heap contents.

**Remediation.** Add the missing bounds check before the dereference, mirroring the instrument check that already exists a few lines above:
  if (pigen->genAmount.wordAmount >= hydra->shdrNum) continue;
  pshdr = &hydra->shdrs[pigen->genAmount.wordAmount];
More generally, validate every index read out of the hydra structure against the corresponding *Num field at load time.

**Exploitation.** Attacker controls the whole SF2 file. Steps:
1. Build a minimal but structurally valid SF2 (RIFF/sfbk, LIST/pdta with phdr/pbag/pmod/pgen/inst/ibag/imod/igen and LIST/sdta with shdr), exactly as the POC below.
2. Set the GenSampleID generator's amount to a large value (the POC uses 0x2235 = 8757) while the shdr chunk only declares a handful of entries.
3. tsf_load_presets() computes &hydra->shdrs[8757] - 8757*46 bytes past the shdr allocation - and dereferences it.
4. ASan reports `READ of size 4 ... 1508 bytes after 144-byte region` allocated at tsf.h:1402 (the HandleChunk malloc); when the offset reaches an unmapped page the process dies with SIGSEGV instead (see the second trigger path).
The read values (start/end/startLoop/endLoop) then become the sample window used by the synth, i.e. an attacker can steer later reads relative to the heap. As with vuln-1 this is a read primitive: realistic impact is DoS + heap disclosure, not direct RCE.

---

## Finding 3: Heap buffer overflow in tsf_load_presets() from unvalidated hydra zone/bag indices (pbags/pgens/ibags/igens)

- **Severity**: high
- **CWE**: CWE-129
- **Location**: `tsf.h:745 / 747 / 755 / 757 in tsf_load_presets() (zone-index loops over hydra->pbags/pgens/ibags/igens)`

**Root cause.** tsf_load_presets() walks the SoundFont 'hydra' zone tables with pointer ranges that come straight from the file: `for (ppbag = hydra->pbags + pphdr->presetBagNdx, ppbagEnd = hydra->pbags + pphdr[1].presetBagNdx; ...)` (tsf.h:743) and the same pattern for `hydra->pgens + ppbag->genNdx` (tsf.h:746), `hydra->ibags + pinst->instBagNdx` (tsf.h:753) and `hydra->igens + pibag->instGenNdx` (tsf.h:755). None of these 16-bit indices is validated against the corresponding array length (bagNum/genNum/instBagNum/instGenNum), and the loops terminate on pointer equality with the (equally unvalidated) next index, so the walk runs off the end of the allocated hydra arrays and keeps reading.

**Impact.** Deterministic heap out-of-bounds reads (2- and 4-byte) while parsing an untrusted .sf2, and hard SEGV once the walk leaves the mapped heap. Every application that loads SoundFonts (games, DAWs, MIDI players, plugin hosts) is affected; a single malformed file crashes it. The data read is interpreted as generator operators/amounts, which lets the attacker steer subsequent parsing and the sample window, so heap content can influence control flow decisions inside the parser (region counts, sample offsets) and be reflected into the rendered audio.

**Remediation.** Validate all four index pairs against the array lengths read from the same hydra before using them, e.g.
  if (pphdr->presetBagNdx > pphdr[1].presetBagNdx || pphdr[1].presetBagNdx > hydra->pbagNum) continue;
  if (ppbag->genNdx > ppbag[1].genNdx || ppbag[1].genNdx > hydra->pgenNum) continue;
  if (pinst->instBagNdx > pinst[1].instBagNdx || pinst[1].instBagNdx > hydra->ibagNum) continue;
  if (pibag->instGenNdx > pibag[1].instGenNdx || pibag[1].instGenNdx > hydra->igenNum) continue;
and bail out (or stop the loop) whenever an index is out of range, instead of relying on pointer equality against an unvalidated end pointer.

**Exploitation.** Attacker controls the whole file. Steps:
1. Declare a tiny pbag/pgen/ibag/igen chunk (the POC below uses 8-byte pbag, 8-byte pgen, 8-byte ibag and 8-byte igen, i.e. one bag and one generator each) so that the arrays are 8 bytes long.
2. Set the bag's genNdx / instGenNdx (and the phdr/inst next-index fields) to a large value; because the loop termination test compares two attacker-chosen pointers, the loop body executes and dereferences ppgen->genOper / pigen->genOper far past the allocation.
3. ASan reports e.g. `READ of size 2 ... 0 bytes after 8-byte region` at tsf.h:745:82 / 747:16 / 755:88 / 757:18; larger indices give a hard SEGV (see the SEGV variants in verify_report.json).
4. Because the values read are treated as generator operators, the attacker effectively gets to feed heap bytes into the region builder: with heap grooming (e.g. loading two fonts, or a host that has allocated predictable data next to the hydra arrays) the generators read from the adjacent allocation can be made to set arbitrary sample offsets and loop points, turning the parser into a heap-shaping primitive. The realistic impact remains DoS plus heap-content disclosure; no write primitive is obtained directly.

---

## Finding 4: Undefined behaviour: signed left shift of a negative value in tsf_region_operator() (GEN_UINT_ADD15)

- **Severity**: medium
- **CWE**: CWE-758
- **Location**: `tsf.h:627 in tsf_region_operator() (case GEN_UINT_ADD15)`

**Root cause.** The GEN_UINT_ADD15 generator handler computes `((unsigned int*)region)[offset] += amount->shortAmount << 15;` (tsf.h:627). `amount->shortAmount` is a signed 16-bit value taken straight from the file; when it is negative (the POC drives it to -12032) the left shift of a negative signed int is undefined behaviour in C. Because the project is built with -fno-sanitize-recover=all the UBSan report aborts the process.

**Impact.** Undefined behaviour on attacker-controlled input. On the shipped/typical build the shift silently produces a value derived from the (implementation-defined) signed representation, so the resulting region parameter (e.g. a modulation/filter amount) is attacker-influenced in a way the compiler is free to change between versions and optimisation levels. With sanitizers enabled in production (or any hardening build) it is a hard abort, i.e. a remote denial of service on a malformed SoundFont. It is a correctness/robustness defect rather than a direct memory-corruption primitive.

**Remediation.** Perform the arithmetic in unsigned (or wider) types and avoid shifting negative values:
  case GEN_UINT_ADD15: ((unsigned int*)region)[offset] += (unsigned int)((int)amount->shortAmount * 32768); return;
or `((unsigned int*)region)[offset] += ((unsigned int)(unsigned short)amount->shortAmount) << 15;` which is well defined for every input.

**Exploitation.** Attacker controls the generator amount in the SF2 file. Steps:
1. Emit a pgen entry with genOper = 0x002D (GEN_UINT_ADD15 family) and a negative 16-bit amount (the POC sets the amount bytes to 0xD100 = -12032).
2. tsf_load_presets() -> tsf_region_operator() executes the shift, and UBSan reports `left shift of negative value -12032` at tsf.h:627:79 and aborts.
3. In a non-sanitized build the UB is not exploitable for memory corruption by itself - the shift is a pure value computation written into the region struct - but it lets the attacker pick an arbitrary 32-bit region parameter, and it is compiler-dependent, so the same file can behave differently after any toolchain upgrade (a stability/robustness hazard, and a DoS in any UBSan-hardened deployment). Honest assessment: no RCE path; the security impact is a deterministic abort plus attacker-controlled synth parameters.

---

## Finding 5: Undefined behaviour: float-cast-overflow (NaN -> int) in tml_load() tempo/tick conversion

- **Severity**: medium
- **CWE**: CWE-704
- **Location**: `tml.h:444 in tml_load() (msec = tempo_msec + (int)((ticks - tempo_ticks) * ticks2time))`

**Root cause.** tml_load() converts tick deltas to milliseconds with `double ticks2time = 500000 / (1000.0 * division);` and then `msec = tempo_msec + (int)((ticks - tempo_ticks) * ticks2time);` (tml.h:444). `division` is the raw 16-bit division field of the MThd header and is never checked for zero (nor is the SMPTE branch validated), so a crafted header makes ticks2time NaN or infinite; casting that double to int is undefined behaviour and UBSan reports `-nan is outside the range of representable values of type 'int'`.

**Impact.** Any tool that parses untrusted MIDI files (players, DAWs, sequencers, web uploaders) aborts when built with UBSan/-ftrapv style hardening; in a normal build the conversion produces an unspecified int, so every message timestamp becomes garbage - corrupted timing, negative/large msec values, and possible further overflow in the ordering loop that follows. Practical impact: denial of service on malformed input and unreliable playback/timing for any downstream consumer of the parsed messages.

**Remediation.** Validate the header before using it: reject `division == 0` (and, in the SMPTE branch, reject a zero frames-per-second) with TML_WARN and bail out, exactly like the existing `if (track_length < 0)` guard. Additionally clamp the conversion result, e.g. compute in double and clamp to [INT_MIN, INT_MAX] before the cast.

**Exploitation.** Attacker controls the MIDI byte stream (e.g. a .mid uploaded to a web service or shipped with a game level). Steps:
1. Write an MThd header with division = 0x0000 (the POC below). 500000/(1000.0*0) is inf, and the arithmetic on it yields NaN.
2. Include at least one track with an event so that the tick loop runs.
3. tml_load() executes the cast at tml.h:444 and UBSan aborts with `-nan is outside the range of representable values of type 'int'`; without sanitizers the messages carry garbage timestamps.
4. Because the same loop uses those msec values to order and link messages (`t->Ticks += Msg->time` etc.), a host that trusts the timestamps can be driven into mis-sequenced playback or further arithmetic overflow. Honest assessment: a DoS / data-integrity issue; no memory-corruption primitive is demonstrated.

---

## Finding 6: Undefined behaviour: signed left-shift overflow assembling the MTrk chunk length in tml_load()

- **Severity**: medium
- **CWE**: CWE-758
- **Location**: `tml.h:416 in tml_load() (track_length = track_header[7] | (track_header[6] << 8) | (track_header[5] << 16) | (track_header[4] << 24))`

**Root cause.** The 32-bit big-endian track length is assembled with `track_length = track_header[7] | (track_header[6] << 8) | (track_header[5] << 16) | (track_header[4] << 24);` (tml.h:416). `track_header` is `unsigned char`, which is promoted to signed int, so shifting a byte >= 0x80 into bit 31 overflows a signed int - UBSan reports `left shift of 255 by 24 places cannot be represented in type 'int'`. The negative value is only caught afterwards by `if (track_length < 0)`.

**Impact.** Undefined behaviour on attacker-controlled bytes. In practice the subsequent `if (track_length < 0)` guard converts it into a clean 'Invalid MTrk header' bail-out, so the security impact is limited: with -fno-sanitize-recover=all (as in the fuzz build and any hardened production build) it aborts the process, giving a deterministic DoS on a malformed MIDI file. It also means the parser's rejection of oversized tracks relies on the compiler's UB behaviour rather than on defined arithmetic.

**Remediation.** Build the length in an unsigned type and then range-check it explicitly:
  unsigned int track_length = ((unsigned int)track_header[4] << 24) | ((unsigned int)track_header[5] << 16) |
                             ((unsigned int)track_header[6] << 8)  |  (unsigned int)track_header[7];
  if (track_length > (unsigned int)(p.buf_end - p.buf)) { TML_WARN("Invalid MTrk header"); break; }
which is well defined for every input and rejects oversized tracks without relying on UB.

**Exploitation.** Attacker supplies a MIDI file whose MTrk chunk-length byte 0 is >= 0x80 (the POC uses 0xFF). Steps:
1. MThd declares one track; the following 'MTrk' header carries 0xFF in the high length byte.
2. tml_load() evaluates track_header[4] << 24 at tml.h:416, which overflows a signed int; UBSan reports `left shift of 255 by 24 places cannot be represented in type 'int'` and the process aborts.
3. In a build without UBSan the value becomes negative and the `track_length < 0` guard rejects the file, so no memory-safety consequence follows. The realistic exploit is therefore a remote DoS against any MIDI-parsing service or application compiled with UBSan or equivalent hardening; it also removes a portability guarantee, because the parser's behaviour on such files depends on the compiler's signed-overflow semantics.

---

## Finding 7: Undefined behaviour: null pointer passed to memcpy() as a nonnull argument in tml_stream_memory_read()

- **Severity**: medium
- **CWE**: CWE-476
- **Location**: `tml.h:228 in tml_stream_memory_read() (TML_MEMCPY(ptr, m->buffer+m->pos, size)), called from tml_load() at tml.h:419`

**Root cause.** tml_stream_memory_read() ends with `TML_MEMCPY(ptr, m->buffer+m->pos, size);` (tml.h:228). When the track length is 0 the caller passes a destination of NULL together with size 0 (`if (stream->read(stream->data, trackbuf, track_length) != track_length)` at tml.h:419 with trackbuf == NULL because the allocation at tml.h:418 was skipped/zero-sized). memcpy() is declared with the nonnull attribute, so passing NULL - even with a zero length - is undefined behaviour, reported by UBSan as `null pointer passed as argument 1, which is declared to never be null`.

**Impact.** Undefined behaviour that aborts any UBSan-hardened build on a crafted MIDI file (deterministic remote DoS). On a normal build with glibc the call is a no-op, so no memory corruption occurs - but the pattern is fragile: it relies on memcpy tolerating NULL/0, which is not guaranteed by the C standard and is explicitly flagged by UBSan, and any future change of the surrounding length logic (or a libc that dereferences eagerly) would turn it into a real null-pointer dereference.

**Remediation.** Skip the copy when there is nothing to copy:
  if (size == 0) return 0;
at the top of tml_stream_memory_read(), or guard the call site in tml_load() with `if (track_length > 0 && stream->read(...) != track_length)`. Also initialise/handle trackbuf == NULL explicitly rather than passing it to memcpy.

**Exploitation.** Attacker supplies a MIDI file with a zero-length MTrk chunk (the POC below has an MTrk header whose declared length is 0). Steps:
1. MThd declares one track; the MTrk header is followed immediately by a zero length, so trackbuf is never allocated (trackbufsize stays 0) and remains NULL.
2. tml_load() calls stream->read(stream->data, trackbuf /*NULL*/, 0) at tml.h:419.
3. tml_stream_memory_read() executes memcpy(NULL, m->buffer+m->pos, 0), which UBSan rejects because argument 1 carries the nonnull attribute -> abort.
4. On a non-sanitized build this is benign on glibc, so the practical security impact is the DoS in hardened builds plus the loss of a defined-behaviour guarantee. An attacker gains nothing beyond the abort; there is no memory-corruption path from this defect alone.

---
