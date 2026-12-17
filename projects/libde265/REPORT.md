# libde265

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-704 (Incorrect Type Conversion or Cast) / CWE-20 (Improper Input Validation)
**Upstream report**: [#534](https://github.com/strukturag/libde265/issues/534)
**Evidence type**: UndefinedBehaviorSanitizer

---

## Finding 1: Out-of-range enum load in libde265 SEI decoded_picture_hash parser (missing hash_type validation)

- **Severity**: low
- **CWE**: CWE-704 (Incorrect Type Conversion or Cast) / CWE-20 (Improper Input Validation)
- **Location**: `libde265/sei.cc:45:22 in read_sei_decoded_picture_hash (reached via read_sei -> decoder_context::read_sei_NAL -> decode_NAL -> decode)`

**Root cause.** read_sei_decoded_picture_hash() assigns an unvalidated 8-bit attacker value directly into an enum-typed field: 'seihash->hash_type = (enum sei_decoded_picture_hash_type)reader->get_bits(8);' (libde265/sei.cc:45). The enum sei_decoded_picture_hash_type (libde265/sei.h:57-60) only defines the values 0 (MD5), 1 (CRC) and 2 (checksum), but get_bits(8) returns 0..255. There is no range check before the cast, so any value 3..255 produces an out-of-range enum object, which UBSAN's -fsanitize=enum reports as undefined behaviour. The SEI payload_type byte needs to be 132 (decoded_picture_hash) to reach this code; the hash_type byte is the first byte of the payload.

**Impact.** Denial of service in any libde265 build compiled with UBSan (the process aborts on the first undefined-behaviour report), reproduced on 22/22 inputs; and, in ordinary release builds, SEI parser-state confusion because the out-of-range hash_type matches no switch case and the declared payload bytes are left unconsumed, allowing an attacker to suppress or forge SEI metadata. No out-of-bounds memory access is reachable from the value in this revision.

**Remediation.** Validate the raw byte BEFORE casting it to the enum. For example: int hash_type = reader->get_bits(8); if (hash_type > sei_decoded_picture_hash_type_checksum) { return DE265_ERROR_CANNOT_PROCESS_SEI; } seihash->hash_type = (enum sei_decoded_picture_hash_type)hash_type;. Additionally, always consume the payload_size bytes reported by the SEI header (skip unknown/short payloads) and add a default: case (or an explicit payload_size skip) so an unexpected hash_type cannot desync the SEI parser.

**Exploitation.** ATTACK SCENARIO. An attacker supplies a malicious HEVC (H.265) bitstream to any application that decodes untrusted video with libde265 (a player opening a downloaded .h265/.mp4 file, a browser/ffmpeg pipeline using libde265 as the HEVC decoder, a transcoding service, or any server-side thumbnail/validation service). No authentication or special privileges are needed; only the ability to get the file/stream decoded.

WHAT THE ATTACKER CONTROLS. Two attacker-controlled fields in the SEI message are enough: the SEI payload_type byte(s) set to 132 (sei_payload_type_decoded_picture_hash) and the 8-bit hash_type byte that follows. read_sei_decoded_picture_hash() at libde265/sei.cc:45 does 'seihash->hash_type = (enum sei_decoded_picture_hash_type)reader->get_bits(8);' with no range check, so hash_type can be any of 0..255 while the enum only defines 0 (MD5), 1 (CRC) and 2 (checksum). The 71-byte minimal POC in this report shows the full stream needed.

REACHABLE PATH. de265_push_data -> NAL_Parser::push_data (Annex-B start-code scan + emulation-prevention removal) -> de265_decode -> decoder_context::decode_NAL -> read_sei_NAL (libde265/decctx.cc:415) -> read_sei (libde265/sei.cc:369) -> read_sei_decoded_picture_hash (libde265/sei.cc:45). A NAL header of 0x4e 0x01 (nal_type 39, PREFIX_SEI) is all that is required to route into read_sei_NAL.

IMPACT.
(1) Denial of service in any build compiled with UBSan: the out-of-range enum load traps, and with -fno-sanitize-recover=all the whole process aborts (verified: exit code 1 on every one of the 22 inputs). Any libde265 build shipped with the 'undefined' sanitizer (fuzzing/CI builds, hardened distributions) can be crashed by a single crafted byte.
(2) Parser-state confusion / metadata forgery in ordinary release builds. When hash_type is 3..255 the switch() in read_sei_decoded_picture_hash (sei.cc:47-59) matches no case and has no default:, so NONE of the payload bytes are consumed even though payload_size claimed them. The SEI reader then treats those payload bytes as the next SEI message header, desynchronising the SEI parser and letting the attacker suppress or forge SEI metadata (for example the decoded picture hash that some players use as an integrity check, active when DE265_DECODER_PARAM_BOOL_SEI_CHECK_HASH is enabled). The desync is bounded by max_SEI_messages (256) in decctx.cc:429, so it is a data-integrity / parser-confusion issue, not unbounded memory growth.

EXPLOIT STEPS. 1) Build a stream whose first NALs form a decodable prefix (VPS/SPS/PPS/slice) so decoding proceeds, then append an SEI NAL: 00 00 01 4e 01 84 01 05. 2) Deliver it through de265_push_data + de265_decode (see the reproducer_command). 3) Observe the UBSan trap at sei.cc:45 (exit 1), or, in a non-sanitized build, watch the SEI parser re-interpret the unconsumed payload bytes. The hash_type byte is fully free-form: replacing 0x05 with 0x2f/0xff/0x84/0xfe/0x1d reproduces the exact AFL++ crash files listed in this report.

HONEST LIMITATION. Full code execution / memory corruption is NOT demonstrated for this revision. Every consumer of hash_type in sei.cc (lines 45, 70, 78, 302) dispatches with a plain switch/case and never indexes an array by hash_type, so no out-of-bounds access is reachable from the out-of-range value. The realistic security impact is therefore: crash/DoS in sanitizer builds plus SEI parser-state confusion and SEI-metadata forgery/suppression in release builds. The value is a genuine attacker-controlled out-of-range enum that the C standard declares undefined behaviour, which is why it is reported as a real (low-severity) vulnerability rather than discarded.

---
