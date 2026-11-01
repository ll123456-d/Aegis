# FCEUX

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-121, CWE-122, CWE-789
**Upstream report**: (withheld)
**Evidence type**: AddressSanitizer, none

---

## Finding 1: Stack-buffer-overflow in FCEU_Guid::hexToByte when decoding the FM2 "guid" header

- **Severity**: high
- **CWE**: CWE-121
- **Location**: `src/utils/guid.cpp:28:19 in FCEU_Guid::hexToByte (via FCEU_Guid::scan:46, FCEU_Guid::fromString:20, MovieData::installValue movie.cpp:449, LoadFM2 movie.cpp:754)`

**Root cause.** FCEU_Guid::scan() assumes a canonical 36-character GUID and never checks str.size(); it walks the string with four strtoul() calls and then six hexToByte() calls, each of which dereferences the cursor twice and advances twice. A shorter (or longer all-hex) "guid" header value therefore drives the cursor past the end of the std::string, and ASan reports a 1-byte stack-buffer-overflow READ at guid.cpp:28.

**Impact.** Attacker-controlled .fm2 files reach the defect through the normal movie-loading path; out-of-bounds bytes are folded into the parsed GUID, so the GUID recorded for a movie depends on adjacent memory contents (information disclosure / parser-state corruption).

**Remediation.** Make hexToByte() take the end pointer of the string, return 0 for a truncated pair, and stop the strtoul()/hexToByte() chain once fewer than two characters remain. Bounds the cursor in FCEU_Guid::scan() so no read can pass str.c_str()+str.size().

**Exploitation.** Any crafted text FM2 movie with a truncated "guid" value (e.g. 17 bytes: "version 3\nguid 0\n" or the 61-byte PoC) triggers it; no emulator state or ROM is required.

---

## Finding 2: Uncaught std::length_error in LoadFM2_binarychunk when the "length" header is negative

- **Severity**: medium
- **CWE**: CWE-789
- **Location**: `src/movie.cpp:635-638 in LoadFM2_binarychunk -> std::vector<MovieRecord>::resize`

**Root cause.** The "length" header is parsed into the signed int MovieData::loadFrameCount and never validated for sign. LoadFM2_binarychunk() replaces the record count with loadFrameCount whenever it is not -1 and smaller, so length -5 becomes numRecords = -5; vector::resize() converts it to a huge size_t and libstdc++ throws std::length_error, which nothing catches, so std::terminate aborts the process.

**Impact.** Denial of service: any crafted .fm2 file carrying a negative "length" and a binary chunk terminates the process. No memory corruption.

**Remediation.** Clamp todo and numRecords to zero and reject a negative loadFrameCount before calling resize().

**Exploitation.** A 61-byte file ("version 3", "length -5", "binary 1", then "|") aborts the process; no ROM or emulator state is needed.

---

## Finding 3: Heap-buffer-overflow in StringToBytes when decoding an over-long romChecksum value

- **Severity**: high
- **CWE**: CWE-122
- **Location**: `src/utils/xstring.cpp:321:21 in StringToBytes (via MovieData::installValue movie.cpp:447, LoadFM2 movie.cpp:754)`

**Root cause.** The hex branch of StringToBytes() computes bytesAvailable = str.size()/2 without subtracting the two-character "0X" prefix, then reads 2*amt characters from str.c_str()+2. The last iteration therefore reads one byte past the std::string buffer; ASan reports a 1-byte heap-buffer-overflow READ at xstring.cpp:321.

**Impact.** Any .fm2 file whose romChecksum value has the right shape reads past a heap buffer; the out-of-bounds byte is written into MovieData::romChecksum, so the parsed checksum can contain adjacent heap contents (information disclosure).

**Remediation.** Derive the loop bound from str.size()-2 (the characters after "0X"), round down to whole byte pairs, and never read past cstr[hexDigits-1].

**Exploitation.** A 107-byte text FM2 file with an over-long romChecksum value triggers it on the first header line; no ROM or emulator state is needed.

---
