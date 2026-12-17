# LibRaw 0.22.0

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-681
**Upstream report**: [#844](https://github.com/LibRaw/LibRaw/issues/844)
**Evidence type**: UndefinedBehaviorSanitizer

---

## Finding 1: LibRaw parse_tiff_ifd: float-cast-overflow on TIFF NewSubfileType tag (0x00fe) value > INT_MAX

- **Severity**: medium
- **CWE**: CWE-681
- **Location**: `src/metadata/tiff.cpp:572 in LibRaw::parse_tiff_ifd(long long) -- case 0x00fe (NewSubfileType): tiff_ifd[ifd].newsubfiletype = int(getreal(type));`

**Root cause.** In LibRaw::parse_tiff_ifd() the TIFF/EXIF tag 0x00fe (NewSubfileType) is decoded with getreal(type) and immediately truncated with int(...):  tiff_ifd[ifd].newsubfiletype = int(getreal(type));  (src/metadata/tiff.cpp:572).  For an entry of type LONG (4), LibRaw::getreal() (src/utils/read_utils.cpp:87) returns (unsigned int)get4() widened to double.  When the attacker-supplied 32-bit value exceeds INT_MAX (0x7FFFFFFF) -- e.g. 0xA6000001 (2785017857) or 0x80000000 (2^31) -- the resulting double is not representable in an int, so the conversion int(double) at tiff.cpp:572 is undefined behaviour (UBSan check 'float-cast-overflow').  The value passes no range check, which is what makes it reachable from a 26-byte minimal IFD.  Under the fuzzing build's -fno-sanitize-recover=all the UBSan check is lowered to an llvm.ubsantrap (ud1) and the process deterministically dies with SIGILL.

**Impact.** Denial of service in any application or service that parses attacker-supplied RAW/DNG files with a UBSan-hardened LibRaw build: a ~26-byte input deterministically aborts the whole process (SIGILL), killing the worker that decoded the image.  In an ordinary (non-sanitized) release build the conversion does not abort but silently yields an implementation-defined integer (on x86-64 / most ABIs, the invalid value saturates to INT_MIN = -2147483648), so tiff_ifd[ifd].newsubfiletype is set to a bogus value that is then used during identification to decide whether an IFD is a reduced-resolution / thumbnail / preview subfile or the main raw frame.  That is a metadata-integrity / parse-confusion issue: a crafted file can steer LibRaw's subfile-selection logic, misclassifying which frame is the 'real' raw image.  No heap/stack corruption, no out-of-bounds access and no info leak were observed; this is an undefined-behaviour class defect (DoS under the instrumented build, metadata confusion otherwise), not a memory-corruption / code-execution primitive.

**Remediation.** Decode the tag with an integer accessor instead of the floating-point one, or clamp the value before the cast.  NewSubfileType is defined as an integer (SHORT/LONG) tag, so getreal() is simply the wrong helper here.  Concretely, in src/metadata/tiff.cpp replace case 0x00fe with e.g.:
    case 0x00fe: /* NewSubfileType */
      tiff_ifd[ifd].newsubfiletype = getint(type);
      break;
and audit the ~dozen sibling sites in parse_tiff_ifd()/parse_exif() that also do int(getreal(type)) / unsigned(getreal(type)) (e.g. BlackLevel dng_cblack at tiff.cpp:1284) for the same class.  If getreal() must be kept, bound the value first: double v = getreal(type); tiff_ifd[ifd].newsubfiletype = (v >= INT_MIN && v <= INT_MAX) ? (int)v : 0;

**Exploitation.** ATTACKER CONTROL: a single 4-byte field inside an attacker-supplied image file.  The attacker controls tag 0x00fe's TIFF type (4 = LONG) and its 32-bit value, and therefore controls a 32-bit unsigned integer that is converted, unchecked, to a double and then to an int in library code.

DELIVERY / ATTACK SCENARIOS: LibRaw is the decoder behind many photo apps, RAW viewers, thumbnailers, DAM/asset-ingest pipelines and cloud image services.  Any of them that calls LibRaw::open_buffer()/open_datastream() (or libraw_open_buffer()) on a file the attacker can supply -- an uploaded .dng, an attachment, a webpage that triggers client-side preview, or a fuzzer-facing network service -- reaches the sink with no prior validation.

CONCRETE EXPLOIT STEPS:
  1. Build the minimal trigger: a big-endian TIFF with one IFD entry, tag 0x00fe, type=4 (LONG), count=1, value=0xA6000001 (any value > 0x7FFFFFFF).  The 64-byte and 128-byte inputs in the trigger_paths below are complete, ready-to-use versions.
  2. Deliver that file to the victim's LibRaw-based processing path.
  3. LibRaw::open_buffer -> open_datastream -> identify -> parse_tiff -> parse_tiff_ifd reads the entry; getreal(4) returns 2785017857.0; int(2785017857.0) overflows -> UBSan float-cast-overflow.
  4. On a UBSan-trap build (or with -fsanitize=undefined -fno-sanitize-recover=undefined, or UBSAN_OPTIONS=halt_on_error=1) the process aborts with SIGILL -- repeatable, deterministic DoS.  On a plain release build the value saturates to INT_MIN and the parser silently mis-records the subfile type.

EVIDENCE IT IS VALUE-DRIVEN, NOT A COINCIDENCE: a controlled boundary sweep on a hand-built single-entry TIFF (tag 0x00fe, type LONG) gave: 0x00000000 -> clean, 0x00000001 -> clean, 0x7FFFFFFF (INT_MAX) -> clean, 0x80000000 (2^31) -> SIGILL, 0xA6000001 -> SIGILL, 0xFFFFFFFE -> SIGILL, 0xFFFFFFFF -> SIGILL.  The trap boundary sits exactly at INT_MAX, which pins the faulting site to int(getreal(type)) at tiff.cpp:572.

EXPLOIT CODE (PoC generator):
    python3 - <<'EOF'
    import struct
    ifd = b'MM' + struct.pack('>H', 42) + struct.pack('>I', 8)
    ifd += struct.pack('>H', 1)                        # 1 IFD entry
    ifd += struct.pack('>HHI', 0x00fe, 4, 1)           # tag NewSubfileType, type LONG, count 1
    ifd += struct.pack('>I', 0xA6000001)               # value > INT_MAX -> float-cast-overflow
    ifd += struct.pack('>I', 0)                        # next IFD = 0
    open('poc.bin','wb').write(ifd)
    EOF
    ./libraw_open_buffer_fuzzer poc.bin     # -> SIGILL (exit 132) on a UBSan-trap build

HONEST SEVERITY ASSESSMENT: this is a genuine, reproducible, input-driven UB defect of the exact CWE-681 class this project was flagged for, and it is a reliable DoS against a UBSan-hardened deployment.  It is NOT a demonstrated memory-corruption or remote-code-execution primitive: no ASan/OOB evidence was produced, and in a release build the effect is a wrong metadata field.  Exploitability beyond DoS/metadata-confusion would require a separate downstream defect that trusts newsubfiletype, which was not found here.

---
