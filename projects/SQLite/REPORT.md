# SQLite 3.37.0

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-681, CWE-704
**Upstream report**: (withheld for double-blind review)
**Evidence type**: UndefinedBehaviorSanitizer

---

## Finding 1: LEMON-generated parser calls destructors via incompatible function-pointer type (ParseCleanup, UBSan -fsanitize=function SIGILL)

- **Severity**: low
- **CWE**: CWE-704
- **Location**: `src/sqlite3.c:131807:5 sqlite3ParserReset() -> pCleanup->xCleanup(db, pPtr)（indirectly invokes agginfoFree / sqlite3DeleteReturning / sqlite3WithDelete via the struct ParseCleanup unified callback）`

**Root cause.** In SQLite 3.37.0 the LEMON-generated parser calls sqlite3ParserReset() (sqlite3.c:131807) which uses the ParseCleanup mechanism to release parser-owned objects: struct ParseCleanup (sqlite3.c:18222) stores a unified function pointer void(*)(sqlite3*,void*) as xCleanup, and call sites explicitly cast destructors of differing signatures (agginfoFree(sqlite3*,AggInfo*), sqlite3DeleteReturning(sqlite3*,Returning*), sqlite3WithDelete(sqlite3*,With*) at sqlite3.c:139151/113940/137367) to that generic type before invoking them via pCleanup->xCleanup(db,pPtr) at line 131807. C11 6.3.2.3/6.7.6.3 define calling a function through an incompatible function-pointer type as undefined behavior, which is exactly what -fsanitize=function detects. The actual function and arguments are always correct, and under the x86-64 SysV ABI void* and concrete pointers are passed in the same register, so no memory corruption occurs.

**Impact.** Affects only UBSan builds that enable -fsanitize=function (included in -fsanitize=undefined) combined with -fno-sanitize-recover=all: any ordinary SQL that triggers aggregate (GROUP BY / aggregate function), RETURNING or WITH clause cleanup aborts the process with SIGILL (exit 132). Non-sanitized release builds are completely unaffected (clean replay: 154/154 exit=0). This is an architectural SQLite pattern, not an exploitable memory-safety bug; the official OSS-Fuzz SQLite build disables -fsanitize=function to exclude this noise.

**Remediation.** Build level: add -fno-sanitize=function (or use a sanitizer set without the function check) to fuzz/CI builds to remove this inherent LEMON-parser SIGILL noise and focus fuzzing on real memory bugs. Source level (to fully eliminate the UB): unify the destructor signatures at the ParseCleanup registration/call sites, or dispatch via a type-safe enum (eDestructor) switch instead of casting incompatible function pointers.

**Exploitation.** Exploitation analysis: not exploitable for memory corruption, and there is no attacker-controlled data flow. Triggering this UB only requires ordinary aggregate/subquery SQL; an attacker cannot influence which function xCleanup points to (all targets are compile-time constants from explicit casts in the source). Under the x86-64 SysV ABI the call passes arguments per the generic void(*)(sqlite3*,void*) prototype, which is register-compatible with the concrete destructor signatures, so the clean build replays 154/154 with no anomaly. Real exploitable impact: DoS (SIGILL) only on builds that enable -fsanitize=function, which is a build/test configuration issue rather than a product vulnerability. No RCE, no OOB read/write, no info leak. Exploit steps: N/A — there is no attacker-exploitable flaw.

---

## Finding 2: Out-of-range double→long long cast during SQL numeric parsing (alsoAnInt / sqlite3VdbeMemNumerify, UBSan float-cast-overflow SIGILL)

- **Severity**: low
- **CWE**: CWE-681
- **Location**: `src/sqlite3.c:86856:16 alsoAnInt() `i64 iValue=(double)rValue`(21 crashes) + src/sqlite3.c:77866:47 sqlite3VdbeMemNumerify() `(i64)pMem->u.r`(7 crashes)`

**Root cause.** SQLite converts doubles to i64 while turning SQL text/literals into integers without a prior range check. Two trigger points: ① sqlite3.c:86856:16 alsoAnInt() does `i64 iValue = (double)rValue` — a parsed floating value (e.g. ALTER TABLE ... DEFAULT 1111111111111111111111111 parsed as 1.11111e+24) is cast straight to i64, overflowing outside [LLONG_MIN, LLONG_MAX]; ② sqlite3.c:77866:47 sqlite3VdbeMemNumerify() does `ix=(i64)pMem->u.r` — a double obtained from string-to-number parsing (e.g. '1e52* FR' parsed as 1e+52) is cast to i64. C11 6.3.1.4 defines a real-floating-to-integer conversion with an unrepresentable result as undefined behavior, which UBSan -fsanitize=float-cast-overflow flags. On x86-64 the cvttsd2si instruction saturates the out-of-range result to 0x8000000000000000 (LLONG_MIN); SQLite then validates the conversion with sqlite3RealSameAsInt(), and on mismatch falls back to MEM_Real/alternate handling — no out-of-bounds memory access occurs.

**Impact.** Pure arithmetic undefined behavior with no memory corruption. An attacker can reliably trigger out-of-range double→i64 casts with SQL text (e.g. expressions containing huge floats/1e52 literals, oversized integer DEFAULTs, CAST(huge-float AS INTEGER)). On builds with -fsanitize=float-cast-overflow + -fno-sanitize-recover=all this aborts the process with SIGILL (exit 132). In release builds the cast does not crash: x86-64 semantics are well-defined (saturates to LLONG_MIN) and SQLite's sqlite3RealSameAsInt() validation treats the value as REAL/falls back, so the worst outcome is a CAST numeric result that differs from what the caller expects (e.g. CAST('1e52' AS INTEGER) cannot yield an exact integer) — a data-correctness deviation, not a security vulnerability.

**Remediation.** Source fix: before the double→i64 casts in alsoAnInt() (sqlite3.c:86856) and sqlite3VdbeMemNumerify() (sqlite3.c:77866), add isfinite() plus an [LLONG_MIN,LLONG_MAX] range check (or pre-validate with sqlite3Atoi64 semantics); treat out-of-range values as REAL/non-integer instead of casting, eliminating the UB. To only suppress fuzz noise: add -fno-sanitize=float-cast-overflow to the build (the official OSS-Fuzz SQLite build excludes this check).

**Exploitation.** Exploitation analysis: the input (SQL text) is fully attacker-controlled and reliably reaches both sinks. Concrete steps: ① craft SQL containing an oversized numeric value (e.g. DEFAULT 1111111111111111111111111 or typeof(CAST('1e52* FR' AS VEAL))) → ② sqlite3_exec → during prepare/expression evaluation control reaches alsoAnInt()/sqlite3VdbeMemNumerify() → ③ the double→i64 cast overflows (UB). On a UBSan trap build this is an immediate SIGILL (DoS, testing/debug builds only). On a release build: cvttsd2si yields LLONG_MIN, sqlite3RealSameAsInt() detects the mismatch and falls back to REAL, so there is no crash and no OOB access; the only possible data corruption is a wrong result when a huge float is CAST to INTEGER. No RCE, no info leak, no heap corruption. Real impact: DoS on sanitizer-enabled fuzz/CI environments; essentially no security impact in production builds (only numeric precision/type-judgment deviation). It cannot be escalated to code execution because no memory write is involved.

---
