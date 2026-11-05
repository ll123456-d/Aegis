# DSDA-Doom

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-476, CWE-758
**Upstream report**: filed upstream (issue numbers are listed in Section 8 of the top-level README)
**Evidence type**: AddressSanitizer, UndefinedBehaviorSanitizer

---

## Finding 1: Undefined behavior in the UDMF TEXTMAP scanner: out-of-range float literal converted to int without a range check (CWE-758)

- **Severity**: low
- **CWE**: CWE-758
- **Location**: `prboom2/src/scanner.cpp:410 Scanner::GetNextToken`

**Root cause.** Scanner::GetNextToken converts every TK_FloatConst token with atof(nextState.string) and then static_cast<int>(nextState.decimal) at prboom2/src/scanner.cpp:410 without any range check. A UDMF float literal outside [INT_MIN, INT_MAX] (the PoC uses yscrollbottom = 1.5e38 in a sidedef block) makes the conversion undefined; UBSan reports "1.5e+38 is outside the range of representable values of type 'int'". On x86-64 the cast yields INT_MIN, which is stored in Scanner::number/boolean and can reach parsed map values through SCAN_INT. The tokenizer line is shared by every UDMF float field. The ASan-only control build exits 0, so no memory corruption is observed; the related negations at scanner.cpp:544/578 (number = -number with INT_MIN) are the same unchecked-numeric-value family.

---

## Finding 2: Null-pointer dereference in the UDMF TEXTMAP scanner: ExpandState() calls strlen(NULL) when no token was produced (CWE-476)

- **Severity**: medium
- **CWE**: CWE-476
- **Location**: `prboom2/src/scanner.cpp:90 Scanner::SetString (strlen of NULL), reached from prboom2/src/scanner.cpp:193 Scanner::ExpandState`

**Root cause.** Scanner::ExpandState() unconditionally calls SetString(&string, nextState.string, -1) at prboom2/src/scanner.cpp:193. SetString() computes strlen(start) when length == -1 (scanner.cpp:90). nextState.string is initialized to NULL by ParserState::ParserState (scanner.h:62-65) and is only written when GetNextToken actually produces token bytes or a finished string. A TEXTMAP ending in an unterminated string literal (the PoC ends with CR + '"') makes GetNextToken(false) end with start == end == scanPos == length, set nextState.token = TK_NoToken and return false without writing nextState.string; CheckToken() propagates false to MustGetToken(), whose failure path calls ExpandState() (scanner.cpp:501), so strlen(NULL) executes. ASan reports SEGV READ at address 0x0 inside strlen from SetString (scanner.cpp:90). The same NULL state can reach SaveState() strdup calls (scanner.cpp:208-209) and StringMatch() strcmpnocase (scanner.cpp:609).

---
